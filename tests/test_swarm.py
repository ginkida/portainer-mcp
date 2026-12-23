from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from mcp.server.fastmcp import FastMCP

import portainer_mcp.client as client_mod
from portainer_mcp.tools import containers, swarm


class _Clock:
    """Simulated time: a wait tool's sleeps advance it, no test really waits."""

    def __init__(self) -> None:
        self.docker = datetime(2026, 6, 1, tzinfo=timezone.utc)
        self.elapsed = 0.0
        self.skew = 0.0  # how far the MCP host's clock is ahead of Docker's

    def host_time(self) -> float:
        return self.docker.timestamp() + self.elapsed + self.skew

    def at(self, seconds: float) -> str:
        """Docker's timestamp for ``seconds`` after the start of the test."""
        stamp = self.docker + timedelta(seconds=seconds)
        return stamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    async def sleep(self, seconds: float) -> None:
        self.elapsed += seconds


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    clock = _Clock()
    monkeypatch.setattr(swarm, "_now", clock.host_time)
    monkeypatch.setattr(swarm, "time", SimpleNamespace(monotonic=lambda: clock.elapsed))
    monkeypatch.setattr(swarm, "asyncio", SimpleNamespace(sleep=clock.sleep))
    return clock


def _text(result: Any) -> str:
    content = result[0] if isinstance(result, tuple) else result
    return content[0].text  # type: ignore[no-any-return]


def _frame(payload: bytes, stream_type: int = 1) -> bytes:
    header = bytes([stream_type, 0, 0, 0]) + len(payload).to_bytes(4, "big")
    return header + payload


def _service(
    sid: str,
    name: str,
    *,
    stack: str | None = "etl",
    replicas: int | None = 2,
    image: str = "reg.local/app:latest@sha256:" + "a" * 64,
    env: list[str] | None = None,
    version: int = 10,
    force_update: int = 0,
    update_state: str | None = None,
) -> dict[str, Any]:
    mode: dict[str, Any] = (
        {"Replicated": {"Replicas": replicas}} if replicas is not None else {"Global": {}}
    )
    labels = {"com.docker.stack.namespace": stack} if stack else {}
    svc: dict[str, Any] = {
        "ID": sid,
        "Version": {"Index": version},
        "CreatedAt": "2026-01-01T00:00:00Z",
        "UpdatedAt": "2026-01-02T00:00:00Z",
        "Spec": {
            "Name": name,
            "Labels": labels,
            "TaskTemplate": {
                "ContainerSpec": {"Image": image, "Env": env or []},
                "ForceUpdate": force_update,
                "Runtime": "container",  # Docker adds it here, not to the tasks' Spec
            },
            "Mode": mode,
        },
        "Endpoint": {"Ports": [{"PublishedPort": 8080, "TargetPort": 80, "Protocol": "tcp"}]},
    }
    if update_state:
        svc["UpdateStatus"] = {"State": update_state, "Message": "update paused"}
    return svc


def _task(
    tid: str,
    sid: str,
    *,
    slot: int = 1,
    state: str = "running",
    desired: str = "running",
    ts: str = "2026-01-02T00:00:00Z",
    err: str | None = None,
    node: str = "node-1-id",
) -> dict[str, Any]:
    status: dict[str, Any] = {
        "State": state,
        "Timestamp": ts,
        "Message": "started",
        "ContainerStatus": {"ContainerID": "c" * 64, "ExitCode": 0},
    }
    if err:
        status["Err"] = err
    return {
        "ID": tid,
        "ServiceID": sid,
        "Slot": slot,
        "NodeID": node,
        "DesiredState": desired,
        "Status": status,
        "Spec": {"ContainerSpec": {"Image": "reg.local/app:latest@sha256:" + "a" * 64}},
    }


_NODES = [
    {
        "ID": "node-1-id",
        "Spec": {"Role": "manager", "Availability": "active", "Labels": {"zone": "a"}},
        "Description": {
            "Hostname": "swarm-1",
            "Engine": {"EngineVersion": "27.0"},
            "Resources": {"NanoCPUs": 4_000_000_000, "MemoryBytes": 8 * 1_073_741_824},
        },
        "Status": {"State": "ready", "Addr": "10.0.0.1"},
        "ManagerStatus": {"Leader": True, "Reachability": "reachable"},
    },
    {
        "ID": "node-2-id",
        "Spec": {"Role": "worker", "Availability": "drain"},
        "Description": {"Hostname": "swarm-2"},
        "Status": {"State": "ready", "Addr": "10.0.0.2"},
    },
]


class _SwarmClient:
    """Fake client for the Docker proxy paths the swarm tools call."""

    def __init__(
        self,
        services: list[dict[str, Any]] | None = None,
        tasks: list[dict[str, Any]] | None = None,
        *,
        not_swarm: bool = False,
        containers: list[dict[str, Any]] | None = None,
    ) -> None:
        self.services = services or []
        self.tasks = tasks or []
        self.not_swarm = not_swarm
        self.containers = containers or []
        self.gets: list[tuple[str, dict[str, Any] | None]] = []
        self.update: dict[str, Any] | None = None
        self.log_params: dict[str, Any] | None = None
        self.log_body = _frame(b"svc line\n")
        self.nodes: list[dict[str, Any]] | None = _NODES
        self.stacks: Any = []

    def _fail_not_swarm(self) -> None:
        req = httpx.Request("GET", "https://x")
        raise httpx.HTTPStatusError(
            "not a manager",
            request=req,
            response=httpx.Response(503, text="This node is not a swarm manager", request=req),
        )

    async def get(self, path: str, **kwargs: Any) -> Any:
        params = kwargs.get("params")
        self.gets.append((path, params))
        if path.endswith("/docker/services"):
            if self.not_swarm:
                self._fail_not_swarm()
            filters = json.loads(params["filters"]) if params and "filters" in params else {}
            wanted = filters.get("label", [])
            if not wanted:
                return list(self.services)
            stack = wanted[0].split("=", 1)[1]
            return [
                s
                for s in self.services
                if s["Spec"]["Labels"].get("com.docker.stack.namespace") == stack
            ]
        if "/docker/services/" in path:
            sid = path.rsplit("/", 1)[1]
            for s in self.services:
                if s["ID"] == sid or s["Spec"]["Name"] == sid:
                    return json.loads(json.dumps(s))  # fresh copy each time
            raise AssertionError(f"unknown service {sid}")
        if path.endswith("/docker/tasks"):
            assert params is not None
            ids = json.loads(params["filters"])["service"]
            return [
                t
                for t in self.tasks
                if t["ServiceID"] in ids
                or any(
                    s["Spec"]["Name"] in ids and s["ID"] == t["ServiceID"] for s in self.services
                )
            ]
        if path.endswith("/docker/nodes"):
            return self.nodes
        if path.endswith("/docker/containers/json"):
            return self.containers
        if path == "/api/stacks":
            if isinstance(self.stacks, Exception):
                raise self.stacks
            return self.stacks
        if path.endswith("/registries"):
            return [{"Id": 3, "Name": "gitlab", "URL": "reg.local", "Authentication": True}]
        raise AssertionError(path)

    async def post(self, path: str, **kwargs: Any) -> Any:
        assert path.endswith("/update")
        self.update = {
            "path": path,
            "params": kwargs.get("params"),
            "json": kwargs.get("json"),
            "headers": kwargs.get("headers"),
        }
        return {"Warnings": ["image resolved"]}

    async def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        assert path.endswith("/logs")
        self.log_params = kwargs.get("params")
        return httpx.Response(200, content=self.log_body)

    @asynccontextmanager
    async def stream(self, method: str, path: str, **kwargs: Any) -> AsyncIterator[httpx.Response]:
        yield await self.request(method, path, **kwargs)


def _mcp(fake: _SwarmClient) -> FastMCP:
    mcp = FastMCP("t")
    swarm.register(mcp)
    client_mod._client = fake  # type: ignore[assignment]
    return mcp


# --- services_list ----------------------------------------------------------------


async def test_services_list_counts_running_vs_desired() -> None:
    svc_a = _service("svc-a-id", "etl_backend", replicas=3)
    svc_b = _service("svc-b-id", "etl_worker", replicas=1, update_state="paused")
    tasks = [
        _task("t1", "svc-a-id", slot=1),
        _task("t2", "svc-a-id", slot=2),
        _task("t3", "svc-a-id", slot=3, state="failed", err="task: non-zero exit (1)"),
        _task("t4", "svc-a-id", slot=3, state="shutdown", desired="shutdown"),
        _task("t5", "svc-b-id", slot=1, state="starting"),
    ]
    fake = _SwarmClient([svc_b, svc_a], tasks)
    body = json.loads(_text(await _mcp(fake).call_tool("portainer_services_list", {})))
    assert [s["name"] for s in body] == ["etl_backend", "etl_worker"]  # sorted by name
    backend, worker = body
    assert backend["replicas_running"] == 2
    assert backend["replicas_desired"] == 3
    assert backend["mode"] == "replicated"
    assert backend["image"] == "reg.local/app:latest"
    assert backend["image_digest"] == "sha256:" + "a" * 64
    assert backend["stack"] == "etl"
    assert backend["ports"] == [{"published": 8080, "target": 80, "protocol": "tcp", "mode": None}]
    assert worker["replicas_running"] == 0
    assert worker["update_status"] == "paused"
    # No global service -> the node list is never fetched.
    assert not any(p.endswith("/docker/nodes") for p, _ in fake.gets)


async def test_services_list_global_desired_is_active_ready_nodes() -> None:
    svc = _service("svc-g", "etl_agent", replicas=None)
    fake = _SwarmClient([svc], [_task("t1", "svc-g")])
    body = json.loads(_text(await _mcp(fake).call_tool("portainer_services_list", {})))
    assert body[0]["mode"] == "global"
    # node-2 is drained, so only node-1 counts.
    assert body[0]["replicas_desired"] == 1
    assert body[0]["replicas_running"] == 1


async def test_services_list_stack_filter_uses_label_filter() -> None:
    fake = _SwarmClient([_service("a", "etl_x"), _service("b", "blog_y", stack="blog")])
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_services_list", {"stack_filter": "blog"}))
    )
    assert [s["name"] for s in body] == ["blog_y"]
    path, params = fake.gets[0]
    assert params is not None
    assert json.loads(params["filters"]) == {"label": ["com.docker.stack.namespace=blog"]}
    bad = json.loads(
        _text(await _mcp(fake).call_tool("portainer_services_list", {"stack_filter": "a.b"}))
    )
    assert bad["error"] == "Validation error"


# --- service_inspect ----------------------------------------------------------------


async def test_service_inspect_redacts_env_unless_revealed() -> None:
    svc = _service("svc-a-id", "etl_backend", env=["DB_PASSWORD=db-canary", "DB_HOST=db", "PLAIN"])
    svc["PreviousSpec"] = json.loads(json.dumps(svc["Spec"]))
    fake = _SwarmClient([svc])
    raw = _text(
        await _mcp(fake).call_tool("portainer_service_inspect", {"service_id": "etl_backend"})
    )
    assert "db-canary" not in raw
    body = json.loads(raw)
    assert body["env_redacted"] is True
    env = body["Spec"]["TaskTemplate"]["ContainerSpec"]["Env"]
    assert env == ["DB_PASSWORD=[REDACTED]", "DB_HOST=db", "PLAIN"]
    assert (
        body["PreviousSpec"]["TaskTemplate"]["ContainerSpec"]["Env"][0] == "DB_PASSWORD=[REDACTED]"
    )

    raw = _text(
        await _mcp(fake).call_tool(
            "portainer_service_inspect", {"service_id": "etl_backend", "reveal_env": True}
        )
    )
    assert "db-canary" in raw
    assert "env_redacted" not in json.loads(raw)


# --- service_tasks --------------------------------------------------------------------


async def test_service_tasks_orders_by_slot_then_newest_and_maps_nodes() -> None:
    tasks = [
        _task(
            "old2",
            "svc-a-id",
            slot=2,
            state="shutdown",
            desired="shutdown",
            ts="2026-01-01T00:00:00Z",
            node="node-2-id",
        ),
        _task("new1", "svc-a-id", slot=1, ts="2026-01-03T00:00:00Z"),
        _task(
            "old1",
            "svc-a-id",
            slot=1,
            state="failed",
            err="no suitable node",
            ts="2026-01-01T00:00:00Z",
        ),
        _task("new2", "svc-a-id", slot=2, ts="2026-01-03T00:00:00Z"),
        _task("other", "svc-b-id"),
    ]
    fake = _SwarmClient([_service("svc-a-id", "etl_backend")], tasks)
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_service_tasks", {"service_id": "svc-a-id"}))
    )
    assert body["tasks_total"] == 4
    assert body["tasks_by_state"] == {"running": 2, "failed": 1, "shutdown": 1}
    assert body["truncated"] is False
    assert [t["id"] for t in body["tasks"]] == ["new1", "old1", "new2", "old2"]
    failed = body["tasks"][1]
    assert failed["error"] == "no suitable node"
    assert failed["node"] == "swarm-1"
    assert failed["container_id"] == "c" * 12
    assert body["tasks"][3]["node"] == "swarm-2"


async def test_service_tasks_limit_is_clamped_and_reported() -> None:
    tasks = [_task(f"t{i}", "svc-a-id", slot=i) for i in range(1, 8)]
    fake = _SwarmClient([_service("svc-a-id", "etl_backend")], tasks)
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_tasks", {"service_id": "svc-a-id", "limit": 3}
            )
        )
    )
    assert len(body["tasks"]) == 3
    assert body["truncated"] is True
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_tasks", {"service_id": "svc-a-id", "limit": 0}
            )
        )
    )
    assert len(body["tasks"]) == 1  # clamped up to 1, not rejected


# --- service_logs ----------------------------------------------------------------------


async def test_service_logs_envelope_and_params() -> None:
    fake = _SwarmClient()
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_logs",
                {"service_id": "etl_backend", "tail": 5000, "timestamps": True},
            )
        )
    )
    assert body["service"] == "etl_backend"
    assert body["logs"] == "svc line\n"
    assert body["truncated"] is False
    assert body["tail"] == 1000  # clamped
    assert fake.log_params is not None
    assert fake.log_params["tail"] == "1000"
    assert fake.log_params["timestamps"] == "true"
    assert "since" not in fake.log_params
    assert set(body) == {"service", "tail", "since", "truncated", "total_chars", "logs"}


@pytest.mark.parametrize("knob", [{"until": "10m"}, {"max_matches": 5}, {"max_bytes": 1000}])
async def test_service_logs_rejects_window_options_without_since(
    knob: dict[str, str | int],
) -> None:
    fake = _SwarmClient()
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_logs", {"service_id": "etl_backend", **knob},
            )
        )
    )
    assert body == {
        "error": "Validation error",
        "details": "until, max_matches and max_bytes require since",
    }
    assert fake.log_params is None and fake.gets == []


# --- service_update -------------------------------------------------------------------


async def test_service_update_image_replicas_force_and_registry() -> None:
    svc = _service("svc-a-id", "etl_backend", replicas=2, version=42, force_update=3)
    fake = _SwarmClient([svc])
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_update",
                {
                    "service_id": "etl_backend",
                    "image": "reg.local/app:latest",
                    "replicas": 4,
                    "force_restart": True,
                    "registry_id": 3,
                },
            )
        )
    )
    assert body["status"] == "updated"
    assert body["previous_version"] == 42
    assert body["warnings"] == ["image resolved"]
    assert body["changes"]["image"]["to"] == "reg.local/app:latest"
    assert body["changes"]["replicas"] == {"from": 2, "to": 4}
    assert body["changes"]["force_update"] == 4
    assert fake.update is not None
    assert fake.update["path"].endswith("/docker/services/etl_backend/update")
    assert fake.update["params"] == {"version": "42"}
    spec = fake.update["json"]
    assert spec["TaskTemplate"]["ContainerSpec"]["Image"] == "reg.local/app:latest"
    assert spec["TaskTemplate"]["ForceUpdate"] == 4
    assert spec["Mode"]["Replicated"]["Replicas"] == 4
    assert spec["Name"] == "etl_backend"  # the rest of the spec is submitted unchanged
    header = fake.update["headers"]["X-Registry-Auth"]
    assert json.loads(base64.b64decode(header)) == {"registryId": 3}


async def test_service_update_force_only_keeps_pinned_digest() -> None:
    pinned = "reg.local/app:latest@sha256:" + "b" * 64
    fake = _SwarmClient([_service("svc-a-id", "etl_backend", image=pinned)])
    await _mcp(fake).call_tool(
        "portainer_service_update", {"service_id": "svc-a-id", "force_restart": True}
    )
    assert fake.update is not None
    assert fake.update["json"]["TaskTemplate"]["ContainerSpec"]["Image"] == pinned
    assert fake.update["json"]["TaskTemplate"]["ForceUpdate"] == 1
    assert fake.update["headers"] == {}


@pytest.mark.parametrize(
    ("args", "needle"),
    [
        ({}, "Nothing to do"),
        ({"replicas": -1}, "replicas"),
        ({"image": "../evil"}, "image reference"),
        ({"force_restart": True, "registry_id": -1}, "registry_id"),
    ],
)
async def test_service_update_validation(args: dict[str, Any], needle: str) -> None:
    fake = _SwarmClient([_service("svc-a-id", "etl_backend")])
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_update", {"service_id": "svc-a-id", **args}
            )
        )
    )
    assert body["error"] == "Validation error"
    assert needle in body["details"]
    assert fake.update is None


async def test_service_update_rejects_scaling_global_service() -> None:
    fake = _SwarmClient([_service("svc-g", "etl_agent", replicas=None)])
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_update", {"service_id": "svc-g", "replicas": 2}
            )
        )
    )
    assert body["error"] == "Validation error"
    assert "global" in body["details"]
    assert fake.update is None


# --- nodes_list -----------------------------------------------------------------------


async def test_nodes_list_projection() -> None:
    fake = _SwarmClient()
    body = json.loads(_text(await _mcp(fake).call_tool("portainer_nodes_list", {})))
    assert body[0] == {
        "id": "node-1-id",
        "hostname": "swarm-1",
        "role": "manager",
        "availability": "active",
        "state": "ready",
        "status_message": None,
        "addr": "10.0.0.1",
        "manager_leader": True,
        "manager_reachability": "reachable",
        "engine_version": "27.0",
        "cpus": 4.0,
        "memory_gb": 8.0,
        "labels": {"zone": "a"},
    }
    assert body[1]["role"] == "worker"
    assert body[1]["manager_leader"] is False
    assert body[1]["cpus"] == 0.0


# --- stack_status ---------------------------------------------------------------------


async def test_stack_status_swarm_summary() -> None:
    services = [
        _service("svc-a-id", "etl_backend", replicas=2),
        _service("svc-b-id", "etl_worker", replicas=1, update_state="paused"),
        _service("svc-x", "blog_web", stack="blog"),
    ]
    tasks = [
        _task("t1", "svc-a-id", slot=1),
        _task("t2", "svc-a-id", slot=2),
        _task(
            "t3",
            "svc-b-id",
            slot=1,
            state="rejected",
            err="No such image: reg.local/app",
            ts="2026-01-05T00:00:00Z",
        ),
        _task(
            "t4",
            "svc-b-id",
            slot=1,
            state="failed",
            err="task: non-zero exit (137)",
            ts="2026-01-04T00:00:00Z",
        ),
        _task("t5", "svc-b-id", slot=1),
    ]
    fake = _SwarmClient(services, tasks)
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_stack_status", {"stack_name": "etl"}))
    )
    assert body["mode"] == "swarm"
    assert body["services_total"] == 2
    assert body["services_healthy"] == 1
    assert body["healthy"] is False
    backend, worker = body["services"]
    assert backend["name"] == "etl_backend"
    assert backend["healthy"] is True
    assert backend["recent_task_errors"] == []
    assert worker["healthy"] is False  # update paused, even though 1/1 runs
    assert [e["error"] for e in worker["recent_task_errors"]] == [
        "No such image: reg.local/app",
        "task: non-zero exit (137)",
    ]
    assert worker["recent_task_errors"][0]["node"] == "swarm-1"


async def test_stack_status_swarm_no_services_and_no_containers() -> None:
    fake = _SwarmClient([_service("svc-x", "blog_web", stack="blog")])
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_stack_status", {"stack_name": "etl"}))
    )
    assert body["mode"] == "compose"
    assert body["services"] == []
    assert body["healthy"] is False
    assert "No Swarm services and no containers" in body["message"]


async def test_stack_status_falls_back_to_compose_on_non_swarm() -> None:
    containers = [
        {
            "Id": "a" * 64,
            "Names": ["/blog-web-1"],
            "Image": "nginx",
            "State": "running",
            "Status": "Up",
            "Labels": {
                "com.docker.compose.project": "blog",
                "com.docker.compose.service": "web",
            },
        },
        {
            "Id": "b" * 64,
            "Names": ["/blog-db-1"],
            "Image": "pg",
            "State": "exited",
            "Status": "Exited (1)",
            "Labels": {
                "com.docker.compose.project": "blog",
                "com.docker.compose.service": "db",
            },
        },
        {"Id": "c" * 64, "Names": ["/other"], "State": "running", "Labels": {}},
    ]
    fake = _SwarmClient(not_swarm=True, containers=containers)
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_stack_status", {"stack_name": "blog"}))
    )
    assert body["mode"] == "compose"
    assert body["services_total"] == 2
    assert body["services_healthy"] == 1
    assert body["healthy"] is False
    db, web = body["services"]
    assert db["name"] == "db" and db["healthy"] is False
    assert db["containers"] == [
        {"id": "b" * 12, "name": "blog-db-1", "state": "exited", "status": "Exited (1)"}
    ]
    assert web["containers_running"] == 1


async def test_stack_status_non_503_error_propagates() -> None:
    class _Broken(_SwarmClient):
        async def get(self, path: str, **kwargs: Any) -> Any:
            req = httpx.Request("GET", "https://x")
            raise httpx.HTTPStatusError(
                "denied", request=req, response=httpx.Response(403, request=req)
            )

    body = json.loads(
        _text(await _mcp(_Broken()).call_tool("portainer_stack_status", {"stack_name": "etl"}))
    )
    assert body["error"] == "Portainer API error (403)"


@pytest.mark.parametrize("tool", ["portainer_service_inspect", "portainer_service_logs"])
async def test_service_id_validation(tool: str) -> None:
    fake = _SwarmClient()
    body = json.loads(_text(await _mcp(fake).call_tool(tool, {"service_id": "bad id!"})))
    assert body["error"] == "Validation error"
    assert "service_id" in body["details"]


async def test_stack_status_compose_project_on_swarm_manager() -> None:
    """`docker compose up` on a manager: no Swarm services, but containers
    with Compose labels — report them instead of "nothing found"."""
    containers = [
        {
            "Id": "a" * 64,
            "Names": ["/mon-grafana-1"],
            "Image": "grafana",
            "State": "running",
            "Status": "Up",
            "Labels": {
                "com.docker.compose.project": "mon",
                "com.docker.compose.service": "grafana",
            },
        },
        {
            "Id": "b" * 64,
            "Names": ["/mon-init-1"],
            "Image": "busybox",
            "State": "exited",
            "Status": "Exited (0) 2 hours ago",
            "Labels": {
                "com.docker.compose.project": "mon",
                "com.docker.compose.service": "init",
            },
        },
    ]
    fake = _SwarmClient([], containers=containers)
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_stack_status", {"stack_name": "mon"}))
    )
    assert body["mode"] == "compose"
    assert body["healthy"] is True  # a one-shot container that exited 0 is fine
    assert [s["name"] for s in body["services"]] == ["grafana", "init"]


async def test_stack_status_503_without_not_swarm_marker_propagates() -> None:
    class _NoLeader(_SwarmClient):
        def _fail_not_swarm(self) -> None:
            req = httpx.Request("GET", "https://x")
            raise httpx.HTTPStatusError(
                "no leader",
                request=req,
                response=httpx.Response(
                    503, text="rpc error: The swarm does not have a leader", request=req
                ),
            )

    fake = _NoLeader(not_swarm=True, containers=[{"Id": "a" * 64, "State": "running"}])
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_stack_status", {"stack_name": "etl"}))
    )
    assert body["error"] == "Portainer API error (503)"


async def test_stack_status_completed_job_is_healthy() -> None:
    job = _service("job-id", "etl_migrate", replicas=2)
    job["Spec"]["Mode"] = {"ReplicatedJob": {"TotalCompletions": 1, "MaxConcurrent": 1}}
    tasks = [
        _task("t1", "svc-a-id", slot=1),
        _task("t2", "svc-a-id", slot=2),
        _task("j1", "job-id", slot=1, state="complete", desired="shutdown"),
    ]
    fake = _SwarmClient([_service("svc-a-id", "etl_backend"), job], tasks)
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_stack_status", {"stack_name": "etl"}))
    )
    assert body["healthy"] is True
    migrate = next(s for s in body["services"] if s["name"] == "etl_migrate")
    assert migrate["mode"] == "replicated-job"
    assert migrate["tasks_completed"] == 1
    assert migrate["replicas_desired"] == 1
    assert migrate["healthy"] is True
    listing = json.loads(_text(await _mcp(fake).call_tool("portainer_services_list", {})))
    assert next(s for s in listing if s["name"] == "etl_migrate")["tasks_completed"] == 1


def test_ts_key_normalises_trimmed_fractions() -> None:
    tasks = [
        _task("a", "s", ts="2026-09-07T10:00:00Z"),
        _task("b", "s", ts="2026-09-07T10:00:00.5Z"),
        _task("c", "s", ts="2026-09-07T10:00:00.51Z"),
        _task("d", "s", ts="2026-09-07T09:59:59.999999999Z"),
    ]
    ordered = swarm._sort_tasks(tasks)
    assert [t["ID"] for t in ordered] == ["c", "b", "a", "d"]


async def test_tasks_are_fetched_in_chunks() -> None:
    services = [_service(f"svc-{i:03d}", f"etl_s{i:03d}") for i in range(95)]
    fake = _SwarmClient(services, [])
    await _mcp(fake).call_tool("portainer_services_list", {})
    sizes = [
        len(json.loads(params["filters"])["service"])
        for p, params in fake.gets
        if p.endswith("/docker/tasks") and params
    ]
    assert sizes == [40, 40, 15]


async def test_service_inspect_and_nodes_reject_empty_body() -> None:
    class _Empty(_SwarmClient):
        async def get(self, path: str, **kwargs: Any) -> Any:
            return None

    body = json.loads(
        _text(await _mcp(_Empty()).call_tool("portainer_service_inspect", {"service_id": "x"}))
    )
    assert body["error"] == "Validation error"
    assert "no data" in body["details"]
    body = json.loads(_text(await _mcp(_Empty()).call_tool("portainer_nodes_list", {})))
    assert body["error"] == "Validation error"


# --- cron-driven services (swarm-cronjob) -------------------------------------------


def _cron_service(sid: str, name: str) -> dict[str, Any]:
    svc = _service(sid, name, replicas=1, update_state="paused")
    svc["Spec"]["Labels"].update(
        {"swarm.cronjob.enable": "true", "swarm.cronjob.schedule": "0 * * * * *"}
    )
    return svc


def _cron_task(tid: str, sid: str, *, ts: str, exit_code: int = 0, state: str = "complete") -> Any:
    t = _task(tid, sid, state=state, desired="shutdown", ts=ts)
    t["Status"]["ContainerStatus"]["ExitCode"] = exit_code
    if exit_code:
        t["Status"]["Err"] = f"task: non-zero exit ({exit_code})"
        t["Status"]["State"] = "failed"
    return t


async def test_cron_service_is_healthy_when_last_run_succeeded() -> None:
    """0/1 running + "update paused" is a cron job's resting state, not an outage."""
    cron = _cron_service("cron-id", "etl_scheduler")
    tasks = [
        _cron_task("r1", "cron-id", ts="2026-01-03T00:00:00Z"),
        _cron_task("r0", "cron-id", ts="2026-01-02T00:00:00Z", exit_code=1),  # older failure
    ]
    fake = _SwarmClient(
        [cron, _service("svc-a-id", "etl_backend")],
        tasks + [_task("t1", "svc-a-id"), _task("t2", "svc-a-id", slot=2)],
    )
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_stack_status", {"stack_name": "etl"}))
    )
    assert body["healthy"] is True
    sched = next(s for s in body["services"] if s["name"] == "etl_scheduler")
    assert sched["cron"] is True
    assert sched["cron_schedule"] == "0 * * * * *"
    assert sched["healthy"] is True
    assert sched["last_run_state"] == "complete"
    assert sched["last_run_exit_code"] == 0
    assert sched["replicas_running"] == 0  # still reported, just not judged on
    assert sched["recent_task_errors"] == []  # the old failure predates the good run
    listing = json.loads(_text(await _mcp(fake).call_tool("portainer_services_list", {})))
    assert next(s for s in listing if s["name"] == "etl_scheduler")["cron"] is True


async def test_cron_service_is_unhealthy_when_last_run_failed() -> None:
    cron = _cron_service("cron-id", "etl_scheduler")
    tasks = [
        _cron_task("r1", "cron-id", ts="2026-01-03T00:00:00Z", exit_code=137),
        _cron_task("r0", "cron-id", ts="2026-01-02T00:00:00Z"),
    ]
    fake = _SwarmClient([cron], tasks)
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_stack_status", {"stack_name": "etl"}))
    )
    sched = body["services"][0]
    assert sched["healthy"] is False
    assert sched["last_run_exit_code"] == 137
    assert [e["error"] for e in sched["recent_task_errors"]] == ["task: non-zero exit (137)"]
    assert body["healthy"] is False


async def test_recent_task_errors_hidden_once_a_newer_task_runs() -> None:
    """Historical failures older than the newest running task are noise."""
    tasks = [
        _task("ok", "svc-a-id", slot=1, ts="2026-01-05T00:00:00Z"),
        _task(
            "old",
            "svc-a-id",
            slot=1,
            state="rejected",
            err="network sandbox join failed",
            ts="2026-01-01T00:00:00Z",
        ),
        _task("ok2", "svc-a-id", slot=2, ts="2026-01-05T00:00:00Z"),
    ]
    fake = _SwarmClient([_service("svc-a-id", "etl_backend", replicas=2)], tasks)
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_stack_status", {"stack_name": "etl"}))
    )
    assert body["services"][0]["healthy"] is True
    assert body["services"][0]["recent_task_errors"] == []
    # ...but a failure newer than the last good task is reported.
    tasks.append(
        _task(
            "new",
            "svc-a-id",
            slot=2,
            state="failed",
            err="task: non-zero exit (1)",
            ts="2026-01-06T00:00:00Z",
        )
    )
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_stack_status", {"stack_name": "etl"}))
    )
    assert [e["id"] for e in body["services"][0]["recent_task_errors"]] == ["new"]


# --- service_rollback ------------------------------------------------------------------


async def test_service_rollback_sends_rollback_flag() -> None:
    svc = _service(
        "svc-a-id", "etl_backend", version=7, image="reg.local/app:v2@sha256:" + "b" * 64
    )
    svc["PreviousSpec"] = json.loads(json.dumps(svc["Spec"]))
    svc["PreviousSpec"]["TaskTemplate"]["ContainerSpec"]["Image"] = (
        "reg.local/app:v1@sha256:" + "a" * 64
    )
    fake = _SwarmClient([svc])
    body = json.loads(
        _text(
            await _mcp(fake).call_tool("portainer_service_rollback", {"service_id": "etl_backend"})
        )
    )
    assert body["status"] == "rollback_started"
    assert body["image"] == {"from": "reg.local/app:v2", "to": "reg.local/app:v1"}
    assert fake.update is not None
    assert fake.update["params"] == {"version": "7", "rollback": "previous"}
    assert fake.update["json"]["Name"] == "etl_backend"


async def test_service_rollback_requires_previous_spec() -> None:
    fake = _SwarmClient([_service("svc-a-id", "etl_backend")])
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_service_rollback", {"service_id": "svc-a-id"}))
    )
    assert body["error"] == "Validation error"
    assert "no previous spec" in body["details"]
    assert fake.update is None


# --- wait tools ---------------------------------------------------------------------------


class _EvolvingClient(_SwarmClient):
    """Task list changes on every /tasks call."""

    def __init__(self, services: list[dict[str, Any]], phases: list[list[dict[str, Any]]]) -> None:
        super().__init__(services, [])
        self.phases = phases
        self.polls = 0

    async def get(self, path: str, **kwargs: Any) -> Any:
        if path.endswith("/docker/tasks"):
            self.tasks = self.phases[min(self.polls, len(self.phases) - 1)]
            self.polls += 1
        return await super().get(path, **kwargs)


async def test_service_wait_converges_when_replicas_come_up() -> None:
    svc = _service("svc-a-id", "etl_backend", replicas=2, update_state="completed")
    phases = [
        [_task("t1", "svc-a-id", slot=1, state="starting")],
        [_task("t1", "svc-a-id", slot=1), _task("t2", "svc-a-id", slot=2)],
    ]
    fake = _EvolvingClient([svc], phases)
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_wait", {"service_id": "svc-a-id", "timeout_seconds": 30}
            )
        )
    )
    assert body["converged"] is True
    assert body["reason"] == "healthy"
    assert body["timed_out"] is False
    assert body["replicas_running"] == 2
    assert fake.polls == 2


async def test_service_wait_stops_on_paused_update() -> None:
    svc = _service("svc-a-id", "etl_backend", replicas=2, update_state="paused")
    tasks = [_task("t1", "svc-a-id", slot=1, state="failed", err="task: non-zero exit (1)")]
    fake = _SwarmClient([svc], tasks)
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_service_wait", {"service_id": "svc-a-id"}))
    )
    assert body["converged"] is False  # the new version is not what runs
    assert body["timed_out"] is False
    assert body["reason"].startswith("update paused")
    assert body["healthy"] is False
    assert body["recent_task_errors"][0]["error"] == "task: non-zero exit (1)"


async def test_service_wait_times_out() -> None:
    svc = _service("svc-a-id", "etl_backend", replicas=2, update_state="updating")
    fake = _SwarmClient([svc], [_task("t1", "svc-a-id", slot=1, state="starting")])
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_wait", {"service_id": "svc-a-id", "timeout_seconds": 5}
            )
        )
    )
    assert body["converged"] is False
    assert body["timed_out"] is True
    assert body["reason"] == "timed out: update updating, 0/2 running"
    assert body["timeout_seconds"] == 5


def test_clamp_wait_bounds() -> None:
    assert swarm._clamp_wait(0) == 5
    assert swarm._clamp_wait(60) == 60
    assert swarm._clamp_wait(10_000) == 300  # config.long_timeout default


async def test_stack_wait_converges_and_reports_stuck() -> None:
    svc = _service("svc-a-id", "etl_backend", replicas=1)
    fake = _EvolvingClient([svc], [[], [_task("t1", "svc-a-id")]])
    body = json.loads(
        _text(await _mcp(fake).call_tool("portainer_stack_wait", {"stack_name": "etl"}))
    )
    assert body["converged"] is True and body["reason"] == "healthy"
    assert body["services"][0]["healthy"] is True
    assert fake.polls == 2

    stuck = _service("svc-b-id", "etl_worker", replicas=1, update_state="paused")
    fake2 = _SwarmClient([svc, stuck], [_task("t1", "svc-a-id")])
    body = json.loads(
        _text(await _mcp(fake2).call_tool("portainer_stack_wait", {"stack_name": "etl"}))
    )
    assert body["converged"] is False
    assert body["timed_out"] is False
    assert body["reason"] == "rollout failed: etl_worker (update paused: update paused)"

    fake3 = _SwarmClient([svc], [])
    body = json.loads(
        _text(
            await _mcp(fake3).call_tool(
                "portainer_stack_wait", {"stack_name": "etl", "timeout_seconds": 5}
            )
        )
    )
    assert body["converged"] is False and body["timed_out"] is True


# --- secrets / configs ---------------------------------------------------------------------


class _ObjectsClient(_SwarmClient):
    async def get(self, path: str, **kwargs: Any) -> Any:
        if path.endswith("/docker/secrets") or path.endswith("/docker/configs"):
            return [
                {
                    "ID": "obj-2-id-xxxxxxxxxxxxxx",
                    "CreatedAt": "c",
                    "UpdatedAt": "u",
                    "Spec": {"Name": "zeta", "Labels": {"a": "b"}, "Data": "c2VjcmV0LWNhbmFyeQ=="},
                },
                {"ID": "obj-1-id", "Spec": {"Name": "alpha", "Data": "content-canary"}},
            ]
        return await super().get(path, **kwargs)


@pytest.mark.parametrize("tool", ["portainer_secrets_list", "portainer_configs_list"])
async def test_swarm_object_lists_never_return_data(tool: str) -> None:
    raw = _text(await _mcp(_ObjectsClient()).call_tool(tool, {}))
    assert "canary" not in raw and "c2VjcmV0" not in raw
    body = json.loads(raw)
    assert [o["name"] for o in body] == ["alpha", "zeta"]
    assert body[1] == {
        "id": "obj-2-id-xxx",
        "name": "zeta",
        "labels": {"a": "b"},
        "created_at": "c",
        "updated_at": "u",
    }


async def test_service_update_auto_matches_registry_for_private_image() -> None:
    fake = _SwarmClient([_service("svc-a-id", "etl_backend")])
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_update", {"service_id": "svc-a-id", "image": "reg.local/app:v2"}
            )
        )
    )
    assert body["registry_id"] == 3 and body["credentials"] == "portainer (auto)"
    assert fake.update is not None
    assert json.loads(base64.b64decode(fake.update["headers"]["X-Registry-Auth"])) == {
        "registryId": 3
    }
    # Docker Hub image, no DockerHub-type registry configured: no header.
    fake = _SwarmClient([_service("svc-a-id", "etl_backend")])
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_update", {"service_id": "svc-a-id", "image": "nginx:1.25"}
            )
        )
    )
    assert body["registry_id"] is None and body["credentials"] == "none"
    assert fake.update is not None and fake.update["headers"] == {}
    # Force-only: no image, no lookup at all.
    fake = _SwarmClient([_service("svc-a-id", "etl_backend")])
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_update", {"service_id": "svc-a-id", "force_restart": True}
            )
        )
    )
    assert body["registry_id"] is None and body["credentials"] == "none"
    assert not any(p.endswith("/registries") for p, _ in fake.gets)
    # registry_id=0 forces anonymous even for a matching private host.
    fake = _SwarmClient([_service("svc-a-id", "etl_backend")])
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_update",
                {"service_id": "svc-a-id", "image": "reg.local/app:v3", "registry_id": 0},
            )
        )
    )
    assert body["credentials"] == "anonymous (forced)"
    # An explicit empty AuthConfig, not a missing header: Docker would
    # otherwise reuse the credentials stored in the service spec.
    assert fake.update is not None
    assert json.loads(base64.b64decode(fake.update["headers"]["X-Registry-Auth"])) == {
        "username": "",
        "password": "",
        "serveraddress": "",
    }


async def test_service_update_refuses_rollout_without_decided_credentials() -> None:
    """A pull can fall back to anonymous; a cluster-wide rollout with no usable
    credentials just pauses with 'no basic auth credentials'."""

    class _TwoRegistries(_SwarmClient):
        async def get(self, path: str, **kwargs: Any) -> Any:
            if path.endswith("/registries"):
                return [
                    {"Id": 3, "URL": "reg.local", "Authentication": True},
                    {"Id": 5, "URL": "https://reg.local", "Authentication": True},
                ]
            return await super().get(path, **kwargs)

    fake = _TwoRegistries([_service("svc-a-id", "etl_backend")])
    body = json.loads(
        _text(
            await _mcp(fake).call_tool(
                "portainer_service_update", {"service_id": "svc-a-id", "image": "reg.local/app:v2"}
            )
        )
    )
    assert body["error"] == "Validation error"
    assert "ambiguous" in body["details"] and "registry_id=0" in body["details"]
    assert fake.update is None  # nothing rolled out
    # An unknown private host with no registry at all is fine (plain "none").
    fake2 = _SwarmClient([_service("svc-a-id", "etl_backend")])
    body = json.loads(
        _text(
            await _mcp(fake2).call_tool(
                "portainer_service_update", {"service_id": "svc-a-id", "image": "other.host/app:v2"}
            )
        )
    )
    assert body["status"] == "updated" and body["credentials"] == "none"

    # A failed *listing* is not ambiguity: proceed header-less, like a pull.
    class _NoListing(_SwarmClient):
        async def get(self, path: str, **kwargs: Any) -> Any:
            if path.endswith("/registries"):
                req = httpx.Request("GET", "https://x")
                raise httpx.HTTPStatusError(
                    "denied", request=req, response=httpx.Response(403, request=req)
                )
            return await super().get(path, **kwargs)

    fake3 = _NoListing([_service("svc-a-id", "etl_backend")])
    body = json.loads(
        _text(
            await _mcp(fake3).call_tool(
                "portainer_service_update", {"service_id": "svc-a-id", "image": "reg.local/app:v2"}
            )
        )
    )
    assert body["status"] == "updated"
    assert body["credentials"] == "none (registry listing failed)"
    assert fake3.update is not None and fake3.update["headers"] == {}


# --- service_update: rolling out a new build of the same tag ---------------------------


async def _call(fake: _SwarmClient, tool: str, /, **arguments: Any) -> Any:
    return json.loads(_text(await _mcp(fake).call_tool(f"portainer_{tool}", arguments)))


@pytest.mark.parametrize("force", [False, True])
async def test_service_update_to_the_same_bare_tag_forces_new_tasks(force: bool) -> None:
    """Swarm compares specs: an identical one restarts and pulls nothing."""
    svc = _service("svc-a-id", "etl_backend", image="reg.local/app:latest", force_update=3)
    fake = _SwarmClient([svc])
    body = await _call(
        fake,
        "service_update",
        service_id="svc-a-id",
        image="reg.local/app:latest",
        force_restart=force,
    )
    assert fake.update is not None
    assert fake.update["json"]["TaskTemplate"]["ForceUpdate"] == 4  # once, not twice
    assert body["changes"]["force_update"] == 4


@pytest.mark.parametrize("pinned_again", [False, True])
async def test_service_update_does_not_force_without_need(pinned_again: bool) -> None:
    pinned = "reg.local/app:latest@sha256:" + "a" * 64
    fake = _SwarmClient([_service("svc-a-id", "etl_backend", image=pinned, force_update=3)])
    image = pinned if pinned_again else "reg.local/app:latest"
    body = await _call(fake, "service_update", service_id="svc-a-id", image=image)
    assert fake.update is not None
    assert fake.update["json"]["TaskTemplate"]["ForceUpdate"] == 3
    assert "force_update" not in body["changes"]


# --- service_logs tail mode ------------------------------------------------------------


async def test_service_logs_keeps_lines_of_a_stream_that_never_closes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Stalled(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield _frame(b"svc line\n")
            await asyncio.Event().wait()

    class _StalledClient(_SwarmClient):
        async def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
            return httpx.Response(200, stream=_Stalled())

    monkeypatch.setattr(containers, "_STREAM_IDLE_SECONDS", 0.01)
    body = await _call(_StalledClient(), "service_logs", service_id="etl_backend")
    assert body["logs"] == "svc line\n"
    assert body["truncated"] is True
    assert body["truncation_reason"] == "idle_timeout"


async def test_service_logs_reports_when_tail_cut_the_period() -> None:
    fake = _SwarmClient()
    fake.log_body = _frame(b"x\n" * 100)
    body = await _call(fake, "service_logs", service_id="etl_backend", since="2h")
    assert body["tail_limited"] is True
    assert body["truncated"] is False
    fake.log_body = _frame(b"x\n" * 99)
    body = await _call(fake, "service_logs", service_id="etl_backend", since="2h")
    assert "tail_limited" not in body


async def test_service_logs_separates_docker_errors_from_the_log() -> None:
    fake = _SwarmClient()
    fake.log_body = (
        _frame(b"a\n") + _frame(b"Error grabbing logs: node down\n", 3) + _frame(b"later line\n")
    )
    body = await _call(fake, "service_logs", service_id="etl_backend")
    assert body["logs"] == "a\nlater line\n"
    assert body["stream_error"] == "Error grabbing logs: node down"
    assert body["truncated"] is True


# --- global services -------------------------------------------------------------------


async def _health(fake: _SwarmClient) -> tuple[int, int | None, bool]:
    body = await _call(fake, "stack_status", stack_name="etl")
    (service,) = body["services"]
    return service["replicas_running"], service["replicas_desired"], service["healthy"]


async def test_global_service_on_eligible_nodes_only_is_healthy() -> None:
    svc = _service("svc-g", "etl_agent", replicas=None)
    svc["Spec"]["TaskTemplate"]["Placement"] = {"Constraints": ["node.role==manager"]}
    fake = _SwarmClient([svc], [_task("t1", "svc-g", slot=0)])
    fake.nodes = [{**n, "Spec": {"Availability": "active"}} for n in _NODES]
    assert await _health(fake) == (1, 1, True)
    assert (await _call(fake, "stack_wait", stack_name="etl"))["reason"] == "healthy"
    assert (await _call(fake, "services_list"))[0]["replicas_desired"] == 1


async def test_global_service_waiting_to_restart_is_down() -> None:
    svc = _service("svc-g", "etl_agent", replicas=None)
    failed = _task("t1", "svc-g", slot=0, state="failed", desired="shutdown", err="exit 1")
    retry = _task("t2", "svc-g", slot=0, state="ready", desired="ready")
    assert await _health(_SwarmClient([svc], [failed, retry])) == (0, 1, False)
    # Restart limit reached: Swarm creates no further task for the node.
    assert await _health(_SwarmClient([svc], [failed])) == (0, 1, False)
    assert await _health(_SwarmClient([svc], [])) == (0, 0, False)


async def test_global_service_ignores_a_failure_left_on_a_drained_node() -> None:
    svc = _service("svc-g", "etl_agent", replicas=None)
    left = _task(
        "t2", "svc-g", slot=0, state="failed", desired="shutdown", err="exit 1", node="node-2-id"
    )
    assert await _health(_SwarmClient([svc], [_task("t1", "svc-g", slot=0), left])) == (1, 1, True)


async def test_global_service_health_survives_a_failed_node_listing() -> None:
    svc = _service("svc-g", "etl_agent", replicas=None)
    fake = _SwarmClient([svc], [_task("t1", "svc-g", slot=0)])
    fake.nodes = None
    assert await _health(fake) == (1, 1, True)


# --- jobs ------------------------------------------------------------------------------


def _job(mode: dict[str, Any], iteration: int | None = 20) -> dict[str, Any]:
    job = _service("job-id", "etl_migrate")
    job["Spec"]["Mode"] = mode
    if iteration is not None:
        job["JobStatus"] = {"JobIteration": {"Index": iteration}}
    return job


def _job_task(tid: str, state: str, iteration: int, **kwargs: Any) -> dict[str, Any]:
    err = "task: non-zero exit (1)" if state == "failed" else None
    task = _task(tid, "job-id", state=state, desired="complete", err=err, **kwargs)
    return {**task, "JobIteration": {"Index": iteration}}


@pytest.mark.parametrize(
    ("state", "healthy"), [("running", False), ("failed", False), ("complete", True)]
)
async def test_job_is_judged_on_its_current_run(state: str, healthy: bool) -> None:
    job = _job({"ReplicatedJob": {"TotalCompletions": 1, "MaxConcurrent": 1}})
    fake = _SwarmClient([job], [_job_task("old", "complete", 10), _job_task("new", state, 20)])
    listed = (await _call(fake, "services_list"))[0]
    assert listed["tasks_completed"] == int(healthy)
    for tool, args in (
        ("service_wait", {"service_id": "job-id"}),
        ("stack_wait", {"stack_name": "etl"}),
    ):
        body = await _call(fake, tool, **args)
        assert body["healthy"] is healthy
        assert body["converged"] is healthy


async def test_global_job_needs_every_node() -> None:
    job = _job({"GlobalJob": {}})
    one = _job_task("a", "complete", 20, slot=0)
    other = _job_task("b", "running", 20, slot=0, node="node-2-id")
    fake = _SwarmClient([job], [one, other])
    assert (await _health(fake))[1:] == (2, False)
    other["Status"]["State"] = "complete"
    assert (await _health(fake))[1:] == (2, True)
    fake.tasks = []
    assert (await _health(fake))[1:] == (0, False)


async def test_job_without_status_counts_every_task() -> None:
    job = _job({"ReplicatedJob": {"TotalCompletions": 1}}, iteration=None)
    assert (await _health(_SwarmClient([job], [_job_task("old", "complete", 10)])))[2] is True


# --- recent_task_errors ----------------------------------------------------------------


def _failed(tid: str, ts: str, slot: int = 1, sid: str = "svc-a-id") -> dict[str, Any]:
    return _task(
        tid, sid, slot=slot, state="failed", desired="shutdown", ts=ts, err=f"exit of {tid}"
    )


async def _errors(fake: _SwarmClient) -> list[str]:
    body = await _call(fake, "stack_status", stack_name="etl")
    return [e["id"] for e in body["services"][0]["recent_task_errors"]]


async def test_crash_loop_is_visible_while_the_current_attempt_runs(clock: _Clock) -> None:
    fake = _SwarmClient(
        [_service("svc-a-id", "etl_backend", replicas=1)],
        [
            _task("up", "svc-a-id", ts=clock.at(-2)),
            *(_failed(f"f{ago}", clock.at(-ago)) for ago in (5, 20, 35, 700)),
        ],
    )
    assert await _errors(fake) == ["f5", "f20", "f35"]  # 700 s ago is history


async def test_failure_in_one_slot_is_not_hidden_by_another(clock: _Clock) -> None:
    fake = _SwarmClient(
        [_service("svc-a-id", "etl_backend", replicas=2)],
        [
            _task("up", "svc-a-id", slot=1, ts=clock.at(-2)),
            _failed("down", clock.at(-900), slot=2),
            _task("next", "svc-a-id", slot=2, state="ready", desired="ready", ts=clock.at(-899)),
        ],
    )
    assert await _errors(fake) == ["down"]


async def test_failures_of_a_removed_slot_or_an_older_version_are_history(clock: _Clock) -> None:
    fixed = _failed("before-fix", clock.at(-60))
    fixed["Spec"]["ContainerSpec"]["Image"] = "reg.local/app:broken"
    fake = _SwarmClient(
        [_service("svc-a-id", "etl_backend", replicas=1)],
        [_task("up", "svc-a-id", ts=clock.at(-30)), fixed, _failed("gone", clock.at(-900), slot=5)],
    )
    assert await _errors(fake) == []


# --- wait tools: what counts as converged ----------------------------------------------


class _Timeline(_SwarmClient):
    """Service and tasks as a function of the simulated time."""

    def __init__(
        self, clock: _Clock, at: Callable[[float], tuple[dict[str, Any], list[dict[str, Any]]]]
    ) -> None:
        super().__init__()
        self.clock = clock
        self.at = at

    async def get(self, path: str, **kwargs: Any) -> Any:
        service, self.tasks = self.at(self.clock.elapsed)
        self.services = [service]
        return await super().get(path, **kwargs)


_WAITS = pytest.mark.parametrize(
    ("tool", "args"),
    [("service_wait", {"service_id": "svc-a-id"}), ("stack_wait", {"stack_name": "etl"})],
)


def _backend(clock: _Clock, updated: float, state: str | None, **kwargs: Any) -> dict[str, Any]:
    svc = _service("svc-a-id", "etl_backend", update_state=state, **{"replicas": 1, **kwargs})
    svc["UpdatedAt"] = clock.at(updated)
    return svc


@_WAITS
@pytest.mark.parametrize("stale", [None, "completed", "paused", "rollback_completed"])
async def test_wait_follows_a_rollout_from_the_moment_it_was_accepted(
    clock: _Clock, tool: str, args: dict[str, str], stale: str | None
) -> None:
    """First the old task still runs under whatever status the last update left,
    then the update runs next to it, then the new task has to stay up."""

    def at(t: float) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        old = _task("old", "svc-a-id", ts=clock.at(-9000))
        new = _task("new", "svc-a-id", ts=clock.at(10))
        new["Spec"]["ForceUpdate"] = 1
        if t < 3:
            return _backend(clock, -0.5, stale, force_update=1), [old]
        if t < 20:
            return _backend(clock, 3, "updating", force_update=1), [old, new][: 1 + (t >= 10)]
        return _backend(clock, 20, "completed", force_update=1), [new]

    body = await _call(_Timeline(clock, at), tool, **args)
    assert (body["converged"], body["reason"]) == (True, "healthy")
    assert clock.elapsed >= 25


@_WAITS
async def test_wait_does_not_accept_replicas_of_the_previous_version(
    clock: _Clock, tool: str, args: dict[str, str]
) -> None:
    svc = _service("svc-a-id", "etl_backend", replicas=1, update_state="completed")
    svc["Spec"]["TaskTemplate"]["ContainerSpec"]["Env"] = ["MODE=new"]
    body = await _call(_SwarmClient([svc], [_task("t1", "svc-a-id")]), tool, **args)
    assert body["converged"] is False and body["timed_out"] is True
    assert "1 of 1 running replicas have the previous spec" in body["reason"]
    summary = body["services"][0] if tool == "stack_wait" else body
    assert summary["replicas_outdated"] == 1


async def test_placement_and_empty_fields_do_not_make_a_replica_outdated() -> None:
    svc = _service("svc-a-id", "etl_backend", replicas=1)
    svc["Spec"]["TaskTemplate"].update({"Placement": {"Constraints": ["a==b"]}, "Networks": []})
    fake = _SwarmClient([svc], [_task("t1", "svc-a-id")])
    assert "replicas_outdated" not in (await _call(fake, "services_list"))[0]


@_WAITS
async def test_wait_reports_an_automatic_rollback(
    clock: _Clock, tool: str, args: dict[str, str]
) -> None:
    svc = _service("svc-a-id", "etl_backend", replicas=1, update_state="rollback_completed")
    rejected = _failed("bad", clock.at(-45))
    rejected["Spec"]["ContainerSpec"]["Image"] = "reg.local/app:v2"
    fake = _SwarmClient([svc], [_task("t1", "svc-a-id", ts=clock.at(-30)), rejected])
    body = await _call(fake, tool, **args)
    assert body["converged"] is False and body["timed_out"] is False
    assert "rolled back automatically" in body["reason"]
    summary = body
    if tool == "stack_wait":
        assert "etl_backend" in body["reason"]
        summary = body["services"][0]
    assert summary["rolled_back"] is True
    assert summary["healthy"] is True  # the previous version does run
    assert [e["id"] for e in summary["recent_task_errors"]] == ["bad"]

    svc["PreviousSpec"] = svc["Spec"]  # kept by a rollback somebody asked for
    body = await _call(fake, tool, **args)
    assert (body["converged"], body["reason"]) == (True, "healthy")
    assert "rolled_back" not in (body["services"][0] if tool == "stack_wait" else body)


@_WAITS
async def test_wait_does_not_accept_a_crash_loop(
    clock: _Clock, tool: str, args: dict[str, str]
) -> None:
    """Up for 12 s, down for 3 s, again and again."""

    def at(t: float) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        cycle = int(t // 15)
        tasks = [_failed(f"f{i}", clock.at(i * 15 - 3)) for i in range(cycle - 4, cycle + 1)]
        up = t % 15 < 12
        tasks.append(
            _task("up", "svc-a-id", ts=clock.at(cycle * 15), state="running" if up else "failed")
        )
        return _backend(clock, -60, "completed"), tasks

    body = await _call(_Timeline(clock, at), tool, **args)
    assert body["converged"] is False and body["timed_out"] is True


@_WAITS
@pytest.mark.parametrize("skew", [-3600.0, -4.0, 3600.0])
async def test_wait_tolerates_clock_skew(
    clock: _Clock, tool: str, args: dict[str, str], skew: float
) -> None:
    """Docker's timestamps may lie in this host's future."""
    clock.skew = skew
    fake = _SwarmClient(
        [_backend(clock, -1, "completed")], [_task("t1", "svc-a-id", ts=clock.at(-2))]
    )
    body = await _call(fake, tool, **args)
    assert (body["converged"], body["reason"]) == (True, "healthy")
    assert clock.elapsed <= 9


async def test_steady_service_converges_on_the_first_sample(clock: _Clock) -> None:
    fake = _SwarmClient(
        [_service("svc-a-id", "etl_backend", replicas=1)], [_task("t1", "svc-a-id")]
    )
    assert (await _call(fake, "stack_wait", stack_name="etl"))["converged"] is True
    assert clock.elapsed == 0


async def test_unparsable_timestamps_do_not_break_a_wait() -> None:
    svc = _service("svc-a-id", "etl_backend", replicas=1)
    svc["UpdatedAt"] = None
    tasks = [_task("t1", "svc-a-id", ts="soon"), _failed("f", "earlier")]
    body = await _call(_SwarmClient([svc], tasks), "stack_wait", stack_name="etl")
    assert body["converged"] is True


async def test_paused_crash_loop_is_reported_as_paused(clock: _Clock) -> None:
    """The verdict on the update does not wait for the task to calm down."""

    def at(t: float) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        return _backend(clock, -60, "paused"), [_task("up", "svc-a-id", ts=clock.at(t - 1))]

    body = await _call(_Timeline(clock, at), "service_wait", service_id="svc-a-id")
    assert body["reason"] == "update paused: update paused"
    assert clock.elapsed == 0


async def test_stack_wait_unknown_stack_is_not_success(clock: _Clock) -> None:
    body = await _call(_SwarmClient(), "stack_wait", stack_name="typo")
    assert body["converged"] is False and body["timed_out"] is False
    assert body["reason"] == "no services found"
    assert clock.elapsed == 0


# --- wait tools and cron services ------------------------------------------------------


async def test_stack_wait_is_not_blocked_by_an_old_cron_failure(clock: _Clock) -> None:
    cron = _cron_service("cron-id", "etl_scheduler")
    cron["UpdateStatus"]["State"] = "updating"  # its runs look like updates
    backend = _service("svc-a-id", "etl_backend", replicas=1)
    fake = _SwarmClient(
        [cron, backend],
        [
            _cron_task("r1", "cron-id", ts="2026-01-03T00:00:00Z", exit_code=1),
            _task("t1", "svc-a-id"),
        ],
    )
    body = await _call(fake, "stack_wait", stack_name="etl")
    assert body["converged"] is True and body["healthy"] is False
    assert body["reason"] == "healthy, except cron services whose last run failed: etl_scheduler"
    assert clock.elapsed == 0

    fake.tasks = fake.tasks[:1]
    body = await _call(fake, "stack_wait", stack_name="etl")
    assert body["converged"] is False and body["timed_out"] is True
    assert body["reason"] == "timed out: waiting for etl_backend (0/1 running)"


async def test_service_wait_on_a_cron_service_reports_its_last_run() -> None:
    fake = _SwarmClient(
        [_cron_service("cron-id", "etl_scheduler")],
        [_cron_task("r1", "cron-id", ts="2026-01-03T00:00:00Z", exit_code=1)],
    )
    body = await _call(fake, "service_wait", service_id="cron-id")
    assert body["converged"] is True and body["healthy"] is False
    assert body["reason"] == "last run failed: task: non-zero exit (1)"


async def test_wait_observes_a_cron_run_started_by_the_deploy(clock: _Clock) -> None:
    def at(t: float) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        cron = _cron_service("cron-id", "etl_scheduler")
        cron["UpdatedAt"] = clock.at(-0.5)
        old = _cron_task("r0", "cron-id", ts=clock.at(-600))
        run = _task("r1", "cron-id", ts=clock.at(12), state="preparing" if t < 12 else "running")
        if t >= 14:
            run = _cron_task("r1", "cron-id", ts=clock.at(14), exit_code=1)
        return cron, [old] if t < 1 else [old, run]

    body = await _call(_Timeline(clock, at), "stack_wait", stack_name="etl")
    assert body["converged"] is True
    assert body["reason"].endswith("last run failed: etl_scheduler")
    assert clock.elapsed >= 14


async def test_wait_does_not_sit_out_a_long_cron_run(clock: _Clock) -> None:
    run = _task("r1", "cron-id", ts=clock.at(-60))
    fake = _SwarmClient([_cron_service("cron-id", "etl_scheduler")], [run])
    body = await _call(fake, "stack_wait", stack_name="etl")
    assert (body["converged"], body["reason"]) == (True, "healthy")
    assert clock.elapsed == 0


# --- Compose health checks -------------------------------------------------------------


def _compose_container(status: str, state: str = "running") -> dict[str, Any]:
    return {
        "Id": "a" * 64,
        "Names": ["/blog-web-1"],
        "State": state,
        "Status": status,
        "Labels": {"com.docker.compose.project": "blog", "com.docker.compose.service": "web"},
    }


@pytest.mark.parametrize(
    ("status", "state", "health", "ok"),
    [
        ("Up 5 minutes", "running", None, True),
        ("Up 5 minutes (healthy)", "running", "healthy", True),
        ("Up 5 minutes (unhealthy)", "running", "unhealthy", False),
        ("Up 5 seconds (health: starting)", "running", "starting", False),
        ("Exited (0) 2 hours ago", "exited", None, True),
    ],
)
async def test_compose_container_health(
    status: str, state: str, health: str | None, ok: bool
) -> None:
    fake = _SwarmClient(not_swarm=True, containers=[_compose_container(status, state)])
    body = await _call(fake, "stack_wait", stack_name="blog")
    assert body["healthy"] is ok and body["converged"] is ok
    assert body["services"][0]["containers"][0].get("health") == health
    if not ok:
        assert body["reason"] == "timed out: waiting for web (0/1 containers ok)"


async def test_stack_wait_waits_for_a_starting_compose_health_check(clock: _Clock) -> None:
    class _Starting(_SwarmClient):
        async def get(self, path: str, **kwargs: Any) -> Any:
            status = "(healthy)" if clock.elapsed > 8 else "(health: starting)"
            self.containers = [_compose_container(f"Up 9 seconds {status}")]
            return await super().get(path, **kwargs)

    body = await _call(_Starting(not_swarm=True), "stack_wait", stack_name="blog")
    assert body["converged"] is True
    assert clock.elapsed > 8


# --- Portainer's own deployment state (asynchronous since 2.41) ---------------


def _portainer_stack(status: int, **extra: Any) -> dict[str, Any]:
    return {"Id": 5, "Name": "etl", "EndpointId": 1, "Status": status, **extra}


def _steady_stack() -> _SwarmClient:
    return _SwarmClient([_service("s1", "etl_web", replicas=1)], [_task("t1", "s1")])


async def test_stack_wait_does_not_judge_the_services_before_the_deployment_ends() -> None:
    fake = _steady_stack()
    fake.stacks = [_portainer_stack(3)]
    deploying = await _call(fake, "stack_wait", stack_name="etl")
    assert deploying["converged"] is False and deploying["timed_out"] is True
    assert "still deploying" in deploying["reason"]
    assert deploying["healthy"] is True  # the services from before the deployment

    fake.stacks = [_portainer_stack(1)]
    done = await _call(fake, "stack_wait", stack_name="etl")
    assert (done["converged"], done["reason"]) == (True, "healthy")
    assert "deployment" not in done


async def test_failed_deployment_is_reported_next_to_healthy_old_services() -> None:
    fake = _steady_stack()
    message = "network web not found, token=canary-value"
    fake.stacks = [
        {**_portainer_stack(1), "EndpointId": 2},  # the same name elsewhere
        _portainer_stack(4, DeploymentStatus=[{"Status": 4, "Message": message}]),
    ]
    waited = await _call(fake, "stack_wait", stack_name="etl")
    assert (waited["converged"], waited["timed_out"]) == (False, False)
    assert waited["reason"].startswith("deployment failed: network web not found")
    status = await _call(fake, "stack_status", stack_name="etl")
    assert status["deployment"] == "error"
    assert "canary-value" not in json.dumps([waited, status])


async def test_first_deployment_without_services_yet_is_waited_for() -> None:
    fake = _SwarmClient()
    fake.stacks = [_portainer_stack(3)]
    body = await _call(fake, "stack_wait", stack_name="etl")
    assert body["timed_out"] is True

    fake.stacks = [_portainer_stack(2)]
    body = await _call(fake, "stack_wait", stack_name="etl")
    assert (body["reason"], body["timed_out"]) == ("the stack is stopped", False)


@pytest.mark.parametrize("answer", [httpx.ConnectError("x"), ValueError("too large"), None, {}])
async def test_stack_status_survives_an_unknown_deployment_state(answer: Any) -> None:
    fake = _steady_stack()
    fake.stacks = answer
    body = await _call(fake, "stack_status", stack_name="etl")
    assert body["healthy"] is True and body["deployment"] == "unknown"


async def test_unreadable_deployment_status_does_not_pass_for_a_finished_one(
    clock: _Clock,
) -> None:
    """Seen as deploying once, a stack stays so until Portainer says otherwise."""

    class _Flaky(_SwarmClient):
        reads = 0

        async def get(self, path: str, **kwargs: Any) -> Any:
            if path == "/api/stacks":
                self.reads += 1
                if 2 <= self.reads <= 4:
                    raise httpx.ReadTimeout("")
                return [_portainer_stack(3 if self.reads < 6 else 1)]
            return await super().get(path, **kwargs)

    steady = _steady_stack()
    fake = _Flaky(steady.services, steady.tasks)
    body = await _call(fake, "stack_wait", stack_name="etl")
    assert (body["converged"], body["reason"], fake.reads) == (True, "healthy", 6)


async def test_permanently_unreadable_deployment_status_is_named(clock: _Clock) -> None:
    fake = _steady_stack()
    fake.stacks = httpx.ConnectError("x")
    body = await _call(fake, "stack_wait", stack_name="etl")
    assert body["converged"] is True and "could not be read" in body["reason"]
    assert clock.elapsed <= 3


def _etl_web(state: str, status: str) -> dict[str, Any]:
    labels = {"com.docker.compose.project": "etl", "com.docker.compose.service": "web"}
    return {
        "Id": "c1", "Names": ["/etl-web-1"], "State": state, "Status": status, "Labels": labels
    }


@pytest.mark.parametrize(
    ("statuses", "converged_at"),
    [
        (["Up Less than a second", "Up 3 seconds", "Up 6 seconds"], 6),
        (["Up 2 minutes"], 0),
        (["Up About a minute"], 0),
        (["Exited (0) 1 second ago"], 0),
        # A restart during the wait asks for the longer time.
        (["Up 4 seconds", "Restarting (1) 1 second ago", "Up 6 seconds", "Up 20 seconds",
          "Up 31 seconds"], 12),
        (["Up 4 seconds", "Up 1 second", "Up 6 seconds", "Up 31 seconds"], 9),
        (["Up 1 second", "Up 2 seconds", "Up Less than a second"], None),
    ],
)
async def test_compose_wait_needs_containers_that_stay_up(
    clock: _Clock, statuses: list[str], converged_at: int | None
) -> None:
    states = {"Up": "running", "Restarting": "restarting", "Exited": "exited"}

    class _Compose(_SwarmClient):
        async def get(self, path: str, **kwargs: Any) -> Any:
            if path.endswith("/containers/json"):
                status = statuses[min(int(clock.elapsed // 3), len(statuses) - 1)]
                return [_etl_web(states[status.split()[0]], status)]
            return await super().get(path, **kwargs)

    body = await _call(_Compose(not_swarm=True), "stack_wait", stack_name="etl")
    assert body["converged"] is (converged_at is not None)
    if converged_at is not None:
        assert clock.elapsed == converged_at


@pytest.mark.parametrize(
    ("constraints", "expected"),
    [
        ([], True),
        (["node.labels.GPU == true"], True),
        (["node.labels.gpu!=TRUE"], False),
        (["node.labels.missing==x"], False),
        (["node.labels.missing!=x"], True),
        (["node.role==worker", "node.hostname==N2"], True),
        (["node.role==manager"], False),
        (["engine.labels.disk==ssd"], True),
        (["node.platform.os==linux", "node.id!=other"], True),
        (["node.ip!=10.0.0.0/8", "nonsense"], True),  # not evaluated
    ],
)
def test_placement_constraints(constraints: list[str], expected: bool) -> None:
    node = {
        "ID": "n2",
        "Spec": {"Role": "worker", "Labels": {"gpu": "True"}},
        "Description": {
            "Hostname": "n2",
            "Engine": {"Labels": {"disk": "ssd"}},
            "Platform": {"OS": "linux", "Architecture": "x86_64"},
        },
    }
    assert swarm._may_run_on(node, constraints) is expected


async def test_node_excluded_after_a_failure_does_not_count_for_a_global_service() -> None:
    svc = _service("svc-a-id", "etl_agent", replicas=None)
    svc["Spec"]["TaskTemplate"]["Placement"] = {"Constraints": ["node.labels.zone==a"]}
    failed = _task("f", "svc-a-id", state="failed", desired="shutdown", node="node-2-id")
    fake = _SwarmClient([svc], [_task("t1", "svc-a-id"), failed])
    nodes: list[dict[str, Any]] = json.loads(json.dumps(_NODES))
    for node in nodes:
        node["Spec"]["Availability"] = "active"
    fake.nodes = nodes
    body = await _call(fake, "stack_wait", stack_name="etl")
    assert body["converged"] is True
    assert body["services"][0]["replicas_desired"] == 1

    # The same failure on a node the service should run on is an outage.
    svc["Spec"]["TaskTemplate"]["Placement"] = {}
    body = await _call(fake, "stack_status", stack_name="etl")
    assert body["healthy"] is False and body["services"][0]["replicas_desired"] == 2


@pytest.mark.parametrize("update_state", [None, "paused"])
@pytest.mark.parametrize(
    ("condition", "finished"), [("on-failure", True), ("none", True), ("any", False)]
)
async def test_one_shot_service_that_finished_is_healthy(
    condition: str, finished: bool, update_state: str | None
) -> None:
    """A migration step ends; Swarm may call its early exit a paused update."""
    svc = _service("svc-a-id", "etl_migrate", replicas=1, update_state=update_state)
    del svc["Endpoint"]
    svc["Spec"]["TaskTemplate"]["RestartPolicy"] = {"Condition": condition}
    task = _task("t1", "svc-a-id", state="complete", desired="shutdown")
    task["Spec"]["RestartPolicy"] = {"Condition": condition}
    body = await _call(_SwarmClient([svc], [task]), "stack_wait", stack_name="etl")
    assert body["converged"] is finished
    assert body["services"][0]["replicas_running"] == 0
    assert body["services"][0].get("replicas_finished", 0) == int(finished)
    if finished:  # nothing runs, so the answer must not be a plain "healthy"
        assert "exited with 0" in body["reason"] and "etl_migrate" in body["reason"]
        body = await _call(_SwarmClient([svc], [task]), "service_wait", service_id="svc-a-id")
        assert body["converged"] is True
        assert body["reason"].startswith("1 of 1 replicas exited with 0")

    task["Status"]["Err"] = "task: non-zero exit (1)"
    task["Status"]["State"] = "failed"
    body = await _call(_SwarmClient([svc], [task]), "stack_status", stack_name="etl")
    assert body["healthy"] is False


@pytest.mark.parametrize("ports_in", ["Endpoint", "EndpointSpec"])
async def test_server_that_exited_with_0_is_an_outage(ports_in: str) -> None:
    """The restart policy alone does not make a published service one-shot."""
    svc = _service("svc-a-id", "etl_web", replicas=1, update_state="paused")
    if ports_in == "EndpointSpec":
        svc["Spec"]["EndpointSpec"] = {"Ports": svc.pop("Endpoint")["Ports"]}
    svc["Spec"]["TaskTemplate"]["RestartPolicy"] = {"Condition": "on-failure"}
    task = _task("t1", "svc-a-id", state="complete", desired="shutdown")
    task["Spec"]["RestartPolicy"] = {"Condition": "on-failure"}
    body = await _call(_SwarmClient([svc], [task]), "service_wait", service_id="svc-a-id")
    assert body["converged"] is False and body["timed_out"] is False
    assert body["healthy"] is False and "replicas_finished" not in body


@pytest.mark.parametrize(
    ("wanted", "actual", "outdated"),
    [
        (["net-a"], None, False),  # Docker 29 copies the deprecated Spec.Networks
        (["net-a"], ["net-a"], False),
        (["net-b"], ["net-a"], True),
        (None, ["net-a"], True),
    ],
)
async def test_networks_only_the_service_lists_do_not_make_a_replica_outdated(
    wanted: list[str] | None, actual: list[str] | None, outdated: bool
) -> None:
    svc, task = _service("svc-a-id", "etl_app", replicas=1), _task("t1", "svc-a-id")
    for spec, networks in ((svc["Spec"]["TaskTemplate"], wanted), (task["Spec"], actual)):
        if networks:
            spec["Networks"] = [{"Target": n} for n in networks]
    summary = (await _call(_SwarmClient([svc], [task]), "services_list"))[0]
    assert summary.get("replicas_outdated", 0) == int(outdated)


async def test_fast_host_clock_does_not_hide_a_crash_loop(clock: _Clock) -> None:
    clock.skew = 40.0

    def at(t: float) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        cycle = int(t // 15)
        tasks = [_failed(f"f{i}", clock.at(i * 15 - 3)) for i in range(cycle - 4, cycle + 1)]
        up = t % 15 < 8
        start = clock.at(cycle * 15)
        tasks.append(_task("up", "svc-a-id", ts=start, state="running" if up else "failed"))
        return _backend(clock, -600, "completed"), tasks

    body = await _call(_Timeline(clock, at), "service_wait", service_id="svc-a-id")
    assert body["converged"] is False
