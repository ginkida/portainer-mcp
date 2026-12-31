"""Tool behaviour against the payload shapes real Docker daemons and agents send."""

from __future__ import annotations

import asyncio
import base64
import functools
import json
import time
from collections.abc import AsyncIterator, Callable
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest

import portainer_mcp.client as client_mod
from portainer_mcp.server import create_server
from portainer_mcp.tools import containers, images, stacks
from portainer_mcp.tools.logs import _MAX_LOG_CHARS, _capture_stream

_server = functools.cache(create_server)
_NODE_HEADER = "X-PortainerAgent-Target"

Reply = Any | Callable[[httpx.Request], httpx.Response]


class _Docker:
    """``{"METHOD /docker/path": json | Response | callable}`` behind the real client."""

    def __init__(self, replies: dict[str, Reply]) -> None:
        self.replies = replies
        self.requests: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path.removeprefix("/api/endpoints/1/docker")
        reply = self.replies[f"{request.method} {path}"]
        if callable(reply):
            reply = reply(request)
        return reply if isinstance(reply, httpx.Response) else httpx.Response(200, json=reply)


@pytest.fixture
def docker(monkeypatch: pytest.MonkeyPatch) -> Callable[[dict[str, Reply]], _Docker]:
    monkeypatch.setenv("PORTAINER_API_KEY", "test-api-key")

    def install(replies: dict[str, Reply]) -> _Docker:
        fake = _Docker(replies)
        client = client_mod.PortainerClient()
        client._http = httpx.AsyncClient(
            base_url="https://portainer.test", transport=httpx.MockTransport(fake.handle)
        )
        client_mod._client = client
        return fake

    return install


async def _call(tool: str, /, **arguments: Any) -> Any:
    server = _server(enable_laravel_tools=True)
    result: Any = await server.call_tool(f"portainer_{tool}", arguments)
    return json.loads(result[0].text)


Install = Callable[[dict[str, Reply]], _Docker]


# --- container state changes ------------------------------------------------------


@pytest.mark.parametrize(("action", "done"), [("start", "started"), ("stop", "stopped")])
async def test_container_already_in_state_is_not_an_error(
    docker: Install, action: str, done: str
) -> None:
    docker({f"POST /containers/app/{action}": httpx.Response(304)})
    body = await _call(f"container_{action}", container_id="app")
    assert body == {"status": f"already_{done}", "container_id": "app"}


async def test_container_stop_failure_still_reported(docker: Install) -> None:
    docker({"POST /containers/app/stop": httpx.Response(404, json={"message": "No such"})})
    body = await _call("container_stop", container_id="app")
    assert body["error"] == "Portainer API error (404)"


@pytest.mark.parametrize("action", ["start", "stop", "restart"])
async def test_container_state_change_outlives_the_ordinary_timeout(
    docker: Install, action: str
) -> None:
    fake = docker({f"POST /containers/app/{action}": httpx.Response(204)})
    await _call(f"container_{action}", container_id="app")
    assert fake.requests[0].extensions["timeout"]["read"] == 300.0


# --- node routing -----------------------------------------------------------------


async def test_node_argument_routes_every_single_container_call(docker: Install) -> None:
    ok = httpx.Response(204)
    fake = docker(
        {
            "GET /containers/app/json": {},
            "POST /containers/app/start": ok,
            "POST /containers/app/stop": ok,
            "POST /containers/app/restart": ok,
            "DELETE /containers/app": ok,
            "GET /containers/app/logs": lambda _: httpx.Response(200, content=b""),
            "GET /containers/app/stats": {},
            "POST /containers/app/exec": {"Id": "e1"},
            "POST /exec/e1/start": lambda _: httpx.Response(200, content=b""),
            "GET /exec/e1/json": {"ExitCode": 0},
        }
    )
    calls: list[tuple[str, dict[str, Any]]] = [
        ("inspect", {}),
        ("start", {}),
        ("stop", {}),
        ("restart", {}),
        ("remove", {}),
        ("logs", {}),
        ("logs_grep", {"pattern": "x"}),
        ("logs_grep", {"pattern": "x", "since": "1h"}),
        ("stats", {}),
        ("exec", {"command": "id"}),
    ]
    for tool, extra in calls:
        body = await _call(f"container_{tool}", container_id="app", node="worker-2", **extra)
        assert "error" not in body, tool
    assert len(fake.requests) == 12
    assert {r.headers.get(_NODE_HEADER) for r in fake.requests} == {"worker-2"}


async def test_node_is_optional_and_validated(docker: Install) -> None:
    fake = docker({"GET /containers/app/json": {}})
    await _call("container_inspect", container_id="app")
    assert _NODE_HEADER not in fake.requests[0].headers
    body = await _call("container_inspect", container_id="app", node="a\r\nX-Evil: 1")
    assert body["error"] == "Validation error"
    assert len(fake.requests) == 1


async def test_containers_list_reports_the_agent_node(docker: Install) -> None:
    docker(
        {
            "GET /containers/json": [
                {"Id": "a" * 64, "Portainer": {"Agent": {"NodeName": "worker-2"}}},
                {"Id": "b" * 64},
            ]
        }
    )
    assert [c["node"] for c in await _call("containers_list")] == ["worker-2", None]


# --- container stats --------------------------------------------------------------


@pytest.mark.parametrize("ops", [("Read", "Write"), ("read", "write")])
@pytest.mark.parametrize("cache_key", ["total_inactive_file", "inactive_file"])
async def test_stats_on_both_cgroup_versions(
    docker: Install, ops: tuple[str, str], cache_key: str
) -> None:
    mb = 1_048_576
    docker(
        {
            "GET /containers/app/stats": {
                "memory_stats": {
                    "usage": 300 * mb,
                    "limit": 1000 * mb,
                    "stats": {cache_key: 200 * mb},
                },
                "blkio_stats": {
                    "io_service_bytes_recursive": [
                        {"op": ops[0], "value": 5 * mb},
                        {"op": ops[1], "value": 7 * mb},
                    ]
                },
                "networks": None,
            }
        }
    )
    body = await _call("container_stats", container_id="app")
    assert (body["block_read_mb"], body["block_write_mb"]) == (5.0, 7.0)
    assert (body["memory_usage_mb"], body["memory_percent"]) == (100.0, 10.0)


# --- log tails keep the newest lines ----------------------------------------------


@pytest.mark.parametrize(
    ("tool", "arg", "path"),
    [
        ("container_logs", "container_id", "/containers/app/logs"),
        ("service_logs", "service_id", "/services/app/logs"),
    ],
)
async def test_truncated_tail_keeps_the_newest_whole_lines(
    docker: Install, tool: str, arg: str, path: str
) -> None:
    log = "".join(f"{i:05d} {'x' * 200}\n" for i in range(1000))
    docker({f"GET {path}": httpx.Response(200, content=log.encode())})
    body = await _call(tool, **{arg: "app"}, tail=1000)
    lines = body["logs"].splitlines()
    assert body["truncated"] is True
    assert body["total_chars"] == len(log)
    assert lines[-1].startswith("00999 ")
    assert all(len(line) == 206 for line in lines)
    assert len(body["logs"]) <= _MAX_LOG_CHARS


def test_newest_chars_edges(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(containers, "_MAX_LOG_CHARS", 4)
    assert containers._newest_chars("abcd") == "abcd"
    assert containers._newest_chars("ab\nabc\n") == "abc\n"  # the cut fell on a line start
    assert containers._newest_chars("abcdefgh") == "efgh"  # one oversized line
    assert containers._newest_chars("abcdefg\n") == "efg\n"


# --- which containers belong to a stack -------------------------------------------


def _compose(cid: str, project: str, service: str) -> dict[str, Any]:
    return {
        "Id": cid * 64,
        "Names": [f"/{project}-{service}-1"],
        "Labels": {
            "com.docker.compose.project": project,
            "com.docker.compose.service": service,
        },
    }


def _swarm(cid: str, stack: str, service: str) -> dict[str, Any]:
    return {
        "Id": cid * 64,
        "Names": [f"/{stack}_{service}.1.{'t' * 25}"],
        "Labels": {
            "com.docker.stack.namespace": stack,
            "com.docker.swarm.service.name": f"{stack}_{service}",
        },
        "Portainer": {"Agent": {"NodeName": "worker-2"}},
    }


async def test_stack_errors_tail_uses_labels_not_name_prefixes(docker: Install) -> None:
    log = httpx.Response(200, content=b"ERROR boom\n")
    fake = docker(
        {
            "GET /containers/json": [
                _compose("a", "blog", "web"),
                _swarm("b", "blog", "api"),
                _swarm("c", "blog_admin", "web"),  # its name starts with /blog_ too
            ],
            f"GET /containers/{'a' * 64}/logs": log,
            f"GET /containers/{'b' * 64}/logs": log,
        }
    )
    body = await _call("stack_logs_errors", stack_name="blog")
    assert set(body["containers"]) == {"blog-web-1", "blog_api.1"}
    assert body["total_errors"] == 2
    assert [r.headers.get(_NODE_HEADER) for r in fake.requests] == [None, None, "worker-2"]


@pytest.mark.parametrize("make", [_compose, _swarm])
async def test_tinker_finds_the_backend_by_labels(
    docker: Install, make: Callable[[str, str, str], dict[str, Any]]
) -> None:
    fake = docker(
        {
            "GET /containers/json": [
                make("c", "blog_backend", "worker"),
                make("b", "blog", "backend_worker"),
                make("a", "blog", "backend"),
            ],
            f"POST /containers/{'a' * 12}/exec": {"Id": "e1"},
            "POST /exec/e1/start": httpx.Response(200, content=b"42\n"),
            "GET /exec/e1/json": {"ExitCode": 0},
        }
    )
    body = await _call("laravel_tinker", stack_name="blog", code="6 * 7")
    assert body["container_id"] == "a" * 12
    assert body["output"] == "42\n"
    node = "worker-2" if make is _swarm else None
    assert {r.headers.get(_NODE_HEADER) for r in fake.requests[1:]} == {node}


async def test_laravel_errors_tail_reports_a_failed_exec_as_a_failure(docker: Install) -> None:
    docker(
        {
            "GET /containers/json": [_compose("a", "blog", "web"), _compose("b", "blog", "api")],
            f"POST /containers/{'a' * 64}/exec": httpx.Response(500, json={"message": "no sh"}),
            f"POST /containers/{'b' * 64}/exec": {"Id": "e1"},
            "POST /exec/e1/start": httpx.Response(200, content=b"production.ERROR: x\n"),
            "GET /exec/e1/json": {"ExitCode": 0},
        }
    )
    body = await _call("laravel_errors", stack_name="blog")
    assert body["containers_failed"] == ["blog-web-1"]
    assert body["containers_scanned"] == 1
    assert body["containers"]["blog-api-1"]["errors"] == ["production.ERROR: x"]


# --- lists and sizes --------------------------------------------------------------


async def test_networks_list_does_not_claim_a_container_count(docker: Install) -> None:
    # Docker's list omits attachments; reporting 0 made every network look unused.
    docker({"GET /networks": [{"Id": "n" * 64, "Name": "web", "Attachable": True}]})
    body = await _call("networks_list")
    assert "containers" not in body[0]
    assert body[0]["attachable"] is True


async def test_disk_usage_with_unknown_sizes(docker: Install) -> None:
    mb = 1_048_576
    docker(
        {
            "GET /system/df": {
                "Images": [{"Size": 10 * mb, "Containers": 0}, {"Size": 5 * mb, "Containers": 1}],
                "Volumes": [
                    {"UsageData": None},
                    {"UsageData": {"Size": -1, "RefCount": -1}},
                    {"UsageData": {"Size": 3 * mb}},
                ],
                "Containers": [{"SizeRw": None}],
            }
        }
    )
    body = await _call("docker_disk_usage")
    assert body["volumes"] == {"count": 3, "total_mb": 3.0}
    assert body["images"] == {"count": 2, "total_mb": 15.0, "reclaimable_mb": 10.0}


# --- validation -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("container_inspect", {"container_id": "app\n"}),
        ("service_inspect", {"service_id": "app\n"}),
        ("network_inspect", {"network_id": "web\n"}),
        ("volume_inspect", {"volume_name": "data\n"}),
        ("image_inspect", {"image_id": "nginx\n"}),
        ("stack_status", {"stack_name": "blog\n"}),
        ("stack_deploy", {"name": "blog\n", "compose_content": "services: {}"}),
        ("containers_list", {"name_filter": "app\n"}),
    ],
)
async def test_trailing_newline_is_rejected_before_any_request(
    docker: Install, tool: str, arguments: dict[str, Any]
) -> None:
    fake = docker({})
    assert (await _call(tool, **arguments))["error"] == "Validation error"
    assert fake.requests == []


# --- exec: bounded, and the output always survives --------------------------------


class _Endless(httpx.AsyncByteStream):
    def __init__(self, chunk: bytes, delay: float = 0.0) -> None:
        self.chunk = chunk
        self.delay = delay
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        while True:
            yield self.chunk
            await asyncio.sleep(self.delay)

    async def aclose(self) -> None:
        self.closed = True


class _Broken(httpx.AsyncByteStream):
    def __init__(self, *chunks: bytes) -> None:
        self.chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self.chunks:
            yield chunk
        raise httpx.ReadError("connection reset")


def _exec_replies(start: Reply, state: Reply) -> dict[str, Reply]:
    return {
        "POST /containers/app/exec": {"Id": "e1"},
        "POST /exec/e1/start": start,
        "GET /exec/e1/json": state,
    }


def _frame(payload: bytes, stream: int = 1) -> bytes:
    return bytes([stream, 0, 0, 0]) + len(payload).to_bytes(4, "big") + payload


async def test_exec_that_never_ends_returns_what_it_printed(
    docker: Install, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PORTAINER_LONG_TIMEOUT", "1")
    stream = _Endless(_frame(b"tick\n"), delay=0.02)
    docker(_exec_replies(httpx.Response(200, stream=stream), {"Running": True, "ExitCode": None}))
    body = await _call("container_exec", container_id="app", command="ping db")
    assert body["output"].startswith("tick\n")
    assert body["truncation_reason"] == "time_limit"
    assert body["exit_code"] == -1 and body["running"] is True
    assert "may still be running" in body["note"]
    assert stream.closed


async def test_exec_output_is_bounded_in_bytes(
    docker: Install, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        containers, "_capture_stream", functools.partial(_capture_stream, max_bytes=100_000)
    )
    stream = _Endless(b"y\n" * 4096)
    docker(_exec_replies(httpx.Response(200, stream=stream), {"Running": True}))
    body = await _call("container_exec", container_id="app", command="yes")
    assert body["truncation_reason"] == "bytes_limit"
    assert len(body["output"]) == 100_000


async def test_exec_stream_broken_midway_keeps_the_output(docker: Install) -> None:
    start = httpx.Response(200, stream=_Broken(_frame(b"migrated 12 rows\n")))
    docker(_exec_replies(start, {"ExitCode": 0}))
    body = await _call("container_exec", container_id="app", command="migrate")
    assert body["output"] == "migrated 12 rows\n"
    assert body["truncation_reason"] == "stream_error"
    assert "connection reset" in body["stream_error"]


@pytest.mark.parametrize(
    "state",
    [
        httpx.Response(500, json={"message": "boom"}),
        httpx.Response(200, content=b"<html>"),
        httpx.Response(200, content=b""),
        {"ExitCode": None},
    ],
)
async def test_exec_output_survives_a_failed_exit_code_lookup(
    docker: Install, state: Reply
) -> None:
    docker(_exec_replies(httpx.Response(200, content=b"migrated\n"), state))
    body = await _call("container_exec", container_id="app", command="migrate")
    assert body == {"exit_code": -1, "output": "migrated\n"}


# --- tail logs --------------------------------------------------------------------


async def test_tail_logs_from_a_stream_left_open(
    docker: Install, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(containers, "_STREAM_IDLE_SECONDS", 0.05)

    async def stalled() -> AsyncIterator[bytes]:
        yield b"last words\n"
        await asyncio.Event().wait()

    docker({"GET /containers/app/logs": httpx.Response(200, content=stalled())})
    body = await _call("container_logs", container_id="app")
    assert body["logs"] == "last words\n"
    assert (body["truncated"], body["truncation_reason"]) == (True, "idle_timeout")


async def test_tail_logs_separate_dockers_own_error(docker: Install) -> None:
    raw = _frame(b"a\n") + _frame(b"Error grabbing logs: node down\n", 3) + _frame(b"later\n")
    docker({"GET /containers/app/logs": httpx.Response(200, content=raw)})
    body = await _call("container_logs", container_id="app")
    assert body["logs"] == "a\nlater\n"
    assert body["stream_error"] == "Error grabbing logs: node down"
    assert body["truncation_reason"] == "stream_error"


@pytest.mark.parametrize(("lines", "limited"), [(100, True), (99, False)])
async def test_since_with_a_full_tail_is_flagged(
    docker: Install, lines: int, limited: bool
) -> None:
    docker({"GET /containers/app/logs": lambda _: httpx.Response(200, content=b"x\n" * lines)})
    body = await _call("container_logs", container_id="app", since="2h")
    assert body.get("tail_limited", False) is limited
    assert "tail_limited" not in await _call("container_logs", container_id="app")


# --- stack error scan -------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "RuntimeException: boom",
        "java.lang.NullPointerException: x",
        "TypeError: Cannot read properties of undefined (reading 'id')",
        "psycopg2.OperationalError: could not connect",
        "java.lang.OutOfMemoryError: Java heap space",
        "[UnhandledPromiseRejection: x]",
        "app\\Exceptions\\PaymentException",
        '"GET /x HTTP/1.1" 502 ',
    ],
)
def test_error_lines_found(line: str) -> None:
    assert containers._ERROR_LINE_RE.search(line)


@pytest.mark.parametrize(
    "line",
    [
        "last_error=null",
        "ExceptionHandler registered",
        "onerror handler set",
        '"GET /errors HTTP/1.1" 200 ',
        "display_errors=Off",
        "no exceptions",
    ],
)
def test_ordinary_lines_not_reported_as_errors(line: str) -> None:
    assert not containers._ERROR_LINE_RE.search(line)


@pytest.mark.parametrize("text", ["A" * 100_000, "A." * 50_000, "Error" * 20_000 + "x"])
def test_error_scan_is_linear(text: str) -> None:
    started = time.process_time()
    containers._ERROR_LINE_RE.search(text)
    assert time.process_time() - started < 2.0


async def test_two_tasks_of_one_slot_do_not_overwrite_each_other(docker: Install) -> None:
    old, new = _swarm("a", "blog", "web"), _swarm("b", "blog", "web")
    new["Names"] = [f"/blog_web.1.{'u' * 25}"]
    docker(
        {
            "GET /containers/json": [old, new],
            f"GET /containers/{'a' * 64}/logs": httpx.Response(200, content=b"ERROR old task\n"),
            f"GET /containers/{'b' * 64}/logs": httpx.Response(200, content=b"fine\n"),
        }
    )
    body = await _call("stack_logs_errors", stack_name="blog")
    assert body["containers_scanned"] == 2
    assert body["containers"][f"blog_web.1 ({'a' * 12})"]["errors"] == ["ERROR old task"]


@pytest.mark.parametrize("window", [{}, {"since": "2h"}])
async def test_services_without_a_running_container_are_named(
    docker: Install, window: dict[str, str]
) -> None:
    def state(c: dict[str, Any], state: str, status: str, created: int) -> dict[str, Any]:
        return {**c, "State": state, "Status": status, "Created": created}

    fake = docker(
        {
            "GET /containers/json": [
                state(_swarm("a", "blog", "web"), "running", "Up", 9),
                state(_swarm("b", "blog", "web"), "exited", "Exited (1)", 5),  # history
                state(_swarm("c", "blog", "api"), "exited", "Exited (1) 1 hour ago", 3),
                state(_swarm("d", "blog", "api"), "exited", "Exited (137) 2 seconds ago", 8),
                state(_swarm("e", "shop", "api"), "exited", "Exited (1)", 8),
            ],
            f"GET /containers/{'a' * 64}/logs": lambda _: httpx.Response(200, content=b""),
        }
    )
    body = await _call("stack_logs_errors", stack_name="blog", **window)
    assert body["services_not_running"] == {
        "blog_api": {
            "container_id": "d" * 12,
            "state": "exited",
            "status": "Exited (137) 2 seconds ago",
        }
    }
    assert fake.requests[0].url.params["all"] == "true"
    assert len(fake.requests) == 2  # only the running container is read


@pytest.mark.parametrize("noisy_first", [True, False])
async def test_noisy_service_cannot_hide_the_only_error_of_another(
    docker: Install, noisy_first: bool
) -> None:
    def stamp(second: int) -> str:
        at = datetime.now(timezone.utc) - timedelta(seconds=1000 - second)
        return at.strftime("%Y-%m-%dT%H:%M:%S.%f000Z")

    noise = "".join(f'{stamp(i)} "GET /{i}" 404 \n' for i in range(300)).encode()
    listed = [_compose("a", "blog", "nginx"), _compose("b", "blog", "backend")]
    docker(
        {
            "GET /containers/json": listed if noisy_first else listed[::-1],
            f"GET /containers/{'a' * 64}/logs": httpx.Response(200, content=noise),
            f"GET /containers/{'b' * 64}/logs": httpx.Response(
                200, content=f"{stamp(5)} production.CRITICAL: database gone\n".encode()
            ),
        }
    )
    body = await _call("stack_logs_errors", stack_name="blog", since="2h", max_matches=10)
    nginx, backend = body["services"]["nginx"], body["services"]["backend"]
    assert backend["errors"] == ["production.CRITICAL: database gone"]
    assert backend["truncated"] is False
    # The newest nine, in time order.
    assert nginx["errors"] == [f'"GET /{i}" 404 ' for i in range(291, 300)]
    assert (nginx["errors_found"], nginx["truncation_reason"]) == (300, "matches_limit")
    assert (body["total_errors"], body["truncation_reason"]) == (301, "matches_limit")


def test_line_budget_is_shared_in_characters_too() -> None:
    big, small = containers._NewestLines(1000), containers._NewestLines(1000)
    for i in range(50):
        big.add(i, str(i), "x" * 9_000)
    small.add(0, "0", "ERROR")
    shares = containers._share_lines([big, small], 1000)
    assert [line.text for line in shares[1]] == ["ERROR"]
    assert sum(len(line.text) + 1 for share in shares for line in share) <= _MAX_LOG_CHARS
    assert shares[0][-1].ns == 49


# --- stacks: deployment outcome ---------------------------------------------------

_CANARY = "canary-value"


class _Portainer:
    """A stack whose Status follows a script, one step per GET."""

    def __init__(self, *states: dict[str, Any] | Exception, before: int = 1) -> None:
        self.before = before
        self.states = list(states)
        self.polls = 0
        self.sent: list[str] = []
        self.timeouts: list[float | None] = []

    def _stack(self, state: dict[str, Any]) -> dict[str, Any]:
        return {"Id": 5, "Name": "blog", "EndpointId": 1, "Env": [], **state}

    async def get(self, path: str, **kwargs: Any) -> Any:
        if path.endswith("/file"):
            return {"StackFileContent": "services: {}"}
        if path.endswith("/docker/swarm"):
            return {"ID": "swarm-1"}
        if not self.sent:
            return self._stack({"Status": self.before})
        self.polls += 1
        state = self.states[min(self.polls, len(self.states) - 1)]
        if isinstance(state, Exception):
            raise state
        return self._stack(state)

    async def _send(self, path: str, **kwargs: Any) -> Any:
        self.sent.append(path)
        self.timeouts.append(kwargs.get("timeout"))
        first = self.states[0]
        assert isinstance(first, dict)
        return self._stack(first)

    put = post = delete = _send


_DEPLOYING = {"Status": 3}
_FAILED = {
    "Status": 4,
    "DeploymentStatus": [
        {"Status": 3, "Message": ""},
        {"Status": 4, "Message": f"pull access denied, token={_CANARY}"},
    ],
}


def _use(fake: Any) -> None:
    client_mod._client = fake


@pytest.fixture
def _no_poll_delay(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stacks, "_DEPLOY_POLL_SECONDS", 0.0)


@pytest.mark.usefixtures("_no_poll_delay")
@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("stack_update", {"stack_id": 5}),
        ("stack_deploy", {"name": "blog", "compose_content": "services: {}"}),
    ],
)
async def test_queued_deployment_is_followed_to_its_outcome(
    tool: str, arguments: dict[str, Any]
) -> None:
    fake = _Portainer(_DEPLOYING, httpx.ReadTimeout(""), _DEPLOYING, {"Status": 1})
    _use(fake)
    body = await _call(tool, **arguments)
    assert "error" not in body
    assert body.get("stack", body)["status_name"] == "active"
    assert fake.polls == 3

    _use(_Portainer(_DEPLOYING, _FAILED))
    body = await _call(tool, **arguments)
    assert body["error"] == "Stack deployment failed"
    assert "pull access denied" in body["details"] and _CANARY not in body["details"]


@pytest.mark.usefixtures("_no_poll_delay")
async def test_synchronous_portainer_is_not_polled() -> None:
    fake = _Portainer({"Status": 1})
    _use(fake)
    assert (await _call("stack_update", stack_id=5))["status"] == "updated"
    assert fake.polls == 0


async def test_deployment_still_running_at_the_deadline_is_not_called_updated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PORTAINER_LONG_TIMEOUT", "0.05")
    monkeypatch.setattr(stacks, "_DEPLOY_POLL_SECONDS", 0.01)
    _use(_Portainer(_DEPLOYING))
    body = await _call("stack_update", stack_id=5)
    assert body["status"] == "deploying"


async def test_update_of_a_stopped_stack_says_it_started_it() -> None:
    _use(_Portainer({"Status": 1}, before=2))
    assert "started" in (await _call("stack_update", stack_id=5))["warning"]
    _use(_Portainer({"Status": 1}))
    assert "warning" not in await _call("stack_update", stack_id=5)


async def test_stack_delete_waits_for_containers_to_stop() -> None:
    fake = _Portainer({"Status": 1})
    _use(fake)
    await _call("stack_delete", stack_id=5)
    assert fake.timeouts == [300.0]


async def test_stack_linked_to_a_hidden_git_source_is_still_git_backed(docker: Install) -> None:
    stack = {"Id": 5, "Name": "blog", "EndpointId": 1, "GitConfig": None, "WorkflowID": 3}
    fake = docker({"GET /api/stacks/5": stack})
    body = await _call("stack_update", stack_id=5)
    assert "git-backed" in body["details"]
    assert len(fake.requests) == 1


async def test_stack_inspect_says_when_the_compose_file_is_unreadable(docker: Install) -> None:
    docker(
        {
            "GET /api/stacks/5": {"Id": 5, **_FAILED},
            "GET /api/stacks/5/file": httpx.Response(500, json={"message": "no such file"}),
        }
    )
    body = await _call("stack_inspect", stack_id=5)
    assert body["ComposeFileContent"] is None
    assert "500" in body["compose_file_error"] and "no such file" in body["compose_file_error"]
    assert body["status_name"] == "error"
    assert _CANARY not in json.dumps(body)


_GIT_STACK: dict[str, Any] = {
    "GitConfig": {
        "URL": f"https://deploy:{_CANARY}@git.example/app.git",
        "ReferenceName": "refs/heads/main",
        "Authentication": {"Username": "deploy", "Password": "git-password-canary"},
    },
    "AutoUpdate": {"Webhook": "webhook-canary", "Interval": "5m"},
    # A future field repeating the same URL must get the same mask.
    "Sources": [{"Origin": f"https://deploy:{_CANARY}@git.example/app.git"}],
}


async def test_stack_inspect_masks_a_token_in_a_url_query(docker: Install) -> None:
    stack = {"GitConfig": {"URL": f"https://git-secrets:8443?token={_CANARY}"}}
    docker({"GET /api/stacks/5": stack, "GET /api/stacks/5/file": {}})
    body = await _call("stack_inspect", stack_id=5)
    assert _CANARY not in json.dumps(body)
    assert body["GitConfig"]["URL"].startswith("https://git-secrets:8443?")


@pytest.mark.parametrize("read_only", [False, True])
async def test_stack_inspect_git_credentials(docker: Install, read_only: bool) -> None:
    docker({"GET /api/stacks/5": _GIT_STACK, "GET /api/stacks/5/file": {}})
    server = _server(enable_laravel_tools=False, read_only=read_only)
    result: Any = await server.call_tool("portainer_stack_inspect", {"stack_id": 5})
    assert "canary" not in result[0].text
    body = json.loads(result[0].text)
    assert body["env_redacted"] is True
    assert body["GitConfig"] == {
        "URL": "https://[REDACTED]@git.example/app.git",
        "ReferenceName": "refs/heads/main",
        "Authentication": {"Username": "deploy"},
    }
    assert body["AutoUpdate"] == {"Webhook": "[REDACTED]", "Interval": "5m"}
    assert body["Sources"] == [{"Origin": "https://[REDACTED]@git.example/app.git"}]

    result = await server.call_tool("portainer_stack_inspect", {"stack_id": 5, "reveal_env": True})
    body = json.loads(result[0].text)
    assert body["env_redacted"] is False
    assert body["GitConfig"]["URL"] == _GIT_STACK["GitConfig"]["URL"]
    assert body["AutoUpdate"] == _GIT_STACK["AutoUpdate"]
    assert body["Sources"] == _GIT_STACK["Sources"]
    assert "Password" not in body["GitConfig"]["Authentication"]
    assert "git-password-canary" not in result[0].text


@pytest.mark.parametrize(
    "url",
    [
        "https://git.example/app.git",
        "ssh://git@git.example/app.git",
        "https://git-secrets:8443/team/code.git",
        "ssh://git@git-secrets:2222/team/code.git",
    ],
)
async def test_stack_inspect_keeps_public_git_settings(docker: Install, url: str) -> None:
    stack = {"GitConfig": {"URL": url, "Authentication": None}, "AutoUpdate": {"Webhook": ""}}
    docker({"GET /api/stacks/5": stack, "GET /api/stacks/5/file": {}})
    body = await _call("stack_inspect", stack_id=5)
    assert body["GitConfig"] == stack["GitConfig"]
    assert body["AutoUpdate"] == stack["AutoUpdate"]


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("stack_deploy", {"name": "blog", "compose_content": "services: {}"}),
        ("stack_update", {"stack_id": 5}),
        ("stack_start", {"stack_id": 5}),
        ("stack_stop", {"stack_id": 5}),
    ],
)
async def test_returned_stacks_mask_git_credentials(tool: str, args: dict[str, Any]) -> None:
    _use(_Portainer(_GIT_STACK))
    body = await _call(tool, **args)
    assert "GitConfig" in body.get("stack", body)
    assert "canary" not in json.dumps(body)


@pytest.mark.parametrize(
    ("status", "message", "standalone"),
    [
        (503, "This node is not a swarm manager. Use docker swarm init", True),
        (404, "page not found", True),
        (503, "The swarm does not have a leader", False),
        (500, "agent failure", False),
    ],
)
async def test_only_a_clear_no_swarm_answer_deploys_standalone(
    docker: Install, status: int, message: str, standalone: bool
) -> None:
    fake = docker(
        {
            "GET /swarm": httpx.Response(status, json={"message": message}),
            "POST /api/stacks/create/standalone/string": {"Id": 9, "Status": 1},
        }
    )
    body = await _call("stack_deploy", name="blog", compose_content="services: {}")
    assert ("error" not in body) is standalone
    assert len(fake.requests) == (2 if standalone else 1)
    if standalone:
        assert body["deploy_type"] == "standalone"


# --- images -----------------------------------------------------------------------


async def test_pull_failure_after_a_long_progress_log(docker: Install) -> None:
    progress = b'{"status":"Downloading","id":"abc"}\n' * 200_000
    failure = b'{"errorDetail":{"message":"no space left"},"error":"no space left"}\n'
    docker(
        {
            "GET /api/endpoints/1/registries": [],
            "POST /images/create": httpx.Response(200, content=progress + failure),
        }
    )
    body = await _call("image_pull", image_name="big/app")
    assert body["error"] == "Image pull failed"
    assert "no space left" in body["details"]


def _registry(rid: int, url: str, project: str | None = None) -> dict[str, Any]:
    reg: dict[str, Any] = {"Id": rid, "URL": url, "Authentication": True, "Type": 3}
    if project is not None:
        reg |= {"Type": 4, "Gitlab": {"ProjectPath": project}}
    return reg


_GITLAB = [_registry(1, "gl.io", "A/x"), _registry(2, "gl.io", "a/y")]


@pytest.mark.parametrize(
    ("tool", "args", "current"),
    [
        ("image_pull", {"image_name": "other.io/app"}, ""),
        ("service_update", {"service_id": "api", "image": "other.io/app:v2"}, "reg.io:5000/app"),
        ("service_update", {"service_id": "api", "force_restart": True}, "other.io/app:v1"),
        ("service_update", {"service_id": "api", "replicas": 2}, "other.io/app:v1"),
    ],
)
async def test_explicit_registry_must_match_the_target_host(
    docker: Install, tool: str, args: dict[str, Any], current: str
) -> None:
    spec = {"TaskTemplate": {"ContainerSpec": {"Image": current}}, "Mode": {"Replicated": {}}}
    fake = docker(
        {
            "GET /services/api": {"Version": {"Index": 7}, "Spec": spec},
            "GET /api/endpoints/1/registries": [
                _registry(3, f"https://user:{_CANARY}@reg.io:5000/v2/"),
                _registry(4, "other.io"),
            ],
            "POST /images/create": {},
            "POST /services/api/update": {},
        }
    )
    body = await _call(tool, **args, registry_id=3)
    assert body["error"] == "Validation error"
    assert "reg.io:5000" in body["details"] and "other.io" in body["details"]
    assert _CANARY not in json.dumps(body)
    assert all(r.method == "GET" and "X-Registry-Auth" not in r.headers for r in fake.requests)


@pytest.mark.parametrize(
    ("image", "registry"),
    [
        ("nginx", {"Id": 3, "Type": 6, "URL": "docker.io"}),
        ("team/app", {"Id": 3, "Type": 6}),
        ("team/app", _registry(3, "https://index.docker.io/v1/")),
        ("nginx", _registry(3, "docker.io/library")),
        ("web.app", _registry(3, "docker.io/library/web.app")),
        ("reg.io:5000/team/app", _registry(3, "https://REG.io:5000/team/")),
        ("reg.io:443/team", _registry(3, "reg.io/team")),
    ],
)
async def test_explicit_registry_sends_verified_id(
    docker: Install, image: str, registry: dict[str, Any]
) -> None:
    fake = docker(
        {
            "GET /api/endpoints/7/registries": [registry],
            "POST /api/endpoints/7/docker/images/create": {},
        }
    )
    body = await _call("image_pull", image_name=image, registry_id=3, endpoint_id=7)
    assert body["registry_id"] == 3 and body["credentials"] == "portainer"
    lookup, pull = fake.requests
    assert lookup.url.path == "/api/endpoints/7/registries"
    assert pull.url.params["fromImage"] == image
    assert json.loads(base64.b64decode(pull.headers["X-Registry-Auth"])) == {"registryId": 3}


@pytest.mark.parametrize(
    "listing",
    [
        httpx.Response(403),
        {"unexpected": True},
        [_registry(4, "reg.io:5000")],
        [_registry(3, "reg.io:5000"), _registry(3, "other.io")],
        [_registry(3, "reg.io:5001")],
        [_registry(3, "reg.io:5000/tea")],
        [_registry(3, "https://[bad")],
    ],
)
async def test_pull_refuses_unverified_registry(docker: Install, listing: Any) -> None:
    fake = docker({"GET /api/endpoints/1/registries": listing, "POST /images/create": {}})
    body = await _call("image_pull", image_name="reg.io:5000/team/app", registry_id=3)
    assert body["error"] == "Validation error" and "registry_id" in body["details"]
    assert [r.method for r in fake.requests] == ["GET"]


@pytest.mark.parametrize(
    ("image", "registry", "args"),
    [
        ("reg.io:5000/team/app:latest", "reg.io:5000/team", {"force_restart": True}),
        ("nginx:1.27", "docker.io/library/nginx", {"replicas": 2}),
        ("reg.io/app:release..2", "reg.io", {"replicas": 2}),
        ("[2001:db8::1]:5000/team/app:v1", "[2001:db8::1]:5000", {"force_restart": True}),
    ],
)
async def test_service_rechecks_registry_for_pinned_image(
    docker: Install, image: str, registry: str, args: dict[str, Any]
) -> None:
    pinned = image + "@sha256:" + "a" * 64
    spec = {"TaskTemplate": {"ContainerSpec": {"Image": pinned}}, "Mode": {"Replicated": {}}}
    fake = docker(
        {
            "GET /services/api": {"Version": {"Index": 7}, "Spec": spec},
            "GET /api/endpoints/1/registries": [_registry(3, registry)],
            "POST /services/api/update": {},
        }
    )
    body = await _call("service_update", service_id="api", registry_id=3, **args)
    assert body["status"] == "updated" and body["credentials"] == "portainer"
    update = fake.requests[-1]
    assert json.loads(update.content)["TaskTemplate"]["ContainerSpec"]["Image"] == pinned
    assert json.loads(base64.b64decode(update.headers["X-Registry-Auth"])) == {"registryId": 3}
    fake.replies["GET /api/endpoints/1/registries"] = httpx.Response(403)
    body = await _call("service_update", service_id="api", registry_id=3, **args)
    assert body["error"] == "Validation error" and "registry_id" in body["details"]
    assert [r for r in fake.requests if r.method == "POST"] == [update]


async def test_service_without_image_cannot_assume_docker_hub(docker: Install) -> None:
    fake = docker(
        {
            "GET /services/api": {"Version": {"Index": 7}, "Spec": {}},
            "GET /api/endpoints/1/registries": [_registry(3, "docker.io")],
            "POST /services/api/update": {},
        }
    )
    body = await _call("service_update", service_id="api", force_restart=True, registry_id=3)
    assert body["error"] == "Validation error" and "image" in body["details"]
    assert all(r.method == "GET" for r in fake.requests)


@pytest.mark.parametrize("key", ["registryId", "RegistryID"])
async def test_raw_auth_cannot_select_stored_credentials(docker: Install, key: str) -> None:
    fake = docker({"POST /images/create": {}})
    auth = base64.b64encode(json.dumps({key: 3}).encode()).decode()
    body = await _call("image_pull", image_name="other.io/app", registry_auth=auth)
    assert body["error"] == "Validation error" and "registry_id" in body["details"]
    assert not fake.requests


@pytest.mark.parametrize("data", [b"not-json", b"[]"])
async def test_raw_auth_requires_a_json_object(docker: Install, data: bytes) -> None:
    fake = docker({"POST /images/create": {}})
    auth = base64.b64encode(data).decode()
    body = await _call("image_pull", image_name="reg.io/app", registry_auth=auth)
    assert body["error"] == "Validation error" and "registry_auth" in body["details"]
    assert not fake.requests


@pytest.mark.parametrize("urlsafe", [False, True])
async def test_raw_docker_auth_passes_through(docker: Install, urlsafe: bool) -> None:
    fake = docker({"POST /images/create": {}})
    auth = images.encode_registry_auth("user", "dummy???", "reg.io")
    if urlsafe:
        auth = base64.urlsafe_b64encode(base64.b64decode(auth)).decode().rstrip("=")
    body = await _call("image_pull", image_name="reg.io/app", registry_auth=auth)
    assert body["credentials"] == "explicit"
    assert [r.headers["X-Registry-Auth"] for r in fake.requests] == [auth]


@pytest.mark.parametrize(
    ("image", "registries", "expected"),
    [
        ("reg.io/group/b/app", [_registry(1, "reg.io/group/a")], None),
        ("reg.io/group/a/app:1", [_registry(1, "https://reg.io/group/a/")], 1),
        ("reg.io/group/ab", [_registry(1, "reg.io/group/a")], None),  # not a path boundary
        ("reg.io/a/app", [_registry(1, "reg.io"), _registry(2, "reg.io/a")], 2),
        ("reg.io/b/app", [_registry(1, "reg.io"), _registry(2, "reg.io/a")], 1),
        ("reg.io/app", [_registry(1, "https://reg.io/v2/")], 1),
        ("gl.io/a/x:1", _GITLAB, 1),
        ("gl.io/a/y/web@sha256:" + "0" * 64, _GITLAB, 2),
        ("gl.io/a/z", _GITLAB, None),
        ("gl.io/a/z", _GITLAB[:1], 1),  # its token may cover the whole group
    ],
)
async def test_registry_match_respects_paths(
    docker: Install, image: str, registries: list[dict[str, Any]], expected: int | None
) -> None:
    docker({"GET /api/endpoints/1/registries": registries})
    matched, label = await images.match_registry_id(client_mod.get_client(), 1, image)
    assert matched == expected
    assert (label == images.CRED_AUTO) is (expected is not None)


# --- found by the review of this very change --------------------------------------


@pytest.mark.parametrize("window", [{}, {"since": "2h"}])
async def test_catastrophic_pattern_neither_hangs_nor_blocks_the_server(
    docker: Install, monkeypatch: pytest.MonkeyPatch, window: dict[str, str]
) -> None:
    monkeypatch.setattr(containers, "_GREP_SCAN_TIMEOUT", 1.0)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f000Z ") if window else ""
    line = f"{stamp}request {'ab' * 20} done\n".encode()
    docker({"GET /containers/app/logs": httpx.Response(200, content=line)})
    gaps = [0.0]

    async def heartbeat() -> None:
        while True:
            before = time.monotonic()
            await asyncio.sleep(0.01)
            gaps.append(time.monotonic() - before)

    beat = asyncio.create_task(heartbeat())
    started = time.monotonic()
    body = await _call(
        "container_logs_grep", container_id="app", pattern=r"(\w+\\?)+Exception", **window
    )
    beat.cancel()
    # In the server's own process this pattern would block for minutes; the
    # margins are wide because a busy machine stalls the loop by itself.
    assert time.monotonic() - started < 30
    assert max(gaps) < 10
    if window:
        assert body["truncation_reason"] == "regex_timeout"
    else:
        assert "timed out" in body["details"]


async def test_regex_worker_answers_batches_and_is_gone_afterwards() -> None:
    async with containers._RegexSearch(r"ошибка|\d{3}$") as search:
        assert await search.indices(["ОШИБКА\n", "x", "a 500"], 10) == [0, 2]
        assert await search.indices([], 10) == []
        assert await search.indices(["x" * 20_000 + "500"], 10) == []  # past the line cap
        process = search._process
    assert process is not None and process.returncode is not None


async def test_failed_update_does_not_claim_the_new_compose_file_was_saved() -> None:
    _use(_Portainer(_FAILED))
    body = await _call("stack_update", stack_id=5, compose_content="services: {web: {}}")
    assert "pull access denied" in body["details"]
    assert "pass compose_content again" in body["details"] and "saved" not in body["details"]
    _use(_Portainer(_FAILED))
    assert "compose" not in (await _call("stack_update", stack_id=5))["details"]


@pytest.mark.parametrize("status", [404, 500])
async def test_pull_refused_up_front_names_the_credentials(docker: Install, status: int) -> None:
    docker(
        {
            "GET /api/endpoints/1/registries": [_registry(7, "reg.io")],
            "POST /images/create": httpx.Response(status, json={"message": "unauthorized"}),
        }
    )
    body = await _call("image_pull", image_name="reg.io/app")
    assert body["error"] == "Image pull failed"
    assert body["details"].startswith(f"HTTP {status}: unauthorized")
    assert "registry_id=7" in body["details"] and "registry_id=0" in body["details"]


@pytest.mark.parametrize(
    ("image", "urls", "expected"),
    [
        ("orga/app:1", ["docker.io/orga", "docker.io/orgb"], 1),
        ("docker.io/orgb/app", ["docker.io/orga", "docker.io/orgb"], 2),
        ("orgb/app", ["docker.io/orga"], None),
        ("nginx:1.27", ["docker.io/library"], 1),
        ("orga/app", ["https://index.docker.io/v1/"], 1),
        ("orga/app", ["docker.io", "docker.io/orga"], 2),
        ("orga/app", ["docker.io", "docker.io"], None),
    ],
)
async def test_docker_hub_registry_paths(
    docker: Install, image: str, urls: list[str], expected: int | None
) -> None:
    registries = [_registry(i, url) for i, url in enumerate(urls, 1)]
    docker({"GET /api/endpoints/1/registries": registries})
    matched, _ = await images.match_registry_id(client_mod.get_client(), 1, image)
    assert matched == expected


async def test_tail_limited_counts_records_not_newlines(docker: Install) -> None:
    raw = _frame(b"x" * 16_384) + _frame(b"end\n") * 99
    docker({"GET /containers/app/logs": httpx.Response(200, content=raw)})
    assert (await _call("container_logs", container_id="app", since="2h"))["tail_limited"] is True


async def test_one_node_view_of_a_swarm_does_not_claim_a_service_is_down(
    docker: Install,
) -> None:
    gone = {**_swarm("a", "blog", "web"), "State": "exited", "Status": "Exited (0) 3 days ago"}
    docker({"GET /containers/json": [gone]})  # listed through an agent: the whole cluster
    body = await _call("stack_logs_errors", stack_name="blog")
    assert "note" not in body["services_not_running"]["blog_web"]
    del gone["Portainer"]
    body = await _call("stack_logs_errors", stack_name="blog")
    assert "another one" in body["services_not_running"]["blog_web"]["note"]


def test_lines_are_redacted_only_when_returned() -> None:
    lines = containers._NewestLines(2)
    for i in range(5):
        lines.add(i, str(i), f"ERROR token={_CANARY} " + "x" * 11_000 * (i == 4))
    newest = lines.newest_first()
    assert [line.ns for line in newest] == [4, 3] and newest[0].clipped
    assert "(truncated)" in newest[0].text
    assert not any(_CANARY in line.text for line in newest)
