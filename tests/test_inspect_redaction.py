"""Inspect tools and listings mask credentials found in Docker's own objects."""

from __future__ import annotations

import functools
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

import portainer_mcp.client as client_mod
from portainer_mcp.errors import redact_docker_object
from portainer_mcp.server import create_server

_server = functools.cache(create_server)
_CANARY = "canary"
_MASK = "[REDACTED]"

Install = Callable[[dict[str, Any]], None]


@pytest.fixture
def docker(monkeypatch: pytest.MonkeyPatch) -> Install:
    """``{"METHOD /docker/path": json}`` behind the real client."""
    monkeypatch.setenv("PORTAINER_API_KEY", "test-api-key")

    def install(replies: dict[str, Any]) -> None:
        def handle(request: httpx.Request) -> httpx.Response:
            path = request.url.path.removeprefix("/api/endpoints/1/docker")
            return httpx.Response(200, json=replies[f"{request.method} {path}"])

        client = client_mod.PortainerClient()
        client._http = httpx.AsyncClient(
            base_url="https://portainer.test", transport=httpx.MockTransport(handle)
        )
        client_mod._client = client

    return install


async def _call(tool: str, /, **arguments: Any) -> Any:
    result: Any = await _server(enable_laravel_tools=False).call_tool(
        f"portainer_{tool}", arguments
    )
    return json.loads(result[0].text)


def _config(value: str) -> dict[str, Any]:
    return {
        "Env": [f"DB_PASSWORD={value}", "DB_HOST=db"],
        "Cmd": ["redis-server", "--requirepass", value, "--appendonly", "yes"],
        "Entrypoint": ["app", f"--api-key={value}", "-token", value, "--port", "80"],
        "Labels": {
            "traefik.http.routers.auth.rule": "Host(`auth.example.com`)",
            "com.example.db.password": value,
        },
    }


def _container(value: str) -> dict[str, Any]:
    return {
        "Id": "a" * 64,
        "Path": "redis-server",
        "Args": ["--requirepass", value, f"API_TOKEN={value}"],
        "State": {"Status": "running", "Health": {"Status": "healthy", "Log": [{"ExitCode": 0}]}},
        "HostConfig": {
            "Binds": ["/opt/app/secrets:/secrets:ro"],
            "LogConfig": {
                "Type": "splunk",
                "Config": {"splunk-token": value, "splunk-url": "https://splunk"},
            },
            "Mounts": [
                {
                    "VolumeOptions": {
                        "DriverConfig": {"Options": {"o": f"addr=nas,password={value}"}}
                    }
                }
            ],
        },
        "Config": {**_config(value), "Healthcheck": {"Test": ["CMD", "app", "--password", value]}},
    }


def _image(value: str) -> dict[str, Any]:
    return {"Id": "sha256:1", "RepoTags": ["app:latest"], "Config": _config(value)}


def _volume(value: str, continued: str = "") -> dict[str, Any]:
    return {
        "Name": "share",
        "Mountpoint": "/var/lib/docker/volumes/share/_data",
        "Labels": {"backup.token": value},
        "Options": {
            "type": "cifs",
            "device": "//nas/share",
            "o": f"addr=nas,username=app,password={value}{continued},vers=3.0,ro",
            "s3-secret-access-key": value,
        },
    }


def _network(value: str) -> dict[str, Any]:
    return {
        "Name": "web",
        "Options": {"com.example.password": value, "encrypted": ""},
        "Labels": {"api.key": value},
        "Containers": {"c1": {"Name": "app", "IPv4Address": "10.0.0.2/24"}},
    }


def _service(value: str) -> dict[str, Any]:
    spec = {
        "Name": "app",
        "Labels": {"deploy.token": value},
        "TaskTemplate": {
            "ContainerSpec": {
                "Env": [f"DB_PASSWORD={value}", "PLAIN"],
                "Args": ["--requirepass", value],
                "Command": ["app", f"--password={value}"],
                "Labels": {"x.secret": value},
            },
            "LogDriver": {"Name": "splunk", "Options": {"splunk-token": value}},
        },
    }
    return {"ID": "s1", "Spec": spec, "PreviousSpec": spec}


_INSPECT_CALLS = [
    ("container_inspect", {"container_id": "app"}, "GET /containers/app/json", _container),
    ("image_inspect", {"image_id": "app"}, "GET /images/app/json", _image),
    ("volume_inspect", {"volume_name": "share"}, "GET /volumes/share", _volume),
    ("network_inspect", {"network_id": "web"}, "GET /networks/web", _network),
    ("service_inspect", {"service_id": "app"}, "GET /services/app", _service),
]


@pytest.mark.parametrize(("tool", "arguments", "route", "build"), _INSPECT_CALLS)
async def test_inspect_masks_credentials_and_nothing_else(
    docker: Install,
    tool: str,
    arguments: dict[str, Any],
    route: str,
    build: Callable[[str], dict[str, Any]],
) -> None:
    docker({route: build(_CANARY)})
    masked = await _call(tool, **arguments)
    assert _CANARY not in json.dumps(masked)
    # Everything that is not a credential is returned as it was.
    assert masked == {**build(_MASK), "env_redacted": True}


@pytest.mark.parametrize(("tool", "arguments", "route", "build"), _INSPECT_CALLS)
async def test_inspect_reveals_credentials_on_request(
    docker: Install,
    tool: str,
    arguments: dict[str, Any],
    route: str,
    build: Callable[[str], dict[str, Any]],
) -> None:
    docker({route: build(_CANARY)})
    assert await _call(tool, reveal_env=True, **arguments) == build(_CANARY)


async def test_container_inspect_masks_url_credentials_in_env(docker: Install) -> None:
    docker({"GET /containers/app/json": {"Config": {"Env": [f"CACHE=redis://:{_CANARY}@db/0"]}}})
    body = await _call("container_inspect", container_id="app")
    assert body["Config"]["Env"] == [f"CACHE=redis://{_MASK}@db/0"]


async def test_container_inspect_masks_error_and_health_check_output(docker: Install) -> None:
    state = {
        "Error": f"exec failed: password={_CANARY}",
        "Health": {"Log": [{"Output": f"token={_CANARY} refused"}]},
    }
    docker({"GET /containers/app/json": {"State": state}})
    body = await _call("container_inspect", container_id="app")
    assert body["State"] == {
        "Error": f"exec failed: {_MASK}",
        "Health": {"Log": [{"Output": f"{_MASK} refused"}]},
    }


async def test_volume_password_with_an_escaped_comma_is_masked_whole(docker: Install) -> None:
    docker({"GET /volumes/share": _volume("start", continued=f",,{_CANARY}")})
    body = await _call("volume_inspect", volume_name="share")
    assert body["Options"]["o"] == f"addr=nas,username=app,password={_MASK},vers=3.0,ro"


async def test_labels_in_listings_are_masked(docker: Install) -> None:
    labels = {"backup.token": _CANARY, "tier": "db"}
    spec = {"Name": "x", "Labels": labels}
    docker(
        {
            "GET /volumes": {"Volumes": [{"Name": "x", "Labels": labels}]},
            "POST /volumes/create": {"Name": "x", "Labels": labels},
            "GET /nodes": [{"ID": "n1", "Spec": spec}],
            "GET /secrets": [{"ID": "s1", "Spec": spec}],
            "GET /configs": [{"ID": "c1", "Spec": spec}],
        }
    )
    masked = {"backup.token": _MASK, "tier": "db"}
    assert (await _call("volumes_list"))[0]["labels"] == masked
    assert (await _call("volume_create", name="x"))["Labels"] == masked
    for tool in ("nodes_list", "secrets_list", "configs_list"):
        assert (await _call(tool))[0]["labels"] == masked, tool


@pytest.mark.parametrize(
    ("prefix", "shown"),
    [
        ("", "registry.example.com:5000/group"),
        (f"robot:{_CANARY}@", "registry.example.com:5000/group"),
        (f"https://robot:{_CANARY}@", "https://registry.example.com:5000/group"),
    ],
)
async def test_registries_list_drops_credentials_from_the_url(
    docker: Install, prefix: str, shown: str
) -> None:
    url = f"{prefix}registry.example.com:5000/group"
    docker({"GET /api/registries": [{"Id": 1, "Name": "r", "URL": url}]})
    assert (await _call("registries_list"))[0]["url"] == shown


async def test_command_flags_are_masked_whole_and_with_dotted_names(docker: Install) -> None:
    command = [
        "exporter",
        f"--password=two {_CANARY}",
        f"--redis.password=x{_CANARY}",
        "--storage.s3.secret-key",
        _CANARY,
        "-web.auth-token",
        _CANARY,
        "--token-ttl",
        "30",
        "--password=${DB_PASSWORD}",
    ]
    docker({"GET /containers/app/json": {"Config": {"Cmd": command}}})
    body = await _call("container_inspect", container_id="app")
    assert body["Config"]["Cmd"] == [
        "exporter",
        f"--password={_MASK}",
        f"--redis.password={_MASK}",
        "--storage.s3.secret-key",
        _MASK,
        "-web.auth-token",
        _MASK,
        "--token-ttl",
        "30",
        "--password=${DB_PASSWORD}",
    ]


async def test_command_values_are_masked_in_every_position(docker: Install) -> None:
    command = [
        "env",
        f"DB_PASSWORD=two {_CANARY}",
        "traefik",
        "--providers.consulcatalog.endpoint.httpauth.password",
        _CANARY,
        "--encryption-key",
        _CANARY,
        f"--auth-key={_CANARY}",
    ]
    docker({"GET /containers/app/json": {"Config": {"Cmd": command}}})
    body = await _call("container_inspect", container_id="app")
    assert body["Config"]["Cmd"] == [
        "env",
        f"DB_PASSWORD={_MASK}",
        "traefik",
        "--providers.consulcatalog.endpoint.httpauth.password",
        _MASK,
        "--encryption-key",
        _MASK,
        f"--auth-key={_MASK}",
    ]


async def test_shell_script_stays_readable_after_an_assignment(docker: Install) -> None:
    command = ["/bin/sh", "-c", f"DB_PASSWORD={_CANARY} exec app --port 80"]
    docker({"GET /containers/app/json": {"Config": {"Cmd": command}}})
    body = await _call("container_inspect", container_id="app")
    assert body["Config"]["Cmd"] == ["/bin/sh", "-c", f"DB_{_MASK} exec app --port 80"]


async def test_flag_and_value_split_between_entrypoint_and_command(docker: Install) -> None:
    head, tail = ["redis-server", "--requirepass"], [_CANARY, "--port", "80"]
    docker(
        {
            "GET /images/app/json": {"Config": {"Entrypoint": head, "Cmd": tail}},
            "GET /services/app": {"Spec": {"ContainerSpec": {"Command": head, "Args": tail}}},
        }
    )
    config = (await _call("image_inspect", image_id="app"))["Config"]
    assert config == {"Entrypoint": head, "Cmd": [_MASK, "--port", "80"]}
    spec = (await _call("service_inspect", service_id="app"))["Spec"]["ContainerSpec"]
    assert spec == {"Command": head, "Args": [_MASK, "--port", "80"]}


async def test_image_inspect_masks_build_triggers(docker: Install) -> None:
    config = {"OnBuild": [f"ENV DB_PASSWORD={_CANARY}", "RUN make"]}
    docker({"GET /images/app/json": {"Config": config}})
    body = await _call("image_inspect", image_id="app")
    assert body["Config"]["OnBuild"] == [f"ENV DB_{_MASK}", "RUN make"]


async def test_dockers_own_labels_are_kept(docker: Install) -> None:
    labels = {"com.docker.compose.config-hash": "0f3a", "com.docker.compose.service": "auth"}
    docker({"GET /containers/app/json": {"Config": {"Labels": labels}}})
    body = await _call("container_inspect", container_id="app")
    assert body["Config"]["Labels"] == labels


@pytest.mark.parametrize("cron", [False, True])
async def test_task_errors_are_masked(docker: Install, cron: bool) -> None:
    error = f"failed to mount local volume: data: addr=nas,password={_CANARY}: permission denied"
    labels = {"swarm.cronjob.enable": "true"} if cron else {}
    task = {
        "ID": "t1",
        "ServiceID": "s1",
        "Slot": 1,
        "DesiredState": "shutdown",
        "Status": {"State": "rejected", "Err": error, "Timestamp": "2026-01-01T00:00:00Z"},
    }
    spec = {"Name": "app_web", "Labels": labels, "Mode": {"Replicated": {"Replicas": 1}}}
    docker(
        {
            "GET /api/stacks": [],
            "GET /services": [{"ID": "s1", "Spec": spec}],
            "GET /tasks": [task],
            "GET /nodes": [],
        }
    )
    listed = await _call("service_tasks", service_id="app_web")
    status = await _call("stack_status", stack_name="app")
    services = await _call("services_list")
    assert _CANARY not in json.dumps([listed, status, services])
    shown = listed["tasks"][0]["error"]
    assert shown.startswith("failed to mount local volume: data: addr=nas,")
    assert status["services"][0]["recent_task_errors"][0]["error"] == shown
    assert services[0].get("last_run_error") == (shown if cron else None)


@pytest.mark.parametrize(
    "dsn",
    [
        "exporter:hunter2@(db:3306)/",
        "app:hun@ter2@tcp(db:3306)/shop?parseTime=true",
        "app:hunter2@unix(/run/my.sock)/shop",
    ],
)
def test_go_mysql_dsn_is_masked(dsn: str) -> None:
    masked = redact_docker_object({"Env": [f"DATA_SOURCE_NAME={dsn}"]})["Env"][0]
    assert "ter2" not in masked
    assert masked.endswith(dsn.rpartition("@")[2])
    plain = {"Env": ["NOTE=at 10:30 mail me@home (later)"]}
    assert redact_docker_object(plain) == plain
