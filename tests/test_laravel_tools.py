"""The exec-based Laravel tools: tinker, and laravel_errors without ``since``."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from test_log_windows import (
    _call,
    _container,
    _frame,
    _MockPortainer,
    _shell_file,
    _Stream,
    create_server,
)
from test_log_windows import (
    http as _http_fixture,
)

from portainer_mcp.config import get_config
from portainer_mcp.tools import laravel

http = _http_fixture

_ERROR = "production.ERROR: boom"
_NO_SH = 'OCI runtime exec failed: exec: "sh": executable file not found in $PATH\r\n'


def _list(http: _MockPortainer, *containers: dict[str, Any]) -> None:
    http.replies["/containers/json"] = httpx.Response(200, json=list(containers))


def _exec(
    http: _MockPortainer,
    cid: str,
    output: str = "",
    inspect: httpx.Response | Callable[[httpx.Request], httpx.Response] | None = None,
) -> None:
    http.replies[f"/containers/{cid}/exec"] = httpx.Response(201, json={"Id": f"exec-{cid}"})
    http.stream(f"/exec/exec-{cid}/start", *([_frame(output.encode())] if output else []))
    http.replies[f"/exec/exec-{cid}/json"] = inspect or httpx.Response(200, json={"ExitCode": 0})


async def _errors(**options: Any) -> dict[str, Any]:
    return await _call(
        create_server(enable_laravel_tools=True), "laravel_errors", stack_name="demo", **options
    )


async def _tinker(code: str = "1") -> dict[str, Any]:
    return await _call(
        create_server(enable_laravel_tools=True), "laravel_tinker", stack_name="demo", code=code
    )


def _swarm_task(cid: str, task: str) -> dict[str, Any]:
    return {
        "Id": cid,
        "Names": [f"/demo_backend.1.{task * 25}"],
        "Portainer": {"Agent": {"NodeName": "worker-2"}},
        "Labels": {
            "com.docker.stack.namespace": "demo",
            "com.docker.swarm.service.name": "demo_backend",
        },
    }


def _endless() -> Iterator[bytes]:
    while True:
        yield _frame(f"{_ERROR}\n".encode())


def _lookup_timeout(request: httpx.Request) -> httpx.Response:
    raise httpx.ReadTimeout("slow", request=request)


_LOST_EXIT_CODES = [
    pytest.param(httpx.Response(500, json={"message": "boom"}), id="http-500"),
    pytest.param(_lookup_timeout, id="timeout"),
    pytest.param(httpx.Response(200, html="<html>login</html>"), id="html"),
    pytest.param(httpx.Response(200, json={"ExitCode": None}), id="null"),
]


# --- laravel_errors without since: was the file read at all? ------------------------


@pytest.fixture
def laravel_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "laravel log" / "laravel.log"
    path.parent.mkdir()
    monkeypatch.setattr(laravel, "_LARAVEL_LOG_PATH", str(path))
    return path


async def test_errors_tail_reads_the_newest_matching_lines(
    http: _MockPortainer, laravel_log: Path
) -> None:
    # The NUL byte makes grep call the file binary and hide the lines without -a.
    laravel_log.write_bytes(
        b"[t] production.ERROR: old\n[t] production.INFO: \x00 fine\n"
        b"[t] production.CRITICAL: mid\n[t] productionXERROR: no\n[t] production.ERROR: new\n"
    )
    _list(http, _container("app", "backend"))
    _shell_file(http, "app", "UTC0")

    body = await _errors(tail=2)

    assert body["containers"]["demo-app-1"] == {
        "container_id": "app",
        "errors_found": 2,
        "errors": ["[t] production.CRITICAL: mid", "[t] production.ERROR: new"],
    }


async def test_errors_tail_without_matches_is_a_plain_zero(
    http: _MockPortainer, laravel_log: Path
) -> None:
    laravel_log.write_text("[t] production.INFO: fine\n")
    _list(http, _container("app", "backend"))
    _shell_file(http, "app", "UTC0")

    body = await _errors()

    assert "containers_failed" not in body
    assert body["containers"]["demo-app-1"] == {
        "container_id": "app",
        "errors_found": 0,
        "errors": [],
    }


@pytest.mark.parametrize("status", ["missing", "not_regular", "unreadable"])
async def test_errors_tail_says_when_there_was_no_file_to_read(
    http: _MockPortainer, laravel_log: Path, status: str
) -> None:
    if status == "not_regular":
        laravel_log.mkdir()
    elif status == "unreadable":
        laravel_log.write_text(_ERROR)
        laravel_log.chmod(0)
    _list(http, _container("app", "backend"))
    _shell_file(http, "app", "UTC0")

    body = await _errors()

    assert "containers_failed" not in body
    assert body["containers"]["demo-app-1"] == {
        "container_id": "app",
        "status": status,
        "errors_found": 0,
        "errors": [],
    }


async def test_errors_tail_failed_command_is_not_a_laravel_error(http: _MockPortainer) -> None:
    _list(http, _container("app", "backend"), _container("proxy", "proxy"))
    _exec(http, "app", f"{_ERROR}\n")
    _exec(http, "proxy", _NO_SH, httpx.Response(200, json={"ExitCode": 127}))

    body = await _errors()

    assert body["containers_scanned"] == 1
    assert body["containers_failed"] == ["demo-proxy-1"]
    reason = body["failure_reasons"]["demo-proxy-1"]
    assert reason.startswith("exit code 127: OCI runtime exec failed")
    assert body["containers"]["demo-app-1"]["errors"] == [_ERROR]


async def test_errors_tail_redacts_the_failure_reason(http: _MockPortainer) -> None:
    _list(http, _container("app", "backend"))
    _exec(http, "app", "sh: password=hunter2\n", httpx.Response(200, json={"ExitCode": 1}))
    body = await _errors()
    assert body["containers"] == {}
    assert "exit code 1" in body["failure_reasons"]["demo-app-1"]
    assert "hunter2" not in json.dumps(body)


@pytest.mark.parametrize("inspect", _LOST_EXIT_CODES)
async def test_errors_tail_unknown_exit_code_keeps_the_lines(
    http: _MockPortainer, inspect: Any
) -> None:
    _list(http, _container("app", "backend"))
    _exec(http, "app", f"{_ERROR}\n", inspect)
    body = await _errors()
    assert body["containers"]["demo-app-1"]["errors"] == [_ERROR]
    assert "containers_failed" not in body


@pytest.mark.parametrize("output", ["", _NO_SH], ids=["empty", "no-sh"])
async def test_errors_tail_unknown_exit_code_without_lines_is_not_a_zero(
    http: _MockPortainer, output: str
) -> None:
    _list(http, _container("app", "backend"))
    _exec(http, "app", output, httpx.Response(200, json={"ExitCode": None}))
    body = await _errors()
    assert body["containers_failed"] == ["demo-app-1"]
    assert body["failure_reasons"]["demo-app-1"].startswith("no exit code reported")


async def test_errors_tail_partial_output_is_marked(
    http: _MockPortainer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_config(), "long_timeout", 0.5)
    _list(http, _container("app", "backend"))
    _exec(http, "app", inspect=httpx.Response(200, json={"ExitCode": None, "Running": True}))
    stream = _Stream(_endless())
    http.replies["/exec/exec-app/start"] = httpx.Response(200, stream=stream)

    body = await _errors()

    assert body["truncated"] is True
    app = body["containers"]["demo-app-1"]
    assert app["truncation_reason"] == "time_limit"
    assert app["errors"][0] == _ERROR
    assert stream.closed


async def test_errors_tail_keeps_both_tasks_of_one_slot(http: _MockPortainer) -> None:
    _list(http, _swarm_task("old", "a"), _swarm_task("new", "b"))
    _exec(http, "old", f"{_ERROR}\n")
    _exec(http, "new")

    body = await _errors()

    assert body["containers_scanned"] == 2
    found = {c["container_id"]: c["errors"] for c in body["containers"].values()}
    assert found == {"old": [_ERROR], "new": []}


async def test_errors_tail_routes_every_exec_call_to_the_node(http: _MockPortainer) -> None:
    _list(http, _swarm_task("app", "a"))
    _exec(http, "app", f"{_ERROR}\n")

    body = await _errors()

    assert body["containers"]["demo_backend.1"]["errors"] == [_ERROR]
    routed = [
        (r.url.path.rsplit("/docker", 1)[1], r.headers.get("X-PortainerAgent-Target"))
        for r in http.requests[1:]
    ]
    assert routed == [
        ("/containers/app/exec", "worker-2"),
        ("/exec/exec-app/start", "worker-2"),
        ("/exec/exec-app/json", "worker-2"),
    ]


# --- laravel_tinker -----------------------------------------------------------------


@pytest.mark.parametrize("inspect", _LOST_EXIT_CODES)
async def test_tinker_keeps_the_output_when_the_exit_code_is_lost(
    http: _MockPortainer, inspect: Any
) -> None:
    _list(http, _container("app", "backend"))
    _exec(http, "app", "migrated 12 rows\n", inspect)
    assert await _tinker() == {
        "container": "demo-app-1",
        "container_id": "app",
        "exit_code": -1,
        "output": "migrated 12 rows\n",
    }


async def test_tinker_code_that_never_ends_returns_what_it_printed(
    http: _MockPortainer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_config(), "long_timeout", 0.05)
    _list(http, _container("app", "backend"))
    _exec(http, "app", inspect=httpx.Response(200, json={"ExitCode": None, "Running": True}))
    stream = _Stream(_endless())
    http.replies["/exec/exec-app/start"] = httpx.Response(200, stream=stream)

    body = await _tinker("while (true) { echo 1; }")

    assert body["output"].startswith(_ERROR)
    assert (body["exit_code"], body["running"], body["truncated"]) == (-1, True, True)
    assert body["truncation_reason"] == "time_limit"
    assert "may still be running" in body["note"]
    assert stream.closed
