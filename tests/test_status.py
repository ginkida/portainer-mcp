from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from mcp.server.fastmcp import FastMCP

import portainer_mcp.client as client_mod
import portainer_mcp.config as config_mod
from portainer_mcp.client import PortainerClient
from portainer_mcp.errors import tool_error_handler
from portainer_mcp.tools import auth

Handler = Callable[[httpx.Request], httpx.Response]


async def _status(handler: Handler) -> dict[str, Any]:
    client = PortainerClient()
    client._http = httpx.AsyncClient(
        base_url="https://portainer.test", transport=httpx.MockTransport(handler)
    )
    client_mod._client = client
    mcp = FastMCP("t")
    auth.register(mcp)
    result: Any = await mcp.call_tool("portainer_status", {})
    await client.close()
    content = result[0] if isinstance(result, tuple) else result
    body: dict[str, Any] = json.loads(content[0].text)
    return body


@pytest.fixture
def api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PORTAINER_API_KEY", "ptr_dead")
    config_mod._config = None


async def test_rejected_api_key_is_not_reported_as_healthy(api_key: None) -> None:
    """/api/status is public: only an authenticated call can tell a dead key."""
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path == "/api/status":
            return httpx.Response(200, json={"Version": "2.39.8"})
        return httpx.Response(401, json={"message": "Invalid API key", "details": "token=canary"})

    body = await _status(handler)
    assert body["connected"] is True and body["version"] == "2.39.8"
    assert body["authenticated"] is False
    assert body["auth_error"] == "HTTP 401 from /api/endpoints: Invalid API key: [REDACTED]"
    assert paths == ["/api/status", "/api/endpoints"]  # no agent probe with a dead key


@pytest.mark.parametrize(
    ("listing", "expected"),
    [
        (httpx.Response(200, json=[]), True),
        (httpx.Response(200, json={"message": "?"}), None),
        (httpx.Response(200, html="<html>"), None),
        (httpx.Response(403, json={"message": "denied"}), None),
        (httpx.Response(500), None),
        (httpx.ReadTimeout(""), None),
    ],
)
async def test_authenticated_is_unknown_unless_the_listing_answers(
    api_key: None, listing: httpx.Response | Exception, expected: bool | None
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/endpoints":
            if isinstance(listing, Exception):
                raise listing
            return listing
        return httpx.Response(200, json={})

    body = await _status(handler)
    assert body["connected"] is True
    assert body["authenticated"] is expected
    assert "auth_error" not in body


@pytest.mark.parametrize("status", [401, 403, 422])
async def test_rejected_login_names_portainers_reason(status: int) -> None:
    body = await _status(lambda _: httpx.Response(status, json={"message": "Invalid credentials"}))
    assert body == {
        "connected": False,
        "authenticated": False,
        "url": "https://portainer.test",
        "error": f"HTTP {status} from /api/auth: Invalid credentials",
    }


async def test_login_outage_is_not_a_rejected_login() -> None:
    body = await _status(lambda _: httpx.Response(502))
    assert body["connected"] is False and body["authenticated"] is None
    assert body["error"] == "HTTP 502 from /api/auth"


async def test_silent_portainer_still_gives_a_reason(api_key: None) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("")

    body = await _status(handler)
    assert body["connected"] is False and body["authenticated"] is None
    assert "ReadTimeout" in body["error"] and "/api/status" in body["error"]


async def test_password_changed_since_the_last_login() -> None:
    """The cached JWT still answers /api/status; the listing's re-login fails."""
    logins = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal logins
        if request.url.path == "/api/status":
            return httpx.Response(200, json={})
        if request.url.path == "/api/auth":
            logins += 1
            if logins == 1:
                return httpx.Response(200, json={"jwt": "J"})
            return httpx.Response(422, json={"message": "Invalid credentials"})
        return httpx.Response(401)

    body = await _status(handler)
    assert body["connected"] is True and body["authenticated"] is False
    assert body["auth_error"] == "HTTP 422 from /api/auth: Invalid credentials"


@pytest.mark.parametrize(
    ("status", "method", "warned"),
    [(504, "POST", True), (502, "DELETE", True), (504, "GET", False), (500, "POST", False)],
)
async def test_gateway_timeout_on_a_mutation_does_not_read_as_not_done(
    status: int, method: str, warned: bool
) -> None:
    request = httpx.Request(method, "https://portainer.test/api/stacks/5")

    @tool_error_handler
    async def tool() -> str:
        raise httpx.HTTPStatusError(
            "x", request=request, response=httpx.Response(status, text="gateway", request=request)
        )

    body = json.loads(await tool())
    assert body["error"] == f"Portainer API error ({status})"
    assert body["details"].startswith("gateway")
    assert ("may still be running" in body["details"]) is warned
