from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Callable, Coroutine

import httpx
import pytest

import portainer_mcp.client as client_mod
from portainer_mcp.client import _MAX_RESPONSE_BYTES, PortainerClient, close_client

Handler = Callable[[httpx.Request], httpx.Response]


def build_client(handler: Handler) -> PortainerClient:
    """A PortainerClient whose transport is driven by ``handler``."""
    client = PortainerClient()
    client._http = httpx.AsyncClient(
        base_url="https://portainer.test",
        transport=httpx.MockTransport(handler),
        # Keep the production cookie policy (a plain Cookies copy would drop it).
        cookies=client._http.cookies.jar,
    )
    return client


def _auth_ok(
    request: httpx.Request, *, jwt: str = "JWT", csrf: str = "C1"
) -> httpx.Response | None:
    """Standard happy-path responses for the two auth bootstrap calls."""
    if request.url.path == "/api/auth":
        return httpx.Response(200, json={"jwt": jwt})
    if request.url.path == "/api/status":
        return httpx.Response(200, json={"Version": "2.x"}, headers={"X-CSRF-Token": csrf})
    return None


async def test_initial_auth_and_csrf_harvest() -> None:
    calls = {"auth": 0, "status": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            calls["auth"] += 1
            return httpx.Response(200, json={"jwt": "JWT1"})
        if request.url.path == "/api/status":
            calls["status"] += 1
            return httpx.Response(200, json={"Version": "2.x"}, headers={"X-CSRF-Token": "C1"})
        return httpx.Response(200, json={"ok": True})

    client = build_client(handler)
    try:
        data = await client.get("/api/endpoints")
    finally:
        await client.close()

    assert data == {"ok": True}
    assert calls == {"auth": 1, "status": 1}
    assert client._auth_version == 1
    assert client._csrf_token == "C1"


async def test_get_omits_referer_and_csrf_but_post_includes_them() -> None:
    seen: list[tuple[str, str | None, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bootstrap = _auth_ok(request)
        if bootstrap is not None:
            return bootstrap
        seen.append(
            (
                request.method,
                request.headers.get("referer"),
                request.headers.get("x-csrf-token"),
            )
        )
        return httpx.Response(200, json={})

    client = build_client(handler)
    try:
        await client.get("/api/read")
        await client.post("/api/write")
    finally:
        await client.close()

    get_method, get_referer, get_csrf = seen[0]
    post_method, post_referer, post_csrf = seen[1]
    assert get_method == "GET" and get_referer is None and get_csrf is None
    assert post_method == "POST"
    assert post_referer == "https://portainer.test"
    assert post_csrf == "C1"


async def test_401_triggers_reauth_and_retry() -> None:
    calls = {"auth": 0, "data": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            calls["auth"] += 1
            return httpx.Response(200, json={"jwt": f"JWT{calls['auth']}"})
        if request.url.path == "/api/status":
            return httpx.Response(200, json={}, headers={"X-CSRF-Token": "C1"})
        calls["data"] += 1
        if calls["data"] == 1:
            return httpx.Response(401, text="unauthorized")
        return httpx.Response(200, json={"ok": True})

    client = build_client(handler)
    try:
        data = await client.get("/api/endpoints")
    finally:
        await client.close()

    assert data == {"ok": True}
    assert calls["auth"] == 2  # initial + re-auth on 401
    assert client._auth_version == 2


async def test_session_cookie_is_never_replayed() -> None:
    """Portainer enforces CSRF only on requests carrying its session cookie.

    Regression: httpx kept ``portainer_api_key`` from ``POST /api/auth``, so a
    re-auth after a 401 went out with the cookie and no Referer and Portainer
    2.39 answered ``403 Forbidden - referer not supplied``. The fake mirrors
    that rule: an unsafe request with the cookie but without Referer is 403.
    """
    calls = {"auth": 0, "data": 0}
    cookies_seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        cookies_seen.append(request.headers.get("cookie"))
        if (
            request.method in {"POST", "PUT", "DELETE", "PATCH"}
            and request.headers.get("cookie")
            and not request.headers.get("referer")
        ):
            return httpx.Response(403, text="Forbidden - referer not supplied")
        if request.url.path == "/api/auth":
            calls["auth"] += 1
            return httpx.Response(
                200,
                json={"jwt": f"JWT{calls['auth']}"},
                headers={"Set-Cookie": "portainer_api_key=SESSION; Path=/; HttpOnly"},
            )
        if request.url.path == "/api/status":
            return httpx.Response(200, json={}, headers={"X-CSRF-Token": "C1"})
        calls["data"] += 1
        if calls["data"] == 1:
            return httpx.Response(401, text="unauthorized")
        return httpx.Response(200, json={"ok": True})

    client = build_client(handler)
    try:
        data = await client.get("/api/endpoints")
    finally:
        await client.close()

    assert data == {"ok": True}
    assert calls["auth"] == 2  # the re-auth POST went through
    assert cookies_seen and all(c is None for c in cookies_seen)
    assert not client._http.cookies


async def test_403_csrf_refresh_and_token_reharvest() -> None:
    calls = {"auth": 0, "data": 0, "csrf": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            calls["auth"] += 1
            return httpx.Response(200, json={"jwt": f"JWT{calls['auth']}"})
        if request.url.path == "/api/status":
            calls["csrf"] += 1
            return httpx.Response(200, json={}, headers={"X-CSRF-Token": f"C{calls['csrf']}"})
        calls["data"] += 1
        if calls["data"] == 1:
            return httpx.Response(403, text="invalid CSRF token")
        return httpx.Response(200, json={"ok": True}, headers={"X-CSRF-Token": "CRESP"})

    client = build_client(handler)
    try:
        data = await client.post("/api/stacks/1/start")
    finally:
        await client.close()

    assert data == {"ok": True}
    assert calls["auth"] == 2  # initial + refresh on 403 CSRF
    # New token harvested from the successful retry response (the 403 path now
    # captures it, matching the 401 path).
    assert client._csrf_token == "CRESP"


async def test_failed_status_during_auth_does_not_commit_state() -> None:
    """If GET /api/status fails, the half-set JWT must NOT be committed.

    Committing it would wedge the client: a bumped _auth_version with a bad JWT
    makes _refresh_auth a no-op forever.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            return httpx.Response(200, json={"jwt": "JWT1"})
        if request.url.path == "/api/status":
            return httpx.Response(500, text="boom")
        return httpx.Response(200, json={"ok": True})

    client = build_client(handler)
    try:
        with pytest.raises(httpx.HTTPStatusError):
            await client.get("/api/endpoints")
        assert client._jwt is None
        assert client._csrf_token is None
        assert client._auth_version == 0
    finally:
        await client.close()


async def test_concurrent_first_calls_authenticate_once() -> None:
    calls = {"auth": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            calls["auth"] += 1
            return httpx.Response(200, json={"jwt": "JWT1"})
        if request.url.path == "/api/status":
            return httpx.Response(200, json={}, headers={"X-CSRF-Token": "C1"})
        return httpx.Response(200, json={"ok": True})

    client = build_client(handler)
    try:
        await asyncio.gather(*[client.get("/api/read") for _ in range(10)])
    finally:
        await client.close()

    # The double-checked _auth_lock must collapse the stampede to one auth.
    assert calls["auth"] == 1


async def test_no_content_returns_none_on_post_and_delete() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        bootstrap = _auth_ok(request)
        if bootstrap is not None:
            return bootstrap
        return httpx.Response(204)

    client = build_client(handler)
    try:
        assert await client.post("/api/x") is None
        assert await client.delete("/api/x") is None
    finally:
        await client.close()


def test_enforce_response_size_rejects_oversized() -> None:
    too_big = httpx.Response(200, headers={"content-length": str(_MAX_RESPONSE_BYTES + 1)})
    with pytest.raises(ValueError):
        PortainerClient._enforce_response_size(too_big)
    # Within limit / missing header must not raise.
    PortainerClient._enforce_response_size(httpx.Response(200, headers={"content-length": "100"}))
    PortainerClient._enforce_response_size(httpx.Response(200))


def test_enforce_response_size_checks_buffered_content(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Chunked responses carry no content-length; the actual body size must
    still be enforced once buffered."""
    monkeypatch.setattr(client_mod, "_MAX_RESPONSE_BYTES", 10)
    with pytest.raises(ValueError):
        PortainerClient._enforce_response_size(httpx.Response(200, content=b"x" * 11))
    PortainerClient._enforce_response_size(httpx.Response(200, content=b"x" * 10))


async def test_401_then_403_csrf_does_not_chain_retries() -> None:
    """A 403-CSRF on the 401-retry response must NOT trigger a second re-auth
    and a third send — one retry per request(), whatever the cause."""
    calls = {"auth": 0, "data": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            calls["auth"] += 1
            return httpx.Response(200, json={"jwt": f"JWT{calls['auth']}"})
        if request.url.path == "/api/status":
            return httpx.Response(200, json={}, headers={"X-CSRF-Token": "C1"})
        calls["data"] += 1
        if calls["data"] == 1:
            return httpx.Response(401, text="unauthorized")
        return httpx.Response(403, text="invalid CSRF token")

    client = build_client(handler)
    try:
        with pytest.raises(httpx.HTTPStatusError) as excinfo:
            await client.post("/api/stacks/1/start")
    finally:
        await client.close()

    assert excinfo.value.response.status_code == 403
    assert calls["auth"] == 2  # initial + the single 401 re-auth
    assert calls["data"] == 2  # original + one retry, no third send


async def test_non_csrf_403_raises_without_reauth() -> None:
    calls = {"auth": 0, "data": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            calls["auth"] += 1
            return httpx.Response(200, json={"jwt": "JWT1"})
        if request.url.path == "/api/status":
            return httpx.Response(200, json={}, headers={"X-CSRF-Token": "C1"})
        calls["data"] += 1
        return httpx.Response(403, text="access denied")

    client = build_client(handler)
    try:
        with pytest.raises(httpx.HTTPStatusError):
            await client.get("/api/endpoints")
    finally:
        await client.close()

    assert calls["auth"] == 1  # RBAC 403 is not an auth problem
    assert calls["data"] == 1


async def test_empty_200_body_returns_none_on_all_verbs() -> None:
    """Some Portainer/Docker endpoints return 200 with an empty body (e.g.
    network connect); that must not surface as a JSON decode error."""

    def handler(request: httpx.Request) -> httpx.Response:
        bootstrap = _auth_ok(request)
        if bootstrap is not None:
            return bootstrap
        return httpx.Response(200, content=b"")

    client = build_client(handler)
    try:
        assert await client.get("/api/x") is None
        assert await client.post("/api/x") is None
        assert await client.put("/api/x") is None
        assert await client.delete("/api/x") is None
    finally:
        await client.close()


async def test_jwt_ttl_proactive_refresh() -> None:
    """A stale JWT must be refreshed proactively, without waiting for a 401."""
    calls = {"auth": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            calls["auth"] += 1
            return httpx.Response(200, json={"jwt": f"JWT{calls['auth']}"})
        if request.url.path == "/api/status":
            return httpx.Response(200, json={}, headers={"X-CSRF-Token": "C1"})
        return httpx.Response(200, json={"ok": True})

    client = build_client(handler)
    try:
        await client.get("/api/read")
        assert calls["auth"] == 1
        # Age the token past the TTL; the next call must re-auth proactively.
        client._jwt_obtained_at = time.monotonic() - client._jwt_ttl - 1
        await client.get("/api/read")
    finally:
        await client.close()

    assert calls["auth"] == 2
    assert client._auth_version == 2


async def test_csrf_token_captured_from_ordinary_response() -> None:
    """_capture_csrf must latch a token off any successful response, not just
    the 401/403 retry paths."""

    def handler(request: httpx.Request) -> httpx.Response:
        bootstrap = _auth_ok(request)
        if bootstrap is not None:
            return bootstrap
        return httpx.Response(200, json={}, headers={"X-CSRF-Token": "CNEW"})

    client = build_client(handler)
    try:
        await client.get("/api/read")
    finally:
        await client.close()

    assert client._csrf_token == "CNEW"


async def test_close_client_closes_and_resets_singleton() -> None:
    closed = {"flag": False}

    class _Stub:
        async def close(self) -> None:
            closed["flag"] = True

    client_mod._client = _Stub()  # type: ignore[assignment]
    await close_client()
    assert closed["flag"] is True
    assert client_mod._client is None
    # No-op when there is nothing to close.
    await close_client()


# --- API-key mode -------------------------------------------------------------------


def _api_key_client(handler: Handler, monkeypatch: pytest.MonkeyPatch) -> PortainerClient:
    monkeypatch.setenv("PORTAINER_API_KEY", "ptr_key_1")
    import portainer_mcp.config as config_mod

    config_mod._config = None
    return build_client(handler)


async def test_api_key_mode_sends_only_x_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """With an API key there is no /api/auth login, no Bearer token and no
    Referer/CSRF header — Portainer skips the CSRF check for API-key requests
    and rejects a request carrying both an API key and a Bearer token."""
    seen: list[tuple[str, str, dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, dict(request.headers)))
        return httpx.Response(200, json={"ok": True}, headers={"X-CSRF-Token": "C-IGNORED"})

    client = _api_key_client(handler, monkeypatch)
    try:
        assert await client.get("/api/stacks") == {"ok": True}
        assert await client.post("/api/stacks/1/start") == {"ok": True}
    finally:
        await client.close()

    assert [(m, p) for m, p, _ in seen] == [("GET", "/api/stacks"), ("POST", "/api/stacks/1/start")]
    for _, _, headers in seen:
        assert headers["x-api-key"] == "ptr_key_1"
        assert "authorization" not in headers
        assert "referer" not in headers
        assert "x-csrf-token" not in headers
    assert client._jwt is None
    assert client._auth_version == 0


async def test_api_key_mode_does_not_retry_401(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"data": 0, "auth": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth":
            calls["auth"] += 1
            return httpx.Response(200, json={"jwt": "never"})
        calls["data"] += 1
        return httpx.Response(401, text="invalid api key")

    client = _api_key_client(handler, monkeypatch)
    try:
        with pytest.raises(httpx.HTTPStatusError) as excinfo:
            await client.post("/api/stacks/1/start")
    finally:
        await client.close()

    assert excinfo.value.response.status_code == 401
    assert calls == {"data": 1, "auth": 0}  # a static key can't be refreshed


class _StreamBody(httpx.AsyncByteStream):
    def __init__(self, content: bytes) -> None:
        self.content = content
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield self.content

    async def aclose(self) -> None:
        self.closed = True


@pytest.mark.parametrize(
    ("api_key", "statuses", "auth_calls"),
    [
        (False, [403, 200], 2),
        (False, [401, 403], 2),
        (True, [401], 0),
        (True, [403], 0),
    ],
)
async def test_stream_auth_retry_limit_closes_rejected_bodies(
    monkeypatch: pytest.MonkeyPatch, api_key: bool, statuses: list[int], auth_calls: int,
) -> None:
    auths = 0
    auth_headers: list[str] = []
    # Reach the error-body cap before EOF so httpx's EOF cleanup cannot
    # hide a missing explicit close on a rejected stream.
    bodies = [
        _StreamBody(b"data" if status == 200 else b"invalid CSRF token " + b"x" * 9000)
        for status in statuses
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal auths
        assert all(body.closed for body in bodies[:len(auth_headers)])
        if request.url.path == "/api/auth":
            auths += 1
        bootstrap = _auth_ok(request, jwt=f"JWT{auths}")
        if bootstrap is not None:
            return bootstrap
        index = len(auth_headers)
        header = "X-API-Key" if api_key else "Authorization"
        auth_headers.append(request.headers[header])
        return httpx.Response(statuses[index], stream=bodies[index])

    client = _api_key_client(handler, monkeypatch) if api_key else build_client(handler)
    try:
        if statuses[-1] == 200:
            async with client.stream("GET", "/api/logs") as response:
                assert await response.aread() == b"data"
        else:
            with pytest.raises(httpx.HTTPStatusError) as excinfo:
                async with client.stream("GET", "/api/logs"):
                    pytest.fail("The rejected stream was yielded")
            assert excinfo.value.response.status_code == statuses[-1]
    finally:
        await client.close()

    assert auths == auth_calls
    assert auth_headers == (["ptr_key_1"] if api_key else ["Bearer JWT1", "Bearer JWT2"])
    assert all(body.closed for body in bodies)


@pytest.mark.parametrize("status", [200, 401])
async def test_stream_cancellation_waits_for_body_close(status: int) -> None:
    closing = asyncio.Event()
    release_close = asyncio.Event()

    class _BlockingClose(_StreamBody):
        async def aclose(self) -> None:
            closing.set()
            await release_close.wait()
            await super().aclose()

    body = _BlockingClose(b"data")
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        bootstrap = _auth_ok(request)
        if bootstrap is not None:
            return bootstrap
        attempts += 1
        assert attempts == 1
        return httpx.Response(status, stream=body)

    client = build_client(handler)

    async def consume() -> None:
        async with client.stream("GET", "/api/logs"):
            assert status == 200

    task = asyncio.create_task(consume())
    close_started = asyncio.create_task(closing.wait())
    try:
        await asyncio.wait((task, close_started), return_when=asyncio.FIRST_COMPLETED)
        assert closing.is_set() and not task.done()
        task.cancel()
        asyncio.get_running_loop().call_soon(release_close.set)
        with pytest.raises(asyncio.CancelledError):
            await task
        assert body.closed
    finally:
        release_close.set()
        close_started.cancel()
        await asyncio.gather(close_started, task, return_exceptions=True)
        await client.close()


async def test_non_json_200_body_raises_descriptive_error() -> None:
    """A proxy's HTML page must not become `None` -> 'Internal error'."""
    from portainer_mcp.errors import PortainerResponseError

    def handler(request: httpx.Request) -> httpx.Response:
        bootstrap = _auth_ok(request)
        if bootstrap is not None:
            return bootstrap
        return httpx.Response(
            200, content=b"<html><body>Sign in</body></html>", headers={"content-type": "text/html"}
        )

    client = build_client(handler)
    try:
        with pytest.raises(PortainerResponseError) as excinfo:
            await client.get("/api/stacks")
    finally:
        await client.close()
    msg = str(excinfo.value)
    assert "text/html" in msg and "/api/stacks" in msg and "Sign in" in msg


# --- login failures -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("login", "said"),
    [
        (httpx.Response(200, html="<html>sso</html>"), "non-JSON 200"),
        (httpx.Response(200, json={"access": "canary"}), "without a jwt"),
        (httpx.Response(200, json={"jwt": ""}), "without a jwt"),
        (httpx.Response(200, json=["canary"]), "without a jwt"),
        (httpx.Response(200), "without a jwt"),
    ],
)
async def test_unusable_login_body_is_reported_and_not_committed(
    login: httpx.Response, said: str
) -> None:
    from portainer_mcp.errors import PortainerResponseError

    client = build_client(lambda request: login)
    try:
        with pytest.raises(PortainerResponseError, match=said) as excinfo:
            await client.get("/api/endpoints")
    finally:
        await client.close()
    assert "canary" not in str(excinfo.value)
    assert client._jwt is None and client._auth_version == 0


def _async_client(
    handler: Callable[[httpx.Request], Coroutine[None, None, httpx.Response]],
) -> PortainerClient:
    client = PortainerClient()
    client._http = httpx.AsyncClient(
        base_url="https://portainer.test", transport=httpx.MockTransport(handler)
    )
    return client


@pytest.mark.parametrize("reject", [False, True], ids=["timeout", "rejected"])
async def test_waiting_calls_share_one_failed_login(reject: bool) -> None:
    logins = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal logins
        assert request.url.path == "/api/auth"
        logins += 1
        await asyncio.sleep(0)
        if reject:
            return httpx.Response(422, json={"message": "Invalid credentials"})
        raise httpx.ConnectTimeout("")

    client = _async_client(handler)
    expected = httpx.HTTPStatusError if reject else httpx.ConnectTimeout
    try:
        results = await asyncio.gather(
            *[client.get("/api/read") for _ in range(5)], return_exceptions=True
        )
        assert logins == 1
        errors = [r for r in results if isinstance(r, httpx.HTTPError)]
        assert [type(e) for e in errors] == [expected] * 5
        assert len({id(e) for e in errors}) == 5  # no traceback shared between callers
        assert all(e.request.url.path == "/api/auth" for e in errors)
        # A call made after the failure is a new attempt, not the old answer.
        with pytest.raises(expected):
            await client.get("/api/read")
        assert logins == 2
    finally:
        await client.close()


async def test_waiting_calls_share_one_failed_refresh() -> None:
    logins = reads = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal logins, reads
        if request.url.path == "/api/auth":
            logins += 1
            while logins == 2 and reads < 4:
                await asyncio.sleep(0)
            await asyncio.sleep(0.01)  # let every rejected call reach the lock
            if logins == 2:
                raise httpx.ConnectTimeout("")
        elif request.url.path == "/api/read":
            reads += 1
            return httpx.Response(401 if reads <= 4 else 200, json={})
        return _auth_ok(request) or httpx.Response(404)

    client = _async_client(handler)
    try:
        await client._ensure_auth()
        results = await asyncio.gather(
            *[client.get("/api/read") for _ in range(4)], return_exceptions=True
        )
        assert [type(r) for r in results] == [httpx.ConnectTimeout] * 4
        assert logins == 2
        assert await client.get("/api/read") == {}  # the old JWT is still in place
    finally:
        await client.close()


async def test_cancelled_login_does_not_fail_the_waiting_calls() -> None:
    logins = 0
    started = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal logins
        if request.url.path == "/api/auth":
            logins += 1
            if logins == 1:
                started.set()
                await asyncio.Event().wait()
        return _auth_ok(request) or httpx.Response(200, json={"ok": True})

    client = _async_client(handler)
    try:
        first = asyncio.create_task(client.get("/api/read"))
        await started.wait()
        second = asyncio.create_task(client.get("/api/read"))
        await asyncio.sleep(0)
        first.cancel()
        assert await second == {"ok": True}
        assert logins == 2
    finally:
        await client.close()


async def test_stream_read_error_names_its_request() -> None:
    """Log and exec bodies are read off the transport, where httpx does not
    attach the request; without it a lost log read looks like a lost exec."""

    class _Broken(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            raise httpx.ReadError("gone")
            yield b""

    client = build_client(
        lambda request: _auth_ok(request) or httpx.Response(200, stream=_Broken())
    )
    try:
        with pytest.raises(httpx.ReadError) as excinfo:
            async with client.stream("POST", "/api/exec") as resp:
                assert isinstance(resp.stream, httpx.AsyncByteStream)
                async for _ in resp.stream:
                    pass
    finally:
        await client.close()
    assert excinfo.value.request.method == "POST"
    assert excinfo.value.request.url.path == "/api/exec"
