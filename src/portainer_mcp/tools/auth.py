from __future__ import annotations

import json
import logging
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

from ..client import get_client
from ..config import get_config
from ..errors import (
    LOGIN_PATH,
    PortainerResponseError,
    http_error_detail,
    tool_error_handler,
    transport_error_detail,
)
from .hints import READ
from .system import swarm_flags

logger = logging.getLogger(__name__)

# Enrichment calls may fail in every way client.get can fail — transport,
# HTTP status, a proxy's HTML page (PortainerResponseError), the response-size
# guard (ValueError) — and none of them says anything about connectivity.
_ENRICHMENT_ERRORS = (httpx.HTTPError, PortainerResponseError, ValueError)
_ENDPOINT_DOWN = 2
_LOGIN_REJECTED = (401, 403, 422)
# The docker/info probe goes through the agent: an unreachable agent must
# not make the health check hang for the full request timeout.
_PROBE_TIMEOUT = 5.0


def _describe(exc: httpx.HTTPStatusError) -> str:
    detail = http_error_detail(exc)
    said = f"HTTP {exc.response.status_code} from {exc.request.url.path}"
    return f"{said}: {detail}" if detail else said


def _rejects_login(exc: httpx.HTTPStatusError) -> bool:
    return exc.request.url.path == LOGIN_PATH and exc.response.status_code in _LOGIN_REJECTED


def register(mcp: FastMCP) -> None:
    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_status() -> str:
        """Check Portainer connection and authentication status.

        Also reports how many endpoints Portainer knows and whether the
        default endpoint is a Swarm cluster — the first thing an agent needs
        to decide between the service-level and container-level tools.

        ``authenticated`` is false when Portainer rejected the credentials
        (``auth_error`` / ``error`` says why): every other tool will fail
        until they are fixed. null means it could not be checked.
        """
        client = get_client()
        config = get_config()
        # This is a health check: report connectivity as data rather than
        # throwing. Only expected network/HTTP failures are turned into
        # {"connected": false}; anything else (a real bug) still propagates to
        # @tool_error_handler. Both detail helpers redact, so a credential can
        # never leak into the response.
        try:
            status = await client.get("/api/status")
        except (httpx.TransportError, httpx.HTTPStatusError) as exc:
            rejected = False
            if isinstance(exc, httpx.HTTPStatusError):
                error, rejected = _describe(exc), _rejects_login(exc)
            else:
                error = transport_error_detail(exc)
            return json.dumps({
                "connected": False,
                "authenticated": False if rejected else None,
                "url": config.url,
                "error": error,
            }, indent=2, ensure_ascii=False)
        status = status or {}
        # Everything below is enrichment: a failure there must not turn a
        # reachable Portainer into "connected: false". Every key is present
        # on every path (null when unknown) so callers can branch safely.
        endpoints: Any = None
        authenticated: bool | None = None
        auth_error: str | None = None
        default: dict[str, Any] = {
            "id": config.default_endpoint,
            "found": None,  # true/false once the listing answered
            "name": None,
            "status": None,
            "swarm": None,
            "swarm_role": None,
        }
        probe_timeout = min(_PROBE_TIMEOUT, config.timeout)
        try:
            # excludeSnapshots: the listing is only used for count/name/status,
            # not the multi-KB snapshot each endpoint carries.
            endpoints = await client.get(
                "/api/endpoints", params={"excludeSnapshots": "true"}, timeout=probe_timeout
            )
        except _ENRICHMENT_ERRORS as exc:
            logger.debug("status: endpoint listing failed: %s", exc)
            # /api/status is public, so this is the first call to test an API
            # key. Only a 401 rejects it: a 403 is about permissions.
            if isinstance(exc, httpx.HTTPStatusError) and (
                exc.response.status_code == 401 or _rejects_login(exc)
            ):
                authenticated, auth_error = False, _describe(exc)
        if not isinstance(endpoints, list):
            endpoints = None  # a non-list 200 body is "unknown", not "zero endpoints"
        endpoint_list = [e for e in (endpoints or []) if isinstance(e, dict)]
        if endpoints is not None:
            authenticated = True
            # The most common setup error: PORTAINER_DEFAULT_ENDPOINT names an
            # endpoint that does not exist. Say so instead of leaving nulls.
            default["found"] = False
        for ep in endpoint_list:
            if ep.get("Id") == config.default_endpoint:
                default["found"] = True
                default["name"] = ep.get("Name")
                default["status"] = ep.get("Status")  # 1 = up, 2 = down
                break
        if (
            authenticated is not False
            and default["found"] is not False
            and default["status"] != _ENDPOINT_DOWN
        ):
            # Skip the agent round-trip when Portainer already says the
            # endpoint is missing or down — it would only burn the timeout —
            # and when it does not accept us at all.
            try:
                info = await client.get(
                    f"/api/endpoints/{config.default_endpoint}/docker/info",
                    timeout=probe_timeout,
                )
            except _ENRICHMENT_ERRORS as exc:
                logger.debug("status: docker info for default endpoint failed: %s", exc)
            else:
                # An empty / Swarm-less body is "unknown", not "standalone":
                # reporting swarm=false for a manager would steer the agent
                # away from the service tools.
                if isinstance(info, dict) and isinstance(info.get("Swarm"), dict):
                    joined, manager = swarm_flags(info)
                    # `swarm` answers "will the service/stack tools work
                    # here?" — the manager question; a worker says false.
                    default["swarm"] = manager
                    default["swarm_role"] = "manager" if manager else "worker" if joined else None
        result: dict[str, Any] = {
            "connected": True,
            "authenticated": authenticated,
            "url": config.url,
            "version": status.get("Version", "unknown"),
            "instance_id": status.get("InstanceID", "unknown"),
            "auth": "api_key" if config.api_key else "password",
            "endpoints": len(endpoint_list) if endpoints is not None else None,
            "default_endpoint": default,
        }
        if auth_error is not None:
            result["auth_error"] = auth_error
        return json.dumps(result, indent=2, ensure_ascii=False)
