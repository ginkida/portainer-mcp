from __future__ import annotations

import json
import logging
import re
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import get_client
from ..config import get_config
from ..errors import (
    inspect_response,
    redact_docker_object,
    redact_named_values,
    resolve_endpoint,
    tool_error_handler,
    validate_filter,
)
from .hints import DESTROY, ENSURE, READ

logger = logging.getLogger(__name__)

_VOLUME_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,254}$")


def _validate_volume_name(name: str) -> None:
    if not _VOLUME_NAME_RE.fullmatch(name):
        raise ValueError(
            f"Invalid volume name: {name!r}. "
            "Must be alphanumeric with _ . - only, 1-255 chars"
        )


def register(mcp: FastMCP) -> None:
    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_volumes_list(
        endpoint_id: int | None = None,
        name_filter: str | None = None,
    ) -> str:
        """List Docker volumes on an endpoint.

        Args:
            endpoint_id: Target endpoint ID (uses default if omitted)
            name_filter: Only return volumes whose name contains this
                substring (server-side Docker filter)
        """
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        params: dict[str, str] = {}
        if name_filter is not None:
            validate_filter(name_filter, "name_filter")
            params["filters"] = json.dumps({"name": [name_filter]})
        data = await client.get(
            f"/api/endpoints/{eid}/docker/volumes", params=params
        )
        volumes = (data or {}).get("Volumes") or []
        result = []
        for v in volumes:
            result.append({
                "name": v.get("Name"),
                "driver": v.get("Driver"),
                "mountpoint": v.get("Mountpoint"),
                "scope": v.get("Scope"),
                "created_at": v.get("CreatedAt"),
                "labels": redact_named_values(v.get("Labels") or {}),
            })
        return json.dumps(result, indent=2, ensure_ascii=False)

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_volume_inspect(
        volume_name: str,
        endpoint_id: int | None = None,
        reveal_env: bool = False,
    ) -> str:
        """Get detailed information about a Docker volume.

        Credential-looking values in its driver options (a network share's
        password) and labels are masked as [REDACTED] unless reveal_env=true.

        Args:
            volume_name: Volume name
            endpoint_id: Target endpoint ID (uses default if omitted)
            reveal_env: Return credential values unmasked (default false)
        """
        _validate_volume_name(volume_name)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        data = await client.get(
            f"/api/endpoints/{eid}/docker/volumes/{volume_name}",
        )
        return inspect_response(data, reveal_env)

    @mcp.tool(**ENSURE)
    @tool_error_handler
    async def portainer_volume_create(
        name: str,
        driver: str = "local",
        labels: dict[str, str] | None = None,
        endpoint_id: int | None = None,
    ) -> str:
        """Create a Docker volume.

        Args:
            name: Volume name
            driver: Volume driver (default 'local')
            labels: Optional labels as key-value pairs
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        _validate_volume_name(name)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        logger.info("AUDIT: Creating volume %r on endpoint %d", name, eid)
        body: dict[str, Any] = {"Name": name, "Driver": driver}
        if labels:
            body["Labels"] = labels
        data = await client.post(
            f"/api/endpoints/{eid}/docker/volumes/create",
            json=body,
        )
        if data:
            return json.dumps(redact_docker_object(data), indent=2, ensure_ascii=False)
        return json.dumps(
            {"status": "created", "name": name}, indent=2, ensure_ascii=False
        )

    @mcp.tool(**DESTROY)
    @tool_error_handler
    async def portainer_volume_remove(
        volume_name: str,
        force: bool = False,
        endpoint_id: int | None = None,
    ) -> str:
        """Remove a Docker volume.

        Args:
            volume_name: Volume name
            force: Remove the volume even if its driver fails to delete the
                data (default false). A volume in use is never removed.
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        _validate_volume_name(volume_name)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        logger.info(
            "AUDIT: Removing volume %r (force=%s) on endpoint %d", volume_name, force, eid
        )
        path = f"/api/endpoints/{eid}/docker/volumes/{volume_name}"
        if force:
            # A forced delete of a name that does not exist succeeds.
            await client.get(path)
        await client.delete(
            path,
            params={"force": "true" if force else "false"},
        )
        return json.dumps(
            {"status": "removed", "volume_name": volume_name}, indent=2, ensure_ascii=False
        )
