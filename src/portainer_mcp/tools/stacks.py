from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

from ..client import PortainerClient, get_client
from ..config import get_config
from ..errors import (
    _URL_CREDS_RE,
    REDACTED,
    PortainerResponseError,
    _redact_shapes,
    error_response,
    redact_compose_text,
    redact_env_pairs,
    redact_secrets,
    resolve_endpoint,
    tool_error_handler,
    validate_id,
)
from .containers import _is_not_swarm_manager
from .hints import CREATE, DESTROY, ENSURE, READ

logger = logging.getLogger(__name__)

# 1-64 chars: one leading alphanumeric + up to 63 of [alnum _ -] (no dots);
# aligns with Docker Swarm stack-name rules. Keep in sync with containers.py.
_STACK_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_\-]{0,63}$")

# Compose files are normally a few KB; this is a defensive ceiling on the
# inspect payload so a pathological stack file can't blow up memory.
_MAX_COMPOSE_CHARS = 500_000

# Stack environment variables (Portainer "Env" pairs). Names follow POSIX
# shell rules; values are bounded so a runaway argument can't bloat the
# stored stack, and the pair count so a model can't send thousands at once.
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,255}$")
_MAX_ENV_VALUE_CHARS = 32_768
_MAX_ENV_PAIRS = 500

# Portainer stack Type values (portainer.StackType).
_SWARM_STACK_TYPE = 1

# Portainer stack Status values (portainer.StackStatus). Since 2.41 a create or
# update only queues the deployment and answers with `deploying`; the outcome
# shows up on the stack later. Up to 2.40 the call itself deploys.
_STACK_STATUS = {1: "active", 2: "inactive", 3: "deploying", 4: "error"}
_STATUS_INACTIVE, _STATUS_DEPLOYING, _STATUS_ERROR = 2, 3, 4
_DEPLOY_POLL_SECONDS = 2.0


def _validate_stack_name(name: str) -> None:
    if not _STACK_NAME_RE.fullmatch(name):
        raise ValueError(
            f"Invalid stack name: {name!r}. Must match ^[a-zA-Z0-9][a-zA-Z0-9_\\-]{{0,63}}$"
        )


def _validate_compose_content(content: str) -> None:
    if not content.strip():
        raise ValueError("compose_content must not be empty")
    if len(content) > _MAX_COMPOSE_CHARS:
        raise ValueError(
            f"compose_content too large ({len(content)} chars, max {_MAX_COMPOSE_CHARS})"
        )
    if REDACTED in content:
        # The model round-tripped a redacted stack_inspect output. Writing it
        # back would replace real credentials with the placeholder.
        raise ValueError(
            f"compose_content contains the {REDACTED} placeholder. Re-run "
            "portainer_stack_inspect with reveal_env=true and edit the real "
            "file, or leave those lines untouched."
        )


def _validate_env(env: dict[str, str] | None, env_remove: list[str] | None) -> None:
    names = list(env or {}) + list(env_remove or [])
    if len(names) > _MAX_ENV_PAIRS:
        raise ValueError(f"Too many env entries ({len(names)}, max {_MAX_ENV_PAIRS})")
    for name in names:
        if not isinstance(name, str) or not _ENV_NAME_RE.fullmatch(name):
            raise ValueError(
                f"Invalid env variable name: {name!r}. Must match ^[A-Za-z_][A-Za-z0-9_]{{0,255}}$"
            )
    for name, value in (env or {}).items():
        if not isinstance(value, str):
            raise ValueError(f"env[{name!r}] must be a string, got {type(value).__name__}")
        if len(value) > _MAX_ENV_VALUE_CHARS:
            raise ValueError(
                f"env[{name!r}] too long ({len(value)} chars, max {_MAX_ENV_VALUE_CHARS})"
            )
        if REDACTED in value:
            raise ValueError(
                f"env[{name!r}] contains the {REDACTED} placeholder; "
                "pass the real value or omit the variable to keep it unchanged."
            )


def _pairs_to_dict(pairs: Any) -> dict[str, str]:
    """Portainer ``[{"name": .., "value": ..}]`` -> ordered dict (skips junk)."""
    out: dict[str, str] = {}
    for pair in pairs or []:
        if isinstance(pair, dict) and isinstance(pair.get("name"), str):
            out[pair["name"]] = str(pair.get("value", ""))
    return out


def _dict_to_pairs(values: dict[str, str]) -> list[dict[str, str]]:
    return [{"name": k, "value": v} for k, v in values.items()]


async def _load_stack(client: PortainerClient, stack_id: int) -> dict[str, Any]:
    stack = await client.get(f"/api/stacks/{stack_id}")
    if not isinstance(stack, dict):
        raise ValueError(f"Stack {stack_id} not found or returned no data")
    return stack


def _deployment_error(stack: dict[str, Any]) -> str:
    """Portainer's newest deployment message for a stack, redacted."""
    history = stack.get("DeploymentStatus")
    for entry in reversed(history if isinstance(history, list) else []):
        if isinstance(entry, dict) and entry.get("Message"):
            return redact_secrets(str(entry["Message"]))
    return "Portainer reported no reason"


async def _settle_deployment(client: PortainerClient, stack: Any, deadline: float) -> Any:
    """Follow a queued deployment until Portainer reports its outcome.

    Returns the newest stack object; its Status is still ``deploying`` when
    the deadline passed first. The deployment is already accepted, so a
    failed poll is retried rather than reported as a failed deployment.
    """
    while (
        isinstance(stack, dict)
        and stack.get("Status") == _STATUS_DEPLOYING
        and isinstance(stack.get("Id"), int)
        and time.monotonic() < deadline
    ):
        await asyncio.sleep(_DEPLOY_POLL_SECONDS)
        try:
            stack = await _load_stack(client, stack["Id"])
        except (httpx.HTTPError, PortainerResponseError, ValueError) as exc:
            logger.warning("Polling a stack deployment failed: %s", redact_secrets(str(exc)))
    return stack


# Scheme and authority of a string that is nothing but a URL, and the rest.
_URL_AUTHORITY_RE = re.compile(r"([a-z][a-z0-9+.-]*://[^\s/?#]*)(\S*)", re.IGNORECASE)


def _redact_stack_metadata(value: Any) -> Any:
    """Mask URL credentials in GitConfig.URL and other nested stack fields."""
    if isinstance(value, dict):
        return {key: _redact_stack_metadata(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_stack_metadata(item) for item in value]
    if isinstance(value, str) and "://" in value:
        return _redact_url(value)
    return value


def _redact_url(value: str) -> str:
    """Mask an address without taking ``git-secrets:8443`` for a secret."""
    match = _URL_AUTHORITY_RE.fullmatch(value)
    if match is None:
        return _redact_shapes(value)
    return _URL_CREDS_RE.sub(f"://{REDACTED}@", match[1]) + _redact_shapes(match[2])


def _public_stack(stack: dict[str, Any], *, reveal_env: bool = False) -> dict[str, Any]:
    """Portainer's stack object with credentials masked and Status named."""
    out = dict(stack)
    git = out.get("GitConfig")
    if isinstance(git, dict) and isinstance(git.get("Authentication"), dict):
        auth = {k: v for k, v in git["Authentication"].items() if k != "Password"}
        out["GitConfig"] = {**git, "Authentication": auth}
    if not reveal_env:
        for key, value in out.items():
            if key == "Env" and isinstance(value, list):
                out[key] = redact_env_pairs(value)
            else:
                out[key] = _redact_stack_metadata(value)
        auto_update = out.get("AutoUpdate")
        if isinstance(auto_update, dict) and auto_update.get("Webhook"):
            auto_update["Webhook"] = REDACTED
    history = out.get("DeploymentStatus")
    if isinstance(history, list):
        out["DeploymentStatus"] = [
            {**entry, "Message": redact_secrets(str(entry["Message"]))}
            if isinstance(entry, dict) and entry.get("Message")
            else entry
            for entry in history
        ]
    if out.get("Status") in _STACK_STATUS:
        out["status_name"] = _STACK_STATUS[out["Status"]]
    return out


def _deploy_failed(stack: dict[str, Any]) -> str:
    """A new stack whose deployment failed; it exists in Portainer all the same."""
    return error_response(
        "Stack deployment failed",
        f"Stack {stack.get('Id')} ({stack.get('Name')!r}) was saved, but its deployment "
        f"failed: {_deployment_error(stack)}",
    )


async def _stack_endpoint(
    client: PortainerClient, stack: dict[str, Any], endpoint_id: int | None
) -> int:
    """Endpoint for a stack-scoped call: the stack's own, unless overridden.

    Stacks are bound to one endpoint; deriving it from the stack avoids
    targeting the wrong endpoint in multi-endpoint setups where the default
    doesn't match. An explicit ``endpoint_id`` that differs from the stack's
    is accepted only when the stack's endpoint no longer exists (an orphaned
    stack — Portainer lets an admin remove it via another endpoint);
    otherwise it is rejected, because Portainer would run the operation on
    the wrong endpoint and, for delete, drop the stack record while the real
    services keep running.
    """
    config = get_config()
    own = stack.get("EndpointId")
    own_eid = own if isinstance(own, int) and not isinstance(own, bool) and own > 0 else None
    if endpoint_id is None:
        return own_eid if own_eid is not None else config.default_endpoint
    eid = resolve_endpoint(endpoint_id, config.default_endpoint)
    if own_eid is None or eid == own_eid:
        return eid
    try:
        await client.get(f"/api/endpoints/{own_eid}")
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            logger.warning(
                "Stack %s is orphaned (endpoint %d no longer exists); using explicit endpoint %d",
                stack.get("Id"), own_eid, eid,
            )
            return eid
        raise
    raise ValueError(
        f"Stack {stack.get('Id')} ({stack.get('Name')!r}) belongs to endpoint {own_eid}, "
        f"not {eid}. Omit endpoint_id or pass {own_eid}."
    )


def register(mcp: FastMCP) -> None:
    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_stacks_list() -> str:
        """List all Portainer stacks."""
        client = get_client()
        stacks = await client.get("/api/stacks")
        result = []
        for s in stacks or []:
            result.append(
                {
                    "id": s["Id"],
                    "name": s["Name"],
                    "type": s.get("Type"),
                    "type_name": "swarm" if s.get("Type") == _SWARM_STACK_TYPE else "compose",
                    "status": s.get("Status"),
                    "status_name": _STACK_STATUS.get(s.get("Status"), "unknown"),
                    "endpoint_id": s.get("EndpointId"),
                    "creation_date": s.get("CreationDate"),
                    "update_date": s.get("UpdateDate"),
                }
            )
        return json.dumps(result, indent=2, ensure_ascii=False)

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_stack_inspect(stack_id: int, reveal_env: bool = False) -> str:
        """Get details of a stack including its compose file content.

        Credential-looking values (stack Env variables named like *PASSWORD,
        *SECRET, *TOKEN, *KEY, ... and inline environment values in the
        compose file), Git URL credentials and the redeploy webhook are
        masked as [REDACTED] unless reveal_env=true. The separate Git
        authentication password is always omitted.
        Always inspect with reveal_env=true before resending the compose
        file through portainer_stack_update — a masked file is rejected.

        Args:
            stack_id: The ID of the stack to inspect
            reveal_env: Return credential values unmasked (default false)
        """
        validate_id(stack_id, "stack_id")
        client = get_client()
        stack = await _load_stack(client, stack_id)
        content: str | None
        file_error: str | None = None
        try:
            file_resp = await client.get(f"/api/stacks/{stack_id}/file") or {}
            content = file_resp.get("StackFileContent") or ""
            if len(content) > _MAX_COMPOSE_CHARS:
                logger.warning(
                    "Compose file for stack %d is %d chars; truncating to %d",
                    stack_id,
                    len(content),
                    _MAX_COMPOSE_CHARS,
                )
                content = content[:_MAX_COMPOSE_CHARS] + "\n... truncated"
        except httpx.HTTPStatusError as exc:
            logger.warning(
                "Could not fetch compose file for stack %d: HTTP %d",
                stack_id,
                exc.response.status_code,
            )
            # null, not "": an empty string reads as "this stack has an empty file".
            content = None
            file_error = redact_secrets(
                f"HTTP {exc.response.status_code}: {exc.response.text[:500]}"
            )
        stack = _public_stack(stack, reveal_env=reveal_env)
        if not reveal_env and content is not None:
            content = redact_compose_text(content)
        stack["ComposeFileContent"] = content
        if file_error is not None:
            stack["compose_file_error"] = file_error
        stack["env_redacted"] = not reveal_env
        return json.dumps(stack, indent=2, ensure_ascii=False)

    @mcp.tool(**CREATE)
    @tool_error_handler
    async def portainer_stack_deploy(
        name: str,
        compose_content: str,
        env: dict[str, str] | None = None,
        endpoint_id: int | None = None,
    ) -> str:
        """Deploy a new stack from a docker-compose string.

        Waits for the deployment Portainer runs. status_name "deploying" in
        the answer means it had not finished in time: check again with
        portainer_stack_inspect, do not deploy twice.

        Args:
            name: Name of the new stack
            compose_content: Docker Compose file content (YAML string)
            env: Stack environment variables (substituted into the compose
                file by Portainer), e.g. {"DB_PASSWORD": "..."}
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        _validate_stack_name(name)
        _validate_compose_content(compose_content)
        _validate_env(env, None)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        logger.info(
            "AUDIT: Deploying stack %r on endpoint %d (env vars: %s)",
            name,
            eid,
            sorted(env) if env else [],
        )

        # Detect Swarm vs standalone to use the correct API path. Only a clear
        # "no Swarm here" selects standalone: a Swarm that fails to answer must
        # stop the deploy, or its services would come up as plain containers.
        deadline = time.monotonic() + config.long_timeout
        swarm_id = None
        try:
            swarm_info = await client.get(f"/api/endpoints/{eid}/docker/swarm")
            swarm_id = swarm_info.get("ID") if isinstance(swarm_info, dict) else None
        except httpx.HTTPStatusError as exc:
            # 404: a Docker-compatible engine without the Swarm API (Podman).
            if exc.response.status_code != 404 and not _is_not_swarm_manager(exc):
                raise
            logger.debug("Endpoint %d is not a Swarm manager, using standalone deploy", eid)

        body: dict[str, Any] = {
            "Name": name,
            "StackFileContent": compose_content,
            "Env": _dict_to_pairs(env or {}),
        }
        if swarm_id:
            body["SwarmID"] = swarm_id
            deploy_type = "swarm"
        else:
            deploy_type = "standalone"

        result = await client.post(
            f"/api/stacks/create/{deploy_type}/string",
            params={"endpointId": eid},
            json=body,
            # Up to 2.40 Portainer deploys inside this call (image pulls included).
            timeout=config.long_timeout,
        )
        result = await _settle_deployment(client, result, deadline)
        if isinstance(result, dict) and result:
            if result.get("Status") == _STATUS_ERROR:
                return _deploy_failed(result)
            body = {**_public_stack(result), "deploy_type": deploy_type}
        else:
            body = {"status": "deployed", "name": name, "deploy_type": deploy_type}
        return json.dumps(body, indent=2, ensure_ascii=False)

    @mcp.tool(**DESTROY)
    @tool_error_handler
    async def portainer_stack_update(
        stack_id: int,
        compose_content: str | None = None,
        env: dict[str, str] | None = None,
        env_remove: list[str] | None = None,
        prune: bool | None = None,
        pull_image: bool | None = None,
        detach_from_git: bool = False,
        endpoint_id: int | None = None,
    ) -> str:
        """Update (redeploy) an existing stack.

        The stack's stored Env variables are always preserved: Portainer
        replaces the whole Env list on every update, so this tool reads the
        current list first and merges your changes into it. Omit every
        optional argument to simply redeploy the stack as it is. A stopped
        stack is started by an update.

        Waits for the deployment Portainer runs. status "deploying" means it
        had not finished in time: check again with portainer_stack_inspect.

        To pick up a newly pushed build of a `:latest` image, pass
        pull_image=true — a plain redeploy reuses the image already on the
        nodes.

        Args:
            stack_id: The ID of the stack to update
            compose_content: New Docker Compose content (YAML). If omitted,
                the stored file is redeployed unchanged. Must not contain
                [REDACTED] (inspect with reveal_env=true first).
            env: Env variables to add or overwrite, e.g. {"TAG": "v2"}
            env_remove: Names of Env variables to delete
            prune: Remove services no longer in the compose file (Swarm only).
                Defaults to the stack's current setting.
            pull_image: Force re-pulling images before redeploying
                (Portainer's "Re-pull image and redeploy"; default false)
            detach_from_git: Required to update a git-backed stack — Portainer
                converts it to a plain file-based stack and drops the git
                link and auto-update. Refused otherwise.
            endpoint_id: Endpoint ID (derived from the stack itself if omitted)
        """
        validate_id(stack_id, "stack_id")
        if compose_content is not None:
            _validate_compose_content(compose_content)
        _validate_env(env, env_remove)
        client = get_client()
        config = get_config()

        # Always read the stack first: we need its Env (to preserve it), its
        # Prune option (default "as configured"), and its endpoint.
        stack = await _load_stack(client, stack_id)
        # WorkflowID: newer versions hide GitConfig from a user who may not
        # read the stack's git source, yet still detach it on update.
        if (stack.get("GitConfig") or stack.get("WorkflowID")) and not detach_from_git:
            # Portainer's update-by-content handler sets GitConfig = nil: the
            # stack silently stops following its repository.
            raise ValueError(
                f"Stack {stack_id} ({stack.get('Name')!r}) is git-backed; updating it "
                "by content would detach it from its repository and disable "
                "auto-update. Pass detach_from_git=true to do that deliberately, "
                "or update it from the Portainer UI (git pull)."
            )
        eid = await _stack_endpoint(client, stack, endpoint_id)

        current_env = _pairs_to_dict(stack.get("Env"))
        merged_env = dict(current_env)
        merged_env.update(env or {})
        for name in env_remove or []:
            merged_env.pop(name, None)

        option = stack.get("Option") or {}
        current_prune = bool(option.get("Prune", False)) if isinstance(option, dict) else False
        effective_prune = current_prune if prune is None else prune
        effective_pull = bool(pull_image)

        logger.info(
            "AUDIT: Updating stack %d on endpoint %d (compose=%s, env_set=%s, "
            "env_removed=%s, prune=%s, pull_image=%s)",
            stack_id,
            eid,
            compose_content is not None,
            sorted(env) if env else [],
            sorted(env_remove) if env_remove else [],
            effective_prune,
            effective_pull,
        )

        new_file = compose_content is not None
        if compose_content is None:
            file_resp = await client.get(f"/api/stacks/{stack_id}/file") or {}
            compose_content = file_resp.get("StackFileContent") or ""
            if not compose_content.strip():
                raise ValueError(
                    f"Stack {stack_id} has no stored compose file; pass compose_content"
                )

        body = {
            "StackFileContent": compose_content,
            "Env": _dict_to_pairs(merged_env),
            "Prune": effective_prune,
            # 2.36+ reads RepullImageAndRedeploy; older versions read the
            # deprecated PullImage. Sending both keeps the flag effective
            # across versions (the server ORs them).
            "RepullImageAndRedeploy": effective_pull,
            "PullImage": effective_pull,
        }
        deadline = time.monotonic() + config.long_timeout
        result = await client.put(
            f"/api/stacks/{stack_id}",
            params={"endpointId": eid},
            json=body,
            # Up to 2.40 a synchronous redeploy, with every image pull inside.
            timeout=config.long_timeout,
        )
        result = await _settle_deployment(client, result, deadline)
        deploy_status = result.get("Status") if isinstance(result, dict) else None
        if deploy_status == _STATUS_ERROR:
            # Depending on its version and the stack type Portainer puts the old
            # compose file back, but only after it has set this status.
            retry = (
                " Portainer may have restored the previous compose file:"
                " pass compose_content again when retrying."
                if new_file
                else ""
            )
            return error_response(
                "Stack deployment failed",
                f"Stack {stack_id} ({stack.get('Name')!r}): the deployment failed: "
                f"{_deployment_error(result)}. The new Env and prune setting are stored.{retry}",
            )
        summary: dict[str, Any] = {
            "status": "deploying" if deploy_status == _STATUS_DEPLOYING else "updated",
            "stack_id": stack_id,
            "endpoint_id": eid,
            "prune": effective_prune,
            "pull_image": effective_pull,
            "env_names": sorted(merged_env),
        }
        if stack.get("Status") == _STATUS_INACTIVE:
            summary["warning"] = "The stack was stopped; this update started it."
        if isinstance(result, dict):
            summary["stack"] = _public_stack(result)
        return json.dumps(summary, indent=2, ensure_ascii=False)

    @mcp.tool(**DESTROY)
    @tool_error_handler
    async def portainer_stack_delete(
        stack_id: int,
        endpoint_id: int | None = None,
    ) -> str:
        """Delete a stack.

        Args:
            stack_id: The ID of the stack to delete
            endpoint_id: Endpoint ID (derived from the stack itself if omitted)
        """
        validate_id(stack_id, "stack_id")
        client = get_client()
        stack = await _load_stack(client, stack_id)
        eid = await _stack_endpoint(client, stack, endpoint_id)
        logger.info(
            "AUDIT: Deleting stack %d (%r) on endpoint %d",
            stack_id,
            stack.get("Name"),
            eid,
        )
        await client.delete(
            f"/api/stacks/{stack_id}",
            params={"endpointId": eid},
            # Portainer answers after `compose down`, stop grace periods included.
            timeout=get_config().long_timeout,
        )
        return json.dumps(
            {"status": "deleted", "stack_id": stack_id, "endpoint_id": eid},
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(**ENSURE)
    @tool_error_handler
    async def portainer_stack_start(
        stack_id: int,
        endpoint_id: int | None = None,
    ) -> str:
        """Start a stopped stack.

        Args:
            stack_id: The ID of the stack to start
            endpoint_id: Endpoint ID (derived from the stack itself if omitted)
        """
        validate_id(stack_id, "stack_id")
        client = get_client()
        stack = await _load_stack(client, stack_id)
        eid = await _stack_endpoint(client, stack, endpoint_id)
        logger.info("AUDIT: Starting stack %d on endpoint %d", stack_id, eid)
        result = await client.post(
            f"/api/stacks/{stack_id}/start",
            params={"endpointId": eid},
            timeout=get_config().long_timeout,
        )
        if isinstance(result, dict):
            return json.dumps(_public_stack(result), indent=2, ensure_ascii=False)
        return json.dumps(
            {"status": "started", "stack_id": stack_id, "endpoint_id": eid},
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(**DESTROY)
    @tool_error_handler
    async def portainer_stack_stop(
        stack_id: int,
        endpoint_id: int | None = None,
    ) -> str:
        """Stop a running stack.

        Args:
            stack_id: The ID of the stack to stop
            endpoint_id: Endpoint ID (derived from the stack itself if omitted)
        """
        validate_id(stack_id, "stack_id")
        client = get_client()
        stack = await _load_stack(client, stack_id)
        eid = await _stack_endpoint(client, stack, endpoint_id)
        logger.info("AUDIT: Stopping stack %d on endpoint %d", stack_id, eid)
        result = await client.post(
            f"/api/stacks/{stack_id}/stop",
            params={"endpointId": eid},
            timeout=get_config().long_timeout,
        )
        if isinstance(result, dict):
            return json.dumps(_public_stack(result), indent=2, ensure_ascii=False)
        return json.dumps(
            {"status": "stopped", "stack_id": stack_id, "endpoint_id": eid},
            indent=2,
            ensure_ascii=False,
        )
