from __future__ import annotations

import base64
import json
import logging
import re
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from mcp.server.fastmcp import FastMCP

from ..client import PortainerClient, get_client
from ..config import get_config
from ..errors import (
    PortainerResponseError,
    error_response,
    http_error_detail,
    inspect_response,
    resolve_endpoint,
    tool_error_handler,
    validate_id,
)
from .hints import DESTROY, PULL, READ

logger = logging.getLogger(__name__)

# Optional digest suffix (e.g. @sha256:...). Allows any algo:hex pair commonly
# used by OCI (sha256, sha512). The hash must be at least 32 hex chars.
_IMAGE_REF_RE = re.compile(
    # optional registry host with port (`reg.local:5000/`) …
    r"^(?:[a-zA-Z0-9][a-zA-Z0-9.\-]{0,253}(?::[0-9]{1,5})?/)?"
    # … repository path, optional tag, optional digest
    r"[a-zA-Z0-9]([a-zA-Z0-9_.\-/]*[a-zA-Z0-9])?"
    r"(:[a-zA-Z0-9_.\-]+)?"
    r"(@[a-z0-9]+:[a-fA-F0-9]{32,})?$"
)
# A tag on its own (no `/`, no `@`): what `image_pull(tag=)` must look like.
_IMAGE_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}$")
# `:tag` and/or `@digest` at the end of a reference.
_IMAGE_SUFFIX_RE = re.compile(r"(?::[A-Za-z0-9_.\-]+)?(?:@[a-z0-9]+:[a-fA-F0-9]+)?$")
# Base64 (standard or URL-safe), with or without padding.
_REGISTRY_AUTH_RE = re.compile(r"^[A-Za-z0-9+/_\-]+={0,2}$")
# Cap on the /images/create progress stream we buffer before scanning for
# errors — a runaway pull log shouldn't exhaust memory.
_MAX_PULL_RESPONSE_BYTES = 5_000_000


def _validate_image_ref(ref: str) -> None:
    if not _IMAGE_REF_RE.fullmatch(ref) or ".." in ref:
        raise ValueError(
            f"Invalid image reference: {ref!r}. "
            "Expected format: [registry/]name[:tag][@algo:digest], "
            "no path traversal (..)"
        )


# portainer.RegistryType
_REGISTRY_TYPES = {
    1: "quay",
    2: "azure",
    3: "custom",
    4: "gitlab",
    5: "proget",
    6: "dockerhub",
    7: "ecr",
}
_DOCKERHUB_REGISTRY_TYPE = next(k for k, v in _REGISTRY_TYPES.items() if v == "dockerhub")
# Every spelling of Docker Hub collapses to the canonical host, so a private
# Hub repository can match a DockerHub registry configured in Portainer
# (Portainer stores those with URL "docker.io").
_DOCKER_HUB = "docker.io"
_DOCKER_HUB_HOSTS = frozenset({_DOCKER_HUB, "index.docker.io", "registry-1.docker.io"})
# registry_id=0 is the explicit "anonymous, ignore any stored credentials"
# switch — validate_id would otherwise reject 0 and there would be no way
# to opt out of auto-matching (a rotated stored token breaks public pulls).
# It is sent as an explicit empty AuthConfig rather than no header: Docker's
# service update would otherwise fall back to the credentials stored in the
# service spec (`registryAuthFrom=spec`). Portainer's proxy passes a header
# without `registryId` through untouched (only a literal `{}` is dropped).
ANONYMOUS_REGISTRY = 0
_EMPTY_AUTH_HEADER = base64.b64encode(
    json.dumps({"username": "", "password": "", "serveraddress": ""}).encode()
).decode("ascii")
# Credential labels (`credentials` in tool results). swarm.py branches on
# CRED_AMBIGUOUS — keep the constants, not the wording, as the contract.
CRED_NONE = "none"
CRED_AMBIGUOUS = "none (ambiguous"  # prefix; completed with the candidate ids
CRED_LISTING_FAILED = "none (registry listing failed)"
CRED_LISTING_ODD = "none (unexpected registry listing)"
CRED_EXPLICIT_ID = "portainer"
CRED_AUTO = "portainer (auto)"
CRED_RAW = "explicit"
CRED_ANONYMOUS = "anonymous (forced)"


def image_registry_host(image: str) -> str:
    """Registry host of an image reference (``docker.io`` for Docker Hub).

    Docker's rule: the first path component is a registry only if it
    contains a ``.`` or ``:`` or is ``localhost``; otherwise it is a Hub
    namespace (``library/nginx``, ``ginkida/app``). Default ports are
    dropped so ``reg.local:443/app`` matches a registry stored as
    ``https://reg.local``.
    """
    first, sep, _ = image.partition("/")
    # reference.splitDockerDomain: a component with an uppercase letter is a
    # host too (repository paths must be lowercase), so `Registry/app`
    # addresses host "registry", not the Hub namespace "Registry".
    looks_like_host = (
        "." in first or ":" in first or first == "localhost" or first != first.lower()
    )
    if not sep or not looks_like_host:
        return _DOCKER_HUB
    host = _registry_host(first)
    return _DOCKER_HUB if host in _DOCKER_HUB_HOSTS else host


def _registry_host(url: Any) -> str:
    """Normalise Portainer's Registry.URL to ``host[:port]``.

    Portainer's URL field is free text: it may carry a scheme, userinfo, a
    path (``/v2/``) or a default port — none of which appear in an image
    reference. ``urlsplit`` needs a scheme to parse the authority.
    """
    if not isinstance(url, str) or not url.strip():
        return ""
    raw = url.strip()
    try:
        parts = urlsplit(raw if "://" in raw else f"//{raw}")
        port = parts.port
    except ValueError:
        # urlsplit itself rejects e.g. an unbalanced IPv6 bracket; a broken
        # registry entry must not break every pull.
        return ""
    host = (parts.hostname or "").lower()
    if not host:
        return ""
    if port is None or port in (80, 443):
        return host
    return f"{host}:{port}"


def _registry_path(reg: dict[str, Any]) -> str:
    """Path a registry is limited to (``group/project``), or ``""`` for the host.

    ``/v2`` is the registry API root some people paste, not part of an image name.
    """
    url = str(reg.get("URL") or "").strip().partition("://")
    path = (url[2] or url[0]).partition("/")[2].strip("/").lower()
    return "" if path in ("v1", "v2") else path


def _image_path(image: str, host: str) -> str:
    """The image's repository path on its registry, without tag and digest."""
    first, sep, rest = _IMAGE_SUFFIX_RE.sub("", image).partition("/")
    if host != _DOCKER_HUB:
        return rest.lower()
    # On Docker Hub the host is optional, and official images live in library/.
    path = rest if sep and "." in first else f"{first}/{rest}".strip("/")
    return (path if "/" in path else f"library/{path}").lower()


def _is_under(path: str, image_path: str) -> bool:
    return not path or image_path == path or image_path.startswith(path + "/")


async def _verify_registry_id(
    client: PortainerClient, eid: int, image: str, registry_id: int
) -> None:
    """An explicit id may resolve a tie, but must still cover the target image."""
    try:
        registries = await client.get(f"/api/endpoints/{eid}/registries")
    except (httpx.HTTPError, PortainerResponseError, ValueError) as exc:
        raise ValueError(
            f"Cannot verify registry_id={registry_id}: registry listing failed on endpoint {eid}"
        ) from exc
    if not isinstance(registries, list):
        raise ValueError(f"Cannot verify registry_id={registry_id}: unexpected registry listing")
    matches = [
        reg
        for reg in registries
        if isinstance(reg, dict) and type(reg.get("Id")) is int and reg["Id"] == registry_id
    ]
    if len(matches) != 1:
        raise ValueError(f"Cannot identify registry_id={registry_id} on endpoint {eid}")

    reg = matches[0]
    reg_host = _registry_host(reg.get("URL"))
    if reg_host in _DOCKER_HUB_HOSTS or (
        reg.get("Type") == _DOCKERHUB_REGISTRY_TYPE and not reg.get("URL")
    ):
        reg_host = _DOCKER_HUB
    host = image_registry_host(image)
    if not reg_host or reg_host != host:
        raise ValueError(
            f"registry_id={registry_id} has host {reg_host!r}, but the image host is {host!r}"
        )
    if not _is_under(_registry_path(reg), _image_path(image, host)):
        raise ValueError(f"registry_id={registry_id} does not cover the image path on {host!r}")


async def match_registry_id(
    client: PortainerClient, eid: int, image: str
) -> tuple[int | None, str]:
    """``(registry_id, credentials label)`` for an image, from Portainer's registries.

    Lets pulls and service updates of private images use the credentials
    stored in Portainer without the caller having to know the registry id.
    Uses the endpoint-scoped listing (``/api/endpoints/{id}/registries``):
    the global ``/api/registries`` is admin-only, and the scoped one returns
    exactly the registries this user may use on this endpoint. A registry
    whose URL carries a path serves only images below it (Portainer 2.45.6
    enforces that by silently dropping the credentials), and among several on
    one host the most specific wins — for GitLab entries, which Portainer
    stores one per project, by the project path. Tolerant: a
    failed listing just means "no match" — the Docker call then proceeds
    anonymously and the label says why. More than one registry on the same
    host (two Hub accounts) also means anonymous —
    guessing would fail a private pull while looking authorised, while a
    public image must keep working; the label carries the candidate ids.
    """
    host = image_registry_host(image)
    try:
        registries = await client.get(f"/api/endpoints/{eid}/registries")
    except Exception as exc:
        logger.warning("Registry listing failed while matching %s: %s", image, exc)
        return None, CRED_LISTING_FAILED
    if not isinstance(registries, list):
        logger.warning("Unexpected registry listing body while matching %s", image)
        return None, CRED_LISTING_ODD
    image_path = _image_path(image, host)
    ranked: list[tuple[int, int]] = []  # (how specific, registry id)
    for reg in registries:
        if not isinstance(reg, dict) or not reg.get("Authentication"):
            continue  # an unauthenticated entry injects nothing
        rid = reg.get("Id")
        if not isinstance(rid, int) or isinstance(rid, bool) or rid <= 0:
            continue
        reg_host = _registry_host(reg.get("URL"))
        if host == _DOCKER_HUB:
            hub_type = reg.get("Type") == _DOCKERHUB_REGISTRY_TYPE
            path = _registry_path(reg)
            if (hub_type or reg_host in _DOCKER_HUB_HOSTS) and _is_under(path, image_path):
                ranked.append((len(path), rid))
        elif reg_host == host:
            path = _registry_path(reg)
            if not _is_under(path, image_path):
                continue
            gitlab = reg.get("Gitlab")
            project = gitlab.get("ProjectPath") if isinstance(gitlab, dict) else None
            if isinstance(project, str) and _is_under(project.strip("/").lower(), image_path):
                path = max(path, project.strip("/"), key=len)
            ranked.append((len(path), rid))
    best = max((rank for rank, _ in ranked), default=0)
    matches = [rid for rank, rid in ranked if rank == best]
    if not matches:
        return None, CRED_NONE
    if len(matches) > 1:
        return None, f"{CRED_AMBIGUOUS}: registries {matches} match {host!r}; pass registry_id)"
    return matches[0], CRED_AUTO


async def registry_auth_headers(
    client: PortainerClient,
    eid: int,
    image: str,
    registry_id: int | None,
    registry_auth: str | None = None,
) -> tuple[dict[str, str], int | None, str]:
    """The one credential-selection path for pulls and service updates.

    Returns ``(headers, registry_id, credentials)`` where ``credentials``
    says how they were chosen (the ``CRED_*`` constants): explicit id,
    matched by host, raw X-Registry-Auth, forced anonymous (``registry_id=0``
    → an explicit empty AuthConfig) or none.
    """
    if registry_id is not None and registry_auth is not None:
        raise ValueError("Pass either registry_id or registry_auth, not both")
    if registry_id == ANONYMOUS_REGISTRY:
        return {"X-Registry-Auth": _EMPTY_AUTH_HEADER}, None, CRED_ANONYMOUS
    if registry_id is not None:
        validate_id(registry_id, "registry_id")
        await _verify_registry_id(client, eid, image, registry_id)
        headers = {"X-Registry-Auth": portainer_registry_auth_header(registry_id)}
        return headers, registry_id, CRED_EXPLICIT_ID
    if registry_auth is not None:
        _validate_registry_auth(registry_auth)
        return {"X-Registry-Auth": registry_auth}, None, CRED_RAW
    matched, credentials = await match_registry_id(client, eid, image)
    if matched is None:
        return {}, None, credentials
    return {"X-Registry-Auth": portainer_registry_auth_header(matched)}, matched, credentials


def registry_hint(registry_id: int | None, credentials: str) -> str:
    """Suffix for pull/update error details: which credentials were used and
    how to change that — a stale stored token or a denied listing otherwise
    surfaces as a bare "unauthorized"."""
    return (
        f" [registry_id={registry_id}, credentials={credentials}; pass the "
        f"registry_id that covers this image (the registry list must be "
        f"readable) or registry_id={ANONYMOUS_REGISTRY} to pull anonymously]"
    )


def portainer_registry_auth_header(registry_id: int) -> str:
    """X-Registry-Auth value that makes Portainer inject a stored registry's
    credentials. Portainer's Docker proxy decodes the header, looks the
    registry up by ``registryId`` and replaces the header with the real
    username/password before forwarding the request to the Docker daemon."""
    return base64.b64encode(json.dumps({"registryId": registry_id}).encode()).decode("ascii")


def _public_registry_url(url: Any) -> Any:
    """Portainer's Registry.URL is free text and may carry ``user:pass@``."""
    if not isinstance(url, str):
        return url
    scheme, sep, rest = url.rpartition("://")
    return scheme + sep + rest.rpartition("@")[2]


def _validate_registry_auth(auth: str) -> None:
    if len(auth) > 8192 or not _REGISTRY_AUTH_RE.fullmatch(auth):
        raise ValueError(
            "Invalid registry_auth: expected base64-encoded JSON "
            "({\"username\":..,\"password\":..,\"serveraddress\":..})"
        )
    # This goes to the same proxy as the stored-id header. Only registry_id
    # may select stored credentials, after the image check above.
    try:
        padded = auth + "=" * (-len(auth) % 4)
        payload = json.loads(base64.b64decode(padded, altchars=b"-_", validate=True))
    except (ValueError, RecursionError):
        raise ValueError("Invalid registry_auth: expected base64-encoded JSON") from None
    if not isinstance(payload, dict):
        raise ValueError("Invalid registry_auth: expected a JSON object")
    if any(key.casefold() == "registryid" for key in payload):
        raise ValueError("Use registry_id to select a stored registry instead of registry_auth")


def _scan_pull_stream(text: str) -> list[str]:
    """Return the list of error messages found in a Docker /images/create
    response body. Docker returns 200 OK with newline-delimited JSON events,
    so a successful HTTP status doesn't imply the pull succeeded."""
    errors: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        err = event.get("error")
        if err:
            errors.append(str(err))
            continue
        detail = event.get("errorDetail")
        if isinstance(detail, dict) and detail.get("message"):
            errors.append(str(detail["message"]))
    return errors


def register(mcp: FastMCP) -> None:
    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_images_list(
        endpoint_id: int | None = None,
        reference_filter: str | None = None,
    ) -> str:
        """List Docker images on an endpoint.

        Args:
            endpoint_id: Target endpoint ID (uses default if omitted)
            reference_filter: Only return images matching this reference
                (e.g. 'nginx' or 'nginx:1.25'; server-side Docker filter)
        """
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        params: dict[str, str] = {}
        if reference_filter is not None:
            _validate_image_ref(reference_filter)
            params["filters"] = json.dumps({"reference": [reference_filter]})
        images = await client.get(
            f"/api/endpoints/{eid}/docker/images/json", params=params
        )
        result = []
        for img in images or []:
            result.append({
                "id": img["Id"][:19],
                "tags": img.get("RepoTags", []),
                "size_mb": round(img.get("Size", 0) / 1_048_576, 1),
                "created": img.get("Created"),
            })
        return json.dumps(result, indent=2, ensure_ascii=False)

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_image_inspect(
        image_id: str,
        endpoint_id: int | None = None,
        reveal_env: bool = False,
    ) -> str:
        """Get detailed information about a Docker image.

        Credential-looking values in its environment, command and labels are
        masked as [REDACTED] unless reveal_env=true.

        Args:
            image_id: Image ID or name:tag
            endpoint_id: Target endpoint ID (uses default if omitted)
            reveal_env: Return credential values unmasked (default false)
        """
        _validate_image_ref(image_id)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        safe_id = quote(image_id, safe="")
        data = await client.get(
            f"/api/endpoints/{eid}/docker/images/{safe_id}/json",
        )
        return inspect_response(data, reveal_env)

    @mcp.tool(**PULL)
    @tool_error_handler
    async def portainer_image_pull(
        image_name: str,
        tag: str = "latest",
        registry_id: int | None = None,
        registry_auth: str | None = None,
        endpoint_id: int | None = None,
    ) -> str:
        """Pull a Docker image from a registry.

        Credentials for a registry configured in Portainer are supplied by
        Portainer itself: the registry is picked automatically by matching
        the image's host against portainer_registries_list (Docker Hub
        images match a DockerHub-type registry), or explicitly via
        registry_id. registry_id=0 forces an anonymous pull. No password
        ever passes through the model. Explicit registry_auth is only
        needed for a registry Portainer does not know.

        Args:
            image_name: Image name (e.g. 'nginx', 'ghcr.io/org/app')
            tag: Image tag (default 'latest')
            registry_id: ID of a registry on this endpoint matching the
                image host and repository path. The registry list must be
                readable. Omit for automatic selection or pass 0 for anonymous.
            registry_auth: Base64-encoded JSON
                ({"username":..,"password":..,"serveraddress":..})
                forwarded as X-Registry-Auth for a registry not configured
                in Portainer. Mutually exclusive with registry_id.
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        # Validate the two parts separately: concatenated, a tag containing
        # "/" re-parses as a registry host:port and slips through. And the
        # name must not carry its own tag/digest: Docker's `tag` query param
        # would silently replace it and a different image would be pulled.
        _validate_image_ref(image_name)
        last = image_name.rsplit("/", 1)[-1]
        if ":" in last or "@" in image_name:
            raise ValueError(
                f"image_name {image_name!r} already carries a tag or digest; "
                "pass the tag via the tag argument instead"
            )
        if not _IMAGE_TAG_RE.fullmatch(tag):
            raise ValueError(f"Invalid tag: {tag!r}. Must match {_IMAGE_TAG_RE.pattern}")
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        headers, registry_id, credentials = await registry_auth_headers(
            client, eid, image_name, registry_id, registry_auth
        )

        logger.info(
            "AUDIT: Pulling image %s:%s on endpoint %d (registry_id=%s, credentials=%s)",
            image_name, tag, eid, registry_id, credentials,
        )
        try:
            resp = await client.request(
                "POST",
                f"/api/endpoints/{eid}/docker/images/create",
                params={"fromImage": image_name, "tag": tag},
                headers=headers,
                # Pulls routinely run for minutes; the default timeout would abort them.
                timeout=config.long_timeout,
            )
        except httpx.HTTPStatusError as exc:
            # What fails before the first progress event (no such tag, access
            # denied) is an HTTP error; later failures are in the body below.
            return error_response(
                "Image pull failed",
                f"HTTP {exc.response.status_code}: {http_error_detail(exc)}"
                + registry_hint(registry_id, credentials),
            )

        # Docker streams progress as line-delimited JSON. A successful HTTP
        # status does NOT mean the pull succeeded — errors are in the body.
        # Read bytes (not .text) and bound the buffer so a runaway progress
        # stream can't exhaust memory.
        body = resp.content
        if len(body) > _MAX_PULL_RESPONSE_BYTES:
            logger.warning(
                "Image pull response is %d bytes; scanning the last %d",
                len(body), _MAX_PULL_RESPONSE_BYTES,
            )
            # A failed pull says so in its last event.
            body = body[-_MAX_PULL_RESPONSE_BYTES:]
        errors = _scan_pull_stream(body.decode("utf-8", errors="replace"))
        if errors:
            return error_response(
                "Image pull failed",
                "; ".join(errors[:3]) + registry_hint(registry_id, credentials),
            )
        return json.dumps({
            "status": "pulled",
            "image": f"{image_name}:{tag}",
            "registry_id": registry_id,
            "credentials": credentials,
        }, indent=2, ensure_ascii=False)

    @mcp.tool(**DESTROY)
    @tool_error_handler
    async def portainer_image_remove(
        image_id: str,
        endpoint_id: int | None = None,
    ) -> str:
        """Remove a Docker image.

        Args:
            image_id: Image ID or name:tag
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        _validate_image_ref(image_id)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        logger.info("AUDIT: Removing image %s on endpoint %d", image_id, eid)
        safe_id = quote(image_id, safe="")
        await client.delete(
            f"/api/endpoints/{eid}/docker/images/{safe_id}",
        )
        return json.dumps(
            {"status": "removed", "image_id": image_id}, indent=2, ensure_ascii=False
        )

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_registries_list() -> str:
        """List registries configured in Portainer (id, name, URL, type).

        Use the id as registry_id in portainer_image_pull /
        portainer_service_update so Portainer supplies the stored credentials.
        """
        client = get_client()
        registries = await client.get("/api/registries")
        result = []
        for r in registries or []:
            result.append({
                "id": r.get("Id"),
                "name": r.get("Name"),
                "url": _public_registry_url(r.get("URL")),
                "type": r.get("Type"),
                "type_name": _REGISTRY_TYPES.get(r.get("Type"), "unknown"),
                "authentication": bool(r.get("Authentication")),
            })
        return json.dumps(result, indent=2, ensure_ascii=False)



# Re-exported for callers that want to assemble the X-Registry-Auth header
# without importing base64/json themselves.
def encode_registry_auth(
    username: str,
    password: str,
    serveraddress: str,
) -> str:
    """Build the base64-encoded JSON value Docker expects in X-Registry-Auth."""
    payload = json.dumps({
        "username": username,
        "password": password,
        "serveraddress": serveraddress,
    }).encode()
    return base64.b64encode(payload).decode("ascii")
