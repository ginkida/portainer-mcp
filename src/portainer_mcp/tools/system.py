from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import get_client
from ..config import get_config
from ..errors import resolve_endpoint, tool_error_handler
from .hints import DESTROY, READ

logger = logging.getLogger(__name__)

def swarm_flags(info: Any) -> tuple[bool, bool]:
    """``(joined, manager)`` from a Docker ``/info`` payload.

    The one place that reads ``/info``'s Swarm block: ``joined`` is
    ``Swarm.LocalNodeState == "active"`` (true on workers too), ``manager``
    additionally requires ``ControlAvailable`` — the only state in which the
    service/task/node tools and the Swarm stack path actually work. (The
    Swarm *endpoints* themselves signal the same thing by failing —
    ``stack_deploy``'s ``/docker/swarm`` probe, ``swarm.py``'s 503 check.)
    """
    swarm = (info or {}).get("Swarm") if isinstance(info, dict) else None
    swarm = swarm if isinstance(swarm, dict) else {}
    joined = swarm.get("LocalNodeState") == "active"
    return joined, joined and bool(swarm.get("ControlAvailable"))


# What portainer_docker_prune may clean. Volumes are deliberately absent:
# pruning them destroys data, which no "free some disk" request should do
# implicitly — remove a volume by name with portainer_volume_remove instead.
_PRUNE_TARGETS: dict[str, tuple[str, str]] = {
    # target -> (Docker API path, key holding the list of deleted items)
    "containers": ("containers/prune", "ContainersDeleted"),
    "images": ("images/prune", "ImagesDeleted"),
    "build_cache": ("build/prune", "CachesDeleted"),
}


def register(mcp: FastMCP) -> None:
    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_docker_info(endpoint_id: int | None = None) -> str:
        """Get Docker system information for an endpoint (OS, CPU, memory, containers count, etc).

        Args:
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        info = await client.get(f"/api/endpoints/{eid}/docker/info") or {}
        swarm_joined, swarm_manager = swarm_flags(info)
        return json.dumps({
            "name": info.get("Name"),
            "os": info.get("OperatingSystem"),
            "architecture": info.get("Architecture"),
            "cpus": info.get("NCPU"),
            "memory_gb": round(info.get("MemTotal", 0) / 1_073_741_824, 1),
            "kernel_version": info.get("KernelVersion"),
            "docker_version": info.get("ServerVersion"),
            "containers": info.get("Containers"),
            "containers_running": info.get("ContainersRunning"),
            "containers_paused": info.get("ContainersPaused"),
            "containers_stopped": info.get("ContainersStopped"),
            "images": info.get("Images"),
            "storage_driver": info.get("Driver"),
            "swarm_active": swarm_joined,
            "swarm_manager": swarm_manager,
        }, indent=2, ensure_ascii=False)

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_docker_disk_usage(endpoint_id: int | None = None) -> str:
        """Get Docker disk usage (containers, images, volumes, build cache).

        Image layers shared between images are counted once. The images'
        reclaimable_mb is a lower bound: layers shared only among unused
        images are not included. null means Docker did not say.

        Args:
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        df = await client.get(f"/api/endpoints/{eid}/docker/system/df") or {}

        def _size_mb(sizes: Iterable[int | None]) -> float:
            # Docker reports -1 for a size it did not compute.
            return round(sum(max(size or 0, 0) for size in sizes) / 1_048_576, 1)

        def _usage(section: str, legacy: str, *sizes: int | None) -> dict[str, Any]:
            # Docker 29 answers with ready totals and may leave the object
            # lists out. With neither, the numbers are unknown.
            usage = df.get(section)
            if isinstance(usage, dict):
                return {
                    "count": usage.get("TotalCount", 0),
                    "total_mb": _size_mb([usage.get("TotalSize")]),
                }
            if legacy not in df:
                return {"count": None, "total_mb": None}
            return {"count": len(df[legacy] or []), "total_mb": _size_mb(sizes)}

        images = df.get("Images") or []
        containers = df.get("Containers") or []
        volumes = df.get("Volumes") or []
        build_cache = df.get("BuildCache") or []

        def _own_size(image: dict[str, Any]) -> int:
            # What removing this image alone frees; unknown (-1) counts as nothing.
            size, shared = image.get("Size") or 0, image.get("SharedSize") or 0
            return max(size - shared, 0) if size >= 0 and shared >= 0 else 0

        def _reclaimable(section: str, legacy: str, sizes: Iterable[int | None]) -> float | None:
            # The list goes first: Docker 29.0-29.3 reports as the images'
            # Reclaimable the space of those *in use*.
            usage = df.get(section)
            if isinstance(usage, dict) and not isinstance(df.get(legacy), list):
                return _size_mb([usage.get("Reclaimable")])
            return _size_mb(sizes) if legacy in df else None

        layers = df.get("LayersSize")
        image_sizes = [layers] if layers else [i.get("Size") for i in images]
        # A shared cache record is an image layer, counted there already.
        own_cache = [b for b in build_cache if not b.get("Shared")]
        return json.dumps({
            "images": {
                **_usage("ImageUsage", "Images", *image_sizes),
                "reclaimable_mb": _reclaimable(
                    "ImageUsage",
                    "Images",
                    (_own_size(i) for i in images if i.get("Containers", 0) == 0),
                ),
            },
            "containers": _usage(
                "ContainerUsage", "Containers", *(c.get("SizeRw") for c in containers)
            ),
            "volumes": _usage(
                "VolumeUsage", "Volumes", *((v.get("UsageData") or {}).get("Size") for v in volumes)
            ),
            "build_cache": {
                **_usage("BuildCacheUsage", "BuildCache", *(b.get("Size") for b in own_cache)),
                "reclaimable_mb": _reclaimable(
                    "BuildCacheUsage",
                    "BuildCache",
                    (b.get("Size") for b in own_cache if not b.get("InUse")),
                ),
            },
        }, indent=2, ensure_ascii=False)

    @mcp.tool(**DESTROY)
    @tool_error_handler
    async def portainer_docker_prune(
        target: str,
        all_images: bool = False,
        endpoint_id: int | None = None,
    ) -> str:
        """Reclaim disk space: remove stopped containers, unused images or build cache.

        Volumes are never pruned by this tool (that destroys data); use
        portainer_volume_remove for a specific volume. Check
        portainer_docker_disk_usage first to see what is reclaimable.

        Args:
            target: "containers" (all stopped), "images" (dangling only, or
                every unused image with all_images=true) or "build_cache"
            all_images: For target="images": also remove tagged images not
                used by any container (default false — dangling layers only)
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        if target not in _PRUNE_TARGETS:
            raise ValueError(
                f"Invalid target: {target!r}. Must be one of {', '.join(_PRUNE_TARGETS)}"
            )
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        path, deleted_key = _PRUNE_TARGETS[target]
        params: dict[str, str] = {}
        if target == "images":
            params["filters"] = json.dumps({"dangling": ["false" if all_images else "true"]})
        logger.info(
            "AUDIT: Pruning %s on endpoint %d (all_images=%s)", target, eid, all_images
        )
        result: dict[str, Any] = (
            await client.post(
                f"/api/endpoints/{eid}/docker/{path}",
                params=params,
                # Deleting hundreds of layers can take a while.
                timeout=config.long_timeout,
            )
            or {}
        )
        deleted = result.get(deleted_key) or []
        return json.dumps(
            {
                "status": "pruned",
                "target": target,
                "deleted_count": len(deleted),
                "space_reclaimed_mb": round((result.get("SpaceReclaimed") or 0) / 1_048_576, 1),
            },
            indent=2,
            ensure_ascii=False,
        )
