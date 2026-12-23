"""Disk usage arithmetic and volume removal against Docker's documented behaviour."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from mcp.server.fastmcp import FastMCP

import portainer_mcp.client as client_mod
from portainer_mcp.tools import system, volumes

_MB = 1_048_576


class _DockerClient:
    def __init__(
        self, df: dict[str, Any] | None = None, volume_names: tuple[str, ...] = ()
    ) -> None:
        self.df = df
        self.volume_names = volume_names
        self.deleted: list[tuple[str, Any]] = []

    async def get(self, path: str, **kwargs: Any) -> Any:
        if path.endswith("/system/df"):
            return self.df
        name = path.rsplit("/volumes/", 1)[1]
        if name not in self.volume_names:
            request = httpx.Request("GET", "https://x")
            raise httpx.HTTPStatusError(
                "no such volume", request=request, response=httpx.Response(404, request=request)
            )
        return {"Name": name}

    async def delete(self, path: str, **kwargs: Any) -> None:
        self.deleted.append((path.rsplit("/", 1)[1], kwargs.get("params")))


async def _call(fake: _DockerClient, tool: str, /, **arguments: Any) -> Any:
    mcp = FastMCP("t")
    system.register(mcp)
    volumes.register(mcp)
    client_mod._client = fake  # type: ignore[assignment]
    result: Any = await mcp.call_tool(f"portainer_{tool}", arguments)
    content = result[0] if isinstance(result, tuple) else result
    return json.loads(content[0].text)


def _image(size: int, shared: int | None = None, containers: int = 0) -> dict[str, Any]:
    image = {"Size": size * _MB, "Containers": containers}
    if shared is not None:
        image["SharedSize"] = shared * _MB if shared >= 0 else shared
    return image


@pytest.mark.parametrize(
    ("df", "total", "reclaimable"),
    [
        # Ten builds on one 1000 MB base, one of them in use.
        (
            {
                "LayersSize": 1100 * _MB,
                "Images": [_image(1010, 1000, containers=int(i == 0)) for i in range(10)],
            },
            1100.0,
            90.0,
        ),
        ({"Images": [_image(10), _image(5, containers=1)]}, 15.0, 10.0),
        ({"LayersSize": 0, "Images": [_image(10)]}, 10.0, 10.0),
        ({"LayersSize": 20 * _MB, "Images": [_image(10, -1), _image(10, 4)]}, 20.0, 6.0),
    ],
)
async def test_disk_usage_counts_shared_layers_once(
    df: dict[str, Any], total: float, reclaimable: float
) -> None:
    body = await _call(_DockerClient(df), "docker_disk_usage")
    assert body["images"] == {
        "count": len(df["Images"]),
        "total_mb": total,
        "reclaimable_mb": reclaimable,
    }


async def test_forced_removal_of_a_missing_volume_is_an_error() -> None:
    fake = _DockerClient(volume_names=("data",))
    body = await _call(fake, "volume_remove", volume_name="dta", force=True)
    assert body["error"] == "Portainer API error (404)"
    assert fake.deleted == []
    body = await _call(fake, "volume_remove", volume_name="data", force=True)
    assert body == {"status": "removed", "volume_name": "data"}
    assert fake.deleted == [("data", {"force": "true"})]


async def test_disk_usage_reads_docker_29_totals() -> None:
    usage = {"TotalCount": 3, "TotalSize": 30 * _MB, "Reclaimable": 12 * _MB}
    df = {
        "ImageUsage": usage,
        "ContainerUsage": {},  # Go omits zeroes
        "VolumeUsage": usage,
        # API 1.52 still sends the old lists next to the totals.
        "Images": None,
        "BuildCache": None,
    }
    body = await _call(_DockerClient(df), "docker_disk_usage")
    assert body["images"] == {"count": 3, "total_mb": 30.0, "reclaimable_mb": 12.0}
    assert body["containers"] == {"count": 0, "total_mb": 0.0}
    assert body["volumes"] == {"count": 3, "total_mb": 30.0}
    assert body["build_cache"] == {"count": 0, "total_mb": 0.0, "reclaimable_mb": 0.0}


async def test_disk_usage_does_not_trust_docker_29_reclaimable_images() -> None:
    """Docker 29.0-29.3 puts the size of the images in use there."""
    df = {
        "ImageUsage": {"TotalCount": 2, "TotalSize": 10_000 * _MB, "Reclaimable": 9_000 * _MB},
        "Images": [
            {"Size": 9_000 * _MB, "SharedSize": 0, "Containers": 1},
            {"Size": 1_000 * _MB, "SharedSize": 0, "Containers": 0},
        ],
    }
    body = await _call(_DockerClient(df), "docker_disk_usage")
    assert body["images"] == {"count": 2, "total_mb": 10_000.0, "reclaimable_mb": 1_000.0}


async def test_disk_usage_unknown_is_not_zero() -> None:
    body = await _call(_DockerClient({}), "docker_disk_usage")
    assert body["images"] == {"count": None, "total_mb": None, "reclaimable_mb": None}
    assert body["volumes"] == {"count": None, "total_mb": None}


async def test_build_cache_excludes_records_shared_with_images() -> None:
    cache = [
        {"Size": 20 * _MB, "Shared": True},
        {"Size": 10 * _MB, "Shared": False},
        {"Size": 5 * _MB, "InUse": True},
    ]
    body = await _call(_DockerClient({"BuildCache": cache}), "docker_disk_usage")
    assert body["build_cache"] == {"count": 3, "total_mb": 15.0, "reclaimable_mb": 10.0}
