from __future__ import annotations

import json
from typing import Any

import pytest
from mcp.server.fastmcp.exceptions import ToolError

import portainer_mcp.client as client_mod
from portainer_mcp.server import (
    INSTRUCTIONS,
    _ReadOnlyFastMCP,
    create_server,
    lifespan,
    mcp,
)


class _RecordingClient:
    def __init__(self) -> None:
        self.closed = False

    async def close(self) -> None:
        self.closed = True


async def test_lifespan_closes_client_on_clean_exit() -> None:
    stub = _RecordingClient()
    client_mod._client = stub  # type: ignore[assignment]
    async with lifespan(mcp):
        pass
    assert stub.closed is True
    assert client_mod._client is None


async def test_lifespan_closes_client_when_body_raises() -> None:
    stub = _RecordingClient()
    client_mod._client = stub  # type: ignore[assignment]
    with pytest.raises(RuntimeError):
        async with lifespan(mcp):
            raise RuntimeError("boom")
    assert stub.closed is True
    assert client_mod._client is None


async def test_all_53_tools_registered() -> None:
    # Keep the registered surface in sync with the documented tool count
    # (pyproject description / README). Uses the public list_tools() API.
    # Build explicitly: the module-level `mcp` reads the Laravel flag from the
    # ambient environment at import time, before conftest's per-test delenv.
    tools = await create_server(enable_laravel_tools=False).list_tools()
    assert len(tools) == 53
    assert all(t.name.startswith("portainer_") for t in tools)
    names = {t.name for t in tools}
    assert "portainer_laravel_tinker" not in names
    assert "portainer_laravel_errors" not in names


async def test_laravel_flag_adds_two_tools() -> None:
    tools = await create_server(enable_laravel_tools=True).list_tools()
    assert len(tools) == 55
    names = {t.name for t in tools}
    assert {"portainer_laravel_tinker", "portainer_laravel_errors"} <= names


def test_server_instructions_are_set() -> None:
    assert mcp.instructions == INSTRUCTIONS
    # The guide must steer toward services on Swarm and inspect-before-update.
    assert "portainer_stack_inspect" in INSTRUCTIONS
    assert "portainer_services_list" in INSTRUCTIONS
    assert "[REDACTED]" in INSTRUCTIONS
    # Swarm detection must point at the manager-based answer, and registry
    # handling at the auto-match + registry_id=0 opt-out (both changed in 0.8.0).
    assert "default_endpoint.swarm" in INSTRUCTIONS
    assert "swarm_active" not in INSTRUCTIONS
    assert "registry_id=0" in INSTRUCTIONS
    # Window answers: the guide must name the fields that say "incomplete",
    # including the ones laravel_errors nests per container and source.
    for field in (
        "truncation_reason",
        "containers_failed",
        "failure_reasons",
        "groups_truncated",
        "timezone_source",
    ):
        assert field in INSTRUCTIONS


# The one list that decides what PORTAINER_READ_ONLY leaves out. A new tool that
# can change anything must be added here and registered with a non-READ class.
_MUTATING = {
    f"portainer_{name}"
    for name in (
        "stack_deploy stack_update stack_delete stack_start stack_stop "
        "container_start container_stop container_restart container_remove container_exec "
        "service_update service_rollback image_pull image_remove volume_create volume_remove "
        "network_create network_remove network_connect network_disconnect docker_prune "
        "laravel_tinker"
    ).split()
}


async def test_tool_annotations_split_reads_from_mutations() -> None:
    tools = {t.name: t for t in await create_server(enable_laravel_tools=True).list_tools()}
    hints = {name: t.annotations for name, t in tools.items()}
    assert all(h is not None for h in hints.values())
    assert {n for n, h in hints.items() if h and not h.readOnlyHint} == _MUTATING
    for name in ("stack_delete", "volume_remove", "container_exec", "docker_prune", "stack_update"):
        hint = hints[f"portainer_{name}"]
        assert hint is not None and hint.destructiveHint is True
    for name in ("image_pull", "container_start", "stack_deploy"):
        hint = hints[f"portainer_{name}"]
        assert hint is not None and hint.destructiveHint is False


async def test_read_only_server_has_no_mutating_tool() -> None:
    full = {t.name for t in await create_server(enable_laravel_tools=True).list_tools()}
    server = create_server(enable_laravel_tools=True, read_only=True)
    assert {t.name for t in await server.list_tools()} == full - _MUTATING
    assert server.instructions is not None
    assert server.instructions.startswith("This server runs in read-only mode")
    with pytest.raises(ToolError, match="Unknown tool"):
        await server.call_tool("portainer_stack_delete", {"stack_id": 1})


async def test_read_only_server_drops_tools_that_do_not_declare_themselves() -> None:
    server = _ReadOnlyFastMCP("t")

    @server.tool()
    def undeclared() -> str:
        return ""

    assert await server.list_tools() == []


async def test_results_are_plain_json_text_without_an_escaped_copy() -> None:
    server = create_server(enable_laravel_tools=True)
    assert all(t.outputSchema is None for t in await server.list_tools())
    # A validation error needs no client.
    result: Any = await server.call_tool("portainer_stack_inspect", {"stack_id": 0})
    assert not isinstance(result, tuple)  # (content, structuredContent) otherwise
    assert json.loads(result[0].text)["error"] == "Validation error"
