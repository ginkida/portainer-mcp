"""How each tool is registered: MCP behaviour hints and output mode.

Every tool states what it does to the infrastructure by unpacking one of these
into ``@mcp.tool(...)``. Clients use the hints to decide what may run without
a confirmation, and ``PORTAINER_READ_ONLY`` registers exactly the ``READ``
tools (``server._ReadOnlyFastMCP``), so a wrong class here is a safety bug.

``structured_output=False``: the tools return a JSON *string*. Left alone,
FastMCP also wraps it as ``{"result": "<escaped JSON>"}``, and clients that
prefer structured content then show the model every quote and newline escaped.
"""

from __future__ import annotations

from typing import TypedDict

from mcp.types import ToolAnnotations


class ToolOptions(TypedDict):
    annotations: ToolAnnotations
    structured_output: bool


def _options(
    *,
    read_only: bool = False,
    destructive: bool = False,
    idempotent: bool = False,
    open_world: bool = False,
) -> ToolOptions:
    return {
        "annotations": ToolAnnotations(
            readOnlyHint=read_only,
            destructiveHint=destructive,
            idempotentHint=read_only or idempotent,
            openWorldHint=open_world,
        ),
        "structured_output": False,
    }


# Changes nothing in Portainer or Docker.
READ = _options(read_only=True)
# Adds something or brings it up; nothing existing is lost or interrupted.
CREATE = _options()
ENSURE = _options(idempotent=True)
# Talks to an image registry outside the managed infrastructure.
PULL = _options(idempotent=True, open_world=True)
# Removes, replaces or interrupts something that exists.
DESTROY = _options(destructive=True)
# Runs caller-supplied code: anything can happen.
EXECUTE = _options(destructive=True, open_world=True)
