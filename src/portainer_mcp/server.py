from __future__ import annotations

import logging
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.fastmcp import FastMCP

from .client import close_client
from .config import laravel_tools_enabled, read_only_mode
from .tools import (
    auth,
    containers,
    endpoints,
    images,
    laravel,
    networks,
    stacks,
    swarm,
    system,
    users,
    volumes,
)

# Shown to the MCP client as server instructions — a short operating guide
# that steers an agent toward the right tool for this kind of infrastructure.
INSTRUCTIONS = """\
Portainer MCP: manages Docker endpoints (Swarm clusters and standalone hosts) \
through Portainer's API. Every tool returns JSON; mutating tools are audit-logged.

How to work:
- Start with portainer_status: authenticated false means the credentials were \
rejected and every other tool will fail. default_endpoint.swarm is true only on a Swarm \
manager, where the service tools work (a worker reports swarm_role "worker" — treat \
it like a standalone host). On a manager, think in services and tasks, not \
containers: use portainer_stack_status, portainer_services_list, \
portainer_service_tasks and portainer_service_logs first; containers are transient \
task instances. If portainer_containers_list reports a node for a container, pass \
it as node to the other container tools.
- A "Connection error" that says the request was sent, a stack left in status \
"deploying", or an exec with truncation_reason are not failures: the operation may \
still be running. Check the state before repeating it.
- For a time range, pass since to portainer_container_logs_grep or \
portainer_stack_logs_errors, or pass both since and until to portainer_service_logs. \
A window answer is complete only when truncated is false and no source failed: \
check truncation_reason (idle_timeout / time_limit / stream_error mean the stream \
stalled or broke and the lines are partial), first_ts / last_ts against the range \
you asked for, and containers_failed / failure_reasons. services_not_running in \
portainer_stack_logs_errors names services that had no container to read. When enabled, \
portainer_laravel_errors groups exceptions from stderr and the current Laravel log \
file for the same window; its coverage is per container and source \
(containers.*.sources.*.status / error / truncation_reason), groups_truncated \
covers the group list, and timezone_source says how the log file's timestamps \
were placed.
- Before editing a stack, ALWAYS call portainer_stack_inspect (with reveal_env=true \
if you intend to resend the compose file) and base your change on the current \
file. Values shown as [REDACTED] are masked credentials — never write them back.
- portainer_stack_update preserves the stack's Env variables automatically; use its \
env / env_remove arguments to change them, and pull_image=true to roll out a new \
build of a :latest image. A plain redeploy reuses the images already on the nodes.
- To restart or re-pull a single Swarm service, use portainer_service_update \
(force_restart / image / replicas) instead of touching its containers; \
portainer_service_rollback undoes the last update. After any rollout call \
portainer_stack_wait / portainer_service_wait to confirm it converged instead of \
polling by hand: converged false with timed_out false is a failed rollout (see \
reason), and rolled_back true means the previous version is running. Cron-driven \
services (cron: true) rest at 0 replicas — judge them by last_run_state, not by replicas.
- Registry credentials come from Portainer, never from the user: image_pull and \
service_update pick the configured registry matching the image host automatically \
(the result's credentials field says which); pass registry_id explicitly when the \
label reports an ambiguous host. The ID must match the image host and registry URL \
path on that endpoint. Use registry_id=0 to pull anonymously when a stored token \
is stale. Never ask for registry passwords.
"""

READ_ONLY_INSTRUCTIONS = """\
This server runs in read-only mode (PORTAINER_READ_ONLY): tools that deploy, update, \
start, stop, remove, pull or exec are not available, whatever the notes below say. \
Report the change you would make instead of looking for another way to apply it.

"""


class _ReadOnlyFastMCP(FastMCP):
    """Registers only tools declared read-only; an undeclared tool is left out."""

    def add_tool(self, *args: Any, **kwargs: Any) -> None:
        annotations = kwargs.get("annotations")
        if annotations is not None and annotations.readOnlyHint is True:
            super().add_tool(*args, **kwargs)


@asynccontextmanager
async def lifespan(_: FastMCP) -> AsyncIterator[None]:
    try:
        yield
    finally:
        # Always release the httpx client, even on an error-driven shutdown,
        # so connections / file descriptors don't leak.
        await close_client()


def create_server(*, enable_laravel_tools: bool, read_only: bool = False) -> FastMCP:
    """Build the FastMCP app and register every tool group.

    The Laravel helpers are opt-in (PORTAINER_ENABLE_LARAVEL_TOOLS): on a
    non-Laravel infrastructure they only add noise to the tool list. With
    ``read_only`` (PORTAINER_READ_ONLY) every tool that can change anything is
    left out, so the client never sees it.
    """
    server: FastMCP
    if read_only:
        server = _ReadOnlyFastMCP(
            "portainer", instructions=READ_ONLY_INSTRUCTIONS + INSTRUCTIONS, lifespan=lifespan
        )
    else:
        server = FastMCP("portainer", instructions=INSTRUCTIONS, lifespan=lifespan)
    auth.register(server)
    endpoints.register(server)
    stacks.register(server)
    containers.register(server)
    swarm.register(server)
    images.register(server)
    volumes.register(server)
    networks.register(server)
    system.register(server)
    users.register(server)
    if enable_laravel_tools:
        laravel.register(server)
    return server


mcp = create_server(enable_laravel_tools=laravel_tools_enabled(), read_only=read_only_mode())


def main() -> None:
    # Configure logging at startup rather than import time, so embedding the
    # package as a library doesn't hijack the root logger.
    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
