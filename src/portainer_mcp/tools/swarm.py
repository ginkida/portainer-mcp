from __future__ import annotations

import asyncio
import heapq
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable
from contextlib import aclosing
from typing import Any, NamedTuple
from urllib.parse import quote

import httpx
from mcp.server.fastmcp import FastMCP

from ..client import PortainerClient, get_client
from ..config import get_config
from ..errors import (
    _MAX_REDACT_CHARS,
    PortainerResponseError,
    redact_env_strings,
    redact_secrets,
    resolve_endpoint,
    tool_error_handler,
    validate_id,
)
from .containers import (
    _STACK_NAME_RE,
    _container_labels,
    _is_not_swarm_manager,
    _log_params,
    _read_tail_logs,
)
from .hints import DESTROY, READ
from .images import (
    ANONYMOUS_REGISTRY,
    CRED_AMBIGUOUS,
    _validate_image_ref,
    registry_auth_headers,
)
from .logs import (
    _DEFAULT_LOG_BYTES,
    _DEFAULT_LOG_MATCHES,
    _MAX_LOG_CHARS,
    _clamp_bytes,
    _clamp_matches,
    _docker_window_lines,
    _iso_ns,
    _LogCoverage,
    _LogWindow,
)
from .stacks import _STACK_STATUS, _deployment_error

logger = logging.getLogger(__name__)

# Swarm service / node identifiers: a 25-char ID or a service name
# (`stack_service`). Same alphabet as container ids.
_SERVICE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,127}$")
_STACK_NAMESPACE_LABEL = "com.docker.stack.namespace"
# swarm-cronjob (crazymax/swarm-cronjob) marks the services it drives with
# these labels. Such a service sits at 0 running replicas between runs and
# Swarm records every run as an "update" that then "pauses" when the task
# exits — normal for a cron job, alarming for anything else. Health for
# them is judged on the outcome of the latest run instead.
_CRON_ENABLE_LABEL = "swarm.cronjob.enable"
_CRON_SCHEDULE_LABEL = "swarm.cronjob.schedule"
# Bounds for the task listings: `docker service ps` history is 5 tasks per
# slot by default, but a long-lived busy stack can still accumulate thousands.
_MAX_TASKS = 500
_DEFAULT_TASKS = 50
_RECENT_TASK_ERRORS = 5
# Task states that mean "this task instance is dead and Swarm knows why".
_TASK_FAILURE_STATES = frozenset({"failed", "rejected", "orphaned"})
# Task states before the container runs (or is refused).
_TASK_STARTING_STATES = frozenset(
    {"new", "pending", "assigned", "accepted", "preparing", "ready", "starting"}
)
# Desired states of a task Swarm still wants: "ready" is a replacement that
# waits out the restart delay.
_TASK_LIVE_STATES = frozenset({"ready", "running"})
# A replaced failure this old is history, not a symptom.
_RECENT_FAILURE_SECONDS = 600
# Service IDs per /tasks request: 40 x 25-char ids keep the query string
# around 1 KB, well under the 8 KB request-line limit of common proxies.
_TASK_FILTER_CHUNK = 40
_TIMESTAMP_RE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?")
# `node.labels.disk == ssd`
_CONSTRAINT_RE = re.compile(r"\s*([\w.\-]+)\s*(==|!=)\s*(.*?)\s*")
_UPTIME_RE = re.compile(r"Up (?:(\d+) seconds?|Less than a second)\b")
_HEALTH_RE = re.compile(r"\((?:health: )?(healthy|unhealthy|starting)\)")
# UpdateStatus.State values that mean "the rollout stopped and needs a human".
_UPDATE_STUCK_STATES = frozenset({"paused", "rollback_paused"})
_UPDATE_IN_PROGRESS_STATES = frozenset({"updating", "rollback_started"})
# Wait tools: poll interval and the bounds of the caller's deadline. The
# ceiling is config.long_timeout so a wait can never outlive one MCP call
# budget; the floor keeps a "0-second wait" from degenerating into a single
# sample that always reports "timed out".
_WAIT_POLL_SECONDS = 3.0
_MIN_WAIT_SECONDS = 5
_DEFAULT_WAIT_SECONDS = 120
# A sample proves a rollout only if nothing changed for this long: right after
# an update is accepted the old tasks still run and no update is reported yet,
# and a crashing task is "running" too between two restarts. The longer bound
# applies once a replica of the current version has failed recently.
_SETTLE_SECONDS = 5
_SETTLE_AFTER_FAILURE_SECONDS = 30
# Timestamps older than this are trusted despite clocks that disagree.
_CLOCK_MARGIN_SECONDS = 60
# Attempts to read Portainer's deployment status before a wait goes on without.
_DEPLOYMENT_READS = 2


def _now() -> float:
    """This host's clock, compared with Docker's timestamps."""
    return time.time()


def _validate_service_id(service_id: str) -> None:
    if not _SERVICE_ID_RE.fullmatch(service_id):
        raise ValueError(
            f"Invalid service_id: {service_id!r}. Must be alphanumeric with _ . - only"
        )


def _short(value: Any, n: int = 12) -> Any:
    return value[:n] if isinstance(value, str) else value


def _split_image(image: Any) -> tuple[Any, str | None]:
    """``repo:tag@sha256:...`` -> (``repo:tag``, digest)."""
    if not isinstance(image, str) or "@" not in image:
        return image, None
    ref, _, digest = image.partition("@")
    return ref, digest


def _service_mode(spec: dict[str, Any]) -> tuple[str, int | None]:
    """(``replicated`` | ``global`` | ``replicated-job`` | ..., desired replicas)."""
    mode = spec.get("Mode") or {}
    if "Replicated" in mode:
        return "replicated", int((mode.get("Replicated") or {}).get("Replicas", 0) or 0)
    if "Global" in mode:
        return "global", None
    if "ReplicatedJob" in mode:
        return "replicated-job", int(
            (mode.get("ReplicatedJob") or {}).get("TotalCompletions", 0) or 0
        )
    if "GlobalJob" in mode:
        return "global-job", None
    return "unknown", None


def _is_cron(spec: dict[str, Any]) -> bool:
    labels = spec.get("Labels") or {}
    return str(labels.get(_CRON_ENABLE_LABEL, "")).lower() == "true"


def _task_summary(task: dict[str, Any], hostnames: dict[str, str]) -> dict[str, Any]:
    status = task.get("Status") or {}
    container_status = status.get("ContainerStatus") or {}
    spec = task.get("Spec") or {}
    image, _ = _split_image((spec.get("ContainerSpec") or {}).get("Image"))
    node_id = task.get("NodeID")
    return {
        "id": _short(task.get("ID")),
        "slot": task.get("Slot"),
        "node_id": _short(node_id),
        "node": hostnames.get(node_id or "", None),
        "desired_state": task.get("DesiredState"),
        "state": status.get("State"),
        "message": status.get("Message"),
        "error": status.get("Err"),
        "timestamp": status.get("Timestamp"),
        "container_id": _short(container_status.get("ContainerID")),
        "exit_code": container_status.get("ExitCode"),
        "image": image,
    }


def _ts_key(task: dict[str, Any]) -> tuple[str, str]:
    """Sortable key for ``Status.Timestamp``.

    Go prints RFC 3339 with trailing fractional zeros trimmed, so plain
    string comparison misorders timestamps within one second (``:00Z`` >
    ``:00.5Z``). Normalise the fraction to 9 digits before comparing.
    """
    raw = str((task.get("Status") or {}).get("Timestamp") or "")
    m = _TIMESTAMP_RE.match(raw)
    if not m:
        return ("", raw)
    return (m.group(1), (m.group(2) or "").ljust(9, "0"))


def _age(timestamp: Any) -> float | None:
    """Seconds since a Docker timestamp; negative when Docker's clock is ahead."""
    try:
        return _now() - _iso_ns(timestamp) / 1_000_000_000
    except (TypeError, ValueError):
        return None


def _sort_tasks(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`docker service ps` order: by slot, newest task first within a slot.

    Two stable sorts: newest-first by timestamp, then ascending by slot.
    """
    by_time = sorted(tasks, key=_ts_key, reverse=True)
    return sorted(by_time, key=lambda t: t.get("Slot") or 0)


def _task_state(task: dict[str, Any]) -> str:
    return str((task.get("Status") or {}).get("State") or "")


def _is_running(task: dict[str, Any]) -> bool:
    return task.get("DesiredState") == "running" and _task_state(task) == "running"


def _is_failure(task: dict[str, Any]) -> bool:
    status = task.get("Status") or {}
    return bool(status.get("Err")) or _task_state(task) in _TASK_FAILURE_STATES


def _latest_task(tasks: list[dict[str, Any]]) -> dict[str, Any] | None:
    return max(tasks, key=_ts_key) if tasks else None


def _without_empty(value: Any) -> Any:
    """``value`` minus empty fields, which Docker prints or omits at will."""
    if isinstance(value, dict):
        return {k: v for k, raw in value.items() if (v := _without_empty(raw))}
    if isinstance(value, list):
        return [_without_empty(v) for v in value]
    return value


def _runs_current_spec(svc: dict[str, Any], task: dict[str, Any]) -> bool:
    """Whether the task was created from the service's present task template.

    Same comparison Swarm uses to pick the tasks an update must replace.
    Placement is left out: a change there keeps the tasks that still satisfy
    it. So is Runtime, which Docker prints for the service only, and so are
    networks the task does not list: Docker 29 copies the deprecated
    Spec.Networks into the service's template, not into its tasks. Without
    both specs there is nothing to object to.
    """
    wanted, actual = (svc.get("Spec") or {}).get("TaskTemplate"), task.get("Spec")
    if not wanted or not actual:
        return True
    ignored = {"Placement": None, "Runtime": None}
    if not actual.get("Networks"):
        ignored["Networks"] = None
    return bool(_without_empty({**wanted, **ignored}) == _without_empty({**actual, **ignored}))


def _current_run(svc: dict[str, Any], tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A job's tasks of its present iteration; every task of anything else.

    Completed tasks of earlier runs stay in the listing. Go omits a zero Index.
    """
    if not isinstance(svc.get("JobStatus"), dict):
        return tasks

    def iteration(holder: dict[str, Any]) -> Any:
        return (holder.get("JobIteration") or {}).get("Index", 0)

    current = iteration(svc["JobStatus"])
    return [t for t in tasks if iteration(t) == current]


def _may_run_on(node: dict[str, Any], constraints: list[str]) -> bool:
    """Whether a node satisfies the placement constraints, as far as we can tell.

    Swarm's rules: names of labels and values ignore case, a missing label is
    an empty string. A constraint of another kind (node.ip, the platform's
    architecture) is taken as satisfied.
    """
    spec, description = node.get("Spec") or {}, node.get("Description") or {}
    facts = {
        "node.id": node.get("ID"),
        "node.hostname": description.get("Hostname"),
        "node.role": spec.get("Role"),
        "node.platform.os": (description.get("Platform") or {}).get("OS"),
    }
    labels = {
        "node.labels.": spec.get("Labels") or {},
        "engine.labels.": (description.get("Engine") or {}).get("Labels") or {},
    }
    for constraint in constraints:
        m = _CONSTRAINT_RE.fullmatch(constraint)
        if m is None:
            continue
        key, operator, wanted = m[1].lower(), m[2], m[3].lower()
        actual = facts.get(key)
        for prefix, values in labels.items():
            if key.startswith(prefix):
                lowered = {str(name).lower(): value for name, value in values.items()}
                actual = lowered.get(key[len(prefix) :], "")
        if actual is not None and (str(actual).lower() == wanted) != (operator == "=="):
            return False
    return True


def _global_replicas(
    tasks: list[dict[str, Any]], nodes: list[dict[str, Any]], constraints: list[str]
) -> int:
    """How many nodes a global service should run on.

    Read off its tasks, because Swarm creates them only on nodes that satisfy
    the placement constraints. A node whose newest task failed counts even if
    no replacement follows (restart limit), unless it is known to be drained,
    down or excluded by the present constraints.
    """
    unavailable = {
        n.get("ID")
        for n in nodes
        if (n.get("Status") or {}).get("State") != "ready"
        or (n.get("Spec") or {}).get("Availability") != "active"
        or not _may_run_on(n, constraints)
    }
    newest = {t.get("NodeID"): t for t in sorted(tasks, key=_ts_key)}
    live = {t.get("NodeID") for t in tasks if t.get("DesiredState") in _TASK_LIVE_STATES}
    failed = {node for node, t in newest.items() if _task_state(t) in ("failed", "rejected")}
    return len(live | (failed - unavailable))


def _slot(task: dict[str, Any]) -> Any:
    """What a replacement task takes over: the slot, or the node if global."""
    return task.get("Slot") or task.get("NodeID")


def _finished_slots(svc: dict[str, Any], tasks: list[dict[str, Any]]) -> set[Any]:
    """Slots whose container did its work and is not meant to run again.

    That is a migration-like service: with restart condition ``none`` or
    ``on-failure`` Swarm leaves a task that exited with 0 alone. A service
    that publishes ports is a server, and its exit is an outage.
    """
    spec = svc.get("Spec") or {}
    if any((part or {}).get("Ports") for part in (svc.get("Endpoint"), spec.get("EndpointSpec"))):
        return set()
    template = spec.get("TaskTemplate") or {}
    if (template.get("RestartPolicy") or {}).get("Condition") not in ("none", "on-failure"):
        return set()
    newest = {_slot(t): t for t in sorted(tasks, key=_ts_key)}
    return {
        slot
        for slot, t in newest.items()
        if _task_state(t) == "complete" and not _is_failure(t) and _runs_current_spec(svc, t)
    }


def _recent_failures(
    svc: dict[str, Any], tasks: list[dict[str, Any]], summary: dict[str, Any], *, healthy: bool
) -> list[dict[str, Any]]:
    """Failed tasks that still say something about the service.

    Swarm keeps the last few tasks per slot, so a service that recovered days
    ago still carries its old failures. One is dropped when a newer good task
    took over its slot, and it is either old or of a version that no longer
    runs. A recent failure of the running version is a crash loop, however
    fresh the good task; after an automatic rollback the failures of the
    rejected version are the explanation.
    """
    good_states = _good_states_for(summary)
    good: dict[Any, dict[str, Any]] = {}
    for t in sorted(tasks, key=_ts_key):
        if _task_state(t) in good_states and not _is_failure(t):
            good[_slot(t)] = t
    # A healthy service has all its slots covered: a failure elsewhere is from
    # a slot that was scaled away.
    fallback = _latest_task(list(good.values())) if healthy else None

    def is_history(t: dict[str, Any]) -> bool:
        successor = good.get(_slot(t), fallback)
        if successor is None or _ts_key(t) > _ts_key(successor):
            return False
        if not _runs_current_spec(svc, t):
            return not summary.get("rolled_back")
        age = _age((t.get("Status") or {}).get("Timestamp"))
        return age is None or age >= _RECENT_FAILURE_SECONDS

    failures = [t for t in tasks if _is_failure(t) and not is_history(t)]
    failures.sort(key=_ts_key, reverse=True)
    return failures[:_RECENT_TASK_ERRORS]


def _service_summary(
    svc: dict[str, Any],
    svc_tasks: list[dict[str, Any]],
    nodes: list[dict[str, Any]],
) -> dict[str, Any]:
    svc_tasks = _current_run(svc, svc_tasks)
    spec = svc.get("Spec") or {}
    container_spec = (spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}
    image, digest = _split_image(container_spec.get("Image"))
    mode, desired = _service_mode(spec)
    if mode == "global":
        placement = (spec.get("TaskTemplate") or {}).get("Placement") or {}
        desired = _global_replicas(svc_tasks, nodes, placement.get("Constraints") or [])
    elif mode == "global-job":
        desired = len({t.get("NodeID") for t in svc_tasks})
    labels = spec.get("Labels") or {}
    ports = []
    for p in (svc.get("Endpoint") or {}).get("Ports") or []:
        ports.append(
            {
                "published": p.get("PublishedPort"),
                "target": p.get("TargetPort"),
                "protocol": p.get("Protocol"),
                "mode": p.get("PublishMode"),
            }
        )
    update_status = svc.get("UpdateStatus") or {}
    running = [t for t in svc_tasks if _is_running(t)]
    summary: dict[str, Any] = {
        "id": _short(svc.get("ID")),
        "name": spec.get("Name"),
        "stack": labels.get(_STACK_NAMESPACE_LABEL),
        "image": image,
        "image_digest": digest,
        "mode": mode,
        "replicas_running": len(running),
        "replicas_desired": desired,
        "ports": ports,
        "update_status": update_status.get("State"),
        "update_message": update_status.get("Message"),
        "created_at": svc.get("CreatedAt"),
        "updated_at": svc.get("UpdatedAt"),
    }
    if mode.endswith("-job"):
        summary["tasks_completed"] = sum(1 for t in svc_tasks if _task_state(t) == "complete")
    if _is_cron(spec):
        latest = _latest_task(svc_tasks)
        status = (latest or {}).get("Status") or {}
        summary["cron"] = True
        summary["cron_schedule"] = labels.get(_CRON_SCHEDULE_LABEL)
        summary["last_run_at"] = status.get("Timestamp")
        summary["last_run_state"] = status.get("State")
        summary["last_run_exit_code"] = (status.get("ContainerStatus") or {}).get("ExitCode")
        summary["last_run_error"] = status.get("Err")
    elif not mode.endswith("-job"):
        outdated = sum(1 for t in running if not _runs_current_spec(svc, t))
        if outdated:
            summary["replicas_outdated"] = outdated
        if finished := _finished_slots(svc, svc_tasks):
            summary["replicas_finished"] = len(finished)
            if mode == "global":
                summary["replicas_desired"] += len(finished)
        # Swarm drops PreviousSpec when it rolls back by itself; a requested
        # rollback ends in the same state but keeps it.
        if update_status.get("State") == "rollback_completed" and not svc.get("PreviousSpec"):
            summary["rolled_back"] = True
    return summary


def _service_healthy(summary: dict[str, Any]) -> bool:
    """What "healthy" means per kind of service.

    - cron (swarm-cronjob): the latest run did not fail — 0 running replicas
      and a "paused" update are its normal resting state;
    - jobs: enough tasks of the current run reached ``complete`` (a finished
      job is not "0/1");
    - everything else: running >= desired and no paused update. Replicas that
      finished for good count as running, and an update is also "paused" by
      their early exit. A completed
      automatic rollback is healthy too — the previous version does run — and
      is told apart by ``rolled_back``.
    """
    if summary.get("cron"):
        state = summary.get("last_run_state")
        if state is None:
            return True  # never ran yet — nothing has failed
        exit_code = summary.get("last_run_exit_code")
        return (
            state not in _TASK_FAILURE_STATES
            and not summary.get("last_run_error")
            and exit_code in (0, None)
        )
    desired = summary["replicas_desired"]
    if _all_finished(summary):
        return True
    if summary["update_status"] in _UPDATE_STUCK_STATES:
        return False
    if desired is None or (desired == 0 and summary["mode"].startswith("global")):
        return False  # a global service without a single task runs nowhere
    if summary["mode"].endswith("-job"):
        return bool(summary["tasks_completed"] >= desired)
    return bool(summary["replicas_running"] + summary.get("replicas_finished", 0) >= desired)


def _all_finished(summary: dict[str, Any]) -> bool:
    return bool(0 < (summary["replicas_desired"] or 0) <= summary.get("replicas_finished", 0))


def _good_states_for(summary: dict[str, Any]) -> frozenset[str]:
    if summary.get("cron") or summary["mode"].endswith("-job"):
        return frozenset({"complete"})
    if "replicas_finished" in summary:
        return frozenset({"running", "complete"})
    return frozenset({"running"})


def _service_report(
    svc: dict[str, Any], svc_tasks: list[dict[str, Any]], nodes: list[dict[str, Any]]
) -> dict[str, Any]:
    """One service's summary plus health and recent failures (for wait/status)."""
    report = _service_summary(svc, svc_tasks, nodes)
    svc_tasks = _current_run(svc, svc_tasks)
    healthy = _service_healthy(report)
    youngest = _latest_task([t for t in svc_tasks if _is_running(t)])
    if youngest is not None:
        report["running_since"] = youngest["Status"].get("Timestamp")
    hostnames = _hostnames(nodes)
    failures = _recent_failures(svc, svc_tasks, report, healthy=healthy)
    report["healthy"] = healthy
    report["recent_task_errors"] = [_task_summary(t, hostnames) for t in failures]
    return report


def _redact_service(svc: dict[str, Any]) -> dict[str, Any]:
    """Mask credential-looking Env values in Spec and PreviousSpec."""
    for key in ("Spec", "PreviousSpec"):
        spec = svc.get(key)
        if not isinstance(spec, dict):
            continue
        container_spec = (spec.get("TaskTemplate") or {}).get("ContainerSpec")
        if isinstance(container_spec, dict) and isinstance(container_spec.get("Env"), list):
            container_spec["Env"] = redact_env_strings(container_spec["Env"])
    return svc


async def _nodes(client: PortainerClient, eid: int) -> list[dict[str, Any]]:
    """Swarm node list; tolerant — a failure degrades to "no node info"."""
    try:
        nodes = await client.get(f"/api/endpoints/{eid}/docker/nodes")
    except Exception as exc:
        logger.debug("Node listing failed on endpoint %d: %s", eid, exc)
        return []
    return [n for n in (nodes or []) if isinstance(n, dict)]


def _hostnames(nodes: list[dict[str, Any]]) -> dict[str, str]:
    """``node id -> hostname``."""
    out: dict[str, str] = {}
    for n in nodes:
        hostname = (n.get("Description") or {}).get("Hostname")
        if n.get("ID") and hostname:
            out[n["ID"]] = hostname
    return out


async def _tasks_for_services(
    client: PortainerClient, eid: int, service_ids: list[str]
) -> list[dict[str, Any]]:
    """Tasks of the given services, fetched in bounded-size filter chunks so
    a cluster with hundreds of services can't produce an over-long URL."""
    out: list[dict[str, Any]] = []
    for start in range(0, len(service_ids), _TASK_FILTER_CHUNK):
        chunk = service_ids[start : start + _TASK_FILTER_CHUNK]
        tasks = await client.get(
            f"/api/endpoints/{eid}/docker/tasks",
            params={"filters": json.dumps({"service": chunk})},
        )
        out.extend(t for t in (tasks or []) if isinstance(t, dict))
    return out


def _group_by_service(tasks: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for t in tasks:
        grouped.setdefault(str(t.get("ServiceID")), []).append(t)
    return grouped


async def _load_service(
    client: PortainerClient, eid: int, service_id: str
) -> tuple[dict[str, Any], dict[str, Any], int]:
    """``(service, spec, version index)`` for a read-modify-write update."""
    svc = await client.get(f"/api/endpoints/{eid}/docker/services/{service_id}")
    if not isinstance(svc, dict) or not isinstance(svc.get("Spec"), dict):
        raise ValueError(f"Service {service_id!r} not found or returned no spec")
    version = (svc.get("Version") or {}).get("Index")
    if not isinstance(version, int):
        raise ValueError(f"Service {service_id!r} has no Version.Index to update against")
    return svc, svc["Spec"], version


async def _service_state(client: PortainerClient, eid: int, service_id: str) -> dict[str, Any]:
    svc = await client.get(f"/api/endpoints/{eid}/docker/services/{service_id}")
    if not isinstance(svc, dict):
        raise ValueError(f"Service {service_id!r} not found or returned no data")
    svc_tasks = await _tasks_for_services(client, eid, [str(svc.get("ID"))])
    return _service_report(svc, svc_tasks, await _nodes(client, eid))


async def _deployment(client: PortainerClient, eid: int, stack_name: str) -> dict[str, Any]:
    """What Portainer says about the stack's deployment, unless it is just active.

    Since 2.41 Portainer deploys in the background, so until that ends the
    services still show the previous state. Empty when Portainer does not
    manage the stack; ``unknown`` when it could not be asked.
    """
    try:
        stacks = await client.get("/api/stacks")
    except (httpx.HTTPError, PortainerResponseError, ValueError) as exc:
        logger.warning("Reading the deployment status failed: %s", redact_secrets(str(exc)))
        return {"deployment": "unknown"}
    if not isinstance(stacks, list):
        return {"deployment": "unknown"}
    for stack in stacks:
        if stack.get("Name") == stack_name and stack.get("EndpointId") == eid:
            status = _STACK_STATUS.get(stack.get("Status"))
            if status == "error":
                return {"deployment": status, "deployment_error": _deployment_error(stack)}
            return {"deployment": status} if status in ("deploying", "inactive") else {}
    return {}


async def _stack_state(client: PortainerClient, eid: int, stack_name: str) -> dict[str, Any]:
    """The stack_status body: the deployment and the services it produced."""
    # In this order: a deployment that ends in between is seen as running once
    # more, never as finished next to the services from before it.
    deployment = await _deployment(client, eid, stack_name)
    return {**await _collect_stack(client, eid, stack_name), **deployment}


async def _collect_stack(client: PortainerClient, eid: int, stack_name: str) -> dict[str, Any]:
    """Swarm services + tasks, or the Compose fallback."""
    try:
        services = await client.get(
            f"/api/endpoints/{eid}/docker/services",
            params={"filters": json.dumps({"label": [f"{_STACK_NAMESPACE_LABEL}={stack_name}"]})},
        )
    except httpx.HTTPStatusError as exc:
        if not _is_not_swarm_manager(exc):
            raise
        return await _compose_stack_status(client, eid, stack_name)

    services = [s for s in (services or []) if isinstance(s, dict)]
    if not services:
        # A Compose project can run on a Swarm manager too (`docker compose
        # up` on the node): try the container view before declaring the
        # stack absent.
        return await _compose_stack_status(client, eid, stack_name, swarm_checked=True)

    tasks = await _tasks_for_services(client, eid, [str(s.get("ID")) for s in services])
    nodes = await _nodes(client, eid)
    tasks_by_service = _group_by_service(tasks)
    summaries = [
        _service_report(svc, tasks_by_service.get(str(svc.get("ID")), []), nodes)
        for svc in services
    ]
    healthy_count = sum(1 for s in summaries if s["healthy"])
    summaries.sort(key=lambda s: str(s.get("name") or ""))
    return {
        "stack": stack_name,
        "mode": "swarm",
        "services_total": len(summaries),
        "services_healthy": healthy_count,
        "healthy": healthy_count == len(summaries),
        "services": summaries,
    }


class _Verdict(NamedTuple):
    done: bool  # stop polling
    converged: bool  # what was asked for is what runs
    reason: str


class _RolloutWatch:
    """Judges the successive samples of one wait call."""

    def __init__(self) -> None:
        self._started = time.monotonic()
        self._seen: dict[tuple[Any, str], tuple[Any, float]] = {}
        self._deployment: str | None = "unread"  # the last one Portainer told us
        self._failed_reads = 0
        self._uptimes: dict[Any, float] = {}  # Compose containers
        self._restarted: set[Any] = set()

    @property
    def elapsed(self) -> float:
        return round(time.monotonic() - self._started, 1)

    def _unchanged_for(self, service: dict[str, Any], stamp: str, state: str) -> float:
        """Seconds since ``service[stamp]``, never overstated.

        The clocks of this host and of the Swarm nodes may disagree, so a
        recent timestamp proves nothing: what counts then is how long this
        call has been looking at the same values.
        """
        key, value = (service["id"], stamp), (service.get(stamp), service.get(state))
        if key not in self._seen or self._seen[key][0] != value:
            self._seen[key] = (value, self.elapsed)
        observed = self.elapsed - self._seen[key][1]
        age = _age(service.get(stamp))
        if age is None:
            return float("inf")
        return age if age >= _CLOCK_MARGIN_SECONDS else observed

    def _compose(self, service: dict[str, Any]) -> _Verdict:
        """Compose view: container states only, with Docker's own uptime."""
        restarted, youngest = False, float("inf")
        for container in service["containers"]:
            cid, state = container["id"], container["state"]
            uptime = _uptime(container["status"]) if state == "running" else float("inf")
            if state == "restarting" or uptime < self._uptimes.get(cid, 0):
                self._restarted.add(cid)
            if state == "running":
                self._uptimes[cid] = uptime
            restarted = restarted or cid in self._restarted
            youngest = min(youngest, uptime)
        if not service["healthy"]:
            counts = f"{service['containers_ok']}/{service['containers_total']} containers ok"
            return _Verdict(False, False, counts)
        if youngest < (_SETTLE_AFTER_FAILURE_SECONDS if restarted else _SETTLE_SECONDS):
            verb = "restarted" if restarted else "started"
            return _Verdict(False, False, f"a container {verb} {youngest:.0f}s ago")
        return _Verdict(True, True, "healthy")

    def service(self, service: dict[str, Any]) -> _Verdict:
        if "containers_ok" in service:
            return self._compose(service)

        since_update = self._unchanged_for(service, "updated_at", "update_status")
        since_start = self._unchanged_for(service, "running_since", "replicas_running")
        update = service.get("update_status")
        if service.get("cron"):
            return self._cron(service, min(since_update, since_start))
        running = f"{service['replicas_running']}/{service['replicas_desired']} running"
        if "tasks_completed" in service:
            running = f"{service['tasks_completed']}/{service['replicas_desired']} completed"
        if update in _UPDATE_IN_PROGRESS_STATES:
            return _Verdict(False, False, f"update {update}, {running}")
        if since_update < _SETTLE_SECONDS:
            return _Verdict(False, False, f"service changed just now, {running}")
        if update in _UPDATE_STUCK_STATES and not _all_finished(service):
            return _Verdict(True, False, f"update {update}: {service.get('update_message')}")
        if service.get("rolled_back"):
            return _Verdict(
                True,
                False,
                "update failed and was rolled back automatically: the previous version is running",
            )
        if outdated := service.get("replicas_outdated"):
            return _Verdict(
                False,
                False,
                f"{outdated} of {service['replicas_running']} running replicas have the "
                "previous spec",
            )
        if not service["healthy"]:
            return _Verdict(False, False, running)
        failing = bool(service["recent_task_errors"])
        if since_start < (_SETTLE_AFTER_FAILURE_SECONDS if failing else _SETTLE_SECONDS):
            after = "restarted after a failure" if failing else "started"
            return _Verdict(False, False, f"{running}, {after} recently, not settled yet")
        if finished := service.get("replicas_finished"):
            return _Verdict(
                True,
                True,
                f"{finished} of {service['replicas_desired']} replicas exited with 0 and will "
                "not be restarted: fine for a one-shot task, an outage for a long-running service",
            )
        return _Verdict(True, True, "healthy")

    def _cron(self, service: dict[str, Any], unchanged: float) -> _Verdict:
        """A cron service is waited for only while a run may be starting.

        A failed last run stays failed until the next scheduled one, which no
        rollout has to wait for. The scheduler itself updates the service on
        every run, so a recent change matters only at the start of the wait.
        """
        state = service.get("last_run_state")
        if state in _TASK_STARTING_STATES:
            return _Verdict(False, False, f"run is {state}")
        if unchanged < _SETTLE_SECONDS and (state == "running" or self.elapsed < _SETTLE_SECONDS):
            return _Verdict(False, False, "service changed or a run started just now")
        if service["healthy"]:
            return _Verdict(True, True, "healthy")
        error = service.get("last_run_error") or service.get("last_run_state")
        return _Verdict(True, True, f"last run failed: {error}")

    def stack(self, body: dict[str, Any]) -> _Verdict:
        deployment = body.get("deployment")
        unknown = deployment == "unknown"
        if unknown:
            self._failed_reads += 1
            if self._deployment == "deploying":
                deployment = "deploying"  # until Portainer says otherwise
            elif self._deployment == "unread" and self._failed_reads < _DEPLOYMENT_READS:
                return _Verdict(False, False, "Portainer's deployment status could not be read")
        else:
            self._deployment = deployment
        if deployment == "deploying":
            return _Verdict(False, False, "Portainer is still deploying the stack")
        if deployment == "error":
            return _Verdict(True, False, f"deployment failed: {body['deployment_error']}")
        if not body["services"]:
            stopped = deployment == "inactive"
            return _Verdict(True, False, "the stack is stopped" if stopped else "no services found")
        verdicts = [(s, self.service(s)) for s in body["services"]]

        def named(chosen: list[tuple[dict[str, Any], _Verdict]]) -> str:
            return ", ".join(f"{s['name']} ({v.reason})" for s, v in chosen)

        if failed := [(s, v) for s, v in verdicts if v.done and not v.converged]:
            return _Verdict(True, False, f"rollout failed: {named(failed)}")
        if waiting := [(s, v) for s, v in verdicts if not v.done]:
            return _Verdict(False, False, f"waiting for {named(waiting)}")
        reason = "healthy"
        if unknown and self._deployment == "unread":
            reason += ", but Portainer's own deployment status could not be read"
        if crons := [str(s["name"]) for s, _ in verdicts if not s["healthy"]]:
            reason += f", except cron services whose last run failed: {', '.join(crons)}"
        if ended := [str(s["name"]) for s, _ in verdicts if s.get("replicas_finished")]:
            reason += (
                f"; exited with 0 and will not be restarted: {', '.join(ended)} "
                "(fine for a one-shot task, an outage for a long-running service)"
            )
        return _Verdict(True, True, reason)


async def _wait(
    sample: Callable[[], Awaitable[dict[str, Any]]],
    judge: Callable[[_RolloutWatch, dict[str, Any]], _Verdict],
    timeout: int,
) -> str:
    """Poll ``sample`` until ``judge`` is done or ``timeout`` seconds elapse."""
    watch = _RolloutWatch()
    while True:
        state = await sample()
        verdict = judge(watch, state)
        elapsed = watch.elapsed
        if not verdict.done and elapsed < timeout:
            await asyncio.sleep(_WAIT_POLL_SECONDS)
            continue
        return json.dumps(
            {
                "converged": verdict.converged,
                "reason": verdict.reason if verdict.done else f"timed out: {verdict.reason}",
                "timed_out": not verdict.done,
                "elapsed_seconds": elapsed,
                "timeout_seconds": timeout,
                **state,
            },
            indent=2,
            ensure_ascii=False,
        )


def _clamp_wait(timeout_seconds: int) -> int:
    ceiling = int(get_config().long_timeout)
    return max(_MIN_WAIT_SECONDS, min(timeout_seconds, ceiling))


def register(mcp: FastMCP) -> None:
    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_services_list(
        endpoint_id: int | None = None,
        stack_filter: str | None = None,
    ) -> str:
        """List Swarm services with running/desired replica counts.

        On a Swarm endpoint this is the primary view (like `docker service
        ls`): services are the stable units, containers are their tasks.
        Cron-driven services (swarm-cronjob) carry `cron: true` and their
        last run's outcome instead of a meaningful replica count.

        Args:
            endpoint_id: Target endpoint ID (uses default if omitted)
            stack_filter: Only services of this stack (exact stack name)
        """
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        params: dict[str, str] = {}
        if stack_filter is not None:
            if not _STACK_NAME_RE.fullmatch(stack_filter):
                raise ValueError(f"Invalid stack_filter: {stack_filter!r}")
            params["filters"] = json.dumps({"label": [f"{_STACK_NAMESPACE_LABEL}={stack_filter}"]})
        services = await client.get(f"/api/endpoints/{eid}/docker/services", params=params)
        services = [s for s in (services or []) if isinstance(s, dict)]
        tasks = await _tasks_for_services(client, eid, [str(s.get("ID")) for s in services])
        tasks_by_service = _group_by_service(tasks)
        needs_nodes = any(_service_mode(s.get("Spec") or {})[0] == "global" for s in services)
        nodes = await _nodes(client, eid) if needs_nodes else []
        result = [
            _service_summary(s, tasks_by_service.get(str(s.get("ID")), []), nodes)
            for s in services
        ]
        result.sort(key=lambda s: str(s.get("name") or ""))
        return json.dumps(result, indent=2, ensure_ascii=False)

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_service_inspect(
        service_id: str,
        reveal_env: bool = False,
        endpoint_id: int | None = None,
    ) -> str:
        """Get the full Swarm service definition (spec, update status, endpoint).

        Credential-looking environment values in the container spec are
        masked as [REDACTED] unless reveal_env=true.

        Args:
            service_id: Service ID or name (e.g. "arena-etl_backend")
            reveal_env: Return credential values unmasked (default false)
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        _validate_service_id(service_id)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        svc = await client.get(f"/api/endpoints/{eid}/docker/services/{service_id}")
        if not isinstance(svc, dict):
            raise ValueError(f"Service {service_id!r} not found or returned no data")
        if not reveal_env:
            svc = _redact_service(svc)
            svc["env_redacted"] = True
        return json.dumps(svc, indent=2, ensure_ascii=False)

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_service_tasks(
        service_id: str,
        limit: int = _DEFAULT_TASKS,
        endpoint_id: int | None = None,
    ) -> str:
        """List a service's tasks with state, node and error (`docker service ps`).

        The first place to look when replicas are not coming up: a task's
        `error` carries the scheduler / container start failure ("no suitable
        node", "task: non-zero exit (1)", image pull errors, ...).

        Args:
            service_id: Service ID or name
            limit: Max tasks to return, newest per slot first (default 50, max 500)
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        _validate_service_id(service_id)
        limit = max(1, min(limit, _MAX_TASKS))
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        tasks = await _tasks_for_services(client, eid, [service_id])
        hostnames = _hostnames(await _nodes(client, eid)) if tasks else {}
        ordered = _sort_tasks(tasks)
        by_state: dict[str, int] = {}
        for t in tasks:
            by_state[_task_state(t)] = by_state.get(_task_state(t), 0) + 1
        return json.dumps(
            {
                "service": service_id,
                "tasks_total": len(tasks),
                "tasks_by_state": by_state,
                "truncated": len(ordered) > limit,
                "tasks": [_task_summary(t, hostnames) for t in ordered[:limit]],
            },
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_service_logs(
        service_id: str,
        tail: int = 100,
        since: str | None = None,
        timestamps: bool = False,
        endpoint_id: int | None = None,
        until: str | None = None,
        max_matches: int | None = None,
        max_bytes: int | None = None,
    ) -> str:
        """Get logs of a Swarm service (all its tasks, across nodes).

        With `since` and an explicit `until`, `max_matches` or `max_bytes`, scans
        the window and returns its most recent lines in timestamp order.
        Swarm applies the lower bound. The MCP server applies the upper bound
        to the timestamped records and counts downloaded bytes toward the limit.

        Args:
            service_id: Service ID or name
            tail: Lines per task to fetch in tail mode (default 100, max 1000).
                `since` does not lift it: tail_limited=true means the period
                may hold older lines — raise tail or pass `until` for a window
            since: Only lines newer than this: a duration ("10m", "2h", "1d"),
                a Unix timestamp or an ISO-8601 datetime
            timestamps: Prefix every line with its timestamp (default false)
            endpoint_id: Target endpoint ID (uses default if omitted)
            until: End of the window, same formats as since (default: now)
            max_matches: Window lines to return (default 200, max 1000)
            max_bytes: Window Docker response byte limit (default 32 MiB, max 1 GiB)
        """
        _validate_service_id(service_id)
        tail = max(1, min(tail, 1000))
        window = None
        if until is not None or max_bytes is not None or max_matches is not None:
            if since is None or not since.strip():
                raise ValueError("until, max_matches and max_bytes require since")
            window = _LogWindow.parse(since, until)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        path = f"/api/endpoints/{eid}/docker/services/{quote(service_id, safe='')}/logs"
        if window is not None:
            byte_limit = _DEFAULT_LOG_BYTES if max_bytes is None else _clamp_bytes(max_bytes)
            coverage = _LogCoverage(
                window,
                byte_limit,
                deadline=time.monotonic() + config.long_timeout,
            )
            limit = _clamp_matches(_DEFAULT_LOG_MATCHES if max_matches is None else max_matches)
            recent: list[tuple[int, int, str, str, bool]] = []
            try:
                async with aclosing(
                    _docker_window_lines(
                        client,
                        path,
                        coverage,
                        config.long_timeout,
                        swarm=True,
                        timestamps=timestamps,
                    )
                ) as lines:
                    async for _, text, ns, stamp in lines:
                        order = (ns, coverage.lines_scanned)
                        if len(recent) == limit and order <= recent[0][:2]:
                            continue
                        candidate = (
                            *order,
                            stamp,
                            redact_secrets(text),
                            len(text) > _MAX_REDACT_CHARS,
                        )
                        if len(recent) == limit:
                            heapq.heapreplace(recent, candidate)
                        else:
                            heapq.heappush(recent, candidate)
            except (httpx.HTTPError, PortainerResponseError) as exc:
                # Swarm reports an unreachable node or a broken task log as a
                # failure at the END of the stream. Before any line that is an
                # error; after, the lines already read are the answer.
                if coverage.lines_scanned == 0:
                    raise
                coverage.fail(exc)

            output_lines = []
            remaining = _MAX_LOG_CHARS
            lines_clipped = 0
            for ns, _, stamp, line, clipped in sorted(recent, reverse=True):
                remaining -= len(line) + 1
                if remaining < 0:
                    break
                output_lines.append(line + "\n")
                lines_clipped += clipped
                coverage.returned(ns, stamp)
            return json.dumps(
                {
                    "service": service_id,
                    **window.bounds(),
                    **coverage.summary(len(output_lines) < coverage.lines_scanned, lines_clipped),
                    "logs": "".join(reversed(output_lines)),
                },
                indent=2,
                ensure_ascii=False,
            )

        fields = await _read_tail_logs(client, path, _log_params(tail, since, timestamps))
        return json.dumps(
            {"service": service_id, "tail": tail, "since": since, **fields},
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(**DESTROY)
    @tool_error_handler
    async def portainer_service_update(
        service_id: str,
        image: str | None = None,
        replicas: int | None = None,
        force_restart: bool = False,
        registry_id: int | None = None,
        endpoint_id: int | None = None,
    ) -> str:
        """Update a Swarm service: change its image, scale it, or force a restart.

        Reads the current spec and version, applies the requested changes and
        submits the spec back (rolling update per the service's UpdateConfig).
        At least one of image / replicas / force_restart is required. Follow
        up with portainer_service_wait to know when the rollout converged.

        To roll out a new build of the same `:latest` tag, pass image=
        "<repo>:<tag>" without a digest: every node pulls the tag again when
        it starts the new task. Swarm does not pin a digest itself, so if the
        spec already holds that very tag the tasks are force-restarted too.
        force_restart alone re-creates the tasks with the image already in
        the spec, including its pinned digest.

        Args:
            service_id: Service ID or name
            image: New image reference (e.g. "registry.example.com/app:latest")
            replicas: New replica count (replicated services only)
            force_restart: Re-create all tasks even if the spec is unchanged
                (`docker service update --force`)
            registry_id: ID of a Portainer-configured registry whose stored
                credentials the nodes should use to pull the image
                (auto-detected from the image host when omitted; 0 = none)
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        _validate_service_id(service_id)
        if image is None and replicas is None and not force_restart:
            raise ValueError("Nothing to do: pass image, replicas and/or force_restart=true")
        if image is not None:
            _validate_image_ref(image)
        if replicas is not None and (
            not isinstance(replicas, int) or isinstance(replicas, bool) or replicas < 0
        ):
            raise ValueError(f"Invalid replicas: {replicas!r}. Must be a non-negative integer.")
        if registry_id is not None and registry_id != ANONYMOUS_REGISTRY:
            validate_id(registry_id, "registry_id")  # before any API call

        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        _, spec, version = await _load_service(client, eid, service_id)
        if replicas is not None and "Replicated" not in (spec.get("Mode") or {}):
            raise ValueError(
                f"Service {service_id!r} is not replicated (mode: "
                f"{_service_mode(spec)[0]}); replicas cannot be set"
            )
        headers: dict[str, str] = {}
        credentials = "none"
        if image is not None or registry_id is not None:
            # Only an image change needs registry credentials (force/scale
            # keep the digest pinned in the spec); an explicit id is honoured
            # either way (no host matching happens without an image).
            headers, registry_id, credentials = await registry_auth_headers(
                client, eid, image or "", registry_id
            )
            if image is not None and credentials.startswith(CRED_AMBIGUOUS):
                # Several stored credentials fit and we must not guess: a
                # cluster-wide rollout with the wrong token pauses on "no
                # basic auth credentials". (A failed *listing* is not that —
                # the update then goes out like a pull would, header-less.)
                raise ValueError(
                    f"Registry choice for {image!r} is ambiguous: {credentials}. Pass "
                    f"registry_id explicitly, or registry_id={ANONYMOUS_REGISTRY} if the "
                    "image is public."
                )

        changes: dict[str, Any] = {}
        force = force_restart
        task_template = spec.setdefault("TaskTemplate", {})
        if image is not None:
            container_spec = task_template.setdefault("ContainerSpec", {})
            changes["image"] = {"from": container_spec.get("Image"), "to": image}
            # Swarm replaces tasks only when the spec differs, so the same bare
            # tag would be accepted and neither pulled nor restarted.
            force = force or (container_spec.get("Image") == image and "@" not in image)
            container_spec["Image"] = image
        if replicas is not None:
            mode = spec.get("Mode") or {}
            changes["replicas"] = {
                "from": (mode.get("Replicated") or {}).get("Replicas"),
                "to": replicas,
            }
            mode["Replicated"] = {**(mode.get("Replicated") or {}), "Replicas": replicas}
            spec["Mode"] = mode
        if force:
            current_force = task_template.get("ForceUpdate") or 0
            task_template["ForceUpdate"] = int(current_force) + 1
            changes["force_update"] = task_template["ForceUpdate"]

        logger.info(
            "AUDIT: Updating service %s on endpoint %d (version %d): %s "
            "(registry_id=%s, credentials=%s)",
            service_id,
            eid,
            version,
            json.dumps(changes, ensure_ascii=False),
            registry_id,
            credentials,
        )
        result = await client.post(
            f"/api/endpoints/{eid}/docker/services/{service_id}/update",
            params={"version": str(version)},
            json=spec,
            headers=headers,
        )
        warnings = result.get("Warnings") if isinstance(result, dict) else None
        return json.dumps(
            {
                "status": "updated",
                "service": spec.get("Name") or service_id,
                "previous_version": version,
                "changes": changes,
                "registry_id": registry_id,
                "credentials": credentials,
                "warnings": warnings or [],
            },
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(**DESTROY)
    @tool_error_handler
    async def portainer_service_rollback(
        service_id: str,
        endpoint_id: int | None = None,
    ) -> str:
        """Roll a Swarm service back to its previous spec (`docker service rollback`).

        Works only while Swarm still holds a PreviousSpec (i.e. after at
        least one update). Follow up with portainer_service_wait.

        Args:
            service_id: Service ID or name
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        _validate_service_id(service_id)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        svc, spec, version = await _load_service(client, eid, service_id)
        previous = svc.get("PreviousSpec")
        if not isinstance(previous, dict):
            raise ValueError(
                f"Service {service_id!r} has no previous spec to roll back to "
                "(it was never updated, or the history was already consumed)"
            )
        prev_image, _ = _split_image(
            ((previous.get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Image")
        )
        cur_image, _ = _split_image(
            ((spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Image")
        )
        logger.info(
            "AUDIT: Rolling back service %s on endpoint %d (version %d): %s -> %s",
            service_id,
            eid,
            version,
            cur_image,
            prev_image,
        )
        # Docker ignores the body when rollback=previous is set, but the
        # endpoint still requires a valid spec; send the current one.
        result = await client.post(
            f"/api/endpoints/{eid}/docker/services/{service_id}/update",
            params={"version": str(version), "rollback": "previous"},
            json=spec,
        )
        warnings = result.get("Warnings") if isinstance(result, dict) else None
        return json.dumps(
            {
                "status": "rollback_started",
                "service": spec.get("Name") or service_id,
                "previous_version": version,
                "image": {"from": cur_image, "to": prev_image},
                "warnings": warnings or [],
            },
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_service_wait(
        service_id: str,
        timeout_seconds: int = _DEFAULT_WAIT_SECONDS,
        endpoint_id: int | None = None,
    ) -> str:
        """Wait for a service's rollout to converge after an update/rollback.

        Polls until every replica runs the current spec and has stayed up for
        a few seconds, the update paused or was rolled back by Swarm, or the
        timeout elapses. Returns the final service summary with `converged`,
        `reason`, `timed_out` and the recent task errors. converged=false with
        timed_out=false means the update failed; after an automatic rollback
        the previous version runs, so `healthy` can still be true. A service
        without published ports whose replicas exited with 0 and are not
        restarted counts as finished; `reason` says so: check that it is a
        one-shot task.

        Args:
            service_id: Service ID or name
            timeout_seconds: How long to wait (default 120, clamped to
                5..PORTAINER_LONG_TIMEOUT)
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        _validate_service_id(service_id)
        timeout = _clamp_wait(timeout_seconds)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        return await _wait(
            lambda: _service_state(client, eid, service_id), _RolloutWatch.service, timeout
        )

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_nodes_list(endpoint_id: int | None = None) -> str:
        """List Swarm nodes with role, availability, state and resources.

        Args:
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        nodes = await client.get(f"/api/endpoints/{eid}/docker/nodes")
        if not isinstance(nodes, list):
            raise ValueError(f"Endpoint {eid} returned no node list (not a Swarm manager?)")
        result = []
        for n in nodes:
            if not isinstance(n, dict):
                continue
            spec = n.get("Spec") or {}
            desc = n.get("Description") or {}
            resources = desc.get("Resources") or {}
            status = n.get("Status") or {}
            manager = n.get("ManagerStatus") or {}
            result.append(
                {
                    "id": _short(n.get("ID")),
                    "hostname": desc.get("Hostname"),
                    "role": spec.get("Role"),
                    "availability": spec.get("Availability"),
                    "state": status.get("State"),
                    "status_message": status.get("Message"),
                    "addr": status.get("Addr"),
                    "manager_leader": bool(manager.get("Leader")) if manager else False,
                    "manager_reachability": manager.get("Reachability"),
                    "engine_version": (desc.get("Engine") or {}).get("EngineVersion"),
                    "cpus": round((resources.get("NanoCPUs") or 0) / 1_000_000_000, 1),
                    "memory_gb": round((resources.get("MemoryBytes") or 0) / 1_073_741_824, 1),
                    "labels": spec.get("Labels") or {},
                }
            )
        return json.dumps(result, indent=2, ensure_ascii=False)

    async def _list_swarm_objects(kind: str, endpoint_id: int | None) -> str:
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        objects = await client.get(f"/api/endpoints/{eid}/docker/{kind}")
        if not isinstance(objects, list):
            raise ValueError(f"Endpoint {eid} returned no {kind} list (not a Swarm manager?)")
        result = []
        for o in objects:
            if not isinstance(o, dict):
                continue
            spec = o.get("Spec") or {}
            # Never forward Spec.Data: for configs it is the base64 content
            # itself; secrets don't return it, but keep the projection strict.
            result.append(
                {
                    "id": _short(o.get("ID")),
                    "name": spec.get("Name"),
                    "labels": spec.get("Labels") or {},
                    "created_at": o.get("CreatedAt"),
                    "updated_at": o.get("UpdatedAt"),
                }
            )
        result.sort(key=lambda s: str(s.get("name") or ""))
        return json.dumps(result, indent=2, ensure_ascii=False)

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_secrets_list(endpoint_id: int | None = None) -> str:
        """List Swarm secrets (names and metadata only — never the values).

        Args:
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        return await _list_swarm_objects("secrets", endpoint_id)

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_configs_list(endpoint_id: int | None = None) -> str:
        """List Swarm configs (names and metadata only — never the content).

        Args:
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        return await _list_swarm_objects("configs", endpoint_id)

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_stack_status(
        stack_name: str,
        endpoint_id: int | None = None,
    ) -> str:
        """Health summary of a stack: every service with running/desired
        replicas, update state and the most recent task failures.

        Start here when asked "is stack X ok / why is X down". Works on Swarm
        (services + tasks) and falls back to container states on a
        standalone Compose endpoint. Cron-driven services are judged on
        their last run. recent_task_errors lists failures that nothing has
        replaced yet and those of the running version in the last 10 minutes.
        replicas_outdated counts replicas still running the previous spec;
        rolled_back=true means Swarm rejected the last update by itself.
        `deployment` appears when Portainer has the stack as deploying, error
        (see deployment_error: the services may be of the previous version)
        or inactive (stopped), or could not be asked (unknown). Replicas of a
        one-shot service that exited with 0 are in replicas_finished.

        Args:
            stack_name: Stack name (Swarm namespace / Compose project)
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        if not _STACK_NAME_RE.fullmatch(stack_name):
            raise ValueError(f"Invalid stack_name: {stack_name!r}")
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        body = await _stack_state(client, eid, stack_name)
        return json.dumps(body, indent=2, ensure_ascii=False)

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_stack_wait(
        stack_name: str,
        timeout_seconds: int = _DEFAULT_WAIT_SECONDS,
        endpoint_id: int | None = None,
    ) -> str:
        """Wait for a stack's rollout to converge after stack_update.

        Polls portainer_stack_status until Portainer has finished deploying
        and every service runs its current
        spec and has stayed up for a few seconds, a service's update paused
        or was rolled back by Swarm, or the timeout elapses. Returns the final
        status with `converged`, `reason` (names the services concerned) and
        `timed_out`. converged=false with timed_out=false means the rollout
        failed or the stack does not exist. A cron service whose last run
        failed does not block convergence, nor does a one-shot service that
        exited with 0; `reason` names both.

        Args:
            stack_name: Stack name (Swarm namespace / Compose project)
            timeout_seconds: How long to wait (default 120, clamped to
                5..PORTAINER_LONG_TIMEOUT)
            endpoint_id: Target endpoint ID (uses default if omitted)
        """
        if not _STACK_NAME_RE.fullmatch(stack_name):
            raise ValueError(f"Invalid stack_name: {stack_name!r}")
        timeout = _clamp_wait(timeout_seconds)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        return await _wait(
            lambda: _stack_state(client, eid, stack_name), _RolloutWatch.stack, timeout
        )


def _container_health(c: dict[str, Any]) -> str | None:
    """Docker's health check result, which the listing shows only in ``Status``."""
    m = _HEALTH_RE.search(str(c.get("Status") or ""))
    return m[1] if m else None


def _uptime(status: Any) -> float:
    """Seconds a container has been up; infinite from a minute on."""
    m = _UPTIME_RE.match(str(status or ""))
    return float(m[1] or 0) if m else float("inf")


def _container_ok(c: dict[str, Any]) -> bool:
    """Running and not failing its health check, or a one-shot container that
    exited cleanly (`Exited (0) ...`)."""
    if c.get("State") == "running":
        return _container_health(c) in (None, "healthy")
    return c.get("State") == "exited" and str(c.get("Status") or "").startswith("Exited (0)")


async def _compose_stack_status(
    client: PortainerClient, eid: int, stack_name: str, *, swarm_checked: bool = False
) -> dict[str, Any]:
    """Standalone fallback: group the stack's containers by Compose service."""
    containers = await client.get(
        f"/api/endpoints/{eid}/docker/containers/json", params={"all": "true"}
    )
    services: dict[str, dict[str, Any]] = {}
    for c in containers or []:
        stack, service = _container_labels(c)
        if stack != stack_name:
            continue
        name = service or "unknown"
        entry = services.setdefault(
            name,
            {
                "name": name,
                "image": c.get("Image"),
                "containers_total": 0,
                "containers_running": 0,
                "containers_ok": 0,
                "containers": [],
            },
        )
        state = c.get("State")
        entry["containers_total"] += 1
        entry["containers_running"] += int(state == "running")
        entry["containers_ok"] += int(_container_ok(c))
        container = {
            "id": _short(c.get("Id")),
            "name": (c.get("Names") or ["?"])[0].lstrip("/"),
            "state": state,
            "status": c.get("Status"),
        }
        if health := _container_health(c):
            container["health"] = health
        entry["containers"].append(container)
    summaries = []
    healthy_count = 0
    for entry in sorted(services.values(), key=lambda e: str(e["name"])):
        is_healthy = entry["containers_ok"] == entry["containers_total"] > 0
        healthy_count += int(is_healthy)
        summaries.append({**entry, "healthy": is_healthy})
    body: dict[str, Any] = {
        "stack": stack_name,
        "mode": "compose",
        "services_total": len(summaries),
        "services_healthy": healthy_count,
        "healthy": bool(summaries) and healthy_count == len(summaries),
        "services": summaries,
    }
    if not summaries:
        body["message"] = (
            f"No Swarm services and no containers found for stack '{stack_name}' on endpoint {eid}"
            if swarm_checked
            else f"No containers found for stack '{stack_name}' on endpoint {eid}"
        )
    return body
