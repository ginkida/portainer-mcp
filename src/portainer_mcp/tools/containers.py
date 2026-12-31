from __future__ import annotations

import asyncio
import codecs
import heapq
import json
import logging
import re
import sys
import time
from collections import deque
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
    inspect_response,
    redact_secrets,
    resolve_endpoint,
    tool_error_handler,
    validate_filter,
)
from .hints import DESTROY, ENSURE, EXECUTE, READ
from .logs import (
    _DEFAULT_LOG_BYTES,
    _DEFAULT_LOG_MATCHES,
    _MAX_LOG_CHARS,
    _MAX_REASON_CHARS,
    _STREAM_IDLE_SECONDS,
    _capture_stream,
    _clamp_bytes,
    _clamp_matches,
    _docker_window_lines,
    _LogCoverage,
    _LogMatches,
    _LogWindow,
    _match_budget,
)
from .logs import (
    _parse_since as _parse_since,
)

logger = logging.getLogger(__name__)

_CONTAINER_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,127}$")
# Must stay in sync with stacks.py:_STACK_NAME_RE — Docker Swarm stack names
# do not allow dots, so neither should we when accepting one as input.
_STACK_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_\-]{0,63}$")
# Swarm task container: `<stack>_<service>.<slot, or node id if global>.<task id>`.
_TASK_NAME_RE = re.compile(r"(.+\.(?:\d+|[a-z0-9]{25}))\.[a-z0-9]+")
_NODE_NAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,254}")

# Bounds for the multi-container scan helpers: cap how many containers a single
# call will touch, and how many of those run concurrently, so a huge stack can't
# exhaust the connection pool / Docker host or stall every other tool.
_STACK_FANOUT_LIMIT = 10
_MAX_STACK_TARGETS = 500

# Hard limits for the user-supplied regex in logs_grep. A pathological pattern
# can backtrack catastrophically (ReDoS); we cap its length and run the scan in
# a child process that is killed at an overall deadline. A thread would not do:
# `re` holds the GIL for the whole match, which stops the event loop as well.
_MAX_GREP_PATTERN_CHARS = 512
_GREP_SCAN_TIMEOUT = 5.0
# Only the first N chars of each line are matched: catastrophic backtracking
# grows with input length, and no useful log line needs more than this.
_MAX_GREP_LINE_CHARS = 8192
# Lines sent to the regex process at once; small batches cost more in process
# switches than in matching. The second bound keeps long lines from piling up.
_GREP_BATCH_LINES = 1024
_GREP_BATCH_CHARS = 1_000_000

# Docker labels that tie a container to its stack / service (Swarm and Compose).
_STACK_LABELS = ("com.docker.stack.namespace", "com.docker.compose.project")
_SWARM_SERVICE_LABEL = "com.docker.swarm.service.name"
_SERVICE_LABELS = (_SWARM_SERVICE_LABEL, "com.docker.compose.service")

_ERROR_LINE_RE = re.compile(
    r"(?:"
    r'" [45]\d{2} '
    r"|\b(?:ERROR|CRITICAL|FATAL|EMERGENCY|ALERT)\b"
    r"|\b\w{0,80}Exception\b"  # also RuntimeException, java.lang.NullPointerException
    r"|(?-i:\b[A-Z]\w{0,80}Error\b)"  # TypeError, OperationalError; not last_error
    r"|\bUnhandledPromiseRejection"
    r"|\bTraceback\b"
    r"|\bpanic:\s"
    r"|\bFAILED\b"
    r"|\bsegfault\b"
    r"|\bOOM\b|\bout of memory\b"
    r"|\bPHP (?:Fatal|Warning|Parse)\b"
    r")",
    re.IGNORECASE,
)


def _validate_container_id(container_id: str) -> None:
    if not _CONTAINER_ID_RE.fullmatch(container_id):
        raise ValueError(
            f"Invalid container_id: {container_id!r}. Must be alphanumeric with _ . - only"
        )


def _node_headers(node: str | None) -> dict[str, str]:
    """Route a container call to the Swarm node that runs the container.

    Portainer's agent merges container *lists* from every node but serves a
    call for one container on whichever node it lands on, unless this header
    names another.
    """
    if node is None:
        return {}
    if not _NODE_NAME_RE.fullmatch(node):
        raise ValueError(f"Invalid node: {node!r}. Must be a node hostname from containers_list")
    return {"X-PortainerAgent-Target": node}


def _container_node(c: dict[str, Any]) -> str | None:
    """Node name the Portainer agent stamps on a listed container, if any."""
    portainer = c.get("Portainer")
    agent = portainer.get("Agent") if isinstance(portainer, dict) else None
    node = agent.get("NodeName") if isinstance(agent, dict) else None
    return node if isinstance(node, str) and node else None


def _newest_chars(output: str) -> str:
    """The newest ``_MAX_LOG_CHARS`` of a log blob, starting on a whole line.

    A tail request asks for the end of the log, so that is what survives the
    cap. A single line longer than the whole budget is kept as a partial.
    """
    if len(output) <= _MAX_LOG_CHARS:
        return output
    kept = output[-_MAX_LOG_CHARS:]
    if output[-_MAX_LOG_CHARS - 1] != "\n":
        _, newline, rest = kept.partition("\n")
        if newline and rest:
            return rest
    return kept


def _log_params(tail: int, since: str | None, timestamps: bool) -> dict[str, str]:
    """Query parameters for the buffered tail readers."""
    params = {"stdout": "true", "stderr": "true", "tail": str(tail)}
    if timestamps:
        params["timestamps"] = "true"
    since_ts = _parse_since(since)
    if since_ts is not None:
        params["since"] = str(since_ts)
    return params


def _container_labels(c: dict[str, Any]) -> tuple[str | None, str | None]:
    """``(stack, service)`` from Swarm / Compose labels, or ``None``s."""
    labels = c.get("Labels") or {}
    stack = next((labels[k] for k in _STACK_LABELS if labels.get(k)), None)
    service = next((labels[k] for k in _SERVICE_LABELS if labels.get(k)), None)
    return stack, service


def _is_not_swarm_manager(exc: httpx.HTTPStatusError) -> bool:
    """Docker's own "no Swarm here", as opposed to a Swarm that is in trouble.

    A 503 with any other body (lost raft quorum, a proxy) is an outage.
    """
    return exc.response.status_code == 503 and "not a swarm manager" in exc.response.text.lower()


class _Demuxed(NamedTuple):
    output: str
    error: str  # Docker's own error about the stream
    records: int  # output frames; 0 for a stream that is not multiplexed


def _split_docker_stream(raw: bytes) -> _Demuxed:
    """Split a Docker multiplexed stream into its output and Docker's error.

    A frame header is ``[stream_type, 0, 0, 0, size(4 bytes, big-endian)]``
    with stream_type in {0: stdin, 1: stdout, 2: stderr, 3: Docker's own error
    about the stream}. Headers are validated for plausibility so a
    non-multiplexed plain-text response (e.g. TTY exec) is decoded as-is
    instead of having bytes misread as frame headers, and a truncated first
    frame yields its payload tail rather than leaking the 8 binary header
    bytes into the output. Frames cut the byte stream anywhere, including
    inside a UTF-8 character, so each stream keeps its own decoder.
    """
    parts: list[str] = []
    errors: list[str] = []
    decoders: dict[int, codecs.IncrementalDecoder] = {}
    framed = False
    records = 0
    i = 0
    n = len(raw)
    while i < n:
        header = raw[i : i + 8]
        if i + 8 > n:
            if not framed:
                return _Demuxed(raw.decode("utf-8", errors="replace"), "", 0)
            logger.debug("Docker stream ended mid-header at byte %d/%d", i, n)
            break
        if header[0] not in (0, 1, 2, 3) or header[1:4] != b"\x00\x00\x00":
            # Not a multiplexed frame header: plain text from a TTY response.
            if not framed:
                return _Demuxed(raw.decode("utf-8", errors="replace"), "", 0)
            parts.append(raw[i:].decode("utf-8", errors="replace"))
            break
        framed = True
        size = int.from_bytes(header[4:8], "big")
        i += 8
        if i + size > n:
            # Plausible header but the payload was cut short (transport
            # truncation): decode the partial payload best-effort.
            logger.debug("Docker stream truncated frame: need %d bytes, have %d", size, n - i)
        stream = header[0]
        if stream not in decoders:
            decoders[stream] = codecs.getincrementaldecoder("utf-8")(errors="replace")
        text = decoders[stream].decode(raw[i : i + size])
        records += stream != 3
        (errors if stream == 3 else parts).append(text)
        i += size
    for stream, decoder in decoders.items():
        (errors if stream == 3 else parts).append(decoder.decode(b"", final=True))
    return _Demuxed("".join(parts), "".join(errors).strip(), records)


def _parse_docker_stream(raw: bytes) -> str:
    """Output of a Docker stream, with a system error appended as a line."""
    output, error, _ = _split_docker_stream(raw)
    if not error:
        return output
    return f"{output}{'' if output.endswith(chr(10)) or not output else chr(10)}{error}\n"


async def _read_tail_logs(
    client: PortainerClient,
    path: str,
    params: dict[str, str],
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Result fields of a tail-mode log read (``container_logs``, ``service_logs``).

    Besides ``truncated`` / ``total_chars`` / ``logs`` it adds, only when they
    apply: ``truncation_reason``, ``stream_error`` and ``tail_limited``.
    """
    captured = await _capture_stream(
        client,
        "GET",
        path,
        timeout=get_config().long_timeout,
        idle=_STREAM_IDLE_SECONDS,
        params=params,
        headers=headers or {},
    )
    output, system_error, records = _split_docker_stream(captured.data)
    kept = _newest_chars(output)
    reason = captured.reason or ("stream_error" if system_error else None)
    if reason is None and len(kept) < len(output):
        reason = "chars_limit"
    body: dict[str, Any] = {"truncated": reason is not None, "total_chars": len(output)}
    if reason is not None:
        body["truncation_reason"] = reason
    if error := captured.error or redact_secrets(system_error)[:_MAX_REASON_CHARS]:
        body["stream_error"] = error
    # `since` does not lift `tail`: older lines of the period may exist. Docker
    # counts records, and stores a line over 16 KB as several of them.
    if "since" in params and max(records, output.count("\n")) >= int(params["tail"]):
        body["tail_limited"] = True
    body["logs"] = kept
    return body


class _ExecResult(NamedTuple):
    output: str
    exit_code: int  # -1 when unknown
    fields: dict[str, Any]  # extra result fields when the output is partial


async def _run_exec(
    client: PortainerClient,
    eid: int,
    container_id: str,
    exec_body: dict[str, Any],
    headers: dict[str, str],
) -> _ExecResult:
    """Docker's create / start / inspect exec sequence, bounded in time and size.

    Once the command has started, nothing here raises away its output: a
    caller told "error" would run the command a second time.
    """
    docker = f"/api/endpoints/{eid}/docker"
    created = await client.post(
        f"{docker}/containers/{container_id}/exec",
        json={"AttachStdout": True, "AttachStderr": True, **exec_body},
        headers=headers,
    )
    exec_id = created.get("Id") if isinstance(created, dict) else None
    if not isinstance(exec_id, str):
        raise PortainerResponseError("Docker did not return an exec ID")
    captured = await _capture_stream(
        client,
        "POST",
        f"{docker}/exec/{exec_id}/start",
        # No idle limit: a command may legitimately stay silent for long.
        timeout=get_config().long_timeout,
        json={"Detach": False, "Tty": False},
        headers=headers,
    )
    exit_code, running = -1, False
    try:
        state = await client.get(f"{docker}/exec/{exec_id}/json", headers=headers)
    except (httpx.HTTPError, PortainerResponseError, ValueError) as exc:
        logger.warning("Exit code lookup failed: %s", redact_secrets(str(exc)))
    else:
        if isinstance(state, dict):
            running = state.get("Running") is True
            if isinstance(state.get("ExitCode"), int) and not running:
                exit_code = state["ExitCode"]
    fields: dict[str, Any] = {}
    if captured.reason is not None:
        fields = {
            "truncated": True,
            "truncation_reason": captured.reason,
            "note": "Reading stopped before the command finished; it may still be running "
            "in the container. Check before running it again.",
        }
        if captured.error:
            fields["stream_error"] = captured.error
    if running:
        fields["running"] = True
    return _ExecResult(_parse_docker_stream(captured.data), exit_code, fields)


def _stack_targets(
    containers: list[dict[str, Any]],
    stack_name: str,
    service: str | None = None,
) -> list[tuple[str, str]]:
    """Find ``(short_id, short_name)`` for running containers of a stack.

    Without ``service``, matches any container named ``/{stack}_...``. With
    ``service``, matches that service across naming schemes: exact
    ``/{stack}_{service}`` (plain ``docker run`` / Compose), Swarm replicas
    ``/{stack}_{service}.1.task-id`` and Compose v1 ``/{stack}_{service}_1``.
    The Compose-v1 underscore suffix must be all digits — otherwise sibling
    services like ``{service}_worker`` would be misidentified as ``{service}``.
    """
    base = f"/{stack_name}_{service}" if service else f"/{stack_name}_"
    targets: list[tuple[str, str]] = []
    for c in containers:
        for name in c.get("Names", []):
            if service:
                matched = (
                    name == base
                    or name.startswith(base + ".")
                    or (name.startswith(base + "_") and name[len(base) + 1 :].isdigit())
                )
            else:
                matched = name.startswith(base)
            if matched:
                targets.append((c["Id"][:12], name[1:].rsplit(".", 1)[0]))
                break
    return targets


# When a single line blows the output budget, keep this much of it (plus a
# marker) rather than returning nothing: one giant JSON dump or minified stack
# trace must not turn a 100K budget into an empty answer.
_MIN_PARTIAL_LINE_CHARS = 200
_LINE_TRUNCATED_MARKER = " …[line truncated: {total} chars]"


def _cap_lines(lines: list[str], budget: int) -> tuple[list[str], bool]:
    """Trim ``lines`` so their combined size fits ``budget`` characters.

    Data is capped *before* JSON serialization so the tool output stays valid
    JSON (slicing a serialized document would cut mid-string). Whole lines are
    dropped from the end; the one line that doesn't fit is kept as a partial
    slice when there is meaningful room left for it, so a single oversized
    line can never make the result empty. Returns the kept lines and whether
    anything was dropped or cut.
    """
    total = 0
    for idx, line in enumerate(lines):
        total += len(line) + 1
        if total > budget:
            remaining = budget - (total - len(line) - 1)
            marker = _LINE_TRUNCATED_MARKER.format(total=len(line))
            if remaining - len(marker) >= _MIN_PARTIAL_LINE_CHARS:
                return [*lines[:idx], line[: remaining - len(marker)] + marker], True
            return lines[:idx], True
    return lines, False


class _GrepTimeout(ValueError):
    pass


_REGEX_WORKER = """
import json, re, sys
search = re.compile(json.loads(sys.stdin.readline()), re.IGNORECASE).search
for batch in sys.stdin:
    print(json.dumps([i for i, line in enumerate(json.loads(batch)) if search(line)]), flush=True)
"""


class _RegexSearch:
    """One user pattern, matched in a child process that can be killed.

    Started by the first search and ended with the ``async with`` block.
    """

    def __init__(self, pattern: str) -> None:
        self._pattern = pattern
        self._process: asyncio.subprocess.Process | None = None

    async def __aenter__(self) -> _RegexSearch:
        return self

    async def __aexit__(self, *_: object) -> None:
        process, self._process = self._process, None
        if process is not None:
            if process.returncode is None:
                process.kill()
            await process.wait()

    async def indices(self, lines: list[str], timeout: float) -> list[int]:
        """Positions of the matching lines; raises ``_GrepTimeout``."""
        try:
            return await asyncio.wait_for(self._ask(lines), timeout)
        except asyncio.TimeoutError:
            raise _GrepTimeout(
                "Regex search timed out (pattern too complex for this log volume)"
            ) from None

    async def _ask(self, lines: list[str]) -> list[int]:
        if self._process is None:
            self._process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-I",
                "-S",
                "-c",
                _REGEX_WORKER,
                stdin=asyncio.subprocess.PIPE,  # never the MCP connection's stdio
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                limit=2**24,  # one answer line: the positions of a whole batch
            )
            self._send(self._pattern)
        self._send([line[:_MAX_GREP_LINE_CHARS] for line in lines])
        assert self._process.stdin is not None and self._process.stdout is not None
        await self._process.stdin.drain()
        answer = await self._process.stdout.readline()
        if not answer:
            raise RuntimeError("The regex worker process ended unexpectedly")
        hits: list[int] = json.loads(answer)
        return hits

    def _send(self, message: Any) -> None:
        assert self._process is not None and self._process.stdin is not None
        self._process.stdin.write(json.dumps(message).encode() + b"\n")


async def _grep_window(
    client: PortainerClient,
    path: str,
    coverage: _LogCoverage,
    timeout: float,
    search: _RegexSearch,
    context_lines: int,
    timestamps: bool,
    max_matches: int,
    headers: dict[str, str],
) -> _LogMatches:
    matches = _LogMatches(_match_budget(max_matches))
    regex_remaining = _GREP_SCAN_TIMEOUT
    previous: deque[tuple[int, str, int, str]] = deque(maxlen=context_lines)
    position = 0
    last_output = -1
    context_end = -1

    async def scan(batch: list[tuple[str, int, str]]) -> None:
        nonlocal position, last_output, context_end, regex_remaining
        if regex_remaining <= 0:
            raise _GrepTimeout
        # Docker reads have their own deadline. Spend this budget on searches,
        # including the final batch buffered before a stream cutoff.
        started = time.monotonic()
        hits = set(await search.indices([row[0] for row in batch], regex_remaining))
        regex_remaining -= time.monotonic() - started
        for index, (line, ns, stamp) in enumerate(batch):
            coverage.scan(ns, stamp)
            if index in hits:
                kept = matches.match(line)
                if kept is not None:
                    for pos, before, before_ns, before_stamp in previous:
                        if pos > last_output and pos >= position - context_lines:
                            add_context(before, before_ns, before_stamp)
                    matches.lines.append(kept)
                    coverage.returned(ns, stamp)
                    last_output = position
                    context_end = position + context_lines
            else:
                if position <= context_end:
                    add_context(line, ns, stamp)
                    last_output = position
                previous.append((position, line, ns, stamp))
            position += 1

    def add_context(line: str, ns: int, stamp: str) -> None:
        kept = matches.budget.context(line)
        if kept is None:
            matches.limited = True
        else:
            matches.lines.append(kept)
            coverage.returned(ns, stamp)

    batch: list[tuple[str, int, str]] = []
    batch_chars = 0
    failure: Exception | None = None
    try:
        try:
            async with aclosing(
                _docker_window_lines(
                    client,
                    path,
                    coverage,
                    timeout,
                    headers=headers,
                    timestamps=timestamps,
                    track_coverage=False,
                )
            ) as lines:
                async for _, text, ns, stamp in lines:
                    batch.append((text, ns, stamp))
                    batch_chars += len(text)
                    if len(batch) >= _GREP_BATCH_LINES or batch_chars >= _GREP_BATCH_CHARS:
                        await scan(batch)
                        batch.clear()
                        batch_chars = 0
        except (httpx.HTTPError, PortainerResponseError) as exc:
            failure = exc
        if batch:
            await scan(batch)
    except _GrepTimeout:
        if coverage.stop_reason is None:
            coverage.stop_reason = "regex_timeout"
    if failure is not None:
        # A stream that broke before delivering anything is an error (wrong
        # container, no access). One that broke later keeps what was read.
        if coverage.lines_scanned == 0:
            raise failure
        coverage.fail(failure)
    return matches


class _WindowTarget(NamedTuple):
    id: str
    name: str
    service: str
    headers: dict[str, str]


def _window_stack_targets(
    containers: list[dict[str, Any]] | None,
    stack_name: str,
) -> list[_WindowTarget]:
    targets = []
    for container in containers or []:
        stack, service = _container_labels(container)
        cid = container["Id"]
        names = container.get("Names") or []
        if stack == stack_name:
            name = names[0].lstrip("/") if names else cid
        elif stack is None and (matches := _stack_targets([container], stack_name)):
            _, name = matches[0]
            # Legacy, unlabelled Swarm and Compose-v1 replica names.
            service = re.sub(r"[._]\d+$", "", name)
        else:
            continue
        _validate_container_id(cid)
        node = _container_node(container)
        headers = {"X-PortainerAgent-Target": node} if node else {}
        targets.append(_WindowTarget(cid, name, service or name, headers))
    return targets


def _replica_name(name: str) -> str:
    """``stack_web.1.<task id>`` -> ``stack_web.1``; other names unchanged."""
    match = _TASK_NAME_RE.fullmatch(name)
    return match[1] if match else name


def _display_names(targets: list[_WindowTarget]) -> list[str]:
    """One distinct result key per target, the short replica name if it can be.

    Two tasks of one slot both run during a start-first update; keyed by the
    short name, one would overwrite the other's errors.
    """
    short = [_replica_name(target.name) for target in targets]
    return [
        name if short.count(name) == 1 else f"{name} ({target.id[:12]})"
        for name, target in zip(short, targets, strict=True)
    ]


def _service_targets(
    containers: list[dict[str, Any]] | None, stack_name: str, service: str
) -> list[_WindowTarget]:
    """Running containers of one service: by labels, else by legacy names."""
    named = []
    for container in containers or []:
        stack, labelled = _container_labels(container)
        if stack is None or labelled is None:
            if _stack_targets([container], stack_name, service=service):
                named.append(container)
        # Swarm prefixes the service name with the stack's, Compose does not.
        elif stack == stack_name and labelled in (service, f"{stack_name}_{service}"):
            named.append(container)
    return _window_stack_targets(named, stack_name)


# Container states in which Docker lists a container without `all=true`.
_LIVE_STATES = frozenset({"running", "restarting", "paused"})


# Without a Portainer agent the container list covers one node of the cluster.
_ONE_NODE_NOTE = (
    "not running on the connected node; it may run on another one: check portainer_stack_status"
)


def _split_live(
    containers: list[dict[str, Any]] | None, stack_name: str
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """``(live containers, services of the stack with none)`` of an ``all=true`` list.

    A crashed service has no container to scan, so without the second part a
    scan answers "no errors" for exactly the service that is down. Reported
    per service with its newest container: finished tasks next to a running
    one are ordinary Swarm history.
    """
    live: list[dict[str, Any]] = []
    dead: list[dict[str, Any]] = []
    for container in containers or []:
        state = container.get("State")
        (live if state is None or state in _LIVE_STATES else dead).append(container)
    running = {target.service for target in _window_stack_targets(live, stack_name)}
    down: dict[str, dict[str, Any]] = {}
    for container in sorted(dead, key=lambda c: c.get("Created") or 0, reverse=True):
        for target in _window_stack_targets([container], stack_name):
            if target.service not in running and target.service not in down:
                down[target.service] = {
                    "container_id": target.id[:12],
                    "state": container.get("State"),
                    "status": container.get("Status"),
                }
                if _SWARM_SERVICE_LABEL in (container.get("Labels") or {}) and not target.headers:
                    down[target.service]["note"] = _ONE_NODE_NOTE
    return live, down


class _FoundLine(NamedTuple):
    ns: int
    order: int
    stamp: str
    text: str
    clipped: bool


class _NewestLines:
    """The newest matching lines of one service, within the whole answer's limits."""

    def __init__(self, limit: int) -> None:
        self.found = 0
        self._limit = limit
        self._chars = 0
        self._heap: list[_FoundLine] = []

    def add(self, ns: int, stamp: str, text: str) -> None:
        self.found += 1
        if len(self._heap) == self._limit and ns < self._heap[0].ns:
            return
        # Redacted in newest_first(): during an outage most of these are dropped
        # again. One extra character lets redact_secrets() mark its cut.
        clipped = len(text) > _MAX_REDACT_CHARS
        line = _FoundLine(ns, self.found, stamp, text[: _MAX_REDACT_CHARS + 1], clipped)
        heapq.heappush(self._heap, line)
        self._chars += len(line.text) + 1
        while len(self._heap) > self._limit or self._chars > _MAX_LOG_CHARS:
            self._chars -= len(heapq.heappop(self._heap).text) + 1

    def newest_first(self) -> list[_FoundLine]:
        newest = sorted(self._heap, reverse=True)
        return [line._replace(text=redact_secrets(line.text)) for line in newest]


def _share_lines(services: list[_NewestLines], limit: int) -> list[list[_FoundLine]]:
    """Split one answer's line and character budget evenly between services.

    One line per service in turn, newest first: a noisy service cannot push
    out the single error of a quiet one. Each result is in time order.
    """
    queues = [iter(service.newest_first()) for service in services]
    shares: list[list[_FoundLine]] = [[] for _ in services]
    active = list(range(len(services)))
    chars = _MAX_LOG_CHARS
    while active and limit > 0:
        for index in active[:]:
            line = next(queues[index], None)
            if line is None or len(line.text) + 1 > chars or limit <= 0:
                active.remove(index)
                continue
            chars -= len(line.text) + 1
            limit -= 1
            shares[index].append(line)
    return [share[::-1] for share in shares]


async def _stack_log_window(
    client: PortainerClient,
    eid: int,
    stack_name: str,
    targets: list[_WindowTarget],
    down: dict[str, dict[str, Any]],
    window: _LogWindow,
    timeout: float,
    max_matches: int,
    max_bytes: int,
    *,
    deadline: float,
) -> str:
    services: dict[str, list[_WindowTarget]] = {}
    for target in targets[:_MAX_STACK_TARGETS]:
        services.setdefault(target.service, []).append(target)

    limit = _clamp_matches(max_matches)
    sem = asyncio.Semaphore(_STACK_FANOUT_LIMIT)
    combined = _LogCoverage(window, max_bytes, deadline=deadline)

    async def scan(
        replicas: list[_WindowTarget],
    ) -> tuple[_LogCoverage, _NewestLines, dict[str, Any]]:
        coverage = _LogCoverage(window, max_bytes, deadline=deadline)
        matches = _NewestLines(limit)
        failed: list[str] = []
        failure_reasons: dict[str, str] = {}
        scanned = 0
        attempted = 0
        async with sem:
            for target in replicas:
                if time.monotonic() >= deadline:
                    coverage.stop_reason = "time_limit"
                    break
                attempted += 1
                path = f"/api/endpoints/{eid}/docker/containers/{quote(target.id, safe='')}/logs"
                try:
                    async with aclosing(
                        _docker_window_lines(
                            client,
                            path,
                            coverage,
                            timeout,
                            headers=target.headers,
                        )
                    ) as lines:
                        async for _, text, ns, stamp in lines:
                            if _ERROR_LINE_RE.search(text):
                                matches.add(ns, stamp, text)
                    scanned += 1
                except Exception as exc:
                    reason = redact_secrets(str(exc))[:300] or type(exc).__name__
                    failed.append(target.name)
                    failure_reasons[target.name] = reason
                    logger.warning("Failed to read logs for %s: %s", target.name, reason)
                if coverage.bytes_limited or coverage.stop_reason is not None:
                    break
        return (
            coverage,
            matches,
            {
                "containers_scanned": scanned,
                "containers_failed": failed,
                "containers_skipped": len(replicas) - attempted,
                "failure_reasons": failure_reasons,
            },
        )

    scans = await asyncio.gather(*(scan(replicas) for replicas in services.values()))
    shares = _share_lines([matches for _, matches, _ in scans], limit)
    results: dict[str, dict[str, Any]] = {}
    total_clipped = 0
    for service, (coverage, matches, outcome), lines in zip(services, scans, shares, strict=True):
        for line in lines:
            coverage.returned(line.ns, line.stamp)
        combined.include(coverage)
        clipped = sum(line.clipped for line in lines)
        total_clipped += clipped
        results[service] = {
            **coverage.summary(len(lines) < matches.found, clipped),
            "errors_found": matches.found,
            "errors": [line.text for line in lines],
            **outcome,
        }
    matches_limited = any(r["truncation_reason"] == "matches_limit" for r in results.values())
    body = {
        "stack": stack_name,
        **window.bounds(),
        **combined.summary(matches_limited, total_clipped),
        "total_errors": sum(r["errors_found"] for r in results.values()),
        "containers_omitted": max(0, len(targets) - _MAX_STACK_TARGETS),
        "services": results,
    }
    if down:
        body["services_not_running"] = down
    if not targets:
        body["message"] = f"No running containers found for stack '{stack_name}'"
    return json.dumps(body, indent=2, ensure_ascii=False)


async def _change_state(
    client: PortainerClient,
    eid: int,
    container_id: str,
    action: str,
    done: str,
    headers: dict[str, str],
) -> str:
    body: dict[str, Any] = {"status": done, "container_id": container_id}
    try:
        await client.post(
            f"/api/endpoints/{eid}/docker/containers/{container_id}/{action}",
            headers=headers,
            # Docker answers only after the container's stop grace period.
            timeout=get_config().long_timeout,
        )
    except httpx.HTTPStatusError as exc:
        # 304: the container already was in the requested state.
        if exc.response.status_code != 304:
            raise
        body = {"status": f"already_{done}", "container_id": container_id}
    return json.dumps(body, indent=2, ensure_ascii=False)


def register(mcp: FastMCP) -> None:
    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_containers_list(
        endpoint_id: int | None = None,
        show_all: bool = False,
        name_filter: str | None = None,
        stack_filter: str | None = None,
    ) -> str:
        """List containers on an endpoint, with their stack and service.

        On a Swarm endpoint prefer portainer_services_list / stack_status —
        containers there are task instances that come and go. When `node` is
        set, pass it to the other container tools: the container may live on
        another node than the one Portainer talks to.

        Args:
            endpoint_id: Target endpoint ID (uses default if omitted)
            show_all: If true, show all containers including stopped ones
            name_filter: Only return containers whose name contains this
                substring (server-side Docker filter)
            stack_filter: Only return containers belonging to this stack
                (Swarm namespace or Compose project label, exact match)
        """
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        params = {"all": "true" if show_all else "false"}
        if name_filter is not None:
            validate_filter(name_filter, "name_filter")
            params["filters"] = json.dumps({"name": [name_filter]})
        if stack_filter is not None and not _STACK_NAME_RE.fullmatch(stack_filter):
            raise ValueError(f"Invalid stack_filter: {stack_filter!r}")
        containers = await client.get(
            f"/api/endpoints/{eid}/docker/containers/json",
            params=params,
        )
        result = []
        for c in containers or []:
            # Swarm and Compose use different label keys, so the stack match
            # is done client-side (Docker's label filter can't express OR).
            stack, service = _container_labels(c)
            if stack_filter is not None and stack != stack_filter:
                continue
            result.append(
                {
                    "id": c["Id"][:12],
                    "names": c.get("Names", []),
                    "image": c.get("Image"),
                    "state": c.get("State"),
                    "status": c.get("Status"),
                    "created": c.get("Created"),
                    "stack": stack,
                    "service": service,
                    "node": _container_node(c),
                }
            )
        return json.dumps(result, indent=2, ensure_ascii=False)

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_container_inspect(
        container_id: str,
        endpoint_id: int | None = None,
        node: str | None = None,
        reveal_env: bool = False,
    ) -> str:
        """Get detailed information about a container.

        Credential-looking values in its environment, command, labels and log
        options are masked as [REDACTED] unless reveal_env=true.

        Args:
            container_id: Container ID or name
            endpoint_id: Target endpoint ID (uses default if omitted)
            node: Swarm node running the container (`node` in containers_list)
            reveal_env: Return credential values unmasked (default false)
        """
        _validate_container_id(container_id)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        data = await client.get(
            f"/api/endpoints/{eid}/docker/containers/{container_id}/json",
            headers=_node_headers(node),
        )
        return inspect_response(data, reveal_env)

    @mcp.tool(**ENSURE)
    @tool_error_handler
    async def portainer_container_start(
        container_id: str,
        endpoint_id: int | None = None,
        node: str | None = None,
    ) -> str:
        """Start a stopped container.

        Args:
            container_id: Container ID or name
            endpoint_id: Target endpoint ID (uses default if omitted)
            node: Swarm node running the container (`node` in containers_list)
        """
        _validate_container_id(container_id)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        node_headers = _node_headers(node)
        logger.info("AUDIT: Starting container %s on endpoint %d", container_id, eid)
        return await _change_state(client, eid, container_id, "start", "started", node_headers)

    @mcp.tool(**DESTROY)
    @tool_error_handler
    async def portainer_container_stop(
        container_id: str,
        endpoint_id: int | None = None,
        node: str | None = None,
    ) -> str:
        """Stop a running container.

        Args:
            container_id: Container ID or name
            endpoint_id: Target endpoint ID (uses default if omitted)
            node: Swarm node running the container (`node` in containers_list)
        """
        _validate_container_id(container_id)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        node_headers = _node_headers(node)
        logger.info("AUDIT: Stopping container %s on endpoint %d", container_id, eid)
        return await _change_state(client, eid, container_id, "stop", "stopped", node_headers)

    @mcp.tool(**DESTROY)
    @tool_error_handler
    async def portainer_container_restart(
        container_id: str,
        endpoint_id: int | None = None,
        node: str | None = None,
    ) -> str:
        """Restart a container.

        Args:
            container_id: Container ID or name
            endpoint_id: Target endpoint ID (uses default if omitted)
            node: Swarm node running the container (`node` in containers_list)
        """
        _validate_container_id(container_id)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        node_headers = _node_headers(node)
        logger.info("AUDIT: Restarting container %s on endpoint %d", container_id, eid)
        return await _change_state(client, eid, container_id, "restart", "restarted", node_headers)

    @mcp.tool(**DESTROY)
    @tool_error_handler
    async def portainer_container_remove(
        container_id: str,
        force: bool = False,
        endpoint_id: int | None = None,
        node: str | None = None,
    ) -> str:
        """Remove a container.

        Args:
            container_id: Container ID or name
            force: Force removal of a running container (default false)
            endpoint_id: Target endpoint ID (uses default if omitted)
            node: Swarm node running the container (`node` in containers_list)
        """
        _validate_container_id(container_id)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        node_headers = _node_headers(node)
        logger.info(
            "AUDIT: Removing container %s (force=%s) on endpoint %d",
            container_id,
            force,
            eid,
        )
        await client.delete(
            f"/api/endpoints/{eid}/docker/containers/{container_id}",
            params={"force": "true" if force else "false"},
            headers=node_headers,
        )
        return json.dumps(
            {"status": "removed", "container_id": container_id},
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_container_logs(
        container_id: str,
        tail: int = 100,
        since: str | None = None,
        timestamps: bool = False,
        endpoint_id: int | None = None,
        node: str | None = None,
    ) -> str:
        """Get container logs.

        When the output is `truncated`, `truncation_reason` says why; over the
        size limit the oldest lines are dropped. `tail` still applies with
        `since`: `tail_limited` means older lines of that period may exist
        (use portainer_container_logs_grep for a whole time window).

        Args:
            container_id: Container ID or name
            tail: Number of lines from the end of the logs (default 100, max 1000)
            since: Only lines newer than this: a duration ("10m", "2h", "1d"),
                a Unix timestamp or an ISO-8601 datetime
            timestamps: Prefix every line with its timestamp (default false)
            endpoint_id: Target endpoint ID (uses default if omitted)
            node: Swarm node running the container (`node` in containers_list)
        """
        _validate_container_id(container_id)
        tail = max(1, min(tail, 1000))
        params = _log_params(tail, since, timestamps)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        body = await _read_tail_logs(
            client,
            f"/api/endpoints/{eid}/docker/containers/{container_id}/logs",
            params,
            _node_headers(node),
        )
        return json.dumps(
            {"container_id": container_id, "tail": tail, "since": since, **body},
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_container_logs_grep(
        container_id: str,
        pattern: str,
        tail: int = 500,
        context_lines: int = 0,
        since: str | None = None,
        timestamps: bool = False,
        endpoint_id: int | None = None,
        until: str | None = None,
        max_matches: int = _DEFAULT_LOG_MATCHES,
        max_bytes: int = _DEFAULT_LOG_BYTES,
        node: str | None = None,
    ) -> str:
        """Search container logs for lines matching a regex pattern.

        Returns only matching lines (with optional context). Useful for
        finding specific errors, status codes, or keywords. With `since`, the
        MCP server scans the time window even after reaching the match limit;
        the earliest matches are returned, so narrow `since` to see later ones.

        Args:
            container_id: Container ID or name
            pattern: Regex pattern to search for (case-insensitive)
            tail: Lines to fetch without since (default 500, max 1000)
            context_lines: Lines of context around each match (default 0, max 5)
            since: Only scan lines newer than this: a duration ("10m", "2h",
                "1d"), a Unix timestamp or an ISO-8601 datetime
            timestamps: Prefix every line with its timestamp (default false)
            endpoint_id: Target endpoint ID (uses default if omitted)
            until: End of the window, same formats as since (default: now)
            max_matches: Window matches to return (default 200, max 1000)
            max_bytes: Window Docker response byte limit (default 32 MiB, max 1 GiB)
            node: Swarm node running the container (`node` in containers_list)
        """
        _validate_container_id(container_id)
        tail = max(1, min(tail, 1000))
        context_lines = max(0, min(context_lines, 5))
        node_headers = _node_headers(node)
        window = _LogWindow.parse(since, until)
        if len(pattern) > _MAX_GREP_PATTERN_CHARS:
            raise ValueError(f"Regex pattern too long (max {_MAX_GREP_PATTERN_CHARS} chars)")
        try:
            re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Invalid regex pattern: {exc}") from None

        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        path = f"/api/endpoints/{eid}/docker/containers/{quote(container_id, safe='')}/logs"
        if window is not None:
            coverage = _LogCoverage(
                window,
                _clamp_bytes(max_bytes),
                deadline=time.monotonic() + config.long_timeout,
            )
            async with _RegexSearch(pattern) as search:
                matches = await _grep_window(
                    client,
                    path,
                    coverage,
                    config.long_timeout,
                    search,
                    context_lines,
                    timestamps,
                    max_matches,
                    node_headers,
                )
            return json.dumps(
                {
                    "container_id": container_id,
                    "pattern": pattern,
                    **window.bounds(),
                    **coverage.summary(matches.limited, matches.budget.clipped),
                    "matches_found": matches.found,
                    "lines": matches.lines,
                },
                indent=2,
                ensure_ascii=False,
            )

        resp = await client.request(
            "GET",
            path,
            params=_log_params(tail, since, timestamps),
            headers=node_headers,
            timeout=config.long_timeout,
        )
        text = _parse_docker_stream(resp.content)
        lines = text.splitlines()

        async with _RegexSearch(pattern) as search:
            hit_indices = await search.indices(lines, _GREP_SCAN_TIMEOUT)

        if context_lines > 0 and hit_indices:
            visible: set[int] = set()
            for idx in hit_indices:
                for j in range(
                    max(0, idx - context_lines),
                    min(len(lines), idx + context_lines + 1),
                ):
                    visible.add(j)
            output_lines = [lines[i] for i in sorted(visible)]
        else:
            output_lines = [lines[i] for i in hit_indices]

        # Cap the data before serializing so the envelope stays valid JSON.
        output_lines, truncated = _cap_lines(output_lines, _MAX_LOG_CHARS)
        return json.dumps(
            {
                "container_id": container_id,
                "pattern": pattern,
                "lines_scanned": len(lines),
                "matches_found": len(hit_indices),
                "truncated": truncated,
                "lines": output_lines,
            },
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_stack_logs_errors(
        stack_name: str,
        tail: int = 500,
        endpoint_id: int | None = None,
        since: str | None = None,
        until: str | None = None,
        max_matches: int = _DEFAULT_LOG_MATCHES,
        max_bytes: int = _DEFAULT_LOG_BYTES,
    ) -> str:
        """Scan all running containers in a stack for errors.

        Looks for HTTP 4xx/5xx, exceptions, fatal/critical/emergency log
        levels, panics, OOM, PHP errors, and similar patterns. Window scans
        find running replicas by stack labels or legacy names, share a byte
        limit across replicas, and report coverage and failures by service;
        `max_matches` is split between services and keeps the newest lines.
        Only running containers are read: a service without one is listed in
        `services_not_running` (a cron service at rest is normal there), and
        its last container's log needs portainer_container_logs.

        Args:
            stack_name: Stack name prefix (e.g. "taylor", "blog", "somnlyx")
            tail: Lines to scan per container without since (default 500, max 1000)
            endpoint_id: Target endpoint ID (uses default if omitted)
            since: Start of window: duration, Unix seconds or ISO-8601 datetime
            until: End of the window, same formats as since (default: now)
            max_matches: Window matches to return across the stack (default 200, max 1000)
            max_bytes: Window Docker response byte limit per service (default 32 MiB, max 1 GiB)
        """
        if not _STACK_NAME_RE.fullmatch(stack_name):
            raise ValueError(f"Invalid stack_name: {stack_name!r}")
        tail = max(1, min(tail, 1000))
        window = _LogWindow.parse(since, until)

        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)

        deadline = time.monotonic() + config.long_timeout
        containers = await client.get(
            f"/api/endpoints/{eid}/docker/containers/json",
            params={"all": "true"},
        )
        containers, down = _split_live(containers, stack_name)
        if window is not None:
            return await _stack_log_window(
                client,
                eid,
                stack_name,
                _window_stack_targets(containers, stack_name),
                down,
                window,
                config.long_timeout,
                max_matches,
                _clamp_bytes(max_bytes),
                deadline=deadline,
            )
        targets = _window_stack_targets(containers, stack_name)

        if not targets:
            return json.dumps(
                {
                    "stack": stack_name,
                    "containers_scanned": 0,
                    "total_errors": 0,
                    "message": f"No running containers found for stack '{stack_name}'",
                    **({"services_not_running": down} if down else {}),
                },
                indent=2,
                ensure_ascii=False,
            )

        if len(targets) > _MAX_STACK_TARGETS:
            logger.warning(
                "Stack %r has %d containers; scanning only the first %d",
                stack_name,
                len(targets),
                _MAX_STACK_TARGETS,
            )
            targets = targets[:_MAX_STACK_TARGETS]

        # Bound concurrency so a large stack can't exhaust the connection pool.
        sem = asyncio.Semaphore(_STACK_FANOUT_LIMIT)
        names = _display_names(targets)

        async def _fetch_errors(
            name: str, target: _WindowTarget
        ) -> tuple[str, str, int, list[str]]:
            async with sem:
                resp = await client.request(
                    "GET",
                    f"/api/endpoints/{eid}/docker/containers/{target.id}/logs",
                    params={"stdout": "true", "stderr": "true", "tail": str(tail)},
                    headers=target.headers,
                    timeout=config.long_timeout,
                )
                text = _parse_docker_stream(resp.content)
                all_lines = text.splitlines()
                errors = [ln for ln in all_lines if _ERROR_LINE_RE.search(ln)]
                return name, target.id[:12], len(all_lines), errors

        # return_exceptions=True so one container's failure yields partial
        # results instead of aborting the whole scan.
        results = await asyncio.gather(
            *map(_fetch_errors, names, targets),
            return_exceptions=True,
        )

        container_results = {}
        total_errors = 0
        failed: list[str] = []
        # First-come-first-served output budget across containers, applied to
        # the data before serialization so the envelope stays valid JSON.
        remaining = _MAX_LOG_CHARS
        truncated = False
        for failed_name, result in zip(names, results, strict=True):
            if isinstance(result, BaseException):
                failed.append(failed_name)
                logger.warning("Failed to fetch logs for %s: %s", failed_name, result)
                continue
            name, cid, lines_scanned, errors = result
            total_errors += len(errors)
            kept, dropped = _cap_lines(errors, remaining)
            remaining -= sum(len(ln) + 1 for ln in kept)
            truncated = truncated or dropped
            container_results[name] = {
                "container_id": cid,
                "lines_scanned": lines_scanned,
                "errors_found": len(errors),
                "errors": kept,
            }

        return json.dumps(
            {
                "stack": stack_name,
                "containers_scanned": len(container_results),
                "containers_failed": len(failed),
                **({"failed": failed} if failed else {}),
                **({"services_not_running": down} if down else {}),
                "total_errors": total_errors,
                "truncated": truncated,
                "containers": container_results,
            },
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(**READ)
    @tool_error_handler
    async def portainer_container_stats(
        container_id: str,
        endpoint_id: int | None = None,
        node: str | None = None,
    ) -> str:
        """Get live CPU, memory, and network stats for a container.

        Args:
            container_id: Container ID or name
            endpoint_id: Target endpoint ID (uses default if omitted)
            node: Swarm node running the container (`node` in containers_list)
        """
        _validate_container_id(container_id)
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        s = await client.get(
            f"/api/endpoints/{eid}/docker/containers/{container_id}/stats",
            params={"stream": "false"},
            headers=_node_headers(node),
            # stream=false still waits for two CPU samples on the daemon side.
            timeout=config.long_timeout,
        )
        if not isinstance(s, dict):
            raise ValueError(f"No stats returned for container {container_id}")

        # CPU usage calculation
        cpu_stats = s.get("cpu_stats", {})
        precpu_stats = s.get("precpu_stats", {})
        cpu_delta = cpu_stats.get("cpu_usage", {}).get("total_usage", 0) - precpu_stats.get(
            "cpu_usage", {}
        ).get("total_usage", 0)
        system_delta = cpu_stats.get("system_cpu_usage", 0) - precpu_stats.get(
            "system_cpu_usage", 0
        )
        # Docker's canonical fallback chain: some daemons report
        # online_cpus: 0 explicitly (cgroup v1), others omit it entirely.
        online_cpus = (
            cpu_stats.get("online_cpus")
            or len(cpu_stats.get("cpu_usage", {}).get("percpu_usage") or [])
            or 1
        )
        cpu_percent = 0.0
        if system_delta > 0:
            cpu_percent = round((cpu_delta / system_delta) * online_cpus * 100, 2)

        # Memory
        mem = s.get("memory_stats") or {}
        mem_usage = mem.get("usage", 0)
        # Same as `docker stats`: reclaimable page cache is not memory the
        # container needs (cgroup v1 key first, then v2).
        mem_detail = mem.get("stats") or {}
        cache = mem_detail.get("total_inactive_file", mem_detail.get("inactive_file", 0))
        if cache < mem_usage:
            mem_usage -= cache
        mem_limit = mem.get("limit", 0)
        mem_percent = round((mem_usage / mem_limit) * 100, 2) if mem_limit > 0 else 0

        # Network I/O
        net = s.get("networks") or {}
        net_rx = sum(v.get("rx_bytes", 0) for v in net.values())
        net_tx = sum(v.get("tx_bytes", 0) for v in net.values())

        # Block I/O
        blk = (s.get("blkio_stats") or {}).get("io_service_bytes_recursive") or []
        # cgroup v1 reports "Read"/"Write", v2 "read"/"write".
        blk_read = sum(e.get("value", 0) for e in blk if str(e.get("op")).lower() == "read")
        blk_write = sum(e.get("value", 0) for e in blk if str(e.get("op")).lower() == "write")

        def _mb(b: int) -> float:
            return round(b / 1_048_576, 1)

        return json.dumps(
            {
                "cpu_percent": cpu_percent,
                "online_cpus": online_cpus,
                "memory_usage_mb": _mb(mem_usage),
                "memory_limit_mb": _mb(mem_limit),
                "memory_percent": mem_percent,
                "network_rx_mb": _mb(net_rx),
                "network_tx_mb": _mb(net_tx),
                "block_read_mb": _mb(blk_read),
                "block_write_mb": _mb(blk_write),
                "pids": s.get("pids_stats", {}).get("current", 0),
            },
            indent=2,
            ensure_ascii=False,
        )

    @mcp.tool(**EXECUTE)
    @tool_error_handler
    async def portainer_container_exec(
        container_id: str,
        command: str,
        workdir: str | None = None,
        user: str | None = None,
        endpoint_id: int | None = None,
        node: str | None = None,
    ) -> str:
        """Execute a command inside a running container and return its output.

        Not for commands that never end (`tail -f`, servers): the output is
        returned once the time limit passes, but the process keeps running.
        exit_code is -1 when it is unknown.

        Args:
            container_id: Container ID or name
            command: Shell command to execute (run via sh -c)
            workdir: Working directory inside the container
            user: User to run the command as (e.g. 'root', '1000:1000')
            endpoint_id: Target endpoint ID (uses default if omitted)
            node: Swarm node running the container (`node` in containers_list)
        """
        _validate_container_id(container_id)
        if len(command) > 4096:
            raise ValueError("Command too long (max 4096 chars)")
        client = get_client()
        config = get_config()
        eid = resolve_endpoint(endpoint_id, config.default_endpoint)
        node_headers = _node_headers(node)
        # Redact the full command before truncating the preview, so a secret
        # split across the cut can never land in the log half-masked.
        logger.info(
            "AUDIT: Exec in container %s on endpoint %d: %s",
            container_id,
            eid,
            redact_secrets(command)[:500],
        )

        exec_body: dict[str, Any] = {"Cmd": ["sh", "-c", command]}
        if workdir:
            exec_body["WorkingDir"] = workdir
        if user:
            exec_body["User"] = user
        output, exit_code, fields = await _run_exec(
            client, eid, container_id, exec_body, node_headers
        )
        if len(output) > _MAX_LOG_CHARS:
            output = output[:_MAX_LOG_CHARS] + f"\n... truncated ({len(output)} total chars)"

        return json.dumps(
            {"exit_code": exit_code, "output": output, **fields},
            indent=2,
            ensure_ascii=False,
        )
