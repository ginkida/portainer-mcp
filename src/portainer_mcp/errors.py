from __future__ import annotations

import functools
import json
import logging
import re
from collections.abc import Awaitable, Callable
from typing import Any, ParamSpec

import httpx

logger = logging.getLogger(__name__)

P = ParamSpec("P")


class PortainerResponseError(RuntimeError):
    """Portainer answered 2xx with a body that is not JSON (or not the API's).

    The realistic trigger is a reverse proxy or SSO gateway in front of
    Portainer answering with an HTML login/error page: the HTTP status says
    "fine", the body says nothing usable. Surfaced as its own envelope so the
    user sees *what* came back instead of a generic "Internal error".
    """

REDACTED = "[REDACTED]"

# Redacts the most common secret shapes from audit-log previews so credentials
# passed inside an exec command / tinker snippet never land in stderr logs.
# Covered shapes: Authorization headers, bare bearer tokens, KEY=value /
# KEY: value (including suffixed keys like SECRET_ACCESS_KEY and quoted values
# with spaces), quoted keys (JSON, PHP and Python literals), --password-like
# flags in a command line or an argument list, connection-string credentials
# and htpasswd hashes.
# Known residual gaps (deliberate, to avoid mangling ordinary commands and
# prose like "CSRF token expired" or "find . -print"): bare space-separated
# pairs ("password hunter2") and glued short flags ("mysql -pSECRET").
# IMPORTANT: keep every wildcard in these patterns bounded or anchored. A
# leading `\w*` (or an unbounded `\w*` between the keyword and `[=:]`) makes
# re.sub backtrack quadratically on long secret-free / keyword-run text —
# measured 100x slowdowns. The `{0,64}` suffix bound keeps scanning linear
# while still covering long key names like SECRET_ACCESS_KEY_ID. The value
# patterns run to a delimiter instead: each one always matches once started,
# and the search resumes after it.
_QUOTED = (
    r"(?:\\\"[^\"]*\"|\\'[^']*'"  # escaped inside a shell string: \"value\"
    r"|\"[^\"\\]*(?:\\[\s\S][^\"\\]*)*\""
    r"|'[^'\\]*(?:(?:\\[\s\S]|'')[^'\\]*)*'"  # '' is YAML's escaped quote
    r"|\\?[\"'][^\n]*)"  # never closed: the rest of the line
)
# An unquoted word; a quote that closes an *enclosing* string is left out.
_WORD = r"(?:[^\s\"']\S*?(?=\\?[\"'](?:[\]});]{0,8}(?:,|\s|$))|\s|$))"
# A list or an object; the quotes inside belong to it, not to the text around.
_BRACKETED = r"(?:(?!\[REDACTED\])(?:\[[^\[\]\n]*\]|\{[^{}\n]*\}|[\[{])\S*)"
# `Bearer <token>`: the scheme is not the secret, the next word is.
_SCHEME = r"(?:(?:bearer|basic|digest|token)[ \t]{1,16}(?!-))"
# A shell word may go on after a quote closes: 'two'words, "a"'b'.
_SHELL_WORD = (
    rf"(?:{_QUOTED}(?:[^\s\"',;)\]}}\\]|\"[^\"\s]*\"|'[^'\s]*'"
    # 'it'\''s': the shell's way to put a quote inside a quoted word; JSON
    # doubles the backslash.
    r"|\\{1,2}'(?=')'[^'\n]*'|\\\"(?=\")\"[^\"\n]*\")*"
    rf"|{_BRACKETED}|{_SCHEME}?{_WORD})"
)
# Not a value but a reference to one (or a mask already in place). `$name` in
# lower case is left out: in a PHP or shell literal that is as likely a value.
_KEPT = (
    r"(?-i:\[REDACTED\]|\$\$?(?:\{[A-Za-z_]\w{0,255}\}|[A-Z_][A-Z0-9_]{0,255})"
    r"|/run/secrets/[\w.\-]{1,128})"
)
_NOT_KEPT = rf"(?!\\?[\"']?{_SCHEME}?{_KEPT}(?:\\?[\"']){{0,3}}(?:[)\]}};\s]|,\s|,?$))"
_EQUALS = r"(?:=+>|=+(?![=>]))"
_SECRET_RE = re.compile(
    r"(?i)(?:"
    rf"authorization\s*[:=]\s*(?!(?:[\w\-]{{1,32}}[ \t]{{1,16}})?{_KEPT}(?:[\"'\s]|$))"
    rf"(?:(?:[\w\-]{{1,32}}[ \t]{{1,16}})?{_QUOTED}|[^\s\"'][^\"'\r\n]*)"
    r"|\bbearer\s+[a-z0-9._~+/=-]{8,}"
    r"|(?:"
    r"(?:api[_-]?key|secret|token|password|passwd|passphrase|pwd)\w{0,64}"
    rf"\s*(?:{_EQUALS}|:)"
    # Short names prove less, so only the NAME=value form counts.
    rf"|(?:(?<=_)(?:key|auth)|(?<!by)(?<!com)pass)\s{{0,4}}{_EQUALS}"
    rf")\s*{_NOT_KEPT}{_SHELL_WORD}"
    r")"
)
# Keys whose value is masked in place, so the text around it stays readable:
# a quoted key, a YAML flow-mapping key and a command-line flag. The first two
# are matched for any name; is_sensitive_env_name() decides.
_QUOTED_KEY_RE = re.compile(
    r"\\?(?P<q>[\"'])(?P<name>[\w.\-]{1,128})\\?(?P=q)\]?\s{0,16}(?:=+>?|:)\s{0,16}"
)
_FLOW_KEY_RE = re.compile(r"[{,]\s{0,16}(?P<name>[A-Za-z_][\w.\-]{0,127})\s{0,16}:\s{1,16}")
_SECRET_FLAG = (
    r"--(?!no-)[\w.\-]{0,80}?(?:password|passwd|passphrase|(?<!by)(?<!com)pass"
    r"|masterauth|token|secret|(?:api|access|secret|private|encryption|auth|master)[_\-]?key)"
)
_FLAG_RE = re.compile(
    rf"(?i)(?:^|(?<=[\s\"'\[,(])){_SECRET_FLAG}"
    r"(?:=+>?|(?:[ \t]{1,16}|\\?[\"']\s{0,16},?\s{0,16}(?=\\?[\"']))(?!\\?[\"']?--))"
)
_WORD_VALUE_RE = re.compile(_SHELL_WORD, re.IGNORECASE)
_KEPT_ITEM = rf"{_SCHEME}?{_KEPT}(?=[\s,}}\]]|$)"  # the braces of ${{X}} are its own
_QUOTED_KEY_VALUE_RE = re.compile(
    rf"{_QUOTED}|{_KEPT_ITEM}|\[[^\[\]]*\]|{_SCHEME}?[^\s,}}\]\[{{\"'][^\s,}}\]]*", re.IGNORECASE
)
_FLOW_VALUE_RE = re.compile(
    rf"{_QUOTED}|{_KEPT_ITEM}|\[[^\[\]]*\]|[^\s,}}\]\[{{\"'][^,}}\]\n]*", re.IGNORECASE
)
_KEPT_RE = re.compile(rf"(?i:{_SCHEME})?{_KEPT}")
_OPEN_QUOTE_RE = re.compile(r"\\?[\"']")
_EMPTY_VALUES = frozenset({"", "null", "true", "false", "~", "[]"})
# Credentials embedded in connection strings: scheme://user:pass@host/... —
# the user part may be empty (redis://:pass@host) and the password may itself
# contain '@' (postgres://u:p@ss@host), so consume greedily to the LAST '@'
# within the token. Userinfo without a password is a token when it is long or
# has a known prefix (`https://ghp_…@github.com`), else a login (`ssh://git@`)
# or a reference (`https://${GITHUB_DEPLOY_TOKEN}@github.com`).
_URL_CREDS_RE = re.compile(
    r"://(?:[^/\s:@]*:[^/\s]+"
    r"|(?:gh[a-z]_|github_pat_|gl[a-z]{1,8}-)[^/\s:@]+"
    rf"|(?!{_KEPT}@)[^/\s:@]{{20,}})@"
)
# A Go MySQL DSN has no scheme: `user:pass@tcp(host:3306)/db`, `user:pass@(host)/`.
_GO_DSN_RE = re.compile(r"(?<![\w.\-])([\w.\-]{1,64}):[^\s\"']{1,256}?@(?=(?:tcp6?|unix)?\()")
# `user:$apr1$…` / `user:$$2y$$…` (basic-auth users in a Traefik label).
_HTPASSWD_RE = re.compile(
    r"(?<=:)(?:\${1,2}(?:apr1|2[abxy]|[156])\${1,2}[\w./$]{16,}|\{SHA\}[\w+/=]{16,})"
)

# Bound the redaction input so a huge exception/command string can't burn CPU
# on the event loop (and so error envelopes stay reasonably sized). Truncating
# BEFORE redaction is safe: if the cut splits a KEY=value pair, the value tail
# is discarded entirely and the surviving portion still matches on the key.
_MAX_REDACT_CHARS = 10_000


def redact_secrets(text: str) -> str:
    """Replace obvious secret material with a placeholder for safe logging."""
    if len(text) > _MAX_REDACT_CHARS:
        text = text[:_MAX_REDACT_CHARS] + "... (truncated)"
    return _redact_shapes(text)


def _redact_shapes(value: str) -> str:
    """The generic pass: URL credentials, ``--password`` flags, ``k=v`` pairs."""
    value = _URL_CREDS_RE.sub(f"://{REDACTED}@", value)
    value = _GO_DSN_RE.sub(rf"\1:{REDACTED}@", value)
    value = _HTPASSWD_RE.sub(REDACTED, value)
    value = _mask_flags(value)
    value = _mask_after(_QUOTED_KEY_RE, _QUOTED_KEY_VALUE_RE, value)
    return _SECRET_RE.sub(REDACTED, value)


def _mask_after(key_re: re.Pattern[str], value_re: re.Pattern[str], text: str) -> str:
    """Mask the value that follows each key, keeping the key and the quotes."""
    out: list[str] = []
    pos = 0
    while (key := key_re.search(text, pos)) is not None:
        out.append(text[pos : key.end()])
        pos = key.end()
        name = key.groupdict().get("name")
        if name is not None and not is_sensitive_env_name(name):
            continue
        value = value_re.match(text, pos)
        if value is not None:
            out.append(_mask_value(name or "", value.group()))
            pos = value.end()
    out.append(text[pos:])
    return "".join(out)


def _mask_flags(text: str) -> str:
    # Most text has no flag at all, and the substring test is far cheaper.
    return _mask_after(_FLAG_RE, _WORD_VALUE_RE, text) if "--" in text else text


def _mask_value(name: str, raw: str) -> str:
    opening = _OPEN_QUOTE_RE.match(raw)
    quote = opening.group() if opening else ""
    closed = bool(quote) and len(raw) >= 2 * len(quote) and raw.endswith(quote)
    inner = raw[len(quote) : -len(quote)] if closed else raw[len(quote) :]
    if (
        inner in _EMPTY_VALUES
        or _KEPT_RE.fullmatch(inner)
        or _points_at_secret(name, inner)
        or (not quote and _YAML_ANCHOR_RE.match(inner))
        or (name in _COMPOSE_REFERENCE_KEYS and _REFERENCE_VALUE_RE.match(raw))
    ):
        return raw
    if not closed and quote and quote in inner:
        return REDACTED  # the word goes on after its closing quote
    return f"{quote}{REDACTED}{quote if closed else ''}"


# --- Environment-variable redaction (stack Env, service Env, compose text) ------
#
# Name-based: the *variable name* decides whether its value is masked, so a
# value like "3" under CLICKHOUSE_PASSWORD is hidden while "9000" under
# CLICKHOUSE_PORT is not. Recall-biased on purpose: a false positive costs one
# masked value (reveal_env=true shows it), a miss leaks a credential to the
# model's context.
_SENSITIVE_NAME_SUBSTRINGS = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "credential",
    "private",
    "signature",
    "salt",
)
# Whole segments (split on _ - .) — short words that would over-match as
# substrings ("key" in "monkey", "pass" in "bypass", "auth" in "author").
_SENSITIVE_NAME_SEGMENTS = frozenset({
    "pwd", "pass", "key", "auth", "dsn", "cert", "hash", "jwt", "otp", "totp",
})
_NAME_SPLIT_RE = re.compile(r"[_\-.]")
# "ADMINPASS" is a credential; these end in "pass" and are not.
_NOT_A_PASS = ("bypass", "compass")
# A bare variable reference (`${DB_PASSWORD}` / `$DB_PASSWORD`) is not a
# secret — it is the pointer the model needs to keep when editing compose.
# Forms with a default (`${X:-hunter2}`) are still masked.
_ENV_REFERENCE_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]{0,255}\}?$")
# One `KEY=value` / `KEY: value` / `- KEY=value` compose/env line. The name
# also allows `-` for YAML keys like `db-password`. Bounded quantifiers in the
# prefix keep the per-line scan linear; the value runs to end of line so a
# long secret (PEM, base64 cert) can't slip past a length cap unmasked.
_ENV_LINE_RE = re.compile(
    r"^(?P<prefix>\s{0,64}-?\s{0,64}[\"']?)"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_\-]{0,255})"
    r"(?P<sep>[\"']?\s{0,16}[=:]\s{0,16})"
    r"(?P<value>.+)$"
)
# YAML block scalar indicator (`KEY: |`, `KEY: >-`): the value lives on the
# following, deeper-indented lines.
# The indicator may carry a leading anchor (`&pk |`) and a trailing comment.
_BLOCK_SCALAR_RE = re.compile(
    r"^(?:&[A-Za-z0-9_\-]{1,128}\s{1,16})?[|>][-+]?\d?(?:\s{1,16}#.{0,4096})?$"
)
# Compose short-syntax secret/config references: `secrets: [db_pass, api_key]`.
# The key matches the name heuristic ("secret") but the value is a list of
# secret *names*; masking it wrecks the file while hiding nothing. The
# exemption is deliberately narrow: the exact lowercase compose key (env
# vars are `SECRETS`, case-sensitive), mapping form (`:` separator, not a
# `- ` list item) and a value that is a flow collection opener / list of
# identifiers / YAML anchor — never a quoted string. `SECRETS: ["sk-…"]`
# under `environment:` therefore stays masked.
# (`configs` is not a sensitive name, so only `secrets` needs the exemption.)
_COMPOSE_REFERENCE_KEYS = frozenset({"secrets"})
# Accepted shapes after `secrets:` — nothing (block form follows), a comment,
# an anchor, a flow list / mapping of *unquoted* names (quotes would mean
# string values, which are never secret names), or a multi-line opener.
_REFERENCE_VALUE_RE = re.compile(
    r"^(?:&[A-Za-z0-9_\-]{1,128}(?:\s{1,16}|$))?"  # optional leading anchor
    r"(?:"
    r"\[[ A-Za-z0-9_.\-,]{0,4096}\]?"  # [a, b] or a multi-line opener "["
    r"|\{[ A-Za-z0-9_.\-,:{}/]{0,4096}\}?"  # {name: {file: ./x}} or opener "{"
    r")?"
    r"(?:\s{0,16}#.{0,4096})?$"  # trailing comment
)
# A YAML anchor definition or alias (`&defaults`, `*defaults`) is structure,
# not a value — masking it breaks every later `*alias`, whatever the key.
_YAML_ANCHOR_RE = re.compile(r"^[&*][A-Za-z0-9_\-]{1,128}$")
# Values that point at a secret rather than contain one: a mounted secret
# (`/run/secrets/db`) or, for a `*_FILE` variable, a value that looks like
# a file path: absolute with at least two path segments (`/etc/app/key`),
# or relative (`./`, `../`), built only of path-safe characters — no `:`,
# `@`, `+` — with no segment longer than a plausible file name. A bare
# base64 token that happens to start with `/` or a protocol-relative URL
# (`//u:pw@host`) fails these and stays masked.
_SECRET_MOUNT_PREFIX = "/run/secrets/"
_PATH_VALUE_RE = re.compile(
    r"^(?:\.{1,2}/|/)(?:[A-Za-z0-9_.\-]{1,64}/){0,32}[A-Za-z0-9_.\-]{0,64}$"
)
# An absolute `*_FILE` path must live under a directory a mounted or baked-in
# file plausibly lives in, or name a file with an extension — "/7Hs9kLm2/qRt5"
# (an unpadded token that happens to contain two slashes) is neither.
_KNOWN_FILE_ROOTS = (
    "/run/", "/etc/", "/var/", "/opt/", "/srv/", "/home/", "/root/", "/app/",
    "/config/", "/secrets/", "/certs/", "/data/", "/mnt/", "/tmp/", "/usr/", "/shared/",
)


def is_sensitive_env_name(name: str) -> bool:
    """Heuristic: does this environment-variable name look like a credential?"""
    lowered = name.lower()
    if any(sub in lowered for sub in _SENSITIVE_NAME_SUBSTRINGS):
        return True
    segments = _NAME_SPLIT_RE.split(lowered)
    return segments[-1] == "authorization" or any(
        seg in _SENSITIVE_NAME_SEGMENTS
        or (seg.endswith("pass") and not seg.endswith(_NOT_A_PASS))
        for seg in segments
    )


def _is_reference(value: str) -> bool:
    inner = value.strip()
    if len(inner) >= 2 and inner[0] == inner[-1] and inner[0] in "\"'":
        inner = inner[1:-1]
    return bool(_ENV_REFERENCE_RE.match(inner))


def _points_at_secret(name: str, value: str) -> bool:
    """``DB_PASSWORD_FILE=/run/secrets/db`` names *where* a secret is, and is
    exactly what a model editing compose needs to see. The value must look
    like a path — a ``*_FILE`` name alone proves nothing (``API_KEY_FILE=ghp_…``)."""
    bare = value.strip().strip("\"'")
    if not _PATH_VALUE_RE.match(bare):
        return False  # "/run/secrets/db extra" is not a path either
    if bare.startswith(_SECRET_MOUNT_PREFIX):
        return True
    segments = _NAME_SPLIT_RE.split(name.lower())
    if segments[-1] != "file":
        return False
    if bare.startswith("."):
        return True
    # Absolute: a known root, or a file-like last segment ("key.pem").
    return bare.startswith(_KNOWN_FILE_ROOTS) or "." in bare.rsplit("/", 1)[-1]


def redact_env_value(name: str, value: str) -> str:
    """Mask ``value`` when ``name`` looks sensitive; otherwise mask only
    embedded secret shapes (URL credentials, ``--password`` flags, ``k=v``).

    A sensitive name whose value merely points at a secret (see
    :func:`_points_at_secret`) keeps the pointer — but still goes through
    the shape pass, so ``CONFIG_FILE=https://u:pw@host/x`` loses its
    credentials and only the path survives.
    """
    if not value or _is_reference(value):
        return value
    if is_sensitive_env_name(name) and not _points_at_secret(name, value):
        return REDACTED
    return _redact_shapes(value)


def redact_env_pairs(pairs: list[Any]) -> list[Any]:
    """Redact Portainer ``[{"name": .., "value": ..}]`` stack Env pairs."""
    out: list[Any] = []
    for pair in pairs:
        if isinstance(pair, dict) and isinstance(pair.get("value"), str):
            name = str(pair.get("name", ""))
            out.append({**pair, "value": redact_env_value(name, pair["value"])})
        else:
            out.append(pair)
    return out


def redact_env_strings(items: list[Any]) -> list[Any]:
    """Redact Docker-style ``["KEY=value", ...]`` environment lists."""
    out: list[Any] = []
    for item in items:
        if isinstance(item, str) and "=" in item:
            name, _, value = item.partition("=")
            out.append(f"{name}={redact_env_value(name, value)}")
        else:
            out.append(item)
    return out


# --- Docker objects (container / image / volume / network / service inspect) ---
#
# Docker's JSON is walked by field name: only fields that hold user-supplied text
# are touched, so ids, paths and binds like `/opt/secrets:/run/secrets` survive.
_ARGUMENT_FIELDS = frozenset({"Cmd", "Entrypoint", "Args", "Command", "Test", "OnBuild"})
_COMMAND_PAIRS = (("Entrypoint", "Cmd"), ("Command", "Args"))  # run as one command
_NAMED_VALUE_FIELDS = frozenset({"Labels", "Options", "DriverOpts", "Annotations", "Status"})
_FREE_TEXT_FIELDS = frozenset({"Output", "Error"})  # health check log, State.Error
_SECRET_FLAG_ITEM_RE = re.compile(rf"(?is){_SECRET_FLAG}(?:=(?P<value>.*))?")
_ASSIGNMENT_RE = re.compile(r"(?P<name>[A-Za-z_][\w.\-]{0,255})=(?P<value>.*)", re.DOTALL)
_SHELL_SCRIPT_FLAG_RE = re.compile(r"-[a-z]{0,8}c")  # sh -c, bash -lc
# A comma inside a mount option's value is written twice.
_MOUNT_OPTION_SEP_RE = re.compile(r"(?<!,),(?!,)")


def redact_args(items: list[Any]) -> list[Any]:
    """Redact a command given as an argument list.

    A secret flag and its value are separate items there
    (``["redis-server", "--requirepass", "hunter2"]``).
    """
    out: list[Any] = []
    flag_pending = False
    previous: Any = None
    for item in items:
        # What follows `sh -c` is a script, not one word.
        is_script = isinstance(previous, str) and _SHELL_SCRIPT_FLAG_RE.fullmatch(previous)
        previous = item
        if not isinstance(item, str):
            out.append(item)
            continue
        if flag_pending and not item.startswith("--"):
            out.append(_mask_value("", item))
            flag_pending = False
            continue
        # Go programs take long flags with a single dash too.
        flag = item if item.startswith("--") else f"-{item}"
        secret_flag = _SECRET_FLAG_ITEM_RE.fullmatch(flag)
        flag_pending = secret_flag is not None and secret_flag["value"] is None
        assignment = None if is_script else _ASSIGNMENT_RE.fullmatch(item)
        if secret_flag is not None and secret_flag["value"] is not None:
            # The item is one word, so spaces in it belong to the value.
            out.append(f"{item.partition('=')[0]}={_mask_value('', secret_flag['value'])}")
        elif assignment is not None:
            name, value = assignment["name"], assignment["value"]
            out.append(f"{name}={redact_env_value(name, value)}")
        else:
            out.append(_redact_shapes(item))
    return out


def _is_sensitive_key(name: str) -> bool:
    """:func:`is_sensitive_env_name` for a dotted label or driver option.

    The short words count in the last component only: in
    ``traefik.http.routers.auth.rule`` "auth" is just the router's name.
    Docker's own labels (``com.docker.compose.config-hash``) hold no credentials.
    """
    lowered = name.lower()
    if lowered.startswith("com.docker."):
        return False
    return any(sub in lowered for sub in _SENSITIVE_NAME_SUBSTRINGS) or is_sensitive_env_name(
        lowered.rsplit(".", 1)[-1]
    )


def _redact_mount_options(value: str) -> str:
    """``addr=nas,username=u,password=x``: the ``o`` option of a network volume."""
    out: list[str] = []
    for option in _MOUNT_OPTION_SEP_RE.split(value):
        name, sep, inner = option.partition("=")
        out.append(f"{name}={redact_env_value(name, inner)}" if sep else _redact_shapes(option))
    return ",".join(out)


def redact_named_values(values: dict[str, Any]) -> dict[str, Any]:
    """Redact a ``{name: value}`` map: labels, driver options, log options."""
    out: dict[str, Any] = {}
    for name, value in values.items():
        if not isinstance(value, str):
            out[name] = redact_docker_object(value)
        elif name == "o":
            out[name] = _redact_mount_options(value)
        elif _is_sensitive_key(name):
            # Under a plainly sensitive name: a dotted one would be judged anew there.
            out[name] = redact_env_value("secret", value)
        else:
            out[name] = _redact_shapes(value)
    return out


def redact_docker_object(value: Any) -> Any:
    """Copy of a Docker inspect body with credential-looking values masked.

    Covers environment lists, commands and health checks, labels, driver and
    log options, and the output of failed health checks, wherever they occur.
    """
    if isinstance(value, list):
        return [redact_docker_object(item) for item in value]
    if not isinstance(value, dict):
        return value
    out: dict[str, Any] = {}
    for key, item in value.items():
        if key == "Env" and isinstance(item, list):
            out[key] = redact_env_strings(item)
        elif key in _ARGUMENT_FIELDS and isinstance(item, list):
            out[key] = redact_args(item)
        elif key in _NAMED_VALUE_FIELDS and isinstance(item, dict):
            out[key] = redact_named_values(item)
        elif key == "LogConfig" and isinstance(item, dict) and isinstance(item.get("Config"), dict):
            out[key] = {**item, "Config": redact_named_values(item["Config"])}
        elif key in _FREE_TEXT_FIELDS and isinstance(item, str):
            out[key] = redact_secrets(item)
        else:
            out[key] = redact_docker_object(item)
    for first, second in _COMMAND_PAIRS:
        head, tail = value.get(first), value.get(second)
        if isinstance(head, list) and isinstance(tail, list):
            # A flag may end the first list and have its value in the second.
            command = redact_args(head + tail)
            out[first], out[second] = command[: len(head)], command[len(head) :]
    return out


def inspect_response(data: Any, reveal_env: bool) -> str:
    """The JSON answer of an inspect tool, masked unless ``reveal_env``."""
    if not reveal_env:
        data = redact_docker_object(data)
        if isinstance(data, dict):
            data["env_redacted"] = True
    return json.dumps(data, indent=2, ensure_ascii=False)


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


# A quoted scalar opened at the start of a value, after an optional anchor/tag.
_OPEN_SCALAR_RE = re.compile(r"(?:[&!][^\s\"']{0,128}\s{1,16}){0,2}(?P<quote>[\"'])")
# The inside of a quoted scalar on one line; it stops at the closing quote.
_SCALAR_BODY_RE = {
    '"': re.compile(r'[^"\\]*(?:\\.?[^"\\]*)*'),
    "'": re.compile(r"[^']*(?:''[^']*)*"),
}
# `- --requirepass`: in a block list the value is the next item.
_FLAG_ITEM_RE = re.compile(rf"(?i)^\s{{0,64}}-\s{{1,16}}([\"']?){_SECRET_FLAG}\1\s*$")
# What may follow a quoted item. Anything else means the quote was not its end.
_AFTER_ITEM_RE = re.compile(r"[\"']\s*(?:(?<=\s)#.*)?")
_LIST_ITEM_RE = re.compile(r"^(?P<prefix>\s{0,64}-\s{1,16})(?P<value>[^\s#].*)$")


def _closing_quote(line: str, start: int, quote: str) -> int | None:
    end = _SCALAR_BODY_RE[quote].match(line, start).end()  # type: ignore[union-attr]
    return end if end < len(line) else None


def _mask_open_scalar(lines: list[str], idx: int, quote: str) -> int:
    """Mask the rest of a quoted scalar left open on line ``idx``.

    Returns the index of its last line. A scalar that never closes (a file cut
    short) is taken to run as long as the lines are indented deeper.
    """
    last, end = idx, 0
    for j in range(idx + 1, len(lines)):
        close = _closing_quote(lines[j], 0, quote)
        if close is not None:
            last, end = j, close
            break
    else:
        for j in range(idx + 1, len(lines)):
            if lines[j].strip() and _indent(lines[j]) <= _indent(lines[idx]):
                break
            last, end = j, len(lines[j])
    for j in range(idx + 1, last + 1):
        rest = lines[j][end:] if j == last else ""
        if rest and not _AFTER_ITEM_RE.fullmatch(rest):
            rest = ""  # that quote was not the end of the scalar
        if lines[j].strip():
            lines[j] = " " * _indent(lines[j]) + REDACTED + _redact_shapes(rest)
    return last


def redact_compose_text(text: str) -> str:
    """Mask credential values in a compose/env file, line by line.

    Handles ``KEY=value`` / ``KEY: value`` / ``- KEY=value`` lines and YAML
    flow mappings (name-based), block scalars and multi-line quoted scalars
    under a sensitive key (the continuation lines are masked too), and — on
    every line — URL credentials, ``--password`` flags and ``k=v`` secret
    shapes via the same patterns as :func:`redact_secrets`. Document structure
    survives intact. Output containing ``[REDACTED]`` must never be sent back
    to Portainer — ``stacks.py`` refuses it.
    """
    if "\r\n" in text:
        # "\r" is part of the line break, never of a value or its indentation.
        *ended, _ = text.split("\n")
        breaks = ["\r\n" if line.endswith("\r") else "\n" for line in ended] + [""]
        masked_lines = redact_compose_text(text.replace("\r\n", "\n")).split("\n")
        return "".join(
            line + end for line, end in zip(masked_lines, breaks, strict=True)
        )
    lines = text.split("\n")
    block_indent: int | None = None  # masking a block scalar deeper than this
    scalar_end = -1  # last line of a quoted scalar that is masked already
    flag_pending = False  # the previous list item was a flag that takes a secret
    for idx, line in enumerate(lines):
        if idx <= scalar_end:
            continue
        if block_indent is not None:
            if line.strip() and _indent(line) > block_indent:
                lines[idx] = " " * _indent(line) + REDACTED
                continue
            if line.strip():
                block_indent = None
            else:
                continue
        # Generic shapes first (URL creds, --password, k=v): these may sit in
        # `command:` / `entrypoint:` lines or bare list items.
        line = _URL_CREDS_RE.sub(f"://{REDACTED}@", line)
        if flag_pending and line.strip() and line.lstrip()[0] != "#":
            flag_pending = False
            item = _LIST_ITEM_RE.match(line)
            if item is not None and not item["value"].strip("\"'").startswith("--"):
                lines[idx] = item["prefix"] + _mask_value("", item["value"].rstrip())
                continue
        flag_pending = flag_pending or _FLAG_ITEM_RE.match(line) is not None
        m = _ENV_LINE_RE.match(line)
        if m is None:
            # _SECRET_RE needs a `=`/`:` after the keyword; skipping lines
            # without one keeps a 500 K file of keyword runs linear.
            if "=" in line or ":" in line:
                line = _redact_shapes(_mask_after(_FLOW_KEY_RE, _FLOW_VALUE_RE, line))
            else:
                line = _mask_flags(line)
            lines[idx] = line
            continue
        prefix, name, sep, value = m.group("prefix", "name", "sep", "value")
        colon_form = sep.lstrip("\"' \t").startswith(":")  # the key may be quoted
        mapping_form = "-" not in prefix and colon_form
        # `- "KEY=value"`: the quote in the prefix wraps the whole item, unlike
        # the one around the key in `"KEY": value`.
        item_quote = prefix[-1:] if prefix[-1:] in ("'", '"') and sep[0] not in "\"'" else ""
        bare = value.strip()
        is_comment = colon_form and not item_quote and re.match(r"\s#", sep[-1] + bare) is not None
        if not bare or is_comment:
            # A key whose value is on the next lines (a service named `auth`).
            lines[idx] = f"{prefix}{name}{sep}{_redact_shapes(value)}"
            continue
        if mapping_form and _YAML_ANCHOR_RE.match(value.strip()):
            # `key: &anchor` / `key: *alias` — YAML structure, not a value.
            # In `KEY=*Sup3r` or `- KEY=&x`, `*`/`&` are just characters.
            lines[idx] = line
            continue
        if (
            name in _COMPOSE_REFERENCE_KEYS
            and colon_form  # `- secrets: [a]` inside an x-extension list is fine too
            and _REFERENCE_VALUE_RE.match(value.strip())
        ):
            # `secrets: [a, b]` / `secrets: [` / `configs: {}` / `secrets: &x`
            # — references to secret names, keep as is.
            lines[idx] = line
            continue
        if is_sensitive_env_name(name) and _BLOCK_SCALAR_RE.match(value.strip()):
            block_indent = _indent(line)
            lines[idx] = line
            continue
        if not is_sensitive_env_name(name):
            value = _mask_after(_FLOW_KEY_RE, _FLOW_VALUE_RE, value)
        end = _closing_quote(value, 0, item_quote) if item_quote else None
        if end is not None and _AFTER_ITEM_RE.fullmatch(value, end):
            # The item's closing quote, and a comment after it, are not the value.
            masked = redact_env_value(name, value[:end])
            lines[idx] = f"{prefix}{name}{sep}{masked}{_redact_shapes(value[end:])}"
            continue
        masked = redact_env_value(name, value)
        if masked == REDACTED:
            opening = _OPEN_SCALAR_RE.match(value)
            quote = item_quote or (opening["quote"] if opening else "")
            start = 0 if item_quote else opening.end() if opening else 0
            if quote and _closing_quote(value, start, quote) is None:
                masked = value[:start] + REDACTED
                if colon_form or item_quote:
                    scalar_end = _mask_open_scalar(lines, idx, quote)
                else:
                    # In `KEY="abc` the quote is a plain character: only
                    # deeper-indented lines continue the value.
                    block_indent = _indent(line)
            elif item_quote and value.endswith(item_quote):
                masked += item_quote
        line = f"{prefix}{name}{sep}{masked}"
        lines[idx] = line
    return "\n".join(lines)


# List-filter substrings go into a JSON query value (never a URL path), so a
# leading underscore/dot/dash is fine — "_backend" is a legitimate name-suffix
# filter that the stricter id regexes would reject.
_FILTER_RE = re.compile(r"^[a-zA-Z0-9_.\-]{1,255}$")


def validate_filter(value: str, name: str) -> None:
    """Validate a server-side list-filter value, naming the actual parameter."""
    if not _FILTER_RE.fullmatch(value):
        raise ValueError(
            f"Invalid {name}: {value!r}. "
            "Must be 1-255 chars of letters, digits, _ . - only"
        )


def validate_id(value: int, name: str) -> None:
    """Validate a required positive integer path parameter (stack_id, etc.).

    ``bool`` is rejected explicitly because ``isinstance(True, int)`` is True.
    """
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"Invalid {name}: {value!r}. Must be a positive integer.")


def resolve_endpoint(endpoint_id: int | None, default_endpoint: int) -> int:
    """Validate an optional endpoint_id and fall back to the configured default.

    Centralises the ``config.default_endpoint if endpoint_id is None else
    endpoint_id`` pattern and rejects negative / boolean values before they are
    interpolated into an API path.
    """
    if endpoint_id is None:
        return default_endpoint
    if not isinstance(endpoint_id, int) or isinstance(endpoint_id, bool) or endpoint_id < 0:
        raise ValueError(
            f"Invalid endpoint_id: {endpoint_id!r}. Must be a non-negative integer."
        )
    return endpoint_id


def error_response(error: str, details: str | None = None) -> str:
    resp: dict[str, Any] = {"error": error}
    if details is not None:
        resp["details"] = details
    return json.dumps(resp, indent=2, ensure_ascii=False)


def http_error_detail(exc: httpx.HTTPStatusError) -> str:
    """The reason in Portainer's error body, redacted.

    Portainer answers ``{"message": what failed, "details": why}``; both are
    kept unless they say the same (it capitalises ``details``).
    """
    try:
        body = exc.response.json()
    except Exception:
        return redact_secrets(exc.response.text)[:500]
    if isinstance(body, dict):
        message, details = body.get("message"), body.get("details")
        if isinstance(message, str) and isinstance(details, str) and message and details:
            if message.casefold() == details.casefold():
                return redact_secrets(message)
            return redact_secrets(f"{message}: {details}")
        candidate = message or details
        if isinstance(candidate, str):
            return redact_secrets(candidate)
        # message/details was a nested object — serialise it so we never put
        # a non-string into the response.
        body = body if candidate is None else candidate
    return redact_secrets(json.dumps(body, ensure_ascii=False))[:500]


# Raised before anything reached Portainer.
_NOT_SENT = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
    httpx.ProxyError,
    httpx.UnsupportedProtocol,
)
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
LOGIN_PATH = "/api/auth"
# A proxy between us and Portainer (or Docker) stopped waiting for the answer.
_GATEWAY_GAVE_UP = (502, 504)
_MAYBE_APPLIED = (
    "The request was sent, so the operation may still be running "
    "or already be applied: check the current state before retrying."
)


def transport_error_detail(exc: httpx.TransportError) -> str:
    """What a failed HTTP exchange means for the caller, redacted.

    A mutation that was sent but not answered may have been applied; reported
    as "cannot reach" it would invite a second deploy or exec.
    """
    # httpx leaves the text empty for a timeout, so the class is always named.
    kind, reason = type(exc).__name__, redact_secrets(str(exc))
    what = f"{kind}: {reason}" if reason else kind
    try:
        method, path = exc.request.method, exc.request.url.path
    except RuntimeError:  # no request attached
        method, path = "", ""
    call = f"{method} {path}"
    if isinstance(exc, _NOT_SENT):
        sent = f" ({call} was not sent)" if method else ""
        return f"Cannot reach Portainer server: {what}{sent}"
    detail = f"No complete answer from Portainer: {what}"
    if not method:
        return detail
    if path == LOGIN_PATH:
        return f"{detail} ({call}, the login: the operation was not carried out)"
    if method in _READ_METHODS:
        return f"{detail} ({call})"
    return f"{detail} ({call}). {_MAYBE_APPLIED}"


def tool_error_handler(func: Callable[P, Awaitable[str]]) -> Callable[P, Awaitable[str]]:
    @functools.wraps(func)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> str:
        try:
            return await func(*args, **kwargs)
        except ValueError as exc:
            # Validation messages echo the rejected input back; redact it in
            # case a secret-laden argument failed validation.
            return error_response("Validation error", redact_secrets(str(exc)))
        except httpx.HTTPStatusError as exc:
            detail = http_error_detail(exc)
            if (
                exc.response.status_code in _GATEWAY_GAVE_UP
                and exc.request.method not in _READ_METHODS
                and exc.request.url.path != LOGIN_PATH
            ):
                detail = f"{detail} {_MAYBE_APPLIED}".lstrip()
            return error_response(f"Portainer API error ({exc.response.status_code})", detail)
        except PortainerResponseError as exc:
            return error_response("Unexpected response from Portainer", redact_secrets(str(exc)))
        except httpx.TransportError as exc:
            # Covers connect/read/write/protocol/proxy errors and timeouts —
            # any of them means "couldn't complete the HTTP exchange", which
            # should surface as a connection problem, not an internal error.
            return error_response("Connection error", transport_error_detail(exc))
        except Exception as exc:
            logger.exception("Unexpected error in %s", func.__name__)
            return error_response("Internal error", redact_secrets(str(exc)))

    return wrapper
