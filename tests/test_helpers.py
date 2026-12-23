from __future__ import annotations

import json

import httpx
import pytest

from portainer_mcp.errors import (
    REDACTED,
    error_response,
    is_sensitive_env_name,
    redact_compose_text,
    redact_env_pairs,
    redact_env_strings,
    redact_env_value,
    redact_secrets,
    resolve_endpoint,
    tool_error_handler,
    validate_id,
)


def test_resolve_endpoint_default_and_explicit() -> None:
    assert resolve_endpoint(None, 7) == 7
    assert resolve_endpoint(3, 7) == 3
    assert resolve_endpoint(0, 7) == 0  # 0 is a valid non-negative id


@pytest.mark.parametrize("bad", [-1, True, "1", 1.5])
def test_resolve_endpoint_rejects_bad(bad: object) -> None:
    with pytest.raises(ValueError):
        resolve_endpoint(bad, 7)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [0, -5, True, "1", 1.5])
def test_validate_id_rejects_bad(bad: object) -> None:
    with pytest.raises(ValueError):
        validate_id(bad, "stack_id")  # type: ignore[arg-type]


def test_validate_id_accepts_positive() -> None:
    validate_id(1, "stack_id")
    validate_id(999, "user_id")


_PW = "hunter2"


@pytest.mark.parametrize(
    ("raw", "leak"),
    [
        ("run --password=hunter2", "hunter2"),
        ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
        ("export API_KEY=sk-12345", "sk-12345"),
        ("TOKEN: deadbeef", "deadbeef"),
        ("secret=topsecret", "topsecret"),
        # Prefixed/suffixed key names
        ("AWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("DB_PASSWORD=supersecret", "supersecret"),
        # Quoted values with spaces must be redacted in full
        ('PASSWORD="quoted value with space"', "quoted value"),
        ("PASSWORD='single quoted pw'", "single quoted"),
        # CLI password flags
        ("pg_dump --password hunter2", "hunter2"),
        ("pg_dump --password=hunter2", "hunter2"),
        # Connection-string credentials (incl. empty-user form)
        ("postgresql://user:p4ss@host/db", "p4ss"),
        ("mongodb://admin:m0ng0@mongo:27017", "m0ng0"),
        ("redis://:authpass@cache:6379", "authpass"),
        # Password containing a literal '@' must be redacted in full
        ("postgres://user:p@ss@host/db", "p@ss"),
        # Bare bearer token without an Authorization prefix
        ("Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig", "eyJhbGciOiJIUzI1NiJ9"),
        # Any Authorization scheme, up to the closing quote or the end of line
        (f"curl -H 'Authorization: Basic {_PW}=' https://x", _PW),
        (f"Authorization: token {_PW}", _PW),
        (f"Authorization: {_PW}", _PW),
        (f'Authorization: Bearer "{_PW} x"', _PW),
        (f'{{"Authorization": "Basic {_PW}"}}', _PW),
        # Quoted keys: JSON (also escaped inside a shell string), PHP, Python
        (f'{{"password":"{_PW}","user":"a"}}', _PW),
        ('{"password": 12345}', "12345"),
        (f'{{"tokens": ["a1b2", "{_PW}"], "n": 1}}', _PW),
        ('curl -d "{\\"password\\": \\"hunter two\\"}" x', "two"),
        (f"['password' => '{_PW}']", _PW),
        ("['password' => 'hunt\\'er two']", "two"),
        (f"$_ENV['password'] = '{_PW}';", _PW),
        (f"['key' => '{_PW}']", _PW),
        # Short key names, only in the NAME=value form
        (f"DB_PASS={_PW} x", _PW),
        (f"ADMINPASS={_PW}", _PW),
        (f"APP_KEY=base64:{_PW}=", _PW),
        (f"REDISCLI_AUTH={_PW} redis-cli ping", _PW),
        (f"GPG_PASSPHRASE={_PW}", _PW),
        # Quoted, prefixed and list-form flags
        ("mysql --password='hunter two' x", "two"),
        ('mysql --password "hunter two" x', "two"),
        (f"mysql --password=''{_PW} x", _PW),
        (f"mysql --password='a'\"{_PW}\" x", _PW),
        (f"mysql --password=${{X}}'{_PW}' x", _PW),
        (f"redis-server --requirepass {_PW}", _PW),
        (f"redis-server --masterauth {_PW}", _PW),
        (f"app --db-password {_PW}", _PW),
        (f"docker swarm join --token {_PW}", _PW),
        (f'["redis-server", "--requirepass", "{_PW}"]', _PW),
        # A quote that never closes hides the rest of the line
        ('password="hunter two', "two"),
        # Token-only URL userinfo: a known prefix, or simply long
        (f"git clone https://ghp_{_PW}@github.com/a", _PW),
        (f"https://{'x9' * 12}@git.example.com/a", "x9x9"),
        # htpasswd hashes
        (f"admin:$apr1$salt${'Wm9v' * 5}/", "Wm9v"),
    ],
)
def test_redact_secrets_masks(raw: str, leak: str) -> None:
    out = redact_secrets(raw)
    assert "REDACTED" in out
    assert leak not in out


@pytest.mark.parametrize(
    "clean",
    [
        "php artisan migrate",
        "git clone https://github.com/x/y",
        "ls -p /tmp",
        "CSRF token expired, refreshing",
        "https://portainer.example.com:9443/api/status",
        # Common flags must NOT be eaten by the --password/-p rules
        "find /var -print0 -path ./skip -prune",
        "docker run -p8080:80 nginx",
        "tar -pxvf archive.tar",
        "git@github.com:x/y.git",
        "git clone ssh://git@github.com/x/y",
        "ssh://deploy@build.example.com",
        "BYPASS=1 COMPASS=2 make",
        "psql --no-password app",
        "app --password-file /run/pw.txt",
        "unknown flag: --token",
        "app --password --verbose",
        '{"private": true, "token": null, "password": ""}',
        "awk '{print $1\":\"$2}' x",
        # References name a variable, they do not hold its value
        "redis-server --requirepass ${REDIS_PASSWORD}",
        "redis-server --requirepass=$$REDIS_PASSWORD",
        'curl -H "Authorization: Basic $BASIC_AUTH" x',
        '{"password": "${DB_PASSWORD}"}',
        '["APP_KEY=/run/secrets/app_key", "DB_PASS=${DB_PASS}"]',
    ],
)
def test_redact_secrets_leaves_clean_text(clean: str) -> None:
    assert redact_secrets(clean) == clean


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ('{"password":"x","user":"a"}', '{"password":"[REDACTED]","user":"a"}'),
        ("['--password', 'x', '-h', 'db']", "['--password', '[REDACTED]', '-h', 'db']"),
        ('sh -c "app --token x" y', 'sh -c "app --token [REDACTED]" y'),
        ("curl -H 'Authorization: Basic x' url", "curl -H '[REDACTED]' url"),
        ('["DB_PASS=x", "A=1"]', '["DB_[REDACTED]", "A=1"]'),
    ],
)
def test_redact_secrets_keeps_what_surrounds_the_value(raw: str, expected: str) -> None:
    assert redact_secrets(raw) == expected
    assert redact_secrets(expected) == expected


_PATHOLOGICAL = [
    "A1b2C3d4",  # word chars, no keywords (leading-\w* trap)
    "password",  # keyword run, no separator (suffix-\w* trap)
    "pwd",
    '"',
    '\\"',
    "'password",
    '"' + "pwd" * 21,
    '"a":',
    '"pwd":[',
    '"pwd":"',
    "'pwd'=>'\\",
    "pwd='",
    "pwd='a'\"b",
    "pwd=''a",
    'pwd="\\',
    "{a: ",
    ", key: {",
    " --",
    " --a-b",
    " --token ",
    ' "--token", ',
    " --password-",
    "authorization ",
    "authorization: x ",
    "_key ",
    "pass=",
    "pass" + " " * 60,
    "pwd=[",
    'pwd=["a", ',
    "pwd={a",
    "pwd=[]",
    "pwd: bearer ",
    '"pwd": basic ',
    "--token bearer ",
    "--token 'a'\\''b",
    "pwd='a'\\'",
    "pwd='a'\\\\''b",
    "://",
    "://a:",
    "://" + "x" * 60,
    ":$1$",
    ":$apr1$x",
    "=",
    " ",
]


@pytest.mark.parametrize("blob", [unit * (100_000 // len(unit)) for unit in _PATHOLOGICAL])
def test_redact_secrets_is_linear_on_pathological_text(blob: str) -> None:
    # Regression guard: an unbounded \w* before or after the keyword group
    # once made re.sub backtrack quadratically (250ms+ per call on the event
    # loop). Any of these inputs must redact in millis.
    import time

    start = time.process_time()
    redact_secrets(blob)
    assert time.process_time() - start < 0.5


def test_redact_secrets_caps_input_length() -> None:
    out = redact_secrets("x" * 50_000)
    assert len(out) < 11_000
    assert out.endswith("... (truncated)")


def test_error_response_preserves_non_ascii() -> None:
    out = error_response("Ошибка", "деталь")
    # Must NOT be \uXXXX-escaped (Russian-language logs matter per CLAUDE.md).
    assert "Ошибка" in out
    assert "деталь" in out
    parsed = json.loads(out)
    assert parsed == {"error": "Ошибка", "details": "деталь"}


def test_error_response_without_details() -> None:
    assert json.loads(error_response("boom")) == {"error": "boom"}


# --- tool_error_handler branches --------------------------------------------------


def _http_error(
    status: int, *, content: bytes | None = None, body: object = None
) -> httpx.HTTPStatusError:
    req = httpx.Request("GET", "https://portainer.test/api/x")
    if content is not None:
        resp = httpx.Response(status, content=content, request=req)
    else:
        resp = httpx.Response(status, json=body, request=req)
    return httpx.HTTPStatusError("boom", request=req, response=resp)


def _raising_tool(exc: Exception):  # type: ignore[no-untyped-def]
    @tool_error_handler
    async def tool() -> str:
        raise exc

    return tool


async def test_handler_validation_error_is_redacted() -> None:
    body = json.loads(await _raising_tool(ValueError("bad arg: token=SECRET123"))())
    assert body["error"] == "Validation error"
    assert "SECRET123" not in body["details"]
    assert "[REDACTED]" in body["details"]


async def test_handler_http_error_message_field() -> None:
    body = json.loads(await _raising_tool(_http_error(404, body={"message": "no such stack"}))())
    assert body["error"] == "Portainer API error (404)"
    assert body["details"] == "no such stack"


async def test_handler_http_error_nested_message_serialised() -> None:
    body = json.loads(
        await _raising_tool(_http_error(500, body={"message": {"code": 1, "msg": "x"}}))()
    )
    assert isinstance(body["details"], str)
    assert json.loads(body["details"]) == {"code": 1, "msg": "x"}


async def test_handler_http_error_dict_without_message() -> None:
    body = json.loads(await _raising_tool(_http_error(500, body={"foo": "bar"}))())
    assert json.loads(body["details"]) == {"foo": "bar"}


async def test_handler_http_error_list_body() -> None:
    body = json.loads(await _raising_tool(_http_error(500, body=["a", "b"]))())
    assert json.loads(body["details"]) == ["a", "b"]


async def test_handler_http_error_non_json_body_truncated() -> None:
    body = json.loads(await _raising_tool(_http_error(502, content=b"<html>" + b"x" * 1000))())
    assert body["error"] == "Portainer API error (502)"
    assert len(body["details"]) <= 500


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            {"message": "Unable to start stack", "details": "Undefined volume data"},
            "Unable to start stack: Undefined volume data",
        ),
        ({"message": "no such image", "details": "No such image"}, "no such image"),
        ({"message": "", "details": "only details"}, "only details"),
        ({"message": "only message", "details": ""}, "only message"),
        ({"message": "failed", "details": f"login token={_PW}"}, "failed: login [REDACTED]"),
    ],
)
async def test_handler_http_error_joins_message_and_cause(
    body: dict[str, str], expected: str
) -> None:
    assert json.loads(await _raising_tool(_http_error(500, body=body))())["details"] == expected


async def test_handler_http_error_redacts_before_cutting() -> None:
    """A value split by the length cut must not lose the quote that marks it."""
    body = {"note": "x" * 470, "password": "hunter two " * 20}
    details = json.loads(await _raising_tool(_http_error(500, body=body))())["details"]
    assert "hunter" not in details and "two" not in details and len(details) <= 500


def _request_error(kind: type[httpx.RequestError], method: str, path: str) -> httpx.RequestError:
    return kind("", request=httpx.Request(method, f"https://portainer.test{path}"))


@pytest.mark.parametrize(
    "kind", [httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.ProxyError]
)
async def test_unsent_mutation_is_reported_as_unsent(kind: type[httpx.RequestError]) -> None:
    exc = _request_error(kind, "POST", "/api/stacks/1/start")
    body = json.loads(await _raising_tool(exc)())
    assert body == {
        "error": "Connection error",
        "details": f"Cannot reach Portainer server: {kind.__name__} "
        "(POST /api/stacks/1/start was not sent)",
    }


@pytest.mark.parametrize(
    "kind", [httpx.ReadTimeout, httpx.WriteTimeout, httpx.ReadError, httpx.RemoteProtocolError]
)
async def test_mutation_without_an_answer_warns_before_a_retry(
    kind: type[httpx.RequestError],
) -> None:
    exc = _request_error(kind, "POST", "/api/stacks/1/start")
    details = json.loads(await _raising_tool(exc)())["details"]
    assert "Cannot reach" not in details
    assert kind.__name__ in details and "POST /api/stacks/1/start" in details
    assert "may still be running" in details and "before retrying" in details


@pytest.mark.parametrize(
    ("method", "path", "said"),
    [
        ("GET", "/api/stacks", ""),
        ("POST", "/api/auth", "the operation was not carried out"),
    ],
)
async def test_no_retry_warning_when_nothing_was_changed(
    method: str, path: str, said: str
) -> None:
    exc = _request_error(httpx.ReadTimeout, method, path)
    details = json.loads(await _raising_tool(exc)())["details"]
    assert "ReadTimeout" in details and f"{method} {path}" in details and said in details
    assert "may still be running" not in details


async def test_transport_error_reason_is_kept_and_redacted() -> None:
    details = json.loads(await _raising_tool(httpx.ReadError(f"reset token={_PW}"))())["details"]
    assert details == "No complete answer from Portainer: ReadError: reset [REDACTED]"


async def test_handler_transport_errors_map_to_connection_error() -> None:
    for exc in (
        httpx.ConnectError("refused"),
        httpx.ReadTimeout("slow"),
        httpx.ReadError("reset"),
        httpx.RemoteProtocolError("bad frame"),
    ):
        body = json.loads(await _raising_tool(exc)())
        assert body["error"] == "Connection error", type(exc).__name__


async def test_handler_unexpected_error_is_redacted() -> None:
    body = json.loads(await _raising_tool(RuntimeError("oops token=SUPERSECRET"))())
    assert body["error"] == "Internal error"
    assert "SUPERSECRET" not in body["details"]
    assert "[REDACTED]" in body["details"]


# --- environment-variable redaction ------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "CLICKHOUSE_PASSWORD",
        "DB_PASS",
        "APP_KEY",
        "API_KEY",
        "ApiKey",
        "JWT_SECRET",
        "AUTH_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "PRIVATE_KEY",
        "MAIL_PWD",
        "DATABASE_DSN",
        "SIGNATURE",
        "REDIS_AUTH",
        "SESSION_SALT",
        "GPG_PASSPHRASE",
        "ADMINPASS",
        "Proxy-Authorization",
    ],
)
def test_sensitive_env_names(name: str) -> None:
    assert is_sensitive_env_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "CLICKHOUSE_PORT",
        "APP_ENV",
        "MONKEY_COUNT",
        "BYPASS_CACHE",
        "CACHE_BYPASS",
        "MONGODB_COMPASS",
        "PASSENGER_APP",
        "AUTHORIZATION_URL",
        "AUTHOR",
        "TAG",
        "KEYSPACE",
    ],
)
def test_non_sensitive_env_names(name: str) -> None:
    assert not is_sensitive_env_name(name)


def test_redact_env_value_rules() -> None:
    assert redact_env_value("DB_PASSWORD", "hunter2") == REDACTED
    assert redact_env_value("DB_PASSWORD", "") == ""
    # A bare variable reference is kept: the model needs it to edit compose.
    assert redact_env_value("DB_PASSWORD", "${DB_PASSWORD}") == "${DB_PASSWORD}"
    assert redact_env_value("DB_PASSWORD", "$DB_PASSWORD") == "$DB_PASSWORD"
    # ...but a reference with a default may carry the secret itself.
    assert redact_env_value("DB_PASSWORD", "${DB_PASSWORD:-hunter2}") == REDACTED
    # Non-sensitive names pass through, except embedded URL credentials.
    assert redact_env_value("DB_PORT", "5432") == "5432"
    url = "postgres://user:" + "p4ss@db/app"
    assert "p4ss" not in redact_env_value("DATABASE_URL", url)
    assert redact_env_value("DATABASE_URL", url).endswith("@db/app")


def test_redact_env_pairs_and_strings_keep_shape() -> None:
    pairs = [{"name": "TOKEN", "value": "t"}, {"name": "PORT", "value": "80"}, "junk", {"x": 1}]
    assert redact_env_pairs(pairs) == [
        {"name": "TOKEN", "value": REDACTED},
        {"name": "PORT", "value": "80"},
        "junk",
        {"x": 1},
    ]
    assert redact_env_strings(["TOKEN=t", "PORT=80", "NOEQ", 5]) == [
        f"TOKEN={REDACTED}",
        "PORT=80",
        "NOEQ",
        5,
    ]


def test_redact_compose_text_preserves_structure() -> None:
    text = (
        "services:\n"
        "  web:\n"
        "    image: nginx:latest\n"
        "    environment:\n"
        "      - DB_PASSWORD=hunter2\n"
        "      - DB_HOST=db\n"
        '      APP_KEY: "base64:abc"\n'
        "      REF: ${DB_PASSWORD}\n"
        "    secrets:\n"
        "      - db_password\n"
        "  # password: comment-only line\n"
    )
    out = redact_compose_text(text)
    assert out.count("\n") == text.count("\n")
    assert "hunter2" not in out and "base64:abc" not in out
    assert f"      - DB_PASSWORD={REDACTED}\n" in out
    assert f"      APP_KEY: {REDACTED}\n" in out
    assert "      - DB_HOST=db\n" in out
    assert "    image: nginx:latest\n" in out
    assert "      REF: ${DB_PASSWORD}\n" in out
    assert "      - db_password\n" in out  # a list item without a value is untouched
    # Even a comment gets the generic secret-shape pass (recall over precision).
    assert "  # [REDACTED] line\n" in out


def test_redact_compose_text_is_linear_on_long_lines() -> None:
    import time

    blob = "\n".join(["PASSWORD_" * 2000] * 50) + "\n" + ("x" * 200_000)
    start = time.process_time()
    redact_compose_text(blob)
    assert time.process_time() - start < 0.5


@pytest.mark.parametrize("unit", _PATHOLOGICAL)
@pytest.mark.parametrize("head", ["", "x: '"])
def test_redact_compose_text_time_grows_linearly(unit: str, head: str) -> None:
    """Compose text has no length cap, so growth is what matters: four times
    the line must not cost anywhere near sixteen times the work."""
    import time

    def cost(chars: int) -> float:
        line = head + unit * (chars // len(unit))
        best = float("inf")
        for _ in range(2):
            start = time.process_time()
            redact_compose_text(line)
            best = min(best, time.process_time() - start)
        return best

    assert cost(20_000) < 10 * cost(5_000) + 0.005


def test_unclosed_quotes_do_not_rescan_the_file() -> None:
    import time

    text = "  A_KEY: 'x\n  B_KEY: \"y\n" + "  C_KEY: z\n  - --token\n" * 20_000
    start = time.process_time()
    redact_compose_text(text)
    assert time.process_time() - start < 2


def test_redact_compose_text_keeps_quoted_list_items_balanced() -> None:
    out = redact_compose_text("      - \"DB_PASSWORD=x\"\n      - 'TOKEN=y'\n")
    assert out == f"      - \"DB_PASSWORD={REDACTED}\"\n      - 'TOKEN={REDACTED}'\n"


@pytest.mark.parametrize(
    ("text", "leak", "keep"),
    [
        ("TLS_KEY=" + "A" * 5000, "AAAA", None),  # no length cap on the value
        ("  DB_PASSWORD: >\n    hunter2\n    tail\n  DB_HOST: db\n", "hunter2", "  DB_HOST: db"),
        ("  PRIVATE_KEY: |\n    -----BEGIN\n    abc\n  next: 1\n", "BEGIN", "  next: 1"),
        ("  command: mysql --password=hunter2 -h db", "hunter2", "-h db"),
        ("  db-password: hunter2", "hunter2", "db-password:"),
        ("    - " + "postgres://user:" + "pw@host/db", "pw@", "@host/db"),
    ],
)
def test_redact_compose_text_extra_shapes(text: str, leak: str, keep: str | None) -> None:
    out = redact_compose_text(text)
    assert leak not in out
    assert REDACTED in out
    if keep:
        assert keep in out
    assert out.count("\n") == text.count("\n")


def test_redact_compose_text_keeps_quoted_reference() -> None:
    line = '  DB_PASSWORD: "${DB_PASSWORD}"\n'
    assert redact_compose_text(line) == line


async def test_handler_maps_non_json_response_error() -> None:
    from portainer_mcp.errors import PortainerResponseError

    body = json.loads(await _raising_tool(PortainerResponseError("html page token=SECRET"))())
    assert body["error"] == "Unexpected response from Portainer"
    assert "SECRET" not in body["details"] and "html page" in body["details"]


def test_redact_compose_text_keeps_structural_secret_references() -> None:
    text = (
        "services:\n"
        "  db:\n"
        "    secrets: [db_password, api_key]\n"
        "    configs:\n"
        "      - source: app_config\n"
        "        target: /etc/app.yml\n"
        "    environment:\n"
        "      DB_PASSWORD_FILE: /run/secrets/db_password\n"
        "      - API_KEY=/run/secrets/api_key\n"
        "      DB_PASSWORD: hunter2\n"
        "secrets:\n"
        "  db_password:\n"
        "    external: true\n"
        "    name: prod_db_password\n"
        "  api_key:\n"
        "    file: ./secrets/api_key.txt\n"
    )
    out = redact_compose_text(text)
    expected = text.replace("DB_PASSWORD: hunter2", f"DB_PASSWORD: {REDACTED}")
    assert out == expected


def test_redact_env_value_keeps_secret_file_pointers() -> None:
    assert redact_env_value("DB_PASSWORD_FILE", "/run/secrets/db") == "/run/secrets/db"
    assert redact_env_value("DB_PASSWORD", "/run/secrets/db") == "/run/secrets/db"
    assert redact_env_value("password-file", "/etc/pw.txt") == "/etc/pw.txt"
    assert redact_env_value("DB_PASSWORD", "hunter2") == REDACTED
    assert redact_env_pairs([{"name": "TOKEN_FILE", "value": "/run/secrets/t"}]) == [
        {"name": "TOKEN_FILE", "value": "/run/secrets/t"}
    ]


def test_env_named_secret_is_still_masked_in_compose() -> None:
    """The secrets:/configs: exemption is narrow: key + flow sequence only."""
    text = "environment:\n  - SECRET=hunter2\n  SECRETS: hunter2\n  secrets: [db_pass]\n"
    out = redact_compose_text(text)
    assert "hunter2" not in out
    assert "  secrets: [db_pass]\n" in out
    block = "  SECRET: |\n    -----BEGIN KEY-----\n    abc\n  next: 1\n"
    assert "BEGIN" not in redact_compose_text(block)


def test_file_suffix_alone_does_not_exempt() -> None:
    assert redact_env_value("API_KEY_FILE", "ghp_realtoken") == REDACTED
    assert redact_env_value("PRIVATE_KEY_FILE", "-----BEGIN RSA-----") == REDACTED
    # A path-shaped value under a *_FILE name is a pointer and stays…
    assert redact_env_value("API_KEY_FILE", "/etc/app/key.txt") == "/etc/app/key.txt"
    # …but still goes through the shape pass: URL credentials never survive.
    url = "https://u:" + "pw@git.example.com/x.yml"
    assert "pw@" not in redact_env_value("CONFIG_FILE", url)
    assert redact_env_value("CONFIG_FILE", url).endswith("@git.example.com/x.yml")
    assert redact_env_value("DB_PASSWORD", "/run/secrets/db") == "/run/secrets/db"


@pytest.mark.parametrize(
    "value",
    [
        "//user:hunter2@host/x",  # protocol-relative URL: no "://" for the URL rule
        "/a:hunter2",
        "/9jX4kQ2mN8pLwZ3vB1cR7tY6uI0oP5a",  # unpadded base64 starting with "/"
        "/" + "x" * 65,  # one absurd segment
        "/etc/key+extra",
    ],
)
def test_file_pointer_must_look_like_a_path(value: str) -> None:
    assert redact_env_value("TOKEN_FILE", value) == REDACTED


@pytest.mark.parametrize(
    "value", ["/etc/app/key.txt", "./key.pem", "../certs/x", "/run/secrets/db"]
)
def test_file_pointer_paths_are_kept(value: str) -> None:
    assert redact_env_value("TOKEN_FILE", value) == value


def test_compose_reference_exemption_is_structural() -> None:
    env = 'environment:\n  SECRETS: ["sk-live-abc"]\n  - SECRETS=[hunter2,hunter3]\n'
    out = redact_compose_text(env)
    assert "sk-live" not in out and "hunter" not in out
    structural = (
        "  secrets: [\n    db_password,\n    api_key\n  ]\n"
        "  secrets: {}\n"
        "  configs: &shared\n"
        "  x-secret-anchors: &anchors\n"
        "  password: *anchors\n"
    )
    assert redact_compose_text(structural) == structural


def test_anchor_exemption_is_mapping_form_only() -> None:
    env = "environment:\n  - DB_PASSWORD=*Sup3r-secret\n  - API_TOKEN=&x9Kz_q2\n  PASS: &y\n"
    out = redact_compose_text(env)
    assert "Sup3r" not in out and "x9Kz" not in out
    assert "  PASS: &y\n" in out  # mapping form: a YAML anchor, kept


def test_mount_prefix_needs_path_shape() -> None:
    assert redact_env_value("DB_PASSWORD", "/run/secrets/ hunter2 secret") == REDACTED
    assert redact_env_value("DB_PASSWORD", "/run/secrets/db_pw") == "/run/secrets/db_pw"
    assert "hunter2" not in redact_compose_text("  DB_PASSWORD: /run/secrets/db_pw hunter2\n")


@pytest.mark.parametrize(
    "line",
    [
        "  secrets: [db_pass] # prod\n",
        "  secrets: &s [db_pass]\n",
        "  secrets: [\n",
        "  secrets: # shared\n",
        "  secrets:   \n",
        "  secrets: {db_password: {file: ./db.txt}}\n",
        "  - secrets: [db_pass]\n",
    ],
)
def test_secrets_reference_spellings_are_kept(line: str) -> None:
    assert redact_compose_text(line) == line


def test_quoted_values_under_secrets_key_are_masked() -> None:
    """Quoted strings are values, not secret names — a lowercase `secrets`
    key under `environment:` holding an API-key list must not slip through."""
    out = redact_compose_text("environment:\n  secrets: [\"sk-live-abc123\", 'x']\n")
    assert "sk-live" not in out and REDACTED in out


def test_block_scalar_with_anchor_or_comment_is_masked() -> None:
    for head in ("  PRIVATE_KEY: &pk |", "  PRIVATE_KEY: |  # pem", "  PRIVATE_KEY: >-"):
        text = f"{head}\n    -----BEGIN RSA-----\n    AAAAsecret\n  next: 1\n"
        out = redact_compose_text(text)
        assert "AAAAsecret" not in out and "BEGIN" not in out, head
        assert out.endswith("  next: 1\n")


def test_file_pointer_needs_known_root_or_extension() -> None:
    assert redact_env_value("DB_PASSWORD_FILE", "/7Hs9kLm2/qRt5vW8x") == REDACTED
    assert redact_env_value("DB_PASSWORD_FILE", "/etc/app/key") == "/etc/app/key"
    assert redact_env_value("DB_PASSWORD_FILE", "/data/x/key.pem") == "/data/x/key.pem"
    assert redact_env_value("DB_PASSWORD_FILE", "/weird/dir/key.pem") == "/weird/dir/key.pem"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"  command: redis --requirepass {_PW}\n", "  command: redis --requirepass [REDACTED]\n"),
        (
            f'  command: ["x", "--password", "{_PW}", "-v"]\n',
            '  command: ["x", "--password", "[REDACTED]", "-v"]\n',
        ),
        (
            f"  - --requirepass\n  - {_PW}\n  - --port\n  - 6379\n",
            "  - --requirepass\n  - [REDACTED]\n  - --port\n  - 6379\n",
        ),
        (f"  - --token\n  # x\n\n  - {_PW}\n", "  - --token\n  # x\n\n  - [REDACTED]\n"),
        (f'  - "--token"\n  - "{_PW}"\n', '  - "--token"\n  - "[REDACTED]"\n'),
        (
            "  environment: {APP_KEY: k1, DB_PASS: hunter two, PORT: 80, PASS: *p}\n",
            "  environment: {APP_KEY: [REDACTED], DB_PASS: [REDACTED], PORT: 80, PASS: *p}\n",
        ),
        ("  - {ADMINPASS: 'it''s', A: b}\n", "  - {ADMINPASS: '[REDACTED]', A: b}\n"),
        (f"  GPG_PASSPHRASE: {_PW}\n", "  GPG_PASSPHRASE: [REDACTED]\n"),
        (
            f"  CONF_JSON: '{{\"password\":\"{_PW}\"}}'\n",
            "  CONF_JSON: '{\"password\":\"[REDACTED]\"}'\n",
        ),
        (
            f'  - "traefik.http.middlewares.a.basicauth.users=u:$$2y$$05$${"abcd" * 6}"\n',
            '  - "traefik.http.middlewares.a.basicauth.users=u:[REDACTED]"\n',
        ),
        (f'  "DB_PASSWORD": "{_PW}"\n', '  "DB_PASSWORD": [REDACTED]\n'),
        # A quoted scalar that runs over several lines
        (
            '  PRIVATE_KEY: "BEGIN\n    MII \\"x\\"\n\n    END" # pem\n  A: b\n',
            '  PRIVATE_KEY: "[REDACTED]\n    [REDACTED]\n\n    [REDACTED]" # pem\n  A: b\n',
        ),
        (
            "  - 'PRIVATE_KEY=BEGIN\n    it''s\n    END'\n  - A=b\n",
            "  - 'PRIVATE_KEY=[REDACTED]\n    [REDACTED]\n    [REDACTED]'\n  - A=b\n",
        ),
        # ...and one that never closes: only the deeper lines are its body
        (
            '  PRIVATE_KEY: "BEGIN\n    MII\n  A: b\n',
            '  PRIVATE_KEY: "[REDACTED]\n    [REDACTED]\n  A: b\n',
        ),
    ],
)
def test_redact_compose_text_masks_only_the_value(text: str, expected: str) -> None:
    assert redact_compose_text(text) == expected
    assert redact_compose_text(f"a\r\r\nb\n{text}\r") == f"a\r\r\nb\n{expected}\r"
    crlf = text.replace("\n", "\r\n")
    assert redact_compose_text(crlf) == expected.replace("\n", "\r\n")


@pytest.mark.parametrize(
    "text",
    [
        "services:\n  auth:\n    image: x\nsecrets:\n  db_password:\n    external: true\n",
        "  auth: \n    image: x\n",
        "  auth:  # the login service\n    image: x\n",
        "  command: redis-server --requirepass ${REDIS_PASSWORD}\n",
        '  command: ["redis-server", "--requirepass", "${REDIS_PASSWORD}"]\n',
        "  - --requirepass\n  - $$REDIS_PASSWORD\n",
        "  - --token\n  - --port\n  - 80\n",
        "  environment: {DB_PASS: '${DB_PASS}', KEY_FILE: /etc/app/key, X_KEY: /run/secrets/x}\n",
        "  x-web: {auth: {image: x}}\n",
        "  BYPASS: a\n  MONGODB_COMPASS: b\n",
        '  CONF: \'{"TOKEN_FILE": "/etc/app/token", "password": "${PW}", "secret": ""}\'\n',
    ],
)
def test_redact_compose_text_leaves_structure_and_pointers(text: str) -> None:
    assert redact_compose_text(text) == text
    assert redact_compose_text(text.replace("\n", "\r\n")) == text.replace("\n", "\r\n")


def test_hash_sign_is_a_comment_only_in_mapping_form() -> None:
    out = redact_compose_text(
        f"  - DB_PASS=#{_PW}\n  - \"DB_KEY: #{_PW}\"\n  PASS: # was pwd={_PW}\n  PASS:#{_PW}\n"
    )
    assert _PW not in out
    assert "  PASS: # was [REDACTED]\n" in out


_V = "v4lue-canary-0123456789"


@pytest.mark.parametrize(
    "text",
    [
        f'- --auth.tokens=["aaa1","{_V}"]',
        f'- --auth.tokens=["aaa1", "{_V}"]',
        f"""command: sh -c 'export SECRET={{"user":"bob","pin":"{_V}"}}; run'""",
        f'command: sh -c "export SECRET={{\\"user\\":\\"bob\\",\\"pin\\":\\"{_V}\\"}}; run"',
        f'# API_TOKENS=["aaa1","{_V}"]',
        f"Invalid api_keys: ['aaa1','{_V}']",
        f'--token ["aaa1","{_V}"]',
        f'headers: {{"Authorization": Bearer {_V}, "Accept": "x"}}',
        f'got header "Authorization": Basic {_V}',
        f'{{"message":"bad header \\"Authorization\\": Bearer {_V}"}}',
        f"run --oauth2-token Bearer {_V} --verbose",
        f"token: Bearer {_V}",
    ],
)
def test_lists_and_auth_schemes_do_not_expose_the_rest_of_a_value(text: str) -> None:
    for masked in (redact_secrets(text), redact_compose_text(text)):
        assert _V not in masked and "[REDACTED]" in masked


@pytest.mark.parametrize(
    "line",
    [
        '- "POSTGRES_PASSWORD=${DB_PASSWORD}"',
        "- 'POSTGRES_PASSWORD=${DB_PASSWORD}' # from the stack env",
        "build: https:" + "//${GITHUB_DEPLOY_TOKEN}@github.com/org/repo.git",
        'headers: {"Authorization": Bearer ${API_TOKEN_OF_THE_SERVICE}}',
        "curl --token basic --verbose",
    ],
)
def test_references_survive_however_they_are_written(line: str) -> None:
    expected = line.replace("--token basic", "--token [REDACTED]")
    assert redact_compose_text(line) == expected


def test_quoted_list_item_keeps_its_quote_and_comment() -> None:
    line = f"- 'POSTGRES_PASSWORD={_V}' # rotate"
    assert redact_compose_text(line) == "- 'POSTGRES_PASSWORD=[REDACTED]' # rotate"
    assert _V not in redact_compose_text("build: https:" + f"//{_V}@github.com/x")


@pytest.mark.parametrize("quote", ['"', "'"])
@pytest.mark.parametrize("dash", ["- ", ""])
def test_literal_leading_quote_does_not_open_a_scalar(quote: str, dash: str) -> None:
    text = "\n".join([
        f"      {dash}DB_PASSWORD={quote}abc",
        f"      {dash}TZ=UTC",
        f"      {dash}API_TOKEN={quote}{_V}{quote}",
        "    image: app",
    ])
    lines = redact_compose_text(text).split("\n")
    assert _V not in "".join(lines) and "abc" not in lines[0]
    assert lines[1] == f"      {dash}TZ=UTC" and lines[3] == "    image: app"
    assert "[REDACTED]" in lines[2]


def test_continuation_of_a_value_with_a_literal_quote_is_masked() -> None:
    out = redact_compose_text(f'  - DB_PASSWORD="abc\n    {_V}\n  - TZ=UTC')
    assert _V not in out and out.endswith("  - TZ=UTC")


def test_text_after_a_multiline_scalar_is_masked_too() -> None:
    out = redact_compose_text(f'  DB_PASSWORD: "abc\n    def" # was password={_V}\n  TZ: UTC')
    assert _V not in out and "def" not in out and out.endswith("  TZ: UTC")


@pytest.mark.parametrize(
    "command",
    [
        f"dump --password 'a'\\''{_V}' db",
        f"dump --password='a'\\''x {_V}' db",
        f'dump --password "a"\\""{_V}" db',
        f"MYSQL_PASSWORD='a'\\''{_V}' dump db",
    ],
)
def test_shell_escaped_quote_does_not_end_the_secret(command: str) -> None:
    for masked in (redact_secrets(command), redact_compose_text(f"command: {command}")):
        assert _V not in masked and masked.endswith(" db")


def test_multiline_value_under_a_quoted_key_is_masked() -> None:
    shallow = f'    "TOKEN": "aaa\n  {_V}\n  ccc"\n    X: y'
    assert redact_compose_text(shallow) == (
        '    "TOKEN": "[REDACTED]\n  [REDACTED]\n  [REDACTED]"\n    X: y'
    )
    deeper = f'  "TOKEN": "aaa\n    {_V}"\n    # keep'
    assert redact_compose_text(deeper) == (
        '  "TOKEN": "[REDACTED]\n    [REDACTED]"\n    # keep'
    )


@pytest.mark.parametrize("separator", ["=", " "])
def test_shell_escaped_quote_inside_a_json_command(separator: str) -> None:
    command = f"""["sh", "-c", "mysql --password{separator}'aaa'\\\\''{_V}' -h db"]"""
    for masked in (redact_secrets(command), redact_compose_text(f"command: {command}")):
        assert _V not in masked and "aaa" not in masked
        assert masked.endswith(' -h db"]')
