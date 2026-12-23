from __future__ import annotations

import pytest

from portainer_mcp.config import Config, laravel_tools_enabled, read_only_mode


def test_defaults() -> None:
    cfg = Config()
    assert cfg.url == "https://portainer.test"
    assert cfg.default_endpoint == 1
    assert cfg.timeout == 30.0
    assert cfg.long_timeout == 300.0
    assert cfg.http_max_connections == 100
    assert cfg.http_max_keepalive == 20
    assert cfg.jwt_ttl == 7 * 3600.0
    assert cfg.verify_ssl is True


def test_jwt_ttl_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PORTAINER_JWT_TTL", "3600")
    assert Config().jwt_ttl == 3600.0


def test_trailing_slash_stripped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PORTAINER_URL", "https://portainer.test/")
    assert Config().url == "https://portainer.test"


@pytest.mark.parametrize("missing", ["PORTAINER_URL", "PORTAINER_USERNAME", "PORTAINER_PASSWORD"])
def test_missing_required_var(monkeypatch: pytest.MonkeyPatch, missing: str) -> None:
    monkeypatch.setenv(missing, "")
    with pytest.raises(ValueError, match="Missing required"):
        Config()


@pytest.mark.parametrize(
    "url",
    [
        "https://host/api",  # path component
        "ftp://host",  # bad scheme
        "noscheme.example.com",  # no scheme
        "https://",  # no host
    ],
)
def test_invalid_url_rejected(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    monkeypatch.setenv("PORTAINER_URL", url)
    with pytest.raises(ValueError):
        Config()


@pytest.mark.parametrize(
    "url", ["http://localhost:9000", "http://127.0.0.1", "https://remote.example"]
)
def test_valid_urls_accepted(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    monkeypatch.setenv("PORTAINER_URL", url)
    assert Config().url == url.rstrip("/")


def test_remote_http_warns(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("PORTAINER_URL", "http://remote.example.com")
    with caplog.at_level("WARNING"):
        Config()
    assert any("cleartext" in r.message for r in caplog.records)


# One shared matrix so the four tuning vars can't drift apart again.
_TUNING_VARS = (
    "PORTAINER_TIMEOUT",
    "PORTAINER_LONG_TIMEOUT",
    "PORTAINER_HTTP_MAX_CONNECTIONS",
    "PORTAINER_HTTP_MAX_KEEPALIVE",
    "PORTAINER_JWT_TTL",
)


@pytest.mark.parametrize("var", _TUNING_VARS)
def test_non_numeric_tuning_rejected(monkeypatch: pytest.MonkeyPatch, var: str) -> None:
    monkeypatch.setenv(var, "abc")
    with pytest.raises(ValueError, match=var):
        Config()


@pytest.mark.parametrize("var", _TUNING_VARS)
def test_non_positive_tuning_rejected(monkeypatch: pytest.MonkeyPatch, var: str) -> None:
    monkeypatch.setenv(var, "0")
    with pytest.raises(ValueError, match="positive"):
        Config()


@pytest.mark.parametrize("value", ["0", "-3"])
def test_default_endpoint_must_be_positive(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("PORTAINER_DEFAULT_ENDPOINT", value)
    with pytest.raises(ValueError, match="positive"):
        Config()


def test_default_endpoint_must_be_int(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PORTAINER_DEFAULT_ENDPOINT", "notint")
    with pytest.raises(ValueError, match="integer"):
        Config()


# --- API-key authentication ---------------------------------------------------------


def test_api_key_replaces_username_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PORTAINER_USERNAME", "")
    monkeypatch.setenv("PORTAINER_PASSWORD", "")
    monkeypatch.setenv("PORTAINER_API_KEY", " ptr_abc ")
    cfg = Config()
    assert cfg.api_key == "ptr_abc"  # whitespace-stripped
    assert cfg.username == "" and cfg.password == ""


def test_missing_credentials_hint_mentions_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PORTAINER_USERNAME", "")
    monkeypatch.setenv("PORTAINER_PASSWORD", "")
    with pytest.raises(ValueError, match="PORTAINER_API_KEY"):
        Config()


def test_api_key_with_password_warns(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("PORTAINER_API_KEY", "ptr_abc")
    with caplog.at_level("WARNING"):
        cfg = Config()
    assert cfg.api_key == "ptr_abc"
    assert any("takes precedence" in r.message for r in caplog.records)


def test_api_key_still_requires_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PORTAINER_URL", "")
    monkeypatch.setenv("PORTAINER_API_KEY", "ptr_abc")
    with pytest.raises(ValueError, match="PORTAINER_URL"):
        Config()


# --- Laravel tools flag -------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [(None, False), ("true", True), ("1", True), ("YES", True), ("false", False), ("ture", False)],
)
def test_laravel_tools_flag(
    monkeypatch: pytest.MonkeyPatch, value: str | None, expected: bool
) -> None:
    if value is not None:
        monkeypatch.setenv("PORTAINER_ENABLE_LARAVEL_TOOLS", value)
    assert laravel_tools_enabled() is expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("true", True), (" 1 ", True), ("YES", True), ("", False), ("false", False), ("0", False)],
)
def test_read_only_flag(monkeypatch: pytest.MonkeyPatch, raw: str, expected: bool) -> None:
    monkeypatch.setenv("PORTAINER_READ_ONLY", raw)
    assert read_only_mode() is expected


def test_read_only_typo_fails_instead_of_granting_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    assert read_only_mode() is False  # unset
    monkeypatch.setenv("PORTAINER_READ_ONLY", "ture")
    with pytest.raises(ValueError, match="PORTAINER_READ_ONLY"):
        read_only_mode()


_USERINFO = "proxy:" + "hunter2"


@pytest.mark.parametrize(
    "url",
    [
        f"https://{_USERINFO}@portainer.test",
        f"https://{_USERINFO}@portainer.test/api",
        "https://hunter2@portainer.test:9443",
        f"https://{_USERINFO}/x@portainer.test",  # an unescaped "/" ends the authority early
        f"{_USERINFO}@portainer.test",  # no scheme
    ],
)
def test_url_with_credentials_is_rejected_without_echoing_them(
    monkeypatch: pytest.MonkeyPatch, url: str
) -> None:
    monkeypatch.setenv("PORTAINER_URL", url)
    with pytest.raises(ValueError, match="must not contain credentials") as excinfo:
        Config()
    assert "hunter2" not in str(excinfo.value)
