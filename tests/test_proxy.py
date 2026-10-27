from __future__ import annotations

from dataclasses import replace

import pytest

from spyglass import create_app
from spyglass.config import (
    ProxyConfigurationError,
    Settings,
    proxy_from_env,
    validate_proxy,
)
from spyglass.http import HttpClient


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ("SPYGLASS_PROXY", "SPYGLASS_TOR", "SPYGLASS_TOR_PORT"):
        monkeypatch.delenv(name, raising=False)


def test_no_proxy_by_default():
    assert proxy_from_env() is None


def test_explicit_socks_proxy_is_used(monkeypatch):
    monkeypatch.setenv("SPYGLASS_PROXY", "socks5h://127.0.0.1:9050")
    assert proxy_from_env() == "socks5h://127.0.0.1:9050"


def test_tor_uses_the_local_socks_port(monkeypatch):
    monkeypatch.setenv("SPYGLASS_TOR", "1")
    assert proxy_from_env() == "socks5h://127.0.0.1:9050"

    monkeypatch.setenv("SPYGLASS_TOR_PORT", "9150")  # Tor Browser's listener
    assert proxy_from_env() == "socks5h://127.0.0.1:9150"


def test_explicit_proxy_beats_the_tor_flag(monkeypatch):
    monkeypatch.setenv("SPYGLASS_PROXY", "socks5://10.0.0.2:1080")
    monkeypatch.setenv("SPYGLASS_TOR", "1")
    assert proxy_from_env() == "socks5://10.0.0.2:1080"


def test_tor_flag_off_values(monkeypatch):
    for value in ("0", "false", "no", "off", ""):
        monkeypatch.setenv("SPYGLASS_TOR", value)
        assert proxy_from_env() is None


@pytest.mark.parametrize(
    "value,match",
    [
        ("socks5://127.0.0.1:9050", None),
        ("socks4a://127.0.0.1:9050", None),
        ("http://proxy.local:3128", None),
        ("127.0.0.1:9050", "needs a scheme"),
        ("ftp://proxy.local", "Unsupported proxy scheme"),
        ("socks5h://", "no host"),
        ("", "set but empty"),
    ],
)
def test_validate_proxy(value, match):
    if match is None:
        assert validate_proxy(value) == value
    else:
        with pytest.raises(ProxyConfigurationError, match=match):
            validate_proxy(value)


def test_invalid_tor_port_is_reported(monkeypatch):
    monkeypatch.setenv("SPYGLASS_TOR", "1")
    monkeypatch.setenv("SPYGLASS_TOR_PORT", "not-a-port")
    with pytest.raises(ProxyConfigurationError, match="SPYGLASS_TOR_PORT"):
        proxy_from_env()


def test_settings_read_the_proxy_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("SPYGLASS_INSTANCE", str(tmp_path))
    monkeypatch.setenv("SPYGLASS_TOR", "1")
    settings = Settings.from_env(tmp_path)
    assert settings.proxy_url == "socks5h://127.0.0.1:9050"

    monkeypatch.delenv("SPYGLASS_TOR")
    monkeypatch.setenv("SPYGLASS_PROXY", "socks5://user:pass@10.0.0.5:1080")
    settings = Settings.from_env(tmp_path)
    assert settings.proxy_url == "socks5://user:pass@10.0.0.5:1080"
    # The rendered summary never carries the credentials.
    assert "user" not in str(settings.egress)
    assert "secret" not in str(settings.egress)
    assert settings.egress["mode"] == "proxy"
    assert settings.egress["tor"] is False


def test_http_client_routes_through_the_proxy():
    client = HttpClient(proxy="socks5h://127.0.0.1:9050")
    try:
        assert client.proxy == "socks5h://127.0.0.1:9050"
    finally:
        client.close()


def test_http_client_defaults_to_direct():
    client = HttpClient()
    try:
        assert client.proxy is None
    finally:
        client.close()


def test_health_reports_egress_without_leaking_credentials(tmp_path, settings):
    app = create_app(
        replace(settings, proxy_url="socks5h://user:secret@127.0.0.1:9050")
    )
    payload = app.test_client().get("/api/health").get_json()

    assert payload["egress"]["mode"] == "proxy"
    assert payload["egress"]["tor"] is True
    assert payload["egress"]["active_modules"] == "direct"
    assert "secret" not in str(payload)
    assert payload["egress"]["proxy"] == "socks5h://127.0.0.1:9050"


def test_startup_refuses_an_unusable_proxy(settings, monkeypatch):
    def _broken(**_kwargs):
        raise RuntimeError("SOCKS proxy support is missing")

    monkeypatch.setattr("spyglass.http.HttpClient", _broken)
    with pytest.raises(ProxyConfigurationError, match="SOCKS proxy"):
        create_app(replace(settings, proxy_url="socks5h://127.0.0.1:9050"))


def test_settings_expose_a_direct_default(settings):
    assert settings.proxy_url is None
    assert settings.egress == {"mode": "direct", "proxy": None, "tor": False}
