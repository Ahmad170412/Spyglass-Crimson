from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parent.parent
VERSION = "1.1.0"

# Schemes httpx can route through. SOCKS variants need the `socksio` package,
# which requirements.txt installs as part of `httpx[socks]`.
PROXY_SCHEMES = {"http", "https", "socks4", "socks4a", "socks5", "socks5h"}

# Where the local Tor daemon's SOCKS listener usually lives. Tor Browser uses
# 9150 instead, so both the port and the decision are configurable.
DEFAULT_TOR_SOCKS_PORT = 9050


class ProxyConfigurationError(ValueError):
    """The configured proxy cannot be used, and silently going direct is worse."""


def validate_proxy(url: str) -> str:
    """Return the proxy URL if it is usable, else explain what is wrong.

    A proxy is a privacy decision: a typo that quietly falls back to a direct
    connection would defeat the point, so an unusable value fails loudly at
    startup instead of being ignored.
    """
    raw = str(url or "").strip()
    if not raw:
        raise ProxyConfigurationError("SPYGLASS_PROXY is set but empty")
    if "://" not in raw:
        raise ProxyConfigurationError(
            f"Proxy '{raw}' needs a scheme, for example socks5h://127.0.0.1:9050"
        )
    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in PROXY_SCHEMES:
        raise ProxyConfigurationError(
            f"Unsupported proxy scheme '{parsed.scheme}' in {raw}; use one of: "
            + ", ".join(sorted(PROXY_SCHEMES))
        )
    if not parsed.hostname:
        raise ProxyConfigurationError(f"Proxy '{raw}' has no host")
    if parsed.port is not None and not 0 < parsed.port < 65536:
        raise ProxyConfigurationError(f"Proxy '{raw}' has an invalid port")
    return raw


def proxy_from_env() -> str | None:
    """Resolve the configured egress: an explicit proxy, Tor, or direct."""
    explicit = os.environ.get("SPYGLASS_PROXY", "").strip()
    if explicit:
        return validate_proxy(explicit)
    if os.environ.get("SPYGLASS_TOR", "").strip().lower() not in {
        "",
        "0",
        "false",
        "no",
        "off",
    }:
        try:
            port = int(os.environ.get("SPYGLASS_TOR_PORT", str(DEFAULT_TOR_SOCKS_PORT)))
        except ValueError:
            raise ProxyConfigurationError("SPYGLASS_TOR_PORT must be a number") from None
        if not 0 < port < 65536:
            raise ProxyConfigurationError("SPYGLASS_TOR_PORT must be a valid port")
        # socks5h: the name is resolved by the proxy, so lookups do not leak
        # from this machine while a Tor route is in use.
        return f"socks5h://127.0.0.1:{port}"
    return None


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ[name])
    except (KeyError, TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ[name])
    except (KeyError, TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off", ""}


@dataclass(frozen=True)
class Settings:
    db_path: Path
    instance_path: Path
    credentials_path: Path
    http_timeout: float = 10.0
    http_retries: int = 1
    wayback_timeout: float = 30.0
    user_agent: str = f"Spyglass-Crimson/{VERSION} (passive OSINT; local tool)"
    dns_ttl: int = 3600
    ct_ttl: int = 43200
    rdap_ttl: int = 86400
    internetdb_ttl: int = 86400
    wayback_ttl: int = 86400
    routing_ttl: int = 21600
    bootstrap_ttl: int = 86400
    tor_ttl: int = 3600
    drop_ttl: int = 86400
    cc_ttl: int = 43200
    pdns_ttl: int = 86400
    blocklist_ttl: int = 21600
    openphish_ttl: int = 21600
    greynoise_ttl: int = 86400
    authorization_ttl_days: int = 30
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
    nmap_top_ports: int = 100
    nmap_timeout: float = 30.0
    nuclei_timeout: float = 30.0
    nuclei_rate_limit: int = 20
    max_nuclei_findings: int = 50
    nuclei_exclude_tags: str = "dos,fuzz,intrusive,brute-force,default-login"
    max_ips_per_run: int = 25
    max_cidr_hosts: int = 512
    max_ct_names: int = 200
    max_ct_certs: int = 500
    max_wayback_urls: int = 500
    max_cc_urls: int = 200
    max_pdns_records: int = 250
    max_asn_prefixes: int = 100
    max_censys_lookups: int = 10
    # Keyless NVD matching: one request per service fingerprint, paced to the
    # unauthenticated limit (5 per 30s), capped per run, cached between runs.
    max_nvd_lookups: int = 6
    # Keyless works without a key (5 req/30s → 6.1s pacing); an optional free
    # NVD key raises the limit to 50/30s and drops the pacing to ~0.7s.
    nvd_api_key: str | None = None
    nvd_rate_seconds: float = 6.1
    nvd_ttl: int = 604800
    max_nvd_matches: int = 50
    run_budget_seconds: float = 120.0
    source_timeout: float = 20.0
    use_keyring: bool = True
    proxy_url: str | None = None
    api_version: str = VERSION

    @property
    def egress(self) -> dict[str, object]:
        """What the passive sources use to reach the internet, without secrets."""
        if not self.proxy_url:
            return {"mode": "direct", "proxy": None, "tor": False}
        parsed = urlsplit(self.proxy_url)
        tor = parsed.hostname in {"127.0.0.1", "localhost"} and parsed.port in {
            9050,
            9150,
        }
        # Credentials never leave this process: show scheme, host, and port.
        redacted = f"{parsed.scheme}://{parsed.hostname}:{parsed.port or ''}"
        return {"mode": "proxy", "proxy": redacted.rstrip(":"), "tor": tor}

    @classmethod
    def from_env(cls, project_root: Path | None = None) -> "Settings":
        root = Path(project_root or PROJECT_ROOT)
        instance = Path(os.environ.get("SPYGLASS_INSTANCE", root / "instance"))
        instance.mkdir(parents=True, exist_ok=True)
        # Run history contains the targets someone investigated; keep it private
        # to the account that created it, like the credential fallback file.
        try:
            instance.chmod(0o700)
        except OSError:
            pass
        db_path = Path(os.environ.get("SPYGLASS_DB", instance / "spyglass.db"))
        credentials_path = Path(
            os.environ.get("SPYGLASS_CREDENTIALS", instance / "credentials.json")
        )
        return cls(
            db_path=db_path,
            instance_path=instance,
            credentials_path=credentials_path,
            http_timeout=_env_float("SPYGLASS_HTTP_TIMEOUT", 10.0),
            http_retries=_env_int("SPYGLASS_HTTP_RETRIES", 1),
            wayback_timeout=_env_float("SPYGLASS_WAYBACK_TIMEOUT", 30.0),
            user_agent=os.environ.get(
                "SPYGLASS_USER_AGENT",
                f"Spyglass-Crimson/{VERSION} (passive OSINT; local tool)",
            ),
            dns_ttl=_env_int("SPYGLASS_DNS_TTL", 3600),
            ct_ttl=_env_int("SPYGLASS_CT_TTL", 43200),
            rdap_ttl=_env_int("SPYGLASS_RDAP_TTL", 86400),
            internetdb_ttl=_env_int("SPYGLASS_INTERNETDB_TTL", 86400),
            wayback_ttl=_env_int("SPYGLASS_WAYBACK_TTL", 86400),
            routing_ttl=_env_int("SPYGLASS_ROUTING_TTL", 21600),
            bootstrap_ttl=_env_int("SPYGLASS_BOOTSTRAP_TTL", 86400),
            tor_ttl=_env_int("SPYGLASS_TOR_TTL", 3600),
            drop_ttl=_env_int("SPYGLASS_DROP_TTL", 86400),
            cc_ttl=_env_int("SPYGLASS_CC_TTL", 43200),
            pdns_ttl=_env_int("SPYGLASS_PDNS_TTL", 86400),
            blocklist_ttl=_env_int("SPYGLASS_BLOCKLIST_TTL", 21600),
            openphish_ttl=_env_int("SPYGLASS_OPENPHISH_TTL", 21600),
            greynoise_ttl=_env_int("SPYGLASS_GREYNOISE_TTL", 86400),
            authorization_ttl_days=_env_int("SPYGLASS_AUTHORIZATION_TTL", 30),
            allowed_hosts=tuple(
                host.strip().lower()
                for host in os.environ.get(
                    "SPYGLASS_ALLOWED_HOSTS", "127.0.0.1,localhost,::1"
                ).split(",")
                if host.strip()
            ),
            nmap_top_ports=_env_int("SPYGLASS_NMAP_TOP_PORTS", 100),
            nmap_timeout=_env_float("SPYGLASS_NMAP_TIMEOUT", 30.0),
            nuclei_timeout=_env_float("SPYGLASS_NUCLEI_TIMEOUT", 30.0),
            nuclei_rate_limit=_env_int("SPYGLASS_NUCLEI_RATE_LIMIT", 20),
            max_nuclei_findings=_env_int("SPYGLASS_MAX_NUCLEI_FINDINGS", 50),
            nuclei_exclude_tags=os.environ.get(
                "SPYGLASS_NUCLEI_EXCLUDE_TAGS",
                "dos,fuzz,intrusive,brute-force,default-login",
            ),
            max_ips_per_run=_env_int("SPYGLASS_MAX_IPS", 25),
            max_cidr_hosts=_env_int("SPYGLASS_MAX_CIDR_HOSTS", 512),
            max_ct_names=_env_int("SPYGLASS_MAX_CT_NAMES", 200),
            max_ct_certs=_env_int("SPYGLASS_MAX_CT_CERTS", 500),
            max_wayback_urls=_env_int("SPYGLASS_MAX_WAYBACK_URLS", 500),
            max_cc_urls=_env_int("SPYGLASS_MAX_CC_URLS", 200),
            max_pdns_records=_env_int("SPYGLASS_MAX_PDNS_RECORDS", 250),
            max_asn_prefixes=_env_int("SPYGLASS_MAX_ASN_PREFIXES", 100),
            max_censys_lookups=_env_int("SPYGLASS_MAX_CENSYS_LOOKUPS", 10),
            max_nvd_lookups=_env_int("SPYGLASS_MAX_NVD_LOOKUPS", 6),
            nvd_api_key=os.environ.get("SPYGLASS_NVD_API_KEY") or None,
            nvd_rate_seconds=_env_float(
                "SPYGLASS_NVD_RATE",
                0.7 if os.environ.get("SPYGLASS_NVD_API_KEY") else 6.1,
            ),
            nvd_ttl=_env_int("SPYGLASS_NVD_TTL", 604800),
            max_nvd_matches=_env_int("SPYGLASS_MAX_NVD_MATCHES", 50),
            run_budget_seconds=_env_float("SPYGLASS_RUN_BUDGET", 120.0),
            source_timeout=_env_float("SPYGLASS_SOURCE_TIMEOUT", 20.0),
            use_keyring=_env_bool("SPYGLASS_KEYRING", True),
            proxy_url=proxy_from_env(),
        )
