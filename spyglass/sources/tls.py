from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from spyglass.models import SourceContext, SourceError, SourceResult, Target

from ._active import require_authorization, target_host
from .base import Source

PORT = 443
MAX_SANS = 50
EXPIRY_WARNING_DAYS = 14

# Certificate dates are fixed-format ASCII ("Oct 25 14:34:24 2026 GMT").
# Parsed by hand rather than with %b so a non-English system locale cannot
# make every expiry check fail.
MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

# `ssl` has no public decoder for a certificate the peer would not validate.
# The decoder below is the one CPython itself uses for getpeercert(); if a
# build ever drops it, the probe still reports the handshake and says the
# certificate could not be read rather than failing the run.
try:  # pragma: no cover - availability differs per build, covered by tests
    from _ssl import _test_decode_cert  # type: ignore
except Exception:  # pragma: no cover
    _test_decode_cert = None  # type: ignore


class TlsProbeSource(Source):
    """One TLS handshake against an authorized host: the certificate it serves.

    This is the only active module that never sends an application byte: it
    completes a handshake, reads what the peer presented, and closes. The
    handshake is attempted with normal validation first so an untrusted chain
    is reported as a finding; only then is a second, non-validating handshake
    made, purely so the offending certificate itself can be described. Both
    connections are capped at one port, one timeout, and two attempts.
    """

    id = "tls"
    label = "TLS certificate"
    layer = "aggressive"
    description = "One authorized TLS handshake: certificate chain, expiry, protocol, cipher"
    accepts = ("domain", "ip")
    docs_url = "https://docs.python.org/3/library/ssl.html"

    def run(self, target: Target, ctx: SourceContext) -> SourceResult:
        require_authorization(ctx, target)

        host = target_host(target)
        timeout = max(1.0, float(ctx.settings.http_timeout))
        started = time.monotonic()

        verified = True
        verify_error: str | None = None
        try:
            peer = self._handshake(host, timeout, validate=True)
        except ssl.SSLCertVerificationError as exc:
            # The chain is the finding. Reconnect without validation so the
            # certificate that failed can still be described.
            verify_error = exc.verify_message or str(exc)
            verified = False
            try:
                peer = self._handshake(host, timeout, validate=False)
            except (ssl.SSLZeroReturnError, ssl.SSLError, OSError) as inner:
                raise SourceError(
                    f"{host} presented a certificate that failed validation "
                    f"({verify_error}) and then refused the second handshake: {inner}"
                ) from inner
        except ssl.SSLError as exc:
            raise SourceError(f"TLS handshake with {host} failed: {exc}") from exc
        except (OSError, socket.timeout) as exc:
            raise SourceError(
                f"Could not complete a TLS handshake with {host}:{PORT}: {exc}"
            ) from exc

        certificate = _certificate(peer, host)
        if certificate is None:
            payload = {
                "host": host,
                "port": PORT,
                "protocol": peer["protocol"],
                "cipher": peer["cipher"],
                "alpn": peer["alpn"],
                "verified": verified,
                "verify_error": verify_error,
                "certificate": None,
                "note": "Certificate presented but could not be decoded on this Python build.",
            }
            return SourceResult(
                source=self.id,
                status="partial",
                data=payload,
                record_count=1,
                provider="direct",
            )

        payload = {
            "host": host,
            "port": PORT,
            "protocol": peer["protocol"],
            "cipher": peer["cipher"],
            "alpn": peer["alpn"],
            "verified": verified,
            "verify_error": verify_error,
            "certificate": certificate,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
        }
        return SourceResult(
            source=self.id,
            status="ok",
            data=payload,
            record_count=1,
            provider="direct",
        )

    def _handshake(self, host: str, timeout: float, *, validate: bool) -> dict[str, Any]:
        sni = None if _is_ip(host) else host
        if validate:
            context = ssl.create_default_context()
            context.check_hostname = sni is not None
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        try:
            context.set_alpn_protocols(["h2", "http/1.1"])
        except (ssl.SSLError, OSError):  # pragma: no cover - build dependent
            pass

        with socket.create_connection((host, PORT), timeout=timeout) as raw:
            raw.settimeout(timeout)
            with context.wrap_socket(raw, server_hostname=sni) as sock:
                cipher = sock.cipher()
                return {
                    "protocol": sock.version(),
                    "cipher": {
                        "name": cipher[0] if cipher else None,
                        "protocol": cipher[1] if cipher else None,
                        "bits": cipher[2] if cipher else None,
                    },
                    "alpn": sock.selected_alpn_protocol(),
                    "cert": sock.getpeercert() if validate else None,
                    "der": sock.getpeercert(binary_form=True),
                }


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _decode_der(der: bytes) -> dict[str, Any] | None:
    if not der or _test_decode_cert is None:
        return None
    directory = Path(tempfile.mkdtemp(prefix="spyglass-tls-"))
    path = directory / "peer.pem"
    try:
        path.write_text(ssl.DER_cert_to_PEM_cert(der), encoding="ascii")
        decoded = _test_decode_cert(str(path))
    except Exception:  # noqa: BLE001 - a decode failure degrades the report
        return None
    finally:
        try:
            path.unlink()
            directory.rmdir()
        except OSError:  # pragma: no cover - best effort cleanup
            pass
    return decoded if isinstance(decoded, dict) else None


def _certificate(peer: dict[str, Any], host: str) -> dict[str, Any] | None:
    info = peer.get("cert") or _decode_der(peer.get("der") or b"")
    if not isinstance(info, dict) or not info:
        return None

    der = peer.get("der") or b""
    subject = _rdn(info.get("subject"))
    issuer = _rdn(info.get("issuer"))
    sans = [
        f"{kind}:{value}" for kind, value in (info.get("subjectAltName") or ())
    ]
    not_before = _iso(info.get("notBefore"))
    not_after = _iso(info.get("notAfter"))
    days = _days_until(info.get("notAfter"))

    return {
        "subject": subject,
        "subject_cn": _common_name(info.get("subject")),
        "issuer": issuer,
        "issuer_cn": _common_name(info.get("issuer")),
        "serial": info.get("serialNumber"),
        "version": info.get("version"),
        "not_before": not_before,
        "not_after": not_after,
        "days_until_expiry": days,
        "expired": bool(days is not None and days < 0),
        "expiring_soon": bool(days is not None and 0 <= days <= EXPIRY_WARNING_DAYS),
        "san_count": len(sans),
        "sans": sans[:MAX_SANS],
        "sans_truncated": len(sans) > MAX_SANS,
        "matches_host": _matches_host(info, host),
        "sha256": hashlib.sha256(der).hexdigest() if der else None,
        "decoded_by": "validation" if peer.get("cert") else "fallback",
    }


def _rdn(value: Any) -> str:
    """Turn `((('CN','x',),),)` into `CN=x`."""
    if not value:
        return ""
    parts = []
    for relative in value:
        for entry in relative:
            if isinstance(entry, tuple) and len(entry) == 2:
                parts.append(f"{entry[0]}={entry[1]}")
    return ", ".join(parts)


def _common_name(value: Any) -> str:
    """The CN from an RDN sequence.

    ``ssl`` reports attribute names in long form (``commonName``), while a
    hand-written certificate dict may use the short one (``CN``), so both
    spellings are accepted.
    """
    if not value:
        return ""
    for relative in value:
        for entry in relative:
            if isinstance(entry, tuple) and len(entry) == 2:
                if str(entry[0]).lower() in {"cn", "commonname"}:
                    return str(entry[1])
    return ""


def _iso(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    parts = value.split()
    if len(parts) < 4:
        return None
    month = MONTHS.get(parts[0][:3].lower())
    try:
        day = int(parts[1])
        hour, minute, second = (int(item) for item in parts[2].split(":"))
        year = int(parts[3])
    except ValueError:
        return None
    if month is None:
        return None
    try:
        parsed = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None
    return parsed.isoformat(timespec="seconds")


def _days_until(value: Any) -> int | None:
    iso = _iso(value)
    if iso is None:
        return None
    try:
        expiry = datetime.fromisoformat(iso)
    except ValueError:  # pragma: no cover - defensive
        return None
    today = datetime.now(timezone.utc).date()
    return (expiry.date() - today).days


def _matches_host(info: dict[str, Any], host: str) -> bool:
    """Whether the certificate's SANs cover this host."""
    entries = list(info.get("subjectAltName") or ())
    if not entries:
        # Legacy certificates without SANs fall back to the subject CN.
        return _common_name(info.get("subject")).lower() == host.lower().rstrip(".")

    address = None
    if _is_ip(host):
        try:
            address = ipaddress.ip_address(host)
        except ValueError:  # pragma: no cover - guarded by _is_ip
            return False

    for kind, value in entries:
        if kind == "IP" and address is not None:
            try:
                if ipaddress.ip_address(str(value)) == address:
                    return True
            except ValueError:
                continue
        if kind == "DNS" and address is None and _dns_matches(str(value), host):
            return True
    return False


def _dns_matches(pattern: str, host: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    host = host.lower().rstrip(".")
    if pattern == host:
        return True
    if not pattern.startswith("*."):
        return False
    # RFC 6125: a wildcard covers exactly one leading label.
    suffix = pattern[2:]
    return host.endswith("." + suffix) and host.count(".") == suffix.count(".") + 1
