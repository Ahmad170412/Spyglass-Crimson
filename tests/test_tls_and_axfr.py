from __future__ import annotations

import socket
import ssl
import struct
import threading

import httpx
import pytest
import respx

from spyglass.db import init_db, insert_run, list_observations
from spyglass.models import SourceError
from spyglass.orchestrator import extract_entities, record_authorization
from spyglass.sources import axfr as axfr_mod
from spyglass.sources import tls as tls_mod
from spyglass.sources.axfr import ZoneTransferSource, build_query, parse_message, read_name
from spyglass.sources.tls import TlsProbeSource
from spyglass.validation import parse_ip_target, parse_website

# A throwaway self-signed certificate used only by these tests: the point is
# that an *untrusted* chain still gets reported rather than raising.
CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIBpjCCAUygAwIBAgIJAL9XAk8HWs4kMAoGCCqGSM49BAMCMD8xCzAJBgNVBAYT
AlVTMRYwFAYDVQQKDA1TcHlnbGFzcyBUZXN0MRgwFgYDVQQDDA9zZWxmc2lnbmVk
LnRlc3QwHhcNMjYxMDI1MTQ0NjI1WhcNMzYxMDIyMTQ0NjI1WjA/MQswCQYDVQQG
EwJVUzEWMBQGA1UECgwNU3B5Z2xhc3MgVGVzdDEYMBYGA1UEAwwPc2VsZnNpZ25l
ZC50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4ACD1cI0wTLJVxKKuY/E
02LwG8Plod2JNg/gDvLfIS7Plrm5N1XK1y6481pqa4p7wSDVwihR2DfivPQwAtFM
GaMxMC8wLQYDVR0RBCYwJIIPc2VsZnNpZ25lZC50ZXN0ggsqLndpbGQudGVzdIcE
XbjYIjAKBggqhkjOPQQDAgNIADBFAiBq6qATgTraeoPPx2ZYQuDMVQiiv16FINlK
Q8bQ8ine2AIhAPApiY3nt44ZoqFmg1N9EA3ix3g6oWwE+j0Hfa04fWVc
-----END CERTIFICATE-----
"""

KEY_PEM = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIL7HN3uGo22OvADg/cYCk/Kelc3zhxV2G04c+tZFaGlboAoGCCqGSM49
AwEHoUQDQgAE4ACD1cI0wTLJVxKKuY/E02LwG8Plod2JNg/gDvLfIS7Plrm5N1XK
1y6481pqa4p7wSDVwihR2DfivPQwAtFMGQ==
-----END EC PRIVATE KEY-----
"""

PUBLIC = [(2, 1, 6, "", ("93.184.216.34", 0))]


@pytest.fixture
def public_dns(monkeypatch):
    monkeypatch.setattr(
        "spyglass.sources._active.socket.getaddrinfo",
        lambda *_args, **_kwargs: PUBLIC,
    )


@pytest.fixture
def tls_server(tmp_path):
    """A local endpoint that presents a self-signed certificate on `PORT`."""
    certfile = tmp_path / "peer.pem"
    keyfile = tmp_path / "peer.key"
    certfile.write_text(CERT_PEM, encoding="ascii")
    keyfile.write_text(KEY_PEM, encoding="ascii")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(certfile), str(keyfile))

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    stopped = threading.Event()

    def loop():
        while not stopped.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                conn.settimeout(5)
                tls = context.wrap_socket(conn, server_side=True)
                try:
                    tls.recv(64)
                finally:
                    tls.close()
            except Exception:  # noqa: BLE001 - the client may hang up first
                pass

    threading.Thread(target=loop, daemon=True).start()
    yield port
    stopped.set()
    try:
        listener.close()
    except OSError:  # pragma: no cover - best effort
        pass


# --- TLS probe ---------------------------------------------------------


def test_tls_requires_authorization(ctx):
    with pytest.raises(SourceError, match="authorization"):
        TlsProbeSource().run(parse_website("example.com"), ctx)


def test_tls_refuses_non_public_addresses(ctx, settings, monkeypatch):
    record_authorization(settings, "example.com")
    monkeypatch.setattr(
        "spyglass.sources._active.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("10.0.0.5", 0))],
    )
    with pytest.raises(SourceError, match="non-public"):
        TlsProbeSource().run(parse_website("example.com"), ctx)


def test_tls_reports_an_untrusted_certificate(ctx, settings, monkeypatch, tls_server):
    """An invalid chain is a finding, not an exception: the cert is still read."""
    record_authorization(settings, "example.com")
    monkeypatch.setattr(tls_mod, "PORT", tls_server)
    monkeypatch.setattr(tls_mod, "target_host", lambda _target: "127.0.0.1")

    result = TlsProbeSource().run(parse_website("example.com"), ctx)

    assert result.status == "ok"
    assert result.data["verified"] is False
    assert result.data["verify_error"]
    assert result.data["protocol"].startswith("TLS")
    assert result.data["cipher"]["name"]

    certificate = result.data["certificate"]
    assert certificate["subject_cn"] == "selfsigned.test"
    assert certificate["issuer_cn"] == "selfsigned.test"
    assert certificate["days_until_expiry"] > 3000
    assert certificate["expired"] is False
    assert certificate["expiring_soon"] is False
    assert certificate["matches_host"] is False, "127.0.0.1 is not in the SANs"
    assert certificate["sha256"]
    assert certificate["decoded_by"] == "fallback"


def test_tls_reports_a_service_that_is_not_there(ctx, settings, monkeypatch):
    record_authorization(settings, "example.com")
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    try:
        monkeypatch.setattr(tls_mod, "PORT", port)
        monkeypatch.setattr(tls_mod, "target_host", lambda _target: "127.0.0.1")
        with pytest.raises(SourceError, match="handshake"):
            TlsProbeSource().run(parse_website("example.com"), ctx)
    finally:
        closed.close()


def test_tls_uses_the_validated_certificate(ctx, settings, public_dns, monkeypatch):
    """When the chain validates there is exactly one connection and no fallback."""
    record_authorization(settings, "example.com")
    peer = {
        "protocol": "TLSv1.3",
        "cipher": {"name": "TLS_AES_128_GCM_SHA256", "protocol": "TLSv1.3", "bits": 128},
        "alpn": "h2",
        "cert": {
            "subject": ((("commonName", "example.com"),),),
            "issuer": (
                (("organizationName", "Test CA"),),
                (("commonName", "Test CA"),),
            ),
            "subjectAltName": (("DNS", "example.com"), ("DNS", "*.example.com")),
            "notBefore": "Jan 01 00:00:00 2026 GMT",
            "notAfter": "Jan 01 00:00:00 2027 GMT",
            "serialNumber": "01",
            "version": 3,
        },
        "der": b"\x30\x03\x02\x01\x01",
    }
    monkeypatch.setattr(
        TlsProbeSource, "_handshake", lambda self, host, timeout, validate: dict(peer)
    )

    result = TlsProbeSource().run(parse_website("example.com"), ctx)

    assert result.status == "ok"
    assert result.data["verified"] is True
    assert result.data["verify_error"] is None
    certificate = result.data["certificate"]
    assert certificate["decoded_by"] == "validation"
    assert certificate["matches_host"] is True
    assert certificate["issuer_cn"] == "Test CA"
    assert certificate["sans"] == ["DNS:example.com", "DNS:*.example.com"]
    assert certificate["not_after"] == "2027-01-01T00:00:00+00:00"


@pytest.mark.parametrize(
    "pattern,host,expected",
    [
        ("example.com", "example.com", True),
        ("example.com", "EXAMPLE.COM", True),
        ("example.com", "www.example.com", False),
        ("*.example.com", "www.example.com", True),
        ("*.example.com", "example.com", False),
        ("*.example.com", "a.b.example.com", False),
    ],
)
def test_certificate_host_matching(pattern, host, expected):
    info = {"subjectAltName": (("DNS", pattern),)}
    assert tls_mod._matches_host(info, host) is expected


def test_certificate_host_matching_for_ip_sans():
    info = {"subjectAltName": (("IP", "93.184.216.34"),)}
    assert tls_mod._matches_host(info, "93.184.216.34") is True
    assert tls_mod._matches_host(info, "192.0.2.1") is False


def test_certificate_dates_parse_without_locale():
    assert tls_mod._iso("Feb 01 00:00:00 2030 GMT") == "2030-02-01T00:00:00+00:00"
    assert tls_mod._iso("not a date") is None
    assert tls_mod._days_until("not a date") is None
    assert tls_mod._days_until("Jan 01 00:00:00 2001 GMT") < 0


def test_tls_observation_severity(settings):
    init_db(settings.db_path)
    insert_run(settings.db_path, "tls-run", "example.com", "domain", "aggressive")
    data = {
        "host": "example.com",
        "port": 443,
        "protocol": "TLSv1.3",
        "cipher": {"name": "TLS_AES_128_GCM_SHA256"},
        "verified": False,
        "verify_error": "self signed certificate",
        "certificate": {
            "issuer_cn": "Rogue CA",
            "not_after": "2030-01-01T00:00:00+00:00",
            "days_until_expiry": 1200,
            "san_count": 1,
            "expired": False,
            "expiring_soon": False,
        },
    }
    extract_entities(
        settings,
        "tls-run",
        parse_website("example.com"),
        [{"source": "tls", "status": "ok", "data": data}],
    )

    observations = list_observations(settings.db_path, "tls-run")
    assert observations[0]["severity"] == "high"
    assert "does not validate" in observations[0]["title"]
    assert "self signed certificate" in observations[0]["detail"]


# --- Zone transfer -----------------------------------------------------

QUERY_ID = axfr_mod.QUERY_ID


def encode_name(name: str) -> bytes:
    return (
        b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
        + b"\x00"
    )


def dns_response(records, *, rcode: int = 0, qid: int = QUERY_ID) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x8400 | rcode, 0, len(records), 0, 0)
    body = b"".join(
        encode_name(name)
        + struct.pack(">HHIH", rtype, 1, 300, len(rdata))
        + rdata
        for name, rtype, rdata in records
    )
    return header + body


def soa_rdata(zone: str) -> bytes:
    return (
        encode_name(f"ns1.{zone}")
        + encode_name(f"hostmaster.{zone}")
        + struct.pack(">IIIII", 20261001, 7200, 3600, 1209600, 3600)
    )


@pytest.fixture
def dns_server():
    """Accepts one AXFR query per connection and writes the given frames."""
    running = []

    def start(frames: list[bytes]) -> int:
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]
        stopped = threading.Event()

        def loop():
            while not stopped.is_set():
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                try:
                    conn.settimeout(5)
                    length = _read_exactly(conn, 2)
                    if length:
                        _read_exactly(conn, struct.unpack(">H", length)[0])
                        for frame in frames:
                            conn.sendall(struct.pack(">H", len(frame)) + frame)
                except OSError:  # pragma: no cover - client hung up
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:  # pragma: no cover
                        pass

        threading.Thread(target=loop, daemon=True).start()
        running.append((stopped, listener))
        return port

    yield start
    for stopped, listener in running:
        stopped.set()
        try:
            listener.close()
        except OSError:  # pragma: no cover
            pass


def _read_exactly(conn: socket.socket, size: int) -> bytes | None:
    chunks = []
    remaining = size
    while remaining:
        chunk = conn.recv(remaining)
        if not chunk:
            return None if not chunks else b"".join(chunks)
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _mock_ns(monkeypatch, respx_module, address: str = "127.0.0.1") -> None:
    monkeypatch.setattr(axfr_mod, "public_addresses", lambda _host: [address])
    respx_module.get(url__regex=r"https://cloudflare-dns\.com/dns-query.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "Status": 0,
                "Answer": [{"name": "example.com", "type": 2, "TTL": 60,
                            "data": "ns1.example.com."}],
            },
        )
    )


def test_build_query_layout():
    query = build_query("example.com")
    ident, flags, questions, answers, authority, additional = struct.unpack(
        ">HHHHHH", query[:12]
    )
    assert ident == QUERY_ID
    assert flags == 0x0100
    assert (questions, answers, authority, additional) == (1, 0, 0, 0)
    assert query[12] == 7 and query[13:20] == b"example"
    qtype, qclass = struct.unpack(">HH", query[-4:])
    assert (qtype, qclass) == (axfr_mod.AXFR_TYPE, 1)


def test_read_name_follows_compression_pointers():
    buf = b"\x00" * 4 + b"\x07example\x03com\x00" + b"\xc0\x04"
    name, end = read_name(buf, 4)
    assert name == "example.com"
    assert end == 17

    name, end = read_name(buf, 17)
    assert name == "example.com"
    assert end == 19, "the caller advances past the pointer, not to the target"


def test_read_name_rejects_a_pointer_loop():
    buf = b"\xc0\x00"
    with pytest.raises(ValueError):
        read_name(buf, 0)


def test_parse_message_decodes_a_compressed_answer():
    qname = encode_name("example.com")
    header = struct.pack(">HHHHHH", QUERY_ID, 0x8400, 1, 1, 0, 0)
    question = qname + struct.pack(">HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([1, 2, 3, 4])
    parsed = parse_message(header + question + answer)

    assert parsed["rcode"] == 0
    record = parsed["records"][0]
    assert record["name"] == "example.com"
    assert record["type_name"] == "A"
    assert record["data"] == "1.2.3.4"


def test_parse_message_reads_the_response_code():
    parsed = parse_message(struct.pack(">HHHHHH", QUERY_ID, 0x8405, 0, 0, 0, 0))
    assert parsed["rcode"] == 5


@respx.mock
def test_zone_transfer_requires_authorization(ctx, settings):
    with pytest.raises(SourceError, match="authorization"):
        ZoneTransferSource().run(parse_website("example.com"), ctx)


@respx.mock
def test_zone_transfer_requires_a_domain(ctx, settings):
    record_authorization(settings, "1.1.1.1")
    with pytest.raises(SourceError, match="domain target"):
        ZoneTransferSource().run(parse_ip_target("1.1.1.1"), ctx)


@respx.mock
def test_zone_transfer_reports_a_refusal_as_empty(
    ctx, settings, monkeypatch, dns_server
):
    record_authorization(settings, "example.com")
    port = dns_server([dns_response([], rcode=5)])
    monkeypatch.setattr(axfr_mod, "DNS_PORT", port)
    _mock_ns(monkeypatch, respx)

    result = ZoneTransferSource().run(parse_website("example.com"), ctx)

    assert result.status == "empty"
    assert result.data["allowed"] is False
    assert result.data["outcome"] == "refused"
    assert result.data["nameservers"] == ["ns1.example.com"]


@respx.mock
def test_zone_transfer_reads_the_zone(
    ctx, settings, monkeypatch, dns_server
):
    record_authorization(settings, "example.com")
    zone = "example.com"
    first = dns_response([("example.com", 6, soa_rdata(zone))])
    second = dns_response(
        [
            ("example.com", 1, socket.inet_aton("93.184.216.34")),
            ("www.example.com", 5, encode_name("example.com")),
            ("example.com", 6, soa_rdata(zone)),
        ]
    )
    port = dns_server([first, second])
    monkeypatch.setattr(axfr_mod, "DNS_PORT", port)
    _mock_ns(monkeypatch, respx)

    result = ZoneTransferSource().run(parse_website("example.com"), ctx)

    assert result.status == "ok"
    assert result.data["allowed"] is True
    assert result.data["record_count"] == 4
    assert result.data["types"]["A"] == 1
    assert result.data["types"]["SOA"] == 2
    assert result.data["truncated"] is False
    assert result.record_count == 4


@respx.mock
def test_zone_transfer_survives_a_server_that_hangs_up(
    ctx, settings, monkeypatch, dns_server
):
    record_authorization(settings, "example.com")
    port = dns_server([])  # accepts the query, writes nothing, closes
    monkeypatch.setattr(axfr_mod, "DNS_PORT", port)
    _mock_ns(monkeypatch, respx)

    result = ZoneTransferSource().run(parse_website("example.com"), ctx)

    assert result.status == "empty"
    assert result.data["allowed"] is False
    assert result.data["outcome"] in {"closed", "timeout"}


@respx.mock
def test_zone_transfer_explains_a_target_without_nameservers(ctx, settings):
    record_authorization(settings, "example.com")
    respx.get(url__regex=r"https://cloudflare-dns\.com/dns-query.*").mock(
        return_value=httpx.Response(
            200,
            json={"Status": 0, "Answer": [{"name": "example.com", "type": 1, "TTL": 60,
                                           "data": "93.184.216.34"}]},
        )
    )
    with pytest.raises(SourceError, match="nameservers"):
        ZoneTransferSource().run(parse_website("example.com"), ctx)


@respx.mock
def test_zone_transfer_observation_is_recorded(settings):
    init_db(settings.db_path)
    insert_run(settings.db_path, "axfr-run", "example.com", "domain", "aggressive")
    extract_entities(
        settings,
        "axfr-run",
        parse_website("example.com"),
        [
            {
                "source": "axfr",
                "status": "ok",
                "data": {
                    "domain": "example.com",
                    "allowed": True,
                    "server": "192.0.2.10",
                    "nameserver": "ns1.example.com",
                    "record_count": 12,
                    "types": {"A": 4, "MX": 1},
                },
            }
        ],
    )
    observations = list_observations(settings.db_path, "axfr-run")
    assert observations[0]["severity"] == "high"
    assert "zone transfer" in observations[0]["title"]
