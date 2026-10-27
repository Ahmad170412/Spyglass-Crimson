from __future__ import annotations

import socket
import struct
import time
from typing import Any

from spyglass.doh import DohError, answer_rows, doh_query
from spyglass.models import SourceContext, SourceError, SourceResult, Target

from ._active import public_addresses, require_authorization
from .base import Source

DNS_PORT = 53
AXFR_TYPE = 252
SOA_TYPE = 6
NS_TYPE = 2
QUERY_ID = 0x5A17

# Bounds. A zone transfer is one query per server, read until the terminating
# SOA or until these ceilings; a listing that runs past them is reported as
# truncated rather than pulled in full.
MAX_NAMESERVERS = 3
MAX_RECORDS = 500
MAX_BYTES = 4 * 1024 * 1024
MAX_NAME_HOPS = 32

TYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 43: "DS", 46: "RRSIG",
    47: "NSEC", 48: "DNSKEY", 52: "TLSA", 65: "HTTPS", 252: "AXFR",
}


class ZoneTransferSource(Source):
    """Attempts a DNS zone transfer (AXFR) against the target's nameservers.

    An open transfer hands over the entire zone — every record the operator
    published — to anyone who asks, and it is still one of the most common
    ways a whole DNS namespace leaks. The attempt is bounded: nameservers come
    from the public DoH resolver, private address space is refused, at most
    three servers are tried with one query each, and the response is capped by
    bytes and record count under a single deadline. Refusal is the normal,
    healthy answer and is recorded as such.
    """

    id = "axfr"
    label = "Zone transfer"
    layer = "aggressive"
    description = "One bounded zone-transfer attempt against the authoritative nameservers"
    accepts = ("domain",)
    docs_url = "https://datatracker.ietf.org/doc/html/rfc5936"

    # --- nameserver discovery (passive: asked of a public resolver) ---

    def nameservers(self, ctx: SourceContext, zone: str) -> list[str]:
        errors: list[str] = []
        for candidate in _zone_candidates(zone):
            try:
                data = doh_query(ctx, candidate, "NS")
            except DohError as exc:
                errors.append(f"{candidate}: {exc}")
                continue
            names = []
            for row in answer_rows(data):
                if int(row.get("type") or 0) != NS_TYPE:
                    continue
                name = str(row.get("data") or "").strip().rstrip(".").lower()
                if name and name not in names:
                    names.append(name)
            if names:
                return names[:MAX_NAMESERVERS]
        raise SourceError(
            "No authoritative nameservers found for this target"
            + (f" ({'; '.join(errors)})" if errors else "")
        )

    def run(self, target: Target, ctx: SourceContext) -> SourceResult:
        require_authorization(ctx, target)
        if target.kind != "domain" or not target.host:
            raise SourceError("Zone transfers require a domain target")
        zone = target.host

        timeout = max(1.0, float(ctx.settings.http_timeout))
        nameservers = self.nameservers(ctx, zone)

        attempts: list[dict[str, Any]] = []
        best: dict[str, Any] | None = None
        for server_name in nameservers:
            try:
                addresses = public_addresses(server_name)
            except SourceError as exc:
                attempts.append({"server": server_name, "outcome": str(exc)})
                continue
            address = _prefer_v4(addresses)
            attempt = _transfer(zone, server_name, address, timeout)
            attempts.append(attempt)
            if best is None or _rank(attempt) > _rank(best):
                best = attempt
            if best.get("outcome") == "success":
                break

        payload: dict[str, Any] = {
            "domain": zone,
            "nameservers": nameservers,
            "attempted": len(attempts),
            "attempts": attempts,
            "allowed": bool(best and best.get("outcome") == "success"),
            "outcome": (best or {}).get("outcome", "unreachable"),
            "server": (best or {}).get("server"),
            "nameserver": (best or {}).get("nameserver"),
            "record_count": len((best or {}).get("records") or []),
            "records": (best or {}).get("records") or [],
            "types": (best or {}).get("types") or {},
            "truncated": bool((best or {}).get("truncated")),
        }

        if payload["allowed"]:
            return SourceResult(
                source=self.id, status="ok", data=payload,
                record_count=payload["record_count"], provider="AXFR",
            )
        if payload["outcome"] in {"refused", "empty", "closed"}:
            return SourceResult(
                source=self.id, status="empty", data=payload, record_count=0,
                provider="AXFR",
            )
        raise SourceError(
            "Zone transfer attempt did not complete: "
            + (
                "; ".join(
                    f"{item.get('nameserver') or item.get('server')}: "
                    f"{item.get('detail') or item.get('outcome')}"
                    for item in attempts
                )
                or "no nameserver answered"
            )
        )


def _zone_candidates(zone: str) -> list[str]:
    """Try the name itself, then its parent: subdomains are not zones."""
    labels = zone.split(".")
    candidates = [zone]
    if len(labels) > 2:
        candidates.append(".".join(labels[1:]))
    return candidates


def _prefer_v4(addresses: list[str]) -> str:
    for address in addresses:
        if ":" not in address:
            return address
    return addresses[0]


def _rank(attempt: dict[str, Any]) -> int:
    return {"success": 3, "empty": 2, "refused": 2, "closed": 1}.get(
        str(attempt.get("outcome")), 0
    )


# --- wire format -------------------------------------------------------


def build_query(zone: str, ident: int = QUERY_ID) -> bytes:
    header = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in zone.split(".")
    ) + b"\x00"
    return header + qname + struct.pack(">HH", AXFR_TYPE, 1)


def read_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode a (possibly compressed) domain name.

    Returns the name and the offset just past it in the current message;
    compression pointers are followed only to read labels, never to advance
    the caller's position.
    """
    labels: list[bytes] = []
    end = offset
    jumped = False
    hops = 0
    while True:
        if offset >= len(buf):
            raise ValueError("name runs past the end of the message")
        length = buf[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(buf):
                raise ValueError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            hops += 1
            if hops > MAX_NAME_HOPS:
                raise ValueError("compression pointer loop")
            offset = pointer
            continue
        if length & 0xC0:
            raise ValueError("unsupported label type")
        offset += 1
        labels.append(buf[offset : offset + length])
        offset += length
        if not jumped:
            end = offset
    return ".".join(_label(bytes_item) for bytes_item in labels) or ".", end


def _label(raw: bytes) -> str:
    text = raw.decode("ascii", "replace")
    if text.startswith("xn--"):
        try:
            return text.encode("ascii").decode("idna")
        except (UnicodeError, LookupError):  # pragma: no cover - defensive
            return text
    return text


def parse_message(buf: bytes) -> dict[str, Any]:
    if len(buf) < 12:
        raise ValueError("DNS message is shorter than its header")
    _ident, flags, questions, answers, _authority, _additional = struct.unpack(
        ">HHHHHH", buf[:12]
    )
    offset = 12
    for _ in range(questions):
        _name, offset = read_name(buf, offset)
        offset += 4
    records: list[dict[str, Any]] = []
    for _ in range(answers):
        name, offset = read_name(buf, offset)
        if offset + 10 > len(buf):
            raise ValueError("resource record header runs past the message")
        rtype, rclass, ttl, rdlength = struct.unpack(">HHIH", buf[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(buf):
            raise ValueError("resource data runs past the message")
        rdata_offset = offset
        offset += rdlength
        records.append(
            {
                "name": name,
                "type": rtype,
                "type_name": TYPE_NAMES.get(rtype, str(rtype)),
                "class": rclass,
                "ttl": ttl,
                "data": _rdata(buf, rdata_offset, rdlength, rtype),
            }
        )
    return {"rcode": flags & 0x0F, "flags": flags, "records": records}


def _rdata(buf: bytes, offset: int, length: int, rtype: int) -> str:
    if rtype in {NS_TYPE, 5, 12}:  # NS, CNAME, PTR: a name, maybe compressed
        try:
            name, _ = read_name(buf, offset)
            return name
        except ValueError:
            return buf[offset : offset + length].hex()
    if rtype == SOA_TYPE:
        try:
            mname, pos = read_name(buf, offset)
            rname, pos = read_name(buf, pos)
        except ValueError:
            return buf[offset : offset + length].hex()
        if pos + 20 > offset + length:
            return f"{mname} {rname}"
        serial, refresh, retry, expire, minimum = struct.unpack(
            ">IIIII", buf[pos : pos + 20]
        )
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    if rtype == 15:  # MX
        if length < 3:
            return buf[offset : offset + length].hex()
        preference = struct.unpack(">H", buf[offset : offset + 2])[0]
        try:
            exchange, _ = read_name(buf, offset + 2)
        except ValueError:
            return str(preference)
        return f"{preference} {exchange}"
    if rtype == 1 and length == 4:  # A
        return socket.inet_ntop(socket.AF_INET, buf[offset : offset + 4])
    if rtype == 28 and length == 16:  # AAAA
        return socket.inet_ntop(socket.AF_INET6, buf[offset : offset + 16])
    if rtype == 16:  # TXT: one or more length-prefixed strings
        parts: list[str] = []
        cursor = offset
        end = offset + length
        while cursor < end:
            size = buf[cursor]
            cursor += 1
            if cursor + size > end:
                break
            parts.append(buf[cursor : cursor + size].decode("utf-8", "replace"))
            cursor += size
        return "".join(parts)
    return buf[offset : offset + length].hex()


# --- transport ---------------------------------------------------------


def _recv_exact(sock: socket.socket, size: int) -> bytes | None:
    """Read exactly `size` bytes, or None if the peer closed cleanly first."""
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            if not chunks:
                return None
            raise ValueError("connection closed mid-message")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _transfer(zone: str, nameserver: str, address: str, timeout: float) -> dict[str, Any]:
    outcome = {"nameserver": nameserver, "server": address, "outcome": "timeout",
               "detail": "no response"}
    deadline = time.monotonic() + timeout
    try:
        sock = socket.create_connection((address, DNS_PORT), timeout=timeout)
    except OSError as exc:
        return {**outcome, "outcome": "closed", "detail": f"connect failed: {exc}"}

    records: list[dict[str, Any]] = []
    type_counts: dict[str, int] = {}
    truncated = False
    try:
        sock.settimeout(timeout)
        query = build_query(zone)
        # DNS over TCP frames every message with a two-byte length.
        sock.sendall(struct.pack(">H", len(query)) + query)
        soa_seen = 0
        total_bytes = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {**outcome, "outcome": "timeout", "detail": "deadline reached",
                        "records": records, "types": type_counts, "truncated": True}
            sock.settimeout(remaining)
            header = _recv_exact(sock, 2)
            if header is None:
                outcome = {**outcome, "outcome": "closed",
                           "detail": "server closed without a response"}
                break
            length = struct.unpack(">H", header)[0]
            total_bytes += length
            message = _recv_exact(sock, length)
            if message is None:
                outcome = {**outcome, "outcome": "closed",
                           "detail": "connection closed mid-transfer"}
                break
            if length == 0:
                break
            try:
                parsed = parse_message(message)
            except ValueError as exc:
                return {**outcome, "outcome": "closed",
                        "detail": f"undecodable response: {exc}"}

            if struct.unpack(">H", message[:2])[0] != QUERY_ID:
                return {**outcome, "outcome": "closed",
                        "detail": "response id did not match the query"}

            if parsed["rcode"] != 0 and not records:
                return {**outcome, "outcome": "refused",
                        "detail": f"rcode {parsed['rcode']} from {nameserver}",
                        "records": [], "types": {}}

            if not parsed["records"]:
                outcome = {**outcome, "outcome": "empty",
                           "detail": f"{nameserver} answered with no records"}
                break

            for record in parsed["records"]:
                if record["type"] == SOA_TYPE:
                    soa_seen += 1
                if len(records) >= MAX_RECORDS:
                    truncated = True
                    break
                records.append(record)
                type_counts[record["type_name"]] = (
                    type_counts.get(record["type_name"], 0) + 1
                )
            if truncated or total_bytes >= MAX_BYTES:
                truncated = True
                break
            # AXFR ends when the opening SOA is repeated.
            if soa_seen >= 2:
                outcome = {"nameserver": nameserver, "server": address,
                           "outcome": "success", "detail": "transfer complete"}
                break
    except (OSError, ValueError) as exc:
        return {**outcome, "outcome": "closed", "detail": str(exc),
                "records": records, "types": type_counts}
    finally:
        try:
            sock.close()
        except OSError:  # pragma: no cover - best effort
            pass

    return {**outcome, "records": records, "types": type_counts,
            "truncated": truncated}
