from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

import httpx

from spyglass.cache import make_key
from spyglass.models import SourceContext, SourceError, SourceResult, Target

from .base import Source

PDNS = "https://api.mnemonic.no/pdns/v3"


class PassiveDnsSource(Source):
    """Historical DNS answers observed by a public passive DNS database.

    Live DNS only answers for the current state of a name. Passive DNS keeps
    what resolvers actually saw over time, so it can show addresses a domain
    used before, names that pointed here, and how often each answer was
    observed.
    """

    id = "passivedns"
    label = "Passive DNS"
    layer = "core"
    description = "Historical DNS answers with first/last-seen timing from passive DNS"
    accepts = ("domain", "ip")
    docs_url = "https://www.docs.mnemonic.no/api/services/pdns/01-public_api.html"

    def run(self, target: Target, ctx: SourceContext) -> SourceResult:
        if target.kind not in {"domain", "ip"} or not target.value:
            raise SourceError("Passive DNS lookups require a domain or IP target")
        query = target.value

        cache_key = make_key("passivedns", query)
        cached = ctx.cache.get(cache_key)
        if isinstance(cached, dict):
            return _result(self.id, cached)

        limit = max(1, ctx.settings.max_pdns_records)
        url = f"{PDNS}/{query}"
        try:
            payload = ctx.http.get_json(
                url,
                params={"limit": str(limit)},
                headers={"Accept": "application/json"},
                timeout=ctx.settings.source_timeout,
            )
        except (httpx.HTTPError, ValueError) as exc:
            raise SourceError(f"Passive DNS lookup failed: {exc}") from exc
        if not isinstance(payload, dict):
            raise SourceError("Passive DNS returned an unexpected response")

        raw_rows = payload.get("data")
        rows = [item for item in (raw_rows or []) if isinstance(item, dict)]
        records = [_record(item) for item in rows]

        total = payload.get("count")
        try:
            total = int(total) if total is not None else len(records)
        except (TypeError, ValueError):
            total = len(records)

        by_type: dict[str, int] = {}
        for record in records:
            rrtype = record["rrtype"] or "unknown"
            by_type[rrtype] = by_type.get(rrtype, 0) + 1

        # Addresses the database has seen answering for this target. A
        # hostname answer (CNAME, PTR, MX) is deliberately not counted: a
        # reverse record answers with a name, not an address.
        observed_ips = sorted(
            {
                record["answer"]
                for record in records
                if record["rrtype"] in {"a", "aaaa"}
                and _is_address(record["answer"])
            }
        )

        data = {
            "query": query,
            "kind": target.kind,
            "total": total,
            "record_count": len(records),
            "records": records,
            "by_type": by_type,
            "observed_ips": observed_ips,
            "messages": [str(item) for item in payload.get("messages") or []],
            "truncated": total > len(records),
            "source": "Mnemonic passive DNS",
        }
        ctx.cache.set(cache_key, data, ctx.settings.pdns_ttl)
        return _result(self.id, data)


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _epoch(value: Any) -> str | None:
    try:
        millis = int(value)
    except (TypeError, ValueError):
        return None
    if millis <= 0:
        return None
    return datetime.fromtimestamp(millis / 1000, tz=timezone.utc).isoformat(
        timespec="seconds"
    )


def _record(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "query": str(item.get("query") or ""),
        "answer": str(item.get("answer") or ""),
        "rrtype": str(item.get("rrtype") or "").lower(),
        "rrclass": str(item.get("rrclass") or "").lower(),
        "times": int(item.get("times") or 0),
        "first_seen": _epoch(item.get("firstSeenTimestamp"))
        or _epoch(item.get("createdTimestamp")),
        "last_seen": _epoch(item.get("lastSeenTimestamp"))
        or _epoch(item.get("lastUpdatedTimestamp")),
    }


def _result(source: str, data: dict[str, Any]) -> SourceResult:
    count = int(data.get("record_count") or 0)
    return SourceResult(
        source=source,
        status="ok" if count else "empty",
        data=data,
        record_count=count,
        truncated=bool(data.get("truncated")),
        provider="Mnemonic passive DNS",
    )
