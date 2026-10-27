from __future__ import annotations

import ipaddress

from spyglass.models import SourceContext, SourceError, SourceResult, Target

from .base import Source

# Two independent, keyless feeds of addresses seen attacking other hosts.
# Both are plain text lists, so matching happens locally and the address
# being checked is never sent to either provider.
ET_COMPROMISED = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
BLOCKLIST_DE = "https://lists.blocklist.de/lists/all.txt"
FEEDS = (
    (ET_COMPROMISED, "Emerging Threats compromised hosts"),
    (BLOCKLIST_DE, "blocklist.de attack sources"),
)
CACHE_KEY = "dataset:attack-blocklists"


class BlocklistSource(Source):
    """Checks an address against public attack-source blocklists.

    Spamhaus DROP covers hijacked and bulletproof netblocks. These two feeds
    cover a different question: has this address itself been reported
    attacking someone? Emerging Threats publishes compromised hosts and
    blocklist.de publishes sources seen in the last few days; both are plain
    text lists refreshed through the day, matched locally.
    """

    id = "blocklists"
    label = "Attack blocklists"
    layer = "core"
    description = "Addresses reported for attacks: Emerging Threats and blocklist.de"
    accepts = ("ip",)
    docs_url = "https://www.blocklist.de/en/export.html"

    def dataset(self, ctx: SourceContext) -> tuple[list[list[str]], list[str]]:
        cached = ctx.cache.get(CACHE_KEY)
        if isinstance(cached, dict) and cached.get("rows"):
            return list(cached["rows"]), list(cached.get("degraded") or [])
        rows: list[list[str]] = []
        degraded: list[str] = []
        for url, label in FEEDS:
            try:
                body = ctx.http.get_text(url)
            except Exception:  # noqa: BLE001 - one feed failing still yields a partial answer
                degraded.append(label)
                continue
            entries = _parse(body)
            if not entries:
                degraded.append(label)
                continue
            rows.extend([[entry, label] for entry in entries])
        if not rows:
            raise SourceError("Attack blocklist feeds unavailable")
        payload = {"rows": rows, "degraded": degraded}
        # A partial dataset is worth retrying sooner than a complete one.
        ttl = ctx.settings.blocklist_ttl if not degraded else min(
            ctx.settings.blocklist_ttl, 3600
        )
        ctx.cache.set(CACHE_KEY, payload, ttl)
        return rows, degraded

    def run(self, target: Target, ctx: SourceContext) -> SourceResult:
        if target.kind != "ip" or target.ip is None:
            raise SourceError("Attack blocklist checks require a single IP")
        address = target.ip
        rows, degraded = self.dataset(ctx)

        matches: list[dict[str, str]] = []
        want_v6 = address.version == 6
        for entry, label in rows:
            # Cheap family test before parsing: an IPv6 address always has a
            # colon, an IPv4 one never does.
            if (":" in entry) != want_v6:
                continue
            try:
                network = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                continue
            if address in network:
                matches.append({"cidr": entry, "feed": label})

        listed = bool(matches)
        if listed:
            status = "ok"
        elif degraded:
            status = "partial"
        else:
            status = "empty"

        payload = {
            "ip": str(address),
            "listed": listed,
            "matches": matches,
            "feeds": [label for _url, label in FEEDS],
            "dataset_size": len(rows),
            "degraded": degraded,
        }
        return SourceResult(
            source=self.id,
            status=status,
            data=payload,
            record_count=len(matches),
            provider="Emerging Threats + blocklist.de",
        )


def _parse(body: str) -> list[str]:
    """One address or netblock per line; comments and blanks are skipped."""
    seen: set[str] = set()
    entries: list[str] = []
    for line in body.splitlines():
        value = line.strip()
        if not value or value.startswith("#") or value.startswith(";"):
            continue
        # Some exports append a comment after whitespace.
        value = value.split()[0]
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        if value in seen:
            continue
        seen.add(value)
        entries.append(value)
    return entries
