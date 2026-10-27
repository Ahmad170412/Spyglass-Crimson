from __future__ import annotations

import json
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from spyglass.cache import make_key
from spyglass.models import SourceContext, SourceError, SourceResult, Target

from .base import Source

COLLECTIONS = "https://index.commoncrawl.org/collinfo.json"
COLLECTIONS_CACHE_KEY = "dataset:commoncrawl-collections"


class CommonCrawlSource(Source):
    """Historical URLs for a domain from the Common Crawl web index.

    Common Crawl is an independent archive from the Wayback Machine: a crawl
    of the open web published several times a year. It answers the same
    question from a different dataset, so a host the archive missed may still
    be listed here (and vice versa).
    """

    id = "commoncrawl"
    label = "Common Crawl"
    layer = "core"
    description = "Historical URLs and hosts from the Common Crawl web index"
    accepts = ("domain",)
    docs_url = "https://index.commoncrawl.org/"

    def collection(self, ctx: SourceContext) -> dict[str, str]:
        """Pick the newest published crawl index, cached for a day."""
        cached = ctx.cache.get(COLLECTIONS_CACHE_KEY)
        if isinstance(cached, dict) and cached.get("id") and cached.get("cdx-api"):
            return cached
        try:
            payload = ctx.http.get_json(
                COLLECTIONS, timeout=ctx.settings.http_timeout
            )
        except (httpx.HTTPError, ValueError) as exc:
            raise SourceError(f"Common Crawl collection list unavailable: {exc}") from exc
        if not isinstance(payload, list) or not payload:
            raise SourceError("Common Crawl collection list was empty")
        newest = next(
            (item for item in payload if isinstance(item, dict) and item.get("cdx-api")),
            None,
        )
        if newest is None:
            raise SourceError("Common Crawl collection list had no index endpoint")
        collection = {
            "id": str(newest.get("id") or ""),
            "name": str(newest.get("name") or ""),
            "cdx-api": str(newest["cdx-api"]),
        }
        ctx.cache.set(COLLECTIONS_CACHE_KEY, collection, ctx.settings.bootstrap_ttl)
        return collection

    def run(self, target: Target, ctx: SourceContext) -> SourceResult:
        if target.kind != "domain" or not target.host:
            raise SourceError("Common Crawl lookups require a domain target")
        host = target.host

        cache_key = make_key("commoncrawl", host)
        cached = ctx.cache.get(cache_key)
        if isinstance(cached, dict):
            return _result(self.id, cached)

        limit = max(1, ctx.settings.max_cc_urls)
        collection = self.collection(ctx)
        params = {
            "url": host,
            "matchType": "domain",
            "output": "json",
            "limit": str(limit),
        }
        try:
            response = ctx.http.get(
                collection["cdx-api"], params=params, timeout=ctx.settings.source_timeout
            )
        except httpx.HTTPError as exc:
            raise SourceError(f"Common Crawl index failed: {exc}") from exc

        # The index answers 404 with a JSON message when nothing was crawled.
        if response.status_code == 404:
            rows: list[dict[str, Any]] = []
        elif response.status_code != 200:
            raise SourceError(f"Common Crawl index returned HTTP {response.status_code}")
        else:
            rows = _rows(response.text)

        urls: list[dict[str, Any]] = []
        hosts: set[str] = set()
        first: str | None = None
        last: str | None = None
        for row in rows:
            url = str(row.get("url") or "").strip()
            if not url:
                continue
            timestamp = str(row.get("timestamp") or "").strip()
            iso = _iso_timestamp(timestamp)
            if iso:
                first = iso if first is None or iso < first else first
                last = iso if last is None or iso > last else last
            try:
                parsed = urlsplit(url)
            except ValueError:
                parsed = None
            if parsed and parsed.hostname:
                hosts.add(parsed.hostname.lower().rstrip("."))
            urls.append(
                {
                    "url": url,
                    "timestamp": timestamp or None,
                    "observed_at": iso,
                    "status": str(row.get("status") or "") or None,
                    "mime": str(row.get("mime") or row.get("mime-detected") or "") or None,
                }
            )

        data = {
            "domain": host,
            "collection": collection["id"],
            "collection_name": collection.get("name"),
            "url_count": len(urls),
            "urls": urls,
            "hosts": sorted(hosts),
            "host_count": len(hosts),
            "first_seen": first,
            "last_seen": last,
            "truncated": len(rows) >= limit,
            "source": "Common Crawl",
        }
        ctx.cache.set(cache_key, data, ctx.settings.cc_ttl)
        return _result(self.id, data)


def _rows(body: str) -> list[dict[str, Any]]:
    """The index answers newline-delimited JSON, one capture object per line."""
    rows: list[dict[str, Any]] = []
    for line in body.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    return rows


def _iso_timestamp(value: str) -> str | None:
    if len(value) < 14 or not value[:14].isdigit():
        return None
    try:
        return datetime.strptime(value[:14], "%Y%m%d%H%M%S").isoformat() + "Z"
    except ValueError:
        return None


def _result(source: str, data: dict[str, Any]) -> SourceResult:
    count = int(data.get("url_count") or 0)
    return SourceResult(
        source=source,
        status="ok" if count else "empty",
        data=data,
        record_count=count,
        truncated=bool(data.get("truncated")),
        provider="Common Crawl",
    )
