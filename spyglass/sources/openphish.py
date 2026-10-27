from __future__ import annotations

from urllib.parse import urlsplit

from spyglass.models import SourceContext, SourceError, SourceResult, Target

from .base import Source

OPENPHISH = "https://openphish.com/feed.txt"
CACHE_KEY = "dataset:openphish-feed"

# The feed can list many pages of the same phishing kit. Keep the first
# matches for the report rather than dumping the whole list into SQLite.
MAX_MATCHES = 50


class OpenPhishSource(Source):
    """Is this domain being used in live phishing right now?

    The OpenPhish community feed is a plain list of verified phishing URLs,
    refreshed twice a day. Downloading it is one small request; matching
    happens locally, so the domain you are investigating is never sent to the
    feed provider.
    """

    id = "openphish"
    label = "OpenPhish"
    layer = "core"
    description = "Live phishing URLs that target this domain, from the OpenPhish feed"
    accepts = ("domain",)
    docs_url = "https://openphish.com/phishing_feeds.html"

    def feed(self, ctx: SourceContext) -> list[str]:
        cached = ctx.cache.get(CACHE_KEY)
        if isinstance(cached, list) and cached:
            return [str(item) for item in cached]
        try:
            body = ctx.http.get_text(OPENPHISH, timeout=ctx.settings.http_timeout)
        except Exception as exc:  # noqa: BLE001 - any transport failure is a source failure
            raise SourceError(f"OpenPhish feed unavailable: {exc}") from exc
        urls = [
            line.strip()
            for line in body.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        if not urls:
            raise SourceError("OpenPhish feed was empty")
        ctx.cache.set(CACHE_KEY, urls, ctx.settings.openphish_ttl)
        return urls

    def run(self, target: Target, ctx: SourceContext) -> SourceResult:
        if target.kind != "domain" or not target.host:
            raise SourceError("OpenPhish checks require a domain target")
        host = target.host
        urls = self.feed(ctx)

        suffix = f".{host}"
        matched: list[str] = []
        for url in urls:
            hostname = _hostname(url)
            if not hostname:
                continue
            if hostname == host or hostname.endswith(suffix):
                matched.append(url)
                if len(matched) >= MAX_MATCHES:
                    break

        listed = bool(matched)
        payload = {
            "domain": host,
            "listed": listed,
            "matched": matched,
            "match_count": len(matched),
            "feed_size": len(urls),
            "capped": len(matched) >= MAX_MATCHES,
            "dataset": "OpenPhish community feed",
        }
        return SourceResult(
            source=self.id,
            status="ok" if listed else "empty",
            data=payload,
            record_count=len(matched),
            truncated=len(matched) >= MAX_MATCHES,
            provider="OpenPhish",
        )


def _hostname(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    return parsed.hostname.lower().rstrip(".")
