from __future__ import annotations

from datetime import datetime, timezone

import httpx

from spyglass.cache import make_key
from spyglass.models import SourceContext, SourceError, SourceResult, Target

from .base import Source

GREYNOISE = "https://api.greynoise.io/v3/community"


class GreyNoiseSource(Source):
    """Is this address seen scanning the internet?

    GreyNoise listens from vantage points around the internet and classifies
    addresses that show up in background noise: bulk scanners, botnets, and
    the handful of benign services that also scan. The community endpoint is
    keyless but rate-limited per day, so lookups are cached for a full day and
    a range target is refused rather than burning the quota.
    """

    id = "greynoise"
    label = "GreyNoise"
    layer = "core"
    description = "Whether an address is observed scanning the internet (GreyNoise)"
    accepts = ("ip",)
    docs_url = "https://docs.greynoise.io/docs/using-the-greynoise-community-api"

    def run(self, target: Target, ctx: SourceContext) -> SourceResult:
        if target.kind != "ip" or target.ip is None:
            raise SourceError("GreyNoise lookups require a single IP")
        address = str(target.ip)

        cache_key = make_key("greynoise", address)
        cached = ctx.cache.get(cache_key)
        if isinstance(cached, dict):
            return _result(self.id, cached)

        try:
            response = ctx.http.get(
                f"{GREYNOISE}/{address}",
                headers={"Accept": "application/json"},
                timeout=ctx.settings.http_timeout,
            )
        except httpx.HTTPError as exc:
            raise SourceError(f"GreyNoise lookup failed: {exc}") from exc

        if response.status_code == 429:
            raise SourceError(
                "GreyNoise anonymous quota reached (25 lookups a day); "
                "it resets at "
                + _reset_time(response.headers.get("x-ratelimit-reset"))
            )
        if response.status_code == 404:
            data = {
                "ip": address,
                "seen": False,
                "noise": False,
                "riot": False,
                "classification": "unknown",
                "status": "not_found",
            }
            ctx.cache.set(cache_key, data, ctx.settings.greynoise_ttl)
            return _result(self.id, data)
        if response.status_code != 200:
            raise SourceError(f"GreyNoise returned HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SourceError("GreyNoise returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise SourceError("GreyNoise returned an unexpected response")

        data = {
            "ip": str(payload.get("ip") or address),
            "seen": True,
            "noise": bool(payload.get("noise")),
            "riot": bool(payload.get("riot")),
            "classification": str(payload.get("classification") or "unknown"),
            "name": str(payload.get("name") or ""),
            "link": str(payload.get("link") or ""),
            "last_seen": str(payload.get("last_seen") or ""),
            "message": str(payload.get("message") or ""),
            "status": "ok",
        }
        ctx.cache.set(cache_key, data, ctx.settings.greynoise_ttl)
        return _result(self.id, data)


def _reset_time(raw: str | None) -> str:
    try:
        stamp = int(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "later today"
    return datetime.fromtimestamp(stamp, tz=timezone.utc).isoformat(timespec="seconds")


def _result(source: str, data: dict) -> SourceResult:
    seen = bool(data.get("seen"))
    classification = str(data.get("classification") or "")
    if not seen:
        status = "not_found"
        count = 0
    elif classification == "unknown":
        status = "empty"
        count = 0
    else:
        status = "ok"
        count = 1
    return SourceResult(
        source=source,
        status=status,
        data=data,
        record_count=count,
        provider="GreyNoise",
    )
