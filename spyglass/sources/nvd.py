from __future__ import annotations

import time
import urllib.parse
from typing import Any

import httpx

from spyglass.models import SourceContext, SourceError, SourceResult, Target

from .base import Source

NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"

# The 11 fields of a CPE 2.3 name after "cpe:2.3:".
CPE_FIELDS = 11
# Wildcard fields that must never be wildcards for a version-specific lookup.
REQUIRED_FIELDS = 4  # part, vendor, product, version


def to_cpe23(value: Any) -> str | None:
    """Normalize a CPE 2.2 URI (nmap, InternetDB) to a full CPE 2.3 name.

    Returns None when the input is not usable for version-specific matching —
    malformed, or with no concrete version to match against.
    """
    raw = str(value or "").strip()
    if not raw:
        return None
    if raw.startswith("cpe:2.3:"):
        # Already 2.3-escaped (nmap emits both forms); pad only.
        fields = raw[len("cpe:2.3:"):].split(":")
        needs_escape = False
    elif raw.startswith("cpe:/"):
        # CPE 2.2: %-encode special characters, split on the raw delimiters
        # first, then decode each field individually.
        fields = [
            urllib.parse.unquote(field)
            for field in raw[len("cpe:/"):].split(":")
        ]
        needs_escape = True
    else:
        return None
    if len(fields) < REQUIRED_FIELDS:
        return None
    fields = fields[:CPE_FIELDS] + ["*"] * (CPE_FIELDS - len(fields))
    part, vendor, product, version = fields[:4]
    if not part or not vendor or not product:
        return None
    if not version or version in {"*", "-"}:
        return None  # no concrete version: version matching is meaningless
    if "*" in version or "?" in version:
        return None
    if needs_escape:
        fields = [field if field == "*" else _escape(field) for field in fields]
    return "cpe:2.3:" + ":".join(fields)


def _escape(field: str) -> str:
    for char in ("\\", ":", "?", "*", "\"", "'", "(", ")"):
        field = field.replace(char, "\\" + char)
    return field


def _label_from_cpe(cpe23: str) -> str:
    """`vendor:product:version` from a CPE 2.3 name, for display."""
    fields = cpe23.split(":")
    if len(fields) < 6:
        return cpe23
    return ":".join(fields[3:6])


def _score_and_severity(metrics: dict[str, Any]) -> tuple[float | None, str]:
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData") or {}
            score = data.get("baseScore")
            severity = str(data.get("baseSeverity") or "").lower()
            if score is not None:
                return float(score), severity or _severity_from_score(score)
    entries = metrics.get("cvssMetricV2") or []
    if entries:
        data = entries[0].get("cvssData") or {}
        score = data.get("baseScore")
        if score is not None:
            severity = str(entries[0].get("baseSeverity") or "").lower()
            return float(score), severity or _severity_from_score(score)
    return None, "info"


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _parse_cve(cve: dict[str, Any]) -> dict[str, Any]:
    score, severity = _score_and_severity(cve.get("metrics") or {})
    summary = ""
    for entry in cve.get("descriptions") or []:
        if entry.get("lang") == "en":
            summary = str(entry.get("value") or "")
            break
    cve_id = str(cve.get("id") or "")
    return {
        "cve": cve_id,
        "score": score,
        "severity": severity,
        "summary": summary[:400],
        "published": cve.get("published"),
        "url": DETAIL_URL + cve_id,
    }


class NvdSource(Source):
    """Keyless CVE matching against discovered service versions.

    Runs only as a derived source: the orchestrator feeds it CPE fingerprints
    harvested from this run (nmap -sV output, Shodan InternetDB). One NVD API
    request per fingerprint, paced to the unauthenticated rate limit and
    cached, so repeated runs cost nothing. Matches are version-based —
    potential, not verified; Template checks remain the verification path.
    """

    id = "nvd"
    label = "CVE matching"
    layer = "core"
    description = "Version-matched CVEs"
    accepts = ("domain", "ip")
    derived_from = ("nmap", "internetdb")
    docs_url = "https://nvd.nist.gov/developers/vulnerabilities"

    def run(self, target: Target, ctx: SourceContext) -> SourceResult:
        raise SourceError(
            "CVE matching derives from service fingerprints collected in this run"
        )

    def match(
        self,
        ctx: SourceContext,
        fingerprints: list[dict[str, Any]],
        *,
        deadline: float | None = None,
    ) -> SourceResult:
        """Match harvested CPE fingerprints against the NVD CVE API."""
        settings = ctx.settings
        unique: dict[str, dict[str, Any]] = {}
        no_version = 0
        for fingerprint in fingerprints or []:
            cpe23 = to_cpe23(fingerprint.get("cpe"))
            if cpe23 is None:
                no_version += 1
                continue
            if cpe23 not in unique:
                unique[cpe23] = {**fingerprint, "cpe23": cpe23}

        if not unique:
            return SourceResult(
                source=self.id,
                status="empty",
                data={
                    "matches": [],
                    "lookups": 0,
                    "fingerprints": 0,
                    "no_version": no_version,
                    "truncated": False,
                    "reason": "no versioned service fingerprints to match",
                },
                record_count=0,
                provider="nvd",
            )

        targets = list(unique.values())[: settings.max_nvd_lookups]
        truncated = len(unique) > len(targets)
        page_truncated = False
        lookups = 0
        last_request_at: float | None = None
        merged: dict[str, dict[str, Any]] = {}

        for fingerprint in targets:
            if deadline is not None and time.monotonic() >= deadline:
                truncated = True
                break
            cpe23 = fingerprint["cpe23"]
            cache_key = "nvd:" + cpe23
            entries = ctx.cache.get(cache_key)
            if entries is None:
                # Keyless NVD allows 5 requests per rolling 30s; pace between
                # live requests and stop early if the run budget is spent.
                wait = settings.nvd_rate_seconds - (
                    0.0
                    if last_request_at is None
                    else time.monotonic() - last_request_at
                )
                if wait > 0:
                    if deadline is not None and time.monotonic() + wait >= deadline:
                        truncated = True
                        break
                    time.sleep(wait)
                if deadline is not None and time.monotonic() >= deadline:
                    truncated = True
                    break
                entries = self._query(ctx, cpe23)
                last_request_at = time.monotonic()
                lookups += 1
                # CVEs are immutable for a given version; cache generously.
                ctx.cache.set(cache_key, entries, settings.nvd_ttl)

            if any(entry.get("partial") for entry in entries):
                page_truncated = True
            label = _label_from_cpe(cpe23)
            for entry in entries:
                merged_entry = merged.setdefault(
                    entry["cve"],
                    {**entry, "products": [], "ports": []},
                )
                if label not in merged_entry["products"]:
                    merged_entry["products"].append(label)
                port = fingerprint.get("port")
                if port and port not in merged_entry["ports"]:
                    merged_entry["ports"].append(port)

        truncated = truncated or page_truncated
        matches = sorted(
            merged.values(),
            key=lambda item: (item.get("score") is not None, item.get("score") or 0),
            reverse=True,
        )
        if len(matches) > settings.max_nvd_matches:
            matches = matches[: settings.max_nvd_matches]
            truncated = True

        status = "ok" if matches else "empty"
        return SourceResult(
            source=self.id,
            status=status,
            data={
                "matches": matches,
                "lookups": lookups,
                "fingerprints": len(unique),
                "no_version": no_version,
                "truncated": truncated,
                "basis": "version-match",
            },
            record_count=len(matches),
            provider="nvd",
        )

    def _query(self, ctx: SourceContext, cpe23: str) -> list[dict[str, Any]]:
        """One CVE lookup for an exact-version CPE. Returns parsed CVEs."""
        try:
            # cpeName alone: NVD compares the exact-version CPE against each
            # CVE's CPE Match Criteria (version ranges included). The
            # isVulnerable flag 404s against this endpoint, so it is not sent.
            response = ctx.http.get(
                NVD_ENDPOINT,
                params={
                    "cpeName": cpe23,
                    "resultsPerPage": 100,
                },
                headers={"apiKey": ctx.settings.nvd_api_key}
                if ctx.settings.nvd_api_key
                else None,
            )
        except httpx.HTTPError as exc:
            raise SourceError(f"NVD request failed: {exc}", retryable=True) from exc
        if response.status_code in {403, 429}:
            raise SourceError(
                "NVD rate limit hit; matches are cached and retry on the next run",
                retryable=True,
            )
        if response.status_code != 200:
            raise SourceError(f"NVD returned HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SourceError("NVD returned a non-JSON response") from exc

        parsed = [
            _parse_cve(item.get("cve") or {})
            for item in payload.get("vulnerabilities") or []
            if isinstance(item, dict)
        ]
        parsed = [entry for entry in parsed if entry["cve"]]
        if int(payload.get("totalResults") or 0) > len(parsed):
            # More CVEs exist than one page returns; remember the page we have
            # but tell the operator the list is not exhaustive for this version.
            for entry in parsed:
                entry["partial"] = True
        return parsed