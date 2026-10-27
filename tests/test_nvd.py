from __future__ import annotations

from dataclasses import replace

from spyglass.models import SourceContext
from spyglass.sources.nvd import NvdSource, to_cpe23


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def json(self):
        return self._payload


class FakeHttp:
    """Records every NVD query so cache hits are observable."""

    def __init__(self, responder):
        self.responder = responder
        self.calls: list[str] = []

    def get(self, url, *, params=None, headers=None, timeout=None, **_extra):
        self.calls.append(params.get("cpeName"))
        return FakeResponse(self.responder(params.get("cpeName")))

    def close(self):
        pass


def nvd_payload(cve_id, score, severity, summary="A bug."):
    return {
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "published": "2021-10-01T01:15:07.193",
                    "descriptions": [{"lang": "en", "value": summary}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": score,
                                    "baseSeverity": severity,
                                }
                            }
                        ]
                    },
                }
            }
        ],
    }


def test_to_cpe23_normalizes_forms():
    assert (
        to_cpe23("cpe:/a:apache:http_server:2.4.49")
        == "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    )
    assert (
        to_cpe23("cpe:2.3:a:nginx:nginx:1.18.0")
        == "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"
    )
    assert (
        to_cpe23("cpe:/a:openjs:node.js:18.12.1")
        == "cpe:2.3:a:openjs:node.js:18.12.1:*:*:*:*:*:*:*"
    )
    # No concrete version: version matching would be meaningless.
    assert to_cpe23("cpe:/a:vendor:product") is None
    assert to_cpe23("cpe:/a:vendor:product:*") is None
    assert to_cpe23("cpe:/a:vendor:product:-") is None
    assert to_cpe23("") is None
    assert to_cpe23("garbage") is None


def _ctx(settings, cache, http, **overrides):
    base = {"nvd_rate_seconds": 0.0, **overrides}
    return SourceContext(
        settings=replace(settings, **base), cache=cache, http=http
    )


def test_match_queries_and_merges(settings, cache):
    http = FakeHttp(
        lambda cpe: nvd_payload("CVE-2021-41773", 7.5, "HIGH")
        if "apache" in (cpe or "")
        else {"totalResults": 0, "vulnerabilities": []}
    )
    ctx = _ctx(settings, cache, http)
    fingerprints = [
        {"cpe": "cpe:/a:apache:http_server:2.4.49", "port": 80, "origin": "nmap"},
        {"cpe": "cpe:2.3:a:nginx:nginx:1.18.0", "origin": "internetdb"},
        # Duplicate of the first: must not cost a second request.
        {"cpe": "cpe:/a:apache:http_server:2.4.49", "port": 80, "origin": "nmap"},
        {"cpe": "cpe:/a:vendor:no-version", "origin": "nmap"},
    ]

    result = NvdSource().match(ctx, fingerprints)

    assert result.status == "ok"
    assert result.record_count == 1
    match = result.data["matches"][0]
    assert match["cve"] == "CVE-2021-41773"
    assert match["score"] == 7.5
    assert match["severity"] == "high"
    assert match["products"] == ["apache:http_server:2.4.49"]
    assert match["ports"] == [80]
    assert match["url"].endswith("CVE-2021-41773")
    assert result.data["lookups"] == 2
    assert result.data["no_version"] == 1
    assert result.data["basis"] == "version-match"
    assert len(http.calls) == 2

    # Second run: same fingerprints come straight from cache.
    again = NvdSource().match(ctx, fingerprints)
    assert again.status == "ok"
    assert len(http.calls) == 2


def test_match_is_empty_without_versioned_fingerprints(settings, cache):
    http = FakeHttp(lambda _cpe: {"totalResults": 0, "vulnerabilities": []})
    ctx = _ctx(settings, cache, http)

    result = NvdSource().match(ctx, [{"cpe": "cpe:/a:vendor:product"}])

    assert result.status == "empty"
    assert result.record_count == 0
    assert http.calls == [], "nothing to match must cost no requests"
    assert "no versioned" in result.data["reason"]


def test_match_respects_lookup_cap(settings, cache):
    http = FakeHttp(lambda _cpe: {"totalResults": 0, "vulnerabilities": []})
    ctx = _ctx(settings, cache, http, max_nvd_lookups=2)
    fingerprints = [
        {"cpe": f"cpe:/a:vendor:product{i}:{i}.0"} for i in range(5)
    ]

    result = NvdSource().match(ctx, fingerprints)

    assert len(http.calls) == 2
    assert result.data["fingerprints"] == 5
    assert result.data["truncated"] is True