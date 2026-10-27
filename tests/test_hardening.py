from __future__ import annotations

import threading
import time
from dataclasses import replace

import pytest

from spyglass.db import (
    connect,
    get_run,
    init_db,
    insert_entity,
    insert_run,
    list_entities,
    list_observations,
    list_source_runs,
    source_health,
)
from spyglass.models import SourceContext, SourceError, SourceResult
from spyglass.orchestrator import (
    build_plan,
    create_run,
    execute_run,
    extract_entities,
    gate_allows_aggressive,
    record_authorization,
    run_sources,
)
from spyglass.sources.base import Source
from spyglass.sources.censys import CensysSource
from spyglass.sources.registry import ADAPTERS, META_BY_ID, SourceMeta
from spyglass.validation import ValidationError, parse_ip_target, parse_website


class _Stub(Source):
    def __init__(self, source_id: str, status: str = "ok", data: dict | None = None):
        self.id = source_id
        self.label = source_id
        self.accepts = ("domain", "ip")
        self._status = status
        self._data = data or {}

    def __call__(self):
        return self

    def run(self, target, ctx):
        return SourceResult(
            source=self.id, status=self._status, record_count=1, data=self._data
        )


# --- Host header ------------------------------------------------------


def test_foreign_host_header_is_rejected(api):
    assert api.get("/", headers={"Host": "evil.example"}).status_code == 400
    assert api.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_loopback_host_headers_are_allowed(api):
    assert api.get("/", headers={"Host": "localhost"}).status_code == 200
    assert api.get("/api/health", headers={"Host": "127.0.0.1:5000"}).status_code == 200


# --- Authorization ----------------------------------------------------


def test_authorization_expires(settings):
    record_authorization(settings, "1.1.1.1", ttl_days=1)
    assert gate_allows_aggressive(settings, "1.1.1.1") is True

    with connect(settings.db_path) as conn:
        conn.execute(
            "UPDATE authorizations SET expires_at = '2000-01-01T00:00:00+00:00'"
        )
        conn.commit()

    assert gate_allows_aggressive(settings, "1.1.1.1") is False


def test_authorization_rejects_non_positive_ttl(settings):
    with pytest.raises(ValueError):
        record_authorization(settings, "1.1.1.1", ttl_days=0)


def test_authorization_without_expiry_is_not_honoured(settings):
    init_db(settings.db_path)
    with connect(settings.db_path) as conn:
        conn.execute(
            "INSERT INTO authorizations (target, scope, created_at) VALUES (?, ?, ?)",
            ("1.1.1.1", "aggressive", "2020-01-01T00:00:00+00:00"),
        )
        conn.commit()
    assert gate_allows_aggressive(settings, "1.1.1.1") is False


def test_authorization_normalises_urls(api, settings):
    response = api.post(
        "/api/authorizations",
        json={"target": "https://example.com/path?q=1", "ttl_days": 7},
    )
    assert response.status_code == 201
    payload = response.get_json()
    assert payload["target"] == "example.com"
    assert payload["expires_at"] > payload["created_at"]
    assert gate_allows_aggressive(settings, "example.com") is True


# --- Budget -----------------------------------------------------------


def test_budget_bounds_a_hanging_source(settings, monkeypatch):
    """A source that hangs must not stretch the run past its budget."""
    release = threading.Event()

    class Hanging(Source):
        accepts = ("domain",)

        def run(self, target, ctx):
            release.wait(2.0)
            return SourceResult(source="slow", status="ok", record_count=1, data={})

    monkeypatch.setitem(ADAPTERS, "slow", Hanging)
    monkeypatch.setitem(
        META_BY_ID,
        "slow",
        SourceMeta(id="slow", label="Slow", layer="core", description="", accepts=("domain",)),
    )
    init_db(settings.db_path)
    insert_run(settings.db_path, "probe", "example.com", "domain", "passive")

    started = time.monotonic()
    try:
        results = run_sources(
            settings, "probe", parse_website("example.com"), ["slow"], 0.2
        )
    finally:
        release.set()
    elapsed = time.monotonic() - started

    assert elapsed < 1.0
    assert results[0]["status"] == "error"
    assert "timed out" in results[0]["error"]


def test_a_slow_source_does_not_starve_the_rest_of_the_plan(settings, monkeypatch):
    """No source may take more than half the budget, so the plan still finishes."""
    release = threading.Event()

    class Hanging(Source):
        accepts = ("domain",)

        def run(self, target, ctx):
            release.wait(5.0)
            return SourceResult(source="slow", status="ok", record_count=1, data={})

    monkeypatch.setitem(ADAPTERS, "slow", Hanging)
    monkeypatch.setitem(
        META_BY_ID,
        "slow",
        SourceMeta(id="slow", label="Slow", layer="core", description="", accepts=("domain",)),
    )
    monkeypatch.setitem(ADAPTERS, "quick", _Stub("quick"))
    monkeypatch.setitem(
        META_BY_ID,
        "quick",
        SourceMeta(id="quick", label="Quick", layer="core", description="", accepts=("domain",)),
    )
    init_db(settings.db_path)
    insert_run(settings.db_path, "probe", "example.com", "domain", "passive")

    started = time.monotonic()
    try:
        results = run_sources(
            settings, "probe", parse_website("example.com"), ["slow", "quick"], 4.0
        )
    finally:
        release.set()
    elapsed = time.monotonic() - started

    by_id = {item["source"]: item for item in results}
    assert elapsed < 3.5
    assert by_id["slow"]["status"] == "error"
    assert "timed out" in by_id["slow"]["error"]
    assert by_id["quick"]["status"] == "ok"


# --- Parallel execution ---------------------------------------------


def test_sources_run_in_parallel_with_real_running_rows(settings, monkeypatch):
    """Independent sources overlap; each row says 'running' while in flight."""
    peer_started = threading.Event()

    class WaitForPeer(Source):
        accepts = ("domain",)

        def run(self, target, ctx):
            rows = {
                row["source"]: row
                for row in list_source_runs(settings.db_path, "probe")
            }
            assert rows["a"]["status"] == "running", (
                "an in-flight source must be marked running"
            )
            if not peer_started.wait(2.0):
                raise AssertionError("sources did not run in parallel")
            return SourceResult(source="a", status="ok", record_count=1, data={})

    class SignalPeer(Source):
        accepts = ("domain",)

        def run(self, target, ctx):
            peer_started.set()
            return SourceResult(source="b", status="ok", record_count=1, data={})

    for source_id, adapter in (("a", WaitForPeer), ("b", SignalPeer)):
        monkeypatch.setitem(ADAPTERS, source_id, adapter)
        monkeypatch.setitem(
            META_BY_ID,
            source_id,
            SourceMeta(
                id=source_id, label=source_id.upper(), layer="core",
                description="", accepts=("domain",),
            ),
        )
    init_db(settings.db_path)
    insert_run(settings.db_path, "probe", "example.com", "domain", "passive")

    results = run_sources(
        settings, "probe", parse_website("example.com"), ["a", "b"], 10.0
    )

    by_id = {item["source"]: item for item in results}
    assert by_id["a"]["status"] == "ok"
    assert by_id["b"]["status"] == "ok"
    rows = list_source_runs(settings.db_path, "probe")
    assert len(rows) == 2, "running rows finish in place: one row per source"
    assert {row["status"] for row in rows} == {"ok"}
    assert all(row["started_at"] and row["finished_at"] for row in rows)


def test_nvd_matches_harvested_fingerprints(settings, monkeypatch):
    """CPEs found during the run feed the derived CVE matcher."""
    captured: list[dict] = []

    class FakeNmap(Source):
        accepts = ("domain", "ip")

        def run(self, target, ctx):
            return SourceResult(
                source="nmap", status="ok", record_count=1,
                data={
                    "open_ports": [
                        {
                            "port": 443, "protocol": "tcp", "service": "https",
                            "product": "nginx", "version": "1.18.0",
                            "cpes": ["cpe:/a:nginx:nginx:1.18.0"],
                        }
                    ]
                },
            )

    class FakeNvd:
        def match(self, ctx, fingerprints, *, deadline=None):
            captured.extend(fingerprints)
            return SourceResult(
                source="nvd", status="ok", record_count=1,
                data={
                    "matches": [
                        {
                            "cve": "CVE-2019-20372", "score": 5.3,
                            "severity": "medium",
                            "products": ["nginx:nginx:1.18.0"], "ports": [443],
                            "url": "https://nvd.nist.gov/vuln/detail/CVE-2019-20372",
                        }
                    ],
                    "basis": "version-match",
                },
            )

    monkeypatch.setitem(ADAPTERS, "nmap", FakeNmap)
    monkeypatch.setitem(
        META_BY_ID, "nmap",
        SourceMeta(
            id="nmap", label="Port scan", layer="core", description="",
            accepts=("domain", "ip"),
        ),
    )
    monkeypatch.setattr("spyglass.orchestrator.NvdSource", FakeNvd)
    init_db(settings.db_path)
    insert_run(settings.db_path, "probe", "example.com", "domain", "passive")

    results = run_sources(
        settings, "probe", parse_website("example.com"), ["nmap", "nvd"], 10.0
    )

    by_id = {item["source"]: item for item in results}
    assert by_id["nvd"]["status"] == "ok"
    assert [item["cpe"] for item in captured] == ["cpe:/a:nginx:nginx:1.18.0"]
    rows = {row["source"]: row for row in list_source_runs(settings.db_path, "probe")}
    assert rows["nvd"]["status"] == "ok"
    assert rows["nvd"]["data"]["matches"][0]["cve"] == "CVE-2019-20372"


def test_nvd_observations_rank_by_severity(settings):
    init_db(settings.db_path)
    insert_run(settings.db_path, "probe", "1.1.1.1", "ip", "passive")
    results = [
        {
            "source": "nvd",
            "status": "ok",
            "record_count": 2,
            "data": {
                "basis": "version-match",
                "matches": [
                    {
                        "cve": "CVE-2021-41773", "score": 7.5, "severity": "high",
                        "summary": "RCE.",
                        "products": ["apache:http_server:2.4.49"], "ports": [80],
                        "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
                    },
                    {
                        "cve": "CVE-2021-41774", "score": 9.8, "severity": "critical",
                        "summary": "RCE.",
                        "products": ["apache:http_server:2.4.49"], "ports": [80],
                        "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41774",
                    },
                ],
            },
        }
    ]
    extract_entities(settings, "probe", parse_ip_target("1.1.1.1"), results)

    observations = list_observations(settings.db_path, "probe")
    assert len(observations) == 2
    severities = {item["title"].split()[0]: item["severity"] for item in observations}
    assert severities["CVE-2021-41774"] == "critical"
    assert severities["CVE-2021-41773"] == "high"
    assert all("not verified" in (item["detail"] or "") for item in observations)


# --- Run options ------------------------------------------------------


def test_create_run_accepts_and_stores_options(settings):
    created = create_run(
        settings, "example.com", mode="website", options={"version_detect": True}
    )
    run = get_run(settings.db_path, created["id"])
    assert run["meta"]["options"] == {"version_detect": True}


def test_create_run_rejects_unknown_or_mistyped_options(settings):
    with pytest.raises(ValueError, match="unknown run option"):
        create_run(settings, "example.com", mode="website", options={"fast": True})
    with pytest.raises(ValueError, match="version_detect must be bool"):
        create_run(
            settings, "example.com", mode="website",
            options={"version_detect": "yes"},
        )


def test_run_endpoint_validates_and_forwards_options(api, monkeypatch):
    response = api.post(
        "/api/runs",
        json={"target": "example.com", "mode": "website", "options": "yes"},
    )
    assert response.status_code == 400

    response = api.post(
        "/api/runs",
        json={"target": "example.com", "mode": "website", "options": {"bogus": 1}},
    )
    assert response.status_code == 400
    assert "unknown run option" in response.get_json()["error"]

    captured: dict = {}

    def fake(settings, target, **kwargs):
        captured.update(kwargs)
        captured["target"] = target
        return {"id": "abc", "target": target, "plan": [], "status": "queued"}

    monkeypatch.setattr("spyglass.api.start_run_in_background", fake)
    response = api.post(
        "/api/runs",
        json={
            "target": "example.com", "mode": "website",
            "options": {"version_detect": True},
        },
    )
    assert response.status_code == 202
    assert captured["options"] == {"version_detect": True}


# --- Source health ----------------------------------------------------


def test_run_records_source_health(settings, monkeypatch):
    monkeypatch.setitem(ADAPTERS, "dns", _Stub("dns", data={"records": {}}))
    created = create_run(
        settings, "example.com", mode="website", layer="core", sources=["dns"]
    )
    execute_run(settings, created["id"])

    health = source_health(settings.db_path)
    assert health["dns"]["status"] == "ok"
    assert health["dns"]["latency_ms"] is not None


def test_source_health_is_surfaced_by_the_api(api, settings, monkeypatch):
    monkeypatch.setitem(ADAPTERS, "dns", _Stub("dns", data={"records": {}}))
    created = create_run(
        settings, "example.com", mode="website", layer="core", sources=["dns"]
    )
    execute_run(settings, created["id"])

    payload = api.get("/api/sources").get_json()
    by_id = {item["id"]: item for item in payload["sources"]}
    assert by_id["dns"]["health"]["status"] == "ok"


# --- Entity provenance ------------------------------------------------


def test_entity_provenance_is_not_overwritten(settings):
    init_db(settings.db_path)
    insert_run(settings.db_path, "r1", "example.com", "domain", "passive")
    insert_entity(settings.db_path, "r1", "hostname", "www.example.com", {}, "subdomains")
    insert_entity(settings.db_path, "r1", "hostname", "www.example.com", {}, None)

    rows = list_entities(settings.db_path, "r1")
    assert rows[0]["source"] == "subdomains"


# --- Plan selection ---------------------------------------------------


def test_build_plan_narrows_to_selected_sources():
    plan = build_plan("domain", None, "website", ["rdap"])
    assert "rdap" in plan
    assert "dns" not in plan
    assert "censys" in plan, "enrichment providers stay planned so they can report a skip reason"
    assert plan[-2:] == ["subdomains", "nvd"], "derived sources still run last"


def test_build_plan_excludes_aggressive_by_default():
    assert "http" not in build_plan("domain", None, "website")
    assert "http" in build_plan("domain", None, "website", include_aggressive=True)


def test_build_plan_keeps_aggressive_when_sources_are_selected():
    plan = build_plan("domain", None, "website", ["rdap"], include_aggressive=True)
    assert "http" in plan
    assert "rdap" in plan
    assert "dns" not in plan


def test_run_endpoint_forwards_selected_sources(api, monkeypatch):
    captured: dict = {}

    def fake(settings, target, **kwargs):
        captured.update(kwargs)
        captured["target"] = target
        return {"id": "abc", "target": target, "plan": ["rdap"], "status": "queued"}

    monkeypatch.setattr("spyglass.api.start_run_in_background", fake)
    response = api.post(
        "/api/runs",
        json={"target": "example.com", "mode": "website", "sources": ["rdap"]},
    )
    assert response.status_code == 202
    assert captured["sources"] == ["rdap"]


def test_run_endpoint_rejects_unknown_source(api):
    response = api.post(
        "/api/runs",
        json={"target": "example.com", "mode": "website", "sources": ["nope"]},
    )
    assert response.status_code == 400


def test_run_endpoint_rejects_aggressive_source_as_a_tool(api):
    response = api.post(
        "/api/runs",
        json={"target": "example.com", "mode": "website", "sources": ["http"]},
    )
    assert response.status_code == 400


def test_aggressive_run_requires_authorization(api):
    response = api.post(
        "/api/runs",
        json={"target": "example.com", "mode": "website", "aggressive": True},
    )
    assert response.status_code == 403
    assert "authorization" in response.get_json()["error"]


def test_create_run_rejects_aggressive_without_authorization(settings):
    with pytest.raises(PermissionError):
        create_run(settings, "example.com", mode="website", aggressive=True)


def test_aggressive_run_accepted_once_authorized(api, monkeypatch):
    api.post("/api/authorizations", json={"target": "example.com"})
    monkeypatch.setattr(
        "spyglass.api.start_run_in_background",
        lambda *args, **kwargs: {
            "id": "abc",
            "target": "example.com",
            "plan": ["http"],
            "status": "queued",
        },
    )
    response = api.post(
        "/api/runs",
        json={"target": "example.com", "mode": "website", "aggressive": True},
    )
    assert response.status_code == 202


# --- CIDR handling ----------------------------------------------------


def test_oversized_cidr_is_rejected(settings):
    with pytest.raises(ValidationError):
        create_run(settings, "10.0.0.0/8")


def test_cidr_run_records_one_row_per_source(settings, monkeypatch):
    monkeypatch.setitem(
        ADAPTERS, "asn", _Stub("asn", data={"asn": "AS64500", "as_name": "TEST"})
    )
    created = create_run(settings, "192.0.2.0/30", layer="core", sources=["asn"])
    execute_run(settings, created["id"])

    rows = [
        row
        for row in list_source_runs(settings.db_path, created["id"])
        if row["source"] == "asn"
    ]
    assert len(rows) == 1
    assert rows[0]["data"]["sampled"] == 2

    # Aggregation must not lose per-address entities.
    entities = list_entities(settings.db_path, created["id"])
    assert any(item["kind"] == "asn" for item in entities)


# --- Censys cap -------------------------------------------------------


def test_censys_lookup_cap_is_enforced(settings, cache, http):
    capped = replace(settings, max_censys_lookups=0)
    ctx = SourceContext(settings=capped, cache=cache, http=http)
    with pytest.raises(SourceError, match="cap"):
        CensysSource().fetch(parse_ip_target("1.1.1.1"), ctx, "id:secret")


# --- Secret redaction -------------------------------------------------
#
# httpx embeds the request URL in some exception strings, and Shodan puts its
# key in the query string. Every path that turns an exception into text a user
# can read — run records, credential tests, API responses — must scrub it.


def test_redact_secrets_scrubs_query_parameters():
    from spyglass.http import redact_secrets

    message = redact_secrets(
        "GET https://api.shodan.io/shodan/host/1.1.1.1?key=SECRET123&foo=1 failed"
    )
    assert "SECRET123" not in message
    assert "key=<redacted>" in message
    assert "foo=1" in message  # innocent parameters survive


def test_redact_secrets_scrubs_bearer_tokens():
    from spyglass.http import redact_secrets

    message = redact_secrets('401 Unauthorized: {"Authorization": "Bearer abcd1234efgh"}')
    assert "abcd1234efgh" not in message
    assert "Bearer <redacted>" in message


def test_redact_secrets_handles_empty_input():
    from spyglass.http import redact_secrets

    assert redact_secrets(None) == ""
    assert redact_secrets("") == ""


def test_keyed_source_transport_error_is_redacted(ctx, monkeypatch):
    """A keyed request whose URL leaks the key must fail without the key."""
    import httpx

    from spyglass.sources.shodan import ShodanSource

    def boom(self, target, ctx, key):
        raise httpx.ConnectError(
            f"connection reset https://api.shodan.io/shodan/host/{target.value}?key={key}"
        )

    monkeypatch.setattr(ShodanSource, "fetch", boom)
    monkeypatch.setattr(ShodanSource, "api_key", lambda self, ctx: "SHODAN-SECRET-KEY")

    with pytest.raises(SourceError) as raised:
        ShodanSource().run(parse_ip_target("1.1.1.1"), ctx)

    assert "SHODAN-SECRET-KEY" not in str(raised.value)
    assert "key=<redacted>" in str(raised.value)


def test_run_errors_are_redacted(settings, monkeypatch):
    """An exploding source must not write its keyed URL into the database."""

    class _Leaky(_Stub):
        def run(self, target, ctx):
            raise RuntimeError("boom https://api.example/v1?token=LEAKED-SECRET")

    monkeypatch.setitem(ADAPTERS, "rdap", _Leaky("rdap"))
    created = create_run(settings, "example.com", mode="website", sources=["rdap"])
    execute_run(settings, created["id"])

    rows = list_source_runs(settings.db_path, created["id"])
    leaky = [row for row in rows if row["source"] == "rdap"]
    assert leaky and leaky[0]["status"] == "error"
    assert "LEAKED-SECRET" not in leaky[0]["error"]
    assert "token=<redacted>" in leaky[0]["error"]


def test_credential_test_message_is_redacted(api, monkeypatch):
    """The test endpoint reports provider failures verbatim — but scrubbed."""
    from spyglass.sources.shodan import ShodanSource

    def leaky_test(self, ctx):
        return False, "HTTP 401 https://api.shodan.io/shodan/host/1.1.1.1?key=LEAKED-KEY"

    monkeypatch.setattr(ShodanSource, "test_key", leaky_test)
    monkeypatch.setattr("spyglass.api.get_source", lambda provider: ShodanSource())

    response = api.post("/api/credentials/shodan/test")
    assert response.status_code == 200
    body = response.get_json()
    assert body["ok"] is False
    assert "LEAKED-KEY" not in body["message"]
    assert "key=<redacted>" in body["message"]

    # The scrubbed message is what lands in credential history too.
    from spyglass.db import connect

    with connect(api.application.extensions["spyglass_settings"].db_path) as conn:
        row = conn.execute(
            "SELECT last_error FROM credential_status WHERE provider = 'shodan'"
        ).fetchone()
    assert row is not None and "LEAKED-KEY" not in (row["last_error"] or "")
