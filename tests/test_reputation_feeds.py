from __future__ import annotations

import httpx
import pytest
import respx

from spyglass.db import init_db, insert_run, list_observations
from spyglass.models import SourceError
from spyglass.orchestrator import extract_entities
from spyglass.sources.blocklists import ET_COMPROMISED, BLOCKLIST_DE, BlocklistSource
from spyglass.sources.greynoise import GREYNOISE, GreyNoiseSource
from spyglass.sources.openphish import OPENPHISH, OpenPhishSource
from spyglass.validation import parse_ip_target, parse_website

# --- Attack blocklists -------------------------------------------------


def _feeds(*, et: str = "203.0.113.9\n198.51.100.0/24\n", de: str = "192.0.2.7\n") -> None:
    respx.get(ET_COMPROMISED).mock(return_value=httpx.Response(200, text=et))
    respx.get(BLOCKLIST_DE).mock(return_value=httpx.Response(200, text=de))


@respx.mock
def test_blocklists_reports_a_match(ctx):
    _feeds()
    result = BlocklistSource().run(parse_ip_target("198.51.100.44"), ctx)
    assert result.status == "ok"
    assert result.data["listed"] is True
    assert result.data["matches"][0]["cidr"] == "198.51.100.0/24"
    assert result.data["matches"][0]["feed"].startswith("Emerging Threats")

    # The second feed is matched independently, from the same cached lists.
    other = BlocklistSource().run(parse_ip_target("192.0.2.7"), ctx)
    assert other.data["matches"][0]["feed"] == "blocklist.de attack sources"


@respx.mock
def test_blocklists_address_outside_every_range_is_empty(ctx):
    _feeds()
    result = BlocklistSource().run(parse_ip_target("8.8.8.8"), ctx)
    assert result.status == "empty"
    assert result.data["listed"] is False
    assert result.record_count == 0


@respx.mock
def test_blocklists_ignores_the_other_address_family(ctx):
    # An IPv6 netblock must never match an IPv4 probe.
    _feeds(et="2001:db8::/32\n", de="2001:db8::77\n")
    result = BlocklistSource().run(parse_ip_target("192.0.2.1"), ctx)
    assert result.status == "empty"
    assert result.data["listed"] is False
    assert result.data["degraded"] == []


@respx.mock
def test_blocklists_partial_when_one_feed_fails(ctx):
    respx.get(ET_COMPROMISED).mock(return_value=httpx.Response(503))
    respx.get(BLOCKLIST_DE).mock(return_value=httpx.Response(200, text="192.0.2.7\n"))

    result = BlocklistSource().run(parse_ip_target("8.8.8.8"), ctx)

    assert result.status == "partial"
    assert result.data["degraded"] == ["Emerging Threats compromised hosts"]


@respx.mock
def test_blocklists_feeds_are_fetched_once(ctx):
    _feeds()
    source = BlocklistSource()
    source.run(parse_ip_target("8.8.8.8"), ctx)
    source.run(parse_ip_target("1.1.1.1"), ctx)
    assert respx.calls.call_count == 2, "one fetch per feed, shared across addresses"


def test_blocklists_requires_a_single_address(ctx):
    with pytest.raises(SourceError, match="single IP"):
        BlocklistSource().run(parse_website("example.com"), ctx)


# --- OpenPhish ---------------------------------------------------------

FEED = (
    "https://example.com/login\n"
    "https://accounts.example.com/session?x=1\n"
    "https://notexample.com/\n"
    "http://EXAMPLE.com./verify\n"
)


@respx.mock
def test_openphish_reports_phishing_urls(ctx):
    respx.get(OPENPHISH).mock(return_value=httpx.Response(200, text=FEED))
    result = OpenPhishSource().run(parse_website("example.com"), ctx)

    assert result.status == "ok"
    assert result.data["match_count"] == 3
    assert "https://notexample.com/" not in result.data["matched"]


@respx.mock
def test_openphish_unlisted_domain_is_empty(ctx):
    respx.get(OPENPHISH).mock(return_value=httpx.Response(200, text=FEED))
    result = OpenPhishSource().run(parse_website("clean.example"), ctx)
    assert result.status == "empty"
    assert result.data["listed"] is False


@respx.mock
def test_openphish_feed_is_downloaded_once(ctx):
    route = respx.get(OPENPHISH).mock(return_value=httpx.Response(200, text=FEED))
    source = OpenPhishSource()
    source.run(parse_website("example.com"), ctx)
    source.run(parse_website("example.org"), ctx)
    assert route.call_count == 1


def test_openphish_requires_a_domain(ctx):
    with pytest.raises(SourceError, match="domain"):
        OpenPhishSource().run(parse_ip_target("1.1.1.1"), ctx)


# --- GreyNoise ---------------------------------------------------------


@respx.mock
def test_greynoise_classifies_a_seen_address(ctx):
    respx.get(f"{GREYNOISE}/185.220.101.1").mock(
        return_value=httpx.Response(
            200,
            json={
                "ip": "185.220.101.1",
                "noise": True,
                "riot": False,
                "classification": "malicious",
                "name": "unknown",
                "link": "https://viz.greynoise.io/ip/185.220.101.1",
                "last_seen": "2026-10-25",
                "message": "Success",
            },
        )
    )
    result = GreyNoiseSource().run(parse_ip_target("185.220.101.1"), ctx)

    assert result.status == "ok"
    assert result.data["classification"] == "malicious"
    assert result.record_count == 1


@respx.mock
def test_greynoise_unknown_address_is_not_an_error(ctx):
    respx.get(f"{GREYNOISE}/1.1.1.1").mock(return_value=httpx.Response(404, json={}))
    result = GreyNoiseSource().run(parse_ip_target("1.1.1.1"), ctx)
    assert result.status == "not_found"
    assert result.data["seen"] is False


@respx.mock
def test_greynoise_quota_is_explained(ctx):
    respx.get(f"{GREYNOISE}/1.1.1.1").mock(
        return_value=httpx.Response(
            429, json={}, headers={"x-ratelimit-reset": "1793541499"}
        )
    )
    with pytest.raises(SourceError, match="quota"):
        GreyNoiseSource().run(parse_ip_target("1.1.1.1"), ctx)


def test_greynoise_requires_a_single_address(ctx):
    with pytest.raises(SourceError, match="single IP"):
        GreyNoiseSource().run(parse_website("example.com"), ctx)


# --- Entity and observation wiring ------------------------------------


_RUNS = iter(f"run-{index}" for index in range(1, 1000))


def _recorded_observations(settings, source: str, data: dict, *, target) -> list:
    run_id = next(_RUNS)
    init_db(settings.db_path)
    insert_run(settings.db_path, run_id, target.value, target.kind, "passive")
    extract_entities(
        settings, run_id, target, [{"source": source, "status": "ok", "data": data}]
    )
    return list_observations(settings.db_path, run_id)


def test_blocklist_match_becomes_a_high_severity_observation(settings):
    observations = _recorded_observations(
        settings,
        "blocklists",
        {"ip": "1.1.1.1", "listed": True, "matches": [{"cidr": "1.1.1.0/24", "feed": "test"}]},
        target=parse_ip_target("1.1.1.1"),
    )
    assert observations[0]["severity"] == "high"
    assert "attack source" in observations[0]["title"]


def test_openphish_match_becomes_an_observation(settings):
    observations = _recorded_observations(
        settings,
        "openphish",
        {"domain": "example.com", "listed": True, "matched": ["https://example.com/login"]},
        target=parse_website("example.com"),
    )
    assert observations[0]["severity"] == "high"
    assert "phishing" in observations[0]["title"]


def test_greynoise_malicious_address_becomes_an_observation(settings):
    observations = _recorded_observations(
        settings,
        "greynoise",
        {
            "ip": "185.220.101.1",
            "seen": True,
            "classification": "malicious",
            "last_seen": "2026-10-25",
        },
        target=parse_ip_target("185.220.101.1"),
    )
    assert observations[0]["severity"] == "high"
    assert "scanning the internet" in observations[0]["title"]


def test_quiet_feeds_record_no_observation(settings):
    assert not _recorded_observations(
        settings,
        "blocklists",
        {"ip": "8.8.8.8", "listed": False, "matches": []},
        target=parse_ip_target("8.8.8.8"),
    )
    assert not _recorded_observations(
        settings,
        "greynoise",
        {"ip": "1.1.1.1", "seen": False, "classification": "unknown"},
        target=parse_ip_target("1.1.1.1"),
    )
