from __future__ import annotations

import json

import httpx
import pytest
import respx

from spyglass.models import SourceError
from spyglass.sources.commoncrawl import COLLECTIONS, CommonCrawlSource
from spyglass.sources.passivedns import PDNS, PassiveDnsSource
from spyglass.validation import parse_ip_target, parse_website

INDEX = "https://index.commoncrawl.org/CC-MAIN-2026-43-index"

COLLECTION_LIST = [
    {"id": "CC-MAIN-2026-43", "name": "October 2026 Index", "cdx-api": INDEX},
    {"id": "CC-MAIN-2026-30", "name": "July 2026 Index", "cdx-api": "https://x"},
]


def _ndjson(rows: list[dict]) -> str:
    return "\n".join(json.dumps(row) for row in rows)


# --- Common Crawl ------------------------------------------------------


@respx.mock
def test_commoncrawl_reports_archived_urls(ctx):
    respx.get(COLLECTIONS).mock(return_value=httpx.Response(200, json=COLLECTION_LIST))
    respx.get(INDEX).mock(
        return_value=httpx.Response(
            200,
            text=_ndjson(
                [
                    {
                        "url": "https://example.com/",
                        "timestamp": "20261005112841",
                        "status": "200",
                        "mime": "text/html",
                    },
                    {
                        "url": "https://shop.example.com/cart",
                        "timestamp": "20260101120000",
                        "status": "404",
                        "mime": "text/html",
                    },
                ]
            ),
        )
    )

    result = CommonCrawlSource().run(parse_website("example.com"), ctx)

    assert result.status == "ok"
    assert result.record_count == 2
    assert result.data["collection"] == "CC-MAIN-2026-43"
    assert "shop.example.com" in result.data["hosts"]
    assert result.data["first_seen"] == "2026-01-01T12:00:00Z"
    assert result.data["last_seen"] == "2026-10-05T11:28:41Z"


@respx.mock
def test_commoncrawl_collection_list_is_cached(ctx):
    route = respx.get(COLLECTIONS).mock(
        return_value=httpx.Response(200, json=COLLECTION_LIST)
    )
    respx.get(INDEX).mock(return_value=httpx.Response(404, json={"message": "none"}))

    source = CommonCrawlSource()
    first = source.run(parse_website("example.com"), ctx)
    second = source.run(parse_website("example.org"), ctx)

    assert route.call_count == 1, "the collection list is shared, not refetched"
    assert first.status == "empty"
    assert second.status == "empty"


@respx.mock
def test_commoncrawl_result_is_cached(ctx):
    respx.get(COLLECTIONS).mock(return_value=httpx.Response(200, json=COLLECTION_LIST))
    index = respx.get(INDEX).mock(
        return_value=httpx.Response(
            200,
            text=_ndjson([{"url": "https://example.com/", "timestamp": "20261005112841"}]),
        )
    )

    source = CommonCrawlSource()
    source.run(parse_website("example.com"), ctx)
    source.run(parse_website("example.com"), ctx)

    assert index.call_count == 1


@respx.mock
def test_commoncrawl_unreachable_index_is_an_error(ctx):
    respx.get(COLLECTIONS).mock(return_value=httpx.Response(200, json=COLLECTION_LIST))
    respx.get(INDEX).mock(return_value=httpx.Response(503))
    with pytest.raises(SourceError, match="HTTP 503"):
        CommonCrawlSource().run(parse_website("example.com"), ctx)


def test_commoncrawl_rejects_an_ip_target(ctx):
    with pytest.raises(SourceError, match="domain"):
        CommonCrawlSource().run(parse_ip_target("1.1.1.1"), ctx)


# --- Passive DNS -------------------------------------------------------


PDNS_BODY = {
    "responseCode": 200,
    "count": 3,
    "messages": [],
    "data": [
        {
            "query": "example.com",
            "answer": "93.184.216.34",
            "rrtype": "a",
            "rrclass": "in",
            "times": 900,
            "firstSeenTimestamp": 1600000000000,
            "lastSeenTimestamp": 1700000000000,
        },
        {
            "query": "example.com",
            "answer": "old.example.net",
            "rrtype": "cname",
            "rrclass": "in",
            "times": 12,
            "firstSeenTimestamp": 0,
            "createdTimestamp": 1500000000000,
        },
        {
            "query": "34.216.184.93.in-addr.arpa",
            "answer": "example.com",
            "rrtype": "ptr",
            "rrclass": "in",
            "times": 4,
            "firstSeenTimestamp": 0,
            "createdTimestamp": 0,
        },
    ],
}


@respx.mock
def test_passivedns_reports_historical_answers(ctx):
    respx.get(f"{PDNS}/example.com").mock(
        return_value=httpx.Response(200, json=PDNS_BODY)
    )

    result = PassiveDnsSource().run(parse_website("example.com"), ctx)

    assert result.status == "ok"
    assert result.record_count == 3
    assert result.data["total"] == 3
    assert result.data["observed_ips"] == ["93.184.216.34"]
    assert result.data["by_type"] == {"a": 1, "cname": 1, "ptr": 1}
    assert result.data["records"][0]["first_seen"] == "2020-09-13T12:26:40+00:00"
    assert result.data["truncated"] is False


@respx.mock
def test_passivedns_result_is_cached(ctx):
    body = dict(PDNS_BODY, count=10_000)
    route = respx.get(f"{PDNS}/example.com").mock(
        return_value=httpx.Response(200, json=body)
    )

    source = PassiveDnsSource()
    result = source.run(parse_website("example.com"), ctx)
    again = source.run(parse_website("example.com"), ctx)

    assert result.truncated is True
    assert result.data["total"] == 10_000
    assert again.record_count == 3
    assert route.call_count == 1, "the second run reads the cache"


@respx.mock
def test_passivedns_works_for_an_ip_target(ctx):
    respx.get(f"{PDNS}/1.1.1.1").mock(
        return_value=httpx.Response(
            200,
            json={
                "count": 1,
                "data": [
                    {
                        "query": "one.one.one.one",
                        "answer": "1.1.1.1",
                        "rrtype": "a",
                        "rrclass": "in",
                        "times": 5,
                    }
                ],
            },
        )
    )
    result = PassiveDnsSource().run(parse_ip_target("1.1.1.1"), ctx)
    assert result.status == "ok"
    assert result.data["observed_ips"] == ["1.1.1.1"]


@respx.mock
def test_passivedns_empty_answer_is_empty(ctx):
    respx.get(f"{PDNS}/example.com").mock(
        return_value=httpx.Response(200, json={"count": 0, "data": []})
    )
    result = PassiveDnsSource().run(parse_website("example.com"), ctx)
    assert result.status == "empty"
    assert result.record_count == 0


@respx.mock
def test_passivedns_upstream_failure_is_an_error(ctx):
    respx.get(f"{PDNS}/example.com").mock(return_value=httpx.Response(500))
    with pytest.raises(SourceError, match="Passive DNS"):
        PassiveDnsSource().run(parse_website("example.com"), ctx)
