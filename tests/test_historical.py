from datetime import datetime, timezone

import pytest

from janassan.exceptions import SourceError
from janassan.historical import (
    CrtShProvider,
    OTXPassiveDNSProvider,
    earliest_evidence,
    is_plausible,
)
from janassan.models import LOW, MEDIUM

from conftest import days, evidence

CRT_ENTRIES = [
    {"name_value": "www.example.com\napi.example.com", "common_name": "www.example.com",
     "not_before": "2021-03-01T10:00:00", "entry_timestamp": "2021-03-01T12:30:15.123"},
    {"name_value": "www.example.com", "common_name": "www.example.com",
     "not_before": "2019-06-05T00:00:00", "entry_timestamp": "2019-06-05T01:00:00"},
    {"name_value": "*.example.com\nexample.com\nother.org\nuser@example.com", "common_name": "*.example.com",
     "not_before": "2020-01-01T00:00:00", "entry_timestamp": "2020-01-01T00:00:00"},
    {"name_value": "future.example.com", "not_before": "2999-01-01T00:00:00", "entry_timestamp": "garbage"},
    "not-a-dict",
]


def test_crtsh_parse_keeps_earliest_per_type_and_filters_scope(config):
    result = CrtShProvider(config).parse("example.com", CRT_ENTRIES)
    assert result.hostnames == {"www.example.com", "api.example.com", "future.example.com"}
    by_key = {(e.hostname, e.evidence_type): e for e in result.evidence}
    www_log = by_key[("www.example.com", "ct_log_entry_timestamp")]
    assert www_log.evidence_date == datetime(2019, 6, 5, 1, 0, tzinfo=timezone.utc)
    assert www_log.confidence == MEDIUM and www_log.source == "crtsh"
    assert by_key[("www.example.com", "ct_certificate_not_before")].evidence_date.year == 2019
    assert by_key[("api.example.com", "ct_log_entry_timestamp")].evidence_date.second == 15
    # implausible future/garbage dates are discarded, the hostname is still discovered
    assert not [e for e in result.evidence if e.hostname == "future.example.com"]


def test_otx_parse(config):
    records = [
        {"hostname": "a.example.com", "first": "2018-02-03T04:05:06", "last": "2020-01-01T00:00:00"},
        {"hostname": "a.example.com", "first": "2017-01-01T00:00:00"},
        {"hostname": "b.example.com", "first": None},
        {"hostname": "evil.org", "first": "2017-01-01T00:00:00"},
    ]
    result = OTXPassiveDNSProvider(config).parse("example.com", records)
    assert result.hostnames == {"a.example.com", "b.example.com"}
    assert len(result.evidence) == 1
    assert result.evidence[0].evidence_date.year == 2017
    assert result.evidence[0].confidence == LOW


def test_crtsh_over_http(config, server):
    server.route("/", CRT_ENTRIES[:2])
    result = CrtShProvider(config, base_url=server.url + "/").collect("example.com")
    assert result.hostnames == {"www.example.com", "api.example.com"}
    path, _ = server.handler.requests[0]
    assert "output=json" in path and "q=%25.example.com" in path


def test_crtsh_error_paths(config, server):
    server.route("/", b"<html>Bad gateway</html>", status=200)
    with pytest.raises(SourceError, match="not valid JSON"):
        CrtShProvider(config, base_url=server.url + "/").collect("example.com")
    server.route("/", {"unexpected": "object"})
    with pytest.raises(SourceError, match="unexpected"):
        CrtShProvider(config, base_url=server.url + "/").collect("example.com")
    server.route("/", b"nope", status=503)
    with pytest.raises(SourceError, match="HTTP 503"):
        CrtShProvider(config, base_url=server.url + "/").collect("example.com")
    assert len([r for r in server.handler.requests]) >= 4  # 503 was retried


def test_otx_sends_key_header_when_configured(config, server):
    from dataclasses import replace

    server.route("/example.com/passive_dns", {"passive_dns": []})
    provider = OTXPassiveDNSProvider(replace(config, otx_api_key="secret"), base_url=server.url)
    provider.collect("example.com")
    headers = {k.lower(): v for k, v in server.handler.requests[0][1].items()}
    assert headers.get("x-otx-api-key") == "secret"


def test_connection_refused_is_a_source_error(config):
    with pytest.raises(SourceError, match="request failed"):
        CrtShProvider(config, base_url="http://127.0.0.1:1/").collect("example.com")


def test_earliest_evidence_prefers_date_then_confidence():
    assert earliest_evidence([]) is None
    a = evidence("h", days(5), source="crtsh", confidence="Medium")
    b = evidence("h", days(-3), source="otx", etype="passive_dns_first_seen", confidence="Low")
    c = evidence("h", days(-3), source="crtsh", confidence="Medium")
    assert earliest_evidence([a, b]) is b
    assert earliest_evidence([a, b, c]) is c  # same date: higher confidence wins


def test_plausibility():
    now = datetime(2026, 11, 27, tzinfo=timezone.utc)
    assert is_plausible(datetime(2015, 1, 1, tzinfo=timezone.utc), now)
    assert not is_plausible(datetime(1970, 1, 1, tzinfo=timezone.utc), now)
    assert not is_plausible(datetime(2027, 1, 1, tzinfo=timezone.utc), now)
    assert not is_plausible(None, now)
