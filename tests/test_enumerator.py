import json
from dataclasses import replace
from pathlib import Path

import pytest

from janassan.enumerator import (
    Enumerator,
    HackerTargetSource,
    SecurityTrailsSource,
    SubfinderSource,
    build_sources,
    default_source_names,
)
from janassan.exceptions import SourceError, SourceUnavailableError

from conftest import FakeSource

SUBFINDER_JSON = "\n".join(
    json.dumps(item)
    for item in [
        {"host": "WWW.example.com", "source": ["crtsh"]},
        {"host": "api.example.com"},
        {"host": "evil.org"},
        {"host": "*.example.com"},
        {"host": "www.example.com"},
    ]
) + "\nplain.example.com\nnot json {\n"


def test_subfinder_parses_and_scopes_output(config, fake_subfinder):
    cfg = replace(config, subfinder_path=fake_subfinder(SUBFINDER_JSON))
    result = SubfinderSource(cfg).collect("example.com")
    assert result.hostnames == {"www.example.com", "api.example.com", "plain.example.com"}
    args = json.loads(Path(cfg.subfinder_path + ".args").read_text())
    assert args == ["-d", "example.com", "-silent", "-json"]  # passive mode, no shell, fixed argv


def test_subfinder_missing_binary_is_unavailable(config):
    cfg = replace(config, subfinder_path="definitely-not-installed-subfinder")
    source = SubfinderSource(cfg)
    assert "not found" in source.check_available()
    with pytest.raises(SourceUnavailableError):
        source.collect("example.com")


def test_subfinder_nonzero_exit(config, fake_subfinder):
    cfg = replace(config, subfinder_path=fake_subfinder("", exit_code=3, stderr="line1\nboom\n"))
    with pytest.raises(SourceError, match="status 3: boom"):
        SubfinderSource(cfg).collect("example.com")


def test_subfinder_timeout(config, fake_subfinder):
    cfg = replace(config, subfinder_path=fake_subfinder("", sleep=5), subfinder_timeout=0.5)
    with pytest.raises(SourceError, match="exceeded"):
        SubfinderSource(cfg).collect("example.com")


def test_hackertarget(config, server):
    server.route("/hostsearch/", "www.example.com,1.2.3.4\napi.example.com,5.6.7.8\nevil.org,9.9.9.9\n")
    source = HackerTargetSource(config, base_url=server.url + "/hostsearch/")
    assert source.collect("example.com").hostnames == {"www.example.com", "api.example.com"}
    server.route("/hostsearch/", "API count exceeded - Increase Quota with Membership")
    with pytest.raises(SourceError, match="API count exceeded"):
        source.collect("example.com")


def test_securitytrails_requires_key_and_builds_hostnames(config, server):
    assert SecurityTrailsSource(config).check_available()
    with pytest.raises(SourceUnavailableError):
        SecurityTrailsSource(config).collect("example.com")
    cfg = replace(config, securitytrails_api_key="k")
    server.route("/example.com/subdomains", {"subdomains": ["www", "api", "bad label"]})
    result = SecurityTrailsSource(cfg, base_url=server.url).collect("example.com")
    assert result.hostnames == {"www.example.com", "api.example.com"}
    headers = {k.lower(): v for k, v in server.handler.requests[0][1].items()}
    assert headers.get("apikey") == "k"


def test_default_sources_depend_on_key(config):
    assert "securitytrails" not in default_source_names(build_sources(config))
    with_key = replace(config, securitytrails_api_key="k")
    assert "securitytrails" in default_source_names(build_sources(with_key))
    assert {"subfinder", "crtsh", "otx", "hackertarget"} <= set(default_source_names(build_sources(config)))


def test_enumerator_isolates_failures_and_cleans_results():
    sources = {
        "good": FakeSource("good", ["A.Example.com", "evil.org", "*.example.com", "a.example.com."]),
        "broken": FakeSource("broken", error=SourceError("api down")),
        "buggy": FakeSource("buggy", error=ValueError("bug")),
        "missing": FakeSource("missing", error=SourceUnavailableError("no key")),
    }
    seen = []
    outcomes = Enumerator(sources).run("example.com", list(sources), on_finish=seen.append)
    by_name = {o.source: o for o in outcomes}
    assert [o.source for o in outcomes] == ["good", "broken", "buggy", "missing"]
    assert by_name["good"].status == "ok" and by_name["good"].hostnames == {"a.example.com"}
    assert by_name["broken"].status == "failed" and by_name["broken"].message == "api down"
    assert by_name["buggy"].status == "failed" and "ValueError" in by_name["buggy"].message
    assert by_name["missing"].status == "unavailable"
    assert len(seen) == 4


def test_enumerator_rejects_unknown_source():
    with pytest.raises(SourceError, match="Unknown source"):
        Enumerator({"a": FakeSource("a")}).run("example.com", ["nope"])
