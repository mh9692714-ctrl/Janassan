from datetime import timedelta

import pytest

from janassan.enumerator import Enumerator
from janassan.exceptions import DomainNotFoundError, SourceError, SourceUnavailableError
from janassan.tracker import Tracker

from conftest import T0, FakeSource, days, evidence


class Clock:
    def __init__(self):
        self.now = T0

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


def make_tracker(db, sources, clock):
    return Tracker(db, Enumerator(sources), clock=clock)


def test_scan_tracks_history_across_runs(db):
    clock = Clock()
    ev = evidence("www.example.com", days(-100))
    sources = {
        "subfinder": FakeSource("subfinder", ["www.example.com", "old.example.com"]),
        "crtsh": FakeSource("crtsh", ["www.example.com"], [ev]),
    }
    tracker = make_tracker(db, sources, clock)

    first = tracker.scan("example.com", ["subfinder", "crtsh"])
    assert (first.status, first.total_found, first.new_found, first.baseline) == ("completed", 2, 2, True)

    clock.advance(days=7)
    sources["subfinder"] = FakeSource("subfinder", ["www.example.com", "new.example.com"])
    sources["crtsh"] = FakeSource("crtsh", ["www.example.com"], [ev])
    second = make_tracker(db, sources, clock).scan("example.com", ["subfinder", "crtsh"])
    assert (second.new_found, second.baseline) == (1, False)

    records, latest, baseline = tracker.load_records("example.com")
    by_name = {r.name: r for r in records}
    assert set(by_name) == {"www.example.com", "old.example.com", "new.example.com"}
    www = by_name["www.example.com"]
    assert www.first_seen == T0 and www.last_seen == T0 + timedelta(days=7)
    assert not www.is_new and by_name["new.example.com"].is_new
    assert by_name["old.example.com"].status == "not_seen"
    assert by_name["old.example.com"].last_seen == T0
    assert by_name["new.example.com"].first_seen == T0 + timedelta(days=7)
    assert www.creation_date == days(-100) and www.confidence_label == "Medium"
    assert www.source_label == "crtsh"
    assert by_name["new.example.com"].creation_date is None
    assert by_name["new.example.com"].confidence_label == "Unknown"
    assert by_name["new.example.com"].source_label == "subfinder"
    assert latest.new_found == 1 and baseline is False
    assert sorted(www.discovery_sources) == ["crtsh", "subfinder"]
    # evidence stored only once despite two scans
    assert len(www.evidence) == 1


def test_creation_date_is_earliest_of_disagreeing_sources_and_all_preserved(db):
    clock = Clock()
    sources = {
        "crtsh": FakeSource("crtsh", ["a.example.com"], [evidence("a.example.com", days(-50))]),
        "otx": FakeSource("otx", ["a.example.com"], [
            evidence("a.example.com", days(-900), source="otx", etype="passive_dns_first_seen", confidence="Low")]),
    }
    tracker = make_tracker(db, sources, clock)
    tracker.scan("example.com", ["crtsh", "otx"])
    record = tracker.load_records("example.com")[0][0]
    assert len(record.evidence) == 2
    assert record.creation.source == "otx" and record.creation_date == days(-900)
    assert record.confidence_label == "Low"


def test_partial_failure_does_not_mark_hosts_not_seen(db):
    clock = Clock()
    sources = {"a": FakeSource("a", ["x.example.com", "y.example.com"])}
    make_tracker(db, sources, clock).scan("example.com", ["a"])
    clock.advance(days=1)
    sources = {"a": FakeSource("a", ["x.example.com"]), "b": FakeSource("b", error=SourceError("down"))}
    summary = make_tracker(db, sources, clock).scan("example.com", ["a", "b"])
    assert summary.status == "completed_with_warnings"
    statuses = {r.name: r.status for r in make_tracker(db, sources, clock).load_records("example.com")[0]}
    assert statuses == {"x.example.com": "active", "y.example.com": "active"}


def test_skipped_source_does_not_block_not_seen(db):
    clock = Clock()
    make_tracker(db, {"a": FakeSource("a", ["x.example.com", "y.example.com"])}, clock).scan("example.com", ["a"])
    clock.advance(days=1)
    sources = {"a": FakeSource("a", ["x.example.com"]), "k": FakeSource("k", error=SourceUnavailableError("no key"))}
    summary = make_tracker(db, sources, clock).scan("example.com", ["a", "k"])
    assert summary.status == "completed"
    statuses = {r.name: r.status for r in make_tracker(db, sources, clock).load_records("example.com")[0]}
    assert statuses["y.example.com"] == "not_seen"


def test_failed_scan_on_unknown_domain_persists_nothing(db):
    sources = {"a": FakeSource("a", error=SourceError("down"))}
    summary = make_tracker(db, sources, Clock()).scan("example.com", ["a"])
    assert summary.status == "failed" and not summary.persisted
    assert db.list_domains() == []


def test_failed_scan_on_known_domain_keeps_data_and_is_not_latest(db):
    clock = Clock()
    make_tracker(db, {"a": FakeSource("a", ["x.example.com"])}, clock).scan("example.com", ["a"])
    clock.advance(days=1)
    summary = make_tracker(db, {"a": FakeSource("a", error=SourceError("down"))}, clock).scan("example.com", ["a"])
    assert summary.status == "failed" and summary.persisted
    records, latest, baseline = make_tracker(db, {}, clock).load_records("example.com")
    assert records[0].status == "active" and records[0].is_new  # still the first successful scan
    assert latest.scan_id == 1 and baseline


def test_domains_are_isolated(db):
    clock = Clock()
    tracker = make_tracker(db, {"a": FakeSource("a", ["w.example.com", "w.example.org"])}, clock)
    tracker.scan("example.com", ["a"])
    tracker.scan("example.org", ["a"])
    assert [r.name for r in tracker.load_records("example.com")[0]] == ["w.example.com"]
    assert [r.name for r in tracker.load_records("example.org")[0]] == ["w.example.org"]


def test_unknown_domain(db):
    with pytest.raises(DomainNotFoundError):
        make_tracker(db, {}, Clock()).load_records("nothing.com")


def test_statistics(db):
    clock = Clock()
    sources = {
        "a": FakeSource("a", ["x.example.com", "y.example.com"]),
        "crtsh": FakeSource("crtsh", ["x.example.com"], [evidence("x.example.com", days(-20))]),
    }
    tracker = make_tracker(db, sources, clock)
    tracker.scan("example.com", ["a", "crtsh"])
    clock.advance(days=2)
    tracker.scan("example.com", ["a"])
    stats = tracker.statistics("example.com")
    assert (stats.total, stats.active, stats.not_seen, stats.new_in_latest) == (2, 2, 0, 0)
    assert (stats.with_evidence, stats.unknown_creation, stats.scan_count) == (1, 1, 2)
    assert stats.discovery_by_source == {"a": 2, "crtsh": 1}
    assert stats.earliest_creation.hostname == "x.example.com"
    assert [s.new_found for s in stats.scans] == [0, 2]
