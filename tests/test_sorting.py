import pytest

from janassan.sorting import (
    FilterSpec,
    filter_records,
    sort_records,
)

from conftest import days, evidence, make_record


@pytest.fixture
def records():
    return [
        make_record("old.example.com", first=days(1), last=days(30), creation=evidence("old.example.com", days(-400))),
        make_record("mid.example.com", first=days(5), last=days(10), creation=evidence("mid.example.com", days(-10))),
        make_record("none-b.example.com", first=days(3), last=days(20)),
        make_record("none-a.example.com", first=days(9), last=days(2)),
        make_record("new.example.com", first=days(9), last=days(9), is_new=True,
                    creation=evidence("new.example.com", days(8), source="otx", etype="passive_dns_first_seen", confidence="Low"),
                    sources=("otx",)),
    ]


def names(recs):
    return [r.name.split(".")[0] for r in recs]


def test_default_is_discovery_newest_first_with_name_tiebreak(records):
    assert names(sort_records(records)) == ["new", "none-a", "mid", "none-b", "old"]


def test_discovery_oldest_first(records):
    assert names(sort_records(records, "discovery", "asc")) == ["old", "none-b", "mid", "new", "none-a"]


def test_creation_newest_first_puts_missing_last(records):
    assert names(sort_records(records, "creation", "desc")) == ["new", "mid", "old", "none-a", "none-b"]


def test_creation_oldest_first_still_puts_missing_last(records):
    assert names(sort_records(records, "creation", "asc")) == ["old", "mid", "new", "none-a", "none-b"]


def test_last_seen_newest_first(records):
    assert names(sort_records(records, "last-seen")) == ["old", "none-b", "mid", "new", "none-a"]


def test_alphabetical(records):
    assert names(sort_records(records, "alpha")) == ["mid", "new", "none-a", "none-b", "old"]
    assert names(sort_records(records, "alpha", "desc")) == ["old", "none-b", "none-a", "new", "mid"]


def test_missing_dates_are_not_treated_as_epoch():
    only_missing = [make_record("b.example.com"), make_record("a.example.com")]
    assert [r.name for r in sort_records(only_missing, "creation", "asc")] == ["a.example.com", "b.example.com"]


def test_invalid_arguments(records):
    with pytest.raises(ValueError):
        sort_records(records, "bogus")
    with pytest.raises(ValueError):
        sort_records(records, "creation", "sideways")
    with pytest.raises(ValueError):
        filter_records(records, FilterSpec(mode="bogus"))


def test_filters(records):
    assert names(filter_records(records, FilterSpec("new"))) == ["new"]
    assert sorted(names(filter_records(records, FilterSpec("known")))) == ["mid", "none-a", "none-b", "old"]
    assert sorted(names(filter_records(records, FilterSpec("evidence")))) == ["mid", "new", "old"]
    assert sorted(names(filter_records(records, FilterSpec("unknown")))) == ["none-a", "none-b"]


def test_source_filter_matches_discovery_or_evidence_source(records):
    assert names(filter_records(records, FilterSpec(source="OTX"))) == ["new"]
    assert len(filter_records(records, FilterSpec(source="crtsh"))) == 2
    assert len(filter_records(records, FilterSpec(source="subfinder"))) == 4


def test_filters_combine_and_search(records):
    assert names(filter_records(records, FilterSpec("evidence", search="MI".lower()))) == ["mid"]
    assert filter_records(records, FilterSpec("new", source="subfinder")) == []
