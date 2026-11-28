import csv
import io
import json

import pytest

from janassan import exporter
from janassan.exceptions import ExportError

from conftest import T0, days, evidence, make_record


@pytest.fixture
def records():
    return [
        make_record("www.example.com", first=T0, last=days(3), creation=evidence("www.example.com", days(-40))),
        make_record("bare.example.com", first=days(1), last=days(1), sources=("subfinder", "hackertarget")),
    ]


def test_csv_content(records):
    rows = list(csv.DictReader(io.StringIO(exporter.render_csv(records))))
    assert list(rows[0]) == list(exporter.CSV_COLUMNS)
    www, bare = rows
    assert www["root_domain"] == "example.com" and www["subdomain"] == "www.example.com"
    assert www["creation_date"] == "2025-11-22T12:00:00Z"
    assert www["discovery_date"] == "2026-01-01T12:00:00Z" and www["last_seen"] == "2026-01-04T12:00:00Z"
    assert www["evidence_source"] == "crtsh" and www["confidence"] == "Medium"
    assert bare["creation_date"] == "Unknown" and bare["confidence"] == "Unknown"
    assert bare["evidence_source"] == "Unknown"
    assert bare["discovery_sources"] == "subfinder;hackertarget"


def test_json_content_and_metadata(records):
    data = json.loads(exporter.render_json(records, "example.com", T0))
    meta = data["metadata"]
    assert meta["tool"] == "Janassan" and meta["root_domain"] == "example.com"
    assert meta["record_count"] == 2 and meta["exported_at"] == "2026-01-01T12:00:00Z"
    assert any("not a confirmed DNS creation date" in note for note in meta["notes"])
    www, bare = data["subdomains"]
    assert www["creation_date"] == "2025-11-22T12:00:00Z" and www["confidence"] == "Medium"
    assert www["evidence"][0]["source"] == "crtsh" and www["evidence"][0]["retrieved_at"]
    assert bare["creation_date"] is None and bare["confidence"] is None and bare["evidence"] == []


def test_write_export_creates_file_atomically(tmp_path, records):
    path = exporter.write_export(records, "example.com", "json", tmp_path / "out" / "x.json", T0)
    assert json.loads(path.read_text())["metadata"]["record_count"] == 2
    assert [p.name for p in path.parent.iterdir()] == ["x.json"]  # no temp file left behind


def test_unsupported_format_and_unwritable_path(tmp_path, records):
    with pytest.raises(ExportError):
        exporter.render(records, "example.com", "xml")
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(ExportError):
        exporter.write_export(records, "example.com", "csv", blocker / "sub" / "x.csv")


def test_default_filename():
    assert exporter.default_filename("example.com", "csv", T0) == "example.com_20260101T120000Z.csv"
