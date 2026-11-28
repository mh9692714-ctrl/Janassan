import io
import re

from rich.console import Console

from janassan.display import Display
from janassan.models import SourceOutcome

from conftest import T0, days, evidence, make_record


def make_display(width=160):
    buffer = io.StringIO()
    console = Console(file=buffer, width=width, color_system=None, highlight=False)
    return Display(console=console), buffer


def sample():
    return [
        make_record("www.example.com", first=days(2), last=days(5), is_new=True,
                    creation=evidence("www.example.com", days(-40))),
        make_record("[red]markup.example.com", first=T0),
        make_record("gone.example.com", first=T0, status="not_seen"),
    ]


def test_table_has_required_columns_and_unknown_placeholders():
    display, out = make_display()
    display.results_table(sample())
    text = out.getvalue()
    for column in ("Subdomain", "Creation Date", "Discovery Date", "Last Seen", "Source", "Confidence"):
        assert column in text
    assert "+ www.example.com" in text
    assert "2025-11-22 12:00" in text and "2026-01-03 12:00" in text
    assert text.count("Unknown") == 4  # two rows lack creation date and confidence
    assert "[red]markup.example.com" in text  # untrusted text is never parsed as markup
    assert "Rows 1-3 of 3" in text


def test_columns_align_on_every_row():
    display, out = make_display()
    display.results_table(sample())
    lines = out.getvalue().splitlines()
    header = next(ln for ln in lines if "Subdomain" in ln)
    rows = [ln for ln in lines if "example.com" in ln]
    assert len(rows) == 3
    # every row has its Discovery Date and Last Seen cell starting under the header cell
    for column in ("Discovery Date", "Last Seen"):
        start = header.index(column)
        for row in rows:
            assert re.match(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}", row[start:]), (column, row)


def test_pagination():
    display, out = make_display()
    records = [make_record(f"h{i:02d}.example.com") for i in range(7)]
    display.results_table(records, page_size=3)
    text = out.getvalue()
    assert "page 1/3" in text and "page 3/3" in text and "h06.example.com" in text

    display, out = make_display()
    display.results_table(records, page_size=3, page=2)
    text = out.getvalue()
    assert "h03" in text and "h05" in text and "h00" not in text and "h06" not in text

    display, out = make_display()
    display.results_table(records, page_size=3, page=9)
    assert "does not exist" in out.getvalue()


def test_empty_results_message():
    display, out = make_display()
    display.results_table([])
    assert "No subdomains match" in out.getvalue()


def test_summary_block_matches_spec_fields():
    display, out = make_display()
    display.summary("example.com", "completed", 125, 12, False, not_seen=2, scanned_at="2026-01-01 12:00")
    text = out.getvalue()
    assert "Target: example.com" in text
    assert "Scan Status: Completed" in text
    assert "Total Subdomains: 125" in text
    assert "New Subdomains: 12" in text
    assert "Not Seen In Latest Scan: 2" in text


def test_summary_marks_initial_scan():
    display, out = make_display()
    display.summary("example.com", "completed", 5, 5, True)
    assert "New Subdomains: 5 (initial scan)" in out.getvalue()


def test_source_outcome_lines():
    display, out = make_display()
    display.source_outcome(SourceOutcome("crtsh", "ok", {"a.example.com"}, [], duration=1.2))
    display.source_outcome(SourceOutcome("otx", "failed", message="HTTP 503"))
    display.source_outcome(SourceOutcome("subfinder", "unavailable", message="not installed"))
    text = out.getvalue()
    assert "[ ok ] crtsh" in text and "[fail] otx" in text and "[skip] subfinder" in text
    assert "HTTP 503" in text and "not installed" in text
