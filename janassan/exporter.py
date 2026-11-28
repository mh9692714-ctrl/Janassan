"""CSV and JSON export."""

from __future__ import annotations

import csv
import io
import json
import os
import tempfile
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from janassan import APP_NAME, __version__
from janassan.exceptions import ExportError
from janassan.models import SubdomainRecord
from janassan.timeutil import UNKNOWN, to_iso, utcnow

FORMATS = ("csv", "json")

CSV_COLUMNS = (
    "root_domain",
    "subdomain",
    "creation_date",
    "discovery_date",
    "last_seen",
    "evidence_source",
    "confidence",
    "evidence_type",
    "status",
    "discovery_sources",
)

NOTES = (
    "All timestamps are UTC (ISO 8601).",
    "creation_date is the earliest dated evidence found in third-party data. "
    "It is not a confirmed DNS creation date.",
    "discovery_date is when Janassan first recorded the subdomain; last_seen is when it last found it.",
    "Missing information is exported as 'Unknown' in CSV and null in JSON.",
)


def _iso_or(value: datetime | None, missing: str | None) -> str | None:
    return to_iso(value) if value else missing


def _csv_row(record: SubdomainRecord) -> list[str]:
    creation = record.creation
    return [
        record.root_domain,
        record.name,
        _iso_or(record.creation_date, UNKNOWN) or UNKNOWN,
        to_iso(record.first_seen),
        to_iso(record.last_seen),
        creation.source if creation else UNKNOWN,
        record.confidence_label,
        creation.evidence_type if creation else UNKNOWN,
        record.status,
        ";".join(record.discovery_sources),
    ]


def render_csv(records: Sequence[SubdomainRecord]) -> str:
    """Render records as CSV text with a header row."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for record in records:
        writer.writerow(_csv_row(record))
    return buffer.getvalue()


def _json_record(record: SubdomainRecord) -> dict[str, object]:
    creation = record.creation
    return {
        "root_domain": record.root_domain,
        "subdomain": record.name,
        "creation_date": _iso_or(record.creation_date, None),
        "discovery_date": to_iso(record.first_seen),
        "last_seen": to_iso(record.last_seen),
        "evidence_source": creation.source if creation else None,
        "confidence": creation.confidence if creation else None,
        "evidence_type": creation.evidence_type if creation else None,
        "status": record.status,
        "discovery_sources": list(record.discovery_sources),
        "evidence": [
            {
                "date": to_iso(item.evidence_date),
                "source": item.source,
                "evidence_type": item.evidence_type,
                "confidence": item.confidence,
                "retrieved_at": to_iso(item.retrieved_at),
            }
            for item in sorted(record.evidence, key=lambda e: (e.evidence_date, e.source, e.evidence_type))
        ],
    }


def render_json(
    records: Sequence[SubdomainRecord],
    root_domain: str,
    exported_at: datetime | None = None,
) -> str:
    """Render records as JSON text including export metadata."""
    document = {
        "metadata": {
            "tool": APP_NAME,
            "version": __version__,
            "exported_at": to_iso(exported_at or utcnow()),
            "root_domain": root_domain,
            "record_count": len(records),
            "notes": list(NOTES),
        },
        "subdomains": [_json_record(record) for record in records],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def render(
    records: Sequence[SubdomainRecord],
    root_domain: str,
    fmt: str,
    exported_at: datetime | None = None,
) -> str:
    """Render in the requested format.

    Raises:
        ExportError: for an unsupported format.
    """
    if fmt == "csv":
        return render_csv(records)
    if fmt == "json":
        return render_json(records, root_domain, exported_at)
    raise ExportError(f"Unsupported export format '{fmt}'. Choose from: {', '.join(FORMATS)}.")


def default_filename(root_domain: str, fmt: str, moment: datetime | None = None) -> str:
    """File name like ``example.com_20261127T111400Z.csv``."""
    stamp = (moment or utcnow()).strftime("%Y%m%dT%H%M%SZ")
    return f"{root_domain}_{stamp}.{fmt}"


def write_export(
    records: Sequence[SubdomainRecord],
    root_domain: str,
    fmt: str,
    path: Path,
    exported_at: datetime | None = None,
) -> Path:
    """Write an export file atomically and return its path.

    Raises:
        ExportError: if the format is unsupported or the file cannot be written.
    """
    text = render(records, root_domain, fmt, exported_at)
    temp_name: str | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="", dir=path.parent, delete=False, suffix=".tmp"
        ) as handle:
            temp_name = handle.name
            handle.write(text)
        os.replace(temp_name, path)
    except OSError as exc:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)
        raise ExportError(f"Cannot write {path}: {exc}") from exc
    return path
