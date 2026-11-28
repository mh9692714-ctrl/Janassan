"""Sorting and filtering of subdomain records.

Missing dates are never treated as timestamps: records without a date always
come after every record that has one, whichever direction is requested.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime

from janassan.models import SubdomainRecord

SORT_DISCOVERY = "discovery"
SORT_CREATION = "creation"
SORT_LAST_SEEN = "last-seen"
SORT_ALPHA = "alpha"
SORT_KEYS = (SORT_DISCOVERY, SORT_CREATION, SORT_LAST_SEEN, SORT_ALPHA)

ORDER_ASC = "asc"
ORDER_DESC = "desc"
ORDERS = (ORDER_ASC, ORDER_DESC)

FILTER_ALL = "all"
FILTER_NEW = "new"
FILTER_KNOWN = "known"
FILTER_EVIDENCE = "evidence"
FILTER_UNKNOWN = "unknown"
FILTER_MODES = (FILTER_ALL, FILTER_NEW, FILTER_KNOWN, FILTER_EVIDENCE, FILTER_UNKNOWN)

_DATE_GETTERS: dict[str, Callable[[SubdomainRecord], datetime | None]] = {
    SORT_DISCOVERY: lambda rec: rec.first_seen,
    SORT_CREATION: lambda rec: rec.creation_date,
    SORT_LAST_SEEN: lambda rec: rec.last_seen,
}


def default_order(sort_key: str) -> str:
    """Newest first for dates, A to Z for names."""
    return ORDER_ASC if sort_key == SORT_ALPHA else ORDER_DESC


def sort_records(
    records: Iterable[SubdomainRecord],
    sort_key: str = SORT_DISCOVERY,
    order: str | None = None,
) -> list[SubdomainRecord]:
    """Return records sorted by ``sort_key``.

    Ties (and all records lacking a date) are ordered alphabetically by name.

    Raises:
        ValueError: for an unknown sort key or order.
    """
    if sort_key not in SORT_KEYS:
        raise ValueError(f"Unknown sort key '{sort_key}'. Choose from: {', '.join(SORT_KEYS)}.")
    order = order or default_order(sort_key)
    if order not in ORDERS:
        raise ValueError(f"Unknown order '{order}'. Choose from: {', '.join(ORDERS)}.")
    descending = order == ORDER_DESC
    by_name = sorted(records, key=lambda rec: rec.name)
    if sort_key == SORT_ALPHA:
        return list(reversed(by_name)) if descending else by_name

    getter = _DATE_GETTERS[sort_key]
    dated = [rec for rec in by_name if getter(rec) is not None]
    undated = [rec for rec in by_name if getter(rec) is None]
    # sorted() is stable and keeps name order for equal dates, also with reverse=True.
    dated.sort(key=lambda rec: getter(rec), reverse=descending)  # type: ignore[arg-type,return-value]
    return dated + undated


@dataclass(frozen=True)
class FilterSpec:
    """Record filters. All set filters must match."""

    mode: str = FILTER_ALL
    source: str | None = None
    search: str | None = None


def filter_records(records: Iterable[SubdomainRecord], spec: FilterSpec) -> list[SubdomainRecord]:
    """Apply ``spec`` to ``records``.

    Raises:
        ValueError: for an unknown filter mode.
    """
    if spec.mode not in FILTER_MODES:
        raise ValueError(f"Unknown filter '{spec.mode}'. Choose from: {', '.join(FILTER_MODES)}.")
    source = spec.source.lower() if spec.source else None
    search = spec.search.lower() if spec.search else None

    def keep(rec: SubdomainRecord) -> bool:
        if spec.mode == FILTER_NEW and not rec.is_new:
            return False
        if spec.mode == FILTER_KNOWN and rec.is_new:
            return False
        if spec.mode == FILTER_EVIDENCE and rec.creation is None:
            return False
        if spec.mode == FILTER_UNKNOWN and rec.creation is not None:
            return False
        if source and source not in {s.lower() for s in rec.discovery_sources} | {
            e.source.lower() for e in rec.evidence
        }:
            return False
        return not (search and search not in rec.name)

    return [rec for rec in records if keep(rec)]
