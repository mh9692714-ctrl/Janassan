"""Plain data containers passed between modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

HIGH = "High"
MEDIUM = "Medium"
LOW = "Low"
CONFIDENCE_RANK = {HIGH: 3, MEDIUM: 2, LOW: 1}

STATUS_ACTIVE = "active"
STATUS_NOT_SEEN = "not_seen"

SCAN_COMPLETED = "completed"
SCAN_WARNINGS = "completed_with_warnings"
SCAN_FAILED = "failed"

OUTCOME_OK = "ok"
OUTCOME_FAILED = "failed"
OUTCOME_UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class EvidenceRecord:
    """One dated observation suggesting that a hostname existed at ``evidence_date``."""

    hostname: str
    evidence_date: datetime
    source: str
    evidence_type: str
    confidence: str
    retrieved_at: datetime


@dataclass
class SourceResult:
    """What a source returns for one domain."""

    source: str
    hostnames: set[str] = field(default_factory=set)
    evidence: list[EvidenceRecord] = field(default_factory=list)


@dataclass
class SourceOutcome:
    """Result of running one source, including failures."""

    source: str
    status: str
    hostnames: set[str] = field(default_factory=set)
    evidence: list[EvidenceRecord] = field(default_factory=list)
    message: str = ""
    duration: float = 0.0


@dataclass
class SubdomainRecord:
    """A stored subdomain with everything needed for display and export."""

    root_domain: str
    name: str
    first_seen: datetime
    last_seen: datetime
    status: str
    is_new: bool
    discovery_sources: list[str] = field(default_factory=list)
    evidence: list[EvidenceRecord] = field(default_factory=list)
    creation: EvidenceRecord | None = None

    @property
    def creation_date(self) -> datetime | None:
        """Earliest supported observation, or None when no evidence exists."""
        return self.creation.evidence_date if self.creation else None

    @property
    def source_label(self) -> str:
        """Evidence source behind the creation date, else the discovery sources."""
        if self.creation:
            return self.creation.source
        return ", ".join(self.discovery_sources) if self.discovery_sources else "Unknown"

    @property
    def confidence_label(self) -> str:
        """Confidence of the creation-related evidence, or ``Unknown``."""
        return self.creation.confidence if self.creation else "Unknown"


@dataclass
class ScanInfo:
    """A stored scan row."""

    scan_id: int
    started_at: datetime
    finished_at: datetime
    status: str
    total_found: int
    new_found: int


@dataclass
class ScanSummary:
    """Outcome of :meth:`Tracker.scan`."""

    domain: str
    status: str
    outcomes: list[SourceOutcome]
    total_found: int
    new_found: int
    baseline: bool
    started_at: datetime
    finished_at: datetime
    persisted: bool


@dataclass
class DomainStats:
    """Statistics for one monitored domain."""

    domain: str
    date_added: datetime
    total: int
    active: int
    not_seen: int
    new_in_latest: int
    with_evidence: int
    unknown_creation: int
    discovery_by_source: dict[str, int]
    earliest_creation: EvidenceRecord | None
    scans: list[ScanInfo]
    scan_count: int
