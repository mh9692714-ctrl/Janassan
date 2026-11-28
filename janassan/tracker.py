"""Scan orchestration and historical tracking."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import datetime

from janassan.database import Database
from janassan.enumerator import Enumerator, OutcomeCallback, StartCallback
from janassan.exceptions import DomainNotFoundError
from janassan.historical import earliest_evidence
from janassan.models import (
    OUTCOME_FAILED,
    OUTCOME_OK,
    SCAN_COMPLETED,
    SCAN_FAILED,
    SCAN_WARNINGS,
    STATUS_ACTIVE,
    STATUS_NOT_SEEN,
    DomainStats,
    EvidenceRecord,
    ScanInfo,
    ScanSummary,
    SubdomainRecord,
)
from janassan.timeutil import from_iso, utcnow

LOGGER = logging.getLogger(__name__)
HISTORY_LIMIT = 10


def _scan_info(row) -> ScanInfo:  # noqa: ANN001 - sqlite3.Row
    return ScanInfo(
        scan_id=int(row["id"]),
        started_at=from_iso(row["started_at"]),
        finished_at=from_iso(row["finished_at"]),
        status=row["status"],
        total_found=int(row["total_found"]),
        new_found=int(row["new_found"]),
    )


class Tracker:
    """Runs scans, stores observations and assembles records from the database."""

    def __init__(
        self,
        database: Database,
        enumerator: Enumerator,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.database = database
        self.enumerator = enumerator
        self._clock = clock

    def scan(
        self,
        domain: str,
        source_names: list[str],
        on_start: StartCallback | None = None,
        on_finish: OutcomeCallback | None = None,
    ) -> ScanSummary:
        """Enumerate ``domain`` passively and record the results.

        The network phase runs first; all database writes then happen in one
        transaction. A scan in which every source failed or was skipped is not
        stored for an unknown domain, and is stored as ``failed`` (changing no
        subdomain) for a known one.
        """
        started = self._clock()
        outcomes = self.enumerator.run(domain, source_names, on_start, on_finish)
        finished = self._clock()

        succeeded = [o for o in outcomes if o.status == OUTCOME_OK]
        failed = [o for o in outcomes if o.status == OUTCOME_FAILED]
        if not succeeded:
            status = SCAN_FAILED
        elif failed:
            status = SCAN_WARNINGS
        else:
            status = SCAN_COMPLETED

        observations: dict[str, set[str]] = {}
        for outcome in succeeded:
            for hostname in outcome.hostnames:
                observations.setdefault(hostname, set()).add(outcome.source)

        new_count = 0
        persisted = False
        baseline = False
        with self.database.transaction():
            known = self.database.get_domain(domain) is not None
            if status != SCAN_FAILED or known:
                persisted = True
                domain_id = self.database.get_or_create_domain(domain, started)
                scan_id = self.database.create_scan(domain_id, started, finished, status)
                if status != SCAN_FAILED:
                    for name in sorted(observations):
                        if self.database.record_observation(
                            domain_id, scan_id, name, sorted(observations[name]), finished
                        ):
                            new_count += 1
                    self._store_evidence(domain_id, succeeded)
                    if not failed:
                        marked = self.database.mark_not_seen(domain_id, scan_id)
                        LOGGER.debug("Marked %d subdomains as not seen", marked)
                    baseline = self.database.successful_scan_count(domain_id) == 1
                summary = {
                    o.source: {"status": o.status, "hostnames": len(o.hostnames), "message": o.message}
                    for o in outcomes
                }
                self.database.finalize_scan(
                    scan_id, len(observations) if status != SCAN_FAILED else 0, new_count,
                    json.dumps(summary, sort_keys=True),
                )

        return ScanSummary(
            domain=domain,
            status=status,
            outcomes=outcomes,
            total_found=len(observations),
            new_found=new_count,
            baseline=baseline,
            started_at=started,
            finished_at=finished,
            persisted=persisted,
        )

    def _store_evidence(self, domain_id: int, outcomes: list) -> None:  # noqa: ANN001
        stored = 0
        for outcome in outcomes:
            for record in outcome.evidence:
                subdomain_id = self.database.find_subdomain_id(domain_id, record.hostname)
                if subdomain_id is None:
                    LOGGER.debug("Evidence for unrecorded host %s ignored", record.hostname)
                    continue
                if self.database.add_evidence(
                    subdomain_id,
                    record.evidence_date,
                    record.source,
                    record.evidence_type,
                    record.confidence,
                    record.retrieved_at,
                ):
                    stored += 1
        LOGGER.debug("Stored %d new evidence records", stored)

    def load_records(self, domain: str) -> tuple[list[SubdomainRecord], ScanInfo | None, bool]:
        """Load all stored subdomains for ``domain``.

        Returns:
            ``(records, latest_scan, baseline)`` where ``baseline`` is True when the
            latest scan is the only successful scan (so every record is "new").

        Raises:
            DomainNotFoundError: if the domain was never stored.
        """
        domain_row = self.database.get_domain(domain)
        if domain_row is None:
            raise DomainNotFoundError(
                f"No stored data for {domain}. Run: janassan scan {domain}"
            )
        domain_id = int(domain_row["id"])
        latest_row = self.database.latest_scan(domain_id)
        latest = _scan_info(latest_row) if latest_row else None

        sources: dict[int, list[str]] = {}
        for row in self.database.fetch_sources(domain_id):
            sources.setdefault(int(row["subdomain_id"]), []).append(row["source"])
        evidence: dict[int, list[EvidenceRecord]] = {}
        for row in self.database.fetch_evidence(domain_id):
            evidence.setdefault(int(row["subdomain_id"]), []).append(
                EvidenceRecord(
                    hostname=row["name"],
                    evidence_date=from_iso(row["evidence_date"]),
                    source=row["source"],
                    evidence_type=row["evidence_type"],
                    confidence=row["confidence"],
                    retrieved_at=from_iso(row["retrieved_at"]),
                )
            )

        records = []
        for row in self.database.fetch_subdomains(domain_id):
            sub_id = int(row["id"])
            sub_evidence = evidence.get(sub_id, [])
            records.append(
                SubdomainRecord(
                    root_domain=domain,
                    name=row["name"],
                    first_seen=from_iso(row["first_seen"]),
                    last_seen=from_iso(row["last_seen"]),
                    status=row["status"],
                    is_new=latest is not None and int(row["first_scan_id"]) == latest.scan_id,
                    discovery_sources=sources.get(sub_id, []),
                    evidence=sub_evidence,
                    creation=earliest_evidence(sub_evidence),
                )
            )
        baseline = latest is not None and self.database.successful_scan_count(domain_id) == 1
        return records, latest, baseline

    def statistics(self, domain: str) -> DomainStats:
        """Compute statistics and recent scan history for ``domain``."""
        records, latest, _ = self.load_records(domain)
        domain_row = self.database.get_domain(domain)
        if domain_row is None:
            raise DomainNotFoundError(f"No stored data for {domain}.")
        domain_id = int(domain_row["id"])
        by_source: dict[str, int] = {}
        for record in records:
            for source in record.discovery_sources:
                by_source[source] = by_source.get(source, 0) + 1
        with_evidence = sum(1 for r in records if r.creation is not None)
        return DomainStats(
            domain=domain,
            date_added=from_iso(domain_row["date_added"]),
            total=len(records),
            active=sum(1 for r in records if r.status == STATUS_ACTIVE),
            not_seen=sum(1 for r in records if r.status == STATUS_NOT_SEEN),
            new_in_latest=sum(1 for r in records if r.is_new),
            with_evidence=with_evidence,
            unknown_creation=len(records) - with_evidence,
            discovery_by_source=dict(sorted(by_source.items())),
            earliest_creation=earliest_evidence(r.creation for r in records if r.creation),
            scans=[_scan_info(row) for row in self.database.recent_scans(domain_id, HISTORY_LIMIT)],
            scan_count=self.database.successful_scan_count(domain_id),
        )
