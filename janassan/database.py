"""SQLite persistence layer.

All SQL is parameterised. Writers must run inside :meth:`Database.transaction`.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from janassan.exceptions import DatabaseError
from janassan.models import (
    SCAN_COMPLETED,
    SCAN_FAILED,
    SCAN_WARNINGS,
    STATUS_ACTIVE,
    STATUS_NOT_SEEN,
)
from janassan.timeutil import to_iso

LOGGER = logging.getLogger(__name__)
SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS domains (
    id          INTEGER PRIMARY KEY,
    root_domain TEXT NOT NULL UNIQUE,
    date_added  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id              INTEGER PRIMARY KEY,
    domain_id       INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    started_at      TEXT NOT NULL,
    finished_at     TEXT NOT NULL,
    status          TEXT NOT NULL
                    CHECK (status IN ('completed', 'completed_with_warnings', 'failed')),
    total_found     INTEGER NOT NULL DEFAULT 0,
    new_found       INTEGER NOT NULL DEFAULT 0,
    sources_summary TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(domain_id, id);

CREATE TABLE IF NOT EXISTS subdomains (
    id            INTEGER PRIMARY KEY,
    domain_id     INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'not_seen')),
    first_scan_id INTEGER NOT NULL REFERENCES scans(id),
    last_scan_id  INTEGER NOT NULL REFERENCES scans(id),
    UNIQUE (domain_id, name),
    CHECK (last_seen >= first_seen)
);
CREATE INDEX IF NOT EXISTS idx_subdomains_domain ON subdomains(domain_id);
CREATE INDEX IF NOT EXISTS idx_subdomains_first_scan ON subdomains(domain_id, first_scan_id);

CREATE TABLE IF NOT EXISTS discovery_sources (
    subdomain_id INTEGER NOT NULL REFERENCES subdomains(id) ON DELETE CASCADE,
    source       TEXT NOT NULL,
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    PRIMARY KEY (subdomain_id, source)
);

CREATE TABLE IF NOT EXISTS historical_evidence (
    id            INTEGER PRIMARY KEY,
    subdomain_id  INTEGER NOT NULL REFERENCES subdomains(id) ON DELETE CASCADE,
    evidence_date TEXT NOT NULL,
    source        TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    confidence    TEXT NOT NULL CHECK (confidence IN ('High', 'Medium', 'Low')),
    retrieved_at  TEXT NOT NULL,
    UNIQUE (subdomain_id, source, evidence_type, evidence_date)
);
CREATE INDEX IF NOT EXISTS idx_evidence_subdomain ON historical_evidence(subdomain_id);
"""


class Database:
    """Thin wrapper around a SQLite connection with explicit transactions."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        try:
            self._conn = sqlite3.connect(str(self.path), isolation_level=None)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
            if str(self.path) != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._initialise_schema()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Cannot open database {self.path}: {exc}") from exc

    def _initialise_schema(self) -> None:
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise DatabaseError(
                f"Database schema version {version} is newer than this Janassan "
                f"({SCHEMA_VERSION}). Upgrade Janassan."
            )
        self._conn.executescript(SCHEMA)
        self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def close(self) -> None:
        """Close the connection."""
        self._conn.close()

    def __enter__(self) -> Database:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Run a block atomically; roll back on any exception."""
        try:
            self._conn.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as exc:
            raise DatabaseError(f"Cannot start transaction: {exc}") from exc
        try:
            yield
        except sqlite3.Error as exc:
            self._conn.rollback()
            raise DatabaseError(f"Database error, changes rolled back: {exc}") from exc
        except BaseException:
            self._conn.rollback()
            raise
        else:
            try:
                self._conn.commit()
            except sqlite3.Error as exc:
                self._conn.rollback()
                raise DatabaseError(f"Commit failed: {exc}") from exc

    def _query(self, sql: str, params: Iterable[object] = ()) -> list[sqlite3.Row]:
        try:
            return self._conn.execute(sql, tuple(params)).fetchall()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Query failed: {exc}") from exc

    def _execute(self, sql: str, params: Iterable[object] = ()) -> sqlite3.Cursor:
        try:
            return self._conn.execute(sql, tuple(params))
        except sqlite3.Error as exc:
            raise DatabaseError(f"Statement failed: {exc}") from exc

    # ------------------------------------------------------------------ domains

    def get_domain(self, root_domain: str) -> sqlite3.Row | None:
        """Return the domain row, or None."""
        rows = self._query("SELECT * FROM domains WHERE root_domain = ?", (root_domain,))
        return rows[0] if rows else None

    def get_or_create_domain(self, root_domain: str, now: datetime) -> int:
        """Return the domain id, inserting the domain if needed."""
        self._execute(
            "INSERT INTO domains (root_domain, date_added) VALUES (?, ?) "
            "ON CONFLICT(root_domain) DO NOTHING",
            (root_domain, to_iso(now)),
        )
        row = self.get_domain(root_domain)
        if row is None:
            raise DatabaseError(f"Could not create domain {root_domain}")
        return int(row["id"])

    def list_domains(self) -> list[sqlite3.Row]:
        """All monitored domains with subdomain counts and last successful scan."""
        return self._query(
            """
            SELECT d.id, d.root_domain, d.date_added,
                   (SELECT COUNT(*) FROM subdomains s WHERE s.domain_id = d.id) AS total,
                   (SELECT COUNT(*) FROM subdomains s
                     WHERE s.domain_id = d.id AND s.status = 'active') AS active,
                   (SELECT MAX(finished_at) FROM scans c
                     WHERE c.domain_id = d.id AND c.status != 'failed') AS last_scan
            FROM domains d ORDER BY d.root_domain
            """
        )

    # -------------------------------------------------------------------- scans

    def create_scan(self, domain_id: int, started: datetime, finished: datetime, status: str) -> int:
        """Insert a scan row; counts are filled in by :meth:`finalize_scan`."""
        if status not in (SCAN_COMPLETED, SCAN_WARNINGS, SCAN_FAILED):
            raise DatabaseError(f"Invalid scan status: {status}")
        cursor = self._execute(
            "INSERT INTO scans (domain_id, started_at, finished_at, status) VALUES (?, ?, ?, ?)",
            (domain_id, to_iso(started), to_iso(finished), status),
        )
        return int(cursor.lastrowid or 0)

    def finalize_scan(self, scan_id: int, total_found: int, new_found: int, summary_json: str) -> None:
        """Store final counts and the per-source summary for a scan."""
        self._execute(
            "UPDATE scans SET total_found = ?, new_found = ?, sources_summary = ? WHERE id = ?",
            (total_found, new_found, summary_json, scan_id),
        )

    def successful_scan_count(self, domain_id: int) -> int:
        """Number of scans that were not failures."""
        rows = self._query(
            "SELECT COUNT(*) AS n FROM scans WHERE domain_id = ? AND status != 'failed'",
            (domain_id,),
        )
        return int(rows[0]["n"])

    def latest_scan(self, domain_id: int) -> sqlite3.Row | None:
        """Most recent scan that was not a failure."""
        rows = self._query(
            "SELECT * FROM scans WHERE domain_id = ? AND status != 'failed' ORDER BY id DESC LIMIT 1",
            (domain_id,),
        )
        return rows[0] if rows else None

    def recent_scans(self, domain_id: int, limit: int) -> list[sqlite3.Row]:
        """Most recent scans (including failures), newest first."""
        return self._query(
            "SELECT * FROM scans WHERE domain_id = ? ORDER BY id DESC LIMIT ?",
            (domain_id, limit),
        )

    # -------------------------------------------------------------- subdomains

    def record_observation(
        self,
        domain_id: int,
        scan_id: int,
        name: str,
        sources: Iterable[str],
        now: datetime,
    ) -> bool:
        """Record that ``name`` was found in this scan.

        A new name is inserted with ``first_seen = last_seen = now``. An
        existing name only has ``last_seen``, status and last scan updated;
        ``first_seen`` is never modified.

        Returns:
            True if the subdomain had not been stored before.
        """
        stamp = to_iso(now)
        cursor = self._execute(
            "INSERT INTO subdomains (domain_id, name, first_seen, last_seen, status, "
            "first_scan_id, last_scan_id) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(domain_id, name) DO NOTHING",
            (domain_id, name, stamp, stamp, STATUS_ACTIVE, scan_id, scan_id),
        )
        created = cursor.rowcount == 1
        if not created:
            self._execute(
                "UPDATE subdomains SET last_seen = MAX(last_seen, ?), status = ?, last_scan_id = ? "
                "WHERE domain_id = ? AND name = ?",
                (stamp, STATUS_ACTIVE, scan_id, domain_id, name),
            )
        subdomain_id = self.find_subdomain_id(domain_id, name)
        if subdomain_id is None:
            raise DatabaseError(f"Subdomain {name} missing after insert")
        for source in sources:
            self._execute(
                "INSERT INTO discovery_sources (subdomain_id, source, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(subdomain_id, source) "
                "DO UPDATE SET last_seen = MAX(last_seen, excluded.last_seen)",
                (subdomain_id, source, stamp, stamp),
            )
        return created

    def find_subdomain_id(self, domain_id: int, name: str) -> int | None:
        """Return the id for a stored subdomain, or None."""
        rows = self._query(
            "SELECT id FROM subdomains WHERE domain_id = ? AND name = ?", (domain_id, name)
        )
        return int(rows[0]["id"]) if rows else None

    def mark_not_seen(self, domain_id: int, scan_id: int) -> int:
        """Mark active subdomains absent from ``scan_id`` as not seen."""
        cursor = self._execute(
            "UPDATE subdomains SET status = ? WHERE domain_id = ? AND last_scan_id != ? AND status = ?",
            (STATUS_NOT_SEEN, domain_id, scan_id, STATUS_ACTIVE),
        )
        return cursor.rowcount

    def add_evidence(
        self,
        subdomain_id: int,
        evidence_date: datetime,
        source: str,
        evidence_type: str,
        confidence: str,
        retrieved_at: datetime,
    ) -> bool:
        """Store one evidence record; duplicates are ignored. Returns True if inserted."""
        cursor = self._execute(
            "INSERT INTO historical_evidence (subdomain_id, evidence_date, source, "
            "evidence_type, confidence, retrieved_at) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(subdomain_id, source, evidence_type, evidence_date) DO NOTHING",
            (
                subdomain_id,
                to_iso(evidence_date),
                source,
                evidence_type,
                confidence,
                to_iso(retrieved_at),
            ),
        )
        return cursor.rowcount == 1

    def fetch_subdomains(self, domain_id: int) -> list[sqlite3.Row]:
        """All subdomain rows for a domain."""
        return self._query("SELECT * FROM subdomains WHERE domain_id = ? ORDER BY name", (domain_id,))

    def fetch_sources(self, domain_id: int) -> list[sqlite3.Row]:
        """All discovery-source rows for a domain."""
        return self._query(
            "SELECT ds.subdomain_id, ds.source FROM discovery_sources ds "
            "JOIN subdomains s ON s.id = ds.subdomain_id WHERE s.domain_id = ? "
            "ORDER BY ds.source",
            (domain_id,),
        )

    def fetch_evidence(self, domain_id: int) -> list[sqlite3.Row]:
        """All evidence rows for a domain."""
        return self._query(
            "SELECT e.*, s.name FROM historical_evidence e "
            "JOIN subdomains s ON s.id = e.subdomain_id WHERE s.domain_id = ? "
            "ORDER BY e.evidence_date, e.source, e.evidence_type",
            (domain_id,),
        )

    # ------------------------------------------------------------------ backup

    def backup(self, destination: Path | str) -> Path:
        """Write a consistent copy of the database using SQLite's backup API.

        Raises:
            DatabaseError: if the destination exists or the copy fails.
        """
        target = Path(destination)
        if target.exists():
            raise DatabaseError(f"Backup target already exists: {target}")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            copy = sqlite3.connect(str(target))
            try:
                self._conn.backup(copy)
            finally:
                copy.close()
        except (sqlite3.Error, OSError) as exc:
            if target.exists():
                target.unlink(missing_ok=True)
            raise DatabaseError(f"Backup failed: {exc}") from exc
        return target
