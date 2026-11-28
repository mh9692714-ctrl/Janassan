"""Historical evidence: dated observations that a hostname existed.

Providers here return both hostnames and dated :class:`EvidenceRecord` items.
An evidence date is *not* a DNS creation date. It is the earliest moment a
third-party dataset shows the name, and each record carries its own source,
type, confidence and retrieval time.
"""

from __future__ import annotations

import logging
import urllib.parse
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from typing import Any

from janassan.config import Config
from janassan.exceptions import SourceError
from janassan.http_client import http_get_json
from janassan.models import (
    CONFIDENCE_RANK,
    LOW,
    MEDIUM,
    EvidenceRecord,
    SourceResult,
)
from janassan.sources import Source
from janassan.timeutil import parse_timestamp, utcnow
from janassan.validators import clean_hostname

LOGGER = logging.getLogger(__name__)

EARLIEST_PLAUSIBLE = datetime(1985, 1, 1, tzinfo=timezone.utc)
EVIDENCE_CT_LOG_ENTRY = "ct_log_entry_timestamp"
EVIDENCE_CT_NOT_BEFORE = "ct_certificate_not_before"
EVIDENCE_PASSIVE_DNS = "passive_dns_first_seen"


def is_plausible(moment: datetime | None, now: datetime | None = None) -> bool:
    """Reject dates before DNS existed or more than a day in the future."""
    if moment is None:
        return False
    reference = now or utcnow()
    return EARLIEST_PLAUSIBLE <= moment <= reference + timedelta(days=1)


def earliest_evidence(records: Iterable[EvidenceRecord]) -> EvidenceRecord | None:
    """Return the earliest supported observation, or None for no evidence.

    Ties on date prefer the higher confidence, then the source name so the
    result is deterministic. The result is an observation, not a confirmed
    creation date.
    """
    candidates = list(records)
    if not candidates:
        return None
    return min(
        candidates,
        key=lambda rec: (
            rec.evidence_date,
            -CONFIDENCE_RANK.get(rec.confidence, 0),
            rec.source,
            rec.evidence_type,
        ),
    )


class _EvidenceCollector:
    """Keeps the earliest date per (hostname, evidence type)."""

    def __init__(self, source: str, domain: str, confidence_by_type: dict[str, str]) -> None:
        self._source = source
        self._domain = domain
        self._confidence = confidence_by_type
        self._best: dict[tuple[str, str], datetime] = {}
        self.hostnames: set[str] = set()

    def add_hostname(self, raw: object) -> str | None:
        hostname = clean_hostname(raw, self._domain)
        if hostname:
            self.hostnames.add(hostname)
        return hostname

    def add_evidence(self, raw_host: object, evidence_type: str, raw_date: object) -> None:
        hostname = self.add_hostname(raw_host)
        moment = parse_timestamp(raw_date)
        if hostname is None or moment is None or not is_plausible(moment):
            return
        key = (hostname, evidence_type)
        if key not in self._best or moment < self._best[key]:
            self._best[key] = moment

    def result(self) -> SourceResult:
        retrieved = utcnow()
        evidence = [
            EvidenceRecord(
                hostname=hostname,
                evidence_date=moment,
                source=self._source,
                evidence_type=evidence_type,
                confidence=self._confidence[evidence_type],
                retrieved_at=retrieved,
            )
            for (hostname, evidence_type), moment in sorted(self._best.items())
        ]
        return SourceResult(source=self._source, hostnames=self.hostnames, evidence=evidence)


class CrtShProvider(Source):
    """Certificate Transparency records through crt.sh.

    Every certificate lists the hostnames it covers. For each hostname the
    earliest log-entry timestamp and earliest ``not_before`` date are kept.
    """

    name = "crtsh"
    description = "Certificate Transparency (crt.sh); dated evidence"
    DEFAULT_BASE_URL = "https://crt.sh/"
    CONFIDENCE = {EVIDENCE_CT_LOG_ENTRY: MEDIUM, EVIDENCE_CT_NOT_BEFORE: MEDIUM}

    def __init__(self, config: Config, base_url: str | None = None) -> None:
        super().__init__(config)
        self.base_url = base_url or self.DEFAULT_BASE_URL

    def collect(self, domain: str) -> SourceResult:
        query = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
        data = http_get_json(
            f"{self.base_url}?{query}",
            timeout=self.config.http_timeout,
            user_agent=self.config.user_agent,
            retries=self.config.http_retries,
            backoff=self.config.http_backoff,
        )
        if not isinstance(data, list):
            raise SourceError("unexpected crt.sh response format")
        return self.parse(domain, data)

    def parse(self, domain: str, entries: list[Any]) -> SourceResult:
        """Convert crt.sh JSON entries into hostnames and evidence."""
        collector = _EvidenceCollector(self.name, domain, self.CONFIDENCE)
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            names = str(entry.get("name_value") or "").splitlines()
            names.append(str(entry.get("common_name") or ""))
            for name in set(names):
                collector.add_evidence(name, EVIDENCE_CT_LOG_ENTRY, entry.get("entry_timestamp"))
                collector.add_evidence(name, EVIDENCE_CT_NOT_BEFORE, entry.get("not_before"))
        return collector.result()


class OTXPassiveDNSProvider(Source):
    """Passive DNS from AlienVault OTX.

    The ``first`` field is when OTX first observed the record, which can be
    long after the name was created, so the confidence is Low.
    """

    name = "otx"
    description = "AlienVault OTX passive DNS; dated evidence"
    DEFAULT_BASE_URL = "https://otx.alienvault.com/api/v1/indicators/domain"
    CONFIDENCE = {EVIDENCE_PASSIVE_DNS: LOW}

    def __init__(self, config: Config, base_url: str | None = None) -> None:
        super().__init__(config)
        self.base_url = (base_url or self.DEFAULT_BASE_URL).rstrip("/")

    def collect(self, domain: str) -> SourceResult:
        headers = {"X-OTX-API-KEY": self.config.otx_api_key} if self.config.otx_api_key else None
        data = http_get_json(
            f"{self.base_url}/{urllib.parse.quote(domain)}/passive_dns",
            timeout=self.config.http_timeout,
            user_agent=self.config.user_agent,
            headers=headers,
            retries=self.config.http_retries,
            backoff=self.config.http_backoff,
        )
        if not isinstance(data, dict) or not isinstance(data.get("passive_dns"), list):
            raise SourceError("unexpected OTX response format")
        return self.parse(domain, data["passive_dns"])

    def parse(self, domain: str, records: list[Any]) -> SourceResult:
        """Convert OTX passive DNS records into hostnames and evidence."""
        collector = _EvidenceCollector(self.name, domain, self.CONFIDENCE)
        for record in records:
            if not isinstance(record, dict):
                continue
            collector.add_evidence(record.get("hostname"), EVIDENCE_PASSIVE_DNS, record.get("first"))
        return collector.result()
