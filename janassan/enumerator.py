"""Passive enumeration: source registry and concurrent execution."""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import time
import urllib.parse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed

from janassan.config import Config
from janassan.exceptions import SourceError, SourceUnavailableError
from janassan.historical import CrtShProvider, OTXPassiveDNSProvider
from janassan.http_client import http_get, http_get_json
from janassan.models import (
    OUTCOME_FAILED,
    OUTCOME_OK,
    OUTCOME_UNAVAILABLE,
    EvidenceRecord,
    SourceOutcome,
    SourceResult,
)
from janassan.sources import Source
from janassan.validators import clean_hostname

LOGGER = logging.getLogger(__name__)

OutcomeCallback = Callable[[SourceOutcome], None]
StartCallback = Callable[[str], None]


class SubfinderSource(Source):
    """ProjectDiscovery Subfinder, run as a subprocess in passive mode."""

    name = "subfinder"
    description = "ProjectDiscovery Subfinder (external binary)"

    def _binary(self) -> str | None:
        return shutil.which(self.config.subfinder_path)

    def check_available(self) -> str | None:
        if self._binary() is None:
            return (
                f"'{self.config.subfinder_path}' was not found on PATH. "
                "Install it (Kali: sudo apt install subfinder) or set JANASSAN_SUBFINDER."
            )
        return None

    def collect(self, domain: str) -> SourceResult:
        binary = self._binary()
        if binary is None:
            raise SourceUnavailableError(self.check_available() or "subfinder not found")
        command = [binary, "-d", domain, "-silent", "-json"]
        LOGGER.debug("Running: %s", " ".join(command))
        try:
            completed = subprocess.run(  # noqa: S603 - fixed argv, validated domain, no shell
                command,
                capture_output=True,
                text=True,
                timeout=self.config.subfinder_timeout,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired as exc:
            raise SourceError(f"subfinder exceeded {self.config.subfinder_timeout:g}s") from exc
        except OSError as exc:
            raise SourceError(f"could not execute subfinder: {exc}") from exc
        if completed.returncode != 0:
            tail = (completed.stderr or "").strip().splitlines()[-1:] or ["no error output"]
            raise SourceError(f"subfinder exited with status {completed.returncode}: {tail[0]}")
        return SourceResult(source=self.name, hostnames=self.parse_output(completed.stdout, domain))

    @staticmethod
    def parse_output(output: str, domain: str) -> set[str]:
        """Parse JSON-lines (or plain text) subfinder output into in-scope hostnames."""
        hostnames: set[str] = set()
        rejected = 0
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            raw: object = line
            if line.startswith("{"):
                try:
                    raw = json.loads(line).get("host")
                except (ValueError, AttributeError):
                    rejected += 1
                    continue
            hostname = clean_hostname(raw, domain)
            if hostname:
                hostnames.add(hostname)
            else:
                rejected += 1
        if rejected:
            LOGGER.debug("subfinder: discarded %d unusable or out-of-scope lines", rejected)
        return hostnames


class HackerTargetSource(Source):
    """HackerTarget hostsearch (free tier, rate limited, no dates)."""

    name = "hackertarget"
    description = "HackerTarget host search; hostnames only"
    DEFAULT_URL = "https://api.hackertarget.com/hostsearch/"

    def __init__(self, config: Config, base_url: str | None = None) -> None:
        super().__init__(config)
        self.base_url = base_url or self.DEFAULT_URL

    def collect(self, domain: str) -> SourceResult:
        body = http_get(
            f"{self.base_url}?{urllib.parse.urlencode({'q': domain})}",
            timeout=self.config.http_timeout,
            user_agent=self.config.user_agent,
            retries=self.config.http_retries,
            backoff=self.config.http_backoff,
        ).decode("utf-8", errors="replace")
        lowered = body.strip().lower()
        if lowered.startswith("error") or "api count exceeded" in lowered:
            raise SourceError(body.strip()[:120] or "empty response")
        hostnames = set()
        for line in body.splitlines():
            hostname = clean_hostname(line.split(",", 1)[0], domain)
            if hostname:
                hostnames.add(hostname)
        return SourceResult(source=self.name, hostnames=hostnames)


class SecurityTrailsSource(Source):
    """SecurityTrails subdomain list. Requires JANASSAN_SECURITYTRAILS_KEY."""

    name = "securitytrails"
    description = "SecurityTrails subdomains; needs API key; hostnames only"
    requires_key = True
    DEFAULT_URL = "https://api.securitytrails.com/v1/domain"

    def __init__(self, config: Config, base_url: str | None = None) -> None:
        super().__init__(config)
        self.base_url = (base_url or self.DEFAULT_URL).rstrip("/")

    def check_available(self) -> str | None:
        if not self.config.securitytrails_api_key:
            return "JANASSAN_SECURITYTRAILS_KEY is not set."
        return None

    def collect(self, domain: str) -> SourceResult:
        reason = self.check_available()
        if reason:
            raise SourceUnavailableError(reason)
        data = http_get_json(
            f"{self.base_url}/{urllib.parse.quote(domain)}/subdomains?children_only=false&include_inactive=true",
            timeout=self.config.http_timeout,
            user_agent=self.config.user_agent,
            headers={"APIKEY": self.config.securitytrails_api_key or ""},
            retries=self.config.http_retries,
            backoff=self.config.http_backoff,
        )
        labels = data.get("subdomains") if isinstance(data, dict) else None
        if not isinstance(labels, list):
            raise SourceError("unexpected SecurityTrails response format")
        hostnames = set()
        for label in labels:
            hostname = clean_hostname(f"{label}.{domain}", domain)
            if hostname:
                hostnames.add(hostname)
        return SourceResult(source=self.name, hostnames=hostnames)


SOURCE_CLASSES: dict[str, type[Source]] = {
    cls.name: cls
    for cls in (
        SubfinderSource,
        CrtShProvider,
        OTXPassiveDNSProvider,
        HackerTargetSource,
        SecurityTrailsSource,
    )
}


def build_sources(config: Config) -> dict[str, Source]:
    """Instantiate every registered source."""
    return {name: cls(config) for name, cls in SOURCE_CLASSES.items()}


def default_source_names(sources: dict[str, Source]) -> list[str]:
    """Sources enabled by default: all keyless sources, plus keyed ones with a key."""
    return [
        name
        for name, source in sources.items()
        if not (source.requires_key and source.check_available() is not None)
    ]


def _clean_result(result: SourceResult, domain: str) -> tuple[set[str], list[EvidenceRecord]]:
    """Normalise hostnames, drop out-of-scope entries and orphan evidence."""
    hostnames = {h for raw in result.hostnames if (h := clean_hostname(raw, domain))}
    evidence = []
    for record in result.evidence:
        hostname = clean_hostname(record.hostname, domain)
        if hostname:
            hostnames.add(hostname)
            evidence.append(record if hostname == record.hostname else _rehost(record, hostname))
    return hostnames, evidence


def _rehost(record: EvidenceRecord, hostname: str) -> EvidenceRecord:
    return EvidenceRecord(
        hostname=hostname,
        evidence_date=record.evidence_date,
        source=record.source,
        evidence_type=record.evidence_type,
        confidence=record.confidence,
        retrieved_at=record.retrieved_at,
    )


class Enumerator:
    """Runs independent sources concurrently and isolates their failures."""

    def __init__(self, sources: dict[str, Source]) -> None:
        self.sources = sources

    def run(
        self,
        domain: str,
        source_names: list[str],
        on_start: StartCallback | None = None,
        on_finish: OutcomeCallback | None = None,
    ) -> list[SourceOutcome]:
        """Query the named sources for ``domain``.

        Callbacks are invoked from the calling thread only.

        Raises:
            SourceError: if a requested source name is not registered.
        """
        unknown = [name for name in source_names if name not in self.sources]
        if unknown:
            raise SourceError(
                f"Unknown source(s): {', '.join(unknown)}. Available: {', '.join(sorted(self.sources))}."
            )
        outcomes: list[SourceOutcome] = []
        if not source_names:
            return outcomes
        with ThreadPoolExecutor(max_workers=len(source_names), thread_name_prefix="janassan") as pool:
            futures = {}
            for name in source_names:
                if on_start:
                    on_start(name)
                futures[pool.submit(self._run_one, self.sources[name], domain)] = name
            for future in as_completed(futures):
                outcome = future.result()
                outcomes.append(outcome)
                if on_finish:
                    on_finish(outcome)
        order = {name: index for index, name in enumerate(source_names)}
        outcomes.sort(key=lambda item: order[item.source])
        return outcomes

    @staticmethod
    def _run_one(source: Source, domain: str) -> SourceOutcome:
        started = time.monotonic()

        def finish(status: str, message: str = "", result: SourceResult | None = None) -> SourceOutcome:
            hostnames, evidence = _clean_result(result, domain) if result else (set(), [])
            return SourceOutcome(
                source=source.name,
                status=status,
                hostnames=hostnames,
                evidence=evidence,
                message=message,
                duration=time.monotonic() - started,
            )

        try:
            reason = source.check_available()
            if reason:
                return finish(OUTCOME_UNAVAILABLE, reason)
            return finish(OUTCOME_OK, result=source.collect(domain))
        except SourceUnavailableError as exc:
            return finish(OUTCOME_UNAVAILABLE, str(exc))
        except SourceError as exc:
            LOGGER.debug("Source %s failed", source.name, exc_info=True)
            return finish(OUTCOME_FAILED, str(exc))
        except Exception as exc:  # noqa: BLE001 - a source bug must not abort the scan
            LOGGER.debug("Unexpected error in source %s", source.name, exc_info=True)
            return finish(OUTCOME_FAILED, f"unexpected error: {type(exc).__name__}: {exc}")
