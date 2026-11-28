"""Terminal output built on Rich.

This is the only module that renders results. Untrusted strings are always
wrapped in ``Text`` so that Rich never interprets them as markup.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from janassan import __version__
from janassan.models import (
    OUTCOME_FAILED,
    OUTCOME_OK,
    SCAN_COMPLETED,
    SCAN_FAILED,
    SCAN_WARNINGS,
    STATUS_NOT_SEEN,
    DomainStats,
    ScanInfo,
    ScanSummary,
    SourceOutcome,
    SubdomainRecord,
)
from janassan.sources import Source
from janassan.timeutil import UNKNOWN, format_display, from_iso

TITLE = "JANASSAN — SUBDOMAIN INTELLIGENCE"
ACCENT = "cyan"
SCAN_STATUS_LABELS = {
    SCAN_COMPLETED: ("Completed", "green"),
    SCAN_WARNINGS: ("Completed with warnings", "yellow"),
    SCAN_FAILED: ("Failed", "red"),
}
CONFIDENCE_STYLES = {"High": "green", "Medium": "yellow", "Low": "red", UNKNOWN: "dim"}


def _label_value(label: str, value: str, style: str = "") -> Text:
    line = Text()
    line.append(f"{label}: ", style="bold")
    line.append(value, style=style)
    return line


class Display:
    """Renders banners, progress, tables and messages."""

    def __init__(self, console: Console | None = None, no_color: bool = False) -> None:
        self.console = console or Console(no_color=no_color, highlight=False)
        self.err_console = Console(stderr=True, no_color=no_color, highlight=False)

    # ------------------------------------------------------------- messages

    def success(self, message: str) -> None:
        self.console.print(Text("[+] ", style="bold green") + Text(message))

    def info(self, message: str) -> None:
        self.console.print(Text("[*] ", style=f"bold {ACCENT}") + Text(message))

    def warning(self, message: str) -> None:
        self.console.print(Text("[!] ", style="bold yellow") + Text(message))

    def error(self, message: str) -> None:
        self.err_console.print(Text("[x] ", style="bold red") + Text(message))

    def banner(self) -> None:
        """Print the application banner."""
        self.console.print(
            Panel(
                Text(TITLE, style=f"bold {ACCENT}", justify="center"),
                subtitle=f"v{__version__}",
                box=box.HEAVY,
                border_style=ACCENT,
                expand=False,
                padding=(0, 4),
            )
        )

    # ------------------------------------------------------------- progress

    @contextmanager
    def scan_progress(self, source_names: Sequence[str]) -> Iterator[ScanProgress]:
        """Show a progress bar while sources run; yields callbacks for the enumerator."""
        progress = Progress(
            SpinnerColumn(style=ACCENT),
            TextColumn("{task.description}"),
            BarColumn(bar_width=24),
            TextColumn("{task.completed}/{task.total}"),
            console=self.console,
            transient=True,
        )
        with progress:
            task = progress.add_task("Querying sources", total=len(source_names))
            yield ScanProgress(self, progress, task)

    # ------------------------------------------------------------ scan data

    def source_outcome(self, outcome: SourceOutcome, console: Console | None = None) -> None:
        """One line describing how a source finished."""
        target = console or self.console
        if outcome.status == OUTCOME_OK:
            tag, style = " ok ", "green"
            detail = f"{len(outcome.hostnames)} hostnames, {len(outcome.evidence)} dated records"
        elif outcome.status == OUTCOME_FAILED:
            tag, style = "fail", "red"
            detail = outcome.message
        else:
            tag, style = "skip", "yellow"
            detail = outcome.message
        line = Text("  ")
        line.append(f"[{tag}]", style=f"bold {style}")
        line.append(f" {outcome.source:<15}")
        line.append(f"{outcome.duration:5.1f}s  ", style="dim")
        line.append(detail)
        target.print(line)

    def summary(
        self,
        domain: str,
        status: str,
        total: int,
        new: int,
        baseline: bool,
        not_seen: int = 0,
        scanned_at: str | None = None,
    ) -> None:
        """Print the summary block that precedes the results table."""
        label, style = SCAN_STATUS_LABELS.get(status, (status, ""))
        new_text = f"{new} (initial scan)" if baseline else str(new)
        block = Text()
        for index, line in enumerate(
            [
                _label_value("Target", domain),
                _label_value("Scan Status", label, style),
                _label_value("Total Subdomains", str(total)),
                _label_value("New Subdomains", new_text, "green" if new else ""),
            ]
            + ([_label_value("Not Seen In Latest Scan", str(not_seen), "yellow")] if not_seen else [])
            + ([_label_value("Last Scan (UTC)", scanned_at)] if scanned_at else [])
        ):
            if index:
                block.append("\n")
            block.append_text(line)
        self.console.print(block)
        self.console.print()

    def scan_summary(self, summary: ScanSummary, total_stored: int, not_seen: int, scanned_at: str) -> None:
        """Summary block for a freshly completed scan."""
        self.summary(
            summary.domain, summary.status, total_stored, summary.new_found,
            summary.baseline, not_seen, scanned_at,
        )

    # --------------------------------------------------------------- tables

    def results_table(
        self,
        records: Sequence[SubdomainRecord],
        page_size: int = 0,
        page: int | None = None,
        interactive: bool = False,
    ) -> None:
        """Print the results table, paginated when ``page_size`` > 0.

        Args:
            records: already filtered and sorted records.
            page_size: rows per page; 0 prints everything.
            page: print only this 1-based page (non-interactive).
            interactive: prompt between pages when more than one page exists.
        """
        total = len(records)
        if total == 0:
            self.warning("No subdomains match the current filters.")
            return
        if page_size <= 0:
            page_size = total
        pages = (total + page_size - 1) // page_size
        if page is not None:
            if not 1 <= page <= pages:
                self.warning(f"Page {page} does not exist; there are {pages} page(s).")
                return
            self._print_page(records, page, pages, page_size)
            return
        for number in range(1, pages + 1):
            self._print_page(records, number, pages, page_size)
            if interactive and number < pages:
                try:
                    answer = self.console.input(
                        f"[dim]-- page {number}/{pages}: Enter for next, q to stop --[/dim] "
                    )
                except (EOFError, KeyboardInterrupt):
                    self.console.print()
                    return
                if answer.strip().lower() in {"q", "quit", "exit"}:
                    return

    def _print_page(self, records: Sequence[SubdomainRecord], number: int, pages: int, size: int) -> None:
        start = (number - 1) * size
        chunk = records[start : start + size]
        table = Table(
            box=box.SIMPLE_HEAD,
            header_style=f"bold {ACCENT}",
            pad_edge=False,
            padding=(0, 1),
            collapse_padding=True,
            caption=(
                f"Rows {start + 1}-{start + len(chunk)} of {len(records)} (page {number}/{pages}). "
                "All times UTC. Creation Date is the earliest dated evidence, not a confirmed DNS creation date."
            ),
            caption_style="dim",
            caption_justify="left",
        )
        # On narrow terminals the date cells get a fixed width so they wrap
        # (date over time) instead of squeezing Source and Confidence.
        compact = self.console.width < 110
        date_args: dict[str, object] = {"width": 10} if compact else {"no_wrap": True}
        table.add_column("Subdomain", overflow="fold", min_width=14)
        table.add_column("Creation Date", **date_args)
        table.add_column("Discovery Date", **date_args)
        table.add_column("Last Seen", **date_args)
        table.add_column("Source", overflow="fold", min_width=8)
        table.add_column("Confidence", no_wrap=True, min_width=10)
        for record in chunk:
            name_style = "green" if record.is_new else ("dim" if record.status == STATUS_NOT_SEEN else "")
            name = Text(("+ " if record.is_new else "") + record.name, style=name_style)
            creation = Text(format_display(record.creation_date))
            if record.creation_date is None:
                creation.stylize("dim")
            confidence = record.confidence_label
            table.add_row(
                name,
                creation,
                Text(format_display(record.first_seen)),
                Text(format_display(record.last_seen)),
                Text(record.source_label),
                Text(confidence, style=CONFIDENCE_STYLES.get(confidence, "")),
            )
        self.console.print(table)
        if number == 1 and any(r.is_new for r in records):
            self.console.print(Text("+ new in the latest scan; dim rows were not seen in it", style="dim"))

    def domains_table(self, rows: Sequence[sqlite3.Row]) -> None:
        """Table of monitored domains."""
        if not rows:
            self.warning("No domains are monitored yet. Run: janassan scan example.com")
            return
        table = Table(box=box.SIMPLE_HEAD, header_style=f"bold {ACCENT}", pad_edge=False)
        table.add_column("Domain")
        table.add_column("Added", no_wrap=True)
        table.add_column("Subdomains", justify="right")
        table.add_column("Active", justify="right")
        table.add_column("Last Scan", no_wrap=True)
        for row in rows:
            table.add_row(
                Text(row["root_domain"]),
                format_display(from_iso(row["date_added"])),
                str(row["total"]),
                str(row["active"]),
                format_display(from_iso(row["last_scan"])) if row["last_scan"] else UNKNOWN,
            )
        self.console.print(table)
        self.console.print(Text("All times UTC.", style="dim"))

    def stats(self, stats: DomainStats) -> None:
        """Statistics, source breakdown and scan history for one domain."""
        self.console.print(Text(f"Statistics for {stats.domain}", style=f"bold {ACCENT}"))
        overview = Table.grid(padding=(0, 2))
        overview.add_column(style="bold")
        overview.add_column()
        earliest = stats.earliest_creation
        for label, value in (
            ("Monitored since", format_display(stats.date_added) + " UTC"),
            ("Successful scans", str(stats.scan_count)),
            ("Total subdomains", str(stats.total)),
            ("Active in latest scan", str(stats.active)),
            ("Not seen in latest scan", str(stats.not_seen)),
            ("New in latest scan", str(stats.new_in_latest)),
            ("With historical evidence", str(stats.with_evidence)),
            ("Unknown creation info", str(stats.unknown_creation)),
            (
                "Earliest evidence",
                f"{format_display(earliest.evidence_date)} UTC ({earliest.hostname}, {earliest.source})"
                if earliest
                else UNKNOWN,
            ),
        ):
            overview.add_row(label, Text(value))
        self.console.print(overview)
        self.console.print()

        if stats.discovery_by_source:
            sources = Table(box=box.SIMPLE_HEAD, header_style=f"bold {ACCENT}", pad_edge=False)
            sources.add_column("Discovery Source")
            sources.add_column("Subdomains", justify="right")
            for name, count in stats.discovery_by_source.items():
                sources.add_row(Text(name), str(count))
            self.console.print(sources)

        if stats.scans:
            history = Table(box=box.SIMPLE_HEAD, header_style=f"bold {ACCENT}", pad_edge=False)
            history.add_column("Scan Finished (UTC)", no_wrap=True)
            history.add_column("Status")
            history.add_column("Found", justify="right")
            history.add_column("New", justify="right")
            for scan in stats.scans:
                label, style = SCAN_STATUS_LABELS.get(scan.status, (scan.status, ""))
                history.add_row(
                    format_display(scan.finished_at), Text(label, style=style),
                    str(scan.total_found), str(scan.new_found),
                )
            self.console.print(history)

    def sources_table(self, sources: dict[str, Source], defaults: Sequence[str]) -> None:
        """Table of registered sources and their availability."""
        table = Table(box=box.SIMPLE_HEAD, header_style=f"bold {ACCENT}", pad_edge=False)
        table.add_column("Source")
        table.add_column("Default")
        table.add_column("Available")
        table.add_column("Description", overflow="fold")
        for name, source in sources.items():
            reason = source.check_available()
            available = Text("yes", style="green") if reason is None else Text("no", style="yellow")
            table.add_row(
                Text(name), "yes" if name in defaults else "no", available,
                Text(source.description if reason is None else f"{source.description}. {reason}"),
            )
        self.console.print(table)


class ScanProgress:
    """Callbacks handed to the enumerator while a progress bar is active."""

    def __init__(self, display: Display, progress: Progress, task: int) -> None:
        self._display = display
        self._progress = progress
        self._task = task

    def started(self, name: str) -> None:
        """A source has been queued."""

    def finished(self, outcome: SourceOutcome) -> None:
        """A source finished; print its status line above the bar and advance it."""
        self._display.source_outcome(outcome, console=self._progress.console)
        self._progress.advance(self._task)


def format_scan_time(info: ScanInfo | None) -> str | None:
    """Readable finish time for the latest scan."""
    return format_display(info.finished_at) if info else None
