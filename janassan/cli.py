"""Command-line interface for Janassan."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from rich.logging import RichHandler

from janassan import APP_NAME, __version__
from janassan.config import Config
from janassan.database import Database
from janassan.display import Display, format_scan_time
from janassan.enumerator import Enumerator, build_sources, default_source_names
from janassan.exceptions import ExportError, JanassanError, SourceError
from janassan.exporter import FORMATS, default_filename, render, write_export
from janassan.models import SCAN_FAILED, STATUS_NOT_SEEN, SubdomainRecord
from janassan.sorting import (
    FILTER_ALL,
    FILTER_MODES,
    ORDERS,
    SORT_DISCOVERY,
    SORT_KEYS,
    FilterSpec,
    filter_records,
    sort_records,
)
from janassan.timeutil import utcnow
from janassan.tracker import Tracker
from janassan.validators import validate_root_domain

DEFAULT_PAGE_SIZE = 50

EPILOG = f"""\
examples:
  janassan scan example.com
  janassan scan example.com --sort creation --order asc --filter evidence
  janassan list example.com --filter new
  janassan export example.com --format json --output example.json
  janassan domains
  janassan stats example.com

{APP_NAME} performs passive enumeration only and never contacts discovered hosts.
Use it only against domains you are authorised to assess.
"""


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"'{value}' is not a number") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def _non_negative_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"'{value}' is not an integer") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return number


def _positive_int(value: str) -> int:
    number = _non_negative_int(value)
    if number == 0:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _add_global_options(parser: argparse.ArgumentParser, top_level: bool) -> None:
    """Options accepted before and after the sub-command."""
    suppress = argparse.SUPPRESS
    parser.add_argument(
        "-v", "--verbose", action="count", default=0 if top_level else suppress,
        help="more log output (-v info, -vv debug)",
    )
    parser.add_argument(
        "--db", metavar="PATH", default=None if top_level else suppress,
        help="database file (default: $JANASSAN_DB or ~/.janassan/data/janassan.db)",
    )
    parser.add_argument(
        "--no-color", action="store_true", default=False if top_level else suppress,
        help="disable coloured output",
    )


def _add_view_options(parser: argparse.ArgumentParser, paging: bool) -> None:
    group = parser.add_argument_group("sorting and filtering")
    group.add_argument(
        "--sort", choices=SORT_KEYS, default=SORT_DISCOVERY,
        help="sort key (default: discovery). Rows without a date always come last",
    )
    group.add_argument(
        "--order", choices=ORDERS, default=None,
        help="asc or desc (default: desc for dates, asc for alpha)",
    )
    group.add_argument(
        "--filter", dest="filter_mode", choices=FILTER_MODES, default=FILTER_ALL,
        help="new: first found in the latest scan; known: found earlier; "
        "evidence: has dated evidence; unknown: no dated evidence",
    )
    group.add_argument("--source", default=None, metavar="NAME",
                       help="only subdomains found by or evidenced by this source")
    group.add_argument("--search", default=None, metavar="TEXT",
                       help="only subdomains containing this text")
    if paging:
        group.add_argument(
            "--page-size", type=_non_negative_int, default=None, metavar="N",
            help=f"rows per page, 0 for all (default: {DEFAULT_PAGE_SIZE} on a terminal, all otherwise)",
        )
        group.add_argument("--page", type=_positive_int, default=None, metavar="N",
                           help="show only this page (no prompting)")


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = argparse.ArgumentParser(
        prog="janassan",
        description=f"{APP_NAME}: passive subdomain enumeration, historical tracking and intelligence.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    _add_global_options(parser, top_level=True)
    commands = parser.add_subparsers(dest="command", metavar="<command>")

    def command(name: str, help_text: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(
            name, help=help_text, description=help_text,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        _add_global_options(sub, top_level=False)
        return sub

    scan = command("scan", "Enumerate a domain passively, update the database and show results")
    scan.add_argument("domain", help="root domain, e.g. example.com")
    scan.add_argument("--sources", metavar="LIST",
                      help="comma-separated sources (see 'janassan sources'); default: all available")
    scan.add_argument("--timeout", type=_positive_float, metavar="SECONDS",
                      help="HTTP timeout per request (default: 60)")
    scan.add_argument("--no-table", action="store_true", help="record the scan but do not print the table")
    _add_view_options(scan, paging=True)

    listing = command("list", "Show stored results without scanning")
    listing.add_argument("domain")
    _add_view_options(listing, paging=True)

    export = command("export", "Export stored results to CSV or JSON")
    export.add_argument("domain")
    export.add_argument("--format", dest="fmt", choices=FORMATS, default="csv", help="default: csv")
    export.add_argument("--output", "-o", metavar="PATH",
                        help="output file, or - for stdout (default: ~/.janassan/exports/)")
    _add_view_options(export, paging=False)

    command("domains", "List monitored root domains")

    stats = command("stats", "Show statistics and scan history for a domain")
    stats.add_argument("domain")

    backup = command("backup", "Write a consistent backup copy of the database")
    backup.add_argument("--output", "-o", metavar="PATH",
                        help="backup file (default: ~/.janassan/backups/janassan_<timestamp>.db)")

    command("sources", "List data sources and whether they are available")
    return parser


def configure_logging(verbosity: int, display: Display) -> None:
    """Route log records to stderr; quiet unless -v is given."""
    level = logging.WARNING if verbosity <= 0 else logging.INFO if verbosity == 1 else logging.DEBUG
    logger = logging.getLogger("janassan")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    handler = RichHandler(
        console=display.err_console, show_path=False, markup=False, rich_tracebacks=False,
    )
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False


def _load_config(args: argparse.Namespace) -> Config:
    config = Config.from_env(db_override=args.db)
    timeout = getattr(args, "timeout", None)
    if timeout:
        config = replace(config, http_timeout=timeout)
    config.ensure_directories()
    return config


def _arrange(records: Sequence[SubdomainRecord], args: argparse.Namespace) -> list[SubdomainRecord]:
    spec = FilterSpec(mode=args.filter_mode, source=args.source, search=args.search)
    return sort_records(filter_records(records, spec), args.sort, args.order)


def _show_table(display: Display, records: Sequence[SubdomainRecord], args: argparse.Namespace) -> None:
    interactive = sys.stdout.isatty() and args.page is None
    page_size = args.page_size
    if page_size is None:
        page_size = DEFAULT_PAGE_SIZE if sys.stdout.isatty() else 0
    display.results_table(records, page_size=page_size, page=args.page, interactive=interactive)


def _parse_source_list(raw: str | None) -> list[str] | None:
    if raw is None:
        return None
    names: list[str] = []
    for part in raw.split(","):
        name = part.strip().lower()
        if name and name not in names:
            names.append(name)
    if not names:
        raise SourceError("--sources was given but names no sources.")
    return names


def cmd_scan(args: argparse.Namespace, display: Display) -> int:
    domain = validate_root_domain(args.domain)
    config = _load_config(args)
    sources = build_sources(config)
    names = _parse_source_list(args.sources) or default_source_names(sources)
    unknown = [name for name in names if name not in sources]
    if unknown:
        raise SourceError(f"Unknown source(s): {', '.join(unknown)}. Available: {', '.join(sources)}.")

    display.banner()
    display.info(f"Passive enumeration of {domain}")
    with Database(config.db_path) as database:
        tracker = Tracker(database, Enumerator(sources))
        with display.scan_progress(names) as progress:
            summary = tracker.scan(domain, names, progress.started, progress.finished)

        if summary.status == SCAN_FAILED:
            display.error("No source returned results; nothing was recorded for this scan.")
            if any(o.status == "unavailable" for o in summary.outcomes):
                display.info("Run 'janassan sources' to see which sources are unavailable and why.")
            return 1
        if any(o.status == "failed" for o in summary.outcomes):
            display.warning(
                "One or more sources failed. Subdomains were not marked 'not seen' because "
                "a failed source may hold the missing ones."
            )
        if summary.total_found == 0:
            display.warning("No subdomains were found by the sources that ran.")

        records, latest, _ = tracker.load_records(domain)
        not_seen = sum(1 for r in records if r.status == STATUS_NOT_SEEN)
        display.scan_summary(summary, len(records), not_seen, format_scan_time(latest) or "")
        display.success(
            f"Scan recorded: {summary.total_found} found, {summary.new_found} new, {len(records)} stored in total."
        )
        if not args.no_table:
            display.console.print()
            _show_table(display, _arrange(records, args), args)
    return 0


def cmd_list(args: argparse.Namespace, display: Display) -> int:
    domain = validate_root_domain(args.domain)
    config = _load_config(args)
    with Database(config.db_path) as database:
        records, latest, baseline = Tracker(database, Enumerator({})).load_records(domain)
    display.banner()
    if latest is None:
        display.warning("Only failed scans are stored for this domain; no results to show.")
        return 0
    not_seen = sum(1 for r in records if r.status == STATUS_NOT_SEEN)
    display.summary(domain, latest.status, len(records), latest.new_found, baseline,
                    not_seen, format_scan_time(latest))
    _show_table(display, _arrange(records, args), args)
    return 0


def cmd_export(args: argparse.Namespace, display: Display) -> int:
    domain = validate_root_domain(args.domain)
    config = _load_config(args)
    with Database(config.db_path) as database:
        records, _, _ = Tracker(database, Enumerator({})).load_records(domain)
    arranged = _arrange(records, args)
    if args.output == "-":
        try:
            sys.stdout.write(render(arranged, domain, args.fmt))
            sys.stdout.flush()
        except OSError as exc:
            raise ExportError(f"Cannot write to stdout: {exc}") from exc
        return 0
    if args.output:
        path = Path(args.output).expanduser()
    else:
        path = config.exports_dir / default_filename(domain, args.fmt)
    write_export(arranged, domain, args.fmt, path)
    if not arranged:
        display.warning("No subdomains matched; the file contains no records.")
    display.success(f"Exported {len(arranged)} subdomains ({args.fmt.upper()}) to {path}")
    return 0


def cmd_domains(args: argparse.Namespace, display: Display) -> int:
    config = _load_config(args)
    with Database(config.db_path) as database:
        rows = database.list_domains()
    display.banner()
    display.domains_table(rows)
    return 0


def cmd_stats(args: argparse.Namespace, display: Display) -> int:
    domain = validate_root_domain(args.domain)
    config = _load_config(args)
    with Database(config.db_path) as database:
        stats = Tracker(database, Enumerator({})).statistics(domain)
    display.banner()
    display.stats(stats)
    return 0


def cmd_backup(args: argparse.Namespace, display: Display) -> int:
    config = _load_config(args)
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    target = (
        Path(args.output).expanduser() if args.output else config.backups_dir / f"janassan_{stamp}.db"
    )
    with Database(config.db_path) as database:
        database.backup(target)
    display.success(f"Database backed up to {target}")
    return 0


def cmd_sources(args: argparse.Namespace, display: Display) -> int:
    config = _load_config(args)
    sources = build_sources(config)
    display.banner()
    display.sources_table(sources, default_source_names(sources))
    return 0


COMMANDS = {
    "scan": cmd_scan,
    "list": cmd_list,
    "export": cmd_export,
    "domains": cmd_domains,
    "stats": cmd_stats,
    "backup": cmd_backup,
    "sources": cmd_sources,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``janassan`` command. Returns the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    display = Display(no_color=args.no_color)
    configure_logging(args.verbose, display)
    try:
        return COMMANDS[args.command](args, display)
    except JanassanError as exc:
        display.error(str(exc))
        return 1
    except KeyboardInterrupt:
        display.error("Interrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
