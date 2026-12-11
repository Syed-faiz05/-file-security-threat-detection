"""Command-line interface for the Automated File Security & Threat Detection System."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence

from file_scanner import __version__
from file_scanner.classifier import classify_scan
from file_scanner.config import load_rules
from file_scanner.exceptions import ScannerError
from file_scanner.logger import setup_logger
from file_scanner.models import sanitize_text, utc_now
from file_scanner.reporter import (
    format_text_report,
    validate_output_path,
    write_json_report,
    write_text_report,
)
from file_scanner.scanner import scan_directory

EXIT_CLEAN = 0
EXIT_ERROR = 1
EXIT_SUSPICIOUS = 2


def build_parser() -> argparse.ArgumentParser:
    """Create and configure the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="file-scanner",
        description=(
            "Defensive, strictly read-only file security scanner. Inspects a directory, "
            "computes SHA-256 hashes, evaluates configurable rules, and generates reports."
        ),
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Path to the directory to scan (read-only).",
    )
    parser.add_argument(
        "--rules",
        default=None,
        help="Optional path to a custom JSON rules configuration file.",
    )
    parser.add_argument(
        "--output-json",
        default=None,
        help="Optional destination file path for the JSON security report.",
    )
    parser.add_argument(
        "--output-text",
        default=None,
        help="Optional destination file path for the human-readable text report.",
    )
    parser.add_argument(
        "--log-file",
        default=None,
        help="Optional destination path for timestamped scan logs.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable detailed debug logging.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _validate_cli_outputs(args: argparse.Namespace) -> None:
    """Reject any report or log destination located inside the scanned target."""
    if args.output_json is not None:
        validate_output_path(args.output_json, args.target)
    if args.output_text is not None:
        validate_output_path(args.output_text, args.target)
    if args.log_file is not None:
        validate_output_path(args.log_file, args.target)


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Execute the full CLI scan pipeline and return an explicit status exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    log_level = logging.DEBUG if args.verbose else logging.INFO
    logger: logging.Logger | None = None

    try:
        _validate_cli_outputs(args)
        logger = setup_logger(
            name="file_scanner",
            level=log_level,
            log_file=args.log_file,
        )
        rules = load_rules(args.rules)
        started_at = utc_now()

        scan_result = scan_directory(
            args.target,
            compute_hashes=True,
            follow_symlinks=False,
            logger=logger,
        )
        report = classify_scan(
            scan_result,
            rules,
            started_at=started_at,
            logger=logger,
        )

        if args.output_json is not None:
            json_dest = write_json_report(report, args.output_json)
            logger.info("JSON report written to '%s'", json_dest)
        if args.output_text is not None:
            text_dest = write_text_report(report, args.output_text)
            logger.info("Text report written to '%s'", text_dest)

        sys.stdout.write(format_text_report(report))

        if report.flagged_file_count > 0:
            return EXIT_SUSPICIOUS
        return EXIT_CLEAN
    except (ScannerError, OSError, ValueError) as exc:
        safe_exc = sanitize_text(str(exc))
        if logger is not None:
            logger.error("Scan aborted: %s", safe_exc)
        print(f"Error: {safe_exc}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        if logger is not None:
            for handler in list(logger.handlers):
                handler.flush()
                handler.close()
                logger.removeHandler(handler)


def main() -> int:
    """Console script entry point."""
    return run_cli()
