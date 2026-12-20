"""Command-line interface for SubGett3R."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import TextIO

from subgett3r import __version__
from subgett3r.banner import display_banner
from subgett3r.config import ConfigError, ScanConfig, load_config
from subgett3r.logging_utils import configure_logging
from subgett3r.validation import (
    DomainValidationError,
    OutputPathValidationError,
    normalize_and_validate_domain,
    validate_output_path,
)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE_ERROR = 2
EXIT_INTERRUPTED = 130

logger = logging.getLogger("subgett3r.cli")


def build_parser() -> argparse.ArgumentParser:
    """Construct the SubGett3R CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="subgett3r",
        description=(
            "SubGett3R — Security-hardened subdomain enumeration and defensive asset discovery."
        ),
        epilog=(
            "Authorized use only: run SubGett3R only on domains you own or have explicit "
            "written permission to assess."
        ),
    )
    parser.add_argument(
        "-d",
        "--domain",
        help="Target root domain (e.g. example.com). Omit for interactive guided mode.",
    )
    parser.add_argument(
        "-m",
        "--mode",
        choices=("passive", "active"),
        default="passive",
        help="Enumeration mode (default: passive).",
    )
    parser.add_argument(
        "--confirm-active",
        action="store_true",
        help="Confirm you have authorization to run active DNS/network enumeration.",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Optional output file path for results.",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("txt", "json", "csv"),
        default="txt",
        help="Output file format (default: txt).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Per-request timeout in seconds (1.0 - 60.0).",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=None,
        help="Maximum concurrent workers (1 - 200).",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=None,
        help="Maximum requests per second (0.5 - 100.0).",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Suppress the ASCII banner (useful for scripting/pipelines).",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress informational console messages.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="Increase log verbosity (-v for INFO, -vv for DEBUG).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"SubGett3R {__version__}",
    )
    return parser


def run_passive_enumeration(
    domain: str,
    config: ScanConfig,
    *,
    output_path: Path | None = None,
    output_format: str = "txt",
    out: TextIO | None = None,
) -> int:
    """Entry point for passive enumeration (collectors implemented in v0.2.0)."""
    stream = sys.stdout if out is None else out
    logger.info(
        "Prepared passive scan for %s (timeout=%.1fs, concurrency=%d, format=%s)",
        domain,
        config.timeout_seconds,
        config.max_concurrency,
        output_format,
    )
    stream.write(f"[*] Target domain : {domain}\n")
    stream.write("[*] Mode          : passive\n")
    if output_path is not None:
        stream.write(f"[*] Output path   : {output_path} ({output_format})\n")
    stream.write(
        "[!] Passive collectors are scheduled for release v0.2.0. "
        "Validation and runtime configuration succeeded.\n"
    )
    return EXIT_OK


def run_active_enumeration(
    domain: str,
    config: ScanConfig,
    *,
    output_path: Path | None = None,
    output_format: str = "txt",
    out: TextIO | None = None,
) -> int:
    """Entry point for active enumeration (DNS engine implemented in v0.3.0)."""
    stream = sys.stdout if out is None else out
    logger.info(
        "Prepared active scan for %s (timeout=%.1fs, concurrency=%d, rate_limit=%.1f/s)",
        domain,
        config.timeout_seconds,
        config.max_concurrency,
        config.rate_limit_per_sec,
    )
    stream.write(f"[*] Target domain : {domain}\n")
    stream.write("[*] Mode          : active (authorized)\n")
    if output_path is not None:
        stream.write(f"[*] Output path   : {output_path} ({output_format})\n")
    stream.write(
        "[!] Active DNS scanning is scheduled for release v0.3.0. "
        "Validation and runtime configuration succeeded.\n"
    )
    return EXIT_OK


def _prompt_interactive(
    *,
    input_fn: Callable[[str], str],
    out: TextIO,
    err: TextIO,
) -> tuple[str, str, bool]:
    """Guide the user interactively through target domain and mode selection."""
    out.write(
        "Welcome to SubGett3R! Use this tool only on domains you own or have explicit "
        "written authorization to assess.\n\n"
    )

    while True:
        raw_domain = input_fn("Enter your target domain to begin (e.g. example.com): ")
        try:
            domain = normalize_and_validate_domain(raw_domain)
            break
        except DomainValidationError as exc:
            err.write(f"Invalid domain: {exc}\n")

    out.write("\nChoose an enumeration mode:\n")
    out.write("1. Basic Enumeration (passive — public sources only)\n")
    out.write(
        "2. Advanced Enumeration (active — sends DNS/network traffic; requires authorization)\n"
    )

    while True:
        selection = input_fn("Enter 1 or 2: ").strip()
        if selection == "1":
            return domain, "passive", False
        if selection == "2":
            confirmation = input_fn(
                f"Confirm you have authorization to run active checks on '{domain}' [y/N]: "
            ).strip()
            if confirmation.lower() in {"y", "yes"}:
                return domain, "active", True
            err.write("Active enumeration cancelled (authorization not confirmed).\n")
            return domain, "active", False
        err.write("Invalid selection. Please enter 1 or 2.\n")


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    input_fn: Callable[[str], str] = input,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """Execute the SubGett3R CLI and return a process exit code."""
    stdout = sys.stdout if out is None else out
    stderr = sys.stderr if err is None else err
    parser = build_parser()

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_ERROR

    try:
        config = load_config(
            env,
            timeout_seconds=args.timeout,
            max_concurrency=args.concurrency,
            rate_limit_per_sec=args.rate_limit,
        )
    except ConfigError as exc:
        stderr.write(f"Configuration error: {exc}\n")
        return EXIT_USAGE_ERROR

    configure_logging(
        verbosity=args.verbose,
        quiet=args.quiet,
        secrets=config.api_keys.active_secret_strings(),
    )

    output_path: Path | None = None
    if args.output is not None:
        try:
            output_path = validate_output_path(args.output)
        except OutputPathValidationError as exc:
            stderr.write(f"Invalid output path: {exc}\n")
            return EXIT_USAGE_ERROR

    if not args.no_banner and not args.quiet:
        display_banner(stdout)

    try:
        if args.domain is None:
            domain, mode, active_confirmed = _prompt_interactive(
                input_fn=input_fn,
                out=stdout,
                err=stderr,
            )
            if mode == "active" and not active_confirmed:
                return EXIT_USAGE_ERROR
        else:
            try:
                domain = normalize_and_validate_domain(args.domain)
            except DomainValidationError as exc:
                stderr.write(f"Invalid domain: {exc}\n")
                return EXIT_USAGE_ERROR

            mode = args.mode
            if mode == "active" and not args.confirm_active:
                stderr.write(
                    "Safety check: active enumeration requires --confirm-active to verify "
                    "you have authorization to probe the target domain.\n"
                )
                return EXIT_USAGE_ERROR

        if mode == "passive":
            return run_passive_enumeration(
                domain,
                config,
                output_path=output_path,
                output_format=args.output_format,
                out=stdout,
            )
        return run_active_enumeration(
            domain,
            config,
            output_path=output_path,
            output_format=args.output_format,
            out=stdout,
        )
    except (KeyboardInterrupt, EOFError):
        stderr.write("\nOperation cancelled by user.\n")
        return EXIT_INTERRUPTED


if __name__ == "__main__":
    raise SystemExit(main())
