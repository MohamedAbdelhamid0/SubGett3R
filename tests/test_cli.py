"""Tests for SubGett3R CLI flags, interactive flow, and safety guardrails."""

from __future__ import annotations

import io
from pathlib import Path

from subgett3r.banner import get_banner
from subgett3r.cli import EXIT_INTERRUPTED, EXIT_OK, EXIT_USAGE_ERROR, main


def test_cli_passive_mode_valid_domain_succeeds() -> None:
    out = io.StringIO()
    err = io.StringIO()

    code = main(["-d", "Example.COM", "--no-banner"], env={}, out=out, err=err)

    assert code == EXIT_OK
    assert "example.com" in out.getvalue()
    assert "passive" in out.getvalue()
    assert err.getvalue() == ""


def test_cli_rejects_invalid_domain() -> None:
    out = io.StringIO()
    err = io.StringIO()

    code = main(["-d", "example.com;rm -rf /", "--no-banner"], env={}, out=out, err=err)

    assert code == EXIT_USAGE_ERROR
    assert "Invalid domain" in err.getvalue()


def test_cli_active_mode_requires_explicit_confirmation() -> None:
    out = io.StringIO()
    err = io.StringIO()

    code_without = main(
        ["-d", "example.com", "--mode", "active", "--no-banner"],
        env={},
        out=out,
        err=err,
    )
    assert code_without == EXIT_USAGE_ERROR
    assert "--confirm-active" in err.getvalue()

    out_confirmed = io.StringIO()
    err_confirmed = io.StringIO()
    code_with = main(
        ["-d", "example.com", "--mode", "active", "--confirm-active", "--no-banner"],
        env={},
        out=out_confirmed,
        err=err_confirmed,
    )
    assert code_with == EXIT_OK
    assert "active (authorized)" in out_confirmed.getvalue()


def test_cli_interactive_mode_retries_invalid_domain_and_runs_passive() -> None:
    inputs = iter(["not a domain", "Example.com", "1"])
    out = io.StringIO()
    err = io.StringIO()

    code = main(["--no-banner"], env={}, input_fn=lambda _: next(inputs), out=out, err=err)

    assert code == EXIT_OK
    assert "Invalid domain" in err.getvalue()
    assert "example.com" in out.getvalue()


def test_cli_interactive_mode_cancels_unconfirmed_active_scan() -> None:
    inputs = iter(["example.com", "2", "n"])
    out = io.StringIO()
    err = io.StringIO()

    code = main(["--no-banner"], env={}, input_fn=lambda _: next(inputs), out=out, err=err)

    assert code == EXIT_USAGE_ERROR
    assert "cancelled" in err.getvalue().lower()


def test_cli_handles_keyboard_interrupt_gracefully() -> None:
    out = io.StringIO()
    err = io.StringIO()

    def raise_interrupt(_: str) -> str:
        raise KeyboardInterrupt

    code = main(["--no-banner"], env={}, input_fn=raise_interrupt, out=out, err=err)

    assert code == EXIT_INTERRUPTED
    assert "cancelled" in err.getvalue().lower()


def test_cli_rejects_invalid_output_directory(tmp_path: Path) -> None:
    out = io.StringIO()
    err = io.StringIO()

    code = main(["-d", "example.com", "-o", str(tmp_path), "--no-banner"], env={}, out=out, err=err)

    assert code == EXIT_USAGE_ERROR
    assert "Invalid output path" in err.getvalue()


def test_banner_falls_back_to_ascii_for_limited_encodings() -> None:
    ascii_banner = get_banner("ascii")
    assert "SubGett3R" in ascii_banner
    assert ascii_banner.isascii()

    utf8_banner = get_banner("utf-8")
    assert "MohamedAbdelhamid0" in utf8_banner
