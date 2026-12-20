"""Tests for strict domain validation, scope enforcement, and sanitization."""

from __future__ import annotations

from pathlib import Path

import pytest

from subgett3r.validation import (
    DomainValidationError,
    OutputPathValidationError,
    is_subdomain_of,
    normalize_and_validate_domain,
    sanitize_csv_cell,
    sanitize_subdomain_candidate,
    sanitize_terminal_text,
    validate_output_path,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("  Example.COM.  ", "example.com"),
        ("sub-1.dev.example.co.uk", "sub-1.dev.example.co.uk"),
        ("https://API.Example.com/v1/health", "api.example.com"),
        ("http://example.com:8080/", "example.com"),
        ("münchen.de", "xn--mnchen-3ya.de"),
    ],
)
def test_normalize_and_validate_domain_accepts_valid_inputs(raw: str, expected: str) -> None:
    assert normalize_and_validate_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",
        "127.0.0.1",
        "192.168.1.1",
        "::1",
        "http://127.0.0.1/admin",
        "http://[::1]/",
        "ftp://example.com",
        "https://user:pass@example.com",
        "*.example.com",
        "example..com",
        "-bad.example.com",
        "bad-.example.com",
        "example.123",
        "example.com; whoami",
        "example.com | cat /etc/passwd",
        "example.com$(id)",
        "example.com\nmalicious.com",
        "example.com/path",
        "example.com:443",
        f"{'a' * 64}.example.com",
        f"{'a' * 60}.{'b' * 60}.{'c' * 60}.{'d' * 60}.{'e' * 60}.com",
    ],
)
def test_normalize_and_validate_domain_rejects_invalid_and_unsafe_inputs(raw: str) -> None:
    with pytest.raises(DomainValidationError):
        normalize_and_validate_domain(raw)


def test_is_subdomain_of_prevents_suffix_spoofing() -> None:
    assert is_subdomain_of("example.com", "example.com") is True
    assert is_subdomain_of("api.example.com", "example.com") is True
    assert is_subdomain_of("a.b.example.com", "example.com") is True
    assert is_subdomain_of("notexample.com", "example.com") is False
    assert is_subdomain_of("example.com.evil.org", "example.com") is False
    assert is_subdomain_of("invalid domain", "example.com") is False


def test_sanitize_subdomain_candidate_handles_ct_wildcards_and_scope() -> None:
    assert sanitize_subdomain_candidate("*.api.example.com", "example.com") == "api.example.com"
    assert sanitize_subdomain_candidate("DEV.Example.com.", "example.com") == "dev.example.com"
    assert sanitize_subdomain_candidate("*.evil-example.com", "example.com") is None
    assert sanitize_subdomain_candidate("*.*.example.com", "example.com") is None
    assert sanitize_subdomain_candidate("https://api.example.com", "example.com") is None
    assert sanitize_subdomain_candidate("api.example.com\x00", "example.com") is None


def test_validate_output_path_enforces_safety_and_base_dir(tmp_path: Path) -> None:
    safe_file = tmp_path / "results.txt"
    assert validate_output_path(str(safe_file), base_dir=tmp_path) == safe_file.resolve()

    with pytest.raises(OutputPathValidationError):
        validate_output_path("", base_dir=tmp_path)

    with pytest.raises(OutputPathValidationError):
        validate_output_path("out\x00.txt", base_dir=tmp_path)

    with pytest.raises(OutputPathValidationError):
        validate_output_path(str(tmp_path), base_dir=tmp_path)

    escaped = tmp_path / ".." / "escape.txt"
    with pytest.raises(OutputPathValidationError):
        validate_output_path(str(escaped), base_dir=tmp_path)


def test_sanitize_terminal_text_strips_ansi_and_controls() -> None:
    raw = "\x1b[31mEvil Title\x1b[0m\r\n\tInjected"
    assert sanitize_terminal_text(raw) == "Evil Title Injected"
    assert sanitize_terminal_text("a" * 30, max_length=10) == "aaaaaaa..."


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("api.example.com", "api.example.com"),
        ("=CMD|' /C calc'!A0", "'=CMD|' /C calc'!A0"),
        ("+2+3", "'+2+3"),
        ("-2+3", "'-2+3"),
        ("@SUM(A1:A2)", "'@SUM(A1:A2)"),
        ("\tpayload", "'\tpayload"),
    ],
)
def test_sanitize_csv_cell_neutralizes_formulas(raw: str, expected: str) -> None:
    assert sanitize_csv_cell(raw) == expected
