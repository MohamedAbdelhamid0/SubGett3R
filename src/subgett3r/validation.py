"""Strict input validation, scope enforcement, and output sanitization."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

MAX_DOMAIN_LENGTH = 253
MAX_LABEL_LENGTH = 63

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$")
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_FORBIDDEN_RAW_CHARS = set(" \t\r\n;|&$`<>(){}\\'\"*?#@!")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class DomainValidationError(ValueError):
    """Raised when a domain name fails strict RFC/security validation."""


class OutputPathValidationError(ValueError):
    """Raised when an output file path fails safety validation."""


def _is_ip_literal(value: str) -> bool:
    """Return True if value is an IPv4 or IPv6 address literal."""
    candidate = value.strip("[]")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def normalize_and_validate_domain(raw: str) -> str:
    """Validate and normalize a target domain to lowercase ASCII (punycode).

    Accepts bare domains (e.g. ``Example.COM.``) or ``http(s)://`` URLs without
    credentials, and rejects IP literals, single-label hostnames, wildcards,
    control characters, and shell metacharacters.
    """
    if not isinstance(raw, str):
        raise DomainValidationError("Domain must be a string.")

    cleaned = raw.strip()
    if not cleaned:
        raise DomainValidationError("Domain cannot be empty.")

    if _CONTROL_CHARS_RE.search(cleaned):
        raise DomainValidationError("Domain contains forbidden control characters.")

    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise DomainValidationError(
                f"Unsupported URL scheme '{parsed.scheme}'. Provide a bare domain or http(s) URL."
            )
        if parsed.username is not None or parsed.password is not None:
            raise DomainValidationError("URL credentials are not permitted.")
        if parsed.hostname is None:
            raise DomainValidationError("URL does not contain a valid hostname.")
        host = parsed.hostname
    else:
        if any(ch in _FORBIDDEN_RAW_CHARS for ch in cleaned):
            raise DomainValidationError("Domain contains invalid characters.")
        if "/" in cleaned or ":" in cleaned:
            raise DomainValidationError(
                "Bare domain must not include paths or ports (use a clean domain name)."
            )
        host = cleaned

    if host.endswith("."):
        host = host[:-1]

    if not host:
        raise DomainValidationError("Domain cannot be empty.")

    if _is_ip_literal(host):
        raise DomainValidationError("IP addresses are not valid target domains.")

    if any(ch in _FORBIDDEN_RAW_CHARS for ch in host):
        raise DomainValidationError("Domain contains invalid characters.")

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise DomainValidationError("Domain failed IDNA/punycode normalization.") from exc

    if len(ascii_host) > MAX_DOMAIN_LENGTH:
        raise DomainValidationError(
            f"Domain exceeds maximum RFC length of {MAX_DOMAIN_LENGTH} characters."
        )

    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise DomainValidationError("Domain must include at least one dot (e.g. example.com).")

    for label in labels:
        if not label or len(label) > MAX_LABEL_LENGTH or not _LABEL_RE.fullmatch(label):
            raise DomainValidationError(f"Invalid DNS label: '{label}'.")

    tld = labels[-1]
    if not _TLD_RE.fullmatch(tld):
        raise DomainValidationError(f"Invalid top-level domain: '{tld}'.")

    return ascii_host


def is_subdomain_of(candidate: str, root_domain: str) -> bool:
    """Return True if candidate is equal to or strictly under root_domain."""
    normalized_root = normalize_and_validate_domain(root_domain)
    try:
        normalized_candidate = normalize_and_validate_domain(candidate)
    except DomainValidationError:
        return False

    return normalized_candidate == normalized_root or normalized_candidate.endswith(
        f".{normalized_root}"
    )


def sanitize_subdomain_candidate(raw: str, root_domain: str) -> str | None:
    """Normalize an untrusted passive/active candidate and verify strict scope.

    Strips leading wildcard prefixes (``*.``) commonly found in Certificate
    Transparency records and returns ``None`` for out-of-scope or malformed entries.
    """
    if not isinstance(raw, str):
        return None

    candidate = raw.strip().lower()
    if not candidate or _CONTROL_CHARS_RE.search(candidate):
        return None

    if candidate.startswith("*."):
        candidate = candidate[2:]

    if "*" in candidate or "://" in candidate:
        return None

    normalized_root = normalize_and_validate_domain(root_domain)
    try:
        normalized = normalize_and_validate_domain(candidate)
    except DomainValidationError:
        return None

    if normalized == normalized_root or normalized.endswith(f".{normalized_root}"):
        return normalized
    return None


def validate_output_path(raw_path: str, base_dir: Path | None = None) -> Path:
    """Validate an output file path and optionally enforce a base directory boundary."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise OutputPathValidationError("Output path cannot be empty.")

    if "\x00" in raw_path or _CONTROL_CHARS_RE.search(raw_path):
        raise OutputPathValidationError("Output path contains forbidden control characters.")

    candidate = Path(raw_path).expanduser()
    resolved = candidate.resolve()

    if base_dir is not None:
        resolved_base = base_dir.expanduser().resolve()
        try:
            resolved.relative_to(resolved_base)
        except ValueError as exc:
            raise OutputPathValidationError(
                "Output path escapes the permitted base directory."
            ) from exc

    if resolved.exists() and resolved.is_dir():
        raise OutputPathValidationError("Output path must be a file, not a directory.")

    return resolved


def sanitize_terminal_text(text: str, max_length: int = 256) -> str:
    """Strip ANSI escape sequences and control chars from untrusted external text."""
    without_ansi = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _CONTROL_CHARS_RE.sub(" ", without_ansi)
    collapsed = " ".join(cleaned.split())
    if len(collapsed) > max_length:
        return f"{collapsed[: max_length - 3]}..."
    return collapsed


def sanitize_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula injection in CSV cell values."""
    if value and value[0] in _CSV_FORMULA_PREFIXES:
        return f"'{value}"
    return value
