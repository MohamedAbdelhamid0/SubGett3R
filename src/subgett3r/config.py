"""Secure environment-based configuration with secret isolation and bounds checking."""

from __future__ import annotations

import hmac
import math
import os
from collections.abc import Mapping
from dataclasses import dataclass, field

from subgett3r import __version__

MIN_TIMEOUT_SECONDS = 1.0
MAX_TIMEOUT_SECONDS = 60.0
DEFAULT_TIMEOUT_SECONDS = 10.0

MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 200
DEFAULT_CONCURRENCY = 20

MIN_RATE_LIMIT = 0.5
MAX_RATE_LIMIT = 100.0
DEFAULT_RATE_LIMIT = 10.0

MIN_RESPONSE_BYTES = 1024
MAX_RESPONSE_BYTES = 20 * 1024 * 1024
DEFAULT_RESPONSE_BYTES = 5 * 1024 * 1024

REDACTED_PLACEHOLDER = "***REDACTED***"


class ConfigError(ValueError):
    """Raised when configuration values are malformed or out of safe bounds."""


class SecretValue:
    """Wrapper for sensitive credentials that prevents accidental printing/logging."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def get_secret_value(self) -> str:
        """Return the underlying secret string for explicit authenticated use."""
        return self._value

    def __str__(self) -> str:
        return REDACTED_PLACEHOLDER

    def __repr__(self) -> str:
        return f"SecretValue({REDACTED_PLACEHOLDER!r})"

    def __bool__(self) -> bool:
        return bool(self._value)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SecretValue):
            return NotImplemented
        return hmac.compare_digest(self._value, other._value)

    def __hash__(self) -> int:
        return hash(self._value)


@dataclass(frozen=True)
class ApiKeys:
    """Optional third-party API credentials loaded exclusively from environment."""

    virustotal: SecretValue | None = None
    securitytrails: SecretValue | None = None
    shodan: SecretValue | None = None

    def active_secret_strings(self) -> tuple[str, ...]:
        """Return raw non-empty secret strings for log redaction registration."""
        secrets: list[str] = []
        for item in (self.virustotal, self.securitytrails, self.shodan):
            if item is not None:
                raw = item.get_secret_value()
                if raw:
                    secrets.append(raw)
        return tuple(secrets)

    def configured_providers(self) -> tuple[str, ...]:
        """Return names of API-key providers currently configured."""
        providers: list[str] = []
        if self.virustotal:
            providers.append("virustotal")
        if self.securitytrails:
            providers.append("securitytrails")
        if self.shodan:
            providers.append("shodan")
        return tuple(providers)


@dataclass(frozen=True)
class ScanConfig:
    """Immutable runtime settings with safety bounds enforced."""

    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_concurrency: int = DEFAULT_CONCURRENCY
    rate_limit_per_sec: float = DEFAULT_RATE_LIMIT
    max_response_bytes: int = DEFAULT_RESPONSE_BYTES
    user_agent: str = f"SubGett3R/{__version__}"
    api_keys: ApiKeys = field(default_factory=ApiKeys)


def _parse_bounded_float(
    name: str,
    raw: float | str,
    minimum: float,
    maximum: float,
) -> float:
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{name} must be a valid number.") from exc

    if not math.isfinite(value) or value < minimum or value > maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}.")
    return value


def _parse_bounded_int(
    name: str,
    raw: int | str,
    minimum: int,
    maximum: int,
) -> int:
    if isinstance(raw, bool):
        raise ConfigError(f"{name} must be an integer.")
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{name} must be an integer.") from exc

    if value < minimum or value > maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}.")
    return value


def _read_optional_secret(env: Mapping[str, str], var_name: str) -> SecretValue | None:
    raw = env.get(var_name, "").strip()
    return SecretValue(raw) if raw else None


def load_config(
    env: Mapping[str, str] | None = None,
    *,
    timeout_seconds: float | None = None,
    max_concurrency: int | None = None,
    rate_limit_per_sec: float | None = None,
    max_response_bytes: int | None = None,
) -> ScanConfig:
    """Build a validated ScanConfig from environment variables and CLI overrides."""
    source = os.environ if env is None else env

    raw_timeout: float | str = (
        timeout_seconds
        if timeout_seconds is not None
        else source.get("SUBGETT3R_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)
    )
    raw_concurrency: int | str = (
        max_concurrency
        if max_concurrency is not None
        else source.get("SUBGETT3R_MAX_CONCURRENCY", DEFAULT_CONCURRENCY)
    )
    raw_rate_limit: float | str = (
        rate_limit_per_sec
        if rate_limit_per_sec is not None
        else source.get("SUBGETT3R_RATE_LIMIT_PER_SEC", DEFAULT_RATE_LIMIT)
    )
    raw_max_bytes: int | str = (
        max_response_bytes
        if max_response_bytes is not None
        else source.get("SUBGETT3R_MAX_RESPONSE_BYTES", DEFAULT_RESPONSE_BYTES)
    )

    api_keys = ApiKeys(
        virustotal=_read_optional_secret(source, "SUBGETT3R_VT_API_KEY"),
        securitytrails=_read_optional_secret(source, "SUBGETT3R_SECURITYTRAILS_API_KEY"),
        shodan=_read_optional_secret(source, "SUBGETT3R_SHODAN_API_KEY"),
    )

    return ScanConfig(
        timeout_seconds=_parse_bounded_float(
            "timeout_seconds", raw_timeout, MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS
        ),
        max_concurrency=_parse_bounded_int(
            "max_concurrency", raw_concurrency, MIN_CONCURRENCY, MAX_CONCURRENCY
        ),
        rate_limit_per_sec=_parse_bounded_float(
            "rate_limit_per_sec", raw_rate_limit, MIN_RATE_LIMIT, MAX_RATE_LIMIT
        ),
        max_response_bytes=_parse_bounded_int(
            "max_response_bytes", raw_max_bytes, MIN_RESPONSE_BYTES, MAX_RESPONSE_BYTES
        ),
        api_keys=api_keys,
    )
