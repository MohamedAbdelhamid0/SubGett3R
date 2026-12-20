"""Tests for environment configuration, bounds checks, and secret redaction."""

from __future__ import annotations

import logging

import pytest

from subgett3r.config import REDACTED_PLACEHOLDER, ConfigError, SecretValue, load_config
from subgett3r.logging_utils import SecretRedactingFilter, configure_logging


def test_secret_value_never_exposes_plaintext_in_str_or_repr() -> None:
    secret = SecretValue("super-secret-api-key-123")
    assert str(secret) == REDACTED_PLACEHOLDER
    assert "super-secret-api-key-123" not in repr(secret)
    assert secret.get_secret_value() == "super-secret-api-key-123"
    assert secret == SecretValue("super-secret-api-key-123")
    assert secret != SecretValue("other-key")


def test_load_config_reads_env_and_tracks_configured_providers() -> None:
    env = {
        "SUBGETT3R_VT_API_KEY": "vt-key-secret",
        "SUBGETT3R_SHODAN_API_KEY": "  shodan-secret  ",
        "SUBGETT3R_TIMEOUT_SECONDS": "15.5",
        "SUBGETT3R_MAX_CONCURRENCY": "40",
        "SUBGETT3R_RATE_LIMIT_PER_SEC": "25.0",
    }
    config = load_config(env)

    assert config.timeout_seconds == 15.5
    assert config.max_concurrency == 40
    assert config.rate_limit_per_sec == 25.0
    assert config.api_keys.configured_providers() == ("virustotal", "shodan")
    assert config.api_keys.active_secret_strings() == ("vt-key-secret", "shodan-secret")
    assert "vt-key-secret" not in repr(config)
    assert "shodan-secret" not in repr(config)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout_seconds": 0.1},
        {"timeout_seconds": 999.0},
        {"timeout_seconds": float("nan")},
        {"max_concurrency": 0},
        {"max_concurrency": 5000},
        {"rate_limit_per_sec": 0.0},
        {"rate_limit_per_sec": 1000.0},
        {"max_response_bytes": 10},
    ],
)
def test_load_config_rejects_out_of_bounds_values(kwargs: dict[str, object]) -> None:
    with pytest.raises(ConfigError):
        load_config({}, **kwargs)  # type: ignore[arg-type]


def test_secret_redacting_filter_scrubs_msg_and_args() -> None:
    sample_value = "redacted-test-value-987654321"
    redactor = SecretRedactingFilter([sample_value])

    record = logging.LogRecord(
        name="subgett3r.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Request failed with header Authorization=%s and raw " + sample_value,
        args=(sample_value,),
        exc_info=None,
    )
    assert redactor.filter(record) is True
    rendered = record.getMessage()
    assert sample_value not in rendered
    assert REDACTED_PLACEHOLDER in rendered


def test_configure_logging_applies_level_and_redaction() -> None:
    logger = configure_logging(verbosity=2, secrets=["my-secret-token"])
    assert logger.level == logging.DEBUG
    assert len(logger.handlers) == 1
    assert any(isinstance(f, SecretRedactingFilter) for f in logger.handlers[0].filters)
