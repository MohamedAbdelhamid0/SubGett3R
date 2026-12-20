"""Structured logging with automatic secret redaction."""

from __future__ import annotations

import logging
from collections.abc import Iterable

from subgett3r.config import REDACTED_PLACEHOLDER


class SecretRedactingFilter(logging.Filter):
    """Logging filter that scrubs known secret strings from log records."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self._secrets: tuple[str, ...] = tuple(s for s in secrets if s)

    def _redact(self, text: str) -> str:
        redacted = text
        for secret in self._secrets:
            if secret in redacted:
                redacted = redacted.replace(secret, REDACTED_PLACEHOLDER)
        return redacted

    def filter(self, record: logging.LogRecord) -> bool:
        if not self._secrets:
            return True

        if isinstance(record.msg, str):
            record.msg = self._redact(record.msg)

        if isinstance(record.args, tuple):
            record.args = tuple(
                self._redact(arg) if isinstance(arg, str) else arg for arg in record.args
            )
        elif isinstance(record.args, dict):
            record.args = {
                key: self._redact(val) if isinstance(val, str) else val
                for key, val in record.args.items()
            }

        return True


def configure_logging(
    *,
    verbosity: int = 0,
    quiet: bool = False,
    secrets: Iterable[str] = (),
) -> logging.Logger:
    """Configure and return the root SubGett3R logger with secret redaction."""
    logger = logging.getLogger("subgett3r")

    if quiet:
        level = logging.ERROR
    elif verbosity >= 2:
        level = logging.DEBUG
    elif verbosity == 1:
        level = logging.INFO
    else:
        level = logging.WARNING

    logger.setLevel(level)
    logger.handlers.clear()
    logger.propagate = False

    handler = logging.StreamHandler()
    handler.setLevel(level)
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
    )
    handler.addFilter(SecretRedactingFilter(secrets))
    logger.addHandler(handler)
    return logger
