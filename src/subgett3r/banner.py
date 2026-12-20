"""CLI banner rendering with safe terminal-encoding fallback."""

from __future__ import annotations

import sys
from typing import TextIO

from subgett3r import __version__

UNICODE_BANNER = f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║   ███████╗██╗   ██╗██████╗  ██████╗ ███████╗████████╗████████╗██████╗ ██████╗║
║   ██╔════╝██║   ██║██╔══██╗██╔════╝ ██╔════╝╚══██╔══╝╚══██╔══╝╚════██╗██╔══██║
║   ███████╗██║   ██║██████╔╝██║  ███╗█████╗     ██║      ██║    █████╔╝██████╔╝
║   ╚════██║██║   ██║██╔══██╗██║   ██║██╔══╝     ██║      ██║    ╚═══██╗██╔══██║
║   ███████║╚██████╔╝██████╔╝╚██████╔╝███████╗   ██║      ██║   ██████╔╝██║  ██║
║   ╚══════╝ ╚═════╝ ╚═════╝  ╚═════╝ ╚══════╝   ╚═╝      ╚═╝   ╚═════╝ ╚═╝  ██║
║                                                                              ║
║                            Made by: @0xtkmo on Twitter                       ║
║                          MohamedAbdelhamid0 on GitHub                        ║
║                                  Version: {__version__:<10}                         ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

ASCII_FALLBACK_BANNER = f"""
+------------------------------------------------------------------------------+
|                                  SubGett3R                                   |
|                          Made by: @0xtkmo on Twitter                         |
|                         MohamedAbdelhamid0 on GitHub                         |
|                                 Version: {__version__:<10}                          |
+------------------------------------------------------------------------------+
"""


def get_banner(encoding: str | None = None) -> str:
    """Return Unicode banner if supported by encoding, otherwise ASCII fallback."""
    target_encoding = encoding or "utf-8"
    try:
        UNICODE_BANNER.encode(target_encoding)
    except (LookupError, UnicodeEncodeError):
        return ASCII_FALLBACK_BANNER
    return UNICODE_BANNER


def display_banner(stream: TextIO | None = None) -> None:
    """Write the SubGett3R banner to the given output stream (defaults to stdout)."""
    target = sys.stdout if stream is None else stream
    encoding = getattr(target, "encoding", None)
    target.write(get_banner(encoding) + "\n")
