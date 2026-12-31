"""arpwitch - Rust-powered ARP/NDP monitor, OUI lookup, frame parser, and datafile query library."""

from __future__ import annotations

import sys

from arpwitch._arpwitch import (
    Datafile,
    OuiDatabase,
    Sniffer,
    __version__,
    cli_main,
    parse_ethernet_frame,
)

__all__ = [
    "Datafile",
    "OuiDatabase",
    "Sniffer",
    "__version__",
    "cli_main",
    "main",
    "parse_ethernet_frame",
]


def main() -> None:
    """Console script entrypoint for `arpwitch`."""
    raise SystemExit(cli_main(sys.argv))
