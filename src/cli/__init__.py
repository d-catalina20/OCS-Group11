"""Modular CLI entry point for the OCS Tool."""

import argparse
from collections.abc import Sequence

from . import arp, dns, info
from .common import configure_logging

# Register subcommand modules here (future modules such as sslstrip or a
# combined attack orchestrator can be plugged in with a single entry).
COMMAND_MODULES = (info, arp, dns)


def build_parser() -> argparse.ArgumentParser:
    """Construct the root argument parser and register all subcommands."""
    parser = argparse.ArgumentParser(
        prog="ocs", # placeholder -> tool name TBD
        description="OCS Network Security Tool (Group 11)",
        epilog=(
            "Examples:\n"
            "  ocs info --resolve <host_ip>\n"
            "  ocs arp --run --duration 10 --interval 1 <victim_ip> <router_ip>\n"
            "  ocs dns --target <domain> --victim-ip <victim_ip>"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging",
    )
    verbosity.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress informational log output",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
        metavar="COMMAND",
    )

    for module in COMMAND_MODULES:
        module.register_subparser(subparsers)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and dispatch to the selected subcommand."""
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(verbose=args.verbose, quiet=args.quiet)
    return args.func(args)
