"""Implementation of the `ocs info` subcommand."""

import argparse
import sys

from ..arp import get_interface_info, resolve_mac
from .common import add_interface_argument, ipv4_address


def register_subparser(subparsers: argparse._SubParsersAction) -> None:
    """Register the `info` subcommand."""
    parser = subparsers.add_parser(
        "info",
        help="Display network interface information and optionally resolve a host MAC",
        description="Inspect the local network interface (name, IPv4, MAC) "
        "and optionally resolve another host's MAC address via ARP.",
    )
    add_interface_argument(parser, help_text="Network interface to inspect")
    parser.add_argument(
        "--resolve",
        type=ipv4_address,
        default=None,
        metavar="IP",
        help="Resolve the MAC address of the given IPv4 host via ARP",
    )
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    """Execute the `info` subcommand."""
    try:
        info = get_interface_info(args.interface)
    except (ValueError, OSError) as exc:
        print(f"Failed to inspect interface: {exc}", file=sys.stderr)
        return 1

    print(f"Interface: {info['interface']}")
    print(f"IP:        {info['ip']}")
    print(f"MAC:       {info['mac']}")

    if args.resolve:
        try:
            mac = resolve_mac(args.resolve, interface=args.interface)
        except (ValueError, OSError) as exc:
            print(f"ARP lookup failed for {args.resolve}: {exc}", file=sys.stderr)
            return 1

        if mac is None:
            print(f"Could not resolve MAC for {args.resolve}", file=sys.stderr)
            return 1

        print(f"Resolved:  {args.resolve} -> {mac}")

    return 0
