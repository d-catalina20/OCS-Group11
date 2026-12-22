"""Implementation of the `ocs dns` subcommand."""

import argparse
import sys

from ..arp import get_interface_info
from ..dns import spoof_dns
from .common import (
    add_interface_argument,
    ipv4_address,
    non_negative_int,
    positive_int,
)


def register_subparser(subparsers: argparse._SubParsersAction) -> None:
    """Register the `dns` subcommand."""
    parser = subparsers.add_parser(
        "dns",
        help="Spoof DNS A-record queries on the network",
        description="Sniff DNS A queries and forge responses pointing targeted "
        "domains to a chosen IPv4 address (defaults to the local interface IP).",
    )
    add_interface_argument(parser)
    parser.add_argument(
        "--spoof-ip",
        type=ipv4_address,
        default=None,
        metavar="IP",
        help="IPv4 address to return in forged A records (default: local interface IP)",
    )

    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "-t",
        "--target",
        action="append",
        dest="targets",
        metavar="DOMAIN",
        help="Domain name to hijack (repeat flag to target multiple domains)",
    )
    target_group.add_argument(
        "--all",
        action="store_true",
        dest="spoof_all",
        help="Hijack all observed DNS A queries",
    )

    parser.add_argument(
        "--victim-ip",
        type=ipv4_address,
        default=None,
        metavar="IP",
        help="Only spoof DNS queries originating from this victim IPv4 address",
    )
    parser.add_argument(
        "--ttl",
        type=positive_int,
        default=60,
        metavar="SECONDS",
        help="TTL in seconds for forged DNS A records (default: 60)",
    )
    parser.add_argument(
        "--count",
        type=non_negative_int,
        default=0,
        metavar="N",
        help="Number of packets to sniff before stopping (0 = run until Ctrl+C)",
    )
    parser.add_argument(
        "--no-firewall",
        action="store_true",
        help="Skip managing iptables FORWARD DROP rules for port 53",
    )
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    """Execute the `dns` subcommand."""
    spoof_ip = args.spoof_ip
    if spoof_ip is None:
        try:
            spoof_ip = get_interface_info(args.interface)["ip"]
        except (ValueError, OSError) as exc:
            print(
                f"Failed to determine local IP for --spoof-ip: {exc}",
                file=sys.stderr,
            )
            return 1

    targets = None if args.spoof_all else args.targets
    manage_firewall = not args.no_firewall

    print("DNS configuration:")
    print(f"  Interface: {args.interface or 'auto'}")
    print(f"  Spoof IP:  {spoof_ip}")
    print(f"  Targets:   {'all' if targets is None else ', '.join(targets)}")
    print(f"  Victim IP: {args.victim_ip or 'any'}")
    print(f"  TTL:       {args.ttl}s")
    print(f"  Firewall:  {'enabled' if manage_firewall else 'disabled'}")

    try:
        spoof_dns(
            spoof_ip=spoof_ip,
            targets=targets,
            interface=args.interface,
            victim_ip=args.victim_ip,
            count=args.count,
            manage_firewall=manage_firewall,
            ttl=args.ttl,
        )
    except KeyboardInterrupt:
        print("\nDNS spoofing stopped.")
        return 0
    except (ValueError, OSError) as exc:
        print(f"DNS spoofing failed: {exc}", file=sys.stderr)
        return 1

    return 0
