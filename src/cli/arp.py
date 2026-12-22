"""Implementation of the `ocs arp` subcommand."""

import argparse
import sys

from ..arp import build_arp_reply, get_interface_info, run_arp_experiment
from .common import (
    add_interface_argument,
    ipv4_address,
    mac_address,
    positive_float,
)


def register_subparser(subparsers: argparse._SubParsersAction) -> None:
    """Register the `arp` subcommand."""
    parser = subparsers.add_parser(
        "arp",
        help="Preview or run an ARP spoofing experiment",
        description="Build and preview a spoofed ARP reply, or run a timed "
        "ARP poisoning experiment with automatic restoration on exit.",
    )
    add_interface_argument(parser)
    parser.add_argument(
        "--advertised-mac",
        type=mac_address,
        default=None,
        metavar="MAC",
        help="MAC address to advertise (default: local interface MAC)",
    )
    parser.add_argument(
        "victim_ip",
        type=ipv4_address,
        help="IPv4 address of the target victim host",
    )
    parser.add_argument(
        "impersonation_ip",
        type=ipv4_address,
        help="IPv4 address to impersonate (e.g., gateway/router IP)",
    )
    parser.add_argument(
        "--run",
        action="store_true",
        help="Run a controlled ARP experiment instead of previewing the packet",
    )
    parser.add_argument(
        "--duration",
        type=positive_float,
        default=2.0,
        metavar="SECONDS",
        help="Experiment duration in seconds (default: 2.0)",
    )
    parser.add_argument(
        "--interval",
        type=positive_float,
        default=1.0,
        metavar="SECONDS",
        help="Seconds between ARP updates (default: 1.0)",
    )
    parser.set_defaults(func=run)


def _validate_targets(args: argparse.Namespace) -> str | None:
    """Validate victim_ip and impersonation_ip against each other and local IP."""
    if args.victim_ip == args.impersonation_ip:
        return (
            f"victim_ip and impersonation_ip must be different (both are {args.victim_ip}).\n"
            "Hint: pass the target victim IP first and the host or gateway IP to impersonate second."
        )

    try:
        info = get_interface_info(args.interface)
    except (ValueError, OSError) as exc:
        return f"Failed to inspect interface: {exc}"

    local_ip = info["ip"]
    iface_name = info["interface"]

    if args.victim_ip == local_ip:
        return (
            f"victim_ip ({args.victim_ip}) is this host's own IP on {iface_name}.\n"
            "Hint: victim_ip must be another host on the LAN."
        )

    if args.impersonation_ip == local_ip:
        return (
            f"impersonation_ip ({args.impersonation_ip}) is this host's own IP on {iface_name}.\n"
            "Hint: impersonation_ip should be the gateway or another host you want to impersonate; "
            "your local MAC is advertised automatically by default."
        )

    return None


def run(args: argparse.Namespace) -> int:
    """Execute the `arp` subcommand."""
    validation_error = _validate_targets(args)
    if validation_error is not None:
        print(f"ARP configuration error: {validation_error}", file=sys.stderr)
        return 1

    print("ARP configuration:")
    print(f"  Interface:        {args.interface or 'auto'}")
    print(f"  Victim IP:        {args.victim_ip}")
    print(f"  Impersonation IP: {args.impersonation_ip}")
    print(f"  Advertised MAC:   {args.advertised_mac or 'local MAC'}")

    if args.run:
        print(f"  Duration:         {args.duration}s")
        print(f"  Interval:         {args.interval}s")

        try:
            run_arp_experiment(
                router_ip=args.impersonation_ip,
                victim_ip=args.victim_ip,
                interface=args.interface,
                duration=args.duration,
                advertised_mac=args.advertised_mac,
                interval=args.interval,
            )
        except KeyboardInterrupt:
            print("\nARP experiment interrupted.")
            return 0
        except (ValueError, OSError) as exc:
            print(f"ARP experiment failed: {exc}", file=sys.stderr)
            return 1
    else:
        try:
            packet = build_arp_reply(
                claimed_ip=args.impersonation_ip,
                target_ip=args.victim_ip,
                interface=args.interface,
                advertised_mac=args.advertised_mac,
            )
            packet.show()
        except (ValueError, OSError) as exc:
            print(f"ARP preview failed: {exc}", file=sys.stderr)
            return 1

    return 0
