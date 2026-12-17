
import argparse

from .arp import get_interface_info, build_arp_reply, run_arp_experiment

def main():
    parser = argparse.ArgumentParser(
        description="OCS Network Security Tool"
    )

    # Register subcommands
    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    # INFO SUBCOMMAND
    info_parser = subparsers.add_parser(
        "info",
        help="Display network interface information"
    )

    info_parser.add_argument(
        "--interface",
        default=None,
        help="Network interface to inspect"
    )

    # ARP SUBCOMMAND
    arp_parser = subparsers.add_parser(
        "arp",
        help="ARP module"
    )

    arp_parser.add_argument(
        "--interface",
        default=None,
        help="Network interface (auto-detected by default)"
    )

    arp_parser.add_argument(
        "--advertised-mac",
        default=None,
        help="MAC address to advertise (default: local interface MAC)"
    )

    arp_parser.add_argument(
        "victim_ip",
        help="IP address of the target"
    )

    arp_parser.add_argument(
        "impersonation_ip",
        help="IP address to impersonate"
    )

    arp_parser.add_argument(
        "--run",
        action="store_true",
        help="Run a controlled ARP experiment instead of previewing the packet",
    )

    arp_parser.add_argument(
        "--duration",
        type=float,
        default=2.0,
        help="Experiment duration in seconds (default: 2)",
    )

    arp_parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Seconds between ARP updates (default: 1)",
    )

    # Parse AFTER all arguments have been registered
    args = parser.parse_args()

    # Execute the selected subcommand
    if args.command == "info":
        info = get_interface_info(args.interface)

        print(f"Interface: {info['interface']}")
        print(f"IP:        {info['ip']}")
        print(f"MAC:       {info['mac']}")

    elif args.command == "arp":
        print("ARP configuration:")
        print(f"Interface:        {args.interface or 'auto'}")
        print(f"Victim IP:        {args.victim_ip}")
        print(f"Impersonation IP: {args.impersonation_ip}")
        print(f"Advertised MAC:   {args.advertised_mac or 'local MAC'}")

        if args.run:
            if args.duration <= 0:
                arp_parser.error("--duration must be positive")

            try:
                run_arp_experiment(
                    router_ip=args.impersonation_ip,
                    victim_ip=args.victim_ip,
                    interface=args.interface,
                    duration=args.duration,
                    advertised_mac=args.advertised_mac,
                )
            except KeyboardInterrupt:
                print("\nExperiment interrupted.")
            except (ValueError, OSError) as exc:
                arp_parser.exit(1, f"ARP experiment failed: {exc}\n")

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
                arp_parser.exit(1, f"ARP preview failed: {exc}\n")

if __name__ == "__main__":
    main()
