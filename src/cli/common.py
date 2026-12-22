"""Shared CLI argument validators, option helpers, and logging setup."""

import argparse
import ipaddress
import logging
import math
import re

_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def ipv4_address(value: str) -> str:
    """Validate an IPv4 address string for argparse."""
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid IPv4 address: {value!r}"
        ) from exc


def mac_address(value: str) -> str:
    """Validate a colon-separated MAC address string for argparse."""
    if not _MAC_RE.match(value):
        raise argparse.ArgumentTypeError(
            f"invalid MAC address: {value!r} (expected format aa:bb:cc:dd:ee:ff)"
        )
    return value.lower()


def positive_float(value: str) -> float:
    """Validate a finite, strictly positive floating-point number."""
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid number: {value!r}"
        ) from exc

    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError(
            f"value must be positive, got {value!r}"
        )
    return parsed


def positive_int(value: str) -> int:
    """Validate a strictly positive integer."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid integer: {value!r}"
        ) from exc

    if parsed <= 0:
        raise argparse.ArgumentTypeError(
            f"value must be positive, got {value!r}"
        )
    return parsed


def non_negative_int(value: str) -> int:
    """Validate an integer greater than or equal to zero."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid integer: {value!r}"
        ) from exc

    if parsed < 0:
        raise argparse.ArgumentTypeError(
            f"value must be non-negative, got {value!r}"
        )
    return parsed


def add_interface_argument(
    parser: argparse.ArgumentParser,
    help_text: str = "Network interface to use (auto-detected by default)",
) -> None:
    """Register the shared -i/--interface option on a subparser."""
    parser.add_argument(
        "-i",
        "--interface",
        default=None,
        help=help_text,
    )


def configure_logging(verbose: bool = False, quiet: bool = False) -> None:
    """Configure root CLI logging output."""
    if verbose:
        level = logging.DEBUG
    elif quiet:
        level = logging.WARNING
    else:
        level = logging.INFO

    logging.basicConfig(
        level=level,
        format="[%(levelname)s] %(message)s",
        force=True,
    )
