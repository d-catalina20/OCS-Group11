import unittest
from unittest.mock import patch

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, IPv6, UDP

from src.dns import (
    build_dns_response,
    dns_drop_specs,
    is_dns_query,
    matches_target,
    normalize_domain,
    spoof_dns,
)


class _FakeInterface:
    """Simulates a Scapy NetworkInterface object that must be stringified."""

    def __init__(self, name):
        self._name = name

    def __str__(self):
        return self._name


def _make_dns_query(qname="example.test.", qtype="A", qr=0):
    return (
        Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66")
        / IP(src="192.168.100.10", dst="192.168.100.1")
        / UDP(sport=54321, dport=53)
        / DNS(id=0x1234, qr=qr, qd=DNSQR(qname=qname, qtype=qtype))
    )


class TestDnsSpoofing(unittest.TestCase):

    def test_normalize_domain(self):
        self.assertEqual(normalize_domain(b"Example.TEST."), "example.test")
        self.assertEqual(normalize_domain("sub.example.test."), "sub.example.test")
        self.assertEqual(normalize_domain("example.test"), "example.test")

    def test_matches_target(self):
        packet = _make_dns_query("Example.Test.")
        self.assertTrue(matches_target(packet, ["example.test"]))
        self.assertTrue(matches_target(packet, ["EXAMPLE.TEST."]))
        self.assertFalse(matches_target(packet, ["other.test"]))
        self.assertTrue(matches_target(packet, None))

    def test_is_dns_query_filters_non_a_and_non_ipv4(self):
        self.assertTrue(is_dns_query(_make_dns_query(qtype="A", qr=0)))
        self.assertFalse(is_dns_query(_make_dns_query(qtype="A", qr=1)))
        self.assertFalse(is_dns_query(_make_dns_query(qtype="AAAA", qr=0)))

        ipv6_query = (
            Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66")
            / IPv6(src="fe80::1", dst="fe80::2")
            / UDP(sport=54321, dport=53)
            / DNS(id=0x1234, qr=0, qd=DNSQR(qname="example.test.", qtype="A"))
        )
        self.assertFalse(is_dns_query(ipv6_query))

    @patch("src.dns.get_if_hwaddr", return_value="de:ad:be:ef:00:01")
    def test_build_dns_response(self, mock_hwaddr):
        query = _make_dns_query("example.test.")
        response = build_dns_response(
            query, spoof_ip="192.168.100.20", ttl=120, interface="eth0"
        )

        self.assertEqual(response[Ether].src, "de:ad:be:ef:00:01")
        self.assertEqual(response[Ether].dst, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(response[IP].src, "192.168.100.1")
        self.assertEqual(response[IP].dst, "192.168.100.10")
        self.assertEqual(response[UDP].sport, 53)
        self.assertEqual(response[UDP].dport, 54321)
        self.assertEqual(response[DNS].id, 0x1234)
        self.assertEqual(response[DNS].qr, 1)
        self.assertEqual(response[DNS].aa, 1)
        self.assertEqual(response[DNSRR].rdata, "192.168.100.20")
        self.assertEqual(response[DNSRR].ttl, 120)

    def test_dns_drop_specs_stringifies_interface(self):
        specs = dns_drop_specs(
            interface=_FakeInterface("eth0"), victim_ip="192.168.100.10"
        )
        self.assertEqual(
            specs,
            [
                ["-i", "eth0", "-s", "192.168.100.10", "-p", "udp", "--dport", "53", "-j", "DROP"],
                ["-i", "eth0", "-s", "192.168.100.10", "-p", "tcp", "--dport", "53", "-j", "DROP"],
            ],
        )
        for spec in specs:
            self.assertTrue(all(isinstance(arg, str) for arg in spec))

    @patch("src.dns.teardown_dns_intercept")
    @patch("src.dns.setup_dns_intercept")
    @patch("src.dns.install_signal_handlers")
    @patch("src.dns.get_if_hwaddr", return_value="de:ad:be:ef:00:01")
    @patch("src.dns.sendp")
    @patch("src.dns.sniff")
    def test_spoof_dns_handles_packets_and_tears_down(
        self,
        mock_sniff,
        mock_sendp,
        mock_hwaddr,
        mock_signals,
        mock_setup_fw,
        mock_teardown_fw,
    ):
        def fake_sniff(*, iface, filter, prn, store, count):
            self.assertEqual(iface, "eth0")
            self.assertEqual(filter, "udp dst port 53 and src host 192.168.100.10")
            self.assertFalse(store)
            self.assertEqual(count, 3)

            # Matching A query -> should be spoofed
            prn(_make_dns_query("example.test.", qtype="A"))
            # Non-matching domain -> ignored
            prn(_make_dns_query("other.test.", qtype="A"))
            # Matching domain but AAAA query -> ignored
            prn(_make_dns_query("example.test.", qtype="AAAA"))

        mock_sniff.side_effect = fake_sniff

        spoof_dns(
            spoof_ip="192.168.100.20",
            targets=["example.test"],
            interface=_FakeInterface("eth0"),
            victim_ip="192.168.100.10",
            count=3,
            manage_firewall=True,
            ttl=90,
        )

        mock_signals.assert_called_once()
        mock_setup_fw.assert_called_once_with("eth0", "192.168.100.10")
        mock_teardown_fw.assert_called_once_with("eth0", "192.168.100.10")
        mock_sendp.assert_called_once()

        sent_packet = mock_sendp.call_args.args[0]
        self.assertEqual(sent_packet[DNSRR].rdata, "192.168.100.20")
        self.assertEqual(sent_packet[DNSRR].ttl, 90)


if __name__ == "__main__":
    unittest.main()
