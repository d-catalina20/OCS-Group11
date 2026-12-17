import unittest
from unittest.mock import patch

from scapy.all import ARP, Ether
from src.arp import build_arp_reply, send_arp_reply, build_restoration_reply

class TestArpReply(unittest.TestCase):

    @patch("src.arp.get_if_hwaddr", return_value="11:22:33:44:55:66")
    @patch("src.arp.resolve_mac", return_value="aa:bb:cc:dd:ee:ff")
    def test_default_mac(self, mock_resolve, mock_interface_mac):
        packet = build_arp_reply(
            claimed_ip="192.168.100.1",
            target_ip="192.168.100.10",
            interface="eth0",
        )

        self.assertEqual(packet[Ether].src, "11:22:33:44:55:66")
        self.assertEqual(packet[ARP].hwsrc, "11:22:33:44:55:66")
        self.assertEqual(packet[ARP].pdst, "192.168.100.10")

    @patch("src.arp.get_if_hwaddr", return_value="11:22:33:44:55:66")
    @patch("src.arp.resolve_mac", return_value="aa:bb:cc:dd:ee:ff")
    def test_custom_mac(self, mock_resolve, mock_interface_mac):
        packet = build_arp_reply(
            claimed_ip="192.168.100.1",
            target_ip="192.168.100.10",
            interface="eth0",
            advertised_mac="02:aa:bb:cc:dd:ee",
        )

        self.assertEqual(packet[Ether].src, "11:22:33:44:55:66")
        self.assertEqual(packet[ARP].hwsrc, "02:aa:bb:cc:dd:ee")
        self.assertEqual(packet[ARP].psrc, "192.168.100.1")
        self.assertEqual(packet[ARP].pdst, "192.168.100.10")

    @patch("src.arp.resolve_mac", return_value=None)
    def test_unreachable_victim(self, mock_resolve):
        with self.assertRaises(ValueError):
            build_arp_reply(
                claimed_ip="192.168.100.1",
                target_ip="192.168.100.10",
                interface="eth0",
            )
    @patch("src.arp.sendp")
    def test_send_arp_reply(self, mock_sendp):
        packet = Ether() / ARP()

        send_arp_reply(packet, interface="eth0")

        mock_sendp.assert_called_once_with(
            packet,
            iface="eth0",
            count=1,
            verbose=False,
        )
    @patch("src.arp.resolve_mac", return_value="aa:bb:cc:dd:ee:ff")
    def test_restoration_reply(self, mock_resolve):
        packet = build_restoration_reply(
            router_ip="192.168.100.1",
            victim_ip="192.168.100.10",
            router_mac="11:22:33:44:55:66",
            interface="eth0",
        )

        self.assertEqual(packet[Ether].src, "11:22:33:44:55:66")
        self.assertEqual(packet[Ether].dst, "aa:bb:cc:dd:ee:ff")

        self.assertEqual(packet[ARP].hwsrc, "11:22:33:44:55:66")
        self.assertEqual(packet[ARP].psrc, "192.168.100.1")
        self.assertEqual(packet[ARP].hwdst, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(packet[ARP].pdst, "192.168.100.10")
