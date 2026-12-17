import unittest
from unittest.mock import patch, call, sentinel

from scapy.all import ARP, Ether
from src.arp import (
    build_arp_reply,
    send_arp_reply,
    build_restoration_reply,
    run_arp_experiment,
)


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
    def test_restoration_on_interrupt(self):
        with (
            patch("src.arp.resolve_mac", return_value="11:22:33:44:55:66"),
            patch("src.arp.build_arp_reply", return_value=sentinel.poison),
            patch("src.arp.build_restoration_reply", return_value=sentinel.restore),
            patch("src.arp.send_arp_reply") as mock_send,
            patch("src.arp.time.sleep", side_effect=KeyboardInterrupt),
        ):
            with self.assertRaises(KeyboardInterrupt):
                run_arp_experiment(
                    router_ip="192.168.100.1",
                    victim_ip="192.168.100.10",
                    interface="eth0",
                    duration=2,
                )

            self.assertEqual(
                mock_send.call_args_list,
                [
                    call(sentinel.poison, "eth0"),
                    call(sentinel.restore, "eth0"),
                ],
            )

    def test_periodic_poisoning(self):
        clock = [0.0]

        def fake_sleep(seconds):
            clock[0] += seconds

        with (
            patch("src.arp.resolve_mac", return_value="11:22:33:44:55:66"),
            patch("src.arp.build_arp_reply", return_value=sentinel.poison),
            patch("src.arp.build_restoration_reply", return_value=sentinel.restore),
            patch("src.arp.send_arp_reply") as mock_send,
            patch("src.arp.time.monotonic", side_effect=lambda: clock[0]),
            patch("src.arp.time.sleep", side_effect=fake_sleep) as mock_sleep,
        ):
            run_arp_experiment(
                router_ip="192.168.100.1",
                victim_ip="192.168.100.10",
                interface="eth0",
                duration=5,
                interval=2,
            )

        self.assertEqual(
            mock_send.call_args_list,
            [
                call(sentinel.poison, "eth0"),
                call(sentinel.poison, "eth0"),
                call(sentinel.poison, "eth0"),
                call(sentinel.restore, "eth0"),
            ],
        )

        self.assertEqual(
            mock_sleep.call_args_list,
            [call(2), call(2), call(1)],
        )
