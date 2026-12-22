import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import MagicMock, patch

from src.cli import main


class TestCliInfo(unittest.TestCase):

    @patch(
        "src.cli.info.get_interface_info",
        return_value={
            "interface": "eth0",
            "ip": "192.168.100.20",
            "mac": "11:22:33:44:55:66",
        },
    )
    def test_info_basic(self, mock_info):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            exit_code = main(["info", "-i", "eth0"])

        self.assertEqual(exit_code, 0)
        mock_info.assert_called_once_with("eth0")
        output = stdout.getvalue()
        self.assertIn("eth0", output)
        self.assertIn("192.168.100.20", output)
        self.assertIn("11:22:33:44:55:66", output)

    @patch("src.cli.info.resolve_mac", return_value="aa:bb:cc:dd:ee:ff")
    @patch(
        "src.cli.info.get_interface_info",
        return_value={
            "interface": "eth0",
            "ip": "192.168.100.20",
            "mac": "11:22:33:44:55:66",
        },
    )
    def test_info_with_resolve(self, mock_info, mock_resolve):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            exit_code = main(["info", "--resolve", "192.168.100.10"])

        self.assertEqual(exit_code, 0)
        mock_resolve.assert_called_once_with("192.168.100.10", interface=None)
        self.assertIn("aa:bb:cc:dd:ee:ff", stdout.getvalue())

    @patch("src.cli.info.resolve_mac", return_value=None)
    @patch(
        "src.cli.info.get_interface_info",
        return_value={
            "interface": "eth0",
            "ip": "192.168.100.20",
            "mac": "11:22:33:44:55:66",
        },
    )
    def test_info_resolve_unreachable_returns_nonzero(self, mock_info, mock_resolve):
        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            exit_code = main(["info", "--resolve", "192.168.100.99"])

        self.assertEqual(exit_code, 1)
        self.assertIn("Could not resolve MAC", stderr.getvalue())


class TestCliArp(unittest.TestCase):

    _LOCAL_INFO = {
        "interface": "eth0",
        "ip": "192.168.100.20",
        "mac": "11:22:33:44:55:66",
    }

    @patch("src.cli.arp.get_interface_info", return_value=_LOCAL_INFO)
    @patch("src.cli.arp.run_arp_experiment")
    @patch("src.cli.arp.build_arp_reply")
    def test_arp_preview_mode(self, mock_build, mock_run, mock_info):
        mock_packet = MagicMock()
        mock_build.return_value = mock_packet

        with redirect_stdout(io.StringIO()):
            exit_code = main(
                [
                    "arp",
                    "--interface",
                    "eth0",
                    "--advertised-mac",
                    "AA:BB:CC:DD:EE:FF",
                    "192.168.100.10",
                    "192.168.100.1",
                ]
            )

        self.assertEqual(exit_code, 0)
        mock_build.assert_called_once_with(
            claimed_ip="192.168.100.1",
            target_ip="192.168.100.10",
            interface="eth0",
            advertised_mac="aa:bb:cc:dd:ee:ff",
        )
        mock_packet.show.assert_called_once()
        mock_run.assert_not_called()

    @patch("src.cli.arp.get_interface_info", return_value=_LOCAL_INFO)
    @patch("src.cli.arp.run_arp_experiment")
    def test_arp_run_forwards_interval_and_duration(self, mock_run, mock_info):
        with redirect_stdout(io.StringIO()):
            exit_code = main(
                [
                    "arp",
                    "--run",
                    "--duration",
                    "10",
                    "--interval",
                    "0.5",
                    "-i",
                    "eth0",
                    "192.168.100.10",
                    "192.168.100.1",
                ]
            )

        self.assertEqual(exit_code, 0)
        mock_run.assert_called_once_with(
            router_ip="192.168.100.1",
            victim_ip="192.168.100.10",
            interface="eth0",
            duration=10.0,
            advertised_mac=None,
            interval=0.5,
        )

    @patch("src.cli.arp.get_interface_info", return_value=_LOCAL_INFO)
    @patch("src.cli.arp.run_arp_experiment", side_effect=KeyboardInterrupt)
    def test_arp_run_handles_interrupt(self, mock_run, mock_info):
        with redirect_stdout(io.StringIO()):
            exit_code = main(["arp", "--run", "192.168.100.10", "192.168.100.1"])

        self.assertEqual(exit_code, 0)

    @patch("src.cli.arp.run_arp_experiment")
    @patch("src.cli.arp.build_arp_reply")
    def test_arp_rejects_same_victim_and_impersonation_ip(self, mock_build, mock_run):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            exit_code = main(["arp", "--run", "192.168.100.10", "192.168.100.10"])

        self.assertEqual(exit_code, 1)
        self.assertIn("must be different", stderr.getvalue())
        self.assertIn("Hint:", stderr.getvalue())
        mock_build.assert_not_called()
        mock_run.assert_not_called()

    @patch("src.cli.arp.get_interface_info", return_value=_LOCAL_INFO)
    @patch("src.cli.arp.run_arp_experiment")
    def test_arp_rejects_local_ip_as_victim(self, mock_run, mock_info):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            exit_code = main(["arp", "--run", "192.168.100.20", "192.168.100.1"])

        self.assertEqual(exit_code, 1)
        self.assertIn("own IP on eth0", stderr.getvalue())
        self.assertIn("Hint:", stderr.getvalue())
        mock_run.assert_not_called()

    @patch("src.cli.arp.get_interface_info", return_value=_LOCAL_INFO)
    @patch("src.cli.arp.run_arp_experiment")
    def test_arp_rejects_local_ip_as_impersonation(self, mock_run, mock_info):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            exit_code = main(["arp", "--run", "192.168.100.10", "192.168.100.20"])

        self.assertEqual(exit_code, 1)
        self.assertIn("own IP on eth0", stderr.getvalue())
        self.assertIn("Hint:", stderr.getvalue())
        mock_run.assert_not_called()

    def test_arp_rejects_invalid_arguments(self):
        bad_invocations = [
            ["arp", "not-an-ip", "192.168.100.1"],
            ["arp", "192.168.100.10", "192.168.100.1", "--advertised-mac", "bad-mac"],
            ["arp", "--run", "--duration", "0", "192.168.100.10", "192.168.100.1"],
            ["arp", "--run", "--interval", "-1", "192.168.100.10", "192.168.100.1"],
        ]
        for argv in bad_invocations:
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    main(argv)
                self.assertEqual(ctx.exception.code, 2)


class TestCliDns(unittest.TestCase):

    @patch("src.cli.dns.spoof_dns")
    @patch(
        "src.cli.dns.get_interface_info",
        return_value={
            "interface": "eth0",
            "ip": "192.168.100.20",
            "mac": "11:22:33:44:55:66",
        },
    )
    def test_dns_defaults_spoof_ip_from_interface(self, mock_info, mock_spoof):
        with redirect_stdout(io.StringIO()):
            exit_code = main(["dns", "--target", "example.test"])

        self.assertEqual(exit_code, 0)
        mock_info.assert_called_once_with(None)
        mock_spoof.assert_called_once_with(
            spoof_ip="192.168.100.20",
            targets=["example.test"],
            interface=None,
            victim_ip=None,
            count=0,
            manage_firewall=True,
            ttl=60,
        )

    @patch("src.cli.dns.spoof_dns")
    def test_dns_multiple_targets_and_options(self, mock_spoof):
        with redirect_stdout(io.StringIO()):
            exit_code = main(
                [
                    "dns",
                    "-i",
                    "eth0",
                    "--spoof-ip",
                    "192.168.100.20",
                    "-t",
                    "example.test",
                    "-t",
                    "portal.test",
                    "--victim-ip",
                    "192.168.100.10",
                    "--ttl",
                    "120",
                    "--count",
                    "5",
                    "--no-firewall",
                ]
            )

        self.assertEqual(exit_code, 0)
        mock_spoof.assert_called_once_with(
            spoof_ip="192.168.100.20",
            targets=["example.test", "portal.test"],
            interface="eth0",
            victim_ip="192.168.100.10",
            count=5,
            manage_firewall=False,
            ttl=120,
        )

    @patch("src.cli.dns.spoof_dns")
    def test_dns_all_flag(self, mock_spoof):
        with redirect_stdout(io.StringIO()):
            exit_code = main(["dns", "--all", "--spoof-ip", "192.168.100.20"])

        self.assertEqual(exit_code, 0)
        mock_spoof.assert_called_once_with(
            spoof_ip="192.168.100.20",
            targets=None,
            interface=None,
            victim_ip=None,
            count=0,
            manage_firewall=True,
            ttl=60,
        )

    def test_dns_requires_target_or_all_exclusively(self):
        bad_invocations = [
            ["dns", "--spoof-ip", "192.168.100.20"],
            ["dns", "--target", "example.test", "--all", "--spoof-ip", "192.168.100.20"],
            ["dns", "--all", "--ttl", "0", "--spoof-ip", "192.168.100.20"],
            ["dns", "--all", "--count", "-1", "--spoof-ip", "192.168.100.20"],
        ]
        for argv in bad_invocations:
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    main(argv)
                self.assertEqual(ctx.exception.code, 2)

    @patch("src.cli.dns.spoof_dns", side_effect=KeyboardInterrupt)
    def test_dns_handles_interrupt(self, mock_spoof):
        with redirect_stdout(io.StringIO()):
            exit_code = main(["dns", "--all", "--spoof-ip", "192.168.100.20"])

        self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
