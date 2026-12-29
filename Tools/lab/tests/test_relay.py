# SPDX-License-Identifier: MIT
"""Relay errors and expiry are tested with fake sockets, never the vmnet bridge."""
import errno
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location("relay", Path(__file__).resolve().parents[1] / "tart/host/udp-relay.py")
RELAY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RELAY)


class RelayTests(unittest.TestCase):
    def test_icmp_refusal_discards_only_failed_mapping(self):
        front, back = Mock(), Mock()
        relay = RELAY.Relay(front, ("192.168.64.12", 51820))
        relay.backs[("192.168.64.5", 1234)] = (back, 10)
        healthy = Mock()
        relay.backs[("192.168.64.6", 4321)] = (healthy, 9)
        back.recv.side_effect = OSError(errno.ECONNREFUSED, "fixture")
        relay.receive_back(back, 11)
        self.assertEqual(relay.backs, {("192.168.64.6", 4321): (healthy, 9)})
        back.close.assert_called_once()
        healthy.close.assert_not_called()
        front.close.assert_not_called()

    def test_idle_and_capacity_trim_close_sockets(self):
        relay = RELAY.Relay(Mock(), ("192.168.64.12", 51820))
        first, second = Mock(), Mock()
        relay.backs[("a", 1)] = (first, 1)
        relay.backs[("b", 2)] = (second, 400)
        relay.trim(401)
        first.close.assert_called_once()
        self.assertEqual(len(relay.backs), 1)
        with patch.object(RELAY, "MAX_CLIENTS", 1):
            relay.trim(401, reserve=True)
        second.close.assert_called_once()
        self.assertEqual(relay.backs, {})


class RelayTargetTests(unittest.TestCase):
    def test_the_lab_subnet_and_limas_local_forward_are_accepted(self):
        for host in ("192.168.64.2", "192.168.64.3", "192.168.64.12", "192.168.64.254", "127.0.0.1"):
            with self.subTest(host=host):
                self.assertTrue(RELAY.target_allowed((host, 51820)))

    def test_anything_else_is_refused(self):
        for target in (("192.168.64.1", 51820), ("192.168.64.0", 51820), ("192.168.64.255", 51820), ("192.168.64.03", 51820),
                       ("192.168.65.3", 51820), ("192.168.64", 51820), ("127.0.0.2", 51820), ("10.0.0.9", 51820),
                       ("192.168.64.3", 51821), ("127.0.0.1", 53), ("192.168.64.3.1", 51820), ("", 51820)):
            with self.subTest(target=target):
                self.assertFalse(RELAY.target_allowed(target))

    def test_the_program_refuses_a_foreign_target_before_it_binds_anything(self):
        for target in ("10.0.0.9:51820", "192.168.64.3:51821", "8.8.8.8:51820"):
            with self.subTest(target=target):
                result = subprocess.run([sys.executable, "-I", "-B", str(SPEC.origin), "192.168.64.1:51820", target],
                                        capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(result.returncode, 2)
                self.assertIn("refusing addresses outside the dedicated vmnet relay pair", result.stderr)


if __name__ == "__main__":
    unittest.main()
