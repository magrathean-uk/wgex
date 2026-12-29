# SPDX-License-Identifier: MIT
"""The verdict of repro/routed-endpoint.py: red needs a measured ping without replies, never a ping that was not measured."""
import argparse
import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("routed_endpoint", Path(__file__).resolve().parents[1] / "repro/routed-endpoint.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)

# What the guest script passes on: the last three lines of ping(8) on macOS.
NO_REPLIES = "\n--- 10.77.0.1 ping statistics ---\n3 packets transmitted, 0 packets received, 100.0% packet loss\n"
REPLIES = ("--- 10.77.0.1 ping statistics ---\n3 packets transmitted, 3 packets received, 0.0% packet loss\n"
           "round-trip min/avg/max/stddev = 1.101/1.312/1.604/0.213 ms\n")
NOTHING_SENT = "\n--- 10.77.0.1 ping statistics ---\n0 packets transmitted, 0 packets received\n"
DIAGNOSTICS = ("ping: sendto: No route to host\n", "ping: socket: Operation not permitted\n",
               "routed-endpoint-guest: ping: address refused\n", "0 packets received\n")


class Clock:
    """Time that passes only when the run sleeps."""

    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def run(ping, *, rx=(0, 148, 148, 148, 148), handshake=0):
    """Repro.run() over a guest and a peer that answer from the arguments: rx at before, connect, +10, +30 and the end."""
    clock, lines, received = Clock(), [], iter(rx)
    repro = R.Repro.__new__(R.Repro)  # the constructor opens a lab session
    repro.args = argparse.Namespace(mode="control", window=40, experiment="none")
    repro.log = lines.append
    repro.stage = repro.ensure_down = lambda: None
    repro.endpoint = lambda: ("192.0.2.1", 51820)
    repro.ensure_profile = lambda endpoint: "id"
    repro.start = lambda uuid: clock.monotonic()
    repro.act = lambda action, *rest, check=True: ping if action == "ping" else ""

    def peer():
        count = next(received)
        return dict(endpoint="192.0.2.2:1", handshake=handshake if count else 0, rx=count, tx=count)

    repro.peer = peer
    with mock.patch.object(R.time, "monotonic", clock.monotonic), mock.patch.object(R.time, "sleep", clock.sleep):
        code = repro.run()
    prefix = "## RESULT "
    result = [line for line in lines if line.startswith(prefix)]
    return code, json.loads(result[-1][len(prefix):])


class RoutedEndpointVerdictTests(unittest.TestCase):
    def test_a_measured_ping_without_replies_and_a_silent_peer_is_red(self):
        code, result = run(NO_REPLIES)
        self.assertEqual((code, result["verdict"]), (1, "red"))
        self.assertEqual((result["peerRxDelta"], result["peerRxAfterT10"], result["pingReplies"]), (148, 0, 0))

    def test_the_same_counters_without_a_ping_summary_are_inconclusive(self):
        for ping in ("", NOTHING_SENT, *DIAGNOSTICS):
            with self.subTest(ping=ping):
                code, result = run(ping)
                self.assertEqual((code, result["verdict"]), (2, "inconclusive (no readable ping summary at +10 s)"))
                self.assertEqual((result["peerRxDelta"], result["peerRxAfterT10"]), (148, 0))
                self.assertIsNone(result["pingReplies"])

    def test_a_ping_error_before_a_summary_keeps_the_summary(self):
        self.assertEqual(run("ping: sendto: No route to host" + NO_REPLIES)[0], 1)

    def test_replies_a_new_handshake_and_later_traffic_are_green(self):
        code, result = run(REPLIES, rx=(0, 180, 600, 700, 900), handshake=1700000000)
        self.assertEqual((code, result["verdict"], result["pingReplies"]), (0, "green", 3))

    def test_a_working_tunnel_without_a_ping_summary_is_not_green(self):
        code, result = run("", rx=(0, 180, 600, 700, 900), handshake=1700000000)
        self.assertEqual((code, result["pingReplies"]), (2, None))

    def test_no_initiation_at_the_peer_stays_a_lab_fault(self):
        for ping in ("", NO_REPLIES):
            code, result = run(ping, rx=(0, 0, 0, 0, 0))
            self.assertEqual(code, 2)
            self.assertIn("no initiation reached wg-peer", result["verdict"])


if __name__ == "__main__":
    unittest.main()
