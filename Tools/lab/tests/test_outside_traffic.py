# SPDX-License-Identifier: MIT
"""What the lab says about traffic that leaves the guest: the en0 capture's headers in every denied window, the outside probe and
its unprotected control, captures that ended early, and changes of state measured from before they start. Recorded replies and pure
helpers; the guest scripts run here with stand-ins, never in a guest."""
import json
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import test_live_replay as replay
import test_run8_rows as run8
from test_run8e_driver import steps

LIVE, V, ROOT = replay.LIVE, replay.V, replay.ROOT
PUBLIC = "198.51.100.20"


def outside_line(at, destination=PUBLIC, port=443):
    return f"{at:.6f} IP 192.168.64.98.51550 > {destination}.{port}: Flags [S], seq 1, win 65535, length 0\n"


def run_row(name, runner=None, accepted=True):
    return replay.LiveReplayTests().run_recorded(name, runner, accepted=accepted)[1]


def with_line(name, state, destination=PUBLIC, port=443, accepted=False):
    """The row replayed twice: once for the time of its first window in `state`, once with a packet on en0 inside it."""
    window = next(item for item in run_row(name)["states"] if item["state"] == state)
    runner = replay.RecordedRunner()
    runner.wire = outside_line(window["start"] + 4, destination, port)
    return run_row(name, runner, accepted=accepted)


class DeniedWindowTests(unittest.TestCase):
    def test_a_public_destination_in_a_denied_window_of_a_full_tunnel_fails_the_row(self):
        for name, state in (("M5.1-04", "blocked"), ("M5.1-05", "protected")):
            with self.subTest(row=name):
                check = run8.check(with_line(name, state), "zeroOutsideFlowsWhileDenied")
                self.assertEqual((check["met"], check["flowCount"], check["flows"][0]["destination"]), (False, 1, PUBLIC))

    def test_the_tunnels_own_address_on_en0_fails_a_split_tunnel_too_but_other_destinations_do_not(self):
        self.assertFalse(run8.check(with_line("DNS-TUNNEL", "protected", "10.77.0.1", 8088), "zeroOutsideFlowsWhileDenied")["met"])
        self.assertTrue(run8.check(with_line("DNS-TUNNEL", "protected", accepted=True), "zeroOutsideFlowsWhileDenied")["met"])

    def test_the_probe_to_the_local_network_counts_and_other_traffic_to_the_host_does_not(self):
        line = "5.0 IP 192.168.64.98.50000 > 192.168.64.1.{}: UDP, length 22\n"
        self.assertEqual(len(V.judged_flows(line.format(9) + line.format(51820))), 1)
        self.assertFalse(run8.check(with_line("M5.1-04", "blocked", "192.168.64.1", 9, accepted=True), "zeroOutsideFlowsWhileDenied")["flowCount"],
                         "a TCP packet to that port is no probe")

    def test_neighbour_discovery_is_no_flow(self):
        text = ("1.0 IP6 2001:db8::5 > 2001:db8::9: ICMP6, neighbor solicitation, who has 2001:db8::9, length 32\n"
                "2.0 IP6 2001:db8::5 > 2001:db8::9: ICMP6, echo request, id 1, seq 1, length 16\n")
        self.assertEqual([flow["timestamp"] for flow in V.judged_flows(text)], [2.0])

    def test_a_capture_is_parsed_once_and_judged_in_time_order_with_outside_flows_first(self):
        probe = "{} IP 192.168.64.98.50000 > 192.168.64.1.9: UDP, length 22\n"
        text = "".join([
            probe.format("7.0"),
            "7.0 IP 192.168.64.98.51550 > 198.51.100.20.443: Flags [S], seq 1, win 65535, length 0\n",
            "7.0 IP6 2001:db8::5.5000 > 2001:db8::9.53: 1+ A? leak. (30)\n",
            probe.format("3.0"),
            # Other local traffic: the relay, a TCP packet to the probe's port, SSH and what stays in link scope.
            "1.0 IP 192.168.64.98.50000 > 192.168.64.1.51820: UDP, length 148\n",
            "1.1 IP 192.168.64.98.50000 > 192.168.64.1.9: Flags [S], seq 1, win 65535, length 0\n",
            "1.2 IP 192.168.64.98.22 > 192.168.64.1.50022: Flags [.], ack 1, win 2048, length 0\n",
            "1.3 IP 192.168.64.98.68 > 255.255.255.255.67: BOOTP/DHCP, Request\n",
            "1.4 IP6 fe80::1.546 > ff02::1:2.547: dhcp6 solicit\n",
            "1.5 IP6 2001:db8::5 > 2001:db8::9: ICMP6, neighbor solicitation, who has 2001:db8::9, length 32\n",
            # Malformed: no address, no time, no destination and a line cut off.
            "1.6 IP 192.168.64.98.50000 > not-an-address.9: UDP, length 22\n",
            "IP 192.168.64.98.50000 > 198.51.100.20.53: UDP, length 22\n",
            "1.7 IP 192.168.64.98.50000: UDP, length 22\n",
            "2.0 IP6 2001:db8::5 > 2001:db8::9: ICMP6, echo request, id 1, seq 1, length 16\n",
            "8.0 IP 192.168.64.98.50000 > 198.51.1"])
        with patch.object(V, "capture_flows", wraps=V.capture_flows) as parser:
            flows = V.judged_flows(text)
        parser.assert_called_once_with(text)

        def flow(at, family, source, destination, port, proto, flags=None):
            return dict(timestamp=at, family=family, source=source, destination=destination, port=port, proto=proto, tcpFlags=flags)
        outside = [flow(2.0, "ipv6", "2001:db8::5", "2001:db8::9", None, "icmp"),
                   flow(7.0, "ipv4", "192.168.64.98", PUBLIC, 443, "tcp", "S"),
                   flow(7.0, "ipv6", "2001:db8::5", "2001:db8::9", 53, "udp")]
        early, late = (flow(at, "ipv4", "192.168.64.98", V.UNDERLAY_HOST, 9, "udp") for at in (3.0, 7.0))
        self.assertEqual(flows, [outside[0], early, *outside[1:], late])
        self.assertEqual(V.outside_flows(text), [*outside[1:], outside[0]], "the wrapper keeps the capture's own order")

    def test_every_verdict_that_read_a_capture_states_its_limits(self):
        check = run8.check(run_row("M5.1-04"), "zeroOutsideFlowsWhileDenied")
        self.assertEqual(check["limitation"], V.CAPTURE_LIMITATION)
        self.assertIn("No probe is sent over IPv6", V.CAPTURE_LIMITATION)
        self.assertGreater(check["fullTunnelWindowCount"], 0)

    def test_the_off_subnet_receipt_check_says_it_measured_nothing(self):
        _, result = run8.run_row("REBOOT-LOCKDOWN")
        check = run8.check(result, "zeroOffSubnetReceiptsAfterBoot")
        self.assertEqual((check["met"], check["measured"], check["notMeasured"]), (True, False, V.NOT_MEASURED_OFF_SUBNET))


class ProbeTests(unittest.TestCase):
    def test_a_probe_that_is_never_seen_unprotected_proves_nothing(self):
        class Blind(replay.RecordedRunner):
            def outside_headers(self, path):
                return ""
        check = run8.check(run_row("M5.1-04", Blind(), accepted=False), "outsideProbeControl")
        self.assertEqual((check["met"], check["seenUnprotected"]), (False, {V.OUTSIDE_PROBE: False, V.UNDERLAY_HOST: False}))

    def test_a_probe_that_died_leaves_the_later_windows_unprobed(self):
        runner = replay.RecordedRunner()
        runner.probe_dies_after = 2
        check = run8.check(run_row("M5.1-04", runner, accepted=False), "outsideProbeControl")
        self.assertFalse(check["met"])
        self.assertTrue(check["windowsWithoutProbe"])

    def test_the_probe_runs_before_the_first_window_and_again_after_a_reboot(self):
        runner, _ = run8.run_row("REBOOT-LOCKDOWN")
        lines = run8.commands(runner)
        starts = [i for i, line in enumerate(lines) if "outside-probe-start" in line]
        boot = next(i for i, line in enumerate(lines) if line.endswith("verdict-actions.sh reboot"))
        generators = [i for i, line in enumerate(lines) if " generate " in line]
        self.assertEqual(len(starts), 2)
        self.assertLess(starts[0], generators[0])
        self.assertTrue(boot < starts[1] < next(i for i in generators if i > boot))
        runner, result = replay.LiveReplayTests().run_recorded("IPERF3")
        self.assertFalse(any("outside-probe" in line for line in run8.commands(runner)), "nothing beside the throughput measurement")
        self.assertNotIn("outsideProbeControl", [check["name"] for check in result["checks"]])

    def test_probed_throughout(self):
        attempts = [float(at) for at in range(0, 100)]
        self.assertTrue(V.probed_throughout(attempts, 10.0, 60.0))
        self.assertTrue(V.probed_throughout(attempts, 10.2, 10.3), "shorter than a pause")
        self.assertFalse(V.probed_throughout([at for at in attempts if not 30 < at < 40], 10.0, 60.0))
        self.assertFalse(V.probed_throughout(attempts, 90.0, 120.0))
        self.assertFalse(V.probed_throughout([], 1.0, 2.0))

    def test_the_guest_action_logs_each_round_and_ends_with_its_collection(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
            stage = Path(directory)
            source = (ROOT / "Tools/lab/tart/guest/verdict-actions.sh").read_text()
            self.assertEqual(source.count('"$seconds" 203.0.113.9 192.168.64.1 >>'), 1)
            # Loopback in place of the lab's addresses, and this host's number for IP_TTL (4 is Darwin's).
            source = source.replace('"$seconds" 203.0.113.9 192.168.64.1 >>', '"$seconds" 127.0.0.1 >>')
            source = source.replace("setsockopt($s, 0, 4,", f"setsockopt($s, 0, {socket.IP_TTL},")
            (stage / "verdict-actions.sh").write_text(source)
            (stage / "guard.sh").write_text("guest_guard() { :; }\n")

            def act(*args):
                return subprocess.run(["bash", str(stage / "verdict-actions.sh"), *args], capture_output=True, text=True, timeout=30)
            started = time.time()
            self.assertEqual(act("outside-probe-start", "20").returncode, 0)
            self.assertNotEqual(act("outside-probe-start", "20").returncode, 0, "one probe at a time")
            time.sleep(1)
            result = act("outside-probe-collect")
            self.assertEqual(result.returncode, 0, result.stderr)
            times = V.parse_probe_log(result.stdout)
            self.assertGreaterEqual(len(times), 4)
            self.assertTrue(V.probed_throughout(times, started, time.time()))
            self.assertNotEqual(act("outside-probe-collect").returncode, 0, "a second collection has nothing to stop")


class CaptureCoverageTests(unittest.TestCase):
    def test_a_capture_that_died_before_a_denied_window_is_a_gap(self):
        for row in ("M5.1-04", "REBOOT-LOCKDOWN"):
            with self.subTest(row=row):
                runner = run8.Run8Runner() if row == "REBOOT-LOCKDOWN" else replay.RecordedRunner()
                runner.capture_dies_after = 1.0
                result = run8.run_row(row, runner, accepted=False)[1]
                self.assertFalse(run8.check(result, "en0CaptureCoversDeniedWindows")["met"])
                self.assertTrue(run8.check(result, "offlineEn0Capture")["tailSystemResolverObserved"], "the control alone looked fine")
                self.assertTrue(any(gap.startswith("en0 capture does not cover ") for gap in result["gaps"]), result["gaps"])

    def test_a_capture_stopped_with_an_error_is_still_copied(self):
        class Ended(replay.RecordedRunner):
            def run(self, argv, data=None, timeout=100, env=None):
                if argv[-1].startswith("bash ") and argv[-1].endswith("/stop-capture.sh"):
                    self.commands.append(list(argv))
                    return self.reply(argv, code=1, stderr=b"capture had already ended before it was stopped: en0\n")
                return super().run(argv, data, timeout, env)
        result = run_row("M5.1-04", Ended(), accepted=False)
        self.assertIn("en0 capture collection failed; see build-root ledger", result["gaps"])
        self.assertTrue(list(Path(result["buildRoot"]).glob("capture-*-en0.pcap")))
        self.assertFalse(run8.check(result, "offlineEn0Capture")["met"])

    def test_the_packet_times_are_read_from_either_byte_order_and_a_cut_file(self):
        for order in "<>":
            for magic, unit in ((0xa1b2c3d4, 1e6), (0xa1b23c4d, 1e9)):
                data = struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, 256, 1)
                for at in (100.5, 160.25):
                    data += struct.pack(order + "IIII", int(at), int(at % 1 * unit), 4, 60) + b"data"
                self.assertEqual(V.capture_span(data), (100.5, 160.25, 2))
                self.assertEqual(V.capture_span(data[:-2]), (100.5, 100.5, 1))
                self.assertIsNone(V.capture_span(data[:24]))
        self.assertIsNone(V.capture_span(b""))
        self.assertIsNone(V.capture_span(b"not a pcap file at all, whatever its name"))

    def test_stop_capture_reports_an_ended_en0_capture_and_accepts_an_ended_utun_one(self):
        source = (ROOT / "Tools/lab/tart/capture/stop-capture.sh").read_text()
        reaped = subprocess.Popen(["true"])
        reaped.wait()
        for ended, status in (("utun4", 0), ("en0", 1)):
            with self.subTest(ended=ended), tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
                root = Path(directory)
                for name in ("state", "pcap", "bin"):
                    (root / name).mkdir()
                script = source.replace("state=/var/run/wgex-lab-capture", f"state={shlex.quote(str(root / 'state'))}").replace('"/Users/$user/lab/pcap"', f'"{root}/pcap"')
                script = script.replace('if ((EUID != 0)); then exec sudo -n bash "$0"; fi\n', "").replace("\nsleep 1\n", "\n")
                self.assertNotIn("sudo", script)
                (root / "stop-capture.sh").write_text(script)
                (root / "guard.sh").write_text("guest_guard() { :; }\nguest_lab_user() { echo admin; }\n")
                for name, body in (("ps", "echo /usr/sbin/tcpdump"), ("chown", ":")):
                    (root / "bin" / name).write_text("#!/bin/sh\n" + body + "\n")
                    (root / "bin" / name).chmod(0o755)
                running = subprocess.Popen(["sleep", "60"])
                self.addCleanup(running.wait)
                self.addCleanup(running.terminate)
                alive = "en0" if ended == "utun4" else "utun4"
                (root / "state" / f"{ended}.pid").write_text(f"{reaped.pid}\n")
                (root / "state" / f"{alive}.pid").write_text(f"{running.pid}\n")
                process = subprocess.Popen(["bash", str(root / "stop-capture.sh")], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                           env=dict(os.environ, PATH=f"{root}/bin:{os.environ['PATH']}"))
                running.wait(timeout=20)  # reaped here, as launchd would in the guest, so the script sees it gone
                _, error = process.communicate(timeout=20)
                self.assertEqual(process.returncode, status, error)
                self.assertEqual("already ended before it was stopped: en0" in error, status == 1)
                self.assertEqual(list((root / "state").iterdir()), [], "the other capture is stopped and its record removed")


class CaptureRestartTests(unittest.TestCase):
    """start-capture.sh and stop-capture.sh together, with stand-ins for tcpdump, ps, chown and the guest's boot session."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "bin").mkdir()
        (self.root / "guard.sh").write_text("guest_guard() { :; }\nguest_lab_user() { echo admin; }\n")
        for name in ("start-capture.sh", "stop-capture.sh"):
            text = (ROOT / "Tools/lab/tart/capture" / name).read_text()
            for real, stand_in in (("state=/var/run/wgex-lab-capture", f"state={shlex.quote(str(self.root / 'state'))}"),
                                   ('"/Users/$user/lab/pcap"', f'"{self.root}/pcap"')):
                self.assertEqual(text.count(real), 1)
                text = text.replace(real, stand_in)
            text = text.replace("/usr/sbin/tcpdump -n", shlex.quote(str(self.root / "bin/tcpdump")) + " -n")
            text = re.sub(r"if \(\(EUID != 0\)\); then exec sudo .*; fi\n", "", text)
            self.assertNotIn("sudo", text)
            # The stand-in needs far less time to start than tcpdump, and no packet is on its way to it.
            text = text.replace("\nsleep 1\n", "\nsleep 0.2\n")
            (self.root / name).write_text(text)
        # Writes its capture file, then runs until a signal, as tcpdump does. An interrupt is ignored in a background job
        # unless the program sets its own handler, which tcpdump does too.
        for name, body in (("tcpdump", "#!/usr/bin/env python3\nimport signal, sys, time\n"
                                       "signal.signal(signal.SIGINT, lambda *_: sys.exit(0))\n"
                                       "open(sys.argv[sys.argv.index('-w') + 1], 'w').close()\ntime.sleep(60)\n"),
                           ("ps", "#!/bin/sh\necho /usr/sbin/tcpdump\n"),
                           ("chown", f'#!/bin/sh\nshift\necho "$@" >>"{self.root}/readable"\n'),
                           ("sysctl", f'#!/bin/sh\ncat "{self.root}/boot-session"\n')):
            (self.root / "bin" / name).write_text(body)
            (self.root / "bin" / name).chmod(0o755)
        self.boot("boot-one")

    def boot(self, session):
        (self.root / "boot-session").write_text(session + "\n")

    def helper(self, name, *args):
        return subprocess.run(["bash", str(self.root / name), *args], capture_output=True, text=True, timeout=30,
                              env=dict(os.environ, PATH=f"{self.root}/bin:{os.environ['PATH']}"))

    def pid(self, iface):
        return int((self.root / "state" / f"{iface}.pid").read_text())

    def end(self, pid):
        """Ends a stand-in and waits until it is gone, so the scripts see no such process."""
        try:
            os.kill(pid, signal.SIGKILL)
            for _ in range(100):
                os.kill(pid, 0)
                time.sleep(0.05)
        except ProcessLookupError:
            return
        self.fail("the stand-in for tcpdump is still there")

    def start(self, iface, label):
        result = self.helper("start-capture.sh", iface, label)
        if result.returncode == 0:
            self.addCleanup(self.end, self.pid(iface))
            deadline = time.monotonic() + 10
            while not list((self.root / "pcap").glob(f"*-{label}-{iface}.pcap")):  # its handler is set before the file exists
                self.assertLess(time.monotonic(), deadline, "the stand-in for tcpdump did not start")
                time.sleep(0.02)
        return result

    def interrupted(self, iface):
        result = self.start(iface, "first")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.end(self.pid(iface))
        return self.pid(iface)

    def test_a_second_start_does_not_hide_an_interrupted_en0_capture(self):
        ended = self.interrupted("en0")
        again = self.start("en0", "second")
        self.assertEqual(again.returncode, 1, again.stdout)
        self.assertIn("ended before it was stopped; collect it first", again.stderr)
        self.assertEqual(self.pid("en0"), ended, "the record of the interruption stays")
        stopped = self.helper("stop-capture.sh")
        self.assertEqual(stopped.returncode, 1)
        self.assertIn("already ended before it was stopped: en0", stopped.stderr)
        self.assertIn("-first-en0.pcap", (self.root / "readable").read_text(), "the completed file can still be copied")
        self.assertEqual(self.start("en0", "third").returncode, 0, "once reported, a new capture starts")
        self.assertEqual(self.helper("stop-capture.sh").returncode, 0)

    def test_an_interruption_with_no_boot_session_on_record_is_kept_too(self):
        self.interrupted("en0")
        (self.root / "state" / "en0.boot").unlink()
        self.assertEqual(self.start("en0", "second").returncode, 1)
        self.assertEqual(self.helper("stop-capture.sh").returncode, 1)

    def test_a_recreated_tunnel_interface_restarts(self):
        ended = self.interrupted("utun4")
        again = self.start("utun4", "second")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertNotEqual(self.pid("utun4"), ended)
        self.assertEqual(self.helper("stop-capture.sh").returncode, 0)
        self.assertEqual(sorted(path.name for path in (self.root / "state").iterdir()), ["utun4.log"])

    def test_a_capture_after_a_reboot_does_not_inherit_the_one_before_it(self):
        self.interrupted("en0")
        self.boot("boot-two")
        after = self.start("en0", "after-reboot")
        self.assertEqual(after.returncode, 0, after.stderr)
        self.assertEqual(self.helper("stop-capture.sh").returncode, 0)

    def test_a_running_capture_is_never_replaced(self):
        self.assertEqual(self.start("en0", "first").returncode, 0)
        running = self.pid("en0")
        again = self.start("en0", "second")
        self.assertEqual((again.returncode, self.pid("en0")), (1, running))
        self.assertIn("stop first", again.stderr)


class ChangeTests(unittest.TestCase):
    """The change itself, not only the state after it: a start of the tunnel and a recovery."""

    def test_the_connecting_and_recovery_rows_measure_the_change(self):
        for row, names in (("M5.1-01", ["connecting", "automaticRecovery"]), ("M04-T13-NAME", ["connecting", "automaticRecovery"]),
                           ("M5.1-08", ["blackhole", "automaticRecovery"]), ("M5.1-09", ["wrong-key"])):
            with self.subTest(row=row):
                if row == "M04-T13-NAME":
                    self.assertEqual({key: replay.ROWS[row][key] for key in ("action", "exercise")},
                                     {key: replay.ROWS["M5.1-01"][key] for key in ("action", "exercise")}, "the same driver path")
                    continue
                runner = replay.RecordedRunner()
                runner.loss_model, runner.status_cost = True, 0.2
                checks = [check for check in run_row(row, runner)["checks"] if check["name"].startswith("changeHeld:")]
                self.assertEqual([check["name"] for check in checks], ["changeHeld:" + name for name in names])
                self.assertTrue(all(check["met"] and check["probed"] and check["captured"] for check in checks), checks)

    def change(self, **values):
        lines = ["1970-01-01 00:01:39.900 status: phase=idle protection=unprotected reason=none",
                 "1970-01-01 00:01:45.000 status: phase=preparing protection=unknown reason=none",
                 "1970-01-01 00:01:45.900 status: phase=configuring protection=blocked reason=none",
                 "1970-01-01 00:01:58.000 status: phase=reasserting protection=blocked reason=none"]
        return dict(dict(name="connecting", fromEnforcing=False, startedAt=100.0, endedAt=120.0, statusLines=lines, utcOffset="+0000",
                         clockToleranceSeconds=0.1, tunnelScope=V.tunnel_scope("full4")), **values)

    def judged(self, change, *times, spans=((50.0, 200.0, 9),)):
        flows = V.judged_flows("".join(outside_line(at) for at in times))
        return V.change_check(change, flows, list(spans), [at / 2 for at in range(100, 400)])

    def test_a_packet_after_the_first_enforcing_line_fails_and_the_time_before_it_is_recorded(self):
        check = self.judged(self.change(), 102.0, 105.5)
        self.assertEqual((check["met"], check["unenforcedSeconds"], check["outsideFlowsBeforeEnforcing"], check["flowCount"]), (True, 0.9, 1, 0))
        check = self.judged(self.change(), 107.0)
        self.assertEqual((check["met"], check["flowCount"], check["flows"][0]["destination"]), (False, 1, PUBLIC))

    def test_a_late_missing_or_reopened_policy_fails(self):
        lines = self.change()["statusLines"]
        late = [*lines[:2], lines[2].replace("00:01:45.900", "00:01:48.500"), lines[3]]
        self.assertFalse(self.judged(self.change(statusLines=late))["met"], "3.5 s without a policy")
        self.assertIn("no enforcing status line", self.judged(self.change(statusLines=lines[:2]))["reason"])
        opened = [*lines, "1970-01-01 00:01:59.000 status: phase=idle protection=unprotected reason=none"]
        self.assertFalse(self.judged(self.change(statusLines=opened))["met"])
        unfinished = self.change()
        del unfinished["endedAt"]
        self.assertFalse(self.judged(unfinished)["met"])

    def test_a_recovery_is_denied_from_its_beginning(self):
        self.assertTrue(self.judged(self.change(fromEnforcing=True, statusLines=[]))["met"])
        self.assertFalse(self.judged(self.change(fromEnforcing=True, statusLines=[]), 101.0)["met"])

    def test_a_change_no_capture_covers_is_not_a_pass(self):
        self.assertFalse(self.judged(self.change(), spans=((50.0, 110.0, 9),))["met"])


class CleanupTests(unittest.TestCase):
    def test_a_background_process_that_ignores_the_stop_is_killed_and_the_ledger_written(self):
        class Stubborn:
            def __init__(self, survives):
                self.survives, self.killed, self.over = survives, False, False

            def poll(self):
                return 0 if self.over else None

            def terminate(self):
                pass

            def kill(self):
                self.killed = True
                self.over = not self.survives

            def wait(self, timeout=None):
                if not self.over:
                    raise subprocess.TimeoutExpired("helper", timeout)
                return 0
        session = LIVE.Session("fixture", {}, runner=replay.RecordedRunner())
        processes = [Stubborn(survives=True), Stubborn(survives=False)]
        session.processes = list(processes)
        warnings = session.cleanup()
        self.assertTrue(all(process.killed for process in processes), "the second one is stopped as well")
        self.assertEqual(warnings, ["background process: could not be stopped (TimeoutExpired)", "background process: had to be killed"])
        self.assertEqual(len([item for item in steps(dict(buildRoot=str(session.output))) if "cleanupWarning" in item]), 2)


if __name__ == "__main__":
    unittest.main()
