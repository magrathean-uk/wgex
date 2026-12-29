# SPDX-License-Identifier: MIT
"""The Mac launch smoke (guest/smoke-launch.sh): argument handling, the loop and the one-line summary, offline. A stub driver
(the script's WGEX_SMOKE_DRIVER seam) stands in for the app and the desktop, so nothing launches and no guest is needed."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "Tools/lab/tart/guest/smoke-launch.sh"
SUMMARY = re.compile(r"^smoke-launch: (PASS|FAIL) launches=(\d+)/(\d+) ok=(\d+) failed=(\d+) crashes=(\d+)$")

# Actions append to $STUB_DIR/calls. STUB_CRASH_ON=<n>: launch n leaves a crash report. STUB_FAIL=<action>: that action fails
# (STUB_FAIL_FROM=<n>: from launch n on). STUB_RUNNING: the process state read at the start (default absent);
# STUB_RUNNING_STATUS: the status of that read.
DRIVER = r"""#!/bin/bash
set -u
d="$STUB_DIR"
echo "$1" >>"$d/calls"
n=$(grep -c '^launch$' "$d/calls" || true)
case "$1" in
  running) echo "${STUB_RUNNING-absent}"; exit "${STUB_RUNNING_STATUS:-0}" ;;
  crash-reports) cat "$d/reports" 2>/dev/null || true ;;
  launch) [[ "${STUB_CRASH_ON:-0}" != "$n" ]] || echo "WGEX-2026-12-21-0000.ips" >>"$d/reports"
          [[ "${STUB_FAIL:-}" != launch ]] || { echo "did not start"; exit 1; } ;;
  *) [[ "${STUB_FAIL:-}" != "$1" || "$n" -lt "${STUB_FAIL_FROM:-1}" ]] || { echo "$1 failed"; exit 1; } ;;
esac
"""


class SmokeLaunchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.driver = self.dir / "driver.sh"
        self.driver.write_text(DRIVER)
        self.driver.chmod(0o755)
        (self.dir / "reports").write_text("WGEX-2026-12-01-0000.ips\n")

    def run_script(self, *args, driver=True, **stub):
        env = {"PATH": os.environ["PATH"], "HOME": str(self.dir), "STUB_DIR": str(self.dir)}
        if driver:
            env["WGEX_SMOKE_DRIVER"] = str(self.driver)
        env.update({f"STUB_{k.upper()}": str(v) for k, v in stub.items()})
        return subprocess.run(["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60)

    def calls(self):
        path = self.dir / "calls"
        return path.read_text().split() if path.exists() else []

    def summary(self, result):
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 1, f"stdout must be exactly one summary line: {result.stdout!r}")
        match = SUMMARY.match(lines[0])
        self.assertIsNotNone(match, lines[0])
        verdict, *numbers = match.groups()
        return verdict, tuple(map(int, numbers))

    def test_bad_arguments_are_refused_before_anything_runs(self):
        for args in (["0"], ["1001"], ["abc"], ["-3"], ["5", "6"], ["--timeout"], ["--timeout", "0"], ["--timeout", "601"],
                     ["--timeout", "x"], ["--bogus"]):
            with self.subTest(args=args):
                result = self.run_script(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("usage:", result.stderr)
                self.assertEqual(self.calls(), [])

    def test_help_prints_usage_and_exits_cleanly(self):
        result = self.run_script("--help")
        self.assertEqual((result.returncode, self.calls()), (0, []))
        self.assertIn("usage:", result.stdout)

    def test_without_the_seam_the_guest_guard_refuses_a_host(self):
        result = self.run_script("1", driver=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_every_launch_runs_each_step_in_order_and_passes(self):
        result = self.run_script("3", "--timeout", "5")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.summary(result), ("PASS", (3, 3, 3, 0, 0)))
        steps = ["launch", "wait-window", "wait-status-item", "walk-sidebar", "quit"]
        self.assertEqual(self.calls(), ["running", "crash-reports"] + steps * 3 + ["crash-reports"])

    def test_a_new_crash_report_fails_the_run_even_when_every_step_passed(self):
        result = self.run_script("3", crash_on=2)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.summary(result), ("FAIL", (3, 3, 3, 0, 1)))
        self.assertIn("WGEX-2026-12-21-0000.ips", result.stderr)

    def test_a_report_that_was_already_there_is_not_new(self):
        result = self.run_script("1")
        self.assertEqual(self.summary(result), ("PASS", (1, 1, 1, 0, 0)))

    def test_a_failed_step_fails_that_launch_and_the_app_is_still_quit(self):
        result = self.run_script("3", fail="wait-status-item", fail_from=2)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.summary(result), ("FAIL", (3, 3, 1, 2, 0)))
        self.assertEqual(self.calls().count("quit"), 3)
        self.assertNotIn("walk-sidebar", self.calls()[self.calls().index("wait-status-item") + 5:][:4])

    def test_three_failed_launches_in_a_row_stop_the_run(self):
        result = self.run_script("10", fail="launch")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.summary(result), ("FAIL", (3, 10, 0, 3, 0)))

    def test_a_failed_quit_stops_the_app_before_the_next_launch(self):
        result = self.run_script("2", fail="quit", fail_from=2)
        self.assertEqual(self.summary(result), ("FAIL", (2, 2, 1, 1, 0)))
        self.assertIn("launch 2 failed: quit (quit failed)", result.stderr)
        self.assertEqual(self.calls()[-3:], ["quit", "stop", "crash-reports"])

    def test_a_running_app_is_not_launched_over(self):
        result = self.run_script("2", running="running")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("WGEX is already running", result.stderr)
        self.assertNotIn("launch", self.calls())

    def test_nothing_is_launched_unless_the_app_was_read_as_absent(self):
        for state, status in (("unreadable", 0), ("", 0), ("", 1), ("absent", 1), ("something else", 0)):
            with self.subTest(state=state, status=status):
                result = self.run_script("2", running=state, running_status=status)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("could not read whether WGEX is running", result.stderr)
                self.assertNotIn("launch", self.calls())


if __name__ == "__main__":
    unittest.main()
