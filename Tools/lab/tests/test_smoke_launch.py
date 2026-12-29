# SPDX-License-Identifier: MIT
"""The Mac launch smoke (guest/smoke-launch.sh): argument handling, the loop and the one-line summary, offline. A stub driver
(the script's WGEX_SMOKE_DRIVER seam) stands in for the app and the desktop, so nothing launches and no guest is needed."""
import os
from pathlib import Path
import re
import shutil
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
        # A supported Mac that is not a VM, whatever runs the test: the two facts the guard reads are stubbed, and so is every
        # command that would touch the desktop (guard.sh appends the system directories after these).
        bin_dir = self.dir / "bin"
        bin_dir.mkdir()
        stubs = dict(sw_vers="echo 26.1", sysctl="echo 0")
        stubs.update({name: f'echo {name} >>"$STUB_DIR/calls"; exit 1' for name in ("open", "osascript", "pkill")})
        for name, body in stubs.items():
            (bin_dir / name).write_text("#!/bin/bash\n" + body + "\n")
            (bin_dir / name).chmod(0o755)
        env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(self.dir), "STUB_DIR": str(self.dir)}
        result = subprocess.run(["/bin/bash", str(SCRIPT), "1"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr, "guest: macOS 26 or 27 VM required\n")
        self.assertEqual(result.stdout, "")
        self.assertEqual(self.calls(), [])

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
        ok = ["launch", "wait-window", "wait-status-item", "walk-sidebar", "quit"]
        bad = ["launch", "wait-window", "wait-status-item", "quit"]
        self.assertEqual(self.calls(), ["running", "crash-reports"] + ok + bad * 2 + ["crash-reports"])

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


# The host's `just lab` and the tools behind it. The guest is a directory: a guest path under /Users/admin is mapped into it.
FAKE = r"""#!/bin/bash
set -eu
guest() { HOME="$GUEST_HOME" "${@//\/Users\/admin/$GUEST_HOME}"; }
case "${0##*/}" in
  just)
    [[ "$1" == lab ]] && shift
    if [[ "$1" == clean ]]; then exec bash Tools/lab/tart/lab.sh "$@"; fi
    exec bash Tools/lab/tart/lab.sh --dry-run "$@" ;;
  sw_vers) echo 26.6.2 ;;
  vm-tart) echo 192.0.2.1 ;;
  ssh)
    case "${!#}" in
      true | *kern.hv_vmm_present*) ;;
      'sw_vers -productVersion') echo 26.6.2 ;;
      *) guest bash -c "${!#}" ;;
    esac ;;
  scp)
    files=()
    for arg; do if [[ -f "$arg" && "$arg" == */guest/* ]]; then files+=("$arg"); fi; done
    target="${!#}"
    guest cp "${files[@]}" "${target##*:}" ;;
  clean-guest.sh)
    case "$1" in
      header) echo header >"$3" ;;
      exec) shift; [[ "$1" != -i ]] || shift; guest "$@" ;;
    esac ;;
esac
"""


class DocumentedInvocationTests(unittest.TestCase):
    """Each command in the script's usage comment, run in order against a fresh guest that holds none of the files."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name).resolve()
        self.tree = self.dir / "tree"
        shutil.copytree(ROOT / "Tools/lab/tart", self.tree / "Tools/lab/tart")
        for name in ("Tools/lab/harness-deadlines.sh", "Tools/lab/smoke-verdict.py", "Config/Scripts/lib.sh"):
            (self.tree / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, self.tree / name)
        # The console session needs a real guest; the script under test and its other helpers stay as they are.
        (self.tree / "Tools/lab/tart/guest/asu.sh").write_text('#!/bin/bash\nexec "$@"\n')
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        (self.bin / "fixture-only").touch()
        for path in [self.bin / name for name in ("just", "ssh", "scp", "sw_vers", "vm-tart")] + [self.tree / "Tools/lab/tart/clean-guest.sh"]:
            path.write_text(FAKE)
            path.chmod(0o755)
        self.stage = self.dir / "guest/lab/gui"
        self.stage.parent.parent.mkdir()
        driver = self.dir / "driver.sh"
        driver.write_text(DRIVER)
        driver.chmod(0o755)
        self.env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.dir), "TMPDIR": str(self.dir), "STUB_DIR": str(self.dir),
                    "GUEST_HOME": str(self.dir / "guest"), "WGEX_LAB_TEST_BIN": str(self.bin), "WGEX_SMOKE_DRIVER": str(driver)}
        commands = re.findall(r"^#   (just lab .*)$", SCRIPT.read_text(), re.M)
        self.clean = [c for c in commands if c.startswith("just lab clean ")]
        self.manual = [c for c in commands if c not in self.clean]

    def run_documented(self, commands):
        self.assertTrue(commands, "the usage comment names no such command")
        for command in commands:
            command = re.sub(r" \[[^]]*\]", "", command).replace("<lab user>", "admin").replace("--out DIR", f"--out '{self.dir}/out'")
            result = subprocess.run(["bash", "-c", command], cwd=self.tree, env=self.env, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, f"{command}\n{result.stdout}{result.stderr}")
        return result.stdout

    def assert_staged(self):
        source = SCRIPT.read_text()
        helpers = set(re.findall(r"\$stage/([\w.-]+)", source))
        self.assertEqual(helpers, {"guard.sh", "ax-dump.applescript", "arrow-keys.applescript"})
        for name in helpers | {"smoke-launch.sh"}:
            self.assertEqual((self.stage / name).read_bytes(), (SCRIPT.parent / name).read_bytes(), name)

    def test_the_clean_route_stages_the_script_and_its_helpers(self):
        self.assertIn("verdict: ok ", self.run_documented(self.clean))
        self.assert_staged()

    def test_the_manual_ssh_commands_stage_the_script_and_its_helpers(self):
        self.assertRegex(self.run_documented(self.manual), r"(?m)^smoke-launch: PASS launches=40/40 ")
        self.assert_staged()


if __name__ == "__main__":
    unittest.main()
