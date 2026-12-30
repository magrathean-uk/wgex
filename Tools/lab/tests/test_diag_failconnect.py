# SPDX-License-Identifier: MIT
"""The failed-connection setup of `just lab diag`: a case goes on only after the failure was seen and the tunnel stopped. The host
driver and the guest's failconnect step run here for real, against a fake `wgex` and a fake guest. Nothing reaches a guest."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

LAB = Path(__file__).resolve().parents[1]
CLI = "/Applications/WGEX.app/Contents/Helpers/wgex"

# $FAKE/plan has one line per connection: the phase after `up`, then the phase after the `down` that follows it.
WGEX = r'''
case "$1" in
  up)
    n=$(($(cat "$FAKE/ups") + 1))
    echo "$n" >"$FAKE/ups"
    read -r during after < <(sed -n "${n}p" "$FAKE/plan")
    echo "$during" >"$FAKE/phase"
    echo "$after" >"$FAKE/after"
    ;;
  down)
    echo down >>"$FAKE/calls"
    cp "$FAKE/after" "$FAKE/phase"
    ;;
  status) cat "$FAKE/phase" ;;
esac
'''

# clean-guest.sh: the failconnect step is the real guest script, everything else a fixed answer.
GUEST = r'''
case "$1" in
  header) shift; while [[ "$1" != --out ]]; do shift; done; echo header >"$2" ;;
  script)
    shift 2
    echo "$1" >>"$FAKE/calls"
    case "$1 ${2:-}" in
      failconnect*) bash "$FAKE/guest-diag.sh" "$@" ;;
      restart*) echo "restart-epoch: 1800000050.000" ;;
      "dest prepare") echo "dest-path: /Users/admin/lab/diag/dest-normal" ;;
      now*) echo 1800000000.000 ;;
    esac
    ;;
  exec)
    # exec -i sends a helper script to the guest; it does not run it.
    [[ "${2:-}" != -i ]] || { cat >/dev/null; exit 0; }
    case "$*" in
      *menu-item*) echo menu=clicked ;;
      *save-panel*state) echo panel=open ;;
      *save-panel*) echo save >>"$FAKE/calls"; echo panel=saved ;;
      *) echo target=found ;;
    esac
    ;;
esac
'''


def write_tool(path, body):
    path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body + "\n")
    path.chmod(0o755)


class FailedConnectSetup(unittest.TestCase):
    def run_case(self, *plan, case="restart"):
        """Runs one case; each plan entry is (phase after up, phase after down). Returns its output and the calls made."""
        with tempfile.TemporaryDirectory(prefix="wgex-diag-failconnect.") as scratch:
            root = Path(scratch).resolve()
            lab, fake, tools = root / "tree/Tools/lab", root / "fake", root / "bin"
            for directory in (lab / "tart", fake, tools):
                directory.mkdir(parents=True)
            for name in ("diag.py", "harness-deadlines.sh", "tart/diag.sh", "tart/measure-lib.sh", "tart/lib.sh"):
                shutil.copy(LAB / name, lab / name)
            shutil.copytree(LAB / "tart/guest", lab / "tart/guest")
            write_tool(lab / "tart/clean-guest.sh", GUEST)
            write_tool(tools / "wgex", WGEX)
            write_tool(tools / "plutil", "cat")
            write_tool(tools / "sleep", ":")
            script = (LAB / "tart/guest/diag.sh").read_text()
            self.assertIn(f"cli={CLI}\n", script)
            stubs = "guest_guard() { :; }\nguest_tunnel_field() { echo 00000000-0000-4000-8000-000000000001; }\n"
            (fake / "guest-diag.sh").write_text(stubs + script.replace(f"cli={CLI}\n", f"cli='{tools / 'wgex'}'\n"))
            (fake / "plan").write_text("".join(f"{during} {after}\n" for during, after in plan))
            (fake / "ups").write_text("0\n")
            (fake / "phase").write_text("idle\n")
            (fake / "after").write_text("idle\n")
            (fake / "calls").touch()
            env = {"HOME": str(root), "PATH": f"{tools}:{os.environ['PATH']}", "FAKE": str(fake)}
            done = subprocess.run(["bash", str(lab / "tart/diag.sh"), "run", "--case", case, "--out", str(root / "out")],
                                  env=env, text=True, capture_output=True, timeout=120)
            return done.returncode, done.stdout + done.stderr, (fake / "calls").read_text().split()

    def test_a_timeout_followed_by_a_stop_ends_the_case_before_the_restart(self):
        code, out, calls = self.run_case(("active", "idle"), ("failed", "idle"))
        self.assertEqual(code, 1, out)
        self.assertIn("connect-result: timeout", out)
        self.assertIn("FAIL the connect was not seen to fail within 90 s", out)
        self.assertEqual(calls.count("down"), 2, "the stop must still be tried after a timeout")
        self.assertNotIn("restart", calls)
        self.assertNotIn("save", calls)

    def test_a_failure_whose_stop_does_not_reach_idle_ends_the_case(self):
        code, out, calls = self.run_case(("failed", "stopping"), ("failed", "idle"))
        self.assertEqual(code, 1, out)
        self.assertIn("connect-result: failed", out)
        self.assertIn("FAIL the tunnel did not stop after the connect", out)
        self.assertNotIn("restart", calls)
        self.assertNotIn("save", calls)

    def test_a_timeout_after_the_restart_ends_the_case_before_the_export(self):
        code, out, calls = self.run_case(("failed", "idle"), ("active", "idle"))
        self.assertEqual(code, 1, out)
        self.assertEqual((calls.count("failconnect"), calls.count("restart")), (2, 1))
        self.assertNotIn("save", calls)

    def test_two_failures_with_stops_reach_the_export(self):
        # The fake guest writes no archive, so the judge still fails the case: only the way to the export is checked.
        _, out, calls = self.run_case(("failed", "idle"), ("failed", "idle"))
        self.assertEqual([c for c in calls if c in ("failconnect", "restart", "save")], ["failconnect", "restart", "failconnect", "save"], out)
        self.assertNotIn("did not complete", out)
        self.assertIn("connect-failed: ok", out)


if __name__ == "__main__":
    unittest.main()
