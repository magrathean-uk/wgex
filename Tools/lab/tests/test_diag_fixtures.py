# SPDX-License-Identifier: MIT
"""What `just lab diag` sets up in the guest and takes away again: only its own. The guest script runs here against fake pfctl,
hdiutil and sudo that keep their state in files; the host driver runs against a fake guest. Nothing reaches a guest or pf."""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

LAB = Path(__file__).resolve().parents[1]
MINE, OTHER = "0123456789abcdef", "fedcba9876543210"

FAKES = {
    "sudo": 'shift; exec "$@"',
    "plutil": "echo idle",
    # -a PARENT -s Anchors | -a ANCHOR -sr (fails for an anchor that does not exist) | -o none -a ANCHOR -f - | -a ANCHOR -F all
    "pfctl": 'case "$*" in *Anchors) echo "  com.apple/other"; [[ ! -e "$FAKE/anchor" ]] || echo "  com.apple/wgex" ;; '
             '*-sr) [[ ! -e "$FAKE/no-read" ]] || exit 1; cat "$FAKE/anchor" ;; *"-f -") cat >"$FAKE/new"; [[ ! -e "$FAKE/no-load" ]] || exit 1; '
             'mv "$FAKE/new" "$FAKE/anchor" ;; *"-F all") echo flush >>"$FAKE/flushes"; [[ ! -e "$FAKE/no-flush" ]] || exit 1; '
             ': >"$FAKE/anchor" ;; *) exit 64 ;; esac',
    # The timer's 900 seconds pass when the test says so; its later waits are short.
    "sleep": '[[ "$1" == 900 ]] || exec /bin/sleep 0.05; for ((i = 0; i < 400; i++)); do [[ ! -e "$FAKE/elapsed" ]] || exit 0; /bin/sleep 0.05; done; exit 1',
    # A mounted image holds a file that only a detach takes away.
    "hdiutil": 'last="${*: -1}"; case "$1" in create) : >"$last" ;; attach) while [[ "$1" != -mountpoint ]]; do shift; done; '
               'cp -R "$FAKE/volume/." "$2/" 2>/dev/null || true; : >"$2/on-the-volume" ;; '
               'detach) [[ ! -e "$FAKE/busy" ]] || exit 1; mkdir -p "$FAKE/volume"; cp -R "$last/." "$FAKE/volume/"; '
               'rm -rf "$last"; mkdir "$last" ;; esac',
}


def write_tool(path, body):
    path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body + "\n")
    path.chmod(0o755)


class GuestFixtureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="wgex-diag-fixtures."))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.fake, self.lab = self.root / "fake", self.root / "home/lab/diag"
        (self.root / "bin").mkdir()
        self.fake.mkdir()
        self.lab.mkdir(parents=True)
        for name, body in FAKES.items():
            write_tool(self.root / "bin" / name, body)

    def guest(self, *args):
        script = "guest_guard() { :; }\n" + (LAB / "tart/guest/diag.sh").read_text()
        env = {"HOME": str(self.root / "home"), "FAKE": str(self.fake), "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}"}
        process = subprocess.Popen(["bash", "-s", "--", *args], env=env, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True)
        self.addCleanup(self.end_group, process.pid)
        out, _ = process.communicate(script, timeout=60)
        return process.returncode, out

    @staticmethod
    def end_group(group):
        """Ends a timer that outlived its script while the fakes still exist: without them it would wait for ever and ask the
        real pfctl."""
        try:
            os.killpg(group, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):  # Nothing is left, or only a process that has already ended.
            pass

    def anchor(self):
        path = self.fake / "anchor"
        return path.read_text() if path.exists() else ""

    def flushes(self):
        path = self.fake / "flushes"
        return len(path.read_text().splitlines()) if path.exists() else 0

    def wait(self, condition):
        deadline = time.monotonic() + 15
        while not condition() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(condition())

    def timer(self, token):
        return int((self.lab / f"oversize-{token}.pid").read_text())

    @staticmethod
    def runs(pid):
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], text=True, capture_output=True).stdout.strip()
        return bool(state) and not state.startswith("Z")

    def test_a_run_loads_and_flushes_its_own_ruleset_and_ends_its_timer(self):
        code, out = self.guest("oversize", "on", MINE)
        self.assertEqual(code, 0, out)
        size = int(out.split("pf-section-bytes: ")[1])
        self.assertGreater(size, 1 << 20)
        labels = {line.split('"')[1] for line in self.anchor().splitlines()}
        self.assertEqual(len(labels), 9000)
        self.assertTrue(all(MINE in label and len(label) <= 63 for label in labels))
        pid = self.timer(MINE)
        self.assertTrue(self.runs(pid))
        self.assertEqual(self.guest("oversize", "off", MINE), (0, "oversize: flushed\n"))
        self.assertEqual((self.anchor(), self.flushes()), ("", 1))
        self.wait(lambda: not self.runs(pid))
        self.assertFalse((self.lab / f"oversize-{MINE}.pid").exists())

    def test_no_timer_outlives_its_test(self):
        self.guest("oversize", "on", MINE)
        pid = self.timer(MINE)
        self.assertTrue(self.runs(pid))
        self.doCleanups()
        self.wait(lambda: not self.runs(pid))

    def test_an_occupied_anchor_is_refused_and_the_clean_up_leaves_it(self):
        rules = "block drop quick all\n"
        (self.fake / "anchor").write_text(rules)
        code, out = self.guest("oversize", "on", MINE)
        self.assertEqual(code, 1)
        self.assertIn("already holds rules", out)
        self.assertEqual(self.guest("oversize", "off", MINE), (0, "oversize: not held by this run\n"))
        self.assertEqual((self.anchor(), self.flushes()), (rules, 0))

    def test_a_late_clean_up_leaves_the_ruleset_of_a_later_run(self):
        self.guest("oversize", "on", OTHER)
        rules = self.anchor()
        self.assertEqual(self.guest("oversize", "off", MINE), (0, "oversize: not held by this run\n"))
        self.assertEqual(self.anchor(), rules)
        self.assertTrue(self.runs(self.timer(OTHER)))

    def test_the_timer_of_a_lost_host_flushes_its_own_ruleset_only(self):
        self.guest("oversize", "on", MINE)
        pid = self.timer(MINE)
        (self.fake / "elapsed").touch()
        self.wait(lambda: not self.runs(pid))
        self.assertEqual((self.anchor(), self.flushes()), ("", 1))
        self.assertEqual(list(self.lab.iterdir()), [])

        (self.fake / "elapsed").unlink()
        self.guest("oversize", "on", MINE)
        pid = self.timer(MINE)
        (self.fake / "anchor").write_text("later rules\n")
        (self.fake / "elapsed").touch()
        self.wait(lambda: not self.runs(pid))
        self.assertEqual((self.anchor(), self.flushes()), ("later rules\n", 1))

    def test_a_flush_that_fails_is_reported_and_keeps_the_timer(self):
        self.guest("oversize", "on", MINE)
        (self.fake / "no-flush").touch()
        code, out = self.guest("oversize", "off", MINE)
        self.assertEqual(code, 1)
        self.assertIn("FAIL the oversize ruleset could not be flushed", out)
        self.assertTrue(self.runs(self.timer(MINE)))

    def test_a_ruleset_that_cannot_be_loaded_leaves_no_timer(self):
        (self.fake / "no-load").touch()
        self.assertEqual(self.guest("oversize", "on", MINE)[0], 1)
        self.assertFalse((self.lab / f"oversize-{MINE}.pid").exists())
        # A timer still there would flush what is loaded when its time is up.
        (self.fake / "anchor").write_text("later rules\n")
        (self.fake / "elapsed").touch()
        time.sleep(1)
        self.assertEqual((self.anchor(), self.flushes()), ("later rules\n", 0))

    def test_rules_that_cannot_be_read_are_not_taken_for_an_empty_anchor(self):
        (self.fake / "anchor").write_text("rules\n")
        (self.fake / "no-read").touch()
        code, out = self.guest("oversize", "on", MINE)
        self.assertEqual((code, self.anchor()), (1, "rules\n"))
        self.assertIn("could not be read", out)

        (self.fake / "no-read").unlink()
        (self.fake / "anchor").unlink()
        self.assertEqual(self.guest("oversize", "on", MINE)[0], 0)
        pid = self.timer(MINE)
        (self.fake / "no-read").touch()
        code, out = self.guest("oversize", "off", MINE)
        self.assertEqual(code, 1)
        self.assertIn("may still be loaded", out)
        self.assertTrue(self.runs(pid))
        # The timer does not give up on a failed read either.
        (self.fake / "elapsed").touch()
        time.sleep(0.5)
        self.assertEqual(self.flushes(), 0)
        (self.fake / "no-read").unlink()
        self.wait(lambda: not self.runs(pid))
        self.assertEqual((self.anchor(), self.flushes()), ("", 1))

    def test_a_run_prepares_and_releases_its_own_destination(self):
        for kind in ("normal", "readonly"):
            with self.subTest(kind):
                code, out = self.guest("dest", "prepare", kind, MINE)
                self.assertEqual(code, 0, out)
                self.assertIn("dest-path: ", out)
                self.assertEqual(self.guest("dest", "release", MINE), (0, "dest: released\n"))
                self.assertEqual(list(self.lab.iterdir()), [])

    def test_an_existing_destination_is_refused_and_the_clean_up_leaves_it(self):
        mounted = self.lab / "mnt-low-space/on-the-volume"
        mounted.parent.mkdir()
        mounted.touch()
        code, out = self.guest("dest", "prepare", "normal", MINE)
        self.assertEqual(code, 1)
        self.assertIn("unknown run", out)
        self.assertEqual(self.guest("dest", "release", MINE), (0, "dest: not held by this run\n"))
        self.assertTrue(mounted.exists())

    def test_the_destination_of_another_run_is_refused_by_name_and_left(self):
        self.guest("dest", "prepare", "readonly", OTHER)
        code, out = self.guest("dest", "prepare", "normal", MINE)
        self.assertEqual(code, 1)
        self.assertIn(f"dest release {OTHER}", out)
        self.assertEqual(self.guest("dest", "release", MINE), (0, "dest: not held by this run\n"))
        self.assertTrue((self.lab / "mnt-readonly/on-the-volume").exists())
        self.assertEqual(self.guest("dest", "release", OTHER), (0, "dest: released\n"))

    def test_an_image_that_does_not_detach_is_reported_and_can_be_released_later(self):
        self.guest("dest", "prepare", "readonly", MINE)
        (self.fake / "busy").touch()
        code, out = self.guest("dest", "release", MINE)
        self.assertEqual(code, 1)
        self.assertIn("FAIL a disk image could not be detached", out)
        self.assertTrue((self.lab / "mnt-readonly/on-the-volume").exists())
        (self.fake / "busy").unlink()
        self.assertEqual(self.guest("dest", "release", MINE), (0, "dest: released\n"))

    def test_a_missing_or_malformed_token_changes_nothing(self):
        (self.fake / "anchor").write_text("rules\n")
        for args in (("oversize", "off"), ("oversize", "off", "*"), ("dest", "release"), ("dest", "prepare", "normal")):
            with self.subTest(args):
                self.assertEqual(self.guest(*args)[0], 1)
        self.assertEqual((self.anchor(), self.flushes()), ("rules\n", 0))


# Answers for the guest. `script diag.sh ACTION ...` is logged; an action named in $FAKE_FAIL fails.
GUEST = r'''
case "$1" in
  header) shift; while [[ "$1" != --out ]]; do shift; done; echo header >"$2" ;;
  script)
    shift 2
    echo "$*" >>"$FAKE_LOG"
    [[ "$*" != ${FAKE_FAIL:-none}* ]] || { echo "FAIL refused"; exit 1; }
    case "$1 ${2:-}" in
      "dest prepare") echo "dest-path: /Users/admin/lab/diag/dest-normal" ;;
      now*) echo 1800000000.000 ;;
    esac
    ;;
  exec)
    [[ "${2:-}" != -i ]] || cat >/dev/null
    case "$*" in *save-panel*state) echo panel=open ;; *save-panel*) echo panel=saved ;; *) echo target=found ;; esac
    ;;
esac
'''


class HostCleanUpTests(unittest.TestCase):
    def run_case(self, fail="", case="section-oversize"):
        with tempfile.TemporaryDirectory(prefix="wgex-diag-host.") as scratch:
            root = Path(scratch).resolve()
            lab = root / "tree/Tools/lab"
            (lab / "tart").mkdir(parents=True)
            for name in ("diag.py", "harness-deadlines.sh", "tart/diag.sh", "tart/measure-lib.sh", "tart/lib.sh"):
                shutil.copy(LAB / name, lab / name)
            shutil.copytree(LAB / "tart/guest", lab / "tart/guest")
            write_tool(lab / "tart/clean-guest.sh", GUEST)
            (root / "bin").mkdir()
            write_tool(root / "bin/sleep", ":")
            log = root / "log"
            log.touch()
            env = {"HOME": str(root), "PATH": f"{root / 'bin'}:{os.environ['PATH']}", "FAKE_LOG": str(log), "FAKE_FAIL": fail}
            done = subprocess.run(["bash", str(lab / "tart/diag.sh"), "run", "--case", case, "--out", str(root / "out")],
                                  env=env, text=True, capture_output=True, timeout=60)
            return done.returncode, done.stdout + done.stderr, log.read_text().splitlines()

    def test_a_failed_preflight_asks_for_no_clean_up(self):
        code, _, calls = self.run_case(fail="preflight")
        self.assertEqual(code, 1)
        self.assertEqual([c.split()[0] for c in calls], ["preflight"])

    def test_a_refused_destination_stops_the_run_before_its_other_steps(self):
        code, _, calls = self.run_case(fail="dest prepare")
        self.assertEqual(code, 1)
        token = next(c for c in calls if c.startswith("dest prepare")).split()[-1]
        self.assertRegex(token, "^[0-9a-f]{16}$")
        self.assertEqual(calls[-1], f"dest release {token}")
        self.assertFalse([c for c in calls if c.startswith("oversize")])

    def test_a_refused_ruleset_is_cleaned_up_by_token(self):
        code, _, calls = self.run_case(fail="oversize on")
        self.assertEqual(code, 1)
        token = next(c for c in calls if c.startswith("oversize on")).split()[-1]
        self.assertEqual(calls[-2:], [f"oversize off {token}", f"dest release {token}"])

    def test_a_finished_run_releases_both_with_its_token_once(self):
        _, out, calls = self.run_case()
        token = next(c for c in calls if c.startswith("oversize on")).split()[-1]
        self.assertIn(f"dest prepare normal {token}", calls)
        self.assertEqual(calls[-2:], [f"oversize off {token}", f"dest release {token}"])
        self.assertEqual(sum(c.startswith(("oversize off", "dest release")) for c in calls), 2)
        self.assertNotIn("FAIL clean-up", out)

    def test_two_runs_have_different_tokens(self):
        tokens = {self.run_case(fail="dest prepare")[2][-1] for _ in range(2)}
        self.assertEqual(len(tokens), 2)

    def test_a_clean_up_that_fails_is_reported_and_the_other_one_still_runs(self):
        code, out, calls = self.run_case(fail="oversize off")
        self.assertEqual(code, 1)
        self.assertIn("FAIL clean-up: oversize off did not complete: FAIL refused", out)
        self.assertTrue(calls[-1].startswith("dest release"))


if __name__ == "__main__":
    unittest.main()
