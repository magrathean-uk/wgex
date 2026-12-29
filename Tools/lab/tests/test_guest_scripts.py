# SPDX-License-Identifier: MIT
"""Guest scripts of the measurement commands, run on this host with fake tools. What is proven here is the order and the
arguments of the commands a script issues (kill the pf states after the block loads, wait out the daemon's restart throttle,
press the window's action button, wait for the window's surface), never the guest's own behaviour.

The harness runs a script as the clean route does (guard first, script after) with the guard replaced by a stub and the
installed app path pointed at a fixture bundle; every tool the script calls is a fake that appends one line to a log."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from test_measure import M

GUEST = Path(__file__).resolve().parents[1] / "tart/guest"
PROFILE_ID = "0A1B2C3D-0000-4000-8000-000000000108"
OTHER_ID = "0A1B2C3D-0000-4000-8000-000000000207"
_spec = importlib.util.spec_from_file_location("od_scenarios_for_guest", GUEST.parents[1] / "ondemand/scenarios.py")
SCENARIOS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SCENARIOS)

FAKES = {
    # sudo runs nothing; it logs, answers `pfctl -s info`, swallows rules on stdin and plays the daemon restart.
    "sudo": r"""#!/bin/bash
printf 'sudo %s\n' "$*" >>"$LOG"
case "$*" in
  *'-s info'*) echo 'Status: Enabled for 0 days' ;;
  *'-f -'*) cat >/dev/null ;;
  *'launchctl kickstart'*) echo 200 >"$STATE/pid" ;;
esac
""",
    "nohup": "#!/bin/bash\nprintf 'nohup %s\\n' \"$*\" >>\"$LOG\"\n",
    "id": "#!/bin/bash\n[[ \"$1\" != -un ]] || echo admin\n",
    "route": "#!/bin/bash\necho '   interface: en0'\n",
    "sleep": "#!/bin/bash\nexit 0\n",
    "pgrep": "#!/bin/bash\ncat \"$STATE/pid\"\n",
    # The daemon's age: the values of AGES, one per call, the last one repeated.
    "ps": r"""#!/bin/bash
n=$(($(cat "$STATE/ps-calls" 2>/dev/null || echo 0) + 1))
echo "$n" >"$STATE/ps-calls"
read -r -a ages <<<"$AGES"
i=$((n - 1))
((i < ${#ages[@]})) || i=$((${#ages[@]} - 1))
printf 'ps etime %s\n' "${ages[i]}" >>"$LOG"
echo "  ${ages[i]}"
""",
    # The WGEX command line tool: status reports the phase file; a press moves the tunnel to `preparing`, which then becomes active.
    "wgex": r"""#!/bin/bash
case "$1" in
  status)
    p="$(cat "$STATE/phase")"
    printf '{"phase":"%s","protection":"on"}\n' "$p"
    [[ "$p" != preparing ]] || echo active >"$STATE/phase"
    ;;
  down) echo idle >"$STATE/phase" ;;
  up) printf 'cli up %s\n' "$2" >>"$LOG"; echo active >"$STATE/phase" ;;
esac
""",
    # asu.sh: the console-session runner. The window title is the file `title`; the sidebar rows are the file `rows`.
    "asu.sh": r"""#!/bin/bash
printf 'asu %s\n' "$*" >>"$LOG"
case "$*" in
  *ax-dump*wgex.main.action*) printf 'AXWindow | name=%s | value= | desc= | id= | pos=0,30 size=1024x752\nax-walk: elements=3 truncated=0 errors=0 target=found\n' "$(cat "$STATE/title")" ;;
  *ax-dump*) printf 'AXWindow | name=%s | value= | desc= | id= | pos=0,30 size=1024x752\n' "$(cat "$STATE/title")"; cat "$STATE/rows"; echo 'ax-walk: elements=9 truncated=0 errors=0' ;;
  *arrow-keys*)
    echo path=window
    if [[ "$*" == *' down '* && -f "$STATE/title-after-selection" ]]; then cp "$STATE/title-after-selection" "$STATE/title"; fi
    ;;
  *ax-action*) echo path=element; echo preparing >"$STATE/phase" ;;
esac
""",
}


# Where the fixture app stands for /Applications/WGEX.app in a script's text. Relative to the working directory, because the
# scripts use the path unquoted and the scratch path may hold spaces.
APP = "./WGEX.app"


class GuestHarness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.home, self.state, self.bin = self.root / "home", self.root / "state", self.root / "bin"
        self.log = self.root / "calls.log"
        self.app = self.root / "WGEX.app"
        for path in (self.home / "lab/gui", self.state, self.bin, self.app / "Contents/Helpers", self.app / "Contents/Library/LaunchDaemons"):
            path.mkdir(parents=True)
        (self.app / "Contents/Library/LaunchDaemons/com.magrathean.test.plist").write_text("")
        self.log.write_text("")
        for name, text in FAKES.items():
            target = self.home / "lab/gui" / name if name == "asu.sh" else self.app / "Contents/Helpers/wgex" if name == "wgex" else self.bin / name
            target.write_text(text)
            target.chmod(0o755)
        for name, text in (("phase", "idle"), ("pid", "100"), ("title", "wgex-lab-default"), ("rows", "")):
            (self.state / name).write_text(text + "\n")

    def run_script(self, name, *args, ages="01:30", timeout=60):
        text = (GUEST / name).read_text().replace("/Applications/WGEX.app", APP)
        script = self.root / "script.sh"
        script.write_text("guest_guard() { :; }\nguest_lab_user() { echo admin; }\n" + text)
        env = {"PATH": f"{self.bin}:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(self.home), "LOG": str(self.log),
               "STATE": str(self.state), "AGES": ages}
        return subprocess.run(["bash", str(script), *args], cwd=self.root, env=env, capture_output=True, text=True, timeout=timeout,
                              check=False)

    def calls(self):
        return self.log.read_text().splitlines()

    def index(self, pattern, calls=None):
        calls = self.calls() if calls is None else calls
        return next(i for i, line in enumerate(calls) if re.search(pattern, line))


class PeerlossGuestTests(GuestHarness):
    RULES = ("block drop quick on en0 inet proto udp from any to 192.0.2.10 port = 51820",
             "block drop quick on en0 inet proto udp from 192.0.2.10 port = 51820 to any")

    def test_pf_states_of_the_endpoint_are_killed_in_both_directions_after_the_rules_load(self):
        result = self.run_script("peerloss.sh", "inject", "60", "com.apple/000.wgex-lab", "192.0.2.10", *self.RULES)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        load = self.index(r"pfctl -o none -a com\.apple/000\.wgex-lab -f -", calls)
        outbound = self.index(r"pfctl -k 0\.0\.0\.0/0 -k 192\.0\.2\.10$", calls)
        inbound = self.index(r"pfctl -k 192\.0\.2\.10 -k 0\.0\.0\.0/0$", calls)
        self.assertLess(load, min(outbound, inbound), "an established keep-state entry would still pass the traffic")
        # The kill is part of what the judge reads back, between the load and the anchor listing taken after it.
        self.assertRegex(result.stdout, r"(?s)== load.*E inject .*== states-killed.*== anchors-after")

    def test_a_failed_state_kill_is_printed_not_hidden(self):
        (self.bin / "sudo").write_text(FAKES["sudo"].replace("esac", "esac\n[[ \"$*\" != *' -k '* ]] || exit 1"))
        result = self.run_script("peerloss.sh", "inject", "60", "com.apple/000.wgex-lab", "192.0.2.10", *self.RULES)
        self.assertIn("FAIL pfctl could not kill the states towards the endpoint", result.stdout)

    def test_an_endpoint_that_is_not_an_address_changes_nothing(self):
        for endpoint in ("example.com", "192.0.2.10; reboot", "0.0.0.0/0"):
            with self.subTest(endpoint=endpoint):
                result = self.run_script("peerloss.sh", "inject", "60", "com.apple/000.wgex-lab", endpoint, *self.RULES)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse([line for line in self.calls() if line.startswith("sudo")])

    def test_the_endpoint_read_prints_the_endpoint_and_nothing_else_of_the_private_profile(self):
        (self.home / "lab/wgex-lab-default.conf").write_text(
            "[Interface]\nPrivateKey = SYNTHETIC-NOT-A-KEY-0000000000000000000000000=\nAddress = 10.77.0.2/32\n"
            "[Peer]\nPublicKey = SYNTHETIC-PUBLIC-0000000000000000000000000000000=\nEndpoint = 192.0.2.10:51820\n")
        result = self.run_script("peerloss.sh", "endpoint", "default")
        self.assertEqual((result.returncode, result.stdout), (0, "192.0.2.10 51820 en0\n"), result.stderr)
        self.assertNotIn("SYNTHETIC", result.stdout + result.stderr)

    def lift(self, *failing, token="4242"):
        """One lift with a saved token, in which each pfctl call that contains one of `failing` fails."""
        stage = self.home / "lab/peerloss"
        stage.mkdir(parents=True, exist_ok=True)
        (stage / "pf-token").write_text(token + "\n")
        refuse = "".join(f"\n[[ \"$*\" != *'{text}'* ]] || exit 1" for text in failing)
        (self.bin / "sudo").write_text(FAKES["sudo"].replace("esac", "esac" + refuse))
        return self.run_script("peerloss.sh", "lift", "com.apple/000.wgex-lab"), stage / "pf-token"

    def test_a_lift_that_worked_leaves_one_mark_and_no_token(self):
        result, token = self.lift()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(re.findall(r"(?m)^E lift \d+\.\d+$", result.stdout)), 1, result.stdout)
        self.assertNotIn("FAIL", result.stdout)
        self.assertFalse(token.exists())
        self.index(r"pfctl -X 4242$")

    def test_a_failed_flush_fails_the_lift_and_writes_no_mark(self):
        result, token = self.lift(" -F all")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FAIL the lab anchor could not be flushed", result.stdout.splitlines())
        self.assertNotIn("E lift", result.stdout)
        self.assertFalse(token.exists(), "the reference was released all the same")

    def test_a_failed_release_fails_the_lift_and_keeps_the_token_for_the_next_one(self):
        result, token = self.lift(" -X ")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FAIL the pf reference could not be released", result.stdout.splitlines())
        self.assertIn("E lift", result.stdout, "the block itself is gone")
        self.assertEqual(token.read_text(), "4242\n")

    def test_the_timer_of_the_block_removes_a_token_only_when_it_released_it(self):
        text = (GUEST / "peerloss.sh").read_text()
        timer = re.search(r"nohup bash -c '([^']+)' _ ", text)[1]
        token = self.root / "pf-token"
        for refuse, left in (("", False), ("\n[[ \"$*\" != *' -X '* ]] || exit 1", True)):
            with self.subTest(left=left):
                token.write_text("4242\n")
                (self.bin / "sudo").write_text(FAKES["sudo"].replace("esac", "esac" + refuse))
                watchdog = self.root / "watchdog"
                watchdog.write_text("block\n")  # the timer still owns its block; its lock program is a no-op here
                subprocess.run(["bash", "-c", timer, "_", "1", "com.apple/000.wgex-lab", str(token), str(watchdog), "block",
                                str(self.root / "lock"), "1"], check=False, timeout=60,
                               env={"PATH": f"{self.bin}:/usr/bin:/bin", "LOG": str(self.log), "STATE": str(self.state)})
                self.assertEqual(token.exists(), left)


class SignInSamplerGuestTests(GuestHarness):
    """The sampler of the on-demand sign-in row lives as long as the window, the link loss and 400 s together. Each of the two
    durations is an argument of at most 999 s; their sum may be longer."""
    RUN = "0123456789abcdef"
    LABEL = "od-signin-linkloss"
    # The tunnel is blocked until the confirm press opens the window, and again after the End press.
    ASU = r"""#!/bin/bash
case "$*" in
  *confirmCaptiveWindow*) echo captiveWindow >"$STATE/protection" ;;
  *endCaptiveWindow*) echo blocked >"$STATE/protection" ;;
esac
"""

    def signin(self, loss, window):
        for path, text in ((self.home / "lab/gui/asu.sh", self.ASU), (self.app / "Contents/Helpers/wgex", "#!/bin/bash\n"),
                           (self.bin / "plutil", '#!/bin/bash\ncat "$STATE/protection"\n')):
            path.write_text(text)
            path.chmod(0o755)
        (self.state / "protection").write_text("blocked\n")
        self.log.write_text("")
        return self.run_script("ondemand.sh", self.RUN, "signin-run", "wgex-lab-default", loss, window, self.LABEL)

    def sampler(self):
        """The lifetime the sampler was started with. It starts in the background, so its line may come a moment later."""
        for _ in range(100):
            if found := re.findall(rf"^nohup bash .+/sampler\.sh .+/record-{self.LABEL} (\S+)$", self.log.read_text(), re.M):
                return found
            time.sleep(0.05)
        return []

    def test_every_window_the_app_offers_is_sampled_to_its_end_with_the_default_loss(self):
        host = (GUEST.parent / "ondemand.sh").read_text()
        loss = re.search(r"^profile=full loss=(\d+) ", host, re.M).group(1)
        page = (GUEST.parents[3] / "Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacProtectionPage.swift").read_text()
        picker = page[page.index("captiveWindowSeconds"):page.index("MacStrings.signInWindow)")]
        choices = re.findall(r"\.tag\((\d+)\)", picker)
        self.assertEqual(choices, ["60", "120", "300", "600"])
        for window in choices:
            with self.subTest(window=window):
                result = self.signin(loss, window)
                self.assertEqual((result.returncode, result.stdout), (0, f"signin-run done {self.LABEL}\n"), result.stderr)
                self.assertEqual(self.sampler(), [str(int(window) + int(loss) + 400)])

    def test_a_lifetime_may_pass_three_digits_up_to_the_longest_valid_input(self):
        for loss, window, lifetime in (("20", "578", "998"), ("20", "579", "999"), ("20", "580", "1000"), ("999", "999", "2398")):
            with self.subTest(lifetime=lifetime):
                result = self.signin(loss, window)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.sampler(), [lifetime])

    def test_a_duration_that_is_no_number_of_one_to_three_digits_starts_nothing(self):
        for bad in ("", "0", "060", "1000", "99999", "-5", "6e2", "600s", "SECONDS"):
            for loss, window in ((bad, "600"), ("20", bad)):
                with self.subTest(loss=loss, window=window):
                    result = self.signin(loss, window)
                    self.assertEqual((result.returncode, result.stdout), (1, "FAIL usage: signin-run NAME LOSS WINDOW LABEL\n"), result.stderr)
                    self.assertEqual(self.calls(), [])
                    self.assertFalse((self.home / f"lab/ondemand/record-{self.LABEL}").exists())

    def test_the_lifetime_itself_is_bounded(self):
        text = (GUEST / "ondemand.sh").read_text()
        check = re.search(r"^valid_lifetime\(\) .*$", text, re.M).group(0)
        for value, valid in (("1", True), ("999", True), ("1000", True), ("2398", True), ("2399", False), ("9999", False), ("10000", False),
                             ("0", False), ("01020", False), ("-1", False), ("", False), ("SECONDS", False)):
            with self.subTest(value=value):
                result = subprocess.run(["bash", "-euc", check + '\nif valid_lifetime "$1"; then echo yes; else echo no; fi', "bash", value],
                                        capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(result.stdout, "yes\n" if valid else "no\n", result.stderr)


class PeerlossWatchdogTests(GuestHarness):
    """The timer that lifts a block by itself, run for real against a fake pf and a clock that only the test moves."""
    ANCHOR = "com.apple/000.wgex-lab"
    TOOLS = {
        # pf as far as these tests need it: one anchor (file `rules`) and one reference, whose token is new each time.
        "sudo": r"""#!/bin/bash
printf 'sudo %s\n' "$*" >>"$LOG"
[[ ! -e "$STATE/refuse" || "$*" != *"$(cat "$STATE/refuse")"* ]] || exit 1
case "$*" in
  *'-s info'*) [[ -e "$STATE/reference" ]] && echo 'Status: Enabled for 0 days' || echo 'Status: Disabled' ;;
  *'pfctl -E'*)
    echo x >>"$STATE/references"
    echo "$((4000 + $(wc -l <"$STATE/references")))" >"$STATE/reference"
    echo "Token : $(cat "$STATE/reference")"
    ;;
  *'pfctl -X '*) [[ "${!#}" == "$(cat "$STATE/reference" 2>/dev/null)" ]] && rm "$STATE/reference" ;;
  *'-f -'*) cat >"$STATE/rules" ;;
  *'-F all'*)
    if [[ -e "$STATE/hold" ]]; then echo x >>"$STATE/held"; fi
    while [[ -e "$STATE/hold" ]]; do /bin/sleep 0.02; done
    rm -f "$STATE/rules"
    ;;
esac
""",
        "nohup": "#!/bin/bash\n\"$@\"\necho ended >>\"$STATE/ended\"\n",
        "sleep": r"""#!/bin/bash
due=$(($(cat "$STATE/clock") + $1))
echo "$due" >>"$STATE/due"
while (($(cat "$STATE/clock") < due)) && [[ -d "$STATE" ]]; do /bin/sleep 0.02; done
""",
    }

    def setUp(self):
        super().setUp()
        for name, text in self.TOOLS.items():
            (self.bin / name).write_text(text)
        self.advance(0)
        self.addCleanup(self.advance, 10**6)

    def lines(self, name):
        path = self.state / name
        return path.read_text().splitlines() if path.exists() else []

    def wait_for(self, name, count):
        limit = time.monotonic() + 30
        while len(self.lines(name)) < count:
            self.assertLess(time.monotonic(), limit, f"{name}: {self.lines(name)}, expected {count}")
            time.sleep(0.01)

    def set_clock(self, now):
        (self.state / "clock.new").write_text(f"{now}\n")
        (self.state / "clock.new").replace(self.state / "clock")

    def advance(self, now):
        """Moves the clock, and returns when every timer that is due by then has finished."""
        self.set_clock(now)
        self.wait_for("ended", sum(int(due) <= now for due in self.lines("due")))

    def inject(self, seconds):
        timers = len(self.lines("due"))
        result = self.run_script("peerloss.sh", "inject", str(seconds), self.ANCHOR, "192.0.2.10", *PeerlossGuestTests.RULES)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.wait_for("due", timers + 1)
        self.assertTrue(self.in_force())

    def lift(self):
        return self.run_script("peerloss.sh", "lift", self.ANCHOR).stdout

    def in_force(self):
        """Whether the block is loaded and pf is on; one without the other is a broken measurement or a leftover."""
        rules, reference = (self.state / "rules").exists(), (self.state / "reference").exists()
        self.assertEqual(rules, reference)
        return rules

    def test_the_timer_of_a_finished_run_leaves_the_next_run_alone(self):
        # A block of 10 s has a timer of 40 s. With 2 s of recovery the next block is loaded long before it is due.
        self.inject(40)
        self.advance(10)
        self.assertNotIn("FAIL", self.lift())
        self.advance(12)
        self.inject(40)
        before = self.calls()
        self.advance(40)
        self.assertEqual(self.lines("ended"), ["ended"])
        self.assertTrue(self.in_force(), "the first run's timer lifted the second run's block")
        self.assertEqual(self.calls(), before, "the first run's timer still reached pf")
        self.advance(52)
        self.assertFalse(self.in_force(), "the second run's own timer still lifts its block")

    def test_the_timer_cleans_up_an_interrupted_run_and_a_late_lift_is_harmless(self):
        self.inject(40)
        self.advance(39)
        self.assertTrue(self.in_force())
        self.advance(40)
        self.assertFalse(self.in_force())
        for _ in range(2):
            self.assertNotIn("FAIL", self.lift())
        self.assertFalse(self.in_force())

    def test_a_new_run_takes_over_what_an_interrupted_one_left(self):
        self.inject(40)
        self.advance(20)
        self.inject(40)
        self.advance(40)
        self.assertTrue(self.in_force(), "the interrupted run's timer lifted the new block")
        self.advance(60)
        self.assertFalse(self.in_force(), "the new timer also releases the reference that the first run took")

    def test_a_failed_lift_leaves_the_timer_to_try_again(self):
        self.inject(40)
        (self.state / "refuse").write_text(" -F all")
        self.assertIn("FAIL the lab anchor could not be flushed", self.lift())
        (self.state / "refuse").unlink()
        self.assertTrue((self.state / "rules").exists())
        self.advance(40)
        self.assertFalse(self.in_force())

    def test_a_refused_release_keeps_the_token_for_the_timer(self):
        self.inject(40)
        (self.state / "refuse").write_text(" -X ")
        self.assertIn("FAIL the pf reference could not be released", self.lift())
        (self.state / "refuse").unlink()
        self.assertTrue((self.state / "reference").exists())
        self.advance(40)
        self.assertFalse(self.in_force(), "the timer had no token left to release")

    def test_a_new_block_waits_for_an_older_timer_that_is_already_at_work(self):
        self.inject(40)
        hold = self.state / "hold"
        hold.write_text("")
        self.addCleanup(hold.unlink, missing_ok=True)
        self.set_clock(40)
        self.wait_for("held", 1)
        results = []
        args = ("peerloss.sh", "inject", "40", self.ANCHOR, "192.0.2.10", *PeerlossGuestTests.RULES)
        run = threading.Thread(target=lambda: results.append(self.run_script(*args)))
        run.start()
        # Without the lock the new block is loaded within this second, and the old timer then flushes it.
        run.join(1)
        hold.unlink()
        run.join()
        self.assertEqual(results[0].returncode, 0, results[0].stdout + results[0].stderr)
        self.wait_for("ended", 1)
        self.wait_for("due", 2)
        self.assertTrue(self.in_force(), "the old timer lifted the new block")
        self.advance(80)
        self.assertFalse(self.in_force())


class RestartUpGuestTests(GuestHarness):
    def setUp(self):
        super().setUp()
        profiles = self.home / "Library/Application Support/WGEX/profiles"
        profiles.mkdir(parents=True)
        for name, identity in (("wgex-lab-default", PROFILE_ID), ("wgex-lab-other", OTHER_ID)):
            (profiles / f"{identity}.json").write_text(json.dumps({"profile": {"name": name, "id": identity}}))
        rows = "".join(f"AXRow | name=x | value= | desc= | id=wgex.main.tunnel.{identity} | pos=20,{y} size=200x30 en=true\n"
                       for identity, y in ((OTHER_ID, 100), (PROFILE_ID, 140), (PROFILE_ID, 142)))
        (self.state / "rows").write_text(rows)

    def trial(self, surface, **kw):
        (self.state / "pid").write_text("100\n")  # each trial starts with the old daemon
        return self.run_script("restart-up.sh", "trial", surface, "wgex-lab-default", "5", **kw)

    def test_a_trial_waits_until_the_daemon_is_older_than_the_restart_throttle_before_restarting_it(self):
        result = self.trial("cli", ages="00:20 00:45 01:05")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        ages = [line for line in calls if line.startswith("ps etime")]
        self.assertEqual(ages, ["ps etime 00:20", "ps etime 00:45", "ps etime 01:05"])
        self.assertLess(self.index(r"ps etime 01:05", calls), self.index(r"launchctl kickstart -k system/com\.magrathean\.test", calls))
        self.assertRegex(result.stdout, r"(?m)^restart \d+\.\d+\n(attempt .*\n)*up \d+\.\d+\nactive \d+\.\d+\n$")

    def test_an_old_daemon_is_restarted_without_waiting(self):
        self.assertEqual(self.trial("cli", ages="05:00").returncode, 0)
        self.assertEqual([line for line in self.calls() if line.startswith("ps etime")], ["ps etime 05:00"])

    def test_the_app_surface_presses_the_window_button_not_the_menu_command(self):
        result = self.trial("app")
        self.assertEqual(result.returncode, 0, result.stderr)
        presses = [line for line in self.calls() if "ax-action" in line]
        self.assertEqual(len(presses), 1)
        self.assertTrue(presses[0].endswith("WGEX 1 wgex.main.action press-only AXButton"), presses[0])
        self.assertNotIn("connectionCommand", "\n".join(self.calls()))
        self.assertRegex(result.stdout, r"(?m)^active \d+\.\d+$")

    def press_reports(self, report, status=0):
        """The button helper prints `report`, and the tunnel leaves idle at the same time."""
        asu = self.home / "lab/gui/asu.sh"
        asu.write_text(FAKES["asu.sh"].replace("echo path=element; echo preparing >\"$STATE/phase\"",
                                               f"printf '{report}\\n'; echo preparing >\"$STATE/phase\"; exit {status}"))
        self.assertIn(report, asu.read_text())

    def test_a_replacement_daemon_that_is_already_active_is_no_app_trial(self):
        (self.bin / "sudo").write_text(FAKES["sudo"].replace('echo 200 >"$STATE/pid"', 'echo 200 >"$STATE/pid"; echo active >"$STATE/phase"'))
        result = self.trial("app")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse([line for line in self.calls() if "ax-action" in line])
        self.assertIn("FAIL the tunnel left idle (active) before a delivered Connect press; last press report: none\n", result.stdout)
        self.assertNotRegex(result.stdout, r"(?m)^(up|active) ")
        self.assertTrue(M.restart("app", 1, result.stdout)[1])
        # The command line surface is timed by its own accepted request, whatever the phase was.
        cli = self.trial("cli")
        self.assertRegex(cli.stdout, r"(?m)^restart \d+\.\d+\nattempt \d+\.\d+ rc=0 \nup \d+\.\d+\nactive \d+\.\d+\n$")
        self.assertFalse(M.restart("cli", 1, cli.stdout)[1])

    def test_a_press_that_was_not_delivered_does_not_explain_the_departure_from_idle(self):
        for report, status in (("path=miss", 0), ("path=error number=-25200", 0), ("execution error: no window (-1719)", 1), ("path=element", 1)):
            with self.subTest(report=report, status=status):
                self.press_reports(report, status)
                result = self.trial("app")
                self.assertRegex(result.stdout, rf"(?m)^attempt \d+\.\d+ rc={status} {re.escape(report)}$")
                self.assertIn(f"before a delivered Connect press; last press report: rc={status} {report}\n", result.stdout)
                self.assertNotRegex(result.stdout, r"(?m)^(up|active) ")

    def test_a_delivered_press_keeps_its_whole_report_and_is_a_trial(self):
        self.press_reports("pressedAt=1793447404.498\\npath=element")
        result = self.trial("app")
        self.assertRegex(result.stdout, r"(?m)^attempt \d+\.\d+ rc=0 pressedAt=1793447404\.498 path=element\nup \d+\.\d+\nactive \d+\.\d+\n$")
        line, failed = M.restart("app", 1, result.stdout)
        self.assertFalse(failed, line)
        self.assertIn("path=element", line)

    def test_the_app_surface_selects_the_tunnel_under_test_by_its_row(self):
        (self.state / "title").write_text("wgex-lab-other – Connected\n")
        (self.state / "title-after-selection").write_text("wgex-lab-default\n")
        result = self.trial("app")
        self.assertEqual(result.returncode, 0, result.stderr)
        keys = [line.split("wgex.main.profiles ")[1] for line in self.calls() if "arrow-keys" in line]
        self.assertEqual(keys, ["up 2 fallback", "down 1 fallback"], "two rows, the wanted one second (a duplicate id is one row)")
        self.assertLess(self.index(r"arrow-keys"), self.index(r"ax-action"))
        self.assertIn("selected wgex-lab-default\n", result.stdout)

    def test_a_tunnel_that_is_already_selected_is_not_touched_and_the_status_suffix_is_accepted(self):
        (self.state / "title").write_text("wgex-lab-default – Disconnected\n")
        self.assertEqual(self.trial("app").returncode, 0)
        self.assertFalse([line for line in self.calls() if "arrow-keys" in line])

    def test_a_wrong_selection_is_a_failed_trial_that_measures_nothing(self):
        (self.state / "title").write_text("wgex-lab-other\n")  # the keys change nothing: title-after-selection is absent
        result = self.trial("app")
        self.assertIn('FAIL the selected tunnel is "wgex-lab-other", not wgex-lab-default; no trial was run', result.stdout)
        self.assertNotIn("restart ", result.stdout)
        self.assertFalse([line for line in self.calls() if "kickstart" in line or "ax-action" in line])

    def test_a_title_that_only_starts_with_the_name_is_not_the_requested_tunnel(self):
        (self.state / "title").write_text("wgex-lab-default-copy\n")
        self.assertIn("FAIL the selected tunnel is", self.trial("app").stdout)

    def test_no_sidebar_row_for_the_tunnel_is_named(self):
        (self.state / "title").write_text("wgex-lab-other\n")
        (self.state / "rows").write_text("")
        result = self.trial("app")
        self.assertIn("FAIL the sidebar has no row for wgex-lab-default (0 rows read)", result.stdout)

    def test_the_cli_surface_needs_no_window(self):
        self.assertEqual(self.trial("cli").returncode, 0)
        self.assertFalse([line for line in self.calls() if line.startswith("asu")])


class ObserverGuestTests(GuestHarness):
    """The observers' own failures: each is printed or refused, never an empty reading."""
    KEY = "SYNTHETIC-NOT-A-KEY-0000000000000000000000000"
    ARCHIVE = "/Users/admin/lab/m07/export.zip"

    def sudo(self, extra):
        (self.bin / "sudo").write_text(FAKES["sudo"].replace("esac", "esac\n" + extra))

    def traffic_state(self, name, text):
        path = self.home / "lab/traffic" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def test_a_resolver_that_cannot_be_restored_keeps_its_saved_setting_and_fails_the_clean_up(self):
        for saved in ("Ethernet\nnone\n", "Ethernet\n192.0.2.1 192.0.2.2\n"):
            with self.subTest(saved=saved):
                self.log.write_text("")
                self.sudo('[[ "$*" != *networksetup* ]] || exit 1')
                state = self.traffic_state("resolver-original", saved)
                result = self.run_script("traffic.sh", "cleanup")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("FAIL the resolver could not be restored", result.stdout)
                self.assertNotIn("resolver restored", result.stdout)
                self.assertEqual(state.read_text(), saved)
                self.assertFalse([line for line in self.calls() if "rm -rf" in line])

    def test_a_restored_resolver_is_reported_and_the_state_removed(self):
        state = self.traffic_state("resolver-original", "Ethernet\nnone\n")
        result = self.run_script("traffic.sh", "cleanup")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("resolver restored", result.stdout)
        self.assertFalse(state.exists())
        self.index(r"networksetup -setdnsservers Ethernet empty$")
        self.index(r"rm -rf .*/lab/traffic$")

    def test_a_capture_is_filtered_when_it_is_read_and_says_when_it_was_cut(self):
        self.traffic_state("up-en0.pcap", "")
        for lines, cut in ((2000, False), (2001, True)):
            with self.subTest(lines=lines):
                self.sudo('[[ "$*" != *tcpdump* ]] || for ((i = 0; i < %d; i++)); do echo packet; done' % lines)
                result = self.run_script("traffic.sh", "capture-stop", "up")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.count("packet\n"), 2000)
                self.assertEqual("FAIL the capture was cut" in result.stdout, cut)
        self.index(r"tcpdump .*port 53 or port 853 or host 203\.0\.113\.9$")

    def scan(self, log, status=0):
        (self.root / "guard.sh").write_text("guest_guard() { :; }\n")
        (self.bin / "unzip").write_text(f"#!/bin/bash\nprintf '[Interface]\\nPrivateKey = {self.KEY}=\\n'\n")
        (self.bin / "unzip").chmod(0o755)
        (self.state / "log").write_text(log)
        self.sudo('[[ "$*" != *"log show"* ]] || { cat "$STATE/log"; exit %d; }' % status)
        return self.run_script("../../m07/guest/export-restore.sh", "log-scan", "1800", self.ARCHIVE)

    def test_the_log_scan_counts_the_lines_it_read_at_every_level(self):
        lines = ("2026-01-01 10:00:00.000 I  WGEX[200:1a] [com.example:ui] opened\n"
                 "2026-01-01 10:00:01.000 Db WGEXDaemon[100:2b] [com.example:tunnel] started\n")
        self.assertEqual(self.scan(lines).stdout, "log-secret-hits 0 lines 2\n")
        self.index(r"log show .*--info --debug ")
        self.assertEqual(self.scan(lines + f"2026-01-01 10:00:02.000 Db WGEXDaemon[100:2b] {self.KEY}=\n").stdout, "log-secret-hits 1 lines 3\n")

    def test_a_log_that_was_not_read_is_no_scan(self):
        line = "2026-01-01 10:00:00.000 I  WGEX[200:1a] [com.example:ui] opened\n"
        header = 'Filtering the log data using "process == "WGEX" OR process == "WGEXDaemon""\n'
        for log, status in (("", 1), (line, 1), ("", 0), (header, 0)):
            with self.subTest(log=log, status=status):
                result = self.scan(log, status)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("log-secret-hits", result.stdout)

    def test_a_filter_that_cannot_be_read_is_an_error_not_an_empty_anchor(self):
        (self.root / "guard.sh").write_text("guest_guard() { :; }\n")
        self.sudo('[[ "$*" != *pfctl* ]] || exit 1')
        result = self.run_script("../../m08/guest/m08-actions.sh", "anchor")
        self.assertEqual(result.stdout, "# error rules\n# error anchors\n", result.stderr)

    def test_an_on_demand_action_that_stops_before_its_record_leaves_the_earlier_runs_identifier(self):
        record = self.home / "lab/ondemand/record-od-manual-stop-cycle"
        record.parent.mkdir(parents=True)
        record.write_text("meta run-id=fedcba9876543210\n")
        run = "0123456789abcdef"
        # No saved profile answers in the fixture guest, so the action refuses before it starts a record.
        failed = self.run_script("ondemand.sh", run, "manual-stop-cycle", "wgex-lab-default", "20", "5", "od-manual-stop-cycle")
        self.assertEqual(failed.returncode, 1, failed.stderr)
        self.assertIn("FAIL no saved profile", failed.stdout)
        collected = self.run_script("ondemand.sh", run, "collect", "od-manual-stop-cycle")
        self.assertEqual(collected.stdout, "meta run-id=fedcba9876543210\n", "the judge refuses this record: it names another run")

    def test_the_documented_recovery_command_restores_the_network_service_without_a_run_identifier(self):
        # rows.json, OD-OFFLINE-BOOT: `just lab clean script ondemand.sh offline-restore` after a killed run.
        service = self.home / "lab/ondemand/offline-service"
        service.parent.mkdir(parents=True)
        service.write_text("Ethernet\n")
        for args in (("offline-restore",), ("0123456789abcdef", "offline-restore")):
            with self.subTest(args=args):
                self.log.write_text("")
                result = self.run_script("ondemand.sh", *args)
                self.assertEqual((result.returncode, result.stdout), (0, "network service on again\n"), result.stderr)
                self.assertEqual(self.calls(), ["sudo -n /usr/sbin/networksetup -setnetworkserviceenabled Ethernet on"])
        service.unlink()
        self.assertEqual(self.run_script("ondemand.sh", "offline-restore").stdout, "nothing to restore\n")

    def test_every_other_on_demand_action_still_needs_the_run_identifier(self):
        for args in (("collect", "od-dup-events"), ("offline-prepare", "wgex-lab-default"), ("offline-restore", "extra"), ("await-blocked",)):
            with self.subTest(args=args):
                result = self.run_script("ondemand.sh", *args)
                self.assertEqual((result.returncode, result.stdout), (1, "FAIL bad run identifier\n"), result.stderr)
        self.assertEqual(self.calls(), [])


class OnDemandProfileTests(GuestHarness):
    """Every check of the on-demand rows is about the requested profile, and each evaluation reads one status response."""
    RUN = "0123456789abcdef"
    # `on-demand ID on` arms ID, unless the file `stuck` says that another profile stays armed.
    WGEX = r"""#!/bin/bash
case "$1" in
  list) printf '{"unreadable":0,"tunnels":[{"name":"wgex-lab-default","id":"%s"},{"name":"wgex-lab-other","id":"%s"}]}\n' "$REQUESTED" "$OTHER" ;;
  status)
    echo status >>"$LOG"
    [[ ! -f "$STATE/unreadable" ]] || { echo 'not json'; exit; }
    armed="$(cat "$STATE/armed")"
    printf '{"phase":"active","protection":"protected","onDemand":{"armedProfileID":%s,"activated":true}}\n' "${armed:-null}"
    ;;
  on-demand)
    echo "arm $2" >>"$LOG"
    [[ -f "$STATE/stuck" ]] || printf '"%s"' "$2" >"$STATE/armed"
    ;;
esac
""".replace("$REQUESTED", PROFILE_ID).replace("$OTHER", OTHER_ID)

    def setUp(self):
        super().setUp()
        (self.app / "Contents/Helpers/wgex").write_text(self.WGEX)
        profiles = self.home / "Library/Application Support/WGEX/profiles"
        profiles.mkdir(parents=True)
        (profiles / f"{PROFILE_ID}.json").write_text(json.dumps({"profile": {"onDemand": {"ethernetOnly": {}}}}))

    def armed(self, value):
        (self.state / "armed").write_text(value)

    def action(self, *args):
        guard = (GUEST / "guard.sh").read_text()
        field = guard[guard.index("guest_tunnel_field() {"):]
        (self.root / "with-field").mkdir(exist_ok=True)
        text = field + (GUEST / "ondemand.sh").read_text()
        script = self.root / "with-field/ondemand.sh"
        script.write_text(text.replace("/Applications/WGEX.app", APP))
        self.log.write_text("")
        return self.run_script(str(script), self.RUN, *args)

    def test_a_baseline_with_another_profile_armed_arms_the_requested_one(self):
        self.armed(f'"{OTHER_ID}"')
        result = self.action("baseline", "wgex-lab-default", "20")
        self.assertEqual((result.returncode, result.stdout), (0, f"baseline ok {PROFILE_ID}\n"), result.stderr)
        self.assertEqual(self.calls(), ["status", f"arm {PROFILE_ID}", "status"], "one status response for each evaluation")

    def test_a_baseline_never_passes_while_another_profile_stays_armed(self):
        self.armed(f'"{OTHER_ID}"')
        (self.state / "stuck").write_text("")
        result = self.action("baseline", "wgex-lab-default", "1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL wgex-lab-default was not armed", result.stdout)

    def test_the_requested_profile_already_armed_is_the_baseline_whatever_the_case_of_its_identifier(self):
        for identity in (PROFILE_ID, PROFILE_ID.lower()):
            with self.subTest(identity=identity):
                self.armed(f'"{identity}"')
                self.assertEqual(self.action("baseline", "wgex-lab-default", "20").returncode, 0)
                self.assertEqual(self.calls(), ["status"])

    def test_no_armed_profile_or_an_unreadable_status_is_no_baseline(self):
        (self.state / "stuck").write_text("")
        for armed, unreadable in (("", False), (f'"{PROFILE_ID}"', True)):
            with self.subTest(unreadable=unreadable):
                self.armed(armed)
                if unreadable:
                    (self.state / "unreadable").write_text("")
                self.assertEqual(self.action("baseline", "wgex-lab-default", "1").returncode, 1)

    def test_a_scenario_refuses_another_armed_profile_and_its_record_names_the_requested_one(self):
        self.armed(f'"{OTHER_ID}"')
        refused = self.action("dup-events", "wgex-lab-default", "od-dup-events")
        self.assertIn("FAIL the baseline does not hold", refused.stdout)
        self.armed(f'"{PROFILE_ID}"')
        done = self.action("dup-events", "wgex-lab-default", "od-dup-events")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(f"meta profile-id={PROFILE_ID}\n", done.stdout)
        self.assertIn("mark settled-coalesced ", done.stdout)

    def test_the_boot_with_no_network_is_observed_for_the_profile_it_was_prepared_with(self):
        directory = self.home / "lab/ondemand"
        directory.mkdir(parents=True)
        for name, text in (("offline-service", "Ethernet"), ("offline-prev-boot", "1"), ("offline-profile", PROFILE_ID)):
            (directory / name).write_text(text + "\n")
        (self.bin / "sysctl").write_text("#!/bin/bash\necho '{ sec = 2, usec = 0 }'\n")
        (self.bin / "sysctl").chmod(0o755)
        self.armed(f'"{PROFILE_ID}"')
        observed = self.action("offline-observe", "od-offline-boot", "1")
        self.assertIn(f"meta profile-id={PROFILE_ID}\n", observed.stdout)
        self.assertIn("mark settled ", observed.stdout)
        (directory / "offline-profile").unlink()
        self.assertIn("FAIL no offline-prepare record", self.action("offline-observe", "od-offline-boot", "1").stdout)


class ResetOnboardingGuestTests(GuestHarness):
    """The app's first-run state is onboardingComplete and the migration record in mac-preferences.json (MacPersistence);
    tunnel documents are profiles/, their lab key files lab-secrets/. The fake app keeps running until it is told to quit."""
    PREFERENCES = {"global": {"killSwitch": True}, "flags": {"x": 1}, "onboardingComplete": True, "showDockIcon": True,
                   "migration": {"setupStep": "killSwitch", "firstConnectIDs": [PROFILE_ID]}}

    def setUp(self):
        super().setUp()
        self.container = self.home / "Library/Application Support/WGEX"
        (self.container / "profiles").mkdir(parents=True)
        (self.container / "lab-secrets" / PROFILE_ID).mkdir(parents=True)
        for identity in (PROFILE_ID, OTHER_ID):
            (self.container / "profiles" / f"{identity}.json").write_text("{}")
        (self.container / "lab-secrets" / PROFILE_ID / "k.key").write_text("synthetic")
        (self.container / "mac-profile-transactions.json").write_text("{}")
        (self.container / "settings.json").write_text("{}")
        self.preferences = self.container / "mac-preferences.json"
        self.preferences.write_text(json.dumps(self.PREFERENCES))
        (self.state / "running").write_text("1")
        # pgrep: the app runs while `running` exists. asu.sh with `quit` ends it unless the file `stubborn` exists; pkill ends it
        # unless `immortal` exists.
        fakes = {"pgrep": '#!/bin/bash\n[[ -f "$STATE/running" ]]\n',
                 "pkill": '#!/bin/bash\nprintf "pkill %s\\n" "$*" >>"$LOG"\n[[ -f "$STATE/immortal" ]] || rm -f "$STATE/running"\n'}
        for name, text in fakes.items():
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        (self.home / "lab/gui/asu.sh").write_text('#!/bin/bash\nprintf "asu %s\\n" "$*" >>"$LOG"\n[[ -f "$STATE/stubborn" ]] || rm -f "$STATE/running"\n')

    def reset(self, mode="keep"):
        return self.run_script("reset-onboarding.sh", mode, str(self.home / "lab/gui"))

    def saved(self):
        return json.loads(self.preferences.read_text())

    def test_the_first_run_state_goes_back_and_everything_else_stays(self):
        result = self.reset()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "quit: ok WGEX quit",
            "first-run: ok onboardingComplete=false, migration record removed; other preferences kept",
            "tunnels: ok kept 2 tunnel document(s) and their key files"])
        expected = {key: value for key, value in self.PREFERENCES.items() if key != "migration"}
        self.assertEqual(self.saved(), dict(expected, onboardingComplete=False))
        self.assertEqual(len(list((self.container / "profiles").glob("*.json"))), 2)
        self.assertTrue((self.container / "lab-secrets" / PROFILE_ID / "k.key").exists())
        self.assertTrue((self.container / "mac-profile-transactions.json").exists())
        self.assertFalse([line for line in self.calls() if line.startswith("pkill")])

    def test_wipe_tunnels_removes_documents_keys_and_journal_but_not_the_other_settings(self):
        result = self.reset("wipe")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("tunnels: ok removed 2 tunnel document(s), the lab key files and the journal", result.stdout)
        for name in ("profiles", "lab-secrets", "mac-profile-transactions.json"):
            self.assertFalse((self.container / name).exists(), name)
        self.assertTrue((self.container / "settings.json").exists())
        self.assertFalse(self.saved()["onboardingComplete"])

    def test_an_app_that_ignores_quit_is_ended_before_the_files_change(self):
        (self.state / "stubborn").write_text("1")
        result = self.reset()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("quit: ok WGEX did not quit by itself in 15 s and was ended", result.stdout)
        self.assertEqual([line for line in self.calls() if line.startswith("pkill")], ["pkill -x WGEX"])

    def test_an_app_that_cannot_be_stopped_leaves_every_file_alone(self):
        (self.state / "stubborn").write_text("1")
        (self.state / "immortal").write_text("1")
        before = self.preferences.read_bytes()
        result = self.reset("wipe")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.strip(), "quit: FAIL WGEX is still running; the files were not changed")
        self.assertEqual(self.preferences.read_bytes(), before)
        self.assertTrue((self.container / "profiles").exists())

    def test_files_that_cannot_be_trusted_are_reported_and_not_changed(self):
        self.preferences.write_text("not json")
        result = self.reset("wipe")
        self.assertEqual(result.returncode, 1)
        self.assertIn("first-run: FAIL the preferences file could not be edited", result.stdout)
        self.assertEqual(self.preferences.read_text(), "not json")
        self.assertEqual(len(list((self.container / "profiles").glob("*.json"))), 2, "no tunnel is wiped under a failed reset")
        self.preferences.write_text(json.dumps(self.PREFERENCES))
        shutil.rmtree(self.container / "profiles")
        (self.container / "profiles").symlink_to(self.root)
        linked = self.reset("wipe")
        self.assertIn("tunnels: FAIL a container directory is a link; nothing was removed", linked.stdout)
        self.assertTrue((self.root / "WGEX.app").exists())

    def test_a_fresh_guest_without_preferences_is_already_at_first_run(self):
        self.preferences.unlink()
        result = self.reset()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("first-run: ok no preferences file", result.stdout)
        self.assertFalse(self.preferences.exists())


class SmokeLaunchGuestTests(unittest.TestCase):
    """The real guest actions, with a fake desktop whose app exposes only the identifiers given (SwiftUI never exposes
    wgex.main.profiles; the window carries wgex.main.surface). BLIND_AT=start|launch|walk|quit: the first BLIND_READS process reads of
    that phase print BLIND_ANSWER and end with BLIND_STATUS. QUIT_FAILS=1: the quit command fails and the app stays.
    PKILL_FAILS=1: ending the app has no effect."""
    SURFACE = "wgex.main.surface"
    TOOLS = {
        "id": "#!/bin/bash\necho admin\n",
        "stat": "#!/bin/bash\necho admin\n",
        "open": "#!/bin/bash\necho \"open $*\" >>\"$LOG\"\ntouch \"$STATE/running\"\necho launch >\"$STATE/phase\"\n",
        "pkill": "#!/bin/bash\n[[ \"${PKILL_FAILS:-}\" == 1 ]] || rm -f \"$STATE/running\"\n",
        "osascript": r"""#!/bin/bash
printf 'osascript %s\n' "$*" >>"$LOG"
phase=start
[[ ! -f "$STATE/phase" ]] || phase="$(<"$STATE/phase")"
case "$*" in
  *ax-dump.applescript*) for id in $EXPOSED; do [[ "$*" != *" $id" ]] || { echo 'ax-walk: elements=2 truncated=0 errors=0 target=found'; exit 0; }; done
                         echo 'ax-walk: elements=2 truncated=0 errors=0 target=missing' ;;
  *arrow-keys*) echo walk >"$STATE/phase"; echo path=window ;;
  *'exists process'*)
    if [[ "$phase" == "${BLIND_AT:-}" ]]; then
      echo read >>"$STATE/blind"
      if (($(wc -l <"$STATE/blind") <= BLIND_READS)); then echo "$BLIND_ANSWER"; exit "$BLIND_STATUS"; fi
    fi
    [[ -f "$STATE/running" ]] && echo true || echo false ;;
  *'exists menu bar 2'*) echo true ;;
  *quit*) echo quit >"$STATE/phase"
          [[ "${QUIT_FAILS:-}" != 1 ]] || exit 1
          rm -f "$STATE/running" ;;
esac
""",
    }

    def run_smoke(self, exposed, launches=1, timeout=1, **desktop):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for sub in ("bin", "stage", "state", "home/Library/Logs/DiagnosticReports"):
                (root / sub).mkdir(parents=True)
            for name, text in self.TOOLS.items():
                (root / "bin" / name).write_text(text)
                (root / "bin" / name).chmod(0o755)
            shutil.copy(GUEST / "smoke-launch.sh", root / "stage/smoke-launch.sh")
            (root / "stage/guard.sh").write_text("guest_guard() { :; }\nguest_lab_user() { echo admin; }\n")
            env = {"PATH": f"{root / 'bin'}:/usr/bin:/bin", "HOME": str(root / "home"), "LOG": str(root / "calls.log"),
                   "STATE": str(root / "state"), "EXPOSED": exposed}
            env.update({name.upper(): str(value) for name, value in desktop.items()})
            result = subprocess.run(["bash", str(root / "stage/smoke-launch.sh"), str(launches), "--timeout", str(timeout)], env=env,
                                    capture_output=True, text=True, timeout=60, check=False)
            return result, (root / "calls.log").read_text()

    def test_the_window_wait_asks_for_the_surface_element_and_passes_on_it(self):
        result, calls = self.run_smoke("wgex.main.surface wgex.main.profiles")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "smoke-launch: PASS launches=1/1 ok=1 failed=0 crashes=0")
        self.assertRegex(calls, r"ax-dump\.applescript WGEX 1 wgex\.main\.surface")
        self.assertNotRegex(calls, r"ax-dump\.applescript WGEX 1 wgex\.main\.profiles")

    def test_an_app_that_shows_no_surface_fails_as_no_main_window(self):
        result, _ = self.run_smoke("wgex.main.profiles")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no main window (wgex.main.surface) in 1s", result.stderr)
        self.assertEqual(result.stdout.strip(), "smoke-launch: FAIL launches=1/1 ok=0 failed=1 crashes=0")

    # What a failed read can look like: no answer, an answer that is neither true nor false, "false" from a command that failed.
    UNREADABLE = (("", 1), ("", 0), ("missing value", 0), ("false", 1))

    def test_an_unreadable_process_state_at_the_start_launches_nothing(self):
        for answer, status in self.UNREADABLE:
            with self.subTest(answer=answer, status=status):
                result, calls = self.run_smoke(self.SURFACE, blind_at="start", blind_reads=1_000_000, blind_answer=answer,
                                               blind_status=status)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("could not read whether WGEX is running", result.stderr)
                self.assertNotIn("\nopen ", calls)

    def test_a_failed_quit_that_cannot_be_observed_is_not_a_successful_launch(self):
        for answer, status in self.UNREADABLE:
            with self.subTest(answer=answer, status=status):
                result, _ = self.run_smoke(self.SURFACE, quit_fails=1, blind_at="quit", blind_reads=1_000_000, blind_answer=answer,
                                           blind_status=status)
                self.assertEqual(result.returncode, 1)
                self.assertIn("could not read whether WGEX quit in 1s", result.stderr)
                self.assertIn("launch 1 failed: quit (could not read whether WGEX quit in 1s)", result.stderr)
                self.assertEqual(result.stdout.strip(), "smoke-launch: FAIL launches=1/1 ok=0 failed=1 crashes=0")

    def test_an_app_seen_running_after_the_quit_did_not_quit(self):
        result, _ = self.run_smoke(self.SURFACE, quit_fails=1)
        self.assertEqual(result.returncode, 1)
        self.assertIn("launch 1 failed: quit (did not quit in 1s)", result.stderr)
        self.assertEqual(result.stdout.strip(), "smoke-launch: FAIL launches=1/1 ok=0 failed=1 crashes=0")

    def test_no_launch_follows_a_failed_quit_until_the_app_is_seen_to_be_gone(self):
        unreadable = {"blind_at": "quit", "blind_reads": 1_000_000, "blind_answer": "", "blind_status": 1}
        for name, desktop, launched in (("still running", {"pkill_fails": 1}, 1), ("unreadable", unreadable, 1), ("ended", {}, 2)):
            with self.subTest(name):
                result, calls = self.run_smoke(self.SURFACE, launches=2, quit_fails=1, **desktop)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(calls.count("\nopen "), launched)
                self.assertEqual(result.stdout.strip(), f"smoke-launch: FAIL launches={launched}/2 ok=0 failed={launched} crashes=0")
                self.assertEqual("stopped after launch 1: WGEX was not confirmed gone" in result.stderr, launched == 1)

    def test_a_launch_or_walk_that_cannot_be_observed_says_so(self):
        for phase, reason in (("launch", "could not read whether WGEX started in 1s"), ("walk", "could not read whether WGEX runs at sidebar step 1")):
            with self.subTest(phase=phase):
                result, _ = self.run_smoke(self.SURFACE, blind_at=phase, blind_reads=1_000_000, blind_answer="", blind_status=1)
                self.assertEqual(result.returncode, 1)
                self.assertIn(reason, result.stderr)

    def test_a_read_that_recovers_within_the_deadline_passes_and_absence_allows_the_next_launch(self):
        for phase in ("start", "launch", "walk", "quit"):
            with self.subTest(phase=phase):
                result, calls = self.run_smoke(self.SURFACE, launches=2, timeout=10, blind_at=phase, blind_reads=2, blind_answer="",
                                               blind_status=1)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "smoke-launch: PASS launches=2/2 ok=2 failed=0 crashes=0")
                self.assertEqual(calls.count("\nopen "), 2)


class SlowStopRecordTests(GuestHarness):
    """The slow-stop action writes the order in which the stop ended and the start was issued, and the judge reads that order.
    Every reading of the clock is one second later than the reading before it, and the file `mode` says which comes first."""
    RUN = "0123456789abcdef"
    CLOCK = 1_800_000_000
    WGEX = r"""#!/bin/bash
case "$1" in
  status) printf '{"phase":"active","protection":"protected","onDemand":{"armedProfileID":"%s","activated":true}}\n' "$PROFILE" ;;
  up) touch "$STATE/up-issued" ;;
  down)
    if [[ "$(cat "$STATE/mode")" != stop-first ]]; then
      for ((i = 0; i < 1000; i++)); do [[ ! -f "$STATE/up-issued" ]] || break; /bin/sleep 0.01; done
      rm "$STATE/up-issued"
    fi
    [[ "$(cat "$STATE/mode")" != killed ]] || kill -9 "$PPID"
    wc -l <"$STATE/clock" >"$STATE/ended.new"
    mv "$STATE/ended.new" "$STATE/ended"
    exit 3
    ;;
esac
""".replace("$PROFILE", PROFILE_ID)
    # The clock, and the pause between the stop and the start. With the stop first, the pause lasts until something has read the
    # clock after the stop ended; it gives up after 2 s, because a script that reads the clock only after the join never does.
    PERL = r"""#!/bin/bash
case "$*" in
  *'printf "%.3f", time'*)
    echo >>"$STATE/clock"
    printf '%d.000' "$((CLOCK + $(wc -l <"$STATE/clock")))"
    ;;
  *select*)
    [[ "$(cat "$STATE/mode")" == stop-first ]] || exit 0
    for ((i = 0; i < 200; i++)); do
      [[ ! -f "$STATE/ended" ]] || (($(wc -l <"$STATE/clock") <= $(cat "$STATE/ended"))) || break
      /bin/sleep 0.01
    done
    rm -f "$STATE/ended"
    ;;
esac
""".replace("CLOCK +", f"{CLOCK} +")
    PLUTIL = f"""#!{sys.executable}
import json, sys
value = json.load(sys.stdin)
for key in sys.argv[2].split("."):
    value = value[key]
print(json.dumps(value) if isinstance(value, bool) else value)
"""

    def record(self, mode, prelude=""):
        (self.state / "mode").write_text(mode)
        (self.state / "clock").write_text("")
        (self.app / "Contents/Helpers/wgex").write_text(self.WGEX)
        for name, text in (("perl", self.PERL), ("plutil", self.PLUTIL)):
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        script = self.root / "slow-stop.sh"
        script.write_text(f"{prelude}\nguest_tunnel_field() {{ echo {PROFILE_ID}; }}\n" + (GUEST / "ondemand.sh").read_text().replace("/Applications/WGEX.app", APP))
        result = self.run_script(str(script), self.RUN, "slow-stop-start", "wgex-lab-default", "od-slow-stop-start")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def judged(self, record):
        """The checks that fail, with quiet samples added: the sampler does not run here."""
        status = json.dumps({"phase": "active", "protection": "protected", "onDemand": {"armedProfileID": PROFILE_ID, "activated": True}})
        samples = "".join(f"{self.CLOCK + second}.000 pid=100 refs=1 {status}\n" for second in range(60))
        return {item["name"]: item["detail"] for item in SCENARIOS.evaluate("OD-SLOW-STOP-START", record + samples) if not item["met"]}

    def times(self, record, name):
        return [float(at) for at in re.findall(rf"^mark {name}-\d (\S+)", record, re.M)]

    def test_a_stop_that_ended_before_the_start_is_recorded_so_and_is_no_overlap(self):
        record = self.record("stop-first")
        ended, started = self.times(record, "down-returned"), self.times(record, "start-issued")
        self.assertEqual((len(ended), len(started)), (3, 3), record)
        self.assertTrue(all(end < start for end, start in zip(ended, started)), record)
        failed = self.judged(record)
        self.assertEqual(list(failed), ["overlapObserved"])
        self.assertIn("no overlap was measured", failed["overlapObserved"])

    def test_a_stop_that_ends_after_the_start_was_issued_is_an_overlap_and_keeps_its_exit_result(self):
        record = self.record("start-first")
        ended, started = self.times(record, "down-returned"), self.times(record, "start-issued")
        self.assertEqual((len(ended), len(started)), (3, 3), record)
        self.assertTrue(all(end > start for end, start in zip(ended, started)), record)
        self.assertEqual(re.findall(r"^mark down-returned-(\d) \S+ (.*)$", record, re.M), [("1", "rc=3"), ("2", "rc=3"), ("3", "rc=3")])
        self.assertEqual(self.judged(record), {})

    def test_a_stop_that_left_no_result_gets_no_time(self):
        record = self.record("killed")
        self.assertNotIn("mark down-returned-", record)
        failed = self.judged(record)
        self.assertIn("cannot be made", failed["attempt1:recordComplete"])
        self.assertIn("overlapObserved", failed)

    def test_the_result_of_an_earlier_attempt_is_never_read_again(self):
        # With noclobber a job cannot open a result file that is still there, so it ends before it has written anything.
        record = self.record("start-first", prelude="set -o noclobber")
        ended, started = self.times(record, "down-returned"), self.times(record, "start-issued")
        self.assertEqual((len(ended), len(started)), (3, 3), record)
        self.assertTrue(all(end > start for end, start in zip(ended, started)), record)


if __name__ == "__main__":
    unittest.main()
