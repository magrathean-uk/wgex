# SPDX-License-Identifier: MIT
"""The interrupt watcher of guest-lifecycle.sh, run on this host with fake launchctl, pkill and pgrep. It may report a kill
only after launchd said that the job is absent, the SIGKILL was sent and no app process was left. What it prints is judged
by the removal and the update check, so a failed step can never read as a confirmed interruption."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest import mock

LAB = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = load("lifecycle_interrupt_rules", LAB / "lifecycle/lifecycle.py")
MATRIX = load("lifecycle_interrupt_matrix", LAB / "update/matrix.py")
REMOVAL = load("lifecycle_interrupt_removal", LAB / "uninstall/removal.py")

# Each fake answers with the next exit status of its list; the last one is repeated.
ANSWER = r"""#!/bin/bash
name="${0##*/}"
printf '%s %s\n' "$name" "$*" >>"$STATE/calls"
n=$(($(cat "$STATE/$name.count" 2>/dev/null || echo 0) + 1))
echo "$n" >"$STATE/$name.count"
read -r -a codes <"$STATE/$name.codes"
((n <= ${#codes[@]})) || n=${#codes[@]}
exit "${codes[n - 1]}"
"""


class WatcherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve()
        self.home, self.state, self.bin, app = root / "home", root / "state", root / "bin", root / "WGEX.app"
        self.container = self.home / "Library/Application Support/WGEX"
        for path in (self.container, self.state, self.bin, app / "Contents/Library/LaunchDaemons"):
            path.mkdir(parents=True)
        (app / "Contents/Library/LaunchDaemons/daemon.plist").write_text("")
        (root / "guard.sh").write_text("guest_guard() { :; }\nguest_lab_user() { echo admin; }\n")
        fakes = {"sudo": ANSWER, "pkill": ANSWER, "pgrep": ANSWER, "id": "#!/bin/bash\necho admin\n",
                 "sleep": "#!/bin/bash\nexec /bin/sleep 0.01\n", "PlistBuddy": "#!/bin/bash\necho com.magrathean.WGEXApp.dev.daemon\n"}
        for name, text in fakes.items():
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        text = (LAB / "lifecycle/guest-lifecycle.sh").read_text()
        for old, new in (('home="/Users/$lab_user"', f'home="{self.home}"'), ("app=/Applications/WGEX.app", f'app="{app}"'),
                         ("/usr/libexec/PlistBuddy", str(self.bin / "PlistBuddy"))):
            self.assertIn(old, text)
            text = text.replace(old, new)
        self.script = root / "guest-lifecycle.sh"
        self.script.write_text(text)

    def action(self, *args):
        result = subprocess.run(["bash", str(self.script), *args], capture_output=True, text=True, timeout=30, check=False,
                                env={"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": str(self.home), "STATE": str(self.state)})
        self.assertEqual(result.returncode, 0, result.stderr)
        return L.parse_fields(result.stdout)

    def watch(self, launchctl, pkill="0", pgrep="1", seconds="20"):
        """Arm the watcher and wait for its answer. The arguments are the exit statuses of the fakes, in order."""
        for name, codes in (("sudo", launchctl), ("pkill", pkill), ("pgrep", pgrep)):
            (self.state / f"{name}.codes").write_text(codes + "\n")
        self.assertEqual(self.action("interrupt-arm", "launchd-absent", seconds), {"armed": "1"})
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            fields = self.action("interrupt-result")
            if fields.get("killed") != "pending":
                return fields
            time.sleep(0.05)
        self.fail("the watcher never answered")

    def calls(self, name):
        path = self.state / "calls"
        return [line for line in path.read_text().splitlines() if line.startswith(name + " ")] if path.exists() else []

    def rejected(self, fields, reason):
        self.assertEqual(fields, {"killed": "0", "reason": reason})
        self.assertEqual(L.interruption_landed(fields)["status"], "FAIL")

    def test_a_confirmed_absence_kill_and_exit_is_a_success(self):
        fields = self.watch("0 0 113", pgrep="0 0 1")
        self.assertEqual(fields, {"killed": "1", "containerPresent": "true"})
        self.assertEqual(L.interruption_landed(fields)["status"], "ok")
        self.assertEqual(self.calls("sudo"), ["sudo -n launchctl print system/com.magrathean.WGEXApp.dev.daemon"] * 3)
        self.assertEqual(self.calls("pkill"), ["pkill -KILL -x WGEX"])
        self.assertEqual(len(self.calls("pgrep")), 3, "the answer waits until the app is gone")

    def test_a_container_that_is_gone_after_the_exit_is_reported(self):
        self.container.rmdir()
        fields = self.watch("113")
        self.assertEqual(fields, {"killed": "1", "containerPresent": "false"})
        self.assertEqual(L.interruption_landed(fields)["status"], "FAIL")

    def test_a_job_that_stays_is_a_timeout_and_nothing_is_killed(self):
        self.rejected(self.watch("0", seconds="1"), "job-present")
        self.assertEqual(self.calls("pkill"), [])

    def test_a_failed_read_is_not_an_absent_job(self):
        self.rejected(self.watch("1", seconds="1"), "job-unreadable")
        self.assertEqual(self.calls("pkill"), [])

    def test_the_watch_goes_on_after_a_failed_read(self):
        self.assertEqual(self.watch("0 1 113")["killed"], "1")
        self.assertEqual(len(self.calls("sudo")), 3)

    def test_an_unsuccessful_kill_is_not_a_success(self):
        for code in ("1", "2", "3"):
            with self.subTest(pkill=code):
                self.rejected(self.watch("113", pkill=code), "kill-failed")

    def test_an_app_that_keeps_running_is_not_a_success(self):
        self.rejected(self.watch("113", pgrep="0"), "app-running")

    def test_a_failed_process_read_is_not_an_exit(self):
        self.rejected(self.watch("113", pgrep="3"), "app-unreadable")

    def test_a_newer_watcher_takes_over_from_the_one_of_an_aborted_run(self):
        for name, code in (("sudo", "0"), ("pkill", "0"), ("pgrep", "1")):
            (self.state / f"{name}.codes").write_text(code + "\n")
        self.action("interrupt-arm", "launchd-absent", "20")
        self.rejected(self.watch("0", seconds="1"), "job-present")
        (self.state / "sudo.codes").write_text("113\n")
        time.sleep(0.5)
        self.assertEqual(self.calls("pkill"), [], "the first watcher must not act any more")
        self.assertEqual(self.action("interrupt-result"), {"killed": "0", "reason": "job-present"})
        self.assertEqual(sorted(path.name for path in (self.home / "lab/lifecycle").iterdir()), ["interrupt.out", "interrupt.run"])

    def test_services_and_the_watcher_read_the_job_alike(self):
        for code, job in (("0", "present"), ("113", "absent"), ("1", None)):
            with self.subTest(launchctl=code):
                (self.state / "sudo.count").unlink(missing_ok=True)
                (self.state / "sudo.codes").write_text(code + " 1\n")
                (self.state / "pgrep.codes").write_text("1\n")
                self.assertEqual(self.action("services").get("launchdJob"), job)


class RemovalDriverTests(unittest.TestCase):
    def test_the_driver_waits_longer_than_the_watcher_and_shows_its_reason(self):
        lab, report, waits = mock.MagicMock(), L.Report(None, mock.MagicMock()), {}

        def wait(what, seconds, probe, interval=2):
            waits[what] = seconds
            return what == "watcher" and probe()
        lab.rows.wait.side_effect = wait
        lab.services.return_value = {"job": "present"}
        lab.fields.side_effect = lambda action, *args: {"grant-state": {"grant": "present"},
                                                        "interrupt-result": {"killed": "0", "reason": "app-running"}}.get(action, {})
        with mock.patch.object(REMOVAL, "open_sheet"), mock.patch.object(REMOVAL, "confirm"), self.assertRaises(REMOVAL.Stop):
            REMOVAL.run("interrupt", "keep", mock.MagicMock(owner_at_console=False), lab, report)
        armed = next(call.args for call in lab.guest.call_args_list if call.args[0] == "interrupt-arm")
        self.assertGreaterEqual(waits["watcher"], int(armed[2]) + 10)
        item = next(item for item in report.items if item["name"] == "interruptedBetweenSteps")
        self.assertEqual(item["status"], "FAIL")
        self.assertIn("app-running", L.line(item))


class UpdateDriverTests(unittest.TestCase):
    def landed(self, fields):
        driver = mock.MagicMock()
        driver.args.after_approval = False
        driver.report = L.Report(None, mock.MagicMock())
        driver.rows.wait.side_effect = lambda what, seconds, probe, interval=2: probe()
        driver.lab.fields.return_value = fields
        driver.lab.services.return_value = {"job": "absent", "pid": "none", "btm": {"daemon": 1}}
        MATRIX.killed_handoff(driver)
        return next(item for item in driver.report.items if item["name"] == "killedBetweenUnregisterAndRegister")

    def test_only_a_confirmed_kill_passes_although_the_job_is_absent_afterwards(self):
        self.assertEqual(self.landed({"killed": "1", "containerPresent": "true"})["status"], "ok")
        for reason in ("job-present", "job-unreadable", "kill-failed", "app-running", "app-unreadable"):
            with self.subTest(reason=reason):
                item = self.landed({"killed": "0", "reason": reason})
                self.assertEqual(item["status"], "FAIL")
                self.assertIn(reason, L.line(item))
        self.assertEqual(self.landed({"killed": "pending"})["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
