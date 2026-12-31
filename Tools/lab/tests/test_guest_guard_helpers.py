# SPDX-License-Identifier: MIT
"""The helpers every guest script shares (tart/guest/guard.sh), run on this host with fake tools: the PATH a guest script gets, the
daemon's launchd throttle read from the installed plist (never a number assumed), the wait that follows from it, the real status
request, and the tunnel list the product itself prints. What is proven is the logic around the guest's tools, not the guest."""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest

GUARD = Path(__file__).resolve().parents[1] / "tart/guest/guard.sh"
PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>com.magrathean.test</string>%s</dict></plist>
"""
LIST = '{"daemonReachable":true,"unreadable":0,"tunnels":[%s]}'


def tunnel(name, kill_switch=True):
    return '{"id":"0A1B2C3D-0000-4000-8000-%012d","name":"%s","state":"idle","killSwitch":%s,"onDemand":false}' % (
        abs(hash(name)) % 10**12, name, str(kill_switch).lower())


class Harness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.app, self.bin, self.state = self.root / "WGEX.app", self.root / "bin", self.root / "state"
        for path in (self.app / "Contents/Helpers", self.app / "Contents/Library/LaunchDaemons", self.bin, self.state):
            path.mkdir(parents=True)
        self.set_plist(60)
        self.fake("sleep", 'echo slept >>"$STATE/sleeps"\n')
        self.fake("pgrep", "echo 200\n")
        # The daemon's age: AGES, one value per call, the last repeated.
        self.fake("ps", 'n=$(($(cat "$STATE/ps" 2>/dev/null || echo 0) + 1)); echo $n >"$STATE/ps"; read -r -a a <<<"$AGES"; '
                        'i=$((n - 1)); ((i < ${#a[@]})) || i=$((${#a[@]} - 1)); s=${a[i]}; printf "  %02d:%02d\\n" $((s / 60)) $((s % 60))\n')
        self.set_wgex("")

    def set_plist(self, throttle):
        extra = "" if throttle is None else f"<key>ThrottleInterval</key><integer>{throttle}</integer>"
        (self.app / "Contents/Library/LaunchDaemons/com.magrathean.test.plist").write_text(PLIST % extra)

    def fake(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/bash\n" + body)
        path.chmod(0o755)

    def set_wgex(self, list_json, status='{"phase":"idle","protection":"unprotected"}'):
        self.fake_wgex = self.app / "Contents/Helpers/wgex"
        self.fake_wgex.write_text("#!/bin/bash\ncase \"$1\" in list) cat \"$STATE/list\" ;; status) cat \"$STATE/status\" ;; esac\n")
        self.fake_wgex.chmod(0o755)
        (self.state / "list").write_text(list_json)
        (self.state / "status").write_text(status)

    def call(self, snippet, ages="5", path=None):  # ages: the daemon's age in seconds, one value per look
        # Relative to the working directory: the scripts use the app's path unquoted, and the scratch path may hold spaces.
        text = GUARD.read_text().replace("/Applications/WGEX.app", "./WGEX.app")
        script = self.root / "guard.sh"
        script.write_text(text)
        env = {"PATH": path or f"{self.bin}:/usr/bin:/bin", "STATE": str(self.state), "AGES": ages, "HOME": str(self.root)}
        return subprocess.run(["bash", "-c", f"source {shlex.quote(str(script))}; {snippet}"], cwd=self.root, env=env, capture_output=True, text=True, timeout=60, check=False)

    def sleeps(self):
        path = self.state / "sleeps"
        return len(path.read_text().splitlines()) if path.exists() else 0


class GuardHelpers(Harness):
    def test_a_script_gets_the_sbin_directories_the_guest_agent_leaves_out(self):
        result = self.call('printf %s "$PATH"', path="/usr/bin:/bin")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("/sbin", result.stdout.split(":"))
        self.assertIn("/usr/sbin", result.stdout.split(":"))

    def test_the_throttle_is_the_installed_plists_value_and_ten_when_the_plist_has_none(self):
        for value, expected in ((60, "60"), (10, "10"), (None, "10")):
            self.set_plist(value)
            result = self.call("guest_throttle_interval")
            self.assertEqual((result.returncode, result.stdout.strip()), (0, expected), value)

    def test_an_unreadable_throttle_stops_the_wait_instead_of_assuming_one(self):
        (self.app / "Contents/Library/LaunchDaemons/com.magrathean.test.plist").write_text("not a plist")
        result = self.call("guest_wait_past_throttle")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FAIL", result.stdout)
        self.assertEqual(self.sleeps(), 0)

    def test_the_wait_follows_the_plist_not_a_fixed_number(self):
        # The daemon is 3 s old and grows by 4 s per look. A 10 s throttle needs it past 11 s (looks at 3, 7, 11, 15); a 60 s one past 61 s.
        ages = " ".join(str(3 + 4 * step) for step in range(40))
        self.set_plist(10)
        short = self.call("guest_wait_past_throttle", ages=ages)
        self.assertEqual(short.stdout.strip(), "throttle: 10 s, waited 3 s", short.stderr)
        (self.state / "sleeps").unlink()
        (self.state / "ps").unlink()
        self.set_plist(60)
        long = self.call("guest_wait_past_throttle", ages=ages)
        self.assertEqual(long.stdout.strip(), "throttle: 60 s, waited 15 s", long.stderr)

    def test_an_old_daemon_is_not_waited_for_and_no_daemon_has_nothing_to_wait_for(self):
        self.assertEqual(self.call("guest_wait_past_throttle", ages="300").stdout.strip(), "throttle: 60 s, waited 0 s")
        self.fake("pgrep", "exit 1\n")
        self.assertEqual(self.call("guest_wait_past_throttle", ages="1").stdout.strip(), "throttle: 60 s, waited 0 s")

    def test_a_status_with_a_phase_is_an_answer_and_an_error_or_nothing_is_not(self):
        self.assertEqual(self.call("guest_daemon_answer").stdout.strip(), "answer=ok")
        self.set_wgex("", status='{"error":"protocol"}')
        self.assertEqual(self.call("guest_daemon_answer").stdout.strip(), "answer=none")
        self.set_wgex("", status="")
        self.assertEqual(self.call("guest_daemon_answer").stdout.strip(), "answer=none")

    def test_a_tunnel_is_found_by_its_exact_name_in_the_products_own_list(self):
        self.set_wgex(LIST % ",".join([tunnel("wgex-lab-default", False), tunnel("wgex-lab-full4"), tunnel("wgex-lab-default-2")]))
        self.assertEqual(self.call("guest_tunnel_field wgex-lab-default killSwitch").stdout.strip(), "false")
        self.assertEqual(self.call("guest_tunnel_field wgex-lab-full4 killSwitch").stdout.strip(), "true")
        self.assertRegex(self.call("guest_tunnel_field wgex-lab-full4 id").stdout.strip(), r"^0A1B2C3D-0000-4000-8000-\d{12}$")
        missing = self.call("guest_tunnel_field wgex-lab-nope id")
        self.assertEqual((missing.returncode, missing.stdout), (1, ""))

    def test_two_tunnels_with_one_name_are_refused_as_the_cli_refuses_them(self):
        self.set_wgex(LIST % ",".join([tunnel("wgex-lab-default"), tunnel("wgex-lab-default")]))
        result = self.call("guest_tunnel_field wgex-lab-default id")
        self.assertEqual((result.returncode, result.stdout), (2, ""))

    def test_a_tunnel_in_row_65_is_found(self):
        others = [tunnel(f"wgex-lab-other-{index}") for index in range(64)]
        self.set_wgex(LIST % ",".join([*others, tunnel("wgex-lab-default", False)]))
        result = self.call("guest_tunnel_field wgex-lab-default killSwitch")
        self.assertEqual((result.returncode, result.stdout), (0, "false\n"), result.stderr)

    def test_one_name_in_rows_64_and_65_is_refused(self):
        others = [tunnel(f"wgex-lab-other-{index}") for index in range(63)]
        self.set_wgex(LIST % ",".join([*others, tunnel("wgex-lab-default"), tunnel("wgex-lab-default")]))
        result = self.call("guest_tunnel_field wgex-lab-default id")
        self.assertEqual((result.returncode, result.stdout), (2, ""))

    def test_no_name_counts_while_a_saved_tunnel_cannot_be_read(self):
        complete = LIST % tunnel("wgex-lab-default")
        for name, text in (("one unreadable", complete.replace('"unreadable":0', '"unreadable":1')),
                           ("no count", complete.replace('"unreadable":0,', "")),
                           ("cut short", complete[:-1])):
            with self.subTest(name):
                self.assertNotEqual(text, complete)
                self.set_wgex(text)
                result = self.call("guest_tunnel_field wgex-lab-default id")
                self.assertEqual((result.returncode, result.stdout), (1, ""))

    def test_a_field_the_tunnel_does_not_have_is_no_value(self):
        self.set_wgex(LIST % tunnel("wgex-lab-default"))
        result = self.call("guest_tunnel_field wgex-lab-default nope")
        self.assertEqual((result.returncode, result.stdout), (1, ""))

    def test_an_unreadable_list_is_not_an_empty_one(self):
        self.set_wgex("")
        self.fake_wgex.write_text("#!/bin/bash\nexit 16\n")
        self.assertEqual(self.call("guest_tunnel_field wgex-lab-default id").returncode, 1)


class ProcessPath(Harness):
    """What a daemon runs, from real processes started as launchd starts it: a relative argv inside the bundle's folder."""
    RELATIVE = "Contents/MacOS/fixd"

    def start(self, folder):
        """A copy of /bin/sleep at RELATIVE under root/folder, started from that folder through a symlink to it."""
        program = self.root / folder / self.RELATIVE
        program.parent.mkdir(parents=True)
        shutil.copy("/bin/sleep", program)
        subprocess.run(["codesign", "-f", "-s", "-", str(program)], capture_output=True, timeout=60, check=True)
        link = self.root / f"{folder}-link"
        link.symlink_to(self.root / folder)
        process = subprocess.Popen([self.RELATIVE, "60"], cwd=link)

        def stop():
            process.kill()
            process.wait(timeout=10)

        self.addCleanup(stop)
        return process, program

    def path_of(self, process):
        return self.call(f"guest_process_path {process.pid}")

    def test_the_path_is_the_kernels_absolute_one_where_ps_shows_the_relative_argv(self):
        started = [self.start("first"), self.start("second")]
        for process, program in started:
            result = self.path_of(process)
            self.assertEqual((result.returncode, result.stdout), (0, f"{program}\n"), result.stderr)
        for process, _ in started:
            shown = self.call(f"/bin/ps -p {process.pid} -o comm=")
            if "/bin/ps: Operation not permitted" in shown.stderr:  # a sandbox may refuse ps, which is setuid root
                self.skipTest("the kernel paths passed; /bin/ps cannot be run here to show the relative text")
            self.assertEqual(shown.stdout.strip(), self.RELATIVE, shown.stderr)

    def test_a_renamed_folder_shows_its_new_path_and_a_deleted_file_none(self):
        process, _ = self.start("first")
        time.sleep(2)  # macOS kills an ad hoc signed program whose folder is renamed while it is still starting
        (self.root / "first").rename(self.root / "renamed")
        moved = self.root / "renamed" / self.RELATIVE
        self.assertEqual(self.path_of(process).stdout, f"{moved}\n")
        moved.unlink()
        result = self.path_of(process)
        self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)

    def test_the_daemon_facts_give_the_kernels_path_and_the_ps_text_only_when_there_is_none(self):
        process, program = self.start("first")
        (self.app / "Contents/MacOS").mkdir()
        (self.app / "Contents/MacOS/fixd").touch()
        (self.app / "Contents/Info.plist").write_text(PLIST % "<key>CFBundleVersion</key><string>7</string>")
        (self.app / "Contents/Library/LaunchDaemons/com.magrathean.test.plist").write_text(
            PLIST % f"<key>BundleProgram</key><string>{self.RELATIVE}</string>")
        self.fake("sudo", f'echo "    pid = {process.pid}"\n')
        self.fake("ps", f'case "$*" in *comm=*) echo {self.RELATIVE} ;; *) echo 00:05 ;; esac\n')

        def exe():
            result = self.call("guest_daemon_facts com.magrathean.test")
            self.assertEqual(result.returncode, 0, result.stderr)
            return [line for line in result.stdout.splitlines() if line.startswith("exe=")]

        self.assertEqual(exe(), [f"exe={program}"])
        program.unlink()
        self.assertEqual(exe(), [f"exe={self.RELATIVE}"])


class RestartOrder(Harness):
    """The scripts that restart the daemon wait past the throttle first, and only then kickstart it."""

    def run_script(self, path, *args, ages="3 80"):
        guest = self.root / "guest"
        guest.mkdir(exist_ok=True)
        replaced = lambda text: text.replace("/Applications/WGEX.app", "./WGEX.app")  # noqa: E731
        (guest / "guard.sh").write_text(replaced(GUARD.read_text()) + "\nguest_guard() { :; }\n")
        script = guest / Path(path).name
        # As the clean route sends it: the guard first, the script after (the scripts that source the guard find it beside them).
        script.write_text(replaced(GUARD.read_text()) + "\nguest_guard() { :; }\n" + replaced(Path(path).read_text()))
        self.fake("sudo", 'printf "sudo %s\\n" "$*" >>"$STATE/calls"; case "$*" in *kickstart*) echo kicked >>"$STATE/calls" ;; esac\n')
        self.fake("sleep", 'echo sleep >>"$STATE/calls"\n')
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "STATE": str(self.state), "AGES": ages, "HOME": str(self.root)}
        return subprocess.run(["bash", str(script), *args], cwd=self.root, env=env, capture_output=True, text=True, timeout=60, check=False)

    def calls(self):
        return (self.state / "calls").read_text().splitlines()

    def test_export_restore_restarts_the_service_only_after_the_throttle(self):
        result = self.run_script(Path(__file__).resolve().parents[1] / "m07/guest/export-restore.sh", "restart-service")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertIn("sleep", calls)
        self.assertLess(calls.index("sleep"), next(i for i, line in enumerate(calls) if "launchctl kickstart -k system/com.magrathean.test" in line))

    def test_bootstrap_restart_waits_too_and_a_daemon_that_is_old_enough_is_restarted_at_once(self):
        script = Path(__file__).resolve().parents[1] / "tart/guest/bootstrap.sh"
        result = self.run_script(script, "restart", "com.magrathean.test", ages="3 80")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        kicks = [i for i, line in enumerate(calls) if line == "sudo -n launchctl kickstart -k system/com.magrathean.test"]
        self.assertEqual(len(kicks), 1, calls)
        self.assertIn("sleep", calls)
        self.assertLess(max(i for i, line in enumerate(calls) if line == "sleep"), kicks[0])
        (self.state / "calls").unlink()
        (self.state / "ps").unlink()
        result = self.run_script(script, "restart", "com.magrathean.test", ages="500")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("sleep", self.calls())
        self.assertTrue(any("kickstart" in line for line in self.calls()))


if __name__ == "__main__":
    unittest.main()
