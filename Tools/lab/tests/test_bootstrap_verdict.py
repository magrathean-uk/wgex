# SPDX-License-Identifier: MIT
"""`just lab clean bootstrap` must say whether the daemon that is running is the build that was just installed. Samples are
the facts the guest script prints (recorded shape, synthetic values); the first run found a reused guest reporting success for
the previous build's daemon, which had run since boot."""
import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("bootstrap_verdict", Path(__file__).resolve().parents[1] / "bootstrap-verdict.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

EXE = "/Applications/WGEX.app/Contents/MacOS/WGEXDaemon"


def facts(**changes):
    values = dict(installed_exe=EXE, installed_at="1000", build="7", loaded="1", pid="321", exe=EXE, started="1010", answer="ok")
    values.update(changes)
    return "".join(f"{key}={value}\n" for key, value in values.items() if value is not None)


class DaemonVerdictTests(unittest.TestCase):
    def test_a_daemon_started_after_the_install_is_the_installed_build(self):
        self.assertEqual(V.judge(facts()), ("ok", "pid 321 started 10 s after the install, build 7"))

    def test_the_old_daemon_that_ran_since_boot_is_not_accepted_although_everything_else_matches(self):
        word, detail = V.judge(facts(started="400"))
        self.assertEqual(word, "older-than-install")
        self.assertIn("600 s before the install", detail)

    def test_clock_granularity_does_not_fail_a_daemon_started_in_the_same_second(self):
        self.assertEqual(V.judge(facts(started="1000"))[0], "ok")
        self.assertEqual(V.judge(facts(started="999"))[0], "ok")
        self.assertEqual(V.judge(facts(started="998"))[0], "older-than-install")

    def test_a_daemon_that_runs_but_answers_nothing_is_not_the_working_build(self):
        # Alive since after the install, right path, launchd says running: the state a daemon that refuses to start on purpose
        # shows for its first 60 s. Only the real request tells it from a working one.
        word, detail = V.judge(facts(answer="none"))
        self.assertEqual((word, detail), ("not-answering", "answer=none"))
        self.assertEqual(V.judge(facts(answer=None))[0], "facts-unreadable", "no answer fact is not a pass")

    def test_not_loaded_not_running_and_another_executable_are_told_apart(self):
        self.assertEqual(V.judge(facts(loaded="0", pid=None, exe=None, started=None))[0], "not-loaded")
        self.assertEqual(V.judge(facts(pid="", exe=None, started=None))[0], "not-running")
        self.assertEqual(V.judge(facts(exe="/tmp/other/WGEXDaemon"))[0], "wrong-executable")

    def test_an_old_daemon_is_older_than_the_install_whatever_path_it_shows(self):
        # An install renames or deletes the bundle under a running daemon; only this word makes clean-guest.sh restart it.
        for exe in ("/Applications/WGEX.old.app/Contents/MacOS/WGEXDaemon", "Contents/MacOS/WGEXDaemon"):
            with self.subTest(exe=exe):
                self.assertEqual(V.judge(facts(exe=exe, started="400"))[0], "older-than-install")

    def test_a_new_daemon_with_any_other_path_is_the_wrong_executable(self):
        for exe in ("Contents/MacOS/WGEXDaemon", "/tmp/other/WGEX.app/Contents/MacOS/WGEXDaemon"):
            with self.subTest(exe=exe):
                self.assertEqual(V.judge(facts(exe=exe)), ("wrong-executable", f"running {exe}"))

    def test_a_fact_that_is_missing_or_malformed_is_never_a_pass(self):
        for text in ("", "loaded=1\n", facts(installed_at=None), facts(installed_at="soon"), facts(build="x"), facts(loaded="maybe"),
                     facts(started=""), facts(started="yesterday"), facts(pid="abc"), facts(exe="")):
            with self.subTest(text=text[:60]):
                self.assertEqual(V.judge(text)[0], "facts-unreadable")

    def test_the_printed_line_names_the_reason_and_only_ok_exits_zero(self):
        for text, status, line in ((facts(), 0, "daemon: ok pid 321 started 10 s after the install, build 7"),
                                   (facts(started="400"), 1, "daemon: FAIL older-than-install: the running daemon started before this build")):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "facts.txt"
                path.write_text(text)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(V.main(["bootstrap-verdict.py", str(path)]), status)
                self.assertTrue(out.getvalue().startswith(line), out.getvalue())


if __name__ == "__main__":
    unittest.main()
