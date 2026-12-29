# SPDX-License-Identifier: MIT
"""gate-ledger.py: one clean public SHA, every exit kept, stale and build-only evidence refused. Synthetic data; no git, build or VM."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("gate_ledger_under_test", ROOT / "Tools/lab/gate-ledger.py")
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)
RUN_TEXT = G.run_text  # setUp replaces it; the status tests need the real one
SHA = "c0ffee" * 6 + "abcd"
XCTEST = """Test Suite 'All tests' started
Test Case '-[WGEXCoreTests.EnvelopeTests testRoundTrip]' passed (0.001 seconds).
Test Case '-[WGEXCoreTests.EnvelopeTests testRejectsOld]' passed (0.002 seconds).
Test case 'ProfileTests/testImport()' passed on 'My Mac - WGEX (1234)' (0.004 seconds)
✔ Test "swift testing case" passed after 0.001 seconds.
Executed 4 tests, with 0 failures (0 unexpected) in 0.01 (0.02) seconds
"""


def quiet(function, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = function(*args)
    return code, out.getvalue(), err.getvalue()


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=os.environ["TMPDIR"]))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.ledger = self.tmp / "ledger.json"
        self.git = {("rev-parse", "HEAD"): SHA, ("status", "--porcelain", "--untracked-files=no"): "",
                    ("branch", "--remotes", "--contains", SHA): "  origin/main"}

        def fake(argv, cwd=G.ROOT, failed=""):
            if argv[0] == "git":
                return self.git.get(tuple(argv[1:]), "")
            if argv[0] == "sw_vers":
                return "27.2" if argv[1] == "-productVersion" else "25C0000"
            if argv[0] == "xcodebuild":
                return "Xcode 27.2\nBuild version 18C1"
            if argv[0] == "swift":
                return "Swift version 6.4.2"
            if argv[0] == "xcode-select":
                return "/Applications/Xcode.app/Contents/Developer"
            if argv[0] == sys.executable:
                return "prereq: PASS"
            return ""
        patcher = mock.patch.object(G, "run_text", side_effect=fake)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_main(self, *argv):
        return quiet(G.main, list(argv))

    def begin(self, klass="lab", sha=SHA):
        return self.run_main("begin", "--ledger", str(self.ledger), "--candidate", sha, "--class", klass, "--guest-os", "27")

    def data(self):
        return json.loads(self.ledger.read_text())

    def test_candidate_must_be_a_clean_public_full_sha_at_head(self):
        for bad in ("M04-rc13", "main", SHA[:12], SHA.upper()):
            self.assertIn("full 40-hex", G.candidate_problems(bad)[0], bad)
        self.assertEqual(G.candidate_problems(SHA), [])
        self.git[("rev-parse", "HEAD")] = "d" * 40
        self.assertIn("HEAD is not the candidate", G.candidate_problems(SHA)[0])
        self.git[("rev-parse", "HEAD")] = SHA
        self.git[("status", "--porcelain", "--untracked-files=no")] = " M Config/Base.xcconfig"
        self.assertIn("tracked files differ", G.candidate_problems(SHA)[0])
        self.git[("status", "--porcelain", "--untracked-files=no")] = ""
        self.git[("branch", "--remotes", "--contains", SHA)] = ""
        self.assertIn("not public", G.candidate_problems(SHA)[0])

    def status_queries(self, *results):
        """The real run_text over a stubbed git, whose status calls end as `results` say, in order; the last one repeats."""
        left = list(results)

        def run(argv, **_):
            if argv[:2] != ["git", "status"]:
                return subprocess.CompletedProcess(argv, 0, self.git[tuple(argv[1:])] + "\n", "")
            result = left.pop(0) if len(left) > 1 else left[0]
            if isinstance(result, Exception):
                raise result
            code, out = result
            return subprocess.CompletedProcess(argv, code, out, "")
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(G, "run_text", RUN_TEXT))
        stack.enter_context(mock.patch.object(G.subprocess, "run", side_effect=run))
        return stack

    def test_a_status_query_that_failed_is_not_a_clean_checkout(self):
        unknown = ["git status failed; whether tracked files match the candidate is unknown"]
        changed = ["tracked files differ from the candidate commit"]
        for label, result, expected in (("timeout", subprocess.TimeoutExpired("git", 60), unknown), ("OS error", OSError("no git"), unknown),
                                        ("non-zero exit", (128, ""), unknown), ("non-zero exit with output", (1, " M a\n"), unknown),
                                        ("clean", (0, ""), []), ("dirty", (0, " M Config/Base.xcconfig\n"), changed)):
            with self.subTest(label), self.status_queries(result):
                self.assertEqual(G.candidate_problems(SHA), expected)

    def test_a_refusal_reports_the_check_that_caused_it(self):
        self.begin()
        app = self.tmp / "WGEX.app"
        app.write_bytes(b"one")
        for argv in (("step", "--ledger", str(self.ledger), "--name", "x", "--", "true"),
                     ("binaries", "--ledger", str(self.ledger), "--label", "initial", str(app))):
            # Only the first status query fails, so a second look would find nothing to report.
            with self.subTest(argv[0]), self.status_queries((128, ""), (0, "")):
                code, _, err = self.run_main(*argv)
                self.assertEqual(code, 1)
                self.assertIn("git status failed", err)
        self.assertEqual((self.data()["steps"], self.data()["binaries"]), ([], {}))

    def test_begin_records_environment_and_never_overwrites_a_ledger(self):
        self.assertEqual(self.begin()[0], 0)
        ledger = self.data()
        self.assertEqual((ledger["candidate"], ledger["evidenceClass"], ledger["guestOS"]), (SHA, "lab", "27"))
        self.assertEqual(ledger["environment"]["macOS"], dict(productVersion="27.2", buildVersion="25C0000"))
        self.assertIn("Xcode 27.2", ledger["environment"]["xcode"])
        self.assertEqual(ledger["environment"]["developerDir"], "Xcode")
        code, _, err = self.begin()
        self.assertEqual(code, 1)
        self.assertIn("never overwritten", err)
        code, _, err = self.run_main("begin", "--ledger", str(self.tmp / "other.json"), "--candidate", "M04-rc13", "--class", "lab", "--guest-os", "26")
        self.assertEqual(code, 1)
        self.assertFalse((self.tmp / "other.json").exists())

    def test_step_keeps_a_non_zero_exit_and_its_log_and_returns_it(self):
        self.begin()
        code, out, _ = self.run_main("step", "--ledger", str(self.ledger), "--name", "gate-a", "--", sys.executable, "-c", "print('partial'); raise SystemExit(3)")
        self.assertEqual(code, 3)
        step = self.data()["steps"][0]
        self.assertEqual((step["name"], step["exit"]), ("gate-a", 3))
        self.assertEqual((self.tmp / "ledger.json.logs/gate-a.log").read_text(), "partial\n")
        self.assertEqual(len(step["logDigest"]), 12)
        self.assertEqual(self.run_main("step", "--ledger", str(self.ledger), "--name", "gate-a", "--", "true")[0], 1)  # names are single use
        self.assertEqual(self.run_main("step", "--ledger", str(self.ledger), "--name", "gate-b", "--", "true")[0], 0)

    def test_only_the_leading_separator_is_removed_from_a_step_command(self):
        self.begin()
        cases = (("own-separator", ("--", "runner", "--", "-case"), ["runner", "--", "-case"]),
                 ("ordinary", ("--", "runner", "-case"), ["runner", "-case"]),
                 ("no-separator", ("runner", "--", "-case"), ["runner", "--", "-case"]))
        for name, given, expected in cases:
            with self.subTest(name), mock.patch.object(G.subprocess, "run", return_value=mock.Mock(returncode=0)) as runner:
                self.assertEqual(self.run_main("step", "--ledger", str(self.ledger), "--name", name, *given)[0], 0)
                runner.assert_called_once()
                self.assertEqual(runner.call_args.args[0], expected)
                self.assertEqual(self.data()["steps"][-1]["argv"], expected)

    def test_a_step_without_a_command_is_a_usage_error(self):
        self.begin()
        for given in ((), ("--",), ("--", "--"), ("--", "--", "true")):
            err = io.StringIO()
            with self.subTest(given), contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stopped:
                G.main(["step", "--ledger", str(self.ledger), "--name", "empty", *given])
            self.assertEqual(stopped.exception.code, 2)
            self.assertIn("step needs a command after --", err.getvalue())
        self.assertEqual(self.data()["steps"], [])
        self.assertFalse((self.tmp / "ledger.json.logs").exists())  # the name stays free for a corrected call

    def test_a_step_refuses_to_run_once_head_or_the_tree_moved(self):
        self.begin()
        self.git[("rev-parse", "HEAD")] = "e" * 40
        code, _, err = self.run_main("step", "--ledger", str(self.ledger), "--name", "x", "--", "true")
        self.assertEqual(code, 1)
        self.assertIn("HEAD is not the candidate", err)
        self.assertEqual(self.data()["steps"], [])

    def test_omissions_are_recorded_not_silent(self):
        self.begin()
        self.run_main("omit", "--ledger", str(self.ledger), "--name", "advisory-db", "--reason", "offline")
        self.assertEqual(self.data()["omissions"][0]["reason"], "offline")

    def test_tests_count_actual_names_and_refuse_build_only_and_stale_logs(self):
        self.begin()
        log = self.tmp / "test.log"
        log.write_text(XCTEST)
        code, out, _ = self.run_main("tests", "--ledger", str(self.ledger), "--name", "mac-hosted", "--log", str(log))
        self.assertEqual(code, 0, out)
        record = self.data()["tests"][0]
        self.assertEqual((record["executed"], record["failed"]), (4, 0))
        self.assertIn("WGEXCoreTests.EnvelopeTests testRoundTrip", record["names"])
        self.assertIn("ProfileTests/testImport()", record["names"])
        log.write_text("** TEST BUILD SUCCEEDED **\nbuild-for-testing\n")
        code, _, err = self.run_main("tests", "--ledger", str(self.ledger), "--name", "built-only", "--log", str(log))
        self.assertEqual(code, 1)
        self.assertIn("build-for-testing is not execution", err)
        log.write_text(XCTEST.replace("testRejectsOld]' passed", "testRejectsOld]' failed"))
        self.run_main("tests", "--ledger", str(self.ledger), "--name", "one-fails", "--log", str(log))
        self.assertEqual(self.data()["tests"][1]["failedNames"], ["WGEXCoreTests.EnvelopeTests testRejectsOld"])
        old = time.time() - 3600
        os.utime(log, (old, old))
        code, _, err = self.run_main("tests", "--ledger", str(self.ledger), "--name", "stale", "--log", str(log))
        self.assertEqual(code, 1)
        self.assertIn("stale report", err)

    def test_binaries_are_digested_and_a_change_is_caught(self):
        self.begin()
        app = self.tmp / "WGEX.app"
        (app / "Contents/MacOS").mkdir(parents=True)
        (app / "Contents/MacOS/WGEX").write_bytes(b"one")
        self.run_main("binaries", "--ledger", str(self.ledger), "--label", "initial", str(app))
        (app / "Contents/MacOS/WGEX").write_bytes(b"two")
        self.run_main("binaries", "--ledger", str(self.ledger), "--label", "final", str(app))
        problems = G.verify_problems(self.data())
        self.assertTrue(any(p.startswith("binaries changed during the gate: WGEX.app/Contents/MacOS/WGEX") for p in problems), problems)

    def helpers(self, first, second):
        """Two files named helper in different folders."""
        paths = []
        for folder, content in (("one", first), ("two", second)):
            (self.tmp / folder).mkdir(exist_ok=True)
            (self.tmp / folder / "helper").write_bytes(content)
            paths.append(str(self.tmp / folder / "helper"))
        return paths

    def binaries(self, label, *paths):
        return self.run_main("binaries", "--ledger", str(self.ledger), "--label", label, *paths)

    def test_two_files_of_one_name_are_refused_in_either_order(self):
        self.begin()
        before = self.ledger.read_bytes()
        for contents in ((b"one", b"two"), (b"same", b"same")):
            paths = self.helpers(*contents)
            for order in (paths, paths[::-1]):
                with self.subTest(contents=contents, order=order):
                    code, _, err = self.binaries("initial", *order)
                    self.assertEqual(code, 1)
                    self.assertIn("more than one given file is named helper", err)
                    self.assertEqual(self.ledger.read_bytes(), before)
        # The folders keep the two files apart, as the refusal advises.
        self.assertEqual(self.binaries("initial", str(self.tmp / "one"), str(self.tmp / "two"))[0], 0)
        self.assertEqual(sorted(self.data()["binaries"]["initial"]), ["one/helper", "two/helper"])

    def test_a_second_capture_adds_new_names_but_never_replaces_one(self):
        self.begin()
        first, second = self.helpers(b"one", b"two")
        other = self.tmp / "wgex"
        other.write_bytes(b"cli")
        self.assertEqual(self.binaries("initial", first)[0], 0)
        before = self.ledger.read_bytes()
        for paths in ((second,), (first,), (str(other), second)):
            with self.subTest(paths=paths):
                code, _, err = self.binaries("initial", *paths)
                self.assertEqual(code, 1)
                self.assertIn("already recorded as initial: helper", err)
                self.assertEqual(self.ledger.read_bytes(), before)
        self.assertEqual(self.binaries("initial", str(other))[0], 0)
        self.assertEqual(sorted(self.data()["binaries"]["initial"]), ["helper", "wgex"])
        self.assertEqual(self.binaries("final", first, str(other))[0], 0)  # the other label keeps its own names
        self.assertEqual(self.data()["binaries"]["final"], self.data()["binaries"]["initial"])

    def finished(self, **changes):
        """A ledger that satisfies every rule; changes override fields."""
        value = dict(schemaVersion=1, evidenceClass="lab", guestOS="27", candidate=SHA, began="2026-12-20T10:00:00+00:00",
                     environment={}, steps=[dict(name="build", exit=0), dict(name="test", exit=0)], omissions=[],
                     binaries=dict(initial={"a": "1" * 12}, final={"a": "1" * 12}), tests=[dict(name="mac", executed=5, failed=0)])
        value.update(changes)
        return value

    def test_verify_rejects_each_way_a_ledger_can_mislead(self):
        self.assertEqual(G.verify_problems(self.finished(), required=("mac",)), [])
        for label, changes, needle in (
                ("exit", dict(steps=[dict(name="build", exit=65)]), "step build exited 65"),
                ("class", dict(evidenceClass="debug"), "evidenceClass"),
                ("missing digests", dict(binaries={}), "initial and a final"),
                ("no tests", dict(tests=[]), "hosted tests mac"),
                ("zero executed", dict(tests=[dict(name="mac", executed=0, failed=0)]), "hosted tests mac"),
                ("failing", dict(tests=[dict(name="mac", executed=5, failed=1)]), "hosted tests mac")):
            with self.subTest(label):
                self.assertTrue(any(needle in p for p in G.verify_problems(self.finished(**changes), required=("mac",))))
        self.git[("rev-parse", "HEAD")] = "9" * 40
        self.assertTrue(any("HEAD is not the candidate" in p for p in G.verify_problems(self.finished())))

    def test_a_required_suite_with_a_failed_record_never_verifies_whatever_the_order(self):
        passed, failed, empty = (dict(name="mac", executed=n, failed=f) for n, f in ((5, 0), (5, 1), (0, 0)))
        initial = self.finished()
        for label, records, accepted in (("pass then failure", [passed, failed], False), ("failure then pass", [failed, passed], False),
                                         ("pass then empty", [passed, empty], False), ("empty then pass", [empty, passed], False),
                                         ("two passes", [passed, passed], True),
                                         ("another suite failed", [passed, dict(failed, name="other")], True)):
            ledger = self.finished(began="2026-12-20T12:00:00+00:00", tests=records)
            expected = [] if accepted else ["hosted tests mac: not executed or failing"]
            for qualification in (False, True):
                with self.subTest(label, qualification=qualification):
                    self.assertEqual(G.verify_problems(ledger, qualification, initial if qualification else None, ("mac",)), expected)

    def test_qualification_repeats_the_whole_gate_on_the_same_candidate_with_no_omissions(self):
        initial = self.finished(began="2026-12-20T10:00:00+00:00", steps=[dict(name="build", exit=65), dict(name="test", exit=0)],
                                omissions=[dict(name="advisory-db", reason="offline")])
        qualified = self.finished(began="2026-12-20T12:00:00+00:00", steps=[dict(name="build", exit=0), dict(name="test", exit=0),
                                                                           dict(name="advisory-db", exit=0)])
        self.assertEqual(G.verify_problems(qualified, True, initial), [])
        cases = (("omission", dict(omissions=[dict(name="x", reason="r")]), "may not omit"),
                 ("candidate", dict(candidate="f" * 40), "candidate differs"),
                 ("class", dict(evidenceClass="release"), "evidence class or guest OS differs"),
                 ("guest", dict(guestOS="26"), "evidence class or guest OS differs"),
                 ("not later", dict(began="2026-12-20T09:00:00+00:00"), "not later"),
                 ("partial repeat", dict(steps=[dict(name="build", exit=0)]), "missing: advisory-db, test"),
                 ("non-zero", dict(steps=[dict(name="build", exit=1), dict(name="test", exit=0), dict(name="advisory-db", exit=0)]), "step build exited 1"))
        for label, changes, needle in cases:
            with self.subTest(label):
                with mock.patch.object(G, "guard", return_value=[]):
                    problems = G.verify_problems(dict(qualified, **changes), True, initial)
                self.assertTrue(any(needle in p for p in problems), problems)
        self.assertTrue(any("--initial" in p for p in G.verify_problems(qualified, True, None)))

    def test_the_documented_qualification_command_verifies_the_second_ledger_against_the_first(self):
        prefix = "python3 -I -B Tools/lab/gate-ledger.py "
        lines = [line for line in (ROOT / "CONTRIBUTING.md").read_text().splitlines() if line.startswith(prefix + "verify ")]
        self.assertEqual(len(lines), 1, lines)
        args = G.parser().parse_args(lines[0].removeprefix(prefix).split())
        self.assertEqual((args.ledger, args.initial, args.qualification, args.require_tests), ("SECOND", "FIRST", True, ["NAME"]))

    def test_no_tag_is_named_anywhere_in_the_tool(self):
        text = (ROOT / "Tools/lab/gate-ledger.py").read_text()
        self.assertNotIn("M04-rc", text)


if __name__ == "__main__":
    unittest.main()
