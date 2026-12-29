# SPDX-License-Identifier: MIT
"""Tools/lab/prereq.py: the prerequisite check stops early with a reason, from stub tools and synthetic scratch roots only."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("prereq_under_test", ROOT / "Tools/lab/prereq.py")
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)

VERSIONS = {
    "bash": "GNU bash, version 3.2.57(1)-release (arm64-apple-darwin26)", "git": "git version 2.50.0",
    "swift": "Swift version 6.4.4 (swift-6.4.4-RELEASE)", "shellcheck": "ShellCheck\nversion: 0.12.0", "rg": "ripgrep 16.0.0",
    "go": "go version go1.27.5 darwin/arm64", "xcodegen": "Version: 2.49.1", "xcodebuild": "Xcode 27.3\nBuild version 18C1",
    "xcode-select": "/Applications/Xcode.app/Contents/Developer", "xcrun": "/usr/bin/clang", "perl": "perl 5",
}


class PrereqTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=os.environ["TMPDIR"])).resolve()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.scratch = self.tmp / "scratch"
        self.scratch.mkdir()
        for name, text in VERSIONS.items():
            self.stub(name, text)
        patcher = mock.patch.object(P.platform, "mac_ver", return_value=("27.2", ("", "", ""), ""))
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(P.sys, "platform", "darwin")
        patcher.start()
        self.addCleanup(patcher.stop)

    def stub(self, name, text):
        path = self.bin / name
        path.write_text("#!/bin/bash\nprintf '%s\\n' " + "'" + text.replace("'", "") + "'\n")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def env(self, **changes):
        env = {"PATH": str(self.bin), "TMPDIR": str(self.scratch)}
        env.update(changes)
        return {key: value for key, value in env.items() if value is not None}

    def failures(self, scopes=("docs", "deps", "tooling", "lab-scripts"), **changes):
        return P.run(list(scopes), env=self.env(**changes)).failures

    def test_a_complete_host_passes_with_no_private_environment(self):
        report = P.run(["docs", "deps", "tooling", "lab-scripts"], env=self.env())
        self.assertEqual(report.failures, [])
        self.assertTrue(any(line.startswith("bash: 3.2") for line in report.passed), "stock bash 3.2 is supported")
        self.assertNotIn("Local.xcconfig", (ROOT / "Tools/lab/prereq.py").read_text().replace("(Config/Local.xcconfig)", ""))

    def test_each_missing_tool_names_itself_and_the_fix(self):
        for tool, needle in (("swift", "swift: missing"), ("shellcheck", "shellcheck: missing"), ("rg", "rg: missing"), ("perl", "perl: missing")):
            with self.subTest(tool=tool):
                (self.bin / tool).unlink()
                found = self.failures()
                self.stub(tool, VERSIONS[tool])
                self.assertEqual(len(found), 1, found)
                self.assertIn(needle, found[0])
                self.assertIn("fix:", found[0])

    def test_an_older_tool_than_the_lock_fails_with_both_versions(self):
        self.stub("swift", "Swift version 6.3.9")
        found = self.failures()
        self.assertEqual(len(found), 1)
        self.assertIn("found 6.3.9, Toolchain.lock needs 6.4.4", found[0])

    def test_bash_older_than_3_2_fails(self):
        self.stub("bash", "GNU bash, version 3.1.17(1)-release")
        self.assertIn("found 3.1, Toolchain.lock [shell] needs 3.2 or newer", self.failures()[0])

    def test_python_older_than_the_lock_fails(self):
        with mock.patch.object(P.sys, "version_info", (3, 9, 6, "final", 0)):
            self.assertIn("python3: found 3.9.6", self.failures()[0])

    def test_full_xcode_is_needed_only_for_the_build_scope(self):
        self.stub("xcode-select", "/Library/Developer/CommandLineTools")
        self.assertEqual(self.failures(), [])
        found = self.failures(scopes=("build",))
        self.assertEqual(len(found), 1)
        self.assertIn("not a full Xcode", found[0])
        self.stub("xcodebuild", "Xcode 27.2")
        self.assertTrue(any("xcode: found 27.2, Toolchain.lock needs 27.3" in line for line in self.failures(scopes=("build",))))

    def test_scratch_must_be_set_physical_writable_and_outside_the_checkout(self):
        self.assertIn("neither TMPDIR nor CLEAN_DEV_BUILDS is set", self.failures(TMPDIR=None)[0])
        link = self.tmp / "link"
        link.symlink_to(self.scratch)
        found = self.failures(TMPDIR=str(link))
        self.assertIn("is not a physical path (it resolves to %s)" % self.scratch, found[0])
        self.assertIn("fix: export TMPDIR=%s" % self.scratch, found[0])
        self.assertIn("not a writable directory", self.failures(TMPDIR=str(self.tmp / "absent"))[0])
        inside = ROOT / "Tools"
        self.assertIn("inside the checkout", self.failures(TMPDIR=str(inside))[0])

    def test_a_clean_scratch_root_needs_no_stale_binary_tag_or_report(self):
        """Nothing in the scratch root, no WGEX_* variable and no git tag is read: a bare root and bare environment pass."""
        self.assertEqual(os.listdir(self.scratch), [])
        self.assertEqual(self.failures(), [])
        self.assertEqual(os.listdir(self.scratch), [], "the check writes nothing")

    def test_main_exit_codes_and_the_stop_line(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, self.env(), clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(P.main(["--scope", "docs"]), 0)
            (self.bin / "git").unlink()
            self.assertEqual(P.main(["--scope", "docs"]), 3)
        self.assertIn("prereq: PASS (docs;", out.getvalue())
        self.assertIn("FAIL git: missing", err.getvalue())
        self.assertIn("nothing was run", err.getvalue())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            P.main(["--scope", "nonsense"])

    def main_with_stubs(self, *arguments):
        """(exit code, stdout, stderr) of main on the stubbed host."""
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, self.env(), clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = P.main(list(arguments))
        return code, out.getvalue(), err.getvalue()

    def test_all_keeps_an_explicit_build_scope_in_either_order(self):
        self.stub("xcode-select", "/Library/Developer/CommandLineTools")
        for order in (("all", "build"), ("build", "all")):
            with self.subTest(order=order):
                code, out, err = self.main_with_stubs("--scope", order[0], "--scope", order[1])
                self.assertEqual(code, 3, out)
                self.assertIn("not a full Xcode", err)
                self.assertIn("missing for docs, deps, tooling, lab-scripts, build;", err)
                self.assertNotIn("PASS", out)

    def test_all_keeps_an_explicit_lab_python_scope_in_either_order(self):
        with mock.patch.object(P, "check_helpers", side_effect=lambda report: report.fail("guest helpers", "not published", "publish them")):
            for order in (("all", "lab-python"), ("lab-python", "all")):
                with self.subTest(order=order):
                    code, out, err = self.main_with_stubs("--scope", order[0], "--scope", order[1])
                    self.assertEqual(code, 3, out)
                    self.assertIn("FAIL guest helpers: not published", err)
                    self.assertIn("missing for docs, deps, tooling, lab-scripts, lab-python;", err)

    def test_no_argument_and_all_alone_check_only_the_fresh_checkout_scopes(self):
        self.stub("xcode-select", "/Library/Developer/CommandLineTools")
        with mock.patch.object(P, "check_helpers") as helpers:
            for arguments in ((), ("--scope", "all"), ("--scope", "all", "--scope", "docs")):
                with self.subTest(arguments=arguments):
                    code, out, err = self.main_with_stubs(*arguments)
                    self.assertEqual(code, 0, err)
                    self.assertIn("prereq: PASS (docs, deps, tooling, lab-scripts;", out)
        helpers.assert_not_called()

    def test_lab_python_needs_the_published_guest_helpers(self):
        report = P.Report()
        fake_state = mock.Mock(guest_binaries=lambda: {"leakprobe": self.tmp / "absent", "foreign-utun": self.tmp / "absent2"})
        with mock.patch("importlib.util.module_from_spec", return_value=fake_state), mock.patch("importlib.util.spec_from_file_location"):
            P.check_helpers(report)
        self.assertEqual(len(report.failures), 1)
        self.assertIn("not published: leakprobe, foreign-utun", report.failures[0])
        self.assertIn("bash Tools/lab/tests/run.sh", report.failures[0])

    def test_lock_parsing_reads_the_sections_it_is_asked_for(self):
        text = (ROOT / "Toolchain.lock").read_text()
        self.assertEqual(P.lock_value(text, "xcode", "version"), "27.3")
        self.assertEqual(P.lock_value(text, "shell", "bash"), "3.2")
        self.assertEqual(P.lock_value(text, "homebrew", "shellcheck"), "0.12.0")
        self.assertEqual(P.lock_value(text, "go", "version"), "go1.27.5")
        self.assertIsNone(P.lock_value(text, "homebrew", "nonexistent"))
        self.assertTrue(P.at_least("6.4.4", "6.4.2") and P.at_least("27.2", "27.2") and not P.at_least("6.4", "6.4.2"))


if __name__ == "__main__":
    unittest.main()
