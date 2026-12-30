# SPDX-License-Identifier: MIT
"""The judge of `just lab clean smoke`, against recorded output of guest/smoke-launch.sh (stdout summary, then stderr)."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("smoke_verdict", Path(__file__).resolve().parents[1] / "smoke-verdict.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)

PASSED = "smoke-launch: PASS launches=3/3 ok=3 failed=0 crashes=0\n"
# Run 1 of the first guest run: the window wait asked for an element SwiftUI never exposes.
NO_WINDOW = ("smoke-launch: FAIL launches=3/3 ok=0 failed=3 crashes=0\n"
             "no main window (wgex.main.profiles) in 30s\nsmoke-launch: launch 1 failed: window\n"
             "smoke-launch: launch 2 failed: window\nsmoke-launch: launch 3 failed: window\n")
CRASHED = ("smoke-launch: FAIL launches=2/2 ok=2 failed=0 crashes=1\n"
           "smoke-launch: new crash report: WGEX-2026-12-22-101500.ips\n")


def lines(requested, status, text):
    return {name: (ok, detail) for name, ok, detail in S.judge(requested, status, text)}


class SmokeVerdictTests(unittest.TestCase):
    def test_a_clean_run_passes_every_check(self):
        result = lines(3, 0, PASSED)
        self.assertEqual(set(result), {"summary", "requested", "launches", "failed", "crashes", "verdict"})
        self.assertTrue(all(ok for ok, _ in result.values()), result)

    def test_launches_that_all_failed_quote_the_reasons(self):
        result = lines(3, 1, NO_WINDOW)
        self.assertFalse(result["failed"][0])
        self.assertIn("launch 1 failed: window", result["failed"][1])
        self.assertTrue(result["launches"][0] and result["crashes"][0])
        self.assertFalse(result["verdict"][0])

    def test_a_new_crash_report_fails_even_when_every_launch_worked(self):
        result = lines(2, 1, CRASHED)
        self.assertTrue(result["failed"][0])
        self.assertFalse(result["crashes"][0])
        self.assertIn("WGEX-2026-12-22-101500.ips", result["crashes"][1])

    def test_a_run_that_stopped_early_is_not_a_pass(self):
        result = lines(5, 1, "smoke-launch: FAIL launches=3/5 ok=0 failed=3 crashes=0\n")
        self.assertFalse(result["launches"][0])
        self.assertIn("3 of 5", result["launches"][1])
        self.assertIn("stopped early", result["launches"][1])

    def test_a_run_stopped_over_an_app_that_may_still_run_says_so_and_why_the_quit_failed(self):
        result = lines(5, 1, "smoke-launch: FAIL launches=1/5 ok=0 failed=1 crashes=0\n"
                       "smoke-launch: launch 1 failed: quit (could not read whether WGEX quit in 30s)\n"
                       "smoke-launch: stopped after launch 1: WGEX was not confirmed gone, and another launch could reuse it\n")
        self.assertFalse(result["launches"][0])
        self.assertIn("WGEX was not confirmed gone", result["launches"][1])
        self.assertNotIn("repeated failures", result["launches"][1])
        self.assertIn("could not read whether WGEX quit", result["failed"][1])

    def test_the_guest_ran_a_different_count_than_asked(self):
        self.assertFalse(lines(40, 0, PASSED)["requested"][0])

    def test_a_pass_with_a_failing_exit_status_or_the_reverse_disagrees(self):
        self.assertFalse(lines(3, 1, PASSED)["verdict"][0])
        self.assertFalse(lines(3, 0, NO_WINDOW)["verdict"][0])

    def test_no_summary_line_is_a_failure_that_says_nothing_else_could_be_checked(self):
        for text in ("", "some other output\n", PASSED + PASSED, "smoke-launch: PASS launches=3/3 ok=3\n",
                     "smoke-launch: WGEX is already running; quit it first\n"):
            with self.subTest(text=text[:40]):
                result = lines(3, 1, text)
                self.assertFalse(any(ok for ok, _ in result.values()), result)
                self.assertIn("did not finish", result["summary"][1])
                self.assertEqual(result["crashes"][1], "cannot be checked without the summary line")

    def test_the_reason_a_run_could_not_start_is_quoted(self):
        for reason in ("WGEX is already running; quit it first", "could not read whether WGEX is running; nothing was launched"):
            with self.subTest(reason=reason):
                result = lines(3, 1, f"smoke-launch: {reason}\n")
                self.assertFalse(result["summary"][0])
                self.assertIn(reason, result["summary"][1])


if __name__ == "__main__":
    unittest.main()
