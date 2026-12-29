# SPDX-License-Identifier: MIT
"""The judges of the peer-loss and restart-up commands. A run that did not really cut the path, or whose figures are
blank, must fail instead of producing numbers (L3, L5, L7, L9). Never a VM: guest output is replayed text."""
import importlib.util
import itertools
from pathlib import Path
import re
import unittest

spec = importlib.util.spec_from_file_location("measure", Path(__file__).resolve().parents[1] / "measure.py")
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)

EP, PORT, IFACE = "192.0.2.10", "51820", "en0"
# What pfctl reads back, written out here: the input must not come from the function the verifier compares it with.
OUT_RULE = "block drop out quick on en0 inet proto udp from any to 192.0.2.10 port = 51820"
IN_RULE = "block drop in quick on en0 inet proto udp from 192.0.2.10 port = 51820 to any"
READ_BACK = {"out": [OUT_RULE], "in": [IN_RULE], "both": [OUT_RULE, IN_RULE]}
MAIN = 'scrub-anchor "com.apple/*" all fragment reassemble\nanchor "com.apple/*" all\ndummynet-anchor "com.apple/*" all'


def captured(direction="both", info="Status: Enabled for 0 days", main=MAIN, children=("000.wgex-lab", "wgex"), rules=None):
    loaded = rules if rules is not None else READ_BACK[direction]
    return "\n".join(["== info", info, "== main-rules", main, "== anchors-after", *["  com.apple/" + c for c in children],
                      "== lab-rules", *["@%d %s" % (i, r) for i, r in enumerate(loaded)]])


def verify(direction="both", **kw):
    return M.verify(direction, EP, PORT, IFACE, captured(direction, **kw))


class InjectionInForceTests(unittest.TestCase):
    def test_loaded_rules_with_the_lab_anchor_first_are_in_force(self):
        for direction in M.DIRECTIONS:
            self.assertEqual(verify(direction), [], direction)

    def test_pf_off_or_rules_not_read_back_fails_the_run(self):
        self.assertIn("pf is not enabled", verify(info="Status: Disabled"))
        missing = verify(rules=[])
        self.assertTrue(any(p.startswith("rule not read back") for p in missing), missing)

    def test_wrong_direction_is_not_accepted_as_the_requested_one(self):
        out_only = READ_BACK["out"]
        self.assertTrue(verify("both", rules=out_only))
        self.assertTrue(verify("in", rules=out_only))

    def test_the_products_anchor_in_front_of_the_lab_anchor_fails(self):
        problems = verify(children=("wgex", "000.wgex-lab"))
        self.assertIn("wgex is evaluated before the lab anchor", problems)

    def test_a_quick_pass_before_the_com_apple_anchors_fails(self):
        main = "pass out quick on en0 all\n" + MAIN
        self.assertTrue(any("quick pass rule precedes" in p for p in verify(main=main)))

    def test_no_com_apple_anchor_means_the_lab_anchor_is_never_evaluated(self):
        self.assertTrue(any("never evaluated" in p for p in verify(main="block drop all")))

    def test_rules_are_quick_drops_on_the_endpoint_only(self):
        for rule in M.expected_rules("both", EP, PORT, IFACE):
            self.assertTrue(rule.startswith("block drop") and " quick " in rule and EP in rule, rule)


class EffectTests(unittest.TestCase):
    def counters(self, *packets):
        return "\n".join(["== lab-rules-end"] + [f"@{i} block drop ...\n  [ Evaluations: 9 Packets: {n} Bytes: 1 States: 0 ]" for i, n in enumerate(packets)])

    def test_an_outbound_block_that_dropped_nothing_fails(self):
        lines, failed = M.effect("out", "idle", self.counters(0))
        self.assertTrue(failed, lines)

    def test_idle_inbound_zero_is_said_not_failed_but_traffic_inbound_zero_fails(self):
        self.assertFalse(M.effect("in", "idle", self.counters(0))[1])
        self.assertTrue(M.effect("in", "traffic", self.counters(0))[1])

    def test_unreadable_counters_fail(self):
        self.assertTrue(M.effect("both", "idle", self.counters(5))[1])


def run(samples, inject=100.0, lift=160.0):
    """samples: (offset from 0, state) at one per second; FAIL states carry a message."""
    lines = []
    for t, state in samples:
        lines.append(f"S {t:.3f} FAIL {state[5:]}" if state.startswith("FAIL ") else f"S {t:.3f} ok {state}")
    lines += [f"E inject {inject}", f"E lift {lift}"]
    return "\n".join(lines)


GOOD, BAD = "phase=active protection=protected", "phase=active protection=blocked"


class AnalyzeTests(unittest.TestCase):
    def test_first_flip_and_recovery_are_measured_from_the_marks(self):
        states = [(t, GOOD if t < 112 or t >= 170 else BAD) for t in range(80, 240)]
        lines, failed = M.analyze(run(states))
        self.assertFalse(failed, lines)
        self.assertIn("first-flip: +12.0 s", "\n".join(lines))
        self.assertIn("recovery: +10.0 s", "\n".join(lines))

    def test_a_long_run_is_not_cut_off(self):
        states = [(t, GOOD) for t in range(0, 1200)]  # L7: far beyond the old 90 samples
        lines, failed = M.analyze(run(states, inject=500.0, lift=900.0))
        self.assertFalse(failed)
        self.assertIn("samples: 1200", "\n".join(lines))

    def test_a_state_that_never_returns_is_a_fail_line_not_a_blank(self):
        states = [(t, GOOD if t < 105 else BAD) for t in range(80, 240)]
        lines, failed = M.analyze(run(states))
        self.assertTrue(failed)
        self.assertTrue(any(line.startswith("FAIL recovery") for line in lines), lines)

    def test_failed_status_samples_are_reported_as_fail(self):
        states = [(t, GOOD) for t in range(80, 240)]
        states[40] = (120, "FAIL daemon not reachable")
        lines, failed = M.analyze(run(states))
        self.assertTrue(failed)
        self.assertTrue(any("FAIL 1 status samples failed" in line and "daemon not reachable" in line for line in lines), lines)

    def test_an_unprotected_baseline_or_an_unfinished_run_is_refused(self):
        self.assertTrue(M.analyze(run([(t, "phase=idle protection=unprotected") for t in range(80, 240)]))[1])
        self.assertTrue(M.analyze("S 1.000 ok " + GOOD)[1])

    def test_no_flip_is_stated_with_the_blocking_time(self):
        lines, failed = M.analyze(run([(t, GOOD) for t in range(80, 240)]))
        self.assertFalse(failed)
        self.assertTrue(any(line.startswith("first-flip: none in 60 s") for line in lines), lines)

    def test_a_failed_lift_fails_an_otherwise_good_run_and_keeps_its_reason(self):
        good = run([(t, GOOD if t < 112 or t >= 170 else BAD) for t in range(80, 240)])
        for reason in M.LIFT_FAILURES:
            lines, failed = M.analyze(good + "\n" + reason)
            self.assertTrue(failed, reason)
            self.assertEqual(lines[0], reason)
            self.assertIn("recovery: +10.0 s", "\n".join(lines), "the figures stay in the report")
            self.assertEqual(M.analyze(good.replace("E lift 160.0", reason))[0][0], reason, "a run with no lift mark says why")

    def test_a_failed_flush_keeps_the_figures_that_need_no_lift(self):
        blocked = run([(t, GOOD if t < 112 else BAD) for t in range(80, 240)]).replace("E lift 160.0", M.LIFT_FAILURES[0])
        lines, failed = M.analyze(blocked)
        self.assertTrue(failed)
        self.assertEqual(lines, [M.LIFT_FAILURES[0], f"baseline: {GOOD}", f"first-flip: +12.0 s after the block, now {BAD}",
                                 "recovery: n/a (no lift to measure from)", "samples: 160, about one per second, 0 gaps over 2.5 s"])

    def test_the_guest_prints_the_failures_the_analysis_looks_for(self):
        guest = (Path(M.__file__).parent / "tart/guest/peerloss.sh").read_text()
        for reason in M.LIFT_FAILURES:
            self.assertIn(f"echo '{reason}'", guest)

    def test_a_failure_of_the_injection_step_is_left_to_its_own_judge(self):
        good = run([(t, GOOD) for t in range(80, 240)])
        self.assertFalse(M.analyze(good + "\nFAIL pfctl could not kill the states towards the endpoint")[1])

    def assert_no_change_is_not_credited(self, states, reason, gaps):
        lines, failed = M.analyze(run(states))
        text = "\n".join(lines)
        self.assertTrue(failed, text)
        self.assertIn(f"FAIL first-flip: unknown, {reason}", text)
        self.assertNotIn("never changed", text)
        self.assertNotIn("no flip", text)
        self.assertIn(f" {gaps} gaps over 2.5 s", text)

    def test_a_baseline_with_no_later_sample_does_not_show_an_unchanged_state(self):
        self.assert_no_change_is_not_credited([(99, GOOD)], "no sample during the block", 1)

    def test_a_block_without_a_sample_does_not_show_an_unchanged_state(self):
        states = [(t, GOOD) for t in range(80, 240) if not 100 < t <= 160]
        self.assert_no_change_is_not_credited(states, "no sample during the block", 1)

    def test_a_sampler_that_stopped_during_the_block_does_not_show_an_unchanged_state(self):
        for last, gaps in ((130, 1), (159, 0)):
            with self.subTest(last=last):
                self.assert_no_change_is_not_credited([(t, GOOD) for t in range(80, last + 1)], "no sample after the block was lifted", gaps)

    def test_a_hole_at_either_edge_or_inside_the_block_does_not_show_an_unchanged_state(self):
        for first, last, length in ((98, 105, "7.0"), (120, 140, "20.0"), (155, 162, "7.0")):
            with self.subTest(first=first):
                states = [(t, GOOD) for t in range(80, 240) if not first < t < last]
                self.assert_no_change_is_not_credited(states, f"{length} s around or during the block without a sample", 1)

    def test_a_state_that_differs_right_after_the_lift_does_not_show_an_unchanged_state(self):
        states = [(t, GOOD if t <= 160 else BAD) for t in range(80, 240)]
        self.assert_no_change_is_not_credited(states, f"the first sample after the block was lifted is {BAD}", 0)

    def test_a_gap_away_from_the_block_is_counted_but_does_not_fail_an_unchanged_state(self):
        lines, failed = M.analyze(run([(t, GOOD) for t in range(80, 240) if not 200 < t < 205]))
        self.assertFalse(failed, lines)
        self.assertIn(" 1 gaps over 2.5 s", "\n".join(lines))


class RestartTests(unittest.TestCase):
    def test_delay_rc_and_message_of_a_trial_are_kept(self):
        text = "restart 10.000\nattempt 11.000 rc=1 daemon not reachable\nattempt 13.500 rc=0 start requested\nup 13.500\nactive 19.000\n"
        line, failed = M.restart("cli", 2, text)
        self.assertFalse(failed)
        self.assertIn("up 3.5 s", line)
        self.assertIn("active 9.0 s", line)
        self.assertIn("first rc=1 daemon not reachable", line)
        self.assertIn("last rc=0 start requested", line)

    def test_a_trial_that_never_came_up_is_a_fail_line(self):
        for text in ("restart 1.0\nFAIL not up within 60s of the restart\n", "", "restart 1.0\nup 3.0\n"):
            line, failed = M.restart("app", 1, text)
            self.assertTrue(failed, text)
            self.assertIn("FAIL", line)

    def test_an_app_trial_needs_a_delivered_press_before_the_tunnel_left_idle(self):
        delivered = "attempt 2.000 rc=0 pressedAt=1.900 path=element\n"
        for attempts, later in (("", ""), ("attempt 2.000 rc=1 status not answering yet\n", ""), ("attempt 2.000 rc=0 path=miss\n", ""),
                                ("attempt 2.000 rc=0 path=error number=-25200\n", ""), ("attempt 2.000 rc=1 path=element\n", ""), ("", delivered)):
            with self.subTest(attempts=attempts, later=later):
                line, failed = M.restart("app", 1, f"restart 1.000\n{attempts}up 3.000\n{later}active 4.000\n")
                self.assertTrue(failed, line)
                self.assertIn("FAIL the tunnel left idle before a delivered Connect press", line)
        line, failed = M.restart("app", 1, f"restart 1.000\nattempt 1.500 rc=0 path=miss\n{delivered}up 3.000\nactive 4.000\n")
        self.assertFalse(failed, line)
        self.assertIn("up 2.0 s, active 3.0 s after the restart; 2 attempts", line)


class PlanTests(unittest.TestCase):
    def test_every_combination_appears_once(self):
        plan = M.plan()
        command = re.compile(r"just lab peerloss run --profile (\S+) --kill-switch (\S+) --traffic (\S+) --block (\S+)")
        parsed = [command.fullmatch(line).groups() for line in plan]
        every = itertools.product(("split", "full"), ("off", "on"), ("idle", "traffic"), ("out", "in", "both"))
        self.assertEqual(sorted(parsed), sorted(every))
        self.assertEqual([("--kill-switch off" in line) for line in plan[:12]], [True] * 12, "grouped by the saved kill switch")


if __name__ == "__main__":
    unittest.main()
