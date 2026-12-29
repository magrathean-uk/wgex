#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Issue 10 on-demand rows: the verdict rules of Tools/lab/ondemand/scenarios.py against synthetic guest records (a passing one
and the failing ones the rules exist for), the pending list and the catalogue contract. No VM."""
import importlib.util
import io
import json
from pathlib import Path
import contextlib
import re
import tempfile
import unittest
from unittest import mock

LAB = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load("od_scenarios", LAB / "ondemand/scenarios.py")
P = load("od_pending", LAB / "pending-rows.py")
T0 = 1_800_000_000.0
RUN = "0123456789abcdef"
REQUESTED, OTHER = "11111111-2222-3333-4444-55555555AAAA", "66666666-7777-8888-9999-00000000BBBB"
UP = dict(phase="active", protection="protected", armed=True, activated=True, network="ethernet", decision="connect")


def line(at, pid=100, refs=1, evaluated=1.0, **state):
    state = {**UP, **state}
    decision = {"state": state["decision"]} if state["decision"] else None
    status = dict(phase=state["phase"], protection=state["protection"],
                  onDemand=dict(armedProfileID=state.get("profile", REQUESTED) if state["armed"] else None, activated=state["activated"],
                                network=state["network"], decision=decision, evaluatedAtContinuous=evaluated))
    return f"{T0 + at:.3f} pid={pid} refs={refs} {json.dumps(status)}"


def mark(at, name, detail=""):
    return f"mark {name} {T0 + at:.3f}" + (f" {detail}" if detail else "")


def run(segments, step=0.25):
    """segments: (start, end, kwargs) -> sample lines every `step` seconds."""
    lines = []
    for start, end, state in segments:
        at = start
        while at < end:
            lines.append(line(at, **state))
            at += step
    return lines


def result(row, lines):
    checks = S.evaluate(row, "\n".join(lines) + "\n")
    return {item["name"]: item for item in checks}


def failing(row, lines):
    return sorted(name for name, item in result(row, lines).items() if not item["met"])


STOPPED = dict(phase="idle", protection="blocked", armed=False, activated=False, decision=None)


def manual_stop_record(**override):
    state = {**STOPPED, **override}
    return ["meta loss-seconds=20", "meta sleep-seconds=5", mark(3, "stop-issued"), mark(6, "stopped"), mark(16, "link-down"),
            mark(36, "link-up"), mark(51, "sleep"), mark(56, "wake"), mark(92, "end")] + run([(0, 6, {}), (6, 95, state)])


class Parsing(unittest.TestCase):
    def test_unknown_lines_are_dropped_and_a_garbled_status_reads_as_unavailable(self):
        record = S.parse("hello\nmeta loss-seconds=20\nmark x 1800000000.500\n1800000001.000 pid=5 refs=1 {nonsense}\n"
                         "1800000001.250 pid=5 refs=1 {\"phase\":\"active\",\"protection\":\"protected\"}\n")
        self.assertEqual(record["meta"], {"loss-seconds": "20"})
        self.assertEqual([m["name"] for m in record["marks"]], ["x"])
        self.assertEqual([(s["phase"], s["protection"]) for s in record["samples"]], [("unavailable", "unknown"), ("active", "protected")])

    def test_no_sample_at_all_fails_and_says_it_cannot_be_made(self):
        checks = S.evaluate("OD-DUP-EVENTS", "mark burst-start-coalesced 1800000000.000\n")
        self.assertEqual([item["met"] for item in checks], [False])
        self.assertIn("cannot be made", checks[0]["detail"])

    def test_render_has_one_line_per_check_in_the_documented_shape(self):
        lines = S.render([S.check("a", True), S.check("b", False, "why")])
        self.assertEqual(lines, ["a: ok", "b: FAIL why"])


class ManualStop(unittest.TestCase):
    def test_a_quiet_idle_tunnel_through_the_cycle_and_wake_passes(self):
        self.assertEqual(failing("OD-MANUAL-STOP-CYCLE", manual_stop_record()), [])

    def test_a_restart_after_the_wake_is_a_surprise_restart(self):
        lines = manual_stop_record() + run([(60, 63, dict(phase="configuring", protection="blocked", armed=True, activated=True))])
        self.assertIn("noRestartAfterStop", failing("OD-MANUAL-STOP-CYCLE", lines))
        self.assertIn("disarmedByManualStop", failing("OD-MANUAL-STOP-CYCLE", lines))

    def test_a_stop_that_leaves_the_profile_armed_fails(self):
        self.assertIn("disarmedByManualStop", failing("OD-MANUAL-STOP-CYCLE", manual_stop_record(armed=True)))

    def test_a_hole_in_the_samples_means_the_absence_proves_nothing(self):
        stamps = {f"{T0 + x / 4:.3f}" for x in range(200, 260)}
        lines = [item for item in manual_stop_record() if not ("pid=" in item and item.split(" ")[0] in stamps)]
        self.assertIn("coverage", failing("OD-MANUAL-STOP-CYCLE", lines))

    def test_a_missing_mark_is_reported_not_guessed(self):
        lines = [item for item in manual_stop_record() if " wake " not in item]
        self.assertEqual(list(result("OD-MANUAL-STOP-CYCLE", lines)), ["recordComplete"])


def link_pairs(phase, count, start, gap):
    """The marks of `count` en0 down/up pairs from `start`, `gap` seconds between each change."""
    return [mark(start + (2 * index + up) * gap, f"link-{'up' if up else 'down'}-{phase}-{index + 1}") for index in range(count) for up in (0, 1)]


def dup_record(unprotected=False, restarts=0, extra_pid=None, settle_late=False, refs=1, evaluations=2):
    """A whole run. The arguments spoil the coalesced burst; the spaced one after it is quiet."""
    lines = [f"meta profile-id={REQUESTED}", "meta coalesced-count=8", mark(5, "burst-start-coalesced"), *link_pairs("coalesced", 8, 5.05, 0.05), mark(6, "burst-end-coalesced"),
             mark(40 if settle_late else 9, "settled-coalesced")]
    burst = dict(phase="reasserting", protection="unprotected" if unprotected else "blocked", refs=refs)
    lines += run([(0, 5, dict(refs=refs))])
    # The evaluation stamp the daemon publishes changes once per evaluation; `evaluations` distinct values across the burst.
    for index in range(8):
        lines.append(line(5 + index * 0.25, evaluated=1.0 + index % evaluations, **burst))
    at = 7.0
    for _ in range(restarts):
        lines += [line(at, phase="configuring", protection="blocked", refs=refs), line(at + 0.25, phase="reasserting", protection="blocked", refs=refs)]
        at += 0.5
    if settle_late:
        lines += run([(at, 41, dict(phase="reasserting", protection="blocked", refs=refs))])
    else:
        lines += run([(at, 12, dict(refs=refs))])
    if extra_pid:
        lines.append(line(6.1, pid=extra_pid, refs=refs))
    spaced = 46 if settle_late else 14
    lines += ["meta spaced-count=4", mark(spaced, "burst-start-spaced"), *link_pairs("spaced", 4, spaced, 0.9), mark(spaced + 7.2, "burst-end-spaced"),
              mark(spaced + 9, "settled-spaced"), mark(spaced + 14, "end")]
    lines += run([(spaced - 5 if settle_late else 12, spaced, dict(refs=refs)), (spaced, spaced + 8, dict(phase="reasserting", protection="blocked", refs=refs)),
                  (spaced + 8, spaced + 15, dict(refs=refs))])
    return lines


class DuplicateEvents(unittest.TestCase):
    def test_a_coalesced_burst_that_settles_quietly_passes(self):
        self.assertEqual(failing("OD-DUP-EVENTS", dup_record()), [])

    def test_an_unprotected_sample_during_the_burst_fails(self):
        self.assertIn("coalesced:neverUnprotected", failing("OD-DUP-EVENTS", dup_record(unprotected=True)))

    def test_a_restart_per_event_exceeds_the_bound(self):
        self.assertIn("coalesced:boundedRestarts", failing("OD-DUP-EVENTS", dup_record(restarts=3)))

    def test_a_second_daemon_pid_means_the_daemon_died(self):
        self.assertIn("coalesced:daemonSurvived", failing("OD-DUP-EVENTS", dup_record(extra_pid=200)))

    def test_a_late_recovery_fails_the_bound(self):
        self.assertIn("coalesced:recoveredAfterLastLink", failing("OD-DUP-EVENTS", dup_record(settle_late=True)))

    def test_a_second_pf_reference_fails(self):
        self.assertIn("coalesced:onePfReference", failing("OD-DUP-EVENTS", dup_record(refs=2)))

    def test_too_many_evaluations_for_a_coalesced_burst_fail(self):
        self.assertIn("coalesced:evaluationsBounded", failing("OD-DUP-EVENTS", dup_record(evaluations=5)))


def slow_stop_record(overlap=True, up_rc=0, settle=True):
    """A whole run: three attempts that all go the way the arguments say."""
    lines, segments, begin = [], [(0, 5, {})], 5
    for attempt, gap in ((1, 0), (2, 100), (3, 300)):
        start, settled = begin + 0.02 + gap / 1000, begin + (7 if settle else 95)
        lines += [f"meta gap-{attempt}={gap}", mark(begin, f"stop-issued-{attempt}"), mark(start, f"start-issued-{attempt}", f"gap={gap}"),
                  mark(begin + 0.5, f"up-returned-{attempt}", f"rc={up_rc} start requested"),
                  mark(begin + 1 if overlap else start - 0.01, f"down-returned-{attempt}", "rc=0"),
                  mark(settled, f"settled-{attempt}" if settle else f"unsettled-{attempt}")]
        segments += [(begin, begin + 2, dict(phase="stopping", protection="blocked")), (begin + 2, begin + 7, dict(phase="configuring", protection="blocked")),
                     (begin + 7, settled + 5, {} if settle else dict(phase="failed", protection="blocked"))]
        begin = settled + 5
    lines.append(mark(begin, "end"))
    segments.append((begin, begin + 1, {} if settle else dict(phase="failed", protection="blocked")))
    return lines + run(segments)


class RequestedProfile(unittest.TestCase):
    """Another profile that is armed and activated proves nothing about the one the record names."""
    ROWS = {"OD-DUP-EVENTS": (lambda: dup_record(), ["coalesced:recoveredAfterLastLink", "spaced:recoveredAfterLastLink"]),
            "OD-OFFLINE-BOOT": (lambda: offline_record(), ["armedStateSurvivedReboot", "reconnectedWhenNetworkReturns"])}

    def test_another_armed_profile_does_not_pass_for_the_requested_one(self):
        for row, (record, names) in self.ROWS.items():
            with self.subTest(row=row):
                self.assertEqual(failing(row, [line.replace(f'"{REQUESTED}"', f'"{OTHER}"') for line in record()]), names)

    def test_the_case_of_the_identifier_does_not_matter(self):
        for row, (record, _) in self.ROWS.items():
            with self.subTest(row=row):
                self.assertEqual(failing(row, [line.replace(f'"{REQUESTED}"', f'"{REQUESTED.lower()}"') for line in record()]), [])

    def test_a_record_that_does_not_name_its_profile_cannot_be_judged(self):
        for row, (record, _) in self.ROWS.items():
            with self.subTest(row=row):
                outcome = result(row, [line for line in record() if "profile-id" not in line])
                self.assertEqual(list(outcome), ["recordComplete"])
                self.assertIn("does not name the profile", outcome["recordComplete"]["detail"])


class SlowStop(unittest.TestCase):
    def test_a_start_during_the_stop_that_wins_passes(self):
        self.assertEqual(failing("OD-SLOW-STOP-START", slow_stop_record()), [])

    def test_no_overlap_is_not_a_pass(self):
        outcome = result("OD-SLOW-STOP-START", slow_stop_record(overlap=False))
        self.assertFalse(outcome["overlapObserved"]["met"])
        self.assertIn("no overlap was measured", outcome["overlapObserved"]["detail"])

    def test_a_refused_start_fails(self):
        self.assertIn("attempt1:startAccepted", failing("OD-SLOW-STOP-START", slow_stop_record(up_rc=4)))

    def test_a_start_that_never_settles_fails(self):
        self.assertIn("attempt1:startWins", failing("OD-SLOW-STOP-START", slow_stop_record(settle=False)))


def offline_record(unprotected=False, armed=True, connect=False, back=True, online=True):
    offline = dict(phase="reasserting", protection="unprotected" if unprotected else "blocked", armed=armed, activated=True, network="none",
                   decision="connect" if connect else "hold")
    lines = [f"meta profile-id={REQUESTED}", mark(0, "agent-up"), mark(40, "network-restored")]
    lines += [mark(60, "settled")] if back else []
    segments = [(0, 40, offline), (40, 60, dict(phase="configuring", protection="blocked")), (60, 90, {} if back else offline)]
    return lines + run(segments)


class OfflineBoot(unittest.TestCase):
    def test_offline_hold_then_reconnect_passes(self):
        self.assertEqual(failing("OD-OFFLINE-BOOT", offline_record()), [])

    def test_unprotected_while_offline_fails(self):
        self.assertIn("offlineNeverUnprotected", failing("OD-OFFLINE-BOOT", offline_record(unprotected=True)))

    def test_a_forgotten_armed_state_fails(self):
        self.assertIn("armedStateSurvivedReboot", failing("OD-OFFLINE-BOOT", offline_record(armed=False)))

    def test_a_connect_decision_without_a_network_fails(self):
        self.assertIn("noConnectDecisionOffline", failing("OD-OFFLINE-BOOT", offline_record(connect=True)))

    def test_no_reconnection_after_the_network_returns_fails(self):
        self.assertIn("reconnectedWhenNetworkReturns", failing("OD-OFFLINE-BOOT", offline_record(back=False)))

    def test_a_guest_that_was_online_is_not_an_offline_boot(self):
        lines = offline_record()
        lines = [item.replace('"network": "none"', '"network": "ethernet"') for item in lines]
        self.assertIn("bootedOffline", failing("OD-OFFLINE-BOOT", lines))


def signin_record(closed_at=36, unprotected=False, passes="port80=0 port443=0", recovered_at=90):
    lines = ["meta loss-seconds=20", "meta window-seconds=120", mark(0, "open-pressed"), mark(3, "window-opened"), mark(8, "link-down"),
             mark(28, "link-up"), mark(33, "end-pressed"), mark(closed_at, "window-closed"), mark(closed_at + 1, "passes-after-close", passes),
             mark(60, "relay-restored"), mark(recovered_at, "recovered")]
    segments = [(0, 3, dict(phase="reasserting", protection="blocked")), (3, 8, dict(phase="captiveWindow", protection="captiveWindow")),
                (8, 28, dict(phase="captiveWindow", protection="unprotected" if unprotected else "captiveWindow")),
                (28, 35, dict(phase="captiveWindow", protection="captiveWindow")), (35, 60, dict(phase="reasserting", protection="blocked")),
                (60, recovered_at, dict(phase="reasserting", protection="blocked")), (recovered_at, recovered_at + 6, {})]
    return lines + run(segments)


class SignInLinkLoss(unittest.TestCase):
    def test_loss_inside_the_window_with_a_bounded_close_and_recovery_passes(self):
        self.assertEqual(failing("OD-SIGNIN-LINKLOSS", signin_record()), [])

    def test_unprotected_during_the_window_fails(self):
        self.assertIn("neverUnprotected", failing("OD-SIGNIN-LINKLOSS", signin_record(unprotected=True)))

    def test_a_window_that_closes_long_after_end_fails(self):
        self.assertIn("windowClosedBounded", failing("OD-SIGNIN-LINKLOSS", signin_record(closed_at=60)))

    def test_a_captive_pass_left_after_the_close_fails(self):
        self.assertIn("noCaptivePassAfterClose", failing("OD-SIGNIN-LINKLOSS", signin_record(passes="port80=1 port443=1")))

    def test_a_filter_that_was_not_read_after_the_close_fails(self):
        self.assertIn("noCaptivePassAfterClose", failing("OD-SIGNIN-LINKLOSS", signin_record(passes="port80=unreadable port443=unreadable")))

    def test_recovery_beyond_the_bound_fails(self):
        self.assertIn("recoveredWithoutAClick", failing("OD-SIGNIN-LINKLOSS", signin_record(recovered_at=200)))


def cut_before(lines, name):
    """The record as an interrupted run leaves it just before the mark `name`. The meta lines all stay: a parameter that was
    recorded is no proof that its case ran."""
    at = next(float(item.split(" ")[2]) for item in lines if item.startswith(f"mark {name} "))
    return [item for item in lines if item.startswith("meta ") or float(item.split(" ")[2 if item.startswith("mark ") else 0]) < at]


class WholeRun(unittest.TestCase):
    # Per row: a passing run, and the marks right before which every case so far is complete and in order.
    ROWS = {"OD-DUP-EVENTS": (dup_record, ("burst-start-spaced", "end")),
            "OD-SLOW-STOP-START": (slow_stop_record, ("stop-issued-2", "stop-issued-3", "end"))}

    def test_a_run_that_ended_between_two_cases_or_before_the_end_fails_although_each_case_passes(self):
        for row, (record, cuts) in self.ROWS.items():
            for name in cuts:
                with self.subTest(row=row, cut=name):
                    lines = cut_before(record(), name)
                    cases = S.CHECKS[row](S.parse("\n".join(lines) + "\n"))
                    self.assertTrue(cases and all(item["met"] for item in cases), cases)
                    outcome = result(row, lines)
                    self.assertEqual([key for key, item in outcome.items() if not item["met"]], ["wholeRun"])
                    self.assertIn("no mark ", outcome["wholeRun"]["detail"])
                    self.assertIn("end", outcome["wholeRun"]["detail"])

    def test_a_run_cut_at_any_mark_fails(self):
        for row, (record, _) in self.ROWS.items():
            for item in S.parse("\n".join(record()))["marks"]:
                with self.subTest(row=row, cut=item["name"]):
                    self.assertNotEqual(failing(row, cut_before(record(), item["name"])), [])

    def test_a_burst_or_a_gap_other_than_the_scheduled_one_fails(self):
        short = [item for item in dup_record() if "-coalesced-8 " not in item]
        self.assertEqual(failing("OD-DUP-EVENTS", [item.replace("coalesced-count=8", "coalesced-count=7") for item in short]), ["wholeRun"])
        self.assertEqual(failing("OD-SLOW-STOP-START", [item.replace("meta gap-3=300", "meta gap-3=0") for item in slow_stop_record()]), ["wholeRun"])
        self.assertEqual(failing("OD-SLOW-STOP-START", [item for item in slow_stop_record() if item != "meta gap-2=100"]), ["wholeRun"])

    def test_the_command_passes_a_complete_recovered_record_and_fails_an_interrupted_one(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "record")
            for row, (record, _) in self.ROWS.items():
                for lines, expected in ((record(), 0), (cut_before(record(), "end"), 1)):
                    with self.subTest(row=row, expected=expected):
                        path.write_text("\n".join([f"meta run-id={RUN}"] + lines) + "\n")
                        out = io.StringIO()
                        with contextlib.redirect_stdout(out):
                            self.assertEqual(S.main(["check", row, str(path), RUN]), expected)
                        self.assertIn("wholeRun: FAIL" if expected else "wholeRun: ok", out.getvalue())

    def test_the_plan_is_what_the_guest_runs(self):
        guest = (LAB / "tart/guest/ondemand.sh").read_text(encoding="utf-8")
        bursts = re.findall(r"^    burst ([a-z]+) (\d+) \d+$", guest, re.MULTILINE)
        self.assertEqual({name: int(count) for name, count in bursts}, S.BURST_PAIRS)
        gaps = re.findall(r"^    for gap in ([\d ]+); do$", guest, re.MULTILINE)
        self.assertEqual(len(gaps), 1)
        self.assertEqual({str(index): int(gap) for index, gap in enumerate(gaps[0].split(), 1)}, S.ATTEMPT_GAPS_MS)


class Command(unittest.TestCase):
    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = S.main(list(argv))
        return code, out.getvalue()

    def test_check_prints_lines_and_the_exit_status_follows_the_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            good, bad = Path(directory, "good"), Path(directory, "bad")
            good.write_text("\n".join([f"meta run-id={RUN}"] + manual_stop_record()) + "\n")
            bad.write_text("\n".join([f"meta run-id={RUN}"] + manual_stop_record(armed=True)) + "\n")
            code, text = self.run_main("check", "OD-MANUAL-STOP-CYCLE", str(good), RUN)
            self.assertEqual(code, 0)
            self.assertTrue(all(item.endswith(": ok") for item in text.splitlines()), text)
            code, text = self.run_main("check", "OD-MANUAL-STOP-CYCLE", str(bad), RUN)
            self.assertEqual(code, 1)
            self.assertIn("disarmedByManualStop: FAIL", text)

    def test_a_passing_record_of_another_run_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "record")
            for first in ([], ["meta run-id=fedcba9876543210"]):
                path.write_text("\n".join(first + manual_stop_record()) + "\n")
                code, text = self.run_main("check", "OD-MANUAL-STOP-CYCLE", str(path), RUN)
                self.assertEqual(code, 1)
                self.assertIn("recordOfThisRun: FAIL", text)
                self.assertNotIn(": ok", text)

    def test_a_readable_record_is_parsed_once_and_judged_like_its_text(self):
        records = {"OD-SLOW-STOP-START": (slow_stop_record(), slow_stop_record(up_rc=4)),
                   "OD-DUP-EVENTS": (dup_record(), dup_record(refs=2)),
                   "OD-OFFLINE-BOOT": (offline_record(), offline_record(armed=False)),
                   "OD-SIGNIN-LINKLOSS": (signin_record(), signin_record(closed_at=60)),
                   "OD-MANUAL-STOP-CYCLE": (manual_stop_record(), manual_stop_record(armed=True))}
        self.assertEqual(set(records), set(S.CHECKS))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "record")
            for row, versions in records.items():
                for expected, lines in enumerate(versions):
                    with self.subTest(row=row, exit=expected):
                        text = "\n".join([f"meta run-id={RUN}"] + lines) + "\n"
                        path.write_text(text)
                        with mock.patch.object(S, "parse", wraps=S.parse) as parse:
                            code, printed = self.run_main("check", row, str(path), RUN)
                        self.assertEqual(parse.call_count, 1)
                        self.assertEqual(code, expected)
                        self.assertEqual(printed.splitlines(), S.render(S.evaluate(row, text)))

    def test_a_record_of_another_run_is_rejected_before_any_check(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "record")
            path.write_text("\n".join(["meta run-id=fedcba9876543210"] + manual_stop_record()) + "\n")
            judge = mock.Mock(return_value=[])
            with mock.patch.object(S, "parse", wraps=S.parse) as parse, mock.patch.dict(S.CHECKS, {"OD-MANUAL-STOP-CYCLE": judge}):
                code, _ = self.run_main("check", "OD-MANUAL-STOP-CYCLE", str(path), RUN)
            self.assertEqual((code, parse.call_count), (1, 1))
            judge.assert_not_called()

    def test_an_unreadable_record_fails_instead_of_passing_by_default(self):
        code, text = self.run_main("check", "OD-DUP-EVENTS", "/nonexistent/record", RUN)
        self.assertEqual(code, 1)
        self.assertIn("FAIL cannot be made", text)

    def test_unknown_rows_and_arguments_are_a_usage_error(self):
        self.assertEqual(self.run_main("check", "NOPE", "x", RUN)[0], 2)
        self.assertEqual(self.run_main("check", "OD-DUP-EVENTS", "x")[0], 2, "the run identifier is required")
        self.assertEqual(self.run_main("plan")[0], 2)


class Catalogue(unittest.TestCase):
    rows = json.loads((LAB / "rows.json").read_text())["rows"]

    def test_every_catalogue_row_says_what_it_needs_and_how_to_run_it(self):
        self.assertEqual(P.missing_entries(), [])
        self.assertEqual(set(P.NEEDS) - set(self.rows), set(), "a needs entry for a row that is not in rows.json")

    def test_the_on_demand_rows_are_driver_rows_with_a_command_and_match_the_checks(self):
        for row in S.ROWS:
            self.assertEqual(self.rows[row]["driver"], "ondemand", row)
            self.assertEqual(self.rows[row]["command"], f"just lab ondemand run {row} --out DIR" + (" [--window 120]" if row == "OD-SIGNIN-LINKLOSS" else ""))
        self.assertEqual(set(S.ROWS), set(S.CHECKS))

    def test_the_pending_list_has_every_gap_every_owner_row_and_the_hardware_rows_once(self):
        found = [row for row, _, _ in P.pending()]
        self.assertEqual(len(found), len(set(found)))
        for row, item in self.rows.items():
            if item.get("gap"):
                self.assertIn(row, found)
        for row in ("M5.3-09", "LOGIN-SILENT", "BOOT-SECRETS", "OD-SIGNIN-EXTEND", "OD-WIFI-ROAM", "OD-WIFI-LOCATION-ABSENT", "OD-REAL-SLEEP-WAKE", "OD-AIRDROP-COEXIST"):
            self.assertIn(row, found)
        self.assertFalse(set(found) & set(S.ROWS), "a runnable on-demand row must not be listed as pending")

    def test_the_sign_in_extension_row_blames_the_lab_and_stays_pending(self):
        item = self.rows["OD-SIGNIN-EXTEND"]
        self.assertEqual(item["command"], P.command("OD-SIGNIN-EXTEND"))
        self.assertIn("lab driver", P.NEEDS["OD-SIGNIN-EXTEND"][0])
        for control in ("More Time", "`wgex signin extend`"):
            self.assertIn(control, item["gap"])
        for row in ("OD-SIGNIN-EXTEND", "OD-SIGNIN-LINKLOSS"):
            text = json.dumps(self.rows[row])
            for stale in ("product surface", "no captive verb", "cannot be requested from the app or the CLI"):
                self.assertNotIn(stale, text, row)
        # The whole reason, not one cut at the list's length limit: its end says what only a unit test covers.
        self.assertEqual([found[1:] for found in P.pending() if found[0] == "OD-SIGNIN-EXTEND"], [("gap", item["gap"])])

    def test_the_table_marks_gap_rows_and_the_macos_27_row_as_not_runnable(self):
        table = {line.split(" | ")[0]: line.split(" | ")[1] for line in P.table()[1:]}
        for row in ("M5.1-02", "M5.4-06", "AUTH-REAL", "OD-SIGNIN-EXTEND"):
            self.assertEqual(table[row], "no", row)
        for row in ("EN0-LOSS", "ONDEMAND-ETH", "POWER-WAKE", "M5.3-10", "M5.3-09", "LOGIN-SILENT"):
            self.assertEqual(table[row], "yes", row)

    def test_the_uninstall_row_is_runnable_and_names_the_console_driver(self):
        # Without WGEX_LAB_VNC_FILE there is no console driver, and both uninstall variants require an approval that it typed.
        lines = [line.split(" | ") for line in P.table()[1:] if line.startswith("UNINSTALL | ")]
        self.assertEqual(len(lines), 1)
        _, runs, needs, command = lines[0]
        self.assertEqual((runs, P.NEEDS["UNINSTALL"][1], command), ("yes", "fixture", "just lab verdict UNINSTALL"))
        self.assertIn("console driver", needs)
        self.assertIn("WGEX_LAB_VNC_FILE", needs)
        self.assertNotIn("common setup", needs)


if __name__ == "__main__":
    unittest.main()
