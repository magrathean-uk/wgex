# SPDX-License-Identifier: MIT
"""Rehearsal acceptance: producer, reader and the acceptance wrapper agree, offline (no guest, no git, no network).

The producer's main() runs with a fake session and a scripted rehearsal; the reader's pure checks judge what it wrote.
Every value is synthetic."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
SOURCE = "a" * 40


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


LIVE = load("accept_live", ROOT / "Tools/lab/cutover-live.py")
READER = load("accept_reader", ROOT / "Tools/lab/check-verdicts.py")
ACCEPT = load("accept_wrapper", ROOT / "Tools/lab/cutover-accept.py")


class FakeSession:
    def __init__(self, output):
        self.output, self.ledger, self.clock, self.installation = output, [], {}, {"installCompleted": True}
        hashes = dict(app="1" * 40, daemon="2" * 40, cli="3" * 40)
        self.provenance = dict(guestOS=dict(productVersion="26.1", buildVersion="25B12"), sourceCommit=SOURCE,
                               buildConfiguration="Lab", buildInputs={}, artefacts=hashes, installed=dict(hashes))

    def measure_provenance(self):
        pass

    def collect(self):
        pass

    def cleanup(self):
        return []


def scripted(outcome):
    class Rehearsal:
        def __init__(self, session, guest):
            self.session, self.guest, self.profile, self.gaps, self.unrelated = session, guest, None, [], []
            self.checks = {key: dict(met=outcome in ("pass", "gap"), summary="synthetic") for key in READER.REHEARSAL_CHECKS}

        def run(self):
            if outcome == "interrupt":
                raise KeyboardInterrupt
            if outcome == "stop":
                raise LIVE.StepFailure("synthetic step failure")
            if outcome == "gap":
                self.gaps.append("synthetic gap")

        def recover(self):
            pass
    return Rehearsal


class ProducerReaderAgreementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=os.environ.get("TMPDIR")))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.reports, self.build = self.tmp / "reports", self.tmp / "build"
        (self.build / "out").mkdir(parents=True)
        self.destination = self.reports / "cutover-rehearsal"

    def produce(self, outcome, tree_clean=True, guest_prefix="macos26-wgex"):
        runner = dict(commit=SOURCE, treeClean=tree_clean, hostOS="darwin")
        fake_live = mock.Mock(Session=lambda row, extra: FakeSession(self.build / "out"))
        stdout, stderr = io.StringIO(), io.StringIO()
        patches = [mock.patch.dict(os.environ, WGEX_LAB_VM=guest_prefix), mock.patch.object(LIVE, "Rehearsal", scripted(outcome)),
                   mock.patch.object(LIVE, "load_module", return_value=fake_live), mock.patch.object(LIVE, "runner_record", return_value=runner),
                   mock.patch.object(LIVE.PROVENANCE, "provenance_errors", return_value=[]),
                   mock.patch.object(LIVE.HARNESS, "host_load", return_value=0.0), mock.patch.object(LIVE.HARNESS, "load_record", return_value={}),
                   mock.patch.object(LIVE.STATE, "build_root", return_value=self.build)]
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            stack.enter_context(contextlib.redirect_stdout(stdout))
            stack.enter_context(contextlib.redirect_stderr(stderr))
            try:
                code = LIVE.main(["--report-root", str(self.reports)])
            except KeyboardInterrupt:
                code = "interrupted"
        run_ids = [line.split()[-1] for line in stdout.getvalue().splitlines() if line.startswith("cutover-rehearsal: run ")]
        return code, run_ids[0]

    def read(self, name):
        return json.loads((self.destination / name).read_text())

    def reader(self, run_id=None):
        """What check-verdicts decides about this destination, minus the git-bound provenance (covered in test_provenance)."""
        record, attempt = self.read("verdict.json"), self.read("attempt.json") if (self.destination / "attempt.json").exists() else None
        return (READER.rehearsal_errors(record, READER.input_hashes(ROOT)) + READER.attempt_errors(record, attempt, run_id))

    def test_a_fresh_success_is_accepted_by_both_and_bound_to_its_attempt(self):
        code, run_id = self.produce("pass")
        self.assertEqual(code, 0)
        record, attempt = self.read("verdict.json"), self.read("attempt.json")
        self.assertEqual((record["runID"], attempt["runID"], attempt["state"]), (run_id, run_id, "accepted"))
        self.assertEqual((record["evidenceKind"], record["dryRun"], record["rehearsalCompleted"], record["gaps"]), ("live-rehearsal", False, True, []))
        self.assertEqual(record["runner"], dict(commit=SOURCE, treeClean=True, hostOS="darwin"))
        self.assertEqual(self.reader(run_id), [])

    def test_a_dirty_runner_is_not_accepted_by_the_producer_and_the_reader_agrees(self):
        code, run_id = self.produce("pass", tree_clean=False)
        self.assertEqual(code, 1)
        self.assertFalse(self.read("verdict.json")["liveAcceptance"])
        self.assertEqual(self.read("attempt.json")["state"], "rejected")
        self.assertTrue(any("runner" in error for error in self.reader(run_id)))

    def test_a_gap_is_not_accepted_even_with_every_check_true(self):
        code, run_id = self.produce("gap")
        self.assertEqual(code, 1)
        record = self.read("verdict.json")
        self.assertTrue(record["rehearsalCompleted"])
        self.assertEqual([(record[key], record["checks"][key]["met"]) for key in READER.REHEARSAL_CHECKS], [(True, True)] * 14)
        self.assertEqual((record["gaps"], record["contractErrors"]), (["synthetic gap"], ["gaps must be an empty list"]))
        self.assertEqual((record["liveAcceptance"], self.read("attempt.json")["state"]), (False, "rejected"))
        self.assertIn("gaps must be an empty list", self.reader(run_id))

    def test_an_interrupted_run_after_a_success_is_rejected_and_the_success_is_kept(self):
        _, first = self.produce("pass")
        success = (self.destination / "verdict.json").read_bytes()
        code, second = self.produce("interrupt")
        self.assertEqual(code, "interrupted")
        self.assertNotEqual(first, second)
        self.assertEqual(self.read("attempt.json"), dict(self.read("attempt.json"), runID=second, state="started"))
        errors = self.reader()
        self.assertIn("latest attempt is started, not accepted", errors)
        self.assertIn("verdict runID differs from the latest attempt", errors)
        self.assertEqual((self.destination / "verdict.json").read_bytes(), success, "an interrupted run replaces nothing")

    def test_a_failed_producer_after_a_success_is_rejected_and_both_outcomes_stay(self):
        _, first = self.produce("pass")
        code, second = self.produce("stop")
        self.assertEqual(code, 1)
        self.assertEqual(self.read("attempt.json")["state"], "rejected")
        errors = self.reader(second)
        self.assertIn("verdict runID differs from the latest attempt", errors)
        self.assertEqual(self.read("verdict.json")["runID"], first)
        failures = list((self.build / "lab-verdict-failures/cutover-rehearsal").glob("verdict*.json"))
        self.assertTrue(failures, "the failed run is kept in the build root")
        self.assertFalse(json.loads(failures[0].read_text())["liveAcceptance"])

    def test_a_completed_but_rejected_run_keeps_the_earlier_success_as_history(self):
        _, first = self.produce("pass")
        code, second = self.produce("gap")
        self.assertEqual(code, 1)
        superseded = self.read("verdict-superseded-1.json")
        self.assertEqual((superseded["runID"], superseded["liveAcceptance"]), (first, True))
        self.assertEqual(self.read("verdict.json")["runID"], second)
        self.assertTrue(self.reader(second))

    def test_an_old_report_without_run_id_or_attempt_is_historical_not_current(self):
        record = dict(READER and json.loads("{}"), row="cutover-rehearsal", liveAcceptance=True, dryRun=False)
        errors = READER.rehearsal_errors(record, READER.input_hashes(ROOT))
        self.assertIn("runID missing or invalid", errors)
        self.assertEqual(READER.attempt_errors(record, None), ["attempt.json missing or invalid"])

    def test_an_unwritable_attempt_marker_stops_before_any_guest_work(self):
        blocker = self.tmp / "blocked"
        blocker.write_text("file")
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, WGEX_LAB_VM="macos26-wgex"), mock.patch.object(LIVE, "load_module") as loaded, \
                contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
            code = LIVE.main(["--report-root", str(blocker)])
        self.assertEqual(code, 2)
        loaded.assert_not_called()
        self.assertIn("attempt marker", stderr.getvalue())


class AcceptanceWrapperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=os.environ.get("TMPDIR")))
        self.addCleanup(shutil.rmtree, self.tmp)

    def wrapper(self, producer, reader):
        calls = []

        def run(argv):
            calls.append(argv)
            code, output = producer if argv[0] == "bash" else reader
            return code, output
        with contextlib.redirect_stdout(io.StringIO()):
            code = ACCEPT.accept(self.tmp, "macos26-wgex", "26", run=run)
        return code, calls, sorted((self.tmp / "cutover-rehearsal").glob("acceptance-*.json"))

    def test_both_exits_are_recorded_separately_and_the_reader_gets_the_run_id(self):
        run_id = "20261220T101500Z-0a1b2c3d"
        code, calls, files = self.wrapper((0, f"cutover-rehearsal: run {run_id}\ncutover-rehearsal: PASS\n"), (0, "PASS: cutover-rehearsal\n"))
        self.assertEqual(code, 0)
        self.assertEqual(calls[1][-2:], ["--run-id", run_id])
        record = json.loads(files[0].read_text())
        self.assertEqual((files[0].name, record["producerExit"], record["readerExit"], record["accepted"]),
                         (f"acceptance-{run_id}.json", 0, 0, True))

    def test_an_interrupted_producer_is_still_judged_and_never_accepted(self):
        run_id = "20261220T101500Z-0a1b2c3d"
        code, calls, files = self.wrapper((-9, f"cutover-rehearsal: run {run_id}\n"),
                                          (1, "cutover-rehearsal: latest attempt is started, not accepted\n"))
        self.assertEqual(code, 1)
        record = json.loads(files[0].read_text())
        self.assertEqual((record["producerExit"], record["readerExit"], record["accepted"]), (-9, 1, False))
        self.assertEqual(record["readerReasons"], ["cutover-rehearsal: latest attempt is started, not accepted"])

    def test_a_passing_reader_cannot_accept_a_failed_producer_or_a_missing_run_id(self):
        run_id = "20261220T101500Z-0a1b2c3d"
        self.assertEqual(self.wrapper((1, f"cutover-rehearsal: run {run_id}\n"), (0, "PASS\n"))[0], 1)
        code, calls, files = self.wrapper((0, "no run line\n"), (0, "PASS\n"))
        self.assertEqual(code, 1)
        self.assertNotIn("--run-id", calls[-1])
        self.assertIn("unknown-", files[-1].name)

    def killed_producer(self, **write_attempt):
        """The wrapper around the real producer with a block-buffered stdout, as on a pipe. The producer dies at its first
        input read, and only what had left its buffer by its end reaches the wrapper."""
        pipe = io.BytesIO()
        stdout = io.TextIOWrapper(io.BufferedWriter(pipe), encoding="utf-8")
        at_first_read, calls = [], []

        def first_read(*_):
            at_first_read.append(pipe.getvalue().decode())
            raise KeyboardInterrupt

        def run(argv):
            calls.append(argv)
            if argv[0] != "bash":
                return 1, "cutover-rehearsal: latest attempt is started, not accepted\n"
            with mock.patch.dict(os.environ, WGEX_LAB_VM="macos26-wgex"), mock.patch.object(LIVE.RUN, "read", first_read), \
                    mock.patch.object(LIVE, "write_attempt", **write_attempt), mock.patch.object(LIVE, "load_module") as loaded, \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                try:
                    code = LIVE.main(["--report-root", str(self.tmp)])
                except KeyboardInterrupt:
                    code = -9
            loaded.assert_not_called()
            return code, pipe.getvalue().decode()
        with contextlib.redirect_stdout(io.StringIO()):
            code = ACCEPT.accept(self.tmp, "macos26-wgex", "26", run=run)
        files = list((self.tmp / "cutover-rehearsal").glob("acceptance-*.json"))
        self.assertEqual(len(files), 1)
        return code, at_first_read, calls, files[0]

    def test_the_run_id_leaves_the_producer_before_its_first_input_read(self):
        code, at_first_read, calls, file = self.killed_producer(wraps=LIVE.write_attempt)
        attempt = json.loads((self.tmp / "cutover-rehearsal/attempt.json").read_text())
        run_id = attempt["runID"]
        self.assertEqual(attempt["state"], "started")
        self.assertEqual(at_first_read, [f"cutover-rehearsal: run {run_id}\n"])
        self.assertEqual(calls[1][-2:], ["--run-id", run_id])
        record = json.loads(file.read_text())
        self.assertEqual((file.name, record["runID"]), (f"acceptance-{run_id}.json", run_id))
        self.assertEqual((code, record["producerExit"], record["readerExit"], record["accepted"]), (1, -9, 1, False))

    def test_a_producer_that_fails_before_its_announcement_keeps_the_unknown_id(self):
        code, at_first_read, calls, file = self.killed_producer(side_effect=OSError)
        self.assertEqual(at_first_read, [])
        self.assertNotIn("--run-id", calls[1])
        self.assertTrue(file.name.startswith("acceptance-unknown-"))
        record = json.loads(file.read_text())
        self.assertEqual((code, record["runID"], record["producerExit"], record["readerExit"], record["accepted"]), (1, None, 2, 1, False))

    def test_wrapper_refuses_a_bad_guest_name(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            ACCEPT.main(["--report-root", str(self.tmp), "--guest-os", "26", "prod-vm"])


if __name__ == "__main__":
    unittest.main()
