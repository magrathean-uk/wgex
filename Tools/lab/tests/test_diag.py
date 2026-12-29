# SPDX-License-Identifier: MIT
"""The judge of `just lab diag` (issue 14): each rule against recorded sample output, passing and failing. No guest is used;
the record is the text the host driver writes from guest output, and archives are built here with the product's layout."""
from datetime import datetime, timezone
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import warnings
import zipfile

spec = importlib.util.spec_from_file_location("diag", Path(__file__).resolve().parents[1] / "diag.py")
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)

START = 1_800_000_000.0  # case start; the export happens 100 s later
FAILED = "Tunnel status changed: failed, reason timed out, traffic blocked by policy, protection blocked"


def stamp(seconds):
    ms = int(round(seconds * 1000))
    return datetime.fromtimestamp(ms // 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (ms % 1000)


def line(at, message=FAILED):
    return {"time": stamp(at), "date": int(round(at * 1000)), "category": "daemon", "message": message}


def archive(lines=None, partial=False, notes=(), omitted=0, sections=None, started=None, tamper=False, unlisted=False):
    lines = [line(START + 10), line(START + 20)] if lines is None else lines
    files = {"logs/process-0.json": json.dumps(lines).encode()}
    files.update({f"sections/0-{k}-0.txt": v for k, v in (sections or {"pf": b"anchor wgex all\n", "dns": b"resolver #1\n"}).items()})
    entries = [{"name": n, "sha256": hashlib.sha256(d).hexdigest()} for n, d in sorted(files.items())]
    manifest = {"version": 1, "partial": partial, "notes": list(notes), "omittedLogLines": omitted, "entries": entries}
    if started is not None:
        manifest["collectorStartedAt"] = stamp(started)
    if tamper:
        files["sections/0-dns-0.txt"] = b"changed after hashing"
    if unlisted:
        files["sections/0-extra-0.txt"] = b"not in the manifest"
    files["manifest.json"] = json.dumps(manifest).encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return out.getvalue()


def omission(count):
    """The manifest note of DiagnosticsBundleBuilder for this many log lines left out."""
    return f"logs: {count} oldest log lines were left out to stay within the size limit"


def record(**extra):
    base = {"case-start-epoch": START, "export-epoch": START + 100, "connect-result": "failed", "archive-panel": "saved",
            "archive-ui": "saved", "archive-target": "present", "archive-temp-files": 0, "archive-old-export": "intact",
            "scan-files": 3, "scan-keys": 2, "scan-hits": 0}
    base.update(extra)
    return D.parse_record("\n".join(f"{k}: {v}" for k, v in base.items() if v is not None))


def run(case, rec, blob=None):
    return {name: (ok, detail) for name, ok, detail in D.judge(case, rec, blob).items}


class CompleteArchive(unittest.TestCase):
    def test_a_clean_archive_after_a_failed_connect_passes_every_check(self):
        result = run("complete", record(), archive())
        self.assertTrue(all(ok for ok, _ in result.values()), {k: v for k, v in result.items() if not v[0]})
        self.assertIn("failed-connect-recorded", result)

    def test_a_partial_manifest_is_not_a_complete_outcome(self):
        result = run("complete", record(), archive(partial=True, notes=["logs: 3 oldest log lines were left out"], omitted=3))
        self.assertFalse(result["outcome-complete"][0])

    def test_a_complete_archive_that_declares_omitted_lines_fails(self):
        result = run("complete", record(), archive(omitted=3))
        self.assertEqual({k for k, v in result.items() if not v[0]}, {"outcome-complete", "omission-note-agrees"})

    def test_an_omission_count_that_is_not_a_non_negative_integer_fails(self):
        for count in (-1, True, False, 0.0, "0", None):
            with self.subTest(count=count):
                self.assertFalse(run("complete", record(), archive(omitted=count))["manifest-shape"][0])

    def test_an_entry_changed_after_hashing_or_not_listed_fails(self):
        self.assertTrue(run("complete", record(), archive())["manifest-hashes"][0])
        self.assertFalse(run("complete", record(), archive(tamper=True))["manifest-hashes"][0])
        ok, detail = run("complete", record(), archive(unlisted=True))["manifest-hashes"]
        self.assertFalse(ok)
        self.assertIn("mismatch: []; not listed: ['sections/0-extra-0.txt']", detail)

    def test_timestamps_going_backwards_or_a_wrong_time_text_fail(self):
        back = archive([line(START + 20), line(START + 10)])
        self.assertFalse(run("complete", record(), back)["log-order"][0])
        skewed = line(START + 10)
        skewed["time"] = stamp(START + 12)
        self.assertFalse(run("complete", record(), archive([skewed]))["log-time-matches"][0])

    def test_no_failed_connection_line_in_the_archive_fails(self):
        quiet = archive([line(START + 10, "Tunnel status changed: idle, protection protected")])
        self.assertFalse(run("complete", record(), quiet)["failed-connect-recorded"][0])

    def test_a_line_newer_than_the_export_fails(self):
        self.assertFalse(run("complete", record(), archive([line(START + 500)]))["log-not-from-the-future"][0])

    def test_a_connect_that_never_failed_is_reported(self):
        self.assertFalse(run("complete", record(**{"connect-result": "timeout phase=active"}), archive())["connect-failed"][0])


class ZipMembers(unittest.TestCase):
    """zip_files reads each entry once and checks the CRC of each, also when a name is used twice."""

    def zipped(self, *members, compression=zipfile.ZIP_STORED):
        out = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)  # zipfile warns about the name that is used twice
            with zipfile.ZipFile(out, "w", compression) as z:
                for name, data in members:
                    z.writestr(name, data)
        return out.getvalue()

    def test_every_entry_is_opened_once(self):
        blob = self.zipped(("a.txt", b"first"), ("b.txt", b"other" * 200), ("a.txt", b"second"), compression=zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            entries = [info.header_offset for info in z.infolist()]
        opened, real = [], zipfile.ZipFile.open

        def counting(self, name, *args, **kwargs):
            opened.append((name if isinstance(name, zipfile.ZipInfo) else self.getinfo(name)).header_offset)
            return real(self, name, *args, **kwargs)

        with mock.patch.object(zipfile.ZipFile, "open", counting):
            files = D.zip_files(blob)
        self.assertEqual(opened, entries)
        self.assertEqual(files, {"a.txt": b"second", "b.txt": b"other" * 200})

    def test_a_member_that_fails_its_crc_is_rejected(self):
        blob = archive()
        self.assertEqual(blob.count(b"resolver #1"), 1)
        ok, detail = run("complete", record(), blob.replace(b"resolver #1", b"resolver #2"))["archive-opens"]
        self.assertFalse(ok)
        self.assertIn("CRC", detail)

    def test_a_bad_crc_in_an_earlier_entry_of_the_same_name_is_rejected(self):
        blob = self.zipped(("a.txt", b"first"), ("a.txt", b"second"))
        self.assertEqual(blob.count(b"first"), 1)
        with self.assertRaises(zipfile.BadZipFile):
            D.zip_files(blob.replace(b"first", b"fIrst"))


class KeyScan(unittest.TestCase):
    def test_a_hit_fails_and_names_the_file_and_label_only(self):
        rec = record(**{"scan-hits": 1, "scan-hit": None})
        rec["scan-hit"] = ["logs/process-0.json PrivateKey of default"]
        ok, detail = run("complete", rec, archive())["archive-key-scan"]
        self.assertFalse(ok)
        self.assertIn("PrivateKey of default", detail)

    def test_a_scan_with_no_key_to_compare_never_passes(self):
        self.assertFalse(run("complete", record(**{"scan-keys": 0}), archive())["archive-key-scan"][0])
        self.assertFalse(run("complete", record(**{"scan-files": 0}), archive())["archive-key-scan"][0])

    def test_a_scan_that_did_not_report_fails(self):
        rec = record(**{"scan-files": None, "scan-keys": None, "scan-hits": None})
        self.assertFalse(run("complete", rec, archive())["archive-key-scan"][0])


class PartialArchives(unittest.TestCase):
    wrapped = {"ring-status-lines": 4300, "case-start-epoch": START}

    def test_ring_wrap_needs_the_note_the_count_and_a_bounded_recent_log(self):
        blob = archive([line(START + 90 + i * 0.01) for i in range(512)], True, [omission(3788)], 3788)
        result = run("ring-wrap", record(**self.wrapped), blob)
        self.assertTrue(all(ok for ok, _ in result.values()), {k: v for k, v in result.items() if not v[0]})

    def test_a_malformed_contradictory_missing_or_duplicate_omission_note_fails(self):
        recent = [line(START + 90 + i * 0.01) for i in range(512)]
        wrong = {
            "unknown words": ["logs: unknown"],
            "no count": [omission("some")],
            "cut short": ["logs: 3788 oldest log lines were left out"],
            "text after it": [omission(3788) + "\n"],
            "leading zero": [omission("03788")],
            "another count": [omission(3787)],
            "missing": [],
            "twice": [omission(3788), omission(3788)],
            "two counts": [omission(3788), omission(12)],
            "a second log note": [omission(3788), "logs: unknown"],
        }
        for label, notes in wrong.items():
            with self.subTest(label):
                result = run("ring-wrap", record(**self.wrapped), archive(recent, True, notes, 3788))
                failed = {k for k, v in result.items() if not v[0]}
                self.assertEqual(failed, {"omission-note-agrees"} if notes else {"omission-note-agrees", "outcome-partial-logs"})
        with self.subTest("note without a count in the manifest"):
            result = run("ring-wrap", record(**self.wrapped), archive(recent, True, [omission(3788)], 0))
            self.assertEqual({k for k, v in result.items() if not v[0]}, {"omission-note-agrees", "outcome-partial-logs"})

    def test_a_ring_that_did_not_wrap_fails_even_with_the_note(self):
        blob = archive(None, True, [omission(1)], 1)
        self.assertFalse(run("ring-wrap", record(**{"ring-status-lines": 3000}), blob)["ring-wrapped"][0])

    def test_an_unreadable_status_count_is_a_failure_not_a_skip(self):
        self.assertFalse(run("ring-wrap", record(), archive())["ring-count-readable"][0])

    OVERSIZE_NOTES = ["pf: unavailable (too-large)", "routes: unavailable (unreadable)", "dns: unavailable (unreadable)"]

    def oversize_sections(self, **replaced):
        sentence = D.fixed_sentence
        sections = {"pf": sentence("too-large").encode(), "routes": sentence("unreadable").encode(), "dns": sentence("unreadable").encode()}
        sections.update(replaced)
        return sections

    def test_an_oversize_section_is_labelled_the_way_the_product_words_it(self):
        blob = archive(None, True, self.OVERSIZE_NOTES, 0, self.oversize_sections())
        result = run("section-oversize", record(**{"pf-section-bytes": 1_300_000}), blob)
        self.assertTrue(all(ok for ok, _ in result.values()), {k: v for k, v in result.items() if not v[0]})

    def test_an_oversize_archive_that_also_dropped_log_lines_needs_the_matching_note(self):
        for stated, agrees in ((7, True), (8, False)):
            with self.subTest(stated=stated):
                blob = archive(None, True, [*self.OVERSIZE_NOTES, omission(stated)], 7, self.oversize_sections())
                result = run("section-oversize", record(**{"pf-section-bytes": 1_300_000}), blob)
                self.assertEqual({k for k, v in result.items() if not v[0]}, set() if agrees else {"omission-note-agrees"})

    def test_raw_firewall_text_in_place_of_the_sentence_fails(self):
        blob = archive(None, True, self.OVERSIZE_NOTES, 0, self.oversize_sections(pf=b"block drop quick proto udp " * 30))
        result = run("section-oversize", record(**{"pf-section-bytes": 1_300_000}), blob)
        self.assertFalse(result["section-no-raw-output"][0])
        self.assertFalse(result["section-fixed-note"][0])

    def test_a_note_in_words_the_product_does_not_use_fails(self):
        blob = archive(None, True, ["sections: pf could not be collected"], 0, self.oversize_sections())
        result = run("section-oversize", record(**{"pf-section-bytes": 1_300_000}), blob)
        self.assertFalse(result["notes-use-fixed-words"][0])
        self.assertFalse(result["pf-labelled-too-large"][0])

    def test_a_failed_pf_tool_is_not_the_oversize_outcome(self):
        notes = ["pf: unavailable (tool-failed)"] + self.OVERSIZE_NOTES[1:]
        blob = archive(None, True, notes, 0, self.oversize_sections(pf=D.fixed_sentence("tool-failed").encode()))
        result = run("section-oversize", record(**{"pf-section-bytes": 1_300_000}), blob)
        self.assertFalse(result["pf-labelled-too-large"][0])

    def test_routes_and_dns_shown_empty_instead_of_labelled_fail(self):
        blob = archive(None, True, self.OVERSIZE_NOTES[:1], 0, self.oversize_sections())
        self.assertFalse(run("section-oversize", record(**{"pf-section-bytes": 1_300_000}), blob)["skipped-sections-labelled"][0])

    def test_a_section_that_was_not_made_over_the_limit_is_a_failed_precondition(self):
        result = run("section-oversize", record(**{"pf-section-bytes": 4000}), archive())
        self.assertFalse(result["precondition-section-over-limit"][0])

    def test_a_manifest_not_marked_partial_fails_the_oversize_case(self):
        blob = archive(None, False, [], 0, self.oversize_sections())
        self.assertFalse(run("section-oversize", record(**{"pf-section-bytes": 1_300_000}), blob)["outcome-partial-section"][0])


class RestartBoundary(unittest.TestCase):
    def test_the_manifest_names_the_new_start_and_no_older_line_survives(self):
        rec = record(**{"restart-epoch": START + 50})
        good = archive([line(START + 60), line(START + 70)], started=START + 55)
        self.assertTrue(run("restart", rec, good)["restart-boundary"][0])
        self.assertTrue(run("restart", rec, good)["restart-no-older-lines"][0])
        stale = archive([line(START + 20), line(START + 70)], started=START + 55)
        self.assertFalse(run("restart", rec, stale)["restart-no-older-lines"][0])
        self.assertFalse(run("restart", rec, archive([line(START + 60)], started=START + 10))["restart-boundary"][0])
        self.assertFalse(run("restart", rec, archive([line(START + 60)]))["restart-boundary"][0])


class NoArchive(unittest.TestCase):
    refused = {"archive-panel": "saved", "archive-ui": "error", "archive-message": D.ARCHIVE_NOT_SAVED, "archive-target": "absent",
               "archive-temp-files": 0, "archive-old-export": "intact", "log-panel": "saved", "log-ui": "error",
               "log-message": D.LOG_NOT_SAVED, "log-target": "absent", "log-temp-files": 0, "log-old-export": "intact",
               "dest-free-kib": 0}

    def judged(self, case, **extra):
        rec = D.parse_record("\n".join(f"{k}: {v}" for k, v in {**self.refused, **extra}.items() if v is not None))
        return run(case, rec)

    def test_a_full_volume_gives_no_archive_a_clear_message_and_an_intact_old_export(self):
        result = self.judged("low-space")
        self.assertTrue(all(ok for ok, _ in result.values()), {k: v for k, v in result.items() if not v[0]})

    def test_a_temp_file_left_behind_or_a_changed_old_export_fails(self):
        self.assertFalse(self.judged("low-space", **{"archive-temp-files": 1})["archive-no-temp-file"][0])
        self.assertFalse(self.judged("low-space", **{"log-old-export": "changed"})["log-old-export-intact"][0])

    def test_an_archive_at_the_target_or_a_silent_failure_fails(self):
        self.assertFalse(self.judged("low-space", **{"archive-target": "present"})["archive-target-absent"][0])
        self.assertFalse(self.judged("low-space", **{"archive-message": ""})["archive-clear-message"][0])

    def test_a_volume_that_is_not_full_does_not_count(self):
        self.assertFalse(self.judged("low-space", **{"dest-free-kib": 900})["precondition-volume-full"][0])

    def test_a_panel_that_refuses_is_accepted_only_for_destinations_that_refuse_writes(self):
        refusing = {"archive-panel": "refused", "archive-ui": "idle", "log-panel": "refused", "log-ui": "idle", "dest-writable": "no"}
        self.assertTrue(self.judged("denied", **refusing)["archive-refused-by-panel"][0])
        self.assertNotIn("archive-refused-by-panel", self.judged("low-space", **refusing))
        self.assertFalse(self.judged("low-space", **refusing)["archive-clear-message"][0])

    def test_a_destination_that_accepted_a_write_is_not_a_refusing_one(self):
        self.assertFalse(self.judged("readonly", **{"dest-writable": "yes"})["precondition-refuses-writes"][0])

    def test_cancelling_writes_nothing_and_shows_no_error(self):
        cancelled = {"archive-panel": "cancelled", "archive-ui": "idle", "log-panel": "cancelled", "log-ui": "idle"}
        result = self.judged("cancelled", **cancelled)
        self.assertTrue(all(ok for ok, _ in result.values()), {k: v for k, v in result.items() if not v[0]})
        self.assertFalse(self.judged("cancelled", **{**cancelled, "archive-ui": "error"})["archive-cancelled"][0])

    def test_an_observation_that_is_missing_fails_instead_of_passing(self):
        result = self.judged("low-space", **{"archive-target": None, "archive-old-export": None})
        self.assertFalse(result["archive-target-absent"][0])
        self.assertFalse(result["archive-old-export-intact"][0])


class SaveLog(unittest.TestCase):
    saved = {"log-panel": "saved", "log-target": "present", "log-target-bytes": 900, "log-text": "utf8", "log-failed-lines": 2,
             "log-temp-files": 0, "scan-files": 1, "scan-keys": 2, "scan-hits": 0}

    def judged(self, **extra):
        return run("save-log", D.parse_record("\n".join(f"{k}: {v}" for k, v in {**record(), **self.saved, **extra}.items() if v is not None)))

    def test_a_saved_log_with_the_failure_and_no_keys_passes(self):
        result = self.judged()
        self.assertTrue(all(ok for ok, _ in result.values()), {k: v for k, v in result.items() if not v[0]})

    def test_an_empty_binary_or_failure_free_log_fails(self):
        self.assertFalse(self.judged(**{"log-target-bytes": 0})["log-saved"][0])
        self.assertFalse(self.judged(**{"log-text": "not-utf8-or-empty"})["log-readable-text"][0])
        self.assertFalse(self.judged(**{"log-failed-lines": 0})["log-has-failure"][0])

    def test_only_a_positive_failed_line_count_and_byte_count_pass(self):
        for key, check in (("log-failed-lines", "log-has-failure"), ("log-target-bytes", "log-saved")):
            for value in (None, "", "many", "2 lines", "-1", "0", "00"):
                with self.subTest(key=key, value=value):
                    result = self.judged(**{key: value})
                    self.assertEqual([name for name, (ok, _) in result.items() if not ok], [check])
            for value in ("1", "12"):
                with self.subTest(key=key, value=value):
                    result = self.judged(**{key: value})
                    self.assertTrue(all(ok for ok, _ in result.values()), {k: v for k, v in result.items() if not v[0]})

    def test_a_failed_line_count_that_was_not_read_is_named_in_the_detail(self):
        self.assertIn("not observed", self.judged(**{"log-failed-lines": None})["log-has-failure"][1])
        self.assertIn("unreadable", self.judged(**{"log-failed-lines": ""})["log-has-failure"][1])


class Cli(unittest.TestCase):
    def test_an_unavailable_check_fails_by_name_and_an_unknown_case_is_a_usage_error(self):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(D.main(["plan", "--case", "redaction-setup"]), 1)
            self.assertEqual(D.main(["plan", "--case", "nope"]), 2)
        self.assertIn("redaction-setup: FAIL cannot be made", out.getvalue())

    def test_judge_exits_non_zero_when_any_check_fails(self):
        with tempfile.TemporaryDirectory() as scratch:
            good, bad = Path(scratch, "good.txt"), Path(scratch, "bad.txt")
            zipped = Path(scratch, "a.zip")
            zipped.write_bytes(archive())
            good.write_text("\n".join(f"{k}: {v}" for k, v in {"case-start-epoch": START, "export-epoch": START + 100, "connect-result": "failed", "archive-panel": "saved", "archive-ui": "saved", "archive-target": "present", "archive-temp-files": 0, "scan-files": 3, "scan-keys": 2, "scan-hits": 0}.items()))
            bad.write_text("case: complete\n")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(D.main(["judge", "--case", "complete", "--record", str(good), "--archive", str(zipped)]), 0)
                self.assertEqual(D.main(["judge", "--case", "complete", "--record", str(bad)]), 1)


if __name__ == "__main__":
    unittest.main()
