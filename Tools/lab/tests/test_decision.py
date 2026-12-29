# SPDX-License-Identifier: MIT
"""The decision record (issue 23): every rule against sample inputs, passing and failing. Only files are read; nothing runs."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("decision", Path(__file__).resolve().parents[1] / "decision.py")
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)

SHA = "a" * 40
OTHER = "b" * 40
ROWS = D.scope_rows()
CHECKLIST = json.loads(D.DEVICE_TEMPLATE.read_text())
STEPS = [step["id"] for step in CHECKLIST["steps"]]


def ledger(os_name="26", candidate=SHA, exit_code=0, omissions=(), final=None):
    digests = {"WGEX.app/Contents/MacOS/WGEX": "0123456789ab"}
    return {"schemaVersion": 1, "evidenceClass": "lab", "guestOS": os_name, "candidate": candidate, "began": "2026-12-22T10:00:00+00:00",
            "steps": [{"name": "build", "exit": exit_code}], "omissions": [{"name": n} for n in omissions],
            "binaries": {"initial": digests, "final": final or digests}, "tests": [{"name": "unit", "executed": 40, "failed": 0}]}


def inputs(version="1", override=""):
    settings = {"CONFIGURATION": "Lab", "CODE_SIGN_IDENTITY": "lab", "EXPANDED_CODE_SIGN_IDENTITY": "-",
                "CURRENT_PROJECT_VERSION": version, "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "DEBUG WGEX_LAB_BUILD"}
    return {"configuration": "Lab", "compilationConditions": D.VERDICTS.CONDITIONS, "bundleVersionOverride": override,
            "targets": {target: dict(settings) for target in D.VERDICTS.BUILD_TARGETS}}


def live_verdict(row, os_name="26", commit=SHA):
    """The verdict.json of an accepted live row, as verdict-run.py writes it."""
    hashes = {name: digit * 40 for name, digit in zip(D.VERDICTS.BINARIES, "bcd")}
    record = {"row": row, "expectationsMet": True, "liveAcceptance": True, "rowCompleted": True, "sourceCommit": commit,
              "buildConfiguration": "Lab", "buildInputs": inputs(), "artefacts": hashes, "installed": dict(hashes),
              "guestOS": {"productVersion": os_name + ".1", "buildVersion": "25B12"}}
    if row == D.VERDICTS.UPDATE_ROW:
        updated = {name: digit * 40 for name, digit in zip(D.VERDICTS.BINARIES, "123")}
        record["update"] = {"buildConfiguration": "Lab", "sourceCommit": commit, "buildInputs": inputs("2", "2"),
                            "artefacts": updated, "installed": dict(updated), "bundleVersion": "2"}
    return record


def scope(os_name="26", commit=SHA, **status):
    rows = {row: {"status": "passed"} for row in ROWS}
    for row, value in status.items():
        rows[row.replace("_", "-")] = value if isinstance(value, dict) else {"status": value}
    return {"commit": commit, "guestOS": os_name, "rows": rows}


def device(family, sha=SHA, results=None, tree_clean=True):
    results = results or {}
    steps = [{"id": step, "result": results.get(step, "pass"), "note": ""} for step in STEPS]
    return {"format": CHECKLIST["format"], "device": family, "candidate_sha": sha, "tree_clean": tree_clean, "model": "iPhone 17", "os": "iOS 27.0",
            "date": "2026-12-22", "steps": steps}


class Run:
    """Writes the inputs to files and runs main(), returning (exit status, parsed json, text). A passed row that names no
    evidence of its own gets the verdict of an accepted run; `verdicts` replaces what is written for a row."""

    def __init__(self, test, ledgers=None, scopes=None, devices=None, waivers=None, linux=("passed", SHA, None), review=(), commit=SHA, mac_os="26,27",
                 verdicts=None):
        self.dir = tempfile.TemporaryDirectory()
        test.addCleanup(self.dir.cleanup)
        scopes = copy.deepcopy(scopes if scopes is not None else {"26": scope()})
        for os_name, data in scopes.items():
            for row, entry in data["rows"].items():
                if entry.get("status") == "passed" and "evidence" not in entry:
                    entry["evidence"] = f"rows-{os_name}/{row}/verdict.json"
                    path = Path(self.dir.name, entry["evidence"])
                    path.parent.mkdir(parents=True)
                    path.write_text(json.dumps((verdicts or {}).get(row, live_verdict(row, os_name))))
        argv = ["record", "--commit", commit, "--mac-os", mac_os]
        for name, data, flag in [(n, d, "--mac-ledger") for n, d in (ledgers if ledgers is not None else {"26": ledger("26"), "27": ledger("27")}).items()] + \
                                [(n, d, "--scope") for n, d in scopes.items()] + \
                                [(n, d, "--device") for n, d in (devices if devices is not None else {"iphone": device("iphone"), "ipad": device("ipad")}).items()]:
            path = Path(self.dir.name, f"{flag[2:]}-{name}.json")
            path.write_text(json.dumps(data))
            argv += [flag, f"{name}={path}"]
        if waivers is not None:
            path = Path(self.dir.name, "waivers.json")
            path.write_text(json.dumps({"waivers": waivers}))
            argv += ["--waivers", str(path)]
        if linux:
            argv += ["--linux", linux[0]] + (["--linux-commit", linux[1]] if linux[1] else []) + (["--linux-reason", linux[2]] if linux[2] else [])
        for item in review:
            argv += ["--review", item]
        self.argv = argv

    def go(self, as_json=True, extra=()):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = D.main(self.argv + list(extra) + (["--json"] if as_json else []))
        return status, (json.loads(out.getvalue()) if as_json and out.getvalue() else None), out.getvalue() + err.getvalue()


class Verdicts(unittest.TestCase):
    def verdicts(self, **kw):
        status, data, text = Run(self, **kw).go()
        return status, {k: v["verdict"] for k, v in data["verdicts"].items()} if data else None, data

    def test_complete_matching_evidence_passes_all_three_tracks(self):
        status, verdicts, _ = self.verdicts()
        self.assertEqual((status, verdicts), (0, {"mac": "pass", "mobile": "pass", "experimental": "pass"}))

    def test_the_tracks_are_independent(self):
        status, verdicts, _ = self.verdicts(linux=("failed", SHA, None))
        self.assertEqual(verdicts, {"mac": "pass", "mobile": "pass", "experimental": "withheld"})
        status, verdicts, _ = self.verdicts(devices={"iphone": device("iphone", results={"C6": "fail"}), "ipad": device("ipad")})
        self.assertEqual(verdicts, {"mac": "pass", "mobile": "withheld", "experimental": "pass"})

    def test_failed_waived_and_unavailable_rows_are_counted_apart(self):
        scopes = {"26": scope(**{"RT_22": "failed", "UNINSTALL": {"status": "waived", "reason": "owner: not on this build"}, "POWER_WAKE": "unavailable"})}
        status, verdicts, data = self.verdicts(scopes=scopes)
        self.assertEqual((status, verdicts["mac"]), (0, "withheld"))
        counts = data["verdicts"]["mac"]["counts"]
        self.assertEqual((counts["passed"], counts["failed"], counts["waived"], counts["unavailable"]), (34, 1, 1, 1))
        self.assertTrue(any("RT-22 failed" in w for w in data["verdicts"]["mac"]["withheld"]))

    def test_waivers_with_reasons_alone_give_pass_with_waivers(self):
        scopes = {"26": scope(UNINSTALL={"status": "waived", "reason": "  owner: not on this build "})}
        status, verdicts, data = self.verdicts(scopes=scopes)
        self.assertEqual((status, verdicts["mac"]), (0, "pass-with-waivers"))
        self.assertEqual(data["verdicts"]["mac"]["waived"], ["macOS 26 row UNINSTALL: owner: not on this build"])

    def test_a_missing_macos_27_ledger_withholds_mac_without_being_a_fault(self):
        status, verdicts, data = self.verdicts(ledgers={"26": ledger("26")})
        self.assertEqual((status, verdicts["mac"]), (0, "withheld"))
        self.assertIn("no gate ledger for macOS 27", data["verdicts"]["mac"]["withheld"])

    def test_one_os_per_selection_is_enough_and_still_needs_its_evidence(self):
        complete = Run(self, ledgers={"27": ledger("27")}, scopes={"27": scope("27")})
        status, data, _ = complete.go(extra=("--mac-os", "27", "--scope-os", "27"))
        self.assertEqual((status, data["verdicts"]["mac"]["verdict"]), (0, "pass"))
        nothing = Run(self, ledgers={}, scopes={})
        for extra, missing in ((("--mac-os", "27", "--scope-os", "27"), ["no gate ledger for macOS 27", "no scope status for macOS 27"]),
                               ((), ["no gate ledger for macOS 26", "no gate ledger for macOS 27", "no scope status for macOS 26"])):
            with self.subTest(extra=extra):
                status, data, _ = nothing.go(extra=extra)
                self.assertEqual((status, data["verdicts"]["mac"]["verdict"]), (0, "withheld"))
                self.assertEqual(data["verdicts"]["mac"]["withheld"], missing)

    def test_ledger_steps_omissions_and_changed_binaries_withhold(self):
        for bad in (ledger("26", exit_code=1), ledger("26", omissions=["fuzz"]), ledger("26", final={"WGEX.app/Contents/MacOS/WGEX": "ffffffffffff"})):
            status, verdicts, _ = self.verdicts(ledgers={"26": bad, "27": ledger("27")})
            self.assertEqual((status, verdicts["mac"]), (0, "withheld"), bad["steps"])

    def test_a_passed_row_without_evidence_withholds_and_is_not_counted_as_passed(self):
        for entry in ({"status": "passed", "evidence": ""}, {"status": "passed", "evidence": None}):
            status, verdicts, data = self.verdicts(scopes={"26": scope(RT_22=entry)})
            self.assertEqual((status, verdicts["mac"]), (0, "withheld"))
            self.assertIn("row RT-22 is marked passed without evidence", " ".join(data["verdicts"]["mac"]["withheld"]))
            self.assertEqual(data["verdicts"]["mac"]["counts"]["passed"], len(ROWS) - 1)

    def test_a_ledger_without_executed_tests_withholds(self):
        status, verdicts, data = self.verdicts(ledgers={"26": dict(ledger("26"), tests=[]), "27": ledger("27")})
        self.assertEqual((status, verdicts["mac"]), (0, "withheld"))
        self.assertIn("macOS 26 ledger lists no executed tests", data["verdicts"]["mac"]["withheld"])

    def test_no_linux_status_withholds_experimental_only(self):
        status, verdicts, _ = self.verdicts(linux=None)
        self.assertEqual(verdicts, {"mac": "pass", "mobile": "pass", "experimental": "withheld"})

    def test_an_unavailable_device_step_withholds_until_waived_with_a_reason(self):
        iphone = device("iphone", results={"C6": "not-available"})
        status, verdicts, _ = self.verdicts(devices={"iphone": iphone, "ipad": device("ipad")})
        self.assertEqual((status, verdicts["mobile"]), (0, "withheld"))
        waiver = [{"id": "iphone:C6", "reason": "no cellular SIM in the lab"}]
        status, verdicts, data = self.verdicts(devices={"iphone": iphone, "ipad": device("ipad")}, waivers=waiver)
        self.assertEqual((status, verdicts["mobile"]), (0, "pass-with-waivers"))
        self.assertIn("no cellular SIM in the lab", data["verdicts"]["mobile"]["waived"][0])


class Faults(unittest.TestCase):
    def fault(self, **kw):
        status, data, text = Run(self, **kw).go()
        self.assertEqual(status, 1, text)
        return data["verdicts"] if data else {}, text

    def test_a_ledger_for_another_commit_is_a_fault_naming_it(self):
        verdicts, text = self.fault(ledgers={"26": ledger("26", candidate=OTHER), "27": ledger("27")})
        self.assertEqual(verdicts["mac"]["verdict"], "invalid")
        self.assertEqual(verdicts["mobile"]["verdict"], "pass")
        self.assertIn("names commit bbbbbbbbbbbb", json.dumps(verdicts["mac"]["problems"]))

    def test_a_scope_file_for_another_commit_is_a_fault(self):
        verdicts, _ = self.fault(scopes={"26": scope(commit=OTHER)})
        self.assertEqual(verdicts["mac"]["verdict"], "invalid")

    def test_a_second_file_for_one_os_or_device_is_a_fault_in_either_order(self):
        cases = (("--mac-ledger", "26", ledger("26", exit_code=1), "mac", "macOS 26 ledger"),
                 ("--mac-ledger", "27", ledger("27", candidate=OTHER), "mac", "macOS 27 ledger"),
                 ("--scope", "26", scope(RT_22="failed"), "mac", "macOS 26 scope status"),
                 ("--device", "iphone", device("iphone", results={"C6": "fail"}), "mobile", "iphone record"),
                 ("--device", "ipad", device("ipad", sha=OTHER), "mobile", "ipad record"))
        for flag, key, bad, track, what in cases:
            for bad_first in (True, False):
                with self.subTest(flag=flag, key=key, bad_first=bad_first):
                    run = Run(self)
                    path = Path(run.dir.name, "second.json")
                    path.write_text(json.dumps(bad))
                    # Straight after "record" it comes before the good file of the same key, at the end after it.
                    at = 1 if bad_first else len(run.argv)
                    run.argv[at:at] = [flag, f"{key}={path}"]
                    status, data, text = run.go()
                    self.assertEqual(status, 1, text)
                    self.assertEqual({name: v["verdict"] for name, v in data["verdicts"].items()},
                                     dict({"mac": "pass", "mobile": "pass", "experimental": "pass"}, **{track: "invalid"}))
                    self.assertIn(f"{what} is given more than once; name one file", data["verdicts"][track]["problems"])

    def test_one_ledger_and_one_scope_file_for_each_os_are_accepted(self):
        status, data, text = Run(self, scopes={"26": scope("26"), "27": scope("27")}).go()
        self.assertEqual((status, data["verdicts"]["mac"]["verdict"], data["verdicts"]["mobile"]["verdict"]), (0, "pass", "pass"), text)

    def test_evidence_that_does_not_show_the_pass_is_a_fault(self):
        good = live_verdict("RT-22")
        for bad, why in ((dict(good, row="RT-21"), "row differs"), (dict(good, liveAcceptance=False), "liveAcceptance must be true"),
                         (dict(good, rowCompleted=False), "rowCompleted must be true"), (dict(good, sourceCommit=OTHER), "is of commit bbbbbbbbbbbb"),
                         (live_verdict("RT-22", "27"), "productVersion"), (dict(good, installed={}), "installed"), ([], "not a JSON object")):
            with self.subTest(why=why):
                verdicts, _ = self.fault(verdicts={"RT-22": bad})
                self.assertEqual(verdicts["mac"]["verdict"], "invalid")
                self.assertEqual(verdicts["mac"]["counts"]["passed"], len(ROWS) - 1)
                self.assertIn("row RT-22 is marked passed, but", verdicts["mac"]["problems"][0])
                self.assertIn(why, verdicts["mac"]["problems"][0])
        verdicts, _ = self.fault(scopes={"26": scope(RT_22={"status": "passed", "evidence": "missing/verdict.json"})})
        self.assertIn("cannot read its verdict", verdicts["mac"]["problems"][0])

    def test_a_ledger_of_an_unknown_evidence_class_is_a_fault(self):
        verdicts, _ = self.fault(ledgers={"26": dict(ledger("26"), evidenceClass="typed"), "27": ledger("27")})
        self.assertIn("evidence class 'typed'", verdicts["mac"]["problems"][0])

    def test_a_row_without_a_status_is_a_fault_and_never_a_pass(self):
        verdicts, _ = self.fault(scopes={"26": scope(RT_22={"status": None})})
        self.assertEqual(verdicts["mac"]["verdict"], "invalid")
        self.assertIn("row RT-22 has no status", verdicts["mac"]["problems"][0])

    def test_a_row_missing_from_the_file_or_unknown_or_with_a_made_up_status_is_a_fault(self):
        missing = scope()
        del missing["rows"]["UNINSTALL"]
        self.assertIn("row UNINSTALL has no status", self.fault(scopes={"26": missing})[0]["mac"]["problems"][0])
        extra = scope()
        extra["rows"]["NOT-A-ROW"] = {"status": "passed"}
        self.assertIn("not a scope row", self.fault(scopes={"26": extra})[0]["mac"]["problems"][0])
        self.assertIn("'maybe'", self.fault(scopes={"26": scope(RT_22="maybe")})[0]["mac"]["problems"][0])

    def test_a_waiver_without_a_reason_is_a_fault(self):
        for reason in ({"status": "waived"}, {"status": "waived", "reason": "  "}):
            verdicts, _ = self.fault(scopes={"26": scope(UNINSTALL=reason)})
            self.assertIn("waived without a reason", verdicts["mac"]["problems"][0])
        verdicts, _ = self.fault(devices={"iphone": device("iphone", results={"C6": "not-available"}), "ipad": device("ipad")},
                                 waivers=[{"id": "iphone:C6", "reason": ""}])
        self.assertTrue(any("has no reason" in p for p in verdicts["mobile"]["problems"]))
        verdicts, _ = self.fault(linux=("waived", None, None))
        self.assertEqual(verdicts["experimental"]["verdict"], "invalid")
        _, text = self.fault(review=["licences=waived"])
        self.assertIn("review licences is waived without a reason", text)

    def test_a_waiver_reason_that_is_not_text_invalidates_only_its_track(self):
        unavailable = {"iphone": device("iphone", results={"C6": "not-available"}), "ipad": device("ipad")}
        for reason in (None, 42, 0, True, ["owner: not on this build"], [], {"why": "no SIM"}, " \n"):
            for name, message, kw in (
                    ("mac", "row UNINSTALL is waived without a reason", {"scopes": {"26": scope(UNINSTALL={"status": "waived", "reason": reason})}}),
                    ("mobile", "waiver iphone:C6 has no reason", {"devices": unavailable, "waivers": [{"id": "iphone:C6", "reason": reason}]})):
                with self.subTest(track=name, reason=reason):
                    verdicts, _ = self.fault(**kw)
                    self.assertEqual({track: v["verdict"] for track, v in verdicts.items()},
                                     dict({"mac": "pass", "mobile": "pass", "experimental": "pass"}, **{name: "invalid"}))
                    self.assertIn(message, " ".join(verdicts[name]["problems"]))
                    self.assertEqual((verdicts[name]["counts"]["waived"], verdicts[name]["waived"]), (0, []))
                    status, _, text = Run(self, **kw).go(as_json=False)
                    self.assertEqual((status, text.count("verdict: pass\n"), text.count("verdict: invalid")), (1, 2, 1))
                    self.assertIn(message, text)

    def test_device_records_name_the_commit_or_a_prefix_of_it(self):
        status, data, _ = Run(self, devices={"iphone": device("iphone", sha="a" * 7), "ipad": device("ipad")}).go()
        self.assertEqual((status, data["verdicts"]["mobile"]["verdict"]), (0, "pass"))
        verdicts, _ = self.fault(devices={"iphone": device("iphone", sha="b" * 40), "ipad": device("ipad")})
        self.assertEqual(verdicts["mobile"]["verdict"], "invalid")
        for tree_clean in (False, None):
            verdicts, _ = self.fault(devices={"iphone": device("iphone", tree_clean=tree_clean), "ipad": device("ipad")})
            self.assertEqual(verdicts["mobile"]["verdict"], "invalid", tree_clean)

    def test_a_device_record_must_hold_every_checklist_step_exactly_once(self):
        def edited(edit):
            record = device("iphone")
            edit(record)
            return record

        for edit, why in ((lambda r: r.update(steps=r["steps"][:1]), "iphone record lacks step(s) " + ", ".join(STEPS[1:])),
                          (lambda r: r["steps"].pop(), "iphone record lacks step(s) " + STEPS[-1]),
                          (lambda r: r["steps"].append(dict(r["steps"][0])), "iphone record repeats step(s) " + STEPS[0]),
                          (lambda r: r["steps"].append(dict(r["steps"][0], id="Z9")), "iphone record has step(s) that are not in the checklist: Z9"),
                          (lambda r: r.update(format=99), "iphone record has format 99"),
                          (lambda r: r.update(format=True), "iphone record has format True"),
                          (lambda r: r.pop("format"), "iphone record has format None")):
            with self.subTest(why=why[:60]):
                verdicts, _ = self.fault(devices={"iphone": edited(edit), "ipad": device("ipad")})
                self.assertEqual(verdicts["mobile"]["verdict"], "invalid")
                self.assertEqual(len(verdicts["mobile"]["problems"]), 1)
                self.assertIn(why, verdicts["mobile"]["problems"][0])

    def test_a_waiver_does_not_stand_in_for_a_step_the_record_lacks(self):
        iphone = device("iphone")
        iphone["steps"] = [step for step in iphone["steps"] if step["id"] != "C6"]
        verdicts, _ = self.fault(devices={"iphone": iphone, "ipad": device("ipad")}, waivers=[{"id": "iphone:C6", "reason": "no cellular SIM"}])
        self.assertEqual(verdicts["mobile"]["verdict"], "invalid")
        self.assertIn("iphone record lacks step(s) C6", verdicts["mobile"]["problems"])

    def test_an_open_device_step_has_no_status_and_is_a_fault(self):
        verdicts, _ = self.fault(devices={"iphone": device("iphone", results={"B1": None}), "ipad": device("ipad")})
        self.assertIn("step B1 has no status", verdicts["mobile"]["problems"][0])

    def test_a_failed_or_passed_step_cannot_be_waived_and_a_waiver_must_name_a_step(self):
        for results, waiver in (({"C6": "fail"}, "iphone:C6"), ({}, "iphone:C6"), ({}, "iphone:Z9")):
            verdicts, _ = self.fault(devices={"iphone": device("iphone", results=results), "ipad": device("ipad")},
                                     waivers=[{"id": waiver, "reason": "because"}])
            self.assertEqual(verdicts["mobile"]["verdict"], "invalid", (results, waiver))

    def test_a_linux_result_must_name_its_commit_and_it_must_be_this_one(self):
        self.assertEqual(self.fault(linux=("passed", None, None))[0]["experimental"]["verdict"], "invalid")
        self.assertEqual(self.fault(linux=("passed", OTHER, None))[0]["experimental"]["verdict"], "invalid")
        self.assertEqual(self.fault(linux=("fine", SHA, None))[0]["experimental"]["verdict"], "invalid")

    def test_a_selection_without_an_os_is_refused_and_prints_no_verdict(self):
        run = Run(self, ledgers={}, scopes={})
        for mac_os in ("", ",", ",,", "26,27"):
            for scope_os in ("", ",", ",,", "26"):
                if (mac_os, scope_os) == ("26,27", "26"):
                    continue
                with self.subTest(mac_os=mac_os, scope_os=scope_os):
                    status, data, text = run.go(extra=("--mac-os", mac_os, "--scope-os", scope_os))
                    self.assertEqual((status, data), (1, None))
                    self.assertIn("--mac-os and --scope-os each need", text)

    def test_a_commit_that_is_not_a_full_sha_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(D.main(["record", "--commit", "abc1234"]), 2)


class Output(unittest.TestCase):
    def test_text_names_the_three_verdicts_the_reviews_and_leaves_the_sign_off_empty(self):
        status, _, text = Run(self, review=["dependencies=passed", "licences=unavailable:review not run"]).go(as_json=False)
        self.assertEqual(status, 0)
        for heading in ("== Mac", "== iPhone and iPad", "== Experimental (Linux)"):
            self.assertIn(heading, text)
        self.assertEqual(text.count("verdict: pass"), 3)
        self.assertIn("licences: unavailable (review not run)", text)
        self.assertTrue(text.rstrip("\n").endswith("Owner sign-off:"))

    def test_the_scope_template_lists_every_row_unset_so_it_cannot_be_used_unfilled(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(D.main(["scope-template", "--commit", SHA, "--guest-os", "26"]), 0)
        template = json.loads(out.getvalue())
        self.assertEqual(len(template["rows"]), 37)
        status, data, _ = Run(self, scopes={"26": template}).go()
        self.assertEqual((status, data["verdicts"]["mac"]["verdict"]), (1, "invalid"))
        self.assertEqual(len(data["verdicts"]["mac"]["problems"]), 37)


if __name__ == "__main__":
    unittest.main()
