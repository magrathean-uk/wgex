# SPDX-License-Identifier: MIT
"""The decision record (issue 23): every rule against sample inputs, passing and failing. Only files are read; nothing runs."""
import contextlib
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


def ledger(os_name="26", candidate=SHA, exit_code=0, omissions=(), final=None):
    digests = {"WGEX.app/Contents/MacOS/WGEX": "0123456789ab"}
    return {"schemaVersion": 1, "evidenceClass": "lab", "guestOS": os_name, "candidate": candidate, "began": "2026-12-22T10:00:00+00:00",
            "steps": [{"name": "build", "exit": exit_code}], "omissions": [{"name": n} for n in omissions],
            "binaries": {"initial": digests, "final": final or digests}, "tests": [{"name": "unit", "executed": 40, "failed": 0}]}


def scope(os_name="26", commit=SHA, **status):
    rows = {row: {"status": "passed"} for row in ROWS}
    for row, value in status.items():
        rows[row.replace("_", "-")] = value if isinstance(value, dict) else {"status": value}
    return {"commit": commit, "guestOS": os_name, "rows": rows}


def device(family, sha=SHA, results=None, tree_clean=True):
    results = results or {}
    steps = [{"id": step, "result": results.get(step, "pass"), "note": ""} for step in ("A1", "B1", "C6", "D1")]
    return {"device": family, "candidate_sha": sha, "tree_clean": tree_clean, "model": "iPhone 17", "os": "iOS 27.0", "date": "2026-12-22", "steps": steps}


class Run:
    """Writes the inputs to files and runs main(), returning (exit status, parsed json, text)."""

    def __init__(self, test, ledgers=None, scopes=None, devices=None, waivers=None, linux=("passed", SHA, None), review=(), commit=SHA, mac_os="26,27"):
        self.dir = tempfile.TemporaryDirectory()
        test.addCleanup(self.dir.cleanup)
        argv = ["record", "--commit", commit, "--mac-os", mac_os]
        for name, data, flag in [(n, d, "--mac-ledger") for n, d in (ledgers if ledgers is not None else {"26": ledger("26"), "27": ledger("27")}).items()] + \
                                [(n, d, "--scope") for n, d in (scopes if scopes is not None else {"26": scope()}).items()] + \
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

    def go(self, as_json=True):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = D.main(self.argv + (["--json"] if as_json else []))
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
        scopes = {"26": scope(UNINSTALL={"status": "waived", "reason": "owner: not on this build"})}
        status, verdicts, data = self.verdicts(scopes=scopes)
        self.assertEqual((status, verdicts["mac"]), (0, "pass-with-waivers"))
        self.assertIn("owner: not on this build", data["verdicts"]["mac"]["waived"][0])

    def test_a_missing_macos_27_ledger_withholds_mac_without_being_a_fault(self):
        status, verdicts, data = self.verdicts(ledgers={"26": ledger("26")})
        self.assertEqual((status, verdicts["mac"]), (0, "withheld"))
        self.assertIn("no gate ledger for macOS 27", data["verdicts"]["mac"]["withheld"])

    def test_ledger_steps_omissions_and_changed_binaries_withhold(self):
        for bad in (ledger("26", exit_code=1), ledger("26", omissions=["fuzz"]), ledger("26", final={"WGEX.app/Contents/MacOS/WGEX": "ffffffffffff"})):
            status, verdicts, _ = self.verdicts(ledgers={"26": bad, "27": ledger("27")})
            self.assertEqual((status, verdicts["mac"]), (0, "withheld"), bad["steps"])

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

    def test_device_records_name_the_commit_or_a_prefix_of_it(self):
        status, data, _ = Run(self, devices={"iphone": device("iphone", sha="a" * 7), "ipad": device("ipad")}).go()
        self.assertEqual((status, data["verdicts"]["mobile"]["verdict"]), (0, "pass"))
        verdicts, _ = self.fault(devices={"iphone": device("iphone", sha="b" * 40), "ipad": device("ipad")})
        self.assertEqual(verdicts["mobile"]["verdict"], "invalid")
        verdicts, _ = self.fault(devices={"iphone": device("iphone", tree_clean=False), "ipad": device("ipad")})
        self.assertEqual(verdicts["mobile"]["verdict"], "invalid")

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
