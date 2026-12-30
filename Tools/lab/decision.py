#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Decision record for one commit (issue 23): reads the evidence that exists and prints three independent verdicts.

    decision.py record --commit SHA [--mac-ledger OS=FILE ...] [--scope OS=FILE ...] [--device iphone=FILE --device ipad=FILE]
                       [--waivers FILE] [--linux passed|failed|waived|unavailable [--linux-commit SHA] [--linux-reason TEXT]]
                       [--review NAME=STATUS[:REASON] ...] [--mac-os 26,27] [--scope-os 26] [--json]
    decision.py scope-template --commit SHA --guest-os 26|27      an empty scope status file to fill in (every row unset)

Inputs: the Mac gate ledgers per guest OS (Tools/lab/gate-ledger.py), the scope rows of Tools/lab/scope-v2.txt with one status
each (passed, failed, waived or unavailable) per guest OS, the iPhone and iPad records of Tools/device, and a stated Linux status.
A row's `passed` counts only with its `evidence`: the path of the row's verdict.json, from the folder of the scope file or
absolute. That verdict is opened and must be of the row, of this commit, of this guest OS and accepted live (check-verdicts.py).
Each guest OS takes one ledger and one scope file, and each device family one record; a second one is an input fault.
A track's verdict is read off its inputs by fixed rules and decides nothing else:

    withheld            a ledger step failed, was omitted or changed binaries, or the ledger lists no executed tests; a row
                        or step failed or is unavailable, or a passed row names no evidence; a required ledger, scope file or
                        record is missing
    pass-with-waivers   nothing failed or is unavailable, and at least one waiver (with its reason) is in force
    pass                everything stated passed
    invalid             an input is faulty (see below), so the track says nothing

The exit status is 1 when an input is faulty: it names a different commit, a row or step has no status or an unknown one, a
passed row's evidence cannot be read or does not show a pass, a device record does not hold every step of the checklist
(Tools/device/template.json) exactly once or does not say that its build came from a clean tree, a waiver has no reason in text
or names nothing it can waive. A withheld verdict is a finding, not a fault: read the verdict lines. The owner sign-off line is
printed empty and stays the owner's. Nothing is tagged, signed or published by this tool.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
SCOPE_ROWS = HERE / "scope-v2.txt"
DEVICE_TEMPLATE = HERE.parent / "device" / "template.json"
STATUSES = ("passed", "failed", "waived", "unavailable")
COMMIT = re.compile(r"[0-9a-f]{40}")
OS = re.compile(r"2[67]")
DEVICE_STATUS = {"pass": "passed", "fail": "failed", "not-available": "unavailable"}
TRACKS = ("mac", "mobile", "experimental")
LEDGER_CLASSES = ("lab", "signed-test", "release")  # gate-ledger.CLASSES
_verdicts_spec = importlib.util.spec_from_file_location("decision_check_verdicts", HERE / "check-verdicts.py")
VERDICTS = importlib.util.module_from_spec(_verdicts_spec)
_verdicts_spec.loader.exec_module(VERDICTS)
TITLES = {"mac": "Mac", "mobile": "iPhone and iPad", "experimental": "Experimental (Linux)"}


def scope_rows(path=SCOPE_ROWS):
    return [line.strip() for line in Path(path).read_text().splitlines() if line.strip() and not line.startswith("#")]


def load(path, problems, what):
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        problems.append(f"{what}: cannot read {path} ({type(error).__name__})")
        return None
    if not isinstance(data, dict):
        problems.append(f"{what}: {path} is not a JSON object")
        return None
    return data


def same_commit(named, commit):
    """A full SHA equals the commit; an abbreviated one (7 or more hex digits, as device records allow) is its prefix."""
    return isinstance(named, str) and len(named) >= 7 and bool(re.fullmatch(r"[0-9a-f]+", named)) and commit.startswith(named)


def reason_text(value):
    """The trimmed reason of a waiver, or "" when it is not text: null, a number or a list in the JSON explains nothing."""
    return value.strip() if isinstance(value, str) else ""


def split_assignment(text, what, problems):
    key, sep, value = text.partition("=")
    if not sep or not key or not value:
        problems.append(f"{what}: expected NAME=VALUE, got {text!r}")
        return None, None
    return key, value


def keep_first(records, key, value, problems, what):
    """Keep one record per key. A second one is an input fault, whatever it says, so no order of the files hides a finding."""
    if key in records:
        problems.append(f"{what} is given more than once; name one file")
    else:
        records[key] = value


class Track:
    def __init__(self, name):
        self.name, self.problems, self.lines, self.withheld, self.waived = name, [], [], [], []
        self.counts = {status: 0 for status in STATUSES}
        self.present = False

    def verdict(self):
        if self.problems:
            return "invalid", "input fault: " + str(len(self.problems)) + " problem(s)"
        if self.withheld:
            return "withheld", "; ".join(self.withheld)
        if self.waived:
            return "pass-with-waivers", f"{len(self.waived)} waiver(s) in force"
        return "pass", ""


def ledger_findings(ledger, commit, os_name, track):
    where = f"Mac ledger for macOS {os_name}"
    if ledger.get("candidate") != commit:
        track.problems.append(f"{where} names commit {str(ledger.get('candidate'))[:12]}, not {commit[:12]}")
    if str(ledger.get("guestOS")) != os_name:
        track.problems.append(f"{where} is for macOS {ledger.get('guestOS')}")
    steps, omissions, tests = ledger.get("steps"), ledger.get("omissions"), ledger.get("tests")
    if not isinstance(steps, list) or not isinstance(omissions, list) or not isinstance(tests, list) or not isinstance(ledger.get("binaries"), dict):
        track.problems.append(f"{where} is not a gate ledger (steps, omissions, tests or binaries missing)")
        return
    if ledger.get("evidenceClass") not in LEDGER_CLASSES:
        track.problems.append(f"{where} has evidence class {ledger.get('evidenceClass')!r}; use " + ", ".join(LEDGER_CLASSES))
    bad = [s.get("name") for s in steps if s.get("exit") != 0]
    if not steps:
        track.withheld.append(f"macOS {os_name} ledger has no steps")
    if bad:
        track.withheld.append(f"macOS {os_name} ledger step(s) failed: " + ", ".join(map(str, bad)))
    if omissions:
        track.withheld.append(f"macOS {os_name} ledger omitted: " + ", ".join(str(o.get("name")) for o in omissions))
    if not tests:
        track.withheld.append(f"macOS {os_name} ledger lists no executed tests")
    failing = [t.get("name") for t in tests if t.get("failed") or not t.get("executed")]
    if failing:
        track.withheld.append(f"macOS {os_name} hosted tests failing or not executed: " + ", ".join(map(str, failing)))
    initial, final = ledger["binaries"].get("initial"), ledger["binaries"].get("final")
    if initial is None or final is None:
        track.withheld.append(f"macOS {os_name} ledger lacks initial and final binary digests")
    elif initial != final:
        track.withheld.append(f"macOS {os_name} binaries changed during the gate")
    track.lines.append(f"macOS {os_name} ledger: {len(steps)} step(s), class {ledger.get('evidenceClass')}, "
                       f"{len(omissions)} omission(s), began {ledger.get('began')}")


def evidence_problems(path, row, commit, os_name):
    """Why the verdict.json at `path` does not show that `row` passed for this commit and guest OS ([] when it does)."""
    try:
        record = json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        return [f"cannot read its verdict ({type(error).__name__})"]
    if not isinstance(record, dict):
        return ["its verdict is not a JSON object"]
    problems = VERDICTS.acceptance_errors(record, row) + VERDICTS.recorded_errors(record, os_name)
    if record.get("sourceCommit") != commit:
        problems.append(f"its verdict is of commit {str(record.get('sourceCommit'))[:12]}, not {commit[:12]}")
    return problems


def scope_findings(data, commit, os_name, rows, track, folder):
    where = f"scope status for macOS {os_name}"
    if data.get("commit") != commit:
        track.problems.append(f"{where} names commit {str(data.get('commit'))[:12]}, not {commit[:12]}")
    if str(data.get("guestOS")) != os_name:
        track.problems.append(f"{where} is for macOS {data.get('guestOS')}")
    given = data.get("rows")
    if not isinstance(given, dict):
        track.problems.append(f"{where} has no rows object")
        return
    counts, reasons = {status: [] for status in STATUSES}, {}
    for row in rows:
        entry = given.get(row)
        status = entry.get("status") if isinstance(entry, dict) else None
        if status is None:
            track.problems.append(f"{where}: row {row} has no status")
        elif status not in STATUSES:
            track.problems.append(f"{where}: row {row} has status {status!r}; use passed, failed, waived or unavailable")
        elif status == "waived" and not (reason := reason_text(entry.get("reason"))):
            track.problems.append(f"{where}: row {row} is waived without a reason in text")
        elif status == "passed" and not str(entry.get("evidence") or "").strip():
            track.withheld.append(f"macOS {os_name} row {row} is marked passed without evidence (the path of its verdict.json)")
        elif status == "passed" and (found := evidence_problems(folder / str(entry["evidence"]).strip(), row, commit, os_name)):
            track.problems.append(f"{where}: row {row} is marked passed, but " + "; ".join(found))
        else:
            counts[status].append(row)
            if status == "waived":
                reasons[row] = reason
    for extra in sorted(set(given) - set(rows)):
        track.problems.append(f"{where}: row {extra} is not a scope row")
    for status in STATUSES:
        track.counts[status] += len(counts[status])
    track.lines.append(f"macOS {os_name} scope rows: {len(rows)} rows, " + ", ".join(f"{len(counts[s])} {s}" for s in STATUSES)
                       + " (passed: with its verdict checked)")
    for row in counts["failed"]:
        track.withheld.append(f"macOS {os_name} row {row} failed")
    for row in counts["unavailable"]:
        track.withheld.append(f"macOS {os_name} row {row} unavailable")
    for row in counts["waived"]:
        track.waived.append(f"macOS {os_name} row {row}: {reasons[row]}")
        track.lines.append(f"  waived {row}: {reasons[row]}")


def mac_track(commit, ledgers, scopes, ledger_os, scope_os, rows):
    track = Track("mac")
    for os_name in ledger_os:
        if os_name not in ledgers:
            track.withheld.append(f"no gate ledger for macOS {os_name}")
    for os_name in scope_os:
        if os_name not in scopes:
            track.withheld.append(f"no scope status for macOS {os_name}")
    for os_name, data in sorted(ledgers.items()):
        ledger_findings(data, commit, os_name, track)
    for os_name, (data, folder) in sorted(scopes.items()):
        scope_findings(data, commit, os_name, rows, track, folder)
    return track


def checklist_problems(record, template):
    """Why the steps of a device record are not the checklist, each step exactly once ([] when they are)."""
    if type(record.get("format")) is not int or record["format"] != template["format"]:  # true == 1 in Python
        return [f"has format {record.get('format')!r}, but the checklist has format {template['format']}"]
    expected, ids = [step["id"] for step in template["steps"]], [step.get("id") for step in record["steps"]]
    found = (("lacks step(s)", [i for i in expected if i not in ids]),
             ("repeats step(s)", [i for i in expected if ids.count(i) > 1]),
             ("has step(s) that are not in the checklist:", [i for i in ids if i not in expected]))
    return [f"{what} " + ", ".join(map(str, which)) for what, which in found if which]


def mobile_track(commit, devices, waivers):
    track = Track("mobile")
    template = json.loads(DEVICE_TEMPLATE.read_text())
    for family in ("iphone", "ipad"):
        record = devices.get(family)
        if record is None:
            track.withheld.append(f"no {family} record")
            continue
        where = f"{family} record"
        if record.get("device") != family:
            track.problems.append(f"{where} is for {record.get('device')}")
        if not same_commit(record.get("candidate_sha"), commit):
            track.problems.append(f"{where} names commit {str(record.get('candidate_sha'))[:12]}, not {commit[:12]}")
        if record.get("tree_clean") is not True:
            track.problems.append(f"{where} was made from a working tree with uncommitted changes" if record.get("tree_clean") is False
                                  else f"{where} does not say whether its build came from a clean tree (made with --sha, without a build file)")
        steps = record.get("steps")
        if not isinstance(steps, list) or not steps:
            track.problems.append(f"{where} has no steps")
            continue
        track.problems += [f"{where} {problem}" for problem in checklist_problems(record, template)]
        counts = {status: [] for status in STATUSES}
        for step in steps:
            key = f"{family}:{step.get('id')}"
            status = DEVICE_STATUS.get(step.get("result"))
            if status is None:
                track.problems.append(f"{where}: step {step.get('id')} has no status (open)")
                continue
            if key in waivers:
                if status == "passed":
                    track.problems.append(f"waiver {key}: the step passed; nothing to waive")
                elif status == "failed":
                    track.problems.append(f"waiver {key}: a failed step cannot be waived")
                else:
                    status = "waived"
            counts[status].append(step["id"])
        for status in STATUSES:
            track.counts[status] += len(counts[status])
        track.lines.append(f"{family}: {record.get('model')}, {record.get('os')}, record of {record.get('date')}; {len(steps)} steps, "
                           + ", ".join(f"{len(counts[s])} {s}" for s in STATUSES))
        track.withheld += [f"{family} step {s} failed" for s in counts["failed"]]
        track.withheld += [f"{family} step {s} unavailable" for s in counts["unavailable"]]
        for step_id in counts["waived"]:
            reason = waivers[f"{family}:{step_id}"]
            track.waived.append(f"{family} step {step_id}: {reason}")
            track.lines.append(f"  waived {family}:{step_id}: {reason}")
    known = {f"{family}:{step.get('id')}" for family, record in devices.items() for step in record.get("steps") or []}
    track.problems += [f"waiver {key} names no step of a record that was read" for key in sorted(set(waivers) - known)]
    return track


def linux_track(commit, status, named, reason):
    track = Track("experimental")
    if status is None:
        track.withheld.append("no Linux status stated")
        return track
    if status not in STATUSES:
        track.problems.append(f"Linux status {status!r}; use passed, failed, waived or unavailable")
        return track
    if status in ("passed", "failed") and not named:
        track.problems.append(f"a Linux result of {status} must name the commit it was observed on (--linux-commit)")
    if named and not same_commit(named, commit):
        track.problems.append(f"Linux status names commit {named[:12]}, not {commit[:12]}")
    if status == "waived" and not (reason or "").strip():
        track.problems.append("Linux status is waived without a reason")
    track.counts[status] += 1
    track.lines.append(f"Linux: {status}" + (f" ({reason.strip()})" if reason and reason.strip() else ""))
    if status == "waived" and (reason or "").strip():
        track.waived.append(f"Linux: {reason.strip()}")
    elif status in ("failed", "unavailable"):
        track.withheld.append(f"Linux {status}")
    return track


def reviews(items, problems):
    """Dependency and licence reviews: stated apart, never folded into a verdict."""
    out = []
    for item in items:
        name, value = split_assignment(item, "review", problems)
        if name is None:
            continue
        status, _, reason = value.partition(":")
        if status not in STATUSES:
            problems.append(f"review {name}: status {status!r}; use passed, failed, waived or unavailable")
        elif status == "waived" and not reason.strip():
            problems.append(f"review {name} is waived without a reason")
        else:
            out.append((name, status, reason.strip()))
    return out


def build(args):
    """(tracks, review list, problems that belong to no track)."""
    loose = []
    if not COMMIT.fullmatch(args.commit):
        loose.append("--commit must be a full 40-hex lowercase commit SHA")
        return {}, [], loose
    ledgers, scopes, devices = {}, {}, {}
    mac_issues = Track("mac")
    for text in args.mac_ledger:
        os_name, path = split_assignment(text, "--mac-ledger", loose)
        data = load(path, mac_issues.problems, f"macOS {os_name} ledger") if path else None
        if data is not None and OS.fullmatch(os_name or ""):
            keep_first(ledgers, os_name, data, mac_issues.problems, f"macOS {os_name} ledger")
        elif data is not None:
            loose.append(f"--mac-ledger OS must be 26 or 27, got {os_name!r}")
    for text in args.scope:
        os_name, path = split_assignment(text, "--scope", loose)
        data = load(path, mac_issues.problems, f"macOS {os_name} scope status") if path else None
        if data is not None and OS.fullmatch(os_name or ""):
            keep_first(scopes, os_name, (data, Path(path).resolve().parent), mac_issues.problems, f"macOS {os_name} scope status")
        elif data is not None:
            loose.append(f"--scope OS must be 26 or 27, got {os_name!r}")
    mobile_issues = Track("mobile")
    for text in args.device:
        family, path = split_assignment(text, "--device", loose)
        data = load(path, mobile_issues.problems, f"{family} record") if path else None
        if data is not None and family in ("iphone", "ipad"):
            keep_first(devices, family, data, mobile_issues.problems, f"{family} record")
        elif data is not None:
            loose.append(f"--device must be iphone or ipad, got {family!r}")
    waivers = {}
    if args.waivers:
        data = load(args.waivers, mobile_issues.problems, "waivers")
        for item in (data or {}).get("waivers", []):
            ident, reason = str(item.get("id")), reason_text(item.get("reason"))
            if not reason:
                mobile_issues.problems.append(f"waiver {ident} has no reason in text")
            else:
                waivers[ident] = reason
    ledger_os = [x for x in args.mac_os.split(",") if x]
    scope_os = [x for x in args.scope_os.split(",") if x]
    if not ledger_os or not scope_os or not all(OS.fullmatch(x) for x in ledger_os + scope_os):  # an empty one requires no evidence
        loose.append("--mac-os and --scope-os each need 26, 27 or both")
        return {}, [], loose
    tracks = {
        "mac": mac_track(args.commit, ledgers, scopes, ledger_os, scope_os, scope_rows()),
        "mobile": mobile_track(args.commit, devices, waivers),
        "experimental": linux_track(args.commit, args.linux, args.linux_commit, args.linux_reason),
    }
    tracks["mac"].problems += mac_issues.problems
    tracks["mobile"].problems += mobile_issues.problems
    return tracks, reviews(args.review, loose), loose


def render(commit, tracks, review_list):
    out = [f"Decision record for commit {commit}", ""]
    for name in TRACKS:
        track = tracks[name]
        verdict, why = track.verdict()
        out.append(f"== {TITLES[name]}")
        out += ["  " + line for line in track.lines]
        out += ["  FAIL " + problem for problem in track.problems]
        out.append(f"  verdict: {verdict}" + (f" ({why})" if why else ""))
        out.append("")
    out.append("== Dependency and licence reviews (stated apart; not part of the verdicts above)")
    out += [f"  {n}: {s}" + (f" ({r})" if r else "") for n, s, r in review_list] or ["  none stated"]
    out += ["", "Owner sign-off:", ""]
    return "\n".join(out)


def as_json(commit, tracks, review_list):
    result = {"commit": commit, "verdicts": {}, "reviews": [dict(name=n, status=s, reason=r) for n, s, r in review_list], "ownerSignOff": ""}
    for name in TRACKS:
        track = tracks[name]
        verdict, why = track.verdict()
        result["verdicts"][name] = dict(verdict=verdict, why=why, problems=track.problems, withheld=track.withheld, waived=track.waived,
                                        counts=track.counts)
    return json.dumps(result, indent=2, sort_keys=True)


def main(argv=None):
    top = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = top.add_subparsers(dest="action", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("--commit", required=True)
    rec.add_argument("--mac-ledger", action="append", default=[], metavar="OS=FILE")
    rec.add_argument("--scope", action="append", default=[], metavar="OS=FILE")
    rec.add_argument("--device", action="append", default=[], metavar="iphone|ipad=FILE")
    rec.add_argument("--waivers")
    rec.add_argument("--linux")
    rec.add_argument("--linux-commit")
    rec.add_argument("--linux-reason")
    rec.add_argument("--review", action="append", default=[], metavar="NAME=STATUS[:REASON]")
    rec.add_argument("--mac-os", default="26,27", help="guest OS versions that need a gate ledger (default 26,27)")
    rec.add_argument("--scope-os", default="26", help="guest OS versions that need scope row statuses (default 26)")
    rec.add_argument("--json", action="store_true")
    tpl = sub.add_parser("scope-template")
    tpl.add_argument("--commit", required=True)
    tpl.add_argument("--guest-os", required=True, choices=("26", "27"))
    args = top.parse_args(argv)
    if not COMMIT.fullmatch(args.commit):
        print("decision: --commit must be a full 40-hex lowercase commit SHA", file=sys.stderr)
        return 2
    if args.action == "scope-template":
        rows = {row: {"status": None, "reason": "", "evidence": ""} for row in scope_rows()}
        print(json.dumps({"commit": args.commit, "guestOS": args.guest_os, "rows": rows}, indent=2))
        return 0
    tracks, review_list, loose = build(args)
    for problem in loose:
        print("FAIL " + problem, file=sys.stderr)
    if not tracks:
        return 1
    print(as_json(args.commit, tracks, review_list) if args.json else render(args.commit, tracks, review_list))
    return 1 if loose or any(t.problems for t in tracks.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
