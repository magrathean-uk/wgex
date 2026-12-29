#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The judge of `just lab diag` (issue 14): diagnostics export and Save Log through the real app, in the guest.

The guest steps observe and the host driver writes what it saw as `key: value` lines (the record). This tool reads the
record, and for a saved archive the archive itself, and prints one line per check, `name: ok` or `name: FAIL detail`,
exiting 1 when any check fails. A fact the record does not hold is a FAIL ("not observed"), never a pass.

    diag.py cases                        the case names with their expected outcome
    diag.py plan --case C [--out DIR]    the steps of one case and what a pass is
    diag.py judge --case C --record FILE [--archive ZIP]

Synthetic data only. The record holds counts, names and fixed sentences: never key material (the guest scan prints a
label, never a value).
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import zipfile
from datetime import datetime, timezone

# Fixed sentences of the product (MacStrings): the clear message a failed save must show.
ARCHIVE_NOT_SAVED = "The diagnostics archive could not be saved. Nothing was written."
LOG_NOT_SAVED = "The log could not be saved."
RING_CAPACITY = 4096  # LogRing.capacity: more status lines than this must have wrapped the ring
SECTION_LIMIT = 1 << 20  # DaemonDiagnosticsAdapter: a section over 1 MiB is unavailable
REPLY_LINE_CAP = 512  # DaemonDiagnosticsAdapter.collectLogs: lines one export carries
KINDS = ("systemInfo", "profileSummaries", "pf", "routes", "dns", "provider")
# Packages/WGEXDiagnostics DiagnosticsBundleBuilder: a section that was left out is named in the manifest as
# "KIND: unavailable (REASON)" ("sections: unavailable (unreadable)" when a whole source failed) and its file holds one sentence.
SECTION_NOTE = re.compile(r"^(systemInfo|profileSummaries|pf|routes|dns|provider|sections): unavailable \((unreadable|too-large|tool-failed)\)$")
# When log lines were left out, one note states the same count as omittedLogLines.
LOG_NOTE = re.compile(r"^logs: (\d+) oldest log lines were left out to stay within the size limit$")


def fixed_sentence(reason):
    return f"This section was unavailable ({reason}); the rest of the archive is complete."
TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z")
FAILED_LINE = re.compile(r"Tunnel status changed: failed, reason ")
TEMP_NAME = re.compile(r"^\.wgex-|\.sb-|\.tmp$|^\..*\.tmp")

# archive: complete | partial-logs | partial-section | none | cancelled | None (not attempted); log: saved | none | cancelled | None
CASES = {
    "complete": dict(archive="complete", log=None, dest="normal", steps=("failconnect",),
                     doc="export after a failed connection: archive complete"),
    "restart": dict(archive="complete", log=None, dest="normal", steps=("failconnect", "restart", "failconnect"),
                    doc="export after a daemon kill and restart: archive complete, the manifest names the new start"),
    "ring-wrap": dict(archive="partial-logs", log=None, dest="normal", steps=("churn",),
                      doc="export after more than 4096 log lines: archive partial, the note says oldest lines were left out"),
    "section-oversize": dict(archive="partial-section", log=None, dest="normal", steps=("oversize",),
                             doc="export with an unreadable system section: archive partial, the note and a fixed sentence name it"),
    "low-space": dict(archive="none", log="none", dest="low-space", steps=(),
                      doc="save to a nearly full disk image: no archive, a clear message, old export intact, no temp file"),
    "readonly": dict(archive="none", log="none", dest="readonly", steps=(),
                     doc="save to a read-only volume: no archive, old export intact, no temp file"),
    "denied": dict(archive="none", log="none", dest="denied", steps=(),
                   doc="save to a folder that refuses writes: no archive, old export intact, no temp file"),
    "cancelled": dict(archive="cancelled", log="cancelled", dest="normal", steps=(),
                      doc="cancel the save panel: nothing written, no message, no temp file"),
    "save-log": dict(archive=None, log="saved", dest="normal", steps=("failconnect",),
                     doc="Save Log writes a readable text file with the events, free of key material"),
}
# Checks the tooling cannot make; asked for by name they fail with the reason instead of passing.
UNAVAILABLE = {
    "redaction-setup": "redaction cannot be made to fail from outside the product: no lab seam (see WORKER-NOTES.md)",
}


class Checks:
    def __init__(self):
        self.items = []

    def add(self, name, ok, detail=""):
        self.items.append((name, bool(ok), detail))

    def lines(self):
        return [f"{n}: ok" if ok else f"{n}: FAIL {d}".rstrip() for n, ok, d in self.items]

    @property
    def failed(self):
        return any(not ok for _, ok, _ in self.items)


def parse_record(text):
    """key: value lines; the last value of a key wins; `scan-hit` keeps every line."""
    record, hits = {}, []
    for line in text.splitlines():
        key, sep, value = line.partition(": ")
        if not sep or not re.fullmatch(r"[a-z][a-z0-9-]*", key):
            continue
        if key == "scan-hit":
            hits.append(value)
        record[key] = value.strip()
    record["scan-hit"] = hits
    return record


def number(record, key):
    value = record.get(key)
    return int(value) if value is not None and re.fullmatch(r"-?\d+", value) else None


def epoch(record, key):
    try:
        return float(record[key])
    except (KeyError, ValueError):
        return None


def zip_files(blob):
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        # Reading a member to its end checks its CRC. By entry, not by name: a name used twice would read the last one twice.
        return {info.filename: archive.read(info) for info in archive.infolist()}


def archive_checks(checks, blob, expected, record, case):
    """The archive itself: structure, manifest, log lines, and the outcome the case expects."""
    try:
        files = zip_files(blob)
        manifest = json.loads(files["manifest.json"])
    except (zipfile.BadZipFile, KeyError, ValueError) as error:
        checks.add("archive-opens", False, f"{type(error).__name__}: {error}")
        return
    checks.add("archive-opens", True)
    shape = (isinstance(manifest, dict) and manifest.get("version") == 1 and isinstance(manifest.get("partial"), bool)
             and isinstance(manifest.get("notes"), list) and all(isinstance(n, str) for n in manifest["notes"])
             and type(manifest.get("omittedLogLines")) is int and manifest["omittedLogLines"] >= 0  # a JSON true is an int here
             and isinstance(manifest.get("entries"), list))
    checks.add("manifest-shape", shape, "manifest.json lacks version, partial, notes, omittedLogLines or entries, or one is not valid")
    if not shape:
        return
    listed = {}
    for entry in manifest["entries"]:
        listed[entry.get("name")] = entry.get("sha256")
    wrong = sorted(n for n, digest in listed.items() if n not in files or hashlib.sha256(files[n]).hexdigest() != digest)
    unlisted = sorted(set(files) - set(listed) - {"manifest.json"})
    checks.add("manifest-hashes", not wrong and not unlisted, f"mismatch: {wrong}; not listed: {unlisted}")
    partial, notes, omitted = manifest["partial"], manifest["notes"], manifest["omittedLogLines"]
    logs = [n for n in notes if n.startswith("logs:")]
    stated = [match.group(1) if (match := LOG_NOTE.fullmatch(n)) else None for n in logs]
    checks.add("omission-note-agrees", stated == ([str(omitted)] if omitted else []),
               f"omittedLogLines={omitted}, log notes={len(logs)}, counts stated in the fixed wording: {[c for c in stated if c]}")
    if expected == "complete":
        checks.add("outcome-complete", not partial and not notes and omitted == 0,
                   f"partial={partial} notes={len(notes)} omittedLogLines={omitted}")
        checks.add("sections-present", any(n.startswith("sections/") for n in files), "no system section in the archive")
    elif expected == "partial-logs":
        checks.add("outcome-partial-logs", partial and bool(logs) and omitted > 0,
                   f"partial={partial} log notes={len(logs)} omittedLogLines={omitted}")
    elif expected == "partial-section":
        section_checks(checks, files, manifest)
    log_checks(checks, files, manifest, record, case)


def section_checks(checks, files, manifest):
    """A pf section over 1 MiB: the adapter labels it `pf: unavailable (too-large)`, labels routes and dns `unreadable` (they are
    not collected when pf is unavailable) and each file holds only the fixed sentence of its reason."""
    notes = manifest["notes"]
    labelled = {}
    odd = []
    for note in notes:
        match = SECTION_NOTE.match(note)
        if match:
            labelled[match.group(1)] = match.group(2)
        elif not LOG_NOTE.match(note):
            odd.append(note[:60])
    checks.add("outcome-partial-section", manifest["partial"] and bool(labelled), f"partial={manifest['partial']}; no note names a section")
    checks.add("notes-use-fixed-words", not odd, f"notes outside the product's fixed wording: {odd}")
    checks.add("pf-labelled-too-large", labelled.get("pf") == "too-large", f"pf note reason: {labelled.get('pf', 'no pf note')}")
    wrong = {k: labelled.get(k) for k in ("routes", "dns") if labelled.get(k) != "unreadable"}
    checks.add("skipped-sections-labelled", not wrong, f"routes and dns are labelled unreadable when pf is unavailable; found {wrong}")
    sections = {n: d for n, d in files.items() if n.startswith("sections/")}
    mismatched = []
    for kind, reason in labelled.items():
        named = [n for n in sections if re.fullmatch(rf"sections/\d+-{kind}-\d+\.txt", n)] if kind != "sections" else [
            n for n in sections if n.endswith("-unavailable.txt")]
        if not named or any(sections[n] != fixed_sentence(reason).encode() for n in named):
            mismatched.append(kind)
    checks.add("section-fixed-note", not mismatched, f"no file holds exactly the fixed sentence for: {mismatched}")
    leaked = [n for n, d in sections.items() if b"block drop" in d or b"label" in d]
    checks.add("section-no-raw-output", not leaked, f"raw firewall text in {leaked}")
    checks.add("section-bounded", all(len(d) <= SECTION_LIMIT for d in sections.values()), "a section is over 1 MiB")


def log_checks(checks, files, manifest, record, case):
    names = sorted(n for n in files if n.startswith("logs/"))
    checks.add("logs-present", bool(names), "the archive has no logs/ file although logs were included")
    lines, problem = [], ""
    for name in names:
        try:
            rows = json.loads(files[name])
            assert isinstance(rows, list)
            for row in rows:
                assert isinstance(row["date"], int) and isinstance(row["time"], str)
                assert isinstance(row["category"], str) and isinstance(row["message"], str)
            lines += rows
        except (ValueError, AssertionError, KeyError, TypeError):
            problem = f"{name} is not a list of time/date/category/message records"
    checks.add("log-lines-valid", bool(lines) and not problem, problem or "no log lines")
    if not lines or problem:
        return
    dates = [row["date"] for row in lines]
    checks.add("log-order", dates == sorted(dates), "timestamps go backwards")
    skewed = [row["time"] for row in lines if not TIME.fullmatch(row["time"]) or abs(parse_time(row["time"]) - row["date"]) > 1]
    checks.add("log-time-matches", not skewed, f"{len(skewed)} line(s) whose time text and date differ or are not UTC milliseconds")
    odd = [i for i, row in enumerate(lines) if not row["message"].strip() or any(ord(c) < 32 for c in row["message"])]
    checks.add("log-readable", not odd, f"{len(odd)} empty or control-character message(s)")
    began, ended = epoch(record, "case-start-epoch"), epoch(record, "export-epoch")
    if ended is not None:
        checks.add("log-not-from-the-future", dates[-1] / 1000 <= ended + 2, "a line is newer than the export")
    else:
        checks.add("log-not-from-the-future", False, "export-epoch not observed")
    wanted = CASES[case]["steps"]
    if "failconnect" in wanted:
        stamp = epoch(record, "restart-epoch") if "restart" in wanted else began
        after = [r for r in lines if stamp is not None and r["date"] / 1000 >= stamp - 2 and FAILED_LINE.search(r["message"])]
        checks.add("failed-connect-recorded", bool(after), "no 'Tunnel status changed: failed, reason ...' line from this run")
    if "restart" in wanted:
        started, restarted = manifest_time(manifest.get("collectorStartedAt")), epoch(record, "restart-epoch")
        ok = started is not None and restarted is not None and started >= restarted - 2
        checks.add("restart-boundary", ok, "collectorStartedAt is missing or earlier than the daemon restart")
        early = [r for r in lines if started is not None and r["date"] / 1000 < started - 1.5]
        checks.add("restart-no-older-lines", started is not None and not early, f"{len(early)} line(s) from before the restart")
    if "churn" in wanted:
        seen = number(record, "ring-status-lines")
        checks.add("ring-wrapped", seen is not None and seen > RING_CAPACITY,
                   f"status lines produced: {record.get('ring-status-lines', 'not observed')}, need more than {RING_CAPACITY}")
        checks.add("log-bounded", len(lines) <= REPLY_LINE_CAP, f"{len(lines)} lines in one export, cap {REPLY_LINE_CAP}")
        recent = ended is not None and dates[-1] / 1000 >= ended - 120
        checks.add("log-newest-kept", recent, "the newest line is not from the last two minutes before the export")


def parse_time(text):
    return int(datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp() * 1000 + 0.5) if TIME.fullmatch(text) else -(10**18)


def manifest_time(text):
    return parse_time(text) / 1000 if isinstance(text, str) and TIME.fullmatch(text) else None


def attempt_none(checks, record, prefix, case, message):
    """Nothing may be written: no file at the target, no temp file, the old export untouched, a clear message."""
    panel = record.get(f"{prefix}-panel")
    ui = record.get(f"{prefix}-ui")
    checks.add(f"{prefix}-target-absent", record.get(f"{prefix}-target") == "absent", f"target is {record.get(f'{prefix}-target', 'not observed')}")
    refused = panel == "refused" and case in ("readonly", "denied")
    if case == "cancelled":
        checks.add(f"{prefix}-cancelled", panel == "cancelled" and ui in ("idle", "none"), f"panel={panel} ui={ui}")
    elif refused:
        checks.add(f"{prefix}-refused-by-panel", True)
    else:
        shown = record.get(f"{prefix}-message", "")
        checks.add(f"{prefix}-clear-message", panel == "saved" and ui == "error" and message in shown,
                   f"panel={panel} ui={ui} message={shown!r}")
    checks.add(f"{prefix}-no-temp-file", record.get(f"{prefix}-temp-files") == "0", f"temp files: {record.get(f'{prefix}-temp-files', 'not observed')}")
    checks.add(f"{prefix}-old-export-intact", record.get(f"{prefix}-old-export") == "intact", f"old export: {record.get(f'{prefix}-old-export', 'not observed')}")


def scan_checks(checks, record, name):
    files, keys, hits = number(record, "scan-files"), number(record, "scan-keys"), number(record, "scan-hits")
    if None in (files, keys, hits):
        checks.add(name, False, "the guest scan did not report")
    elif keys < 1 or files < 1:
        checks.add(name, False, f"nothing to compare: {files} file(s), {keys} lab key(s); import a lab profile first")
    else:
        found = "; ".join(record["scan-hit"][:5])
        checks.add(name, hits == 0, f"{hits} hit(s): {found}")


def judge(case, record, archive=None):
    spec, checks = CASES[case], Checks()
    dest = spec["dest"]
    if dest == "low-space":
        free = number(record, "dest-free-kib")
        checks.add("precondition-volume-full", free is not None and free <= 4, f"free space {record.get('dest-free-kib', 'not observed')} KiB")
    if dest in ("readonly", "denied"):
        checks.add("precondition-refuses-writes", record.get("dest-writable") == "no", f"writable: {record.get('dest-writable', 'not observed')}")
    if "oversize" in spec["steps"]:
        size = number(record, "pf-section-bytes")
        checks.add("precondition-section-over-limit", size is not None and size > SECTION_LIMIT, f"pf section {record.get('pf-section-bytes', 'not observed')} bytes")
    if "churn" in spec["steps"] and "ring-status-lines" not in record:
        checks.add("ring-count-readable", False, "the daemon's status lines could not be counted")
    if "failconnect" in spec["steps"]:
        checks.add("connect-failed", record.get("connect-result") == "failed", f"connect result: {record.get('connect-result', 'not observed')}")
    expected = spec["archive"]
    if expected in ("complete", "partial-logs", "partial-section"):
        checks.add("archive-saved", record.get("archive-panel") == "saved" and record.get("archive-ui") == "saved" and record.get("archive-target") == "present",
                   f"panel={record.get('archive-panel')} ui={record.get('archive-ui')} target={record.get('archive-target')}")
        checks.add("archive-no-temp-file", record.get("archive-temp-files") == "0", f"temp files: {record.get('archive-temp-files', 'not observed')}")
        if archive is None:
            checks.add("archive-opens", False, "no archive was fetched")
        else:
            archive_checks(checks, archive, expected, record, case)
        scan_checks(checks, record, "archive-key-scan")
    elif expected in ("none", "cancelled"):
        attempt_none(checks, record, "archive", case, ARCHIVE_NOT_SAVED)
    if spec["log"] == "saved":
        size, failed = number(record, "log-target-bytes"), number(record, "log-failed-lines")
        checks.add("log-saved", record.get("log-panel") == "saved" and record.get("log-target") == "present" and size is not None and size > 0,
                   f"panel={record.get('log-panel')} target={record.get('log-target')} bytes={record.get('log-target-bytes')}")
        checks.add("log-readable-text", record.get("log-text") == "utf8", f"text check: {record.get('log-text', 'not observed')}")
        checks.add("log-has-failure", failed is not None and failed > 0,
                   f"lines that mention the failed connection: {record.get('log-failed-lines', 'not observed') or 'unreadable'}")
        checks.add("log-no-temp-file", record.get("log-temp-files") == "0", f"temp files: {record.get('log-temp-files', 'not observed')}")
        scan_checks(checks, record, "log-key-scan")
    elif spec["log"] in ("none", "cancelled"):
        attempt_none(checks, record, "log", case, LOG_NOT_SAVED)
    return checks


def plan(case, out):
    spec = CASES[case]
    steps = ["preflight: app installed, lab profiles imported, tunnel idle, daemon answering"]
    labels = dict(failconnect="bring up the failing profile until it fails, then down", restart="kill and restart the daemon (launchctl kickstart -k)",
                  churn="up/down cycles until more than %d status lines were produced" % RING_CAPACITY,
                  oversize="load a firewall ruleset over 1 MiB into the product anchor so the pf section is unreadable")
    steps.append(f"destination: {spec['dest']} (old export seeded, state read back)")
    steps += [labels[s] for s in spec["steps"]]
    if spec["archive"]:
        steps.append("export through Help > Export Diagnostics... (the app's sheet and save panel): " + spec["archive"])
    if spec["log"]:
        steps.append("Save Log on the Log page: " + spec["log"])
    steps.append("read the destination back, unpack and scan for the lab keys (in the guest), judge")
    return [f"case {case}: {spec['doc']}", *("  " + s for s in steps), f"  evidence in {out}"]


def main(argv=None):
    top = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = top.add_subparsers(dest="action", required=True)
    sub.add_parser("cases")
    three = sub.add_parser("spec")
    three.add_argument("--case", required=True)
    one = sub.add_parser("plan")
    one.add_argument("--case", required=True)
    one.add_argument("--out", default="DIR")
    two = sub.add_parser("judge")
    two.add_argument("--case", required=True)
    two.add_argument("--record", required=True)
    two.add_argument("--archive")
    args = top.parse_args(argv)
    if args.action == "cases":
        print("\n".join(f"{name}: {spec['doc']}" for name, spec in CASES.items()))
        print("\n".join(f"{name}: unavailable, {why}" for name, why in UNAVAILABLE.items()))
        return 0
    if args.case in UNAVAILABLE:
        print(f"{args.case}: FAIL cannot be made: {UNAVAILABLE[args.case]}")
        return 1
    if args.case not in CASES:
        print(f"diag: unknown case {args.case}", file=sys.stderr)
        return 2
    if args.action == "spec":
        spec = CASES[args.case]
        print(f"steps={' '.join(spec['steps'])}\ndest={spec['dest']}\narchive={spec['archive'] or '-'}\nlog={spec['log'] or '-'}")
        return 0
    if args.action == "plan":
        print("\n".join(plan(args.case, args.out)))
        return 0
    record = parse_record(Path(args.record).read_text(errors="replace"))
    blob = Path(args.archive).read_bytes() if args.archive and Path(args.archive).is_file() else None
    checks = judge(args.case, record, blob)
    print("\n".join(checks.lines()))
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main())
