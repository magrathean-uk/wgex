#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Gate ledger: binds Apple build and Mac VM evidence to one clean public commit. Records; does not build or start anything.

    gate-ledger.py begin  --ledger F --candidate SHA --class lab|signed-test|release --guest-os 26|27
    gate-ledger.py step   --ledger F --name N -- COMMAND...   run COMMAND, keep its exit (even non-zero) and log
    gate-ledger.py omit   --ledger F --name N --reason TEXT   a step skipped (offline, unavailable); never silent
    gate-ledger.py binaries --ledger F --label initial|final PATH...   SHA-256 of every file under PATH;
                                a name is recorded once per label, so two files of one name are refused
    gate-ledger.py tests  --ledger F --name N --log FILE      executed hosted tests (names and counts) from a test log
    gate-ledger.py verify --ledger F [--qualification --initial F0] [--require-tests N ...]

The three evidence classes stay apart: `lab` (a Lab build in the guest), `signed-test` (a signed test build) and `release`
(Release products, which must carry no Lab code); a ledger has one class and verify refuses a mix. A candidate is a full
commit SHA that a remote branch contains (a stranger can fetch it); HEAD must equal it and tracked files must be clean at
every step. Reports older than the ledger's begin are stale. A log that only built tests executed none. A suite recorded
more than once verifies only if every record of it passed: after a failure, begin a new ledger. Private artefacts
never enter the ledger: it holds names, exits, counts, versions and digests (12 hex).
Exit: 0 recorded/verified, 1 refused or verification failed, 2 usage.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
CLASSES = ("lab", "signed-test", "release")
SHA = re.compile(r"[0-9a-f]{40}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
DIGEST = 12
# Test result lines: XCTest, xcodebuild's per-case line and Swift Testing.
CASE = (re.compile(r"^Test [Cc]ase '(?:-\[)?([^']+?)\]?' (passed|failed)\b", re.M),
        re.compile(r"^[✔✘] Test \"?([^\"]+?)\"? (passed|failed)\b", re.M))
BUILD_ONLY = re.compile(r"TEST BUILD SUCCEEDED|BUILD FOR TESTING SUCCEEDED|build-for-testing", re.I)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run_text(argv, cwd=ROOT, failed=""):
    """Output of a read-only query; `failed` when it cannot start, times out or exits non-zero."""
    try:
        done = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return failed
    return (done.stdout + done.stderr).strip() if done.returncode == 0 else failed


def candidate_problems(sha, cwd=ROOT):
    """Why `sha` is not a clean public candidate here ([] when it is)."""
    if not SHA.fullmatch(sha or ""):
        return ["candidate must be a full 40-hex lowercase commit SHA (no tag, no branch name)"]
    problems = []
    if run_text(["git", "rev-parse", "HEAD"], cwd) != sha:
        problems.append("HEAD is not the candidate; check out the candidate commit")
    status = run_text(["git", "status", "--porcelain", "--untracked-files=no"], cwd, failed=None)  # empty output means clean
    if status is None:
        problems.append("git status failed; whether tracked files match the candidate is unknown")
    elif status:
        problems.append("tracked files differ from the candidate commit")
    if not run_text(["git", "branch", "--remotes", "--contains", sha], cwd):
        problems.append("no remote branch contains the candidate; it is not public")
    return problems


def environment():
    from_sw = {}
    for key, flag in (("productVersion", "-productVersion"), ("buildVersion", "-buildVersion")):
        from_sw[key] = run_text(["sw_vers", flag])
    return dict(macOS=from_sw, xcode=run_text(["xcodebuild", "-version"]).replace("\n", "; "),
                swift=(run_text(["swift", "--version"]).splitlines() or [""])[0],
                developerDir="CommandLineTools" if "CommandLineTools" in run_text(["xcode-select", "-p"]) else "Xcode")


def load(path):
    return json.loads(Path(path).read_text())


def save(path, ledger):
    temporary = Path(str(path) + ".next")
    temporary.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def begin(args):
    problems = candidate_problems(args.candidate)
    prereq = run_text([sys.executable, "-I", "-B", str(ROOT / "Tools/lab/prereq.py"), "--scope", "build"])
    if problems:
        return refuse(problems)
    path = Path(args.ledger)
    ledger = dict(schemaVersion=1, evidenceClass=args.klass, guestOS=args.guest_os, candidate=args.candidate, began=now(),
                  environment=environment(), prerequisites="met" if prereq else "not met (see prereq.py --scope build)",
                  steps=[], omissions=[], binaries={}, tests=[])
    if not prereq:
        return refuse(["prerequisites not met for the build scope; run Tools/lab/prereq.py --scope build"])
    try:
        with path.open("x") as handle:
            handle.write(json.dumps(ledger, indent=2, sort_keys=True) + "\n")
    except FileExistsError:
        return refuse(["%s exists; a ledger is never overwritten, begin a new one" % path.name])
    print("ledger: begun for %s (%s, macOS %s guest)" % (args.candidate[:12], args.klass, args.guest_os))
    return 0


def refuse(problems):
    for problem in problems:
        print("ledger: refused: " + problem, file=sys.stderr)
    return 1


def guard(ledger):
    return candidate_problems(ledger["candidate"])


def step(args):
    ledger = load(args.ledger)
    problems = guard(ledger)
    if problems:
        return refuse(problems)
    if any(item["name"] == args.name for item in ledger["steps"] + ledger["omissions"]):
        return refuse(["step name %s is already recorded" % args.name])
    log_dir = Path(str(args.ledger) + ".logs")
    log_dir.mkdir(exist_ok=True)
    started = now()
    with (log_dir / (args.name + ".log")).open("xb") as log:
        code = subprocess.run(args.command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=False).returncode
    digest = hashlib.sha256((log_dir / (args.name + ".log")).read_bytes()).hexdigest()[:DIGEST]
    ledger["steps"].append(dict(name=args.name, argv=args.command[:1] + ["..."] if args.redact_args else args.command, exit=code,
                                started=started, ended=now(), logDigest=digest))
    save(args.ledger, ledger)
    print("ledger: step %s exit %d" % (args.name, code))
    return 0 if code == 0 else code


def omit(args):
    ledger = load(args.ledger)
    ledger["omissions"].append(dict(name=args.name, reason=args.reason, at=now()))
    save(args.ledger, ledger)
    print("ledger: omission %s recorded" % args.name)
    return 0


def tree_digests(paths):
    """({name: digest}, [names that more than one file has]); a name is relative to the parent of its own PATH."""
    found, repeated = {}, set()
    for path in map(Path, paths):
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file() and not p.is_symlink())
        for item in files:
            name = str(item.relative_to(path.parent))
            if name in found:
                repeated.add(name)
            found[name] = hashlib.sha256(item.read_bytes()).hexdigest()[:DIGEST]
    return found, sorted(repeated)


def binaries(args):
    ledger = load(args.ledger)
    problems = guard(ledger)
    if problems:
        return refuse(problems)
    found, repeated = tree_digests(args.paths)
    if not found:
        return refuse(["no files under the given paths"])
    if repeated:
        return refuse(["more than one given file is named %s; give the folders that hold them instead" % ", ".join(repeated)])
    recorded = ledger["binaries"].setdefault(args.label, {})
    overlap = sorted(found.keys() & recorded.keys())
    if overlap:
        return refuse(["already recorded as %s: %s" % (args.label, ", ".join(overlap))])
    recorded.update(found)
    save(args.ledger, ledger)
    print("ledger: %d digest(s) recorded as %s" % (len(found), args.label))
    return 0


def parse_tests(text):
    """({name: passed?}, source) from a test log. build-for-testing output alone yields no names."""
    results = {}
    for pattern in CASE:
        for name, outcome in pattern.findall(text):
            results[name] = results.get(name, True) and outcome == "passed"
    return results


def tests(args):
    ledger = load(args.ledger)
    log = Path(args.log)
    if not log.is_file():
        return refuse(["test log missing"])
    if log.stat().st_mtime < datetime.fromisoformat(ledger["began"]).timestamp() - 1:
        return refuse(["stale report: %s is older than the ledger's begin" % log.name])
    text = log.read_text(errors="replace")
    results = parse_tests(text)
    if not results:
        why = "the log only built the tests (build-for-testing is not execution)" if BUILD_ONLY.search(text) else "no executed test names in the log"
        return refuse([why])
    failed = sorted(name for name, passed in results.items() if not passed)
    ledger["tests"].append(dict(name=args.name, executed=len(results), failed=len(failed), failedNames=failed, names=sorted(results),
                                logDigest=hashlib.sha256(text.encode()).hexdigest()[:DIGEST]))
    save(args.ledger, ledger)
    print("ledger: %s executed %d tests, %d failed" % (args.name, len(results), len(failed)))
    return 0


def verify_problems(ledger, qualification=False, initial=None, required=()):
    problems = list(guard(ledger))
    if ledger.get("evidenceClass") not in CLASSES:
        problems.append("evidenceClass must be one of " + ", ".join(CLASSES))
    for item in ledger["steps"]:
        if item["exit"] != 0:
            problems.append("step %s exited %d" % (item["name"], item["exit"]) + ("" if qualification else " (recorded)"))
    initial_digests, final_digests = ledger["binaries"].get("initial"), ledger["binaries"].get("final")
    if initial_digests is None or final_digests is None:
        problems.append("binary digests need both an initial and a final label")
    elif initial_digests != final_digests:
        problems.append("binaries changed during the gate: " + ", ".join(sorted(k for k in set(initial_digests) | set(final_digests)
                                                                              if initial_digests.get(k) != final_digests.get(k))))
    for name in required:
        match = [item for item in ledger["tests"] if item["name"] == name]
        if not match or any(item["executed"] < 1 or item["failed"] for item in match):
            problems.append("hosted tests %s: not executed or failing" % name)
    if qualification:
        if ledger["omissions"]:
            problems.append("qualification may not omit steps: " + ", ".join(item["name"] for item in ledger["omissions"]))
        if initial is None:
            problems.append("qualification needs the initial ledger (--initial)")
        else:
            if initial["candidate"] != ledger["candidate"]:
                problems.append("candidate differs from the initial ledger")
            if initial["evidenceClass"] != ledger["evidenceClass"] or initial["guestOS"] != ledger["guestOS"]:
                problems.append("evidence class or guest OS differs from the initial ledger")
            if datetime.fromisoformat(ledger["began"]) <= datetime.fromisoformat(initial["began"]):
                problems.append("qualification is not later than the initial ledger")
            missing = sorted({item["name"] for item in initial["steps"] + initial["omissions"]} - {item["name"] for item in ledger["steps"]})
            if missing:
                problems.append("the full gate was not repeated; missing: " + ", ".join(missing))
    return problems


def verify(args):
    ledger = load(args.ledger)
    initial = load(args.initial) if args.initial else None
    problems = verify_problems(ledger, args.qualification, initial, args.require_tests or ())
    if problems:
        return refuse(problems)
    print("ledger: verified %s for %s" % (args.ledger, ledger["candidate"][:12]))
    return 0


def parser():
    top = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = top.add_subparsers(dest="command_name", required=True)
    for name in ("begin", "step", "omit", "binaries", "tests", "verify"):
        p = sub.add_parser(name)
        p.add_argument("--ledger", required=True)
        if name == "begin":
            p.add_argument("--candidate", required=True)
            p.add_argument("--class", dest="klass", choices=CLASSES, required=True)
            p.add_argument("--guest-os", choices=("26", "27"), required=True)
        if name in ("step", "omit", "tests"):
            p.add_argument("--name", required=True, type=lambda v: v if NAME.fullmatch(v) else top.error("bad --name"))
        if name == "step":
            p.add_argument("--redact-args", action="store_true", help="keep only the program name in the ledger")
            p.add_argument("command", nargs=argparse.REMAINDER)
        if name == "omit":
            p.add_argument("--reason", required=True)
        if name == "binaries":
            p.add_argument("--label", choices=("initial", "final"), required=True)
            p.add_argument("paths", nargs="+")
        if name == "tests":
            p.add_argument("--log", required=True)
        if name == "verify":
            p.add_argument("--qualification", action="store_true")
            p.add_argument("--initial")
            p.add_argument("--require-tests", action="append")
    return top


def main(argv=None):
    args = parser().parse_args(argv)
    if args.command_name == "step":
        args.command = args.command[1:] if args.command[:1] == ["--"] else args.command  # later ones belong to the command
        if args.command[:1] in ([], ["--"]):
            parser().error("step needs a command after --")
    return dict(begin=begin, step=step, omit=omit, binaries=binaries, tests=tests, verify=verify)[args.command_name](args)


if __name__ == "__main__":
    sys.exit(main())
