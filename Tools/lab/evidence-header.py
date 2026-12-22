#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Evidence header: binds one evidence set to one public revision (issue #5).

Prints the git revision, the Lab build receipt hash, the guest OS build, the lab fixtures in force and the UTC time, after checking that the receipt matches
this checkout and bundle. Refuses on a dirty tree, so a header never names a revision the evidence was not produced from.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
VM = re.compile(r"macos(26|27)-wgex(-[a-zA-Z0-9_-]+)?")
VERSION = re.compile(r"[0-9]+\.[0-9]+(\.[0-9]+)?")
BUILD = re.compile(r"[0-9A-Za-z]{3,12}")
COMMIT = re.compile(r"[0-9a-f]{40}")
FIXTURE = re.compile(r"[a-z][a-z0-9-]{0,40}")


def acceptance():
    spec = importlib.util.spec_from_file_location("check_verdicts", Path(__file__).with_name("check-verdicts.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def published(root):
    """True or False when origin/main is known, None when this clone cannot tell."""
    git = lambda *args: subprocess.run(["git", *args], cwd=root, capture_output=True, check=False)
    if git("rev-parse", "--verify", "--quiet", "origin/main").returncode:
        return None
    return git("merge-base", "--is-ancestor", "HEAD", "origin/main").returncode == 0


ADMIN = {"system-dialog": "system dialog", "lab-fixture": "lab fixture"}


def header(app, vm, version, build, admin, root=ROOT, allow_dirty=False, require_published=False, checker=None, fixtures=(),
           now=None):
    # Guest values come from the guest: one plain token each, so a line can never be added to the header.
    if not (VM.fullmatch(vm) and VERSION.fullmatch(version) and BUILD.fullmatch(build) and all(map(FIXTURE.fullmatch, fixtures))):
        raise ValueError("guest identity is not in the expected form")
    if admin not in ADMIN:  # no default: evidence must always say which way admin steps were authorised
        raise ValueError("admin authorisation must be system-dialog or lab-fixture")
    checker = checker or acceptance()
    revision = checker.git("rev-parse", "HEAD", root=root)
    dirty = bool(checker.git("status", "--porcelain", "--untracked-files=no", root=root))
    if not COMMIT.fullmatch(revision):
        raise ValueError("no git revision")
    if dirty and not allow_dirty:
        raise ValueError("working tree has uncommitted changes; commit first, evidence must bind to one revision")
    receipt = checker.inspect_build(app, root)  # receipt matches the checkout and the bundle, or this raises
    digest = hashlib.sha256(checker.receipt_path(app).read_bytes()).hexdigest()
    public = published(root)
    if require_published and public is not True:
        raise ValueError("revision is not on origin/main")
    state = {True: "on origin/main", False: "not on origin/main", None: "unknown"}[public]
    return "\n".join((
        "# wgex-lab-evidence v1",
        "git-revision: " + revision,
        "git-tree: " + ("dirty" if dirty else "clean"),
        "git-published: " + state,
        "build-source-commit: " + receipt["sourceCommit"],
        "build-receipt-sha256: " + digest,
        "guest-vm: " + vm,
        "guest-os: %s (%s)" % (version, build),
        # Lab fixtures in force in the guest when the file was written ("none" says so), never a static copy.
        "lab-fixtures: " + (", ".join(sorted(fixtures)) or "none"),
        "admin authorisation: " + ADMIN[admin],
        # Taken now, when the evidence file is written: each file carries its own time.
        "written-utc: " + (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, required=True)
    parser.add_argument("--vm", required=True)
    parser.add_argument("--guest-version", required=True)
    parser.add_argument("--guest-build", required=True)
    parser.add_argument("--fixture", action="append", default=[], help="lab fixture in force in the guest (repeatable)")
    parser.add_argument("--admin-authorisation", choices=sorted(ADMIN), required=True)
    parser.add_argument("--allow-dirty", action="store_true")
    parser.add_argument("--require-published", action="store_true")
    args = parser.parse_args(argv)
    try:
        sys.stdout.write(header(args.app, args.vm, args.guest_version, args.guest_build, args.admin_authorisation,
                                allow_dirty=args.allow_dirty, fixtures=args.fixture, require_published=args.require_published))
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        print("evidence-header: " + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
