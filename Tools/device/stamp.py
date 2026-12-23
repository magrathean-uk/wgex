#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The build file of a device build: which revision WGEX.app came from, whether that tree was clean, and a digest of the app.

    stamp.py write  --app WGEX.app --revision SHA --tree clean|dirty   after `just device build`
    stamp.py verify --app WGEX.app                                     before `just device install`

The version and build number are the same for many builds, so the acceptance record (record.py) reads this file instead of
asking Git, which only knows what is checked out now. It lies beside the app, as WGEX.app.device-build.json.
"""
import argparse
import hashlib
import json
import os
import plistlib
import re
import sys
from pathlib import Path

REVISION = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")


class Mismatch(Exception):
    pass


def stamp_path(app):
    return Path(str(app).rstrip("/") + ".device-build.json")


def app_digest(app):
    """SHA-256 over every file of the bundle: its path in the bundle and its bytes, in a fixed order."""
    app = Path(app)
    files = sorted(path for path in app.rglob("*") if path.is_symlink() or path.is_file()) if app.is_dir() else []
    if not files:
        raise Mismatch(f"no app at {app}; run 'just device build'")
    digest = hashlib.sha256()
    for path in files:
        content = os.readlink(path).encode() if path.is_symlink() else path.read_bytes()
        digest.update(path.relative_to(app).as_posix().encode() + b"\0" + hashlib.sha256(content).digest())
    return digest.hexdigest()


def write(app, revision, clean):
    if not REVISION.fullmatch(revision):
        raise Mismatch("the revision must be a full commit SHA")
    with open(Path(app) / "Info.plist", "rb") as handle:
        info = plistlib.load(handle)
    stamp = {"revision": revision, "tree_clean": clean, "app_digest": app_digest(app),
             "version": str(info.get("CFBundleShortVersionString", "")), "build": str(info.get("CFBundleVersion", ""))}
    target = stamp_path(app)
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(json.dumps(stamp, indent=2, sort_keys=True) + "\n")
    os.replace(temporary, target)
    return stamp


def verified(app):
    """The build file of `app`, once the app is still the one it was written for."""
    path = stamp_path(app)
    try:
        stamp = json.loads(path.read_text())
    except (OSError, ValueError):
        raise Mismatch(f"no readable build file {path.name} beside the app; it was not built with 'just device build'") from None
    if not (isinstance(stamp, dict) and REVISION.fullmatch(str(stamp.get("revision"))) and isinstance(stamp.get("tree_clean"), bool)
            and DIGEST.fullmatch(str(stamp.get("app_digest")))):
        raise Mismatch(f"the build file {path.name} is damaged; run 'just device build' again")
    if app_digest(app) != stamp["app_digest"]:
        raise Mismatch("the app is not the one that 'just device build' made (rebuilt or changed since); run 'just device build' again")
    return stamp


def describe(stamp):
    return f"revision {stamp['revision'][:12]} ({'clean' if stamp['tree_clean'] else 'dirty'} tree), app digest {stamp['app_digest'][:12]}"


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("write", "verify"):
        action = sub.add_parser(name)
        action.add_argument("--app", required=True, type=Path)
        if name == "write":
            action.add_argument("--revision", required=True)
            action.add_argument("--tree", required=True, choices=("clean", "dirty"))
    args = parser.parse_args(argv)
    try:
        stamp = write(args.app, args.revision, args.tree == "clean") if args.action == "write" else verified(args.app)
    except (Mismatch, OSError, ValueError, plistlib.InvalidFileException) as error:
        print(f"device: {error}", file=sys.stderr)
        return 1
    print("device: build is " + describe(stamp))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
