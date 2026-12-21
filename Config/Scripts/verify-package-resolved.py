#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verifies the remote Swift package pin (P0-23): Sparkle only, at the exact version of Toolchain.lock [sparkle].

Checks, from the repository root:
  - project.yml declares Sparkle with `exactVersion` equal to Toolchain.lock [sparkle] version and no other remote package;
  - the committed Config/Package.resolved has exactly one pin: that URL, that version, a 40-hex revision;
  - with --workspace PATH (the generated project's Package.resolved), its pins equal the committed file's. `--install`
    first copies the committed file there, so a clean build resolves to the reviewed revision and a moved tag fails.
Exit status 0 when every check passes; each failure prints one line to stderr.
"""
import json
from pathlib import Path
import re
import shutil
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
URL = "https://github.com/sparkle-project/Sparkle"
WORKSPACE = "WGEX.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"


def pins(path):
    pins = json.loads(Path(path).read_text())["pins"]
    return sorted((p["identity"], p["location"], p["state"].get("version"), p["state"].get("revision")) for p in pins)


def check(root, workspace=None, install=False):
    """Returns the list of failure messages."""
    root = Path(root)
    failures = []
    lock = tomllib.loads((root / "Toolchain.lock").read_text())["sparkle"]["version"]
    spec = (root / "project.yml").read_text()
    remote = re.findall(r"^  (\w+): \{ url: \"([^\"]+)\", exactVersion: ([0-9.]+) \}", spec, re.M)
    if remote != [("Sparkle", URL, lock)]:
        failures.append(f"project.yml: remote packages must be exactly Sparkle at exactVersion {lock} from {URL}, found {remote}")
    if re.search(r"^\s+(?:url|branch|revision|upToNextMajorVersion|minVersion):", spec, re.M):
        failures.append("project.yml: a remote package other than the pinned Sparkle, or a range, is declared")
    committed = pins(root / "Config/Package.resolved")
    expected = ("sparkle", URL, lock)
    if len(committed) != 1 or committed[0][:3] != expected or not re.fullmatch(r"[0-9a-f]{40}", committed[0][3] or ""):
        failures.append(f"Config/Package.resolved: must pin only sparkle {lock} at a 40-hex revision, found {committed}")
    if workspace is not None:
        workspace = Path(workspace)
        if install:
            workspace.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / "Config/Package.resolved", workspace)
        elif pins(workspace) != committed:
            failures.append(f"{workspace}: pins differ from Config/Package.resolved (resolution moved off the reviewed revision)")
    return failures


def main(argv):
    workspace = None
    install = "--install" in argv
    if "--workspace" in argv:
        workspace = argv[argv.index("--workspace") + 1]
    elif install or "--generated" in argv:
        workspace = ROOT / WORKSPACE
    failures = check(ROOT, workspace, install)
    for failure in failures:
        print("verify-package-resolved: FAIL " + failure, file=sys.stderr)
    if not failures:
        print("verify-package-resolved: ok")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
