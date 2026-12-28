#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verifies the remote Swift package pin (P0-23): Sparkle only, at the exact version of Toolchain.lock [sparkle].

Checks, from the repository root:
  - the packages section of project.yml holds nothing but local packages (`Name: { path: Packages/Name }`) and Sparkle with
    `exactVersion` equal to Toolchain.lock [sparkle] version. Any other spelling is refused, not interpreted, and so are
    `include`, whose file could declare more packages, and `localPackages`;
  - the committed Config/Package.resolved has exactly one pin: that URL, that version, a 40-hex revision;
  - with --workspace PATH (the generated project's Package.resolved), its pins equal the committed file's. `--install`
    first copies the committed file there, so a clean build resolves to the reviewed revision and a moved tag fails. It
    copies nothing when an earlier check failed.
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


def package_failures(spec, version):
    """Checks the packages section line by line. The tools here have no YAML parser, so only known lines pass."""
    failures = []
    approved = f'Sparkle: {{ url: "{URL}", exactVersion: {version} }}'
    sections = sparkle = 0
    inside = started = False
    # splitlines() also splits at the rarer line breaks of YAML, so that no comment can hide a declaration.
    for number, line in enumerate(spec.splitlines(), 1):
        line = re.sub(r"(^|\s+)#.*", "", line).rstrip()
        if not line:
            continue
        # Every check below takes column 0 for the top level, which an indented first line would move.
        if not started and line.startswith(" "):
            failures.append(f"project.yml:{number}: the first line is indented")
        started = True
        if not line.startswith(" "):
            inside = line == "packages:"
            sections += inside
            if not inside and (not re.match(r"[A-Za-z]+:(\s|$)", line) or re.match(r"(packages|localPackages|include):", line)):
                failures.append(f"project.yml:{number}: unsupported top-level line, it could declare packages: {line}")
        elif inside and line == "  " + approved:
            sparkle += 1
        elif inside and not re.fullmatch(r"  \w+: \{ path: Packages/\w+ \}", line, re.ASCII):
            failures.append(f"project.yml:{number}: neither a local package nor the pinned Sparkle: {line.strip()}")
    if sections != 1 or sparkle != 1:
        failures.append(f"project.yml: needs one packages section with one line `{approved}`, found {sections} and {sparkle}")
    return failures


def check(root, workspace=None, install=False):
    """Returns the list of failure messages."""
    root = Path(root)
    lock = tomllib.loads((root / "Toolchain.lock").read_text())["sparkle"]["version"]
    failures = package_failures((root / "project.yml").read_text(), lock)
    committed = pins(root / "Config/Package.resolved")
    expected = ("sparkle", URL, lock)
    if len(committed) != 1 or committed[0][:3] != expected or not re.fullmatch(r"[0-9a-f]{40}", committed[0][3] or ""):
        failures.append(f"Config/Package.resolved: must pin only sparkle {lock} at a 40-hex revision, found {committed}")
    if workspace is not None:
        workspace = Path(workspace)
        if install and failures:
            failures.append(f"{workspace}: the pins were not installed")
        elif install:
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
