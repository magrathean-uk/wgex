#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prerequisite check for the documented entry points of a public checkout. Fails early with the reason and a fix.

    python3 -I -B Tools/lab/prereq.py [--scope docs|deps|tooling|lab-scripts|lab-python|build|all] [--list]

Needs no ignored configuration (Config/Local.xcconfig), no private report and no WGEX_* variable. Reads Toolchain.lock for
the minimum versions (newer is fine). Runs only `--version` style queries; installs and changes nothing.

Order for a fresh clone (CONTRIBUTING.md, "Prerequisites and order"): prereq, docs, deps, tooling, lab-scripts.
lab-scripts (Tools/lab/tests/run.sh) builds and publishes the guest helpers that a bare `python3 -m unittest discover`
over Tools/lab/tests needs (scope lab-python checks that they are there).
Supported shell: bash 3.2 (the stock /bin/bash) or newer; the lab scripts are written for it and run under it.
Full Xcode is required only for scope `build`; the others need the Command Line Tools (swift, clang) at most.
Exit: 0 all met, 3 a prerequisite is missing or too old, 2 usage.
"""
import argparse
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
MIN_MACOS = 26
MIN_FREE_BYTES = 2 * 1024 ** 3
SCOPES = ("docs", "deps", "tooling", "lab-scripts", "lab-python", "build")
# What `all` stands for: the scopes a fresh checkout can meet, so neither lab-python nor build.
ALL_SCOPES = ("docs", "deps", "tooling", "lab-scripts")
# scope -> tools it needs, beyond python3, bash, git and the scratch root which every scope needs.
TOOLS = {
    "docs": (),
    "deps": ("swift",),
    "tooling": ("swift", "shellcheck"),
    "lab-scripts": ("swift", "clang", "shellcheck", "rg", "perl"),
    "lab-python": ("perl",),
    "build": ("xcode", "swift", "go", "xcodegen", "clang", "shellcheck", "rg", "perl"),
}
# tool -> (lock section, lock key, argv, regex for the version)
QUERIES = {
    "swift": ("swift", "version", ["swift", "--version"], r"Swift version ([0-9][0-9.]*)"),
    "go": ("go", "version", ["go", "version"], r"go version go([0-9][0-9.]*)"),
    "xcodegen": ("xcodegen", "version", ["xcodegen", "--version"], r"Version: ([0-9][0-9.]*)"),
    "shellcheck": ("homebrew", "shellcheck", ["shellcheck", "--version"], r"version: ([0-9][0-9.]*)"),
    "rg": ("homebrew", "rg", ["rg", "--version"], r"ripgrep ([0-9][0-9.]*)"),
    "xcode": ("xcode", "version", ["xcodebuild", "-version"], r"Xcode ([0-9][0-9.]*)"),
}
HINTS = {
    "swift": "install the Command Line Tools (xcode-select --install) or Xcode",
    "go": "brew install go, then use the lock's go version or newer",
    "xcodegen": "brew install xcodegen",
    "shellcheck": "brew install shellcheck",
    "rg": "brew install ripgrep",
    "xcode": "install the full Xcode from the App Store or developer.apple.com and run: sudo xcode-select -s /Applications/Xcode.app",
    "clang": "install the Command Line Tools (xcode-select --install) or Xcode",
    "perl": "perl ships with macOS; check PATH",
}


def lock_value(text, section, key):
    found = re.search(r"^\[" + re.escape(section) + r"\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    value = re.search(r'^' + re.escape(key) + r'\s*=\s*"([^"]*)"', found.group(1), re.M) if found else None
    return value.group(1) if value else None


def numbers(text):
    return tuple(int(part) for part in re.findall(r"[0-9]+", text.split("-")[0]))


def at_least(found, minimum):
    return numbers(found) >= numbers(minimum)


class Report:
    def __init__(self):
        self.failures, self.passed = [], []

    def ok(self, name, detail):
        self.passed.append("%s: %s" % (name, detail))

    def fail(self, name, reason, fix):
        self.failures.append("%s: %s; fix: %s" % (name, reason, fix))


def query(argv, env):
    """stdout+stderr of a version query, or None when the tool is missing or fails to run."""
    if shutil.which(argv[0], path=env.get("PATH")) is None:
        return None
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout + done.stderr if done.returncode == 0 else None


def check_host(report, env, lock):
    version = platform.mac_ver()[0] if sys.platform == "darwin" else ""
    if not version or numbers(version)[0] < MIN_MACOS:
        report.fail("macOS", "found %s, need macOS %d or newer" % (version or sys.platform, MIN_MACOS), "run the checks on macOS %d or 27" % MIN_MACOS)
    else:
        report.ok("macOS", version)
    minimum = lock_value(lock, "homebrew", "python3")
    found = ".".join(str(n) for n in sys.version_info[:3])
    if minimum is None or not at_least(found, minimum):
        report.fail("python3", "found %s, Toolchain.lock needs %s" % (found, minimum), "brew install python@3.15 and put it first on PATH")
    else:
        report.ok("python3", found)
    minimum_bash = numbers(lock_value(lock, "shell", "bash") or "3.2")
    text = query(["bash", "--version"], env)
    match = re.search(r"version ([0-9]+)\.([0-9]+)", text or "")
    if not match:
        report.fail("bash", "no bash on PATH", "the stock /bin/bash (3.2) or a newer bash must be on PATH")
    elif (int(match[1]), int(match[2])) < minimum_bash:
        report.fail("bash", "found %s.%s, Toolchain.lock [shell] needs %d.%d or newer" % (match[1], match[2], *minimum_bash), "use /bin/bash or a newer bash")
    else:
        report.ok("bash", "%s.%s (supported: %d.%d or newer, stock /bin/bash included)" % (match[1], match[2], *minimum_bash))
    if query(["git", "--version"], env) is None:
        report.fail("git", "missing", "install the Command Line Tools")
    else:
        report.ok("git", "present")


def check_tool(report, name, env, lock):
    if name in ("clang", "perl"):
        present = (query(["xcrun", "--sdk", "macosx", "--find", "clang"], env) is not None) if name == "clang" else shutil.which("perl", path=env.get("PATH"))
        report.ok(name, "present") if present else report.fail(name, "missing", HINTS[name])
        return
    section, key, argv, pattern = QUERIES[name]
    minimum = lock_value(lock, section, key)
    text = query(argv, env)
    match = re.search(pattern, text or "")
    if not match:
        report.fail(name, "missing or unreadable (%s)" % " ".join(argv), HINTS[name])
        return
    minimum = (minimum or "").replace("go", "")
    if not minimum or not at_least(match[1], minimum):
        report.fail(name, "found %s, Toolchain.lock needs %s" % (match[1], minimum or "?"), HINTS[name])
        return
    if name == "xcode":
        selected = query(["xcode-select", "-p"], env) or ""
        if "CommandLineTools" in selected or not selected.strip():
            report.fail("xcode", "the selected developer directory is %s, not a full Xcode" % (selected.strip() or "unset"), HINTS["xcode"])
            return
    report.ok(name, match[1])


def scratch_root(env):
    for name in ("WGEX_BUILD_ROOT", "CLEAN_DEV_BUILDS", "TMPDIR"):
        if env.get(name):
            return name, env[name]
    return None, None


def check_scratch(report, env):
    """The scratch root exists, is writable, is a physical path (the lab tests compare resolved paths), has room and lies
    outside the checkout. TMPDIR must be that physical path too: the suites make their fixtures under it."""
    tmpdir = env.get("TMPDIR")
    if not tmpdir and not env.get("CLEAN_DEV_BUILDS"):
        report.fail("scratch", "neither TMPDIR nor CLEAN_DEV_BUILDS is set", "export TMPDIR=<an empty directory outside the checkout, physical path>")
        return
    seen = []
    for name, value in (("TMPDIR", tmpdir), scratch_root(env)):
        if not value or value in seen:
            continue
        seen.append(value)
        path = Path(value)
        if not path.is_dir() or not os.access(path, os.W_OK):
            report.fail("scratch", "%s=%s is not a writable directory" % (name, value), "create it or export another")
        elif os.path.realpath(path) != str(path).rstrip("/"):
            report.fail("scratch", "%s=%s is not a physical path (it resolves to %s)" % (name, value, os.path.realpath(path)),
                        "export %s=%s" % (name, os.path.realpath(path)))
        elif ROOT == Path(os.path.realpath(path)) or ROOT in Path(os.path.realpath(path)).parents:
            report.fail("scratch", "%s=%s is inside the checkout" % (name, value), "use a directory outside the repository")
        elif shutil.disk_usage(path).free < MIN_FREE_BYTES:
            report.fail("scratch", "%s has less than %d GiB free" % (value, MIN_FREE_BYTES // 1024 ** 3), "free space or use another volume")
        else:
            report.ok("scratch", "%s writable, physical, outside the checkout" % name)


def check_helpers(report):
    """lab-python: a bare unittest discovery needs the guest helpers that tests/run.sh publishes first."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("prereq_lab_state", ROOT / "Tools/lab/state.py")
    state = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(state)
    missing = [name for name, path in state.guest_binaries().items() if not path.is_file()]
    if missing:
        report.fail("guest helpers", "not published: %s" % ", ".join(missing),
                    "run `bash Tools/lab/tests/run.sh` once (it builds and publishes them), then discovery alone works")
    else:
        report.ok("guest helpers", "published")


def run(scopes, env=None, lock_path=None):
    env = dict(os.environ if env is None else env)
    report = Report()
    try:
        lock = (lock_path or ROOT / "Toolchain.lock").read_text()
    except OSError:
        report.fail("Toolchain.lock", "unreadable", "run from a complete checkout")
        return report
    check_host(report, env, lock)
    check_scratch(report, env)
    wanted = []
    for scope in scopes:
        for tool in TOOLS[scope]:
            if tool not in wanted:
                wanted.append(tool)
    for tool in wanted:
        check_tool(report, tool, env, lock)
    if "lab-python" in scopes:
        check_helpers(report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scope", action="append", choices=SCOPES + ("all",), help="repeatable; default all, which is %s" % ", ".join(ALL_SCOPES))
    parser.add_argument("--list", action="store_true", help="print the tools each scope needs")
    args = parser.parse_args(argv)
    if args.list:
        for scope in SCOPES:
            print("%s: %s" % (scope, ", ".join(("python3", "bash", "git") + TOOLS[scope])))
        return 0
    scopes = args.scope or ["all"]
    if "all" in scopes:
        scopes = [*ALL_SCOPES, *(s for s in scopes if s != "all" and s not in ALL_SCOPES)]
    report = run(scopes)
    for line in report.passed:
        print("ok   " + line)
    for line in report.failures:
        print("FAIL " + line, file=sys.stderr)
    if report.failures:
        print("prereq: %d prerequisite(s) missing for %s; nothing was run" % (len(report.failures), ", ".join(scopes)), file=sys.stderr)
        return 3
    print("prereq: PASS (%s; %d checks)" % (", ".join(scopes), len(report.passed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
