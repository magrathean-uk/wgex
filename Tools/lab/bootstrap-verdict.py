#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Judge for `just lab clean bootstrap`: is the daemon that is running the build that was just installed?

Input (stdin or a file): the key=value facts `tart/guest/bootstrap.sh facts` prints in the guest.
  loaded=1|0            launchd knows the daemon's label in the system domain
  pid=N                 the running daemon's process ID, empty when none
  exe=PATH              that process's executable as the kernel names it, empty when none; when the kernel has no path (the
                        file was deleted) the `ps` command name, which may be relative
  started=EPOCH         when that process started (guest clock, seconds)
  installed_exe=PATH    the daemon binary inside the installed bundle
  installed_at=EPOCH    when that file arrived in the guest (its change time: a copy makes a new file)
  build=N               the installed bundle's CFBundleVersion
  answer=ok|none        a real request (`wgex status --json`) returned a status; loaded and running prove nothing, a daemon that
                        refuses to start on purpose stays alive for 60 s
Output: one line, `daemon: ok ...` or `daemon: FAIL <reason>`; exit 0 only for ok. The reasons are fixed words the caller
acts on (`not-loaded`, `not-running`, `wrong-executable`, `older-than-install`, `not-answering`); a fact that is missing or malformed is
`facts-unreadable`, never a pass. A reused guest's daemon that has run since before the install is the old build even though
its label and its state look right, so the start time is compared with the install. That comparison comes before the path one:
such a daemon may show the installed path, a renamed one or only a relative name, and the caller restarts it only on
`older-than-install`."""
import re
import sys

# A start time this far before the install is the old daemon; a little slack absorbs clock granularity and the copy's own
# duration (the file's change time is taken when the copy finishes).
SLACK = 1
REASONS = {
    "facts-unreadable": "the guest's answer could not be read",
    "not-loaded": "launchd does not know the daemon",
    "not-running": "launchd knows the daemon but no process is running",
    "wrong-executable": "the running process is not the installed daemon binary",
    "older-than-install": "the running daemon started before this build was installed, so it is the previous build",
    "not-answering": "the daemon runs but a status request got no answer (it may be refusing to start; see its log)",
}


def parse(text):
    facts = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and re.fullmatch(r"[a-z_]+", key):
            facts[key] = value.strip()
    return facts


def judge(text):
    """(word, detail): word is `ok` or one of REASONS."""
    facts = parse(text)
    for key in ("loaded", "installed_exe", "installed_at", "build", "answer"):
        if not facts.get(key):
            return "facts-unreadable", f"no {key}"
    if facts["loaded"] not in ("0", "1") or not facts["installed_at"].isdigit() or not facts["build"].isdigit():
        return "facts-unreadable", "malformed loaded, installed_at or build"
    if facts["loaded"] == "0":
        return "not-loaded", ""
    if not facts.get("pid"):
        return "not-running", ""
    if not facts["pid"].isdigit() or not facts.get("exe") or not facts.get("started", "").isdigit():
        return "facts-unreadable", "malformed pid, exe or started"
    started, installed = int(facts["started"]), int(facts["installed_at"])
    if started + SLACK < installed:
        return "older-than-install", f"started {installed - started} s before the install"
    if facts["exe"] != facts["installed_exe"]:
        return "wrong-executable", f"running {facts['exe']}"
    if facts["answer"] != "ok":
        return "not-answering", f"answer={facts['answer']}"
    return "ok", f"pid {facts['pid']} started {started - installed} s after the install, build {facts['build']}"


def main(argv):
    if len(argv) > 2:
        sys.stderr.write(__doc__)
        return 2
    if len(argv) == 2:
        with open(argv[1], encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    else:
        text = sys.stdin.read()
    word, detail = judge(text)
    if word == "ok":
        print(f"daemon: ok {detail}")
        return 0
    print(f"daemon: FAIL {word}: {REASONS[word]}" + (f" ({detail})" if detail else ""))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
