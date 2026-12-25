# SPDX-License-Identifier: MIT
"""Locate private text for check-public-prose.sh without ever printing the matched line or value.

    prose-report.py PATTERNS MATCHES ROOT        name the lines of the files in MATCHES that hold a denylisted term
    prose-report.py --shapes ROOT PRIVATE        read NUL-separated file paths on stdin; report home folders, private host
                                                 names and the terms of the git-ignored list PRIVATE (exit 1 on a finding)
"""
from pathlib import Path
import re
import sys

# A home folder path names a person. These account names do not: the lab guest's accounts, macOS' own and made-up ones.
HOME = re.compile(r"(?<![A-Za-z0-9_.])/(?:Users|home)/([A-Za-z0-9][A-Za-z0-9._-]*)")
KNOWN_ACCOUNTS = {
    "admin", "labuser", "lab", "tester",  # lab guest
    "shared", "guest", "runner",  # macOS and hosted runners
    "consoleuser",  # the SystemConfiguration key State:/Users/ConsoleUser
    "me", "you", "user", "username", "name", "someone", "example", "a", "b", "u", "x", "o", "jo", "one", "two",  # examples
}
# A host name under a suffix that only a private network uses. It must follow a quote, a slash, an at sign, a bracket or
# (in prose) a space, so that a member access in code (an error type's internal case, say) is not taken for a host.
SUFFIX = r"(?:local|lan|internal|intranet|localdomain|home\.arpa|fritz\.box|ts\.net)"
NAME = r"([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)*\." + SUFFIX + r")(?![A-Za-z0-9_(-])(?!\.[A-Za-z0-9])"
HOST_IN_CODE = re.compile(r"(?<=[\"'`/@\[<])" + NAME, re.I)
HOST_IN_PROSE = re.compile(r"(?:^|(?<=[\s\"'`/@\[<(=:,|]))" + NAME, re.I)
MEMBER_ACCESS = {".swift", ".go", ".py", ".c", ".h", ".m", ".js", ".html", ".ts", ".pl", ".applescript"}
# File names that only look like hosts, and the search domain of the example in docs/design/home-lan-merge.md.
KNOWN_NAMES = {"host-uuid.local", "helper.local", "home.lan"}
# Third-party sources carry their authors' own examples.
THIRD_PARTY = ("Vendor/", "Engine/go/vendor/")


def shown(path, root):
    return str(path.relative_to(root)) if path.is_relative_to(root) else str(path)


def read_terms(path):
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]


def allowances(denylist):
    """The (path, term) pairs of the denylist's `#allow <path> <term>` lines."""
    allowed = set()
    for line in denylist.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split(" ", 2)
        if len(parts) == 3 and parts[0] == "#allow":
            allowed.add((parts[1], parts[2].casefold()))
    return allowed


def report_terms(patterns, matches, root):
    """Name every hit that no allowance covers. 0 only when each matched file had hits and all of them are allowed."""
    terms = patterns.read_text().splitlines()
    allowed = allowances(root / "Tools/lint/public-prose-denylist.txt")
    status = 0
    for name in matches.read_text().splitlines():
        path = Path(name)
        relative = shown(path, root)
        located = False
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            folded = line.casefold()  # as wide as grep -i, so that an allowed hit cannot cover one missed here
            for index, term in enumerate(terms, 1):
                if term.casefold() in folded:
                    located = True
                    if (relative, term.casefold()) not in allowed:
                        sys.stderr.write(f"denylisted term #{index}: {relative} line {number}\n")
                        status = 1
        if not located:  # grep matched the file and this cannot say where: fail closed
            sys.stderr.write(f"denylisted term: {relative} line not found\n")
            status = 1
    return status


def shapes_in(line, suffix):
    """The kinds of private-looking text in one line."""
    if any(match[1].rstrip(".").lower() not in KNOWN_ACCOUNTS for match in HOME.finditer(line)):
        yield "home folder path"
    host = HOST_IN_CODE if suffix in MEMBER_ACCESS else HOST_IN_PROSE
    if any(match[1].lower() not in KNOWN_NAMES for match in host.finditer(line)):
        yield "private host name"


def report_shapes(root, private_list, names):
    private = read_terms(private_list) if private_list.is_file() else []
    if not private:
        sys.stderr.write("check-public-prose: note: no private terms were checked; list your own names, one a line, in "
                         f"{shown(private_list, root)} (git-ignored)\n")
    found = False
    for name in names:
        path = Path(name)
        relative = shown(path, root)
        data = path.read_bytes()
        if b"\0" in data:
            continue  # binary, as grep -I skips it
        for number, line in enumerate(data.decode(errors="replace").splitlines(), 1):
            kinds = [] if relative.startswith(THIRD_PARTY) else list(shapes_in(line, path.suffix))
            lower = line.lower()
            kinds += [f"private term #{index}" for index, term in enumerate(private, 1) if term.lower() in lower]
            for kind in kinds:
                sys.stderr.write(f"{kind}: {relative} line {number}\n")
                found = True
    return int(found)


def main(argv):
    if argv[:1] == ["--shapes"]:
        root, private_list = map(Path, argv[1:])
        names = sys.stdin.buffer.read().decode(errors="surrogateescape").split("\0")
        return report_shapes(root, private_list, [name for name in names if name])
    patterns, matches, root = map(Path, argv)
    return report_terms(patterns, matches, root)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
