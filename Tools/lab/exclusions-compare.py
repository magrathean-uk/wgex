#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Judge for `just lab check exclusions`: the product's pf rules and the routing table, read right before and right after the
UI dump, must be identical. Usage: exclusions-compare.py EVIDENCE-FILE. Prints one line (`exclusions: ok ...` or `exclusions: FAIL ...`) and exits 0 or 1.

Two things are dropped before comparing, because they are not changes the product made:
  - the `at <seconds>` stamp lines;
  - the Expire column of neighbour (ARP / NDP) rows in the route table. It is a live countdown that the kernel re-arms, so it
    differs between any two reads, with or without the UI dump.
A comparison that cannot be made is a FAIL, never a pass: a missing block, a block without its pf or route section, or a FAIL
line printed by one of the reads."""
import re
import sys

INTERFACE = re.compile(r"^[a-z]+[0-9]+$")


def drop_expire(line):
    """Neighbour rows end `destination gateway flags interface expire`; the flags carry L (link-layer info) there."""
    fields = line.split()
    if len(fields) >= 5 and "L" in fields[2] and INTERFACE.match(fields[3]) and fields[4].isdigit() and len(fields) == 5:
        return " ".join(fields[:4])
    return " ".join(fields)


def block(lines, start, stop):
    """Normalised lines between the marker that starts with `start` and the one that starts with `stop` (or the end)."""
    taking, kept = False, []
    for line in lines:
        if line.startswith(start):
            taking = True
        elif stop and line.startswith(stop):
            taking = False
        elif taking and not re.match(r"at \d", line):
            kept.append(drop_expire(line))
    return kept


def judge(text):
    lines = text.splitlines()
    failed = [line for line in lines if line.startswith("FAIL ")]
    if failed:
        return False, "a read did not complete, so nothing can be compared: " + failed[0][5:120]
    before, after = block(lines, "## before", "## UI"), block(lines, "## after", None)
    for name, part in (("before", before), ("after", after)):
        if "== pf anchor" not in part or "== routes" not in part:
            return False, f"the {name} read has no pf rules or route table; nothing can be compared"
    if before == after:
        return True, "pf rules and routes unchanged across the dump"
    changed = next((i for i, (a, b) in enumerate(zip(before, after)) if a != b), min(len(before), len(after)))
    return False, f"pf rules or routes changed while the UI was dumped (first difference at line {changed + 1}); repeat the capture"


def main(argv):
    if len(argv) != 2:
        sys.stderr.write(__doc__)
        return 2
    with open(argv[1], encoding="utf-8", errors="replace") as handle:
        ok, message = judge(handle.read())
    print(f"exclusions: {'ok' if ok else 'FAIL'} {message}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
