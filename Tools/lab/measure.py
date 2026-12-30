#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Judges for the lab measurement commands (peerloss, restart-up). The guest scripts only observe and print; every
decision about what a run proves is made here, so it can be tested without a VM.

  measure.py plan                         the peer-loss variant matrix as commands
  measure.py anchor | rules DIRECTION ENDPOINT PORT IFACE   the lab anchor name; the lab pf rules, one per line
  measure.py verify DIRECTION ENDPOINT PORT IFACE FILE      was the block really in force and first in line? exit 1 with reasons
  measure.py effect DIRECTION TRAFFIC FILE                  did the blocked direction drop packets? exit 1 if not
  measure.py analyze FILE                                   first-flip and recovery time of a peer-loss run
  measure.py restart SURFACE N FILE                         restart-to-up delay of one trial
"""
import itertools
import re
import sys

ANCHOR = "com.apple/000.wgex-lab"  # sorts before com.apple/wgex, the product's own anchor
PROFILES = {"split": "default", "full": "full4"}  # imported lab variants: split tunnel, full tunnel
DIRECTIONS = ("out", "in", "both")


def plan():
    """Every variant: kill switch (saved in the profile) x profile x traffic x block direction. Grouped by kill switch."""
    return [f"just lab peerloss run --profile {p} --kill-switch {k} --traffic {t} --block {d}"
            for k, p, t, d in itertools.product(("off", "on"), PROFILES, ("idle", "traffic"), DIRECTIONS)]


def sections(text):
    """Guest output is `== name` followed by that block's lines."""
    found, name = {}, None
    for line in text.splitlines():
        if line.startswith("== "):
            name = line[3:].strip()
            found[name] = []
        elif name:
            found[name].append(line)
    return found


def expected_rules(direction, endpoint, port, iface):
    """The lab rules. `quick` ends evaluation at the first match, so no later pass rule (the product's anchor included)
    can reopen the path; the anchor name sorts first among com.apple children, so it is evaluated first."""
    out = f"block drop out quick on {iface} inet proto udp from any to {endpoint} port = {port}"
    inbound = f"block drop in quick on {iface} inet proto udp from {endpoint} port = {port} to any"
    return {"out": [out], "in": [inbound], "both": [out, inbound]}[direction]


def _rule_lines(block):
    return [" ".join(line.split()) for line in block if line.strip() and not line.strip().startswith("[")]


def _same_rule(seen, want):
    """pfctl may print `port = N` as `port N` and may add `all`; compare the words that decide what is blocked."""
    words = lambda text: [w for w in text.replace("port =", "port").split() if w != "all"]
    return words(seen) == words(want)


def verify(direction, endpoint, port, iface, text):
    """Reasons the injection is NOT in force (empty list: rules are loaded, pf is on, and the anchor is evaluated first)."""
    block, problems = sections(text), []
    status = block.get("info-after-enable") or block.get("info", [])  # after our own enable, when pf was off
    if not any(re.match(r"Status:\s+Enabled\b", line) for line in status):
        problems.append("pf is not enabled")
    loaded = _rule_lines(block.get("lab-rules", []))
    want = expected_rules(direction, endpoint, port, iface)
    for rule in want:
        if not any(_same_rule(line.split(" ", 1)[-1] if line.startswith("@") else line, rule) for line in loaded):
            problems.append("rule not read back: " + rule)
    if len(loaded) != len(want):
        problems.append(f"anchor holds {len(loaded)} rules, expected {len(want)}")
    main = _rule_lines(block.get("main-rules", []))
    reach = next((i for i, line in enumerate(main) if re.match(r'anchor "?com\.apple/\*"?(\s|$)', line)), None)
    if reach is None:
        problems.append('the main ruleset has no anchor "com.apple/*": the lab anchor is never evaluated')
    else:
        early = [line for line in main[:reach] if re.match(r"pass\b.*\bquick\b", line)]
        if early:
            problems.append("a quick pass rule precedes the com.apple anchors: " + early[0])
    children = [line.split("/")[-1].strip() for line in block.get("anchors-after", []) if line.strip()]
    if ANCHOR.split("/")[-1] not in children:
        problems.append("the lab anchor is not listed under com.apple")
    elif children[0] != ANCHOR.split("/")[-1]:
        problems.append(f"{children[0]} is evaluated before the lab anchor")
    return problems


def effect(direction, traffic, text):
    """The drop counters at the end of the block: a blocked direction that dropped nothing did not cut anything.
    Inbound counts can legitimately be zero on an idle tunnel (the peer sends nothing unprompted); that is said, not failed."""
    counts = [int(m.group(1)) for m in re.finditer(r"Packets:\s*(\d+)", "\n".join(sections(text).get("lab-rules-end", [])))]
    wanted = {"out": ["out"], "in": ["in"], "both": ["out", "in"]}[direction]
    if len(counts) != len(wanted):
        return ["FAIL drop counters unreadable at the end of the block"], True
    lines, failed = [], False
    for name, count in zip(wanted, counts):
        if count == 0 and name == "in" and traffic == "idle":
            lines.append("inbound drop counter 0: nothing arrived to drop on an idle tunnel (not exercised)")
        elif count == 0:
            lines.append(f"FAIL {name}bound drop counter is 0: the rule matched no packet")
            failed = True
        else:
            lines.append(f"{name}bound dropped {count} packets")
    return lines, failed


# What tart/guest/peerloss.sh prints when its lift fails. A FAIL line of the injection is not here: verify and effect judge that step.
LIFT_FAILURES = ("FAIL the lab anchor could not be flushed", "FAIL the pf reference could not be released")
MAX_GAP = 2.5  # seconds between two samples of a sampler that takes one per second; more is a gap
SAMPLE = re.compile(r"^S (\d+\.\d+) (ok|FAIL)(?: (.*))?$")


def parse_samples(text):
    marks, samples = {}, []
    for line in text.splitlines():
        match = SAMPLE.match(line)
        if match:
            samples.append((float(match[1]), "FAIL" if match[2] == "FAIL" else match[3] or "FAIL", match[3] or ""))
        elif line.startswith("E "):
            _, name, when = line.split()
            marks[name] = float(when)
    return marks, samples


def unproven_unchanged(last, blocked, after):
    """Why these samples do not show that the state stayed the same through the block, or None if they do. `last` is the
    baseline sample. A state nobody sampled is unknown, so the samples must run from before the block to after it."""
    if not blocked:
        return "no sample during the block"
    if not after:
        return "no sample after the block was lifted"
    if after[0][1] != last[1]:
        return f"the first sample after the block was lifted is {after[0][1]}"
    points = [last, *blocked, after[0]]
    longest = max(b[0] - a[0] for a, b in zip(points, points[1:]))
    return f"{longest:.1f} s around or during the block without a sample" if longest > MAX_GAP else None


def analyze(text):
    """(report lines, failed). Every figure is a number or an explicit FAIL, never blank."""
    seen = set(text.splitlines())
    unlifted = [line for line in LIFT_FAILURES if line in seen]
    lines, failed = _figures(text, LIFT_FAILURES[0] in unlifted)
    return unlifted + lines, failed or bool(unlifted)


def _figures(text, flush_failed):
    marks, samples = parse_samples(text)
    inject, lift = marks.get("inject"), marks.get("lift")
    no_lift = lift is None and flush_failed and bool(samples)
    if no_lift:
        lift = samples[-1][0]  # no moment of lifting is known: the figures before it still count
    if inject is None or lift is None:
        return ["FAIL the run has no inject or lift mark (it did not finish)"], True
    before = [s for s in samples if s[0] < inject]
    if not before or before[-1][1] == "FAIL" or "protection=protected" not in before[-1][1]:
        return [f"FAIL baseline is not protected before the block: {before[-1][1] if before else 'no sample'}"], True
    base = before[-1][1]
    lines, failed = [f"baseline: {base}"], False
    blocked = [s for s in samples if inject < s[0] <= lift]
    after = [s for s in samples if s[0] > lift]
    flip = next((s for s in blocked if s[1] != base), None)
    unproven = None if flip else unproven_unchanged(before[-1], blocked, after)
    if flip:
        lines.append(f"first-flip: +{flip[0] - inject:.1f} s after the block, now {flip[1]}")
    elif unproven:
        lines.append(f"FAIL first-flip: unknown, {unproven}")
        failed = True
    else:
        lines.append(f"first-flip: none in {lift - inject:.0f} s of blocking (state never changed)")
    recovered = next((a for a, b in zip(after, after[1:]) if a[1] == base and b[1] == base), None)
    if no_lift:
        lines.append("recovery: n/a (no lift to measure from)")
    elif unproven:
        lines.append("recovery: n/a (first-flip unknown)")
    elif not flip:
        lines.append("recovery: n/a (no flip)")
    elif recovered:
        lines.append(f"recovery: +{recovered[0] - lift:.1f} s after the block was lifted")
    else:
        lines.append(f"FAIL recovery: baseline not back within {after[-1][0] - lift:.0f} s of lifting" if after else "FAIL recovery: no sample after lifting")
        failed = True
    bad = [s for s in samples if s[1] == "FAIL"]
    if bad:
        lines.append(f"FAIL {len(bad)} status samples failed; first at {bad[0][0] - inject:+.1f} s: {bad[0][2]}")
        failed = True
    # With no sample after the lift, the time from the last sample to the lift is an interval of its own.
    times = [s[0] for s in samples] + ([] if after else [lift])
    gaps = sum(1 for a, b in zip(times, times[1:]) if b - a > MAX_GAP)
    lines.append(f"samples: {len(samples)}, about one per second, {gaps} gaps over {MAX_GAP} s")
    return lines, failed


def restart(surface, trial, text):
    """One restart-up trial. Guest lines: `restart T`, `attempt T rc=N msg`, `up T`, `active T` or `FAIL reason`.
    An app trial counts only when a press was reported as delivered (`rc=0 ... path=element`) before the `up` line."""
    stamps, attempts, pressed, unpressed = {}, [], False, False
    reason = next((line[5:] for line in text.splitlines() if line.startswith("FAIL ")), None)
    for line in text.splitlines():
        parts = line.split(" ", 2)
        if parts[0] in ("restart", "up", "active") and len(parts) > 1:
            stamps[parts[0]] = float(parts[1])
            unpressed = unpressed or (parts[0] == "up" and not pressed)
        elif parts[0] == "attempt" and len(parts) == 3:
            attempts.append(parts[2])
            words = parts[2].split()
            pressed = pressed or (words[:1] == ["rc=0"] and "path=element" in words)
    if reason is None and not all(k in stamps for k in ("restart", "up", "active")):
        reason = "the trial did not report restart, up and active times"
    if reason is None and surface == "app" and unpressed:
        reason = f"the tunnel left idle before a delivered Connect press; last attempt {attempts[-1] if attempts else 'none'}"
    if reason:
        return f"trial {trial} {surface}: FAIL {reason}", True
    first, last = (attempts[0], attempts[-1]) if attempts else ("none", "none")
    delay = lambda key: stamps[key] - stamps["restart"]
    return (f"trial {trial} {surface}: up {delay('up'):.1f} s, active {delay('active'):.1f} s after the restart; "
            f"{len(attempts)} attempts; first {first}; last {last}"), False


def main(argv):
    command = argv[1] if len(argv) > 1 else ""
    if command == "plan":
        print("\n".join(plan()))
    elif command == "anchor":
        print(ANCHOR)
    elif command == "rules" and len(argv) == 6 and argv[2] in DIRECTIONS:
        print("\n".join(expected_rules(*argv[2:])))
    elif command == "verify" and len(argv) == 7:
        problems = verify(argv[2], argv[3], argv[4], argv[5], open(argv[6]).read())
        print("\n".join("FAIL " + p for p in problems) or "injection in force: rules read back, pf enabled, lab anchor first")
        return 1 if problems else 0
    elif command == "effect" and len(argv) == 5:
        lines, failed = effect(argv[2], argv[3], open(argv[4]).read())
        print("\n".join(lines))
        return 1 if failed else 0
    elif command == "analyze" and len(argv) == 3:
        lines, failed = analyze(open(argv[2]).read())
        print("\n".join(lines))
        return 1 if failed else 0
    elif command == "restart" and len(argv) == 5:
        line, failed = restart(argv[2], argv[3], open(argv[4]).read())
        print(line)
        return 1 if failed else 0
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
