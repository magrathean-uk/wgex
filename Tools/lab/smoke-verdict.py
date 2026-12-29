#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Judge for `just lab clean smoke`: reads what guest/smoke-launch.sh printed and says, one line per check, whether the launch
smoke passed. Usage: smoke-verdict.py LAUNCHES EXIT-STATUS FILE   (FILE: the script's stdout, then its stderr).

The script's stdout is exactly one summary line:
  smoke-launch: PASS|FAIL launches=<run>/<wanted> ok=<n> failed=<n> crashes=<n>
The checks (`name: ok detail` or `name: FAIL detail`; exit 1 when any failed):
  summary    exactly one well-formed summary line. Without it nothing else can be judged, and the other checks say so.
  requested  the guest was asked for the launches the operator asked for
  launches   every wanted launch ran (the script stops after three failures in a row, or when
             a failed quit leaves an app that is not confirmed gone)
  failed     no launch failed; the reasons the script gave are quoted
  crashes    no new WGEX crash report appeared
  verdict    the script said PASS and its exit status agrees; a PASS with a non-zero status, or a FAIL with status 0, is FAIL"""
import re
import sys

SUMMARY = re.compile(r"^smoke-launch: (PASS|FAIL) launches=(\d+)/(\d+) ok=(\d+) failed=(\d+) crashes=(\d+)$")
REASON = re.compile(r"^smoke-launch: (launch \d+ failed: .*|new crash report: .*|stopped after launch \d+: .*|WGEX is already running.*|could not read whether WGEX is running.*|run as the console user.*)$")


def judge(requested, status, text):
    lines = text.splitlines()
    summaries = [line for line in lines if line.startswith("smoke-launch: ") and SUMMARY.match(line)]
    reasons = [REASON.match(line).group(1) for line in lines if REASON.match(line)]
    results = []

    def line(name, ok, detail):
        results.append((name, ok, detail))

    if len(summaries) != 1:
        line("summary", False, f"{len(summaries)} summary lines; the guest script did not finish (exit status {status})"
             + (": " + "; ".join(reasons[:3]) if reasons else ""))
        for name in ("requested", "launches", "failed", "crashes", "verdict"):
            line(name, False, "cannot be checked without the summary line")
        return results
    word, run, wanted, ok, failed, crashes = SUMMARY.match(summaries[0]).groups()
    run, wanted, ok, failed, crashes = map(int, (run, wanted, ok, failed, crashes))
    line("summary", True, summaries[0][len("smoke-launch: "):])
    line("requested", wanted == requested, f"asked for {requested}, the guest ran a plan of {wanted}" if wanted != requested else f"{wanted} launches")
    stops = [r for r in reasons if r.startswith("stopped after launch")]
    early = f" (stopped early: {stops[0]})" if stops else " (stopped early after repeated failures)"
    line("launches", run == wanted, f"{run} of {wanted} launches ran" + ("" if run == wanted else early))
    line("failed", failed == 0 and ok == run, f"{ok} ok, {failed} failed" + (": " + "; ".join(reasons[:3]) if failed and reasons else ""))
    line("crashes", crashes == 0, f"{crashes} new crash report(s)" + (": " + "; ".join(r for r in reasons if r.startswith("new crash"))[:200] if crashes else ""))
    agree = (word == "PASS") == (status == 0)
    line("verdict", word == "PASS" and agree, f"the script said {word} with exit status {status}" + ("" if agree else "; they disagree"))
    return results


def main(argv):
    if len(argv) != 4 or not argv[1].isdigit() or not argv[2].isdigit():
        sys.stderr.write(__doc__)
        return 2
    with open(argv[3], encoding="utf-8", errors="replace") as handle:
        results = judge(int(argv[1]), int(argv[2]), handle.read())
    for name, ok, detail in results:
        print(f"{name}: {'ok' if ok else 'FAIL'} {detail}")
    return 0 if all(ok for _, ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
