#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Release procedure for one cutover rehearsal: producer, then reader, each exit kept apart.

    python3 -I -B Tools/lab/cutover-accept.py --report-root DIR --guest-os 26|27 GUEST [--since REF] [--product-unchanged]

Runs `cutover-rehearsal.sh --report-root DIR GUEST` (the producer), takes the run ID it prints, then runs
`check-verdicts.py --rehearsal cutover-rehearsal --run-id ID` (the reader) whatever the producer's exit was, so an
interrupted or failed attempt is judged too. DIR/cutover-rehearsal/acceptance-<runID>.json keeps both exits, the run ID and
the reader's reasons next to the producer's own files; nothing is deleted. The exit is 0 only when both exits are 0.
Starts a guest through the producer: run it only as the lab procedure says, never from tests.
"""
import argparse
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "Tools/lab"
ROW = "cutover-rehearsal"
RUN_LINE = re.compile(r"^cutover-rehearsal: run ([0-9]{8}T[0-9]{6}Z-[0-9a-f]{8})$", re.M)


def run_tee(argv):
    """(exit code, output). A signal shows as a negative code, never as success."""
    process = subprocess.Popen(argv, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    lines = []
    for line in process.stdout:
        sys.stdout.write(line)
        lines.append(line)
    return process.wait(), "".join(lines)


def accept(report_root, guest, major, since="M02", product_unchanged=False, run=run_tee):
    producer_code, producer_output = run(["bash", str(LAB / "cutover-rehearsal.sh"), "--report-root", str(report_root), guest])
    found = RUN_LINE.findall(producer_output)
    run_id = found[-1] if found else None
    reader = [sys.executable, "-I", str(LAB / "check-verdicts.py"), "--root", str(report_root), "--guest-os", major,
              "--since", since, "--rehearsal", ROW]
    if product_unchanged:
        reader.append("--product-unchanged")
    if run_id:
        reader.extend(["--run-id", run_id])
    reader_code, reader_output = run(reader)
    record = dict(schemaVersion=1, row=ROW, guest=guest, runID=run_id, producerExit=producer_code, readerExit=reader_code,
                  readerReasons=[line for line in reader_output.splitlines() if line.startswith(ROW + ": ")],
                  accepted=producer_code == 0 and reader_code == 0 and run_id is not None)
    directory = Path(report_root) / ROW
    directory.mkdir(parents=True, exist_ok=True)
    name = f"acceptance-{run_id or 'unknown-' + secrets.token_hex(4)}.json"
    with (directory / name).open("x") as handle:
        handle.write(json.dumps(record, indent=2, sort_keys=True) + "\n")
    sys.stdout.write(f"{ROW}: producer exit {producer_code}, reader exit {reader_code}; {directory / name}\n")
    return 0 if record["accepted"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report-root", type=Path, required=True)
    parser.add_argument("--guest-os", required=True, choices=("26", "27"))
    parser.add_argument("--since", default="M02")
    parser.add_argument("--product-unchanged", action="store_true")
    parser.add_argument("guest")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"macos(26|27)-wgex(-[A-Za-z0-9_-]+)?", args.guest):
        parser.error("GUEST must be macos26-wgex, macos27-wgex or a named variant")
    return accept(args.report_root.resolve(), args.guest, args.guest_os, args.since, args.product_unchanged)


if __name__ == "__main__":
    sys.exit(main())
