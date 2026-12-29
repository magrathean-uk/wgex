# SPDX-License-Identifier: MIT
"""What `just lab diag` records about the app's window: "idle" only after a complete read. The host driver runs with the real
judge against a fake guest that answers each accessibility read from a script. No guest is used."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

LAB = Path(__file__).resolve().parents[1]
WINDOW = "AXWindow | name=WGEX | value= | desc= | id= | pos=0,0 size=900x600\n"
REVEAL, ERROR, LOG = "wgex.settings.revealDiagnostics", "wgex.settings.diagnosticsError", "log"


def message(identifier, text):
    return f"AXStaticText | name={text} | value= | desc= | id={identifier} | pos=1,1 size=9x9 | en=true\n"


def walk(target="", elements=40, truncated=0, errors=0):
    return f"ax-walk: elements={elements} truncated={truncated} errors={errors}" + (f" target={target}" if target else "") + "\n"


# An answer is (exit code, output). A targeted read ends with its target word, the full read of the Log page does not.
def idle(key):
    return 0, WINDOW + walk("" if key == LOG else "missing")


def unusable(key):
    target = "" if key == LOG else "missing"
    return {
        "failed": (1, "execution error: Can't get window 1 of process \"WGEX\". (-1719)\n"),
        "failed after its output": (1, WINDOW + walk(target)),
        "empty": (0, ""),
        "no walk line": (0, WINDOW),
        "nothing walked": (0, WINDOW + walk(target, elements=0)),
        "truncated": (0, WINDOW + walk(target, truncated=1)),
        "unread elements": (0, WINDOW + walk(target, errors=2)),
    }


# Read N of a key gets answer N of that key, and the last one from then on.
GUEST = r'''
case "$1" in
  header) shift; while [[ "$1" != --out ]]; do shift; done; echo header >"$2" ;;
  script)
    case "$3 ${4:-}" in
      now*) echo 1800000000.000 ;;
      "dest prepare") echo "dest-path: /Users/admin/lab/diag/dest-normal" ;;
      state*) printf 'target: absent\ntemp-files: 0\nold-export: intact\n' ;;
    esac
    ;;
  exec)
    if [[ "$2" == -i ]]; then
      cat >/dev/null
      exit
    fi
    case "$*" in
      *save-panel*state) echo panel=open ;;
      *save-panel*cancel) echo panel=cancelled ;;
      *menu-item*) echo menu=clicked ;;
      *ax-dump*)
        key="${*: -1}"
        [[ "$key" != 1 ]] || key=log
        echo read >>"$FAKE/$key.reads"
        n=$(($(wc -l <"$FAKE/$key.reads")))
        while [[ ! -e "$FAKE/$key.$n" ]]; do n=$((n - 1)); done
        cat "$FAKE/$key.$n"
        exit "$(cat "$FAKE/$key.$n.exit")"
        ;;
    esac
    ;;
esac
'''


def write_tool(path, body):
    path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body + "\n")
    path.chmod(0o755)


class CancelledCaseTests(unittest.TestCase):
    def cancelled(self, answers=None):
        """Runs the cancelled case; returns its exit code, the record and the judge's FAIL lines."""
        with tempfile.TemporaryDirectory(prefix="wgex-diag-reads.") as scratch:
            root = Path(scratch).resolve()
            lab, fake = root / "tree/Tools/lab", root / "fake"
            (lab / "tart").mkdir(parents=True)
            for name in ("diag.py", "harness-deadlines.sh", "tart/diag.sh", "tart/measure-lib.sh", "tart/lib.sh"):
                shutil.copy(LAB / name, lab / name)
            shutil.copytree(LAB / "tart/guest", lab / "tart/guest")
            write_tool(lab / "tart/clean-guest.sh", GUEST)
            (root / "bin").mkdir()
            write_tool(root / "bin/sleep", ":")
            fake.mkdir()
            for key in (REVEAL, ERROR, LOG):
                for n, (code, text) in enumerate((answers or {}).get(key, [idle(key)]), 1):
                    (fake / f"{key}.{n}").write_text(text)
                    (fake / f"{key}.{n}.exit").write_text(str(code))
            env = {"HOME": str(root), "PATH": f"{root / 'bin'}:{os.environ['PATH']}", "FAKE": str(fake)}
            done = subprocess.run(["bash", str(lab / "tart/diag.sh"), "run", "--case", "cancelled", "--out", str(root / "out")],
                                  env=env, text=True, capture_output=True, timeout=60)
            path = root / "out/diag-cancelled/record.txt"
            self.assertTrue(path.exists(), done.stdout + done.stderr)
            record = dict(line.split(": ", 1) for line in path.read_text().splitlines() if ": " in line)
            return done.returncode, record, [line for line in done.stdout.splitlines() if ": FAIL " in line]

    def test_complete_reads_without_a_message_pass(self):
        code, record, failed = self.cancelled()
        self.assertEqual((code, failed), (0, []))
        self.assertEqual((record["archive-ui"], record["log-ui"]), ("idle", "idle"))

    def test_a_read_that_never_completes_fails_by_name(self):
        for key, prefix, other in ((REVEAL, "archive", "log"), (ERROR, "archive", "log"), (LOG, "log", "archive")):
            for why, answer in unusable(key).items():
                with self.subTest(key=key, why=why):
                    code, record, failed = self.cancelled({key: [answer]})
                    self.assertEqual(code, 1)
                    self.assertEqual((record[f"{prefix}-ui"], record[f"{other}-ui"]), ("unreadable", "idle"))
                    self.assertEqual(failed, [f"{prefix}-cancelled: FAIL panel=cancelled ui=unreadable"])

    def test_a_complete_retry_passes(self):
        for key, failures in ((REVEAL, 1), (ERROR, 1), (REVEAL, 8), (ERROR, 8), (LOG, 1), (LOG, 2)):
            with self.subTest(key=key, failures=failures):
                code, record, failed = self.cancelled({key: [unusable(key)["truncated"]] * failures + [idle(key)]})
                self.assertEqual((code, failed), (0, []))
                self.assertEqual((record["archive-ui"], record["log-ui"]), ("idle", "idle"))

    def test_a_complete_read_does_not_answer_for_later_ones_that_failed(self):
        for key in (REVEAL, ERROR):
            with self.subTest(key):
                code, record, _ = self.cancelled({key: [idle(key), unusable(key)["failed"]]})
                self.assertEqual((code, record["archive-ui"]), (1, "unreadable"))

    def test_a_visible_error_fails_even_when_it_comes_late_or_in_a_cut_short_read(self):
        text = "The diagnostics archive could not be saved. Nothing was written."
        shown = WINDOW + message(ERROR, text) + walk("found")
        for before in ([], [idle(ERROR)] * 5, [unusable(ERROR)["empty"]] * 8):
            with self.subTest(archive_reads_before=len(before)):
                code, record, failed = self.cancelled({ERROR: [*before, (0, shown)]})
                self.assertEqual((code, record["archive-ui"], record["archive-message"]), (1, "error", text))
                self.assertEqual(failed, ["archive-cancelled: FAIL panel=cancelled ui=error"])
        text = "The log could not be saved."
        for answer in (walk(), walk(truncated=1)):
            with self.subTest(log_walk=answer):
                code, record, failed = self.cancelled({LOG: [(0, WINDOW + message("wgex.events.saveLogError", text) + answer)]})
                self.assertEqual((code, record["log-ui"], record["log-message"]), (1, "error", text))
                self.assertEqual(failed, ["log-cancelled: FAIL panel=cancelled ui=error"])


if __name__ == "__main__":
    unittest.main()
