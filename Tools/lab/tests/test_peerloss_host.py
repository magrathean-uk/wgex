# SPDX-License-Identifier: MIT
"""The host half of `just lab peerloss run` over a stand-in guest: what the guest's lift reports must decide the run's exit
status and stay in the evidence. The scripts run from a copy of the tree in which clean-guest.sh, the only way to a guest,
is replaced, so nothing here can reach a VM."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

LAB = Path(__file__).resolve().parents[1]
COPIED = ("measure.py", "harness-deadlines.sh", "tart/lib.sh", "tart/measure-lib.sh", "tart/peerloss.sh", "tart/guest/peerloss.sh",
          "tart/guest/settings-check.sh")
# The samples run from one second before the block (T) to 200 s after it and never leave the baseline.
GUEST = r"""#!/bin/bash
[[ "$1" != header ]] || { echo header >"$3"; exit; }
shift
echo "$*" >>"$CALLS"
case "$1 ${2:-}" in
  'settings-check.sh killswitch') echo killSwitch=false ;;
  'peerloss.sh endpoint') echo '192.0.2.10 51820 en0' ;;
  'peerloss.sh inject')
    [[ -z "${NOT_IN_FORCE:-}" ]] || { echo 'E inject 1800000001.000'; exit; }
    printf '== info\nStatus: Enabled for 0 days\n== main-rules\nanchor "com.apple/*" all\nE inject 1800000001.000\n'
    printf '== anchors-after\n  com.apple/000.wgex-lab\n== lab-rules\nblock drop out quick on en0 inet proto udp from any to 192.0.2.10 port = 51820\n'
    ;;
  'peerloss.sh block-end') printf '== lab-rules-end\nblock drop\n  [ Evaluations: 9 Packets: 5 Bytes: 1 States: 0 ]\n' ;;
  'peerloss.sh lift')
    [[ "$LIFT" == flush ]] && echo 'FAIL the lab anchor could not be flushed' || echo 'E lift 1800000060.000'
    [[ "$LIFT" != release ]] || echo 'FAIL the pf reference could not be released'
    [[ "$LIFT" == ok ]] || exit 1
    ;;
  'peerloss.sh sampler-stop') for i in {0..200}; do echo "S $((1800000000 + i)).500 ok phase=active protection=protected"; done ;;
esac
"""


class PeerlossHostTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        lab = self.root / "tree/Tools/lab"
        for name in COPIED:
            (lab / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(LAB / name, lab / name)
        (lab / "tart/clean-guest.sh").write_text(GUEST)
        self.script = lab / "tart/peerloss.sh"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "sleep").write_text("#!/bin/bash\n")
        (self.bin / "sleep").chmod(0o755)

    def run_host(self, lift, **extra):
        out, calls = self.root / f"out-{lift}", self.root / f"calls-{lift}"
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.root), "TMPDIR": str(self.root), "CALLS": str(calls), "LIFT": lift, **extra}
        result = subprocess.run(["bash", str(self.script), "run", "--profile", "split", "--kill-switch", "off", "--traffic", "idle",
                                 "--block", "out", "--out", str(out)], env=env, capture_output=True, text=True, timeout=60, check=False)
        return result, (out / "peerloss-split-ksoff-idle-out.txt").read_text(), calls.read_text().splitlines()

    def test_a_clean_lift_passes(self):
        result, evidence, calls = self.run_host("ok")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("first-flip: none in 59 s", evidence)
        self.assertEqual(sum(call.startswith("peerloss.sh lift") for call in calls), 1)

    def test_a_failed_lift_fails_the_run_after_the_samples_were_collected(self):
        for lift, reason in (("flush", "FAIL the lab anchor could not be flushed"), ("release", "FAIL the pf reference could not be released")):
            with self.subTest(lift=lift):
                result, evidence, _ = self.run_host(lift)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                body, _, verdict = evidence.partition("== result\n")
                self.assertIn("S 1800000200.500 ok", body)
                self.assertIn(reason, verdict.splitlines())
                self.assertEqual(verdict.splitlines()[-1], "FAIL peerloss")
                self.assertIn(reason, result.stdout)

    def test_a_lift_that_fails_in_the_clean_up_after_an_early_stop_is_in_the_evidence_and_on_the_terminal(self):
        result, evidence, calls = self.run_host("flush", NOT_IN_FORCE="1")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(sum(call.startswith("peerloss.sh lift") for call in calls), 1)
        for text in (evidence, result.stdout):
            stopped, _, cleaned = text.partition("FAIL peerloss: the injection is not in force; no measurement was taken\n")
            self.assertNotIn("lifted", stopped)
            self.assertEqual(cleaned.splitlines(), ["FAIL the lab anchor could not be flushed",
                                                    "FAIL the clean-up on exit could not lift the block; see the lines above"])
        self.assertNotIn("== result", evidence)


if __name__ == "__main__":
    unittest.main()
