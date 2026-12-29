# SPDX-License-Identifier: MIT
"""The host half of `just lab peerloss run` leaves no temporary capture behind, however the run ends, and what it captured is
in the evidence file. The scripts run from a copy of the tree in which clean-guest.sh, the only way to a guest, is replaced
by a stand-in, so nothing here can reach a VM."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

LAB = Path(__file__).resolve().parents[1]
COPIED = ("measure.py", "harness-deadlines.sh", "tart/lib.sh", "tart/measure-lib.sh", "tart/peerloss.sh", "tart/guest/peerloss.sh",
          "tart/guest/settings-check.sh")
# STOP names the step that goes wrong. A step that fails prints first, as a guest script does that breaks off half way.
GUEST = r"""#!/bin/bash
[[ "$1" != header ]] || { echo header >"$3"; exit; }
shift
echo "$2" >>"$CALLS"
case "$2" in
  killswitch) echo killSwitch=false ;;
  endpoint) echo '192.0.2.10 51820 en0' ;;
  inject)
    printf '== info\nStatus: %s\n== main-rules\nanchor "com.apple/*" all\n' "$([[ "$STOP" == verify ]] && echo Disabled || echo Enabled)"
    [[ "$STOP" != inject ]] || exit 1
    printf 'E inject 1800000001.000\n== anchors-after\n  com.apple/000.wgex-lab\n'
    printf '== lab-rules\nblock drop out quick on en0 inet proto udp from any to 192.0.2.10 port = 51820\n'
    ;;
  block-end) printf '== lab-rules-end\nblock drop\n  [ Evaluations: 9 Packets: 5 Bytes: 1 States: 0 ]\n' ;;
  lift) echo 'E lift 1800000060.000' ;;
  sampler-stop)
    [[ "$STOP" != analyze ]] || exit 0
    for i in {0..200}; do echo "S $((1800000000 + i)).500 ok phase=active protection=protected"; done
    ;;
esac
[[ "$STOP" != "$2" ]]
"""
# macOS mktemp does not follow TMPDIR, so the test hands out the file itself.
MKTEMP = '#!/bin/bash\n: >"$CAPTURE"\necho created >>"$CAPTURE.log"\necho "$CAPTURE"\n'


class PeerlossCaptureTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        lab, tools = self.root / "tree/Tools/lab", self.root / "bin"
        for name in COPIED:
            (lab / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(LAB / name, lab / name)
        (lab / "tart/clean-guest.sh").write_text(GUEST)
        self.script = lab / "tart/peerloss.sh"
        tools.mkdir()
        for name, text in (("sleep", "#!/bin/bash\n"), ("mktemp", MKTEMP)):
            (tools / name).write_text(text)
            (tools / name).chmod(0o755)
        self.path = f"{tools}:{os.environ['PATH']}"

    def run_host(self, stop):
        """One run; returns its result, its evidence and the guest steps, after checking that the capture came and went."""
        out, calls, capture = (self.root / f"{kind}-{stop}" for kind in ("out", "calls", "capture"))
        env = {"PATH": self.path, "HOME": str(self.root), "CALLS": str(calls), "CAPTURE": str(capture), "STOP": stop}
        result = subprocess.run(["bash", str(self.script), "run", "--profile", "split", "--kill-switch", "off", "--traffic", "idle",
                                 "--block", "out", "--out", str(out)], env=env, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(Path(f"{capture}.log").read_text(), "created\n", result.stdout + result.stderr)
        self.assertFalse(capture.exists(), "the temporary capture was left behind")
        return result, (out / "peerloss-split-ksoff-idle-out.txt").read_text(), calls.read_text().splitlines()

    def test_a_successful_run_removes_the_capture_and_keeps_the_evidence(self):
        result, evidence, calls = self.run_host("none")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for text in ("== lab-rules\n", "injection in force", "== lab-rules-end\n", "Packets: 5", "== result\n"):
            self.assertEqual(evidence.count(text), 1, text)
        self.assertEqual(calls[-4:], ["block-end", "lift", "traffic-stop", "sampler-stop"])

    def test_a_run_that_stops_early_removes_the_capture_keeps_the_evidence_and_cleans_the_guest(self):
        for stop, last, kept in (("sampler-start", "sampler-start", "saved kill switch: killSwitch=false"),
                                 ("inject", "inject", "== main-rules\n"),
                                 ("verify", "inject", "FAIL peerloss: the injection is not in force"),
                                 ("block-end", "block-end", "Packets: 5")):
            with self.subTest(stop=stop):
                result, evidence, calls = self.run_host(stop)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(kept, evidence)
                self.assertEqual(calls[-4:], [last, "lift", "traffic-stop", "sampler-stop"])

    def test_a_failed_analysis_removes_the_capture(self):
        result, evidence, calls = self.run_host("analyze")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(evidence.splitlines()[-1], "FAIL peerloss")
        self.assertEqual(calls.count("lift"), 1, "the guest was already cleaned")


if __name__ == "__main__":
    unittest.main()
