# SPDX-License-Identifier: MIT
"""The host half of `just lab ondemand run OD-OFFLINE-BOOT` over a stand-in guest: the wait for the rebooted guest has its bound,
and a run that gives up puts the network service back. The scripts run from a copy of the tree in which clean-guest.sh, the
only way to a guest, is replaced, so nothing here can reach a VM."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

LAB = Path(__file__).resolve().parents[1]
COPIED = ("harness-deadlines.sh", "ondemand/scenarios.py", "tart/lib.sh", "tart/measure-lib.sh", "tart/ondemand.sh", "tart/guest/ondemand.sh")
READY = int(re.search(r"(?m)^HARNESS_WAIT_READY=(\d+)$", (LAB / "harness-deadlines.sh").read_text())[1])
# The first two observations are refused, as while the guest reboots; with NEVER set, all of them are.
GUEST = r"""#!/bin/bash
[[ "$1" != header ]] || { echo header >"$3"; exit; }
echo "$4" >>"$CALLS"
[[ "$4" == offline-observe ]] || exit 0
[[ -z "$NEVER" ]] && (($(grep -c offline-observe "$CALLS") > 2)) || exit 1
printf 'meta run-id=%s\nmeta profile-id=x\nmark agent-up 1800000000.000\nmark network-restored 1800000040.000\nmark settled 1800000060.000\n' "$3"
awk 'BEGIN { for (i = 0; i < 80; i++) { up = i >= 40; printf "18000000%02d.100 pid=100 refs=1 {\"phase\":\"%s\",\"protection\":\"%s\",\"onDemand\":{\"armedProfileID\":\"x\",\"activated\":true,\"network\":\"%s\"}}\n", i, up ? "active" : "reasserting", up ? "protected" : "blocked", up ? "ethernet" : "none" } }'
"""


class OfflineBootHostTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        lab = self.root / "tree/Tools/lab"
        for name in COPIED:
            (lab / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(LAB / name, lab / name)
        (lab / "tart/clean-guest.sh").write_text(GUEST)
        self.script = lab / "tart/ondemand.sh"
        self.calls, self.out, self.bin = self.root / "calls", self.root / "out", self.root / "bin"
        self.calls.write_text("")
        self.bin.mkdir()
        (self.bin / "sleep").write_text("#!/bin/bash\n")
        (self.bin / "sleep").chmod(0o755)

    def run_host(self, scale=None, never=False, script=None):
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.root), "CALLS": str(self.calls), "NEVER": "1" if never else ""}
        if scale is not None:
            env["WGEX_LAB_HARNESS_SCALE"] = scale
        return subprocess.run(["bash", str(script or self.script), "run", "OD-OFFLINE-BOOT", "--out", str(self.out)], env=env, capture_output=True, text=True,
                              timeout=60, check=False)

    def test_the_run_reaches_the_observation_with_no_inherited_bound(self):
        result = self.run_host()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("unbound variable", result.stderr)
        self.assertEqual(self.calls.read_text().split(), ["baseline", "offline-prepare", "offline-observe", "offline-observe", "offline-observe", "offline-restore"])

    def test_the_scale_changes_the_bound(self):
        probe = self.script.with_name("probe.sh")
        text = self.script.read_text()
        line = "    deadline=$((SECONDS + LAB_WAIT_READY))\n"
        self.assertEqual(text.count(line), 1)
        probe.write_text(text.replace(line, '    echo "bound=$LAB_WAIT_READY"\n    exit\n'))
        for scale, factor in ((None, 4), ("1", 1), ("8", 8)):
            with self.subTest(scale=scale):
                shutil.rmtree(self.out, ignore_errors=True)
                self.assertIn(f"bound={READY * factor}\n", self.run_host(scale=scale, script=probe).stdout)

    def test_a_wrong_scale_stops_before_the_guest_is_touched(self):
        for scale in ("0", "9", "2.5", "x"):
            with self.subTest(scale=scale):
                result = self.run_host(scale=scale)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("WGEX_LAB_HARNESS_SCALE must be an integer 1..8", result.stderr)
                self.assertEqual(self.calls.read_text(), "")
                self.assertFalse(self.out.exists())

    def test_a_guest_that_never_comes_back_fails_and_gets_its_network_service_back(self):
        deadlines = self.script.parent.parent / "harness-deadlines.sh"
        deadlines.write_text(re.sub(r"(?m)^HARNESS_WAIT_READY=.*$", "HARNESS_WAIT_READY=1", deadlines.read_text()))
        result = self.run_host(scale="1", never=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("bootedOffline: FAIL cannot be made", result.stdout)
        self.assertEqual(self.calls.read_text().split()[-1], "offline-restore")


if __name__ == "__main__":
    unittest.main()
