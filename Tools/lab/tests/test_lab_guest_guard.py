# SPDX-License-Identifier: MIT
"""The state-changing guest scripts of the measurement commands refuse outside a lab guest, before any change.
Run as the clean-guest route runs them (guard.sh first, script after); here the host has no lab marker, so every one stops."""
from pathlib import Path
import subprocess
import unittest

GUEST = Path(__file__).resolve().parents[1] / "tart/guest"
IN_GUEST = Path("/var/db/wgex-lab-host").exists()  # never run these inside a real lab guest: they would act


class GuestGuardTests(unittest.TestCase):
    @unittest.skipIf(IN_GUEST, "inside a lab guest")
    def test_fixtures_and_injections_refuse_outside_a_guest(self):
        for script, args in [("peerloss.sh", ["lift", "com.apple/000.wgex-lab"]),
                             ("restart-up.sh", ["trial", "cli", "wgex-lab-default", "5"]), ("floor.sh", ["reset"])]:
            source = (GUEST / "guard.sh").read_text() + (GUEST / script).read_text()
            result = subprocess.run(["bash", "-c", 'src="$(cat)"; exec bash -c "$src" bash "$@"', "bash", *args], input=source.encode(), capture_output=True, check=False)
            self.assertNotEqual(result.returncode, 0, script)
            self.assertTrue(b"VM required" in result.stderr or b"marker missing" in result.stderr, (script, result.stderr))


if __name__ == "__main__":
    unittest.main()
