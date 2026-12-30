# SPDX-License-Identifier: MIT
"""evidence_begin of tart/measure-lib.sh: the scripts saved beside an evidence file are the ones that were used, all of them,
each with the hash of its saved copy. It runs from a copy of the tree in which clean-guest.sh, the only way to a guest, is
replaced by a stand-in that writes one header line."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

LAB = Path(__file__).resolve().parents[1]
CALL = re.compile(r'^\s*evidence_begin "\$file" (.+)$', re.M)


def callers():
    """(command, scripts) of every evidence_begin call in the measurement commands."""
    return [(path.name, call[1].split()) for path in sorted((LAB / "tart").glob("*.sh")) if path.name != "measure-lib.sh"
            for call in CALL.finditer(path.read_text())]


class EvidenceScriptsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.lab, self.bin = self.root / "tree/Tools/lab", self.root / "bin"
        self.bin.mkdir()
        used = {name for _, names in callers() for name in names}
        for name in used | {"harness-deadlines.sh", "tart/lib.sh", "tart/measure-lib.sh"}:
            (self.lab / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(LAB / name, self.lab / name)
        (self.lab / "tart/clean-guest.sh").write_text("echo header >\"$3\"\n")

    def begin(self, target, scripts):
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.root)}
        return subprocess.run(["bash", "-c", 'source "$1"; shift; evidence_begin "$@"', "_", str(self.lab / "tart/measure-lib.sh"), str(target), *scripts],
                              env=env, capture_output=True, text=True, timeout=60, check=False)

    def test_every_script_of_every_command_is_kept_with_the_hash_of_its_copy(self):
        self.assertGreater(len(callers()), 5)
        for number, (command, scripts) in enumerate(callers()):
            with self.subTest(command=command):
                target = self.root / f"out/{number}.txt"
                result = self.begin(target, scripts)
                self.assertEqual(result.returncode, 0, result.stderr)
                recorded = re.findall(r"(?m)^script: (\S+) sha256 ([0-9a-f]{64})$", target.read_text())
                self.assertEqual([name for name, _ in recorded], scripts)
                for name, digest in recorded:
                    copy = Path(f"{target}.scripts") / name
                    self.assertEqual(hashlib.sha256(copy.read_bytes()).hexdigest(), digest, name)
                    self.assertEqual(copy.read_bytes(), (LAB / name).read_bytes(), name)

    def test_a_copy_or_a_hash_that_fails_stops_the_run(self):
        for tool in ("cp", "shasum"):
            with self.subTest(tool=tool):
                fake = self.bin / tool
                fake.write_text("#!/bin/bash\nexit 1\n")
                fake.chmod(0o755)
                target = self.root / f"out/{tool}.txt"
                result = self.begin(target, ["tart/peerloss.sh"])
                fake.unlink()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("lab: cannot", result.stderr)
                self.assertNotIn("script:", target.read_text())
                self.assertRegex(target.read_text().splitlines()[-1], r"^FAIL cannot (save|hash) ", "the file says that it is not whole")


if __name__ == "__main__":
    unittest.main()
