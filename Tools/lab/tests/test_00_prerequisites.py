# SPDX-License-Identifier: MIT
"""First in discovery order. Running `python3 -m unittest discover` over this directory without tests/run.sh skips the
setup run.sh does (physical scratch path, published guest helpers); this test fails first, once, with the reason, instead of
leaving dozens of unrelated failures to decode."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]


class PrerequisiteTests(unittest.TestCase):
    def test_python_entry_has_its_prerequisites(self):
        spec = importlib.util.spec_from_file_location("prereq_first", ROOT / "Tools/lab/prereq.py")
        prereq = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(prereq)
        failures = prereq.run(["lab-python"]).failures
        self.assertEqual(failures, [], "prerequisites missing (run `python3 -I -B Tools/lab/prereq.py --scope lab-python`):\n" + "\n".join(failures))


if __name__ == "__main__":
    unittest.main()
