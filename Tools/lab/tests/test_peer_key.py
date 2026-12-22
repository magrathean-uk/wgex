# SPDX-License-Identifier: MIT
"""The recorded digest of the lab peer's key: only a 12-hex digest can be stored, so a key can never reach the lab state."""
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("peer_key", Path(__file__).resolve().parents[1] / "peer-key.py")
K = importlib.util.module_from_spec(spec)
spec.loader.exec_module(K)


class PeerKeyRecordTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)

    def test_a_digest_round_trips_privately(self):
        path = K.record("0123456789ab\n", home=self.home)
        self.assertEqual(K.recorded(home=self.home), "0123456789ab")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        K.record("fedcba987654", home=self.home)
        self.assertEqual(K.recorded(home=self.home), "fedcba987654")

    def test_nothing_but_a_digest_is_stored(self):
        for text in ("", "0123456789a", "0123456789abc", "0123456789AB", "xyz", "SYNTHETICKEYSYNTHETICKEYSYNTHETICKEY0000=", "0123456789ab\nsecond"):
            with self.subTest(text=text[:20]), self.assertRaises(ValueError):
                K.record(text, home=self.home)
        self.assertIsNone(K.recorded(home=self.home))

    def test_a_damaged_or_linked_record_reads_as_none(self):
        path = K.record("0123456789ab", home=self.home)
        path.write_text("not a digest\n")
        self.assertIsNone(K.recorded(home=self.home))
        path.unlink()
        other = self.home / "other"
        other.write_text("0123456789ab\n")
        path.symlink_to(other)
        self.assertIsNone(K.recorded(home=self.home))
        with self.assertRaises(ValueError):
            K.record("0123456789ab", home=self.home)


if __name__ == "__main__":
    unittest.main()
