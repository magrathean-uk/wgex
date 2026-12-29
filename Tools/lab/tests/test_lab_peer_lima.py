# SPDX-License-Identifier: MIT
"""`just lab peer up` with limactl directly: no VM without a pinned image, and the client profile never shown or loose."""
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
FAKE = """#!/bin/bash
# Fake limactl and fake peer: records calls; the peer's profile action prints a private key marker.
echo "$0 $*" >>"$FAKE_LOG"
case "$1" in
  # peer.sh removes the configuration when it returns, so it is kept here as limactl saw it.
  create) cp "${@: -1}" "$FAKE_LOG.yaml" ;;
  list) exit 1 ;;
  shell)
    args="$*"
    case "$args" in
      *"provision.sh profile"*) printf '[Interface]\\nPrivateKey = SECRET-KEY-MARKER\\n' ;;
      *"wg show wg0 public-key"*) [[ -n "$FAKE_NO_DIGEST" ]] || echo "0123456789ab" ;;
      *"ip -4 -o addr show"*) echo '2: eth1    inet 192.168.64.12/24 brd 192.168.64.255 scope global eth1' ;;
    esac ;;
esac
exit 0
"""


class PeerUpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "bin").mkdir()
        fake = self.root / "bin/limactl"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        self.log = self.root / "calls"
        self.log.touch()
        self.env = dict(os.environ, PATH=f"{self.root / 'bin'}:{os.environ['PATH']}", FAKE_LOG=str(self.log),
                        HOME=str(self.root), WGEX_LAB_PEER_PIN=str(self.root / "pin"))

    def up(self, *args):
        return subprocess.run(["bash", str(ROOT / "Tools/lab/peer.sh"), "up", *args], env=self.env, capture_output=True, check=False)

    def test_an_empty_pin_creates_nothing(self):
        (self.root / "pin").write_text("location=\ndigest=\n")
        result = self.up("--client-conf", str(self.root / "client.conf"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"no pinned peer image", result.stderr)
        self.assertNotIn("create", self.log.read_text())

    def test_pinned_image_is_created_by_digest_and_the_client_profile_is_private(self):
        digest = "sha256:" + "ab" * 32
        (self.root / "pin").write_text(f"location=https://example.invalid/debian.qcow2\ndigest={digest}\n")
        conf = self.root / "keep/client.conf"
        result = self.up("--client-conf", str(conf))
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text()
        self.assertIn("create --name wg-peer", calls)
        given = (self.root / "calls.yaml").read_text()
        self.assertIn('\nimages:\n  - location: "https://example.invalid/debian.qcow2"\n    arch: aarch64\n'
                      f'    digest: "{digest}"\n', given)
        self.assertIn("provision.sh up", calls)
        self.assertIn("--generate-keys", calls)
        # The profile exists with no group or other access, and nothing of it reached the terminal.
        self.assertEqual(stat.S_IMODE(conf.stat().st_mode), 0o600)
        self.assertIn("SECRET-KEY-MARKER", conf.read_text())
        self.assertNotIn(b"SECRET-KEY-MARKER", result.stdout + result.stderr)
        # The command printed is the one that works on this host: Lima's forward, not the vmnet address the host cannot reach.
        self.assertIn(b"next: WGEX_LAB_PEER_ADDRESS=127.0.0.1 just lab relay start", result.stdout)
        self.assertNotIn(b"WGEX_LAB_PEER_ADDRESS=192.168.64", result.stdout)
        self.assertIn(b"may not reach the peer's vmnet address (192.168.64.12)", result.stdout)

    def test_peer_up_records_the_digest_of_the_peers_own_key_and_never_the_key(self):
        (self.root / "pin").write_text("location=https://example.invalid/d.qcow2\ndigest=sha256:" + "ab" * 32 + "\n")
        result = self.up("--client-conf", str(self.root / "keep/client.conf"))
        self.assertEqual(result.returncode, 0, result.stderr)
        records = list(self.root.glob(".local/state/wgex-lab/*/peer/server-key-hash"))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].read_text(), "0123456789ab\n")
        self.assertEqual(stat.S_IMODE(records[0].stat().st_mode), 0o600)
        # The digest is made by the command the live check compares with, so the two can only differ by the peer's key.
        import test_live_replay as replay
        self.assertIn(replay.LIVE.PEER_KEY_DIGEST_SCRIPT, self.log.read_text().replace("\\", ""))
        # An unreadable key digest is a failure of peer up, not an empty record.
        for record in records:
            record.unlink()
        self.env["FAKE_NO_DIGEST"] = "1"
        failed = self.up("--client-conf", str(self.root / "keep/client2.conf"))
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn(b"key digest could not be read", failed.stderr)
        self.assertFalse(list(self.root.glob(".local/state/wgex-lab/*/peer/server-key-hash")))

    def test_the_client_profile_cannot_be_written_into_the_repository(self):
        (self.root / "pin").write_text("location=https://example.invalid/d.qcow2\ndigest=sha256:" + "cd" * 32 + "\n")
        result = self.up("--client-conf", str(ROOT / "client.conf"))
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((ROOT / "client.conf").exists())


if __name__ == "__main__":
    unittest.main()
