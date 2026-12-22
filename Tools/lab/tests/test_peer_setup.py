# SPDX-License-Identifier: MIT
"""Run Linux provisioning logic with scratch state and mandatory fake commands."""
import os
import re
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]


class PeerSetupTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state = self.root / "state"
        self.state.mkdir()
        # Stands in for /etc/wireguard, where wg-quick@wg0 reads wg0.conf at boot.
        (self.root / "wireguard").mkdir()
        (self.root / "bin").mkdir()
        (self.root / "fixture-only").touch()
        (self.root / "wg-present").touch()
        # Non-key placeholders; the fake wg never parses cryptographic input.
        for name in ["server.key", "client1.pub"]:
            (self.state / name).write_text("fixture input omitted\n")
        fake = self.root / "bin/fake"
        fake.write_text('''#!/bin/bash
set -eu
root="${WGEX_LAB_PEER_TEST_ROOT:?}"
name="${0##*/}"
printf '%s %s\\n' "$name" "$*" >>"$root/commands"
case "$name $*" in
  'ip link show wg0') test -f "$root/wg-present" ;;
  'ip link show eth0') test ! -f "$root/missing-uplink" ;;
  'ip link add wg0 type wireguard') touch "$root/wg-present" ;;
  'wg show wg0') test ! -f "$root/not-wireguard" ;;
  'wg genkey') printf 'generated-%s%s\\n' "$RANDOM" "$RANDOM" ;;
  'wg genpsk') printf 'generated-psk-%s%s\\n' "$RANDOM" "$RANDOM" ;;
  'wg pubkey') key="$(cat)"; printf 'public-of-%s\\n' "$key" ;;
  'wg syncconf wg0 '*) test -f "$root/state/owned" ;;
  'tc qdisc show dev '*) if [[ -f "$root/qdisc" ]]; then cat "$root/qdisc"; fi ;;
  'tc qdisc del dev '*) : >"$root/qdisc" ;;
esac
''')
        fake.chmod(0o700)
        for name in ["ip", "wg", "tc", "iperf3", "python3", "tcpdump"]:
            (self.root / "bin" / name).symlink_to("fake")
        self.env = dict(os.environ, WGEX_LAB_PEER_TEST_ROOT=str(self.root), PATH=str(self.root / "bin") + os.pathsep + os.environ["PATH"])

    def run_script(self, name, *args):
        return subprocess.run(["bash", str(ROOT / "Tools/lab/lima" / name), "--dry-run", *args], env=self.env,
                              capture_output=True, check=False)

    def commands(self):
        path = self.root / "commands"
        return path.read_text() if path.exists() else ""

    def test_adoption_is_explicit_and_repeated_up_is_idempotent(self):
        refused = self.run_script("peer-provision.sh", "up", "https://deb.debian.org/debian")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"--adopt", refused.stderr)
        self.assertNotIn("syncconf", self.commands())
        for flags in [("--adopt",), ()]:
            result = self.run_script("peer-provision.sh", "up", "https://deb.debian.org/debian", *flags)
            self.assertEqual(result.returncode, 0, "fake peer setup failed")
            self.assertTrue((self.state / "owned").is_file())
        self.assertNotIn("ip link add", self.commands())

    def test_generated_keys_are_fresh_each_run_and_never_printed(self):
        keys = []
        for _ in range(2):
            result = self.run_script("peer-provision.sh", "up", "https://deb.debian.org/debian", "--adopt", "--generate-keys")
            self.assertEqual(result.returncode, 0)
            keys.append((self.state / "server.key").read_text())
            self.assertNotIn(b"generated-", result.stdout + result.stderr)
            self.assertEqual((self.state / "server.key").stat().st_mode & 0o077, 0, "private key readable by others")
        self.assertTrue(keys[0].startswith("generated-"))
        self.assertNotEqual(keys[0], keys[1], "keys must be new on every run")
        self.assertEqual((self.state / "client1.pub").read_text(), "public-of-" + (self.state / "client1.key").read_text())

    def generated_peer(self):
        result = self.run_script("peer-provision.sh", "up", "https://deb.debian.org/debian", "--adopt", "--generate-keys")
        self.assertEqual(result.returncode, 0, result.stderr)
        conf = (self.state / "wg0.conf").read_text()
        return conf, [block.strip() for block in conf.split("[Peer]")[1:]]

    def profile(self, variant):
        result = self.run_script("peer-provision.sh", "profile", variant)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.decode()

    def test_the_peer_authorises_a_second_client_and_one_with_a_preshared_key(self):
        conf, peers = self.generated_peer()
        self.assertEqual(len(peers), 3)
        by_address = {re.search(r"AllowedIPs = (\S+)", block)[1]: block for block in peers}
        self.assertEqual(sorted(by_address), ["10.77.0.2/32", "10.77.0.3/32", "10.77.0.4/32"])
        keys = {name: (self.state / f"{name}.key").read_text() for name in ("client1", "client2", "client3", "client4")}
        self.assertEqual(len(set(keys.values())), 4, "every client has its own key")
        self.assertIn((self.state / "client3.pub").read_text().strip(), by_address["10.77.0.3/32"])
        self.assertNotIn("public-of-" + keys["client2"].strip(), conf, "the wrong-key client stays unauthorised")
        # Only the psk client's entry carries the preshared key; the others have none (so their handshake needs none).
        psk = (self.state / "psk.key").read_text().strip()
        self.assertIn("PresharedKey = " + psk, by_address["10.77.0.4/32"])
        self.assertEqual(conf.count("PresharedKey"), 1)
        for name in ("psk.key", "client3.key", "client4.key"):
            self.assertEqual((self.state / name).stat().st_mode & 0o077, 0, name + " readable by others")
        # The boot configuration holds the same peers, so a peer reboot keeps them.
        self.assertEqual((self.root / "wireguard/wg0.conf").read_text().count("[Peer]"), 3)

    def test_second_and_psk_profiles_match_the_peer_entries(self):
        self.generated_peer()
        second, psk, first = self.profile("second"), self.profile("psk"), self.profile("default")
        self.assertIn("PrivateKey = " + (self.state / "client3.key").read_text().strip(), second)
        self.assertIn("Address = 10.77.0.3/24", second)
        self.assertNotIn("PresharedKey", second)
        self.assertIn("PrivateKey = " + (self.state / "client4.key").read_text().strip(), psk)
        self.assertIn("Address = 10.77.0.4/24", psk)
        self.assertEqual(re.findall(r"PresharedKey = (\S+)", psk), [(self.state / "psk.key").read_text().strip()], "the same key on both sides")
        self.assertNotIn("PresharedKey", first, "the lab client needs no preshared key")
        self.assertIn("Address = 10.77.0.2/24", first)

    def test_a_peer_that_predates_the_variants_says_so_instead_of_writing_a_profile_that_cannot_connect(self):
        for name in ["client1.key", "client2.key"]:
            (self.state / name).write_text("fixture input omitted\n")
        for variant in ("second", "psk"):
            result = self.run_script("peer-provision.sh", "profile", variant)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"just lab peer up", result.stderr)

    def test_adoption_refuses_non_wireguard_interface(self):
        (self.root / "not-wireguard").touch()
        result = self.run_script("peer-provision.sh", "up", "https://deb.debian.org/debian", "--adopt")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.state / "owned").exists())
        self.assertNotIn("syncconf", self.commands())

    def test_missing_fault_cleanup_succeeds_without_touching_network_commands(self):
        for _ in range(2):
            self.assertEqual(self.run_script("peer-fault.sh", "cleanup").returncode, 0)
        self.assertEqual(self.commands(), "")
        check = self.run_script("peer-fault.sh", "check")
        self.assertNotEqual(check.returncode, 0)
        self.assertIn(b"peer up", check.stderr)

    def test_stale_fault_is_idempotent_and_foreign_qdisc_is_retained(self):
        (self.state / "owned").touch()
        (self.state / "netem-owned").write_text("eth0\n")
        (self.root / "qdisc").write_text("qdisc fq_codel 0: root refcnt 2\n")
        self.assertEqual(self.run_script("peer-fault.sh", "cleanup").returncode, 0)
        self.assertFalse((self.state / "netem-owned").exists())
        self.assertNotIn("qdisc del", self.commands())
        self.assertEqual(self.run_script("peer-fault.sh", "cleanup").returncode, 0)

    def test_owned_netem_is_removed_once(self):
        (self.state / "owned").touch()
        (self.state / "netem-owned").write_text("eth0\n")
        (self.root / "qdisc").write_text("qdisc netem 8001: root refcnt 2 limit 1000 loss 20%\n")
        for _ in range(2):
            self.assertEqual(self.run_script("peer-fault.sh", "cleanup").returncode, 0)
        self.assertEqual(self.commands().count("tc qdisc del dev eth0 root"), 1)

    def test_cleanup_of_a_disappeared_interface_is_idempotent(self):
        (self.state / "owned").touch()
        (self.state / "netem-owned").write_text("eth0\n")
        (self.root / "missing-uplink").touch()
        for _ in range(2):
            self.assertEqual(self.run_script("peer-fault.sh", "cleanup").returncode, 0)
        self.assertFalse((self.state / "netem-owned").exists())
        self.assertNotIn("tc ", self.commands())

    def test_fixture_seam_refuses_live_invocation(self):
        result = subprocess.run(["bash", str(ROOT / "Tools/lab/lima/peer-fault.sh"), "cleanup"], env=self.env, capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.commands(), "")
