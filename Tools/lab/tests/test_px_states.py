# SPDX-License-Identifier: MIT
"""The state table read behind check g of the port-exclusion spike and row: px-spike.sh states with a fake sudo, and the spike
driver around it. Never a VM, never a guest, never a socket."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


P = load("px_spike", ROOT / "Tools/lab/m08/px-spike.py")
U = "192.168.64.5"
A = P.TUNNEL_ADDRESS
ECHO = ("1.1.1.1", 80)
STUN = ("162.159.207.0", 3478)


class StateReadTests(unittest.TestCase):
    """The real guest script with a fake sudo, read back through the driver."""
    LINE = f"en0 udp {U}:1911 ({A}:1911) -> 203.0.113.9:50109 MULTIPLE:SINGLE"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "px-spike.sh").write_bytes((ROOT / "Tools/lab/m08/guest/px-spike.sh").read_bytes())
        (self.root / "guard.sh").write_text("guest_guard() { :; }\n")
        (self.root / "bin").mkdir()
        sudo = self.root / "bin/sudo"
        sudo.write_text('#!/usr/bin/env bash\n[[ "$*" == "-n pfctl -ss" ]] || exit 99\nprintf %s "$FAKE_TABLE"\nexit "$FAKE_STATUS"\n')
        sudo.chmod(0o755)

    def guest(self, table, status=0):
        """(exit code, output) of the states action when pfctl prints table and exits with status."""
        env = dict(os.environ, PATH=f"{self.root / 'bin'}:{os.environ['PATH']}", FAKE_TABLE=table, FAKE_STATUS=str(status))
        done = subprocess.run(["bash", str(self.root / "px-spike.sh"), "states"], env=env, capture_output=True, text=True)
        return done.returncode, done.stdout

    def spike(self, outputs):
        spike = P.Spike.__new__(P.Spike)
        spike.guest, outputs = U, list(outputs)
        spike.session = SimpleNamespace(output=self.root, guest_file=lambda data, name: None, ssh=lambda command, check=True: b"")
        spike.live = SimpleNamespace(tunnel_interfaces=lambda text: ["utun4"])
        spike.ensure_service = spike.cleanup_rules = lambda: None
        spike.en0 = lambda: dict(router="192.168.64.1", resolver="192.168.64.1")
        spike.protection = lambda: "unprotected"
        spike.literals = lambda resolver: (ECHO, STUN)
        spike.install_profile = lambda entries: "uuid"
        spike.activate_or_diagnose = lambda uuid, notes: None

        def px(action, *args, check=True):
            if action == "states":
                self.assertFalse(check)
                return outputs.pop(0)
            return {"main-nat": 'nat-anchor "com.apple/*" all\n', "show": "# nat\n# rules\npass out quick all\n# end\n"}.get(action, "")
        spike.px = px
        spike.capture = lambda label, probes, public=(), after_probe=None: (dict(en0=[], utun=[], peer=[], result=dict(probes={})), after_probe() if after_probe else None)
        return spike

    def test_the_guest_reports_a_failed_read(self):
        code, text = self.guest(self.LINE + "\n")
        self.assertEqual((code, P.parse_states(text)), (0, self.LINE))
        code, text = self.guest("")
        self.assertEqual((code, P.parse_states(text)), (0, ""))
        for table in ("", self.LINE + "\n", "cut in the middle of a li"):
            code, text = self.guest(table, status=1)
            self.assertEqual((code, P.parse_states(text)), (1, None), table)

    def test_no_output_or_cut_output_is_a_failed_read(self):
        for text in ("", None, self.LINE + "\n", f"# states\n{self.LINE}\n", "# end\n"):
            self.assertIsNone(P.parse_states(text), text)

    def test_g_needs_two_successful_reads(self):
        full, empty = self.guest(self.LINE + "\n")[1], self.guest("")[1]
        failed = self.guest("", status=1)[1]
        for before, after, want in ((full, empty, "PASS"), (full, full, "FAIL"), (full, failed, "FAIL"), (full, "", "FAIL"),
                                    (failed, empty, "FAIL"), (empty, empty, "FAIL"), (failed, failed, "FAIL")):
            with self.subTest(before=before, after=after):
                m = {}
                self.spike([before, after]).run(m, [])
                g = P.judge(m)["g"]
                self.assertEqual(g["state"], want)
                self.assertEqual("the state table read failed" in g["summary"], failed in (before, after) or not after)
                self.assertEqual((self.root / "px-states-after.txt").read_text(), after)

    def test_a_failed_diagnostic_read_is_named_and_ends_nothing(self):
        spike = self.spike([self.guest("", status=1)[1]])
        spike.stack = lambda label: ""
        spike.aux = lambda label: dict
        record = spike.r3_window("v1", P.main_probes(U, ECHO, STUN), (), ECHO, STUN)
        self.assertEqual(record["states"], ["(the state table read failed)"])


if __name__ == "__main__":
    unittest.main()
