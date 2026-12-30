# SPDX-License-Identifier: MIT
"""The host side of `just lab traffic run` with a stub guest and peer: what a disconnect that fails does to the verdict.
The real host script and judge run in a temporary tree; no VM and no network."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

LAB = Path(__file__).resolve().parents[1]
DOWN = ("downPayloadFails", "downFarEndSilent", "downEgressIsPhysical")
FAILED_START = ("startFailed", "routesRestoredAfterFailedStart", "resolversRestoredAfterFailedStart")

MEASURE_LIB = """
MEASURE_DRY=()
measure_die() { printf 'lab: %s\\n' "$*" >&2; exit 1; }
evidence_begin() { mkdir -p "$(dirname "$1")"; : >"$1"; }
guest_run() { bash "$LAB_ROOT/guest-stub" "$@"; }
"""
# `disconnect` number N of the run behaves as DISCONNECT says when N is DISCONNECT_AT, and is acknowledged otherwise.
GUEST = r"""#!/usr/bin/env bash
shift
printf '%s\n' "$*" >>"$LAB_ROOT/calls"
case "$1" in
  facts) echo "facts address=10.77.0.2 dns=10.77.0.1 allowed=$ALLOWED" ;;
  killswitch) echo 'killswitch value=true' ;;
  snapshot) printf '== routes\ndefault 192.0.2.1 UGScg en0\n== resolvers\nresolver #1\n  nameserver[0] : 192.0.2.1\n' ;;
  connect) echo "connect result=$CONNECT" ;;
  status) echo 'status phase=active protection=protected systemDNSRoute=tunnel' ;;
  payload) echo "payload local=none sent=$4 reply=" ;;
  udp-probe) echo 'udp-probe dst=203.0.113.9 port=9 sent=3' ;;
  capture-stop) printf '== capture %s en0\n50.0 IP 192.0.2.5.4000 > 203.0.113.9.9: UDP, length 16\n' "$2" ;;
  disconnect)
    if [[ "$(grep -c '^disconnect$' "$LAB_ROOT/calls")" == "$DISCONNECT_AT" ]]; then
      case "$DISCONNECT" in
        silent-failure) exit 1 ;;
        late-failure) echo 'disconnect result=idle'; exit 1 ;;
        silent-success) exit 0 ;;
        timeout) echo 'FAIL the tunnel did not reach idle within 60 s of down'; exit 0 ;;
      esac
    fi
    echo 'disconnect result=idle'
    ;;
esac
"""
PEER = r"""#!/usr/bin/env bash
while [[ "$1" != -- ]]; do shift; done
shift 6
printf 'peer %s\n' "$*" >>"$LAB_ROOT/calls"
[[ "$1" != capture-stop ]] || echo "== wg0 $2"
"""


class DisconnectTests(unittest.TestCase):
    def run_traffic(self, profile, disconnect="idle"):
        """(exit status, {check: whether it is ok}, the calls to the guest and the peer) of one run."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            for name in ("tart/traffic.sh", "traffic.py", "lima/peer-traffic.sh"):
                target = root / "Tools/lab" / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(LAB / name, target)
            (root / "bin").mkdir()
            for path, text in (("Tools/lab/tart/measure-lib.sh", MEASURE_LIB), ("Tools/lab/lima/vm-lima", PEER),
                               ("guest-stub", GUEST), ("bin/sleep", "#!/bin/sh\n")):
                (root / path).write_text(text)
                (root / path).chmod(0o755)
            failed_start = profile == "failstart"
            result = subprocess.run(
                ["bash", str(root / "Tools/lab/tart/traffic.sh"), "run", "--profile", profile, "--out", str(root / "out")],
                env=dict(os.environ, PATH=f"{root / 'bin'}:{os.environ['PATH']}", LAB_ROOT=str(root), DISCONNECT=disconnect, DISCONNECT_AT="1",
                         ALLOWED="0.0.0.0/1,128.0.0.0/1" if failed_start else "10.77.0.0/24",
                         CONNECT="not-protected iface=none" if failed_start else "protected iface=utun5"),
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
            checks = {}
            for line in result.stdout.splitlines():
                name, separator, verdict = line.partition(": ")
                if separator and (verdict == "ok" or verdict.startswith("FAIL ")):
                    checks[name] = verdict == "ok"
            self.assertTrue(checks, result.stdout + result.stderr)
            return result.returncode, checks, (root / "calls").read_text().splitlines()

    def test_an_idle_acknowledgement_lets_the_checks_be_made(self):
        _, checks, _ = self.run_traffic("split")
        self.assertEqual({name: checks[name] for name in DOWN}, dict.fromkeys(DOWN, True))
        status, checks, _ = self.run_traffic("failstart")
        self.assertEqual({name: checks[name] for name in FAILED_START}, dict.fromkeys(FAILED_START, True))
        self.assertEqual(status, 0)

    def test_a_disconnect_that_was_not_acknowledged_fails_its_checks_and_the_clean_up_still_runs(self):
        for profile, names in (("split", DOWN), ("failstart", FAILED_START)):
            for disconnect in ("silent-failure", "late-failure", "silent-success", "timeout"):
                with self.subTest(profile=profile, disconnect=disconnect):
                    status, checks, calls = self.run_traffic(profile, disconnect)
                    self.assertEqual({name: checks[name] for name in names}, dict.fromkeys(names, False))
                    self.assertNotEqual(status, 0)
                    self.assertEqual(calls[-4:], ["resolver-change restore", "disconnect", "cleanup", "peer cleanup"])


if __name__ == "__main__":
    unittest.main()
