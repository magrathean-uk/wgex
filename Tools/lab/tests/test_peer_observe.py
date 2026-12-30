# SPDX-License-Identifier: MIT
"""`peer observe start` succeeds only when both listeners are bound. Fake tools and fake sockets; nothing opens a port."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[3]
# Runs the script's own listener program with sockets that only record their bind and never receive anything.
FAKE_SOCKETS = '''
import os, socket, sys, time
root = os.environ["WGEX_LAB_PEER_TEST_ROOT"]
fail = open(root + "/fail").read()
class FakeSocket:
    def __init__(self, family=socket.AF_INET, kind=socket.SOCK_STREAM):
        self.kind = "udp" if kind == socket.SOCK_DGRAM else "tcp"
        self.reader, self.writer = os.pipe()
    def setsockopt(self, *_): pass
    def listen(self, _): pass
    def fileno(self): return self.reader
    def bind(self, address):
        if fail == "hang": time.sleep(60)
        if not 0 <= address[1] <= 65535: raise OverflowError("bind(): port must be 0-65535.")
        if fail == self.kind: raise OSError("fake %s bind refused" % self.kind)
        with open(root + "/binds", "a") as binds: binds.write("%s %s:%d\\n" % (self.kind, *address))
socket.socket = FakeSocket
program = sys.argv[2]
sys.argv = ["-c", *sys.argv[3:]]
exec(program, {"__name__": "__main__"})
'''


class PeerObserveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.observe = self.root / "observe"
        for name in ("state", "bin", "observe"):
            (self.root / name).mkdir()
        (self.root / "fixture-only").touch()
        (self.root / "fail").touch()
        (self.root / "sockets.py").write_text(FAKE_SOCKETS)
        self.tool("python3", f'echo $$ >>"$WGEX_LAB_PEER_TEST_ROOT/pids"\nexec "{sys.executable}" -I "$WGEX_LAB_PEER_TEST_ROOT/sockets.py" "$@"')
        self.tool("tcpdump", 'echo $$ >>"$WGEX_LAB_PEER_TEST_ROOT/pids"\nexec tail -f /dev/null')
        for name in ("ip", "wg", "tc", "iperf3"):
            self.tool(name, "exit 0")
        self.env = dict(os.environ, WGEX_LAB_PEER_TEST_ROOT=str(self.root))
        # The observer that is already running, with what it logged.
        self.old = subprocess.Popen(["tail", "-f", "/dev/null"])
        # Reaped as soon as it ends, as init does in the peer; the script waits for the process to be gone.
        threading.Thread(target=self.old.wait, daemon=True).start()
        self.addCleanup(self.end_processes)
        (self.observe / "listener.pid").write_text(f"{self.old.pid}\n")
        for name in ("listen.log", "dump.log"):
            (self.observe / name).write_text("earlier evidence\n")

    def tool(self, name, body):
        path = self.root / "bin" / name
        path.write_text(f"#!/bin/bash\n{body}\n")
        path.chmod(0o700)

    def started(self):
        path = self.root / "pids"
        return [int(line) for line in path.read_text().split()] if path.exists() else []

    def end_processes(self):
        for pid in self.started():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.old.kill()
        self.old.wait()

    def run_script(self, *args):
        return subprocess.run(["bash", str(ROOT / "Tools/lab/lima/peer-observe.sh"), "--dry-run", *args], env=self.env,
                              stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=30)

    def assert_nothing_left_running(self):
        for pid in self.started():
            with self.assertRaises(ProcessLookupError, msg=f"process {pid} was left running"):
                os.kill(pid, 0)

    def test_an_impossible_port_is_refused_before_the_running_observer_is_touched(self):
        for port in ("65536", "99999"):
            result = self.run_script("start", port)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"port must be at most 65535", result.stderr)
            self.assertEqual(result.stdout, b"")
            self.assertIsNone(self.old.poll(), "the running observer was stopped")
            self.assertTrue((self.observe / "listener.pid").exists())
            for name in ("listen.log", "dump.log"):
                self.assertEqual((self.observe / name).read_text(), "earlier evidence\n")
            self.assertEqual(self.started(), [], "a tool was started")

    def test_the_highest_port_starts_once_both_sockets_are_bound_and_stop_ends_it(self):
        result = self.run_script("start", "65535")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"listeners on 10.77.0.1:65535", result.stdout)
        self.assertEqual((self.root / "binds").read_text(), "tcp 10.77.0.1:65535\nudp 10.77.0.1:65535\n")
        self.assertEqual(self.old.wait(timeout=5), -signal.SIGTERM, "the earlier observer still runs")
        self.assertEqual((self.observe / "listen.log").read_text(), "")
        self.assertEqual(len(self.started()), 2)
        for pid in self.started():
            os.kill(pid, 0)
        self.assertEqual(self.run_script("show").returncode, 0)
        # A second start finds the ready file of the first one and must not take it for its own.
        (self.root / "fail").write_text("udp")
        self.assertNotEqual(self.run_script("start", "65535").returncode, 0)
        (self.root / "fail").write_text("")
        self.assertEqual(self.run_script("start").returncode, 0)
        self.assertIn("udp 10.77.0.1:7777\n", (self.root / "binds").read_text())
        self.assertEqual(self.run_script("stop").returncode, 0)
        self.assert_nothing_left_running()

    def assert_start_fails(self):
        result = self.run_script("start", "7777")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"observer:", result.stdout, "a failed start must not report success")
        self.assertIn(b"the listeners on 10.77.0.1:7777 did not start", result.stderr)
        self.assertEqual(len(self.started()), 2, "tcpdump and the listener were both started")
        self.assert_nothing_left_running()
        shown = self.run_script("show")
        self.assertNotEqual(shown.returncode, 0, "empty logs must not read as evidence")
        self.assertIn(b"observer not started", shown.stderr)
        return result

    def test_either_failed_bind_fails_the_start_and_leaves_nothing_behind(self):
        for kind in ("tcp", "udp"):
            with self.subTest(kind=kind):
                (self.root / "pids").unlink(missing_ok=True)
                (self.root / "fail").write_text(kind)
                self.assertIn(f"fake {kind} bind refused".encode(), self.assert_start_fails().stderr)

    def test_a_listener_that_never_becomes_ready_fails_the_start(self):
        (self.root / "fail").write_text("hang")
        # The wait counts its steps; a short step keeps the test quick.
        self.tool("sleep", "exec /bin/sleep 0.01")
        self.assert_start_fails()


if __name__ == "__main__":
    unittest.main()
