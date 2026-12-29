# SPDX-License-Identifier: MIT
"""Relay lifecycle uses fake process inventory; never reads/signals a host relay."""
import os
from pathlib import Path
import tempfile
import unittest

import test_live_replay as replay


class RelayInventory:
    def __init__(self, script, control):
        self.processes = {123: f'python3 -I -B {script} 192.168.64.1:51820 192.168.64.12:51820 --control {control}'}
        self.killed, self.started, self.clock = [], [], 0

    def candidates(self):
        return list(self.processes)

    def command(self, pid):
        return self.processes.get(pid, "")

    def listeners(self):
        return sorted(self.processes)

    def alive(self, pid):
        return pid in self.processes

    def terminate(self, pid):
        self.killed.append(pid)
        del self.processes[pid]

    def start(self, argv, log):
        self.started.append(argv)
        self.processes[456] = " ".join(argv)
        return 456

    def sleep(self, seconds):
        self.clock += seconds

    def monotonic(self):
        return self.clock


class RelayManagerTests(unittest.TestCase):
    def test_adopts_own_stable_relay_without_pid_file(self):
        manager = replay.module("manager", "relay-manager.py")
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
            state = Path(directory)
            runner = RelayInventory(replay.ROOT / "Tools/lab/tart/host/udp-relay.py", state / "control.json")
            instance = manager.RelayManager(replay.ROOT, state, runner)
            instance.start()
            self.assertEqual((state / "relay.pid").read_text().strip(), "123")
            self.assertFalse(runner.started or runner.killed)

    def test_own_legacy_build_root_relay_is_restarted_and_can_be_stopped(self):
        manager = replay.module("legacy_manager", "relay-manager.py")
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
            state = Path(directory)
            runner = RelayInventory(replay.ROOT / "Tools/lab/tart/host/udp-relay.py", "/fixture/old-build-root/control.json")
            instance = manager.RelayManager(replay.ROOT, state, runner)
            instance.start()
            self.assertEqual(runner.killed, [123])
            self.assertEqual(len(runner.started), 1)
            self.assertIn(str(state / "control.json"), runner.started[0])
            instance.stop()
            self.assertEqual(runner.killed, [123,456])

    def test_other_listener_is_retained_and_identified(self):
        manager = replay.module("foreign_manager", "relay-manager.py")
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
            runner = RelayInventory(Path("/unrelated/udp-relay.py"), "/unrelated/control.json")
            instance = manager.RelayManager(replay.ROOT, Path(directory), runner)
            with self.assertRaisesRegex(RuntimeError, "123"):
                instance.start()
            self.assertFalse(runner.killed or runner.started)

    def test_macos_python_process_name_and_pid_identity_recheck(self):
        manager = replay.module("pid_manager", "relay-manager.py")
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
            state = Path(directory)
            runner = RelayInventory(replay.ROOT / "Tools/lab/tart/host/udp-relay.py", state / "control.json")
            runner.processes[123] = runner.processes[123].replace("python3", "Python", 1)
            instance = manager.RelayManager(replay.ROOT, state, runner)
            self.assertIn(123, instance.owned())
            runner.processes[123] = "unrelated process"
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                instance.stop_pid(123)
            self.assertFalse(runner.killed)

    def test_stop_finds_the_relay_it_started_without_being_told_the_peer_again(self):
        manager = replay.module("remember_manager", "relay-manager.py")
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
            state = Path(directory)
            runner = RelayInventory(replay.ROOT / "Tools/lab/tart/host/udp-relay.py", "/fixture/old-build-root/control.json")
            runner.processes.clear()
            started = manager.RelayManager(replay.ROOT, state, runner, endpoint="127.0.0.1:51820")
            started.start()
            self.assertEqual((state / "relay.peer").read_text(), "127.0.0.1:51820\n")
            # `just lab relay stop` in a new shell: no WGEX_LAB_PEER_ADDRESS, so the peer comes from the state file.
            later = manager.RelayManager(replay.ROOT, state, runner)
            self.assertEqual(later.endpoint, "127.0.0.1:51820")
            self.assertEqual(later.stop(), "relay stopped")
            self.assertEqual(runner.killed, [456])
            self.assertFalse((state / "relay.pid").exists())
            self.assertEqual((state / "relay.peer").read_text(), "127.0.0.1:51820\n")

    def test_a_relay_for_another_peer_is_replaced_not_adopted_and_a_stranger_is_never_stopped(self):
        manager = replay.module("replace_manager", "relay-manager.py")
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
            state = Path(directory)
            runner = RelayInventory(replay.ROOT / "Tools/lab/tart/host/udp-relay.py", state / "control.json")
            runner.processes.clear()
            manager.RelayManager(replay.ROOT, state, runner, endpoint="192.168.64.3:51820").start()
            instance = manager.RelayManager(replay.ROOT, state, runner, endpoint="127.0.0.1:51820")
            instance.start()
            self.assertEqual(runner.killed, [456])
            self.assertIn("127.0.0.1:51820", runner.processes[456])
            # A relay aimed at an address nobody recorded or asked for is not ours: stop leaves it and says so.
            runner.processes[789] = runner.processes[456].replace("127.0.0.1:51820", "192.168.64.77:51820")
            with self.assertRaisesRegex(RuntimeError, "foreign listener retained; PID.s.: 789"):
                instance.stop()
            self.assertEqual(runner.killed, [456, 456])
            self.assertEqual(list(runner.processes), [789])

    def test_an_adopting_start_without_an_address_keeps_the_peer_and_an_address_given_wins(self):
        manager = replay.module("restart_manager", "relay-manager.py")
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
            state = Path(directory)
            runner = RelayInventory(replay.ROOT / "Tools/lab/tart/host/udp-relay.py", state / "control.json")
            runner.processes.clear()
            manager.RelayManager(replay.ROOT, state, runner, endpoint="127.0.0.1:51820").start()
            again = manager.RelayManager(replay.ROOT, state, runner)
            again.start()
            self.assertEqual(len(runner.started), 1)
            self.assertEqual((state / "relay.peer").read_text(), "127.0.0.1:51820\n")
            self.assertEqual(manager.RelayManager(replay.ROOT, state, runner, endpoint="192.168.64.3:51820").endpoint, "192.168.64.3:51820")

    def test_a_stop_and_start_without_an_address_launches_again_at_the_same_peer(self):
        manager = replay.module("fault_row_manager", "relay-manager.py")
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
            state = Path(directory)
            runner = RelayInventory(replay.ROOT / "Tools/lab/tart/host/udp-relay.py", state / "control.json")
            runner.processes.clear()
            manager.RelayManager(replay.ROOT, state, runner, endpoint="127.0.0.1:51820").start()
            # The verdict driver stops the relay for a fault row and starts it again; it never passes an address.
            manager.RelayManager(replay.ROOT, state, runner).stop()
            manager.RelayManager(replay.ROOT, state, runner).start()
            self.assertEqual(runner.killed, [456])
            self.assertEqual(len(runner.started), 2)
            self.assertIn("127.0.0.1:51820", runner.started[1])

    def test_a_planted_or_damaged_peer_file_is_never_trusted(self):
        manager = replay.module("damaged_manager", "relay-manager.py")
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as directory:
            state = Path(directory)
            instance = manager.RelayManager(replay.ROOT, state, RelayInventory(Path("/x/udp-relay.py"), "/x/c.json"))
            (state / "relay.peer").write_text("10.1.2.3:51820\n")
            self.assertIsNone(instance.remembered())
            (state / "relay.peer").unlink()
            (state / "elsewhere").write_text("127.0.0.1:51820\n")
            (state / "relay.peer").symlink_to(state / "elsewhere")
            self.assertIsNone(instance.remembered())


if __name__ == "__main__":
    unittest.main()
