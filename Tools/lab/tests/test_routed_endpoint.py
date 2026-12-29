# SPDX-License-Identifier: MIT
"""The routed-endpoint repro (M04-T43) starts only a tunnel imported in the same run from the guest's current full4 file.
A stubbed guest, never a VM: a "fixture" here is a made-up label, not a configuration."""
import importlib.util
import io
from pathlib import Path
import types
import unittest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("routed_endpoint", ROOT / "Tools/lab/repro/routed-endpoint.py")
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)

ADDRESS = "192.0.2.10"


class Started(Exception):
    """Ends the run at the point where the tunnel would start."""


class Guest:
    """The guest's files and stored profile, with the few session and row calls the import makes."""

    def __init__(self, fixture="first"):
        self.fixture, self.conf, self.review, self.stored = fixture, None, None, None
        self.marker, self.up, self.imports = "", False, 0
        self.accepts, self.deletes = True, True
        self.output = "."

    # Session.
    def ssh(self, command, check=True):
        if command.startswith("cat ") and ".endpoint" in command:
            return self.marker.encode()
        if ".endpoint" in command:
            self.marker = command.split("' ", 1)[1].split(" > ")[0] + "\n"
        return b""

    def lab(self, *argv, check=True):
        if argv[:3] == ("gui", "run", "open"):
            self.review = self.conf
        return b""

    def guest_action(self, *argv, check=True):
        if argv[0] == "down":
            self.up = False
        return b""

    # Rows.
    def profile_id(self):
        return self.stored and self.stored["id"]

    def protection(self):
        return "protected" if self.up else "unprotected"

    def wait(self, seconds, probe, interval=2):
        return probe() or None

    def open_app(self):
        pass

    def dismiss_reviews(self):
        self.review = None

    def delete_previous(self):
        if self.up:
            raise AssertionError("the running tunnel was deleted")
        if self.deletes:
            self.stored = None

    def await_id(self, identifier):
        return self.review

    def shown(self, identifier):
        return identifier == "wgex.importReview.duplicate" and self.stored is not None

    def press(self, identifier):
        if identifier != "wgex.importReview.importLabel":
            raise AssertionError(identifier)
        if self.accepts:
            self.imports += 1
            self.stored = dict(self.review, id=f"00000000-0000-4000-8000-{self.imports:012d}")


class RoutedEndpointImportTests(unittest.TestCase):
    def run_once(self, guest, port=51830):
        """One run up to the start; what the started tunnel holds, and the log."""
        repro = R.Repro.__new__(R.Repro)
        repro.args = types.SimpleNamespace(mode="control", window=40, port=port, experiment="none")
        repro.live = types.SimpleNamespace(GUEST_USER="admin")
        repro.session = repro.rows = guest
        repro.log_handle = io.StringIO()
        repro.log = lambda text: repro.log_handle.write(text + "\n")
        repro.stage = lambda: None
        repro.endpoint = lambda: (ADDRESS, port)
        repro.sample = lambda label, ip: {}

        def act(action, *argv, check=True):
            if action == "make-conf":
                guest.conf = dict(endpoint=argv[0], fixture=guest.fixture)
            return ""

        def start(uuid):
            self.assertEqual(uuid, guest.stored["id"])
            guest.up = True
            raise Started

        repro.act, repro.start = act, start
        with self.assertRaises(Started):
            repro.run()
        return guest.stored, repro.log_handle.getvalue()

    def test_first_run_imports_the_fixture(self):
        guest = Guest()
        stored, _ = self.run_once(guest)
        self.assertEqual((stored["fixture"], stored["endpoint"], guest.imports), ("first", ADDRESS + ":51830", 1))

    def test_a_replaced_fixture_at_the_same_endpoint_is_imported_before_the_start(self):
        guest = Guest()
        self.run_once(guest)
        guest.up, guest.fixture = False, "second"
        stored, log = self.run_once(guest)
        self.assertEqual((stored["fixture"], stored["endpoint"], guest.imports), ("second", ADDRESS + ":51830", 2))
        self.assertNotIn("second", log)

    def test_a_changed_endpoint_is_imported(self):
        guest = Guest()
        self.run_once(guest)
        guest.up = False
        stored, _ = self.run_once(guest, port=51831)
        self.assertEqual((stored["endpoint"], guest.imports), (ADDRESS + ":51831", 2))

    def test_a_tunnel_left_up_by_an_interrupted_run_is_stopped_before_it_is_replaced(self):
        guest = Guest()
        self.run_once(guest)
        self.assertTrue(guest.up)
        guest.fixture = "second"
        self.assertEqual(self.run_once(guest)[0]["fixture"], "second")

    def test_a_failed_import_prevents_the_start(self):
        for fault, message in (("accepts", "the profile was not stored after Import"), ("deletes", "Review still matches an existing tunnel")):
            with self.subTest(fault):
                guest = Guest()
                self.run_once(guest)
                guest.up, guest.fixture = False, "second"
                setattr(guest, fault, False)
                with self.assertRaisesRegex(RuntimeError, message):
                    self.run_once(guest)
                self.assertFalse(guest.up)


if __name__ == "__main__":
    unittest.main()
