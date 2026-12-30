# SPDX-License-Identifier: MIT
"""The routed-endpoint repro (M04-T43) starts only a tunnel imported in the same run from the guest's current full4 file.
The real driver and the real delete_previous of m08-rows.py on a stubbed guest, never a VM: a "fixture" here is a made-up
label, not a configuration."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import tempfile
import types
import unittest
import unittest.mock

ROOT = Path(__file__).resolve().parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load("routed_endpoint", ROOT / "Tools/lab/repro/routed-endpoint.py")
M08 = load("routed_endpoint_m08", ROOT / "Tools/lab/m08/m08-rows.py")
ADDRESS = "192.0.2.10"
ROUTED = "wgex-lab-routed"


class Started(Exception):
    """Ends the run at the point where the tunnel would start."""


class Guest(M08.Rows):
    """The guest's full4 file and stored tunnels, as the session and as the rows; the sidebar sorts tunnels by name."""

    def __init__(self, output, others=()):
        self.session, self.notes, self.output = self, [], output
        self.fixture, self.conf, self.review, self.selected = "first", None, None, None
        self.up, self.accepts, self.deletes, self.misread = False, True, True, False
        self.tunnels, self.stored = {}, 0
        self.asking, self.held = False, None  # the Keep File / Move to Trash sheet, and a file it holds back
        for name in others:
            self.store(name, "other", "")

    def store(self, name, fixture, endpoint):
        self.stored += 1
        self.tunnels[name] = dict(id=f"00000000-0000-4000-8000-{self.stored:012d}", fixture=fixture, endpoint=endpoint)

    # Session.
    def lab(self, *argv, check=True):
        if argv[:3] == ("gui", "run", "open"):
            if self.asking:
                self.held = self.conf
            else:
                self.review = self.conf
        elif argv[:2] == ("gui", "keys"):
            self.selected = min(self.tunnels)
        return b""

    def select_profile(self, profile):
        self.selected = "wgex-lab-" + profile
        if self.selected not in self.tunnels:
            raise ValueError("no such tunnel")

    def guest_action(self, *argv, check=True):
        if argv[0] == "down":
            self.up = False
        return b""

    # Rows.
    def profile_id(self):
        if self.misread and self.selected == "deleted":
            self.selected = None
            return None
        return self.tunnels.get(ROUTED, {}).get("id")

    def protection(self):
        return "protected" if self.up else "unprotected"

    def wait(self, seconds, probe_, interval=2):
        return probe_() or None

    def open_app(self):
        pass

    def dump(self, identifier=None):
        return f"AXWindow | name={self.selected}\nAXButton | desc=Connect | id=wgex.main.action\n"

    def await_id(self, identifier, seconds=0):
        return self.review is not None if identifier.startswith("wgex.importReview.") else True

    def shown(self, identifier):
        if identifier == "wgex.importReview.keepFile":
            return self.asking
        if identifier == "wgex.importReview.cancel":
            return self.review is not None and not self.asking
        return identifier == "wgex.importReview.duplicate" and any(
            name == ROUTED or tunnel["fixture"] == self.review["fixture"] for name, tunnel in self.tunnels.items())

    def press(self, identifier):
        if self.asking and identifier != "wgex.importReview.keepFile":
            raise AssertionError("a press behind the import sheet's Keep File question")
        if identifier == "wgex.importReview.cancel":
            self.review = None
        elif identifier == "wgex.main.confirmDelete":
            if self.up or self.selected != ROUTED:
                raise AssertionError("a running or another tunnel was deleted")
            if self.deletes:
                del self.tunnels[self.selected]
            self.selected = "deleted"
        elif identifier == "wgex.importReview.importLabel" and self.accepts:
            # Keep Both, the sheet's default: a name already taken gets a number.
            self.store(ROUTED + " 2" if ROUTED in self.tunnels else ROUTED, **self.review)
            self.review, self.asking = None, True
        elif identifier == "wgex.importReview.keepFile" and self.asking:
            self.asking, self.review, self.held = False, self.held, None


class RoutedEndpointImportTests(unittest.TestCase):
    def guest(self, others=()):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        return Guest(folder.name, others)

    def run_once(self, guest, port=51830):
        """One run up to the start; what the started tunnel holds, and the log."""
        args = types.SimpleNamespace(mode="control", window=40, port=port, experiment="none", report=None)
        modules = {"verdict-live.py": types.SimpleNamespace(GUEST_USER="admin", Session=lambda *_, **__: guest),
                   "m08-rows.py": M08, "auth-real.py": None}
        with unittest.mock.patch.dict(os.environ), unittest.mock.patch.object(M08, "TUNNEL", M08.TUNNEL), \
                unittest.mock.patch.object(M08, "Rows", lambda *_: guest), \
                unittest.mock.patch.object(R, "load", lambda name, path: modules[Path(path).name]):
            repro = R.Repro(args)
            self.addCleanup(repro.log_handle.close)
            repro.stage = lambda: None
            repro.endpoint = lambda: (ADDRESS, port)
            repro.sample = lambda label, ip: {}

            def act(action, *argv, check=True):
                if action == "make-conf":
                    guest.conf = dict(endpoint=argv[0], fixture=guest.fixture)
                return ""

            def start(uuid):
                self.assertEqual(uuid, guest.tunnels[ROUTED]["id"])
                guest.up = True
                raise Started

            repro.act, repro.start = act, start
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(Started):
                repro.run()
        return guest.tunnels[ROUTED], repro.log_path.read_text()

    def test_first_run_imports_the_fixture(self):
        stored, _ = self.run_once(self.guest())
        self.assertEqual((stored["fixture"], stored["endpoint"]), ("first", ADDRESS + ":51830"))

    def test_the_keep_file_question_is_answered_before_the_run_goes_on(self):
        guest = self.guest()
        self.run_once(guest)
        self.assertFalse(guest.asking)

    def test_a_question_an_earlier_run_left_is_answered_before_the_import(self):
        guest = self.guest()
        guest.asking = True
        self.assertEqual(self.run_once(guest)[0]["fixture"], "first")

    def test_a_replaced_fixture_at_the_same_endpoint_is_imported_before_the_start(self):
        guest = self.guest()
        earlier, _ = self.run_once(guest)
        guest.up, guest.fixture = False, "second"
        stored, log = self.run_once(guest)
        self.assertEqual((stored["fixture"], stored["endpoint"]), ("second", ADDRESS + ":51830"))
        self.assertNotEqual(stored["id"], earlier["id"])
        self.assertNotIn("second", log)

    def test_a_changed_endpoint_is_imported(self):
        guest = self.guest()
        self.run_once(guest)
        guest.up = False
        self.assertEqual(self.run_once(guest, port=51831)[0]["endpoint"], ADDRESS + ":51831")

    def test_a_tunnel_left_up_by_an_interrupted_run_is_stopped_before_it_is_replaced(self):
        guest = self.guest()
        self.run_once(guest)
        self.assertTrue(guest.up)
        guest.fixture = "second"
        self.assertEqual(self.run_once(guest)[0]["fixture"], "second")

    def test_other_tunnels_neither_stop_a_run_nor_are_deleted(self):
        guest = self.guest(others=("wgex-lab-full4", "wgex-lab-m08"))
        guest.tunnels["wgex-lab-full4"]["fixture"] = "first"  # the same keys as the file, as after `import full4`
        self.run_once(guest)
        guest.up, guest.fixture = False, "second"
        self.assertEqual(self.run_once(guest)[0]["fixture"], "second")
        self.assertEqual(sorted(guest.tunnels), ["wgex-lab-full4", "wgex-lab-m08", ROUTED])

    def test_a_failed_import_prevents_the_start(self):
        # misread: the deletion did nothing, and the read that should notice failed once.
        for faults, message in (({"accepts": False}, "not stored after Import"), ({"deletes": False}, "was not deleted"),
                                ({"deletes": False, "misread": True}, "not stored after Import")):
            with self.subTest(faults):
                guest = self.guest()
                self.run_once(guest)
                guest.up, guest.fixture = False, "second"
                for name, value in faults.items():
                    setattr(guest, name, value)
                with self.assertRaisesRegex((RuntimeError, ValueError), message):
                    self.run_once(guest)
                self.assertFalse(guest.up)


if __name__ == "__main__":
    unittest.main()
