# SPDX-License-Identifier: MIT
"""The evidence header binds evidence to one revision (issue #5): it must refuse rather than name a wrong one."""
from datetime import datetime, timezone
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

LAB = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("evidence_header", LAB / "evidence-header.py")
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)
REVISION, SOURCE = "a" * 40, "b" * 40


class Checker:
    def __init__(self, status="", receipt_ok=True, path=None):
        self.status, self.receipt_ok, self.path = status, receipt_ok, path

    def git(self, *args, root=None):
        return REVISION if args[0] == "rev-parse" else self.status

    def inspect_build(self, app, root=None):
        if not self.receipt_ok:
            raise ValueError("buildInputs/sourceCommit: Lab receipt differs from checkout")
        return {"sourceCommit": SOURCE}

    def receipt_path(self, app, pending=False):
        return self.path


class EvidenceHeaderTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.receipt = Path(self.dir.name) / "WGEX.app.lab-provenance.json"
        self.receipt.write_text('{"sourceCommit": "%s"}\n' % SOURCE)

    def make(self, checker=None, **overrides):
        args = dict(app=Path("WGEX.app"), vm="macos26-wgex", version="26.2", build="25C56", admin="system-dialog",
                    checker=checker or Checker(path=self.receipt))
        args.update(overrides)
        return H.header(args.pop("app"), args.pop("vm"), args.pop("version"), args.pop("build"), args.pop("admin"), root=Path(self.dir.name), **args)

    def test_header_binds_revision_receipt_hash_and_guest_build(self):
        text = self.make()
        self.assertIn("git-revision: " + REVISION, text)
        self.assertIn("build-receipt-sha256: " + hashlib.sha256(self.receipt.read_bytes()).hexdigest(), text)
        self.assertIn("guest-os: 26.2 (25C56)", text)
        self.assertIn("git-tree: clean", text)

    def test_each_header_carries_its_own_time_and_the_fixtures_in_force(self):
        first = self.make(now=datetime(2026, 12, 21, 10, 0, 5, tzinfo=timezone.utc), fixtures=["lab-admin-grant"])
        second = self.make(now=datetime(2026, 12, 21, 10, 7, 9, tzinfo=timezone.utc))
        self.assertIn("written-utc: 2026-12-21T10:00:05Z", first)
        self.assertIn("lab-fixtures: lab-admin-grant", first)
        self.assertIn("written-utc: 2026-12-21T10:07:09Z", second)
        self.assertIn("lab-fixtures: none", second)

    def test_dirty_tree_is_refused_unless_allowed_and_then_said(self):
        dirty = Checker(status=" M Apps/x.swift", path=self.receipt)
        with self.assertRaisesRegex(ValueError, "uncommitted"):
            self.make(dirty)
        self.assertIn("git-tree: dirty", self.make(dirty, allow_dirty=True))

    def test_receipt_that_does_not_match_the_checkout_is_refused(self):
        with self.assertRaisesRegex(ValueError, "differs"):
            self.make(Checker(receipt_ok=False, path=self.receipt))

    def test_header_always_says_how_admin_steps_were_authorised(self):
        self.assertIn("admin authorisation: system dialog\n", self.make())
        self.assertIn("admin authorisation: lab fixture\n", self.make(admin="lab-fixture"))
        for value in (None, "", "dialog", "lab fixture"):  # no default and no free text: a header cannot omit or invent it
            with self.assertRaisesRegex(ValueError, "admin authorisation"):
                self.make(admin=value)

    def test_guest_values_cannot_add_header_lines(self):
        with self.assertRaises(ValueError):
            self.make(build="25C56\ngit-revision: " + "c" * 40)
        with self.assertRaises(ValueError):
            self.make(vm="macos26-wgex\nx")
        with self.assertRaises(ValueError):
            self.make(fixtures=["x\ngit-revision: " + "c" * 40])


if __name__ == "__main__":
    unittest.main()
