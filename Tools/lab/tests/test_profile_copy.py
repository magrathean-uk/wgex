# SPDX-License-Identifier: MIT
"""Issue 798: a guest profile copy succeeds only when both the write and the mode change did. The two real host scripts run
here against a guest made of fake tools: the guest command they send is run by a local shell, with /Users/admin moved into a
scratch folder and its cat or chmod able to fail. Never a VM, a peer or a real profile."""
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

import test_live_replay as replay

ROOT, LIVE = replay.ROOT, replay.LIVE
PROFILE = b"[Interface]\nPrivateKey = SYNTHETIC-NOT-A-KEY-0000000000000000000000000=\n" + b"# padding\n" * 50
SECRET = b"SYNTHETIC-NOT-A-KEY"
COPIED = b"profile copied privately: default\n"

# Runs one guest command line. The marker check needs a real VM, so only that one is answered here.
GUEST_SHELL = r"""#!/bin/bash
command=$1
case "$command" in
  *kern.hv_vmm_present*) exit 0 ;;
  true) exit 0 ;;
  'sw_vers -productVersion') echo 26.6.2; exit 0 ;;
esac
PATH="$FAKE_ROOT/guest-bin:/usr/bin:/bin" exec /bin/bash -c "${command//\/Users\/admin\//$FAKE_ROOT/home/}"
"""
TOOLS = {
    "bin/guest-shell": GUEST_SHELL,
    "bin/sw_vers": "#!/bin/bash\necho 26.6.2\n",
    "bin/ssh": '#!/bin/bash\nexec "$FAKE_ROOT/bin/guest-shell" "${!#}"\n',
    # The peer: the generator prints the profile, every other call takes its input and succeeds.
    "bin/limactl": '#!/bin/bash\ncase "$*" in *"provision.sh profile "*) exec /bin/cat "$FAKE_ROOT/profile" ;; esac\n'
                   'case "$*" in *" tee "*) exec /bin/cat >/dev/null ;; esac\n',
    # The guest agent: exec [-i] VM env PATH=... COMMAND.
    "vm-tart": '#!/bin/bash\ncase "$1" in ip) echo 192.0.2.1; exit ;; exec) shift ;; *) exit 1 ;; esac\n'
               '[[ "$1" != -i ]] || shift\nshift 3\n[[ "$1 $2" != "bash -c" ]] || shift 2\n'
               'exec "$FAKE_ROOT/bin/guest-shell" "$*"\n',
    # A full disk: the destination is opened, takes a part of the input, and the write then fails.
    "guest-bin/cat": '#!/bin/bash\n[[ "$FAKE_BROKEN" == cat ]] || exec /bin/cat "$@"\n'
                     '/usr/bin/head -c 20\n/bin/cat >/dev/null\nexit 1\n',
    "guest-bin/chmod": '#!/bin/bash\necho chmod >>"$FAKE_ROOT/chmod.log"\n'
                       '[[ "$FAKE_BROKEN" != chmod ]] || exit 1\nexec /bin/chmod "$@"\n',
}


class ProfileCopyCases:
    """The cases both routes share; a route supplies its command and how the profile reaches it."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        for name, text in TOOLS.items():
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(text)
            path.chmod(0o755)
        (self.root / "home").mkdir()
        (self.root / "key").touch()
        (self.root / "profile").write_bytes(PROFILE)
        self.target = self.root / "home/lab/wgex-lab-default.conf"

    def copy(self, broken="", argv=None, data=None):
        env = {name: value for name, value in os.environ.items() if not name.startswith(("WGEX_", "FAKE_", "STUB_"))}
        env.update(PATH=f"{self.root}/bin:{env['PATH']}", FAKE_ROOT=str(self.root), FAKE_BROKEN=broken,
                   WGEX_LAB_VM_ROOT=str(self.root), WGEX_LAB_KEY=str(self.root / "key"), WGEX_LAB_CONNECT_TIMEOUT="5")
        result = subprocess.run(argv or self.argv(), cwd=ROOT, env=env, input=data or b"", stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=60, check=False)
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        return result

    def assert_copied(self, result):
        self.assertEqual((result.returncode, result.stdout), (0, COPIED), result.stderr)
        self.assertEqual(self.target.read_bytes(), PROFILE)
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)

    def assert_refused(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_a_complete_copy_is_private_and_reported(self):
        self.assert_copied(self.copy())

    def test_a_failed_write_is_not_reported_as_a_copy(self):
        self.assert_refused(self.copy("cat"))
        # The case is the reported one: the destination was opened and holds a part of the profile.
        self.assertEqual(self.target.read_bytes(), PROFILE[:20])
        self.assertFalse((self.root / "chmod.log").exists(), "nothing after the failed write may run")

    def test_a_failed_mode_change_is_not_reported_as_a_copy(self):
        self.assert_refused(self.copy("chmod"))
        self.assertTrue((self.root / "chmod.log").exists())

    def test_a_link_at_the_destination_is_refused_and_not_followed(self):
        self.target.parent.mkdir()
        other = self.root / "other"
        other.write_bytes(b"untouched")
        self.target.symlink_to(other)
        self.assert_refused(self.copy())
        self.assertEqual(other.read_bytes(), b"untouched")


class CleanImportTests(ProfileCopyCases, unittest.TestCase):
    def argv(self, source=None):
        return ["bash", "Tools/lab/tart/clean-guest.sh", "import", "default", source or str(self.root / "profile")]

    def test_a_profile_on_stdin_is_copied_the_same_way(self):
        self.assert_copied(self.copy(argv=self.argv("-"), data=PROFILE))

    def test_a_failed_write_from_stdin_is_not_reported_as_a_copy(self):
        self.assert_refused(self.copy("cat", argv=self.argv("-"), data=PROFILE))


class PeerProfileTests(ProfileCopyCases, unittest.TestCase):
    def argv(self):
        return ["bash", "Tools/lab/profile.sh", "default"]

    def import_after(self, broken):
        """import_profile with the real profile script behind `just lab profile`; the commands of the row that followed it."""
        case = self

        class Runner(replay.RecordedRunner):
            def run(self, argv, data=None, timeout=100, env=None):
                if argv == ["just", "lab", "profile", "default"]:
                    self.commands.append(list(argv))
                    return case.copy(broken)
                return super().run(argv, data, timeout, env)

        class ImportStarted(Exception):
            pass

        def import_review():
            raise ImportStarted

        runner = Runner()
        live = LIVE.Session("fixture", {}, runner=runner)
        live.click_id = lambda *args, **kw: None
        live.pause = lambda seconds: None
        live.import_review = import_review
        try:
            live.import_profile("default")
        except ImportStarted:
            return runner.commands[1:]
        except RuntimeError:
            self.assertEqual(live.ledger[-1]["argv"], ["just", "lab", "profile", "default"])
            self.assertNotEqual(live.ledger[-1]["exitCode"], 0)
            return runner.commands[1:]
        self.fail("the row neither reached the import review nor stopped")

    def test_the_row_imports_only_a_profile_that_was_copied(self):
        path = f"/Users/{LIVE.GUEST_USER}/lab/wgex-lab-default.conf"
        self.assertIn(["just", "lab", "gui", "run", "open", "-a", "WGEX", path], self.import_after(""))
        for broken in ("cat", "chmod"):
            with self.subTest(broken=broken):
                self.assertEqual(self.import_after(broken), [])


if __name__ == "__main__":
    unittest.main()
