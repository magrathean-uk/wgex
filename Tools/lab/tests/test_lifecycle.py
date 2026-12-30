# SPDX-License-Identifier: MIT
"""Lifecycle lab tooling (issues 2, 6, 7): the rules over recorded guest answers, the plans, the argument handling and the
order of the destructive steps. Never a VM: the guest is a scripted fake, the answers are recorded samples."""
import importlib.util
import io
import os
import plistlib
import re
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
LAB = ROOT / "Tools/lab"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


L = load("t_lifecycle", LAB / "lifecycle/lifecycle.py")
MID = load("t_midsave", LAB / "lifecycle/midsave.py")
KEEP = load("t_removal", LAB / "uninstall/removal.py")
MATRIX = load("t_matrix", LAB / "update/matrix.py")

A, B = "11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-000000000000"
C = "77777777-8888-9999-0000-111111111111"
LABEL = "com.magrathean.WGEXApp.dev.daemon"


def store(profiles, key_files=None, journal="present", pending=0, matches=0, container="true", extra=""):
    """A recorded `store` answer: profiles is {id: (doc, keys, referenced, missing, mtu, peers)}."""
    lines = [f"containerPresent={container}"]
    for ident, (doc, keys, referenced, missing, mtu, peers) in profiles.items():
        lines += [f"profile.{ident}={doc}", f"docMtu.{ident}={mtu}", f"docPeers.{ident}={peers}", f"keysReferenced.{ident}={referenced}",
                  f"keysMissing.{ident}={missing}", f"keyRefs.{ident}={keys}"]
    lines.append(f"labSecretFiles={sum(p[2] for p in profiles.values()) if key_files is None else key_files}")
    lines.append(f"journal={journal}")
    if journal == "present":
        lines += [f"pendingSaves={pending}", "retiring=0", "deleting=0", "failedDeletions=0", "unregistering=0"]
    lines.append(f"journalKeyMatches={matches}")
    return "\n".join(lines + ([extra] if extra else [])) + "\n"


def view(text):
    return L.store_view(L.parse_fields(text))


OLD = (("aaaaaaaaaaaa", "bbbbbbbbbbbb", 2, 0, "none", 1))
NEW = (("cccccccccccc", "dddddddddddd", 2, 0, "1380", 1))
DRAFT = (("eeeeeeeeeeee", "ffffffffffff", 1, 0, "none", 0))


def names(items):
    return {item["name"]: item["status"] for item in items}


class ResultTests(unittest.TestCase):
    def test_exit_code_never_passes_by_default(self):
        ok, bad, owner = L.check("a", True), L.check("b", False, "why"), L.needs_owner("c", "press Cancel")
        self.assertEqual(L.exit_code([]), 1)
        self.assertEqual(L.exit_code([ok]), 0)
        self.assertEqual(L.exit_code([ok, owner]), 3)
        self.assertEqual(L.exit_code([owner, bad, ok]), 1)

    def test_lines_have_the_documented_shape(self):
        self.assertEqual(L.line(L.check("keysLoad", True)), "keysLoad: ok")
        self.assertEqual(L.line(L.check("keysLoad", False, "1 of 2 missing")), "keysLoad: FAIL 1 of 2 missing")
        self.assertEqual(L.line(L.needs_owner("approval", "approve it")), "approval: NEEDS-OWNER approve it")

    def test_an_unreadable_value_becomes_a_failed_check_not_a_pass(self):
        def rule():
            raise L.Unreadable("btmRead not printed")
        out = L.guarded("registrations", rule)
        self.assertEqual(out[0]["status"], "FAIL")
        self.assertIn("cannot be made", out[0]["detail"])

    def test_report_writes_every_line_to_the_evidence_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "e.txt"
            report = L.Report(path, io.StringIO())
            report.add(L.check("a", True), L.check("b", False, "x"))
            report.note("hello")
            self.assertEqual(path.read_text().splitlines(), ["a: ok", "b: FAIL x", "note: hello"])
            self.assertEqual(report.code(), 1)


class StoreTests(unittest.TestCase):
    def test_a_recorded_answer_parses(self):
        parsed = view(store({A: OLD, B: DRAFT}, pending=1))
        self.assertEqual(set(parsed["profiles"]), {A, B})
        self.assertEqual(parsed["pendingSaves"], 1)
        self.assertEqual(parsed["keyFiles"], 3)

    def test_a_failed_read_is_unreadable(self):
        for text in (store({A: OLD}).replace("journalKeyMatches=0\n", ""), store({A: OLD}, journal="unreadable"),
                     store({A: OLD}, extra="unreadableDocument=1"), store({A: OLD}).replace("containerPresent=true\n", ""),
                     store({A: OLD}).replace("aaaaaaaaaaaa", "zz")):
            with self.subTest(text=text), self.assertRaises(L.Unreadable):
                view(text)

    def test_digests_unchanged_names_what_changed(self):
        same = L.digests_unchanged(view(store({A: OLD})), view(store({A: OLD})))
        self.assertEqual(names(same), {"profileDocumentsUnchanged": "ok", "keyReferencesUnchanged": "ok"})
        changed = L.digests_unchanged(view(store({A: OLD})), view(store({A: ("aaaaaaaaaaaa", "999999999999", 2, 0, "none", 1)})))
        self.assertEqual(names(changed), {"profileDocumentsUnchanged": "ok", "keyReferencesUnchanged": "FAIL"})
        gone = L.digests_unchanged(view(store({A: OLD, B: DRAFT})), view(store({A: OLD})))
        self.assertEqual(set(names(gone).values()), {"FAIL"})


class GuestStoreTests(unittest.TestCase):
    """The guest's own `store` action over a store in a temporary home. The guard is a stub; plutil refuses every document."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.stage, self.bin, self.support = root / "stage", root / "bin", root / "home/Library/Application Support"
        for path in (self.stage, self.bin, self.support):
            path.mkdir(parents=True)
        self.container = self.support / "WGEX"
        source = (LAB / "lifecycle/guest-lifecycle.sh").read_text()
        home = 'home="/Users/$lab_user"\n'
        self.assertEqual(source.count(home), 1)
        self.script = self.stage / "guest-lifecycle.sh"
        self.script.write_text(source.replace(home, f"home={shlex.quote(str(root / 'home'))}\n"))
        (self.stage / "guard.sh").write_text("guest_guard() { :; }\nguest_lab_user() { id -un; }\n")
        self.fake("plutil", "exit 1")

    def fake(self, name, body):
        (self.bin / name).write_text("#!/bin/bash\n" + body + "\n")
        (self.bin / name).chmod(0o755)

    def answer(self, *action):
        env = dict(os.environ, PATH=f"{self.bin}{os.pathsep}{os.environ['PATH']}")
        return subprocess.run(["bash", str(self.script), *(action or ("store",))], capture_output=True, text=True, timeout=60, env=env, check=False)

    def purge(self):
        done = self.answer()
        self.assertEqual(done.returncode, 0, done.stderr)
        return names(L.purge_checks(view(done.stdout)))

    def test_an_absent_container_is_a_complete_empty_observation(self):
        done = self.answer()
        self.assertEqual((done.returncode, done.stdout), (0, "containerPresent=false\nlabSecretFiles=0\njournal=absent\njournalKeyMatches=0\n"), done.stderr)
        self.assertEqual(set(self.purge().values()), {"ok"})
        self.assertEqual(self.answer("snapshot", "save", "after-purge").stdout, "saved=1\n")

    def test_what_survives_a_purge_fails(self):
        self.container.mkdir()
        self.assertEqual(self.purge(), {"containerRemoved": "FAIL", "noProfilesLeft": "ok", "noKeyFilesLeft": "ok"})
        (self.container / "lab-secrets/a").mkdir(parents=True)
        (self.container / "lab-secrets/a/b.key").write_text("synthetic")
        self.assertEqual(self.purge(), {"containerRemoved": "FAIL", "noProfilesLeft": "ok", "noKeyFilesLeft": "FAIL"})
        (self.container / "profiles").mkdir()
        (self.container / "profiles/a.json").write_text("{}")
        with self.assertRaises(L.Unreadable):
            view(self.answer().stdout)

    def test_a_file_in_place_of_the_container_fails(self):
        self.container.write_text("")
        self.assertEqual(self.purge()["containerRemoved"], "FAIL")

    def refused(self):
        done = self.answer()
        self.assertNotEqual(done.returncode, 0, done.stdout)
        with self.assertRaises(L.Unreadable):
            view(done.stdout)

    def test_a_missing_parent_or_a_file_in_its_place_is_never_empty(self):
        self.support.rmdir()
        self.refused()
        self.support.write_text("")
        self.refused()

    @unittest.skipIf(os.geteuid() == 0, "root reads every directory")
    def test_an_unreadable_directory_is_never_empty(self):
        (self.container / "profiles").mkdir(parents=True)
        keys = self.container / "lab-secrets/a"
        keys.mkdir(parents=True)
        (keys / "b.key").write_text("synthetic")
        for path in (self.support, self.container, self.container / "profiles", keys.parent, keys):
            # Neither, list only, enter only. Of a folder that can only be listed, find may still count the key file by its name.
            for mode in (0o000, 0o100) if path == keys else (0o000, 0o400, 0o100):
                with self.subTest(path=path.name, mode=oct(mode)):
                    self.addCleanup(path.chmod, 0o700)
                    path.chmod(mode)
                    self.refused()
                    path.chmod(0o700)

    def test_a_failed_listing_or_search_is_never_empty(self):
        self.fake("ls", "exit 1")
        self.refused()
        (self.bin / "ls").unlink()
        (self.container / "lab-secrets").mkdir(parents=True)
        self.fake("find", "exit 1")
        self.refused()


class SaveRecoveryTests(unittest.TestCase):
    def kind(self, kind, before, after, target=A):
        return L.revision_checks(kind, view(store(before)), view(store(after)), target)[0]

    def test_edit_is_the_old_or_the_new_complete_revision(self):
        self.assertEqual(self.kind("edit", {A: OLD}, {A: OLD})["status"], "ok")
        self.assertEqual(self.kind("edit", {A: OLD}, {A: NEW})["status"], "ok")

    def test_edit_with_a_half_state_fails(self):
        for after in (("cccccccccccc", "dddddddddddd", 2, 1, "1380", 1),   # new document, a key missing
                      ("cccccccccccc", "dddddddddddd", 2, 0, "none", 1),   # a changed document without the edit's marker
                      ("aaaaaaaaaaaa", "bbbbbbbbbbbb", 2, 1, "none", 1)):  # old document, a key missing
            with self.subTest(after=after):
                self.assertEqual(self.kind("edit", {A: OLD}, {A: after})["status"], "FAIL")

    def test_a_vanished_tunnel_fails_an_edit(self):
        self.assertEqual(self.kind("edit", {A: OLD}, {})["status"], "FAIL")

    def test_draft_completion_old_or_new(self):
        self.assertEqual(self.kind("draft", {A: DRAFT}, {A: DRAFT})["status"], "ok")
        self.assertEqual(self.kind("draft", {A: DRAFT}, {A: NEW})["status"], "ok")
        self.assertEqual(self.kind("draft", {A: DRAFT}, {A: ("cccccccccccc", "dddddddddddd", 1, 0, "1380", 0)})["status"], "FAIL")

    def test_create_is_nothing_or_the_complete_tunnel(self):
        self.assertEqual(self.kind("create", {A: OLD}, {A: OLD}, None)["status"], "ok")
        self.assertEqual(self.kind("create", {A: OLD}, {A: OLD, B: NEW}, None)["status"], "ok")
        self.assertEqual(self.kind("create", {A: OLD}, {A: OLD, B: ("cccccccccccc", "dddddddddddd", 2, 1, "1380", 1)}, None)["status"], "FAIL")

    def test_a_created_tunnel_is_the_only_new_one(self):
        before = view(store({A: OLD}))
        for after, expected in (({A: OLD, B: NEW}, B), ({A: OLD}, None), ({B: NEW}, None), ({A: OLD, B: NEW, C: NEW}, None)):
            with self.subTest(after=sorted(after)):
                self.assertEqual(L.created_id(before, view(store(after))), expected)

    def test_create_that_leaves_key_files_behind_fails(self):
        left = L.revision_checks("create", view(store({A: OLD})), view(store({A: OLD}, key_files=4)), None)[0]
        self.assertEqual(left["status"], "FAIL")

    def test_pending_repair_is_absent_or_shown(self):
        self.assertEqual(L.pending_repair_check(view(store({A: OLD}, pending=0)), 0)["status"], "ok")
        self.assertEqual(L.pending_repair_check(view(store({A: OLD}, pending=1)), 1)["status"], "ok")
        failed = L.pending_repair_check(view(store({A: OLD}, pending=1)), 0)
        self.assertEqual(failed["status"], "FAIL")
        self.assertIn("1 pending", failed["detail"])

    def test_key_material_in_the_journal_fails(self):
        self.assertEqual(L.journal_key_check(view(store({A: OLD}))) ["status"], "ok")
        self.assertEqual(L.journal_key_check(view(store({A: OLD}, matches=1)))["status"], "FAIL")

    def test_keys_load_needs_every_referenced_key(self):
        self.assertEqual(L.keys_load_check(view(store({A: OLD})), A)["status"], "ok")
        self.assertEqual(L.keys_load_check(view(store({A: ("aaaaaaaaaaaa", "bbbbbbbbbbbb", 2, 1, "none", 1)})), A)["status"], "FAIL")
        self.assertEqual(L.keys_load_check(view(store({A: OLD})), B)["status"], "FAIL")


BTM = """
 UUID: 7A1
 Type: app (0x2)
 Disposition: [enabled, allowed, visible, notified] (0xb)
 Identifier: 2.com.magrathean.WGEXApp.dev
 UUID: 7A2
 Type: daemon (0x10)
 Disposition: [enabled, allowed, visible, notified] (0xb)
 Identifier: 16.com.magrathean.WGEXApp.dev.daemon
 UUID: 7A3
 Type: daemon (0x10)
 Disposition: [disabled, allowed, visible, notified] (0x8)
 Identifier: 16.com.example.other.daemon
""".strip("\n").splitlines()


def services(job="present", pid="412", pf=1, btm=BTM, read="ok"):
    out = [f"label={LABEL}", f"launchdJob={job}", f"daemonPid={pid}", f"pfReferences={pf}", f"btmRead={read}"]
    return "\n".join(out + ["btm=" + line.strip() for line in btm]) + "\n"


class RegistrationTests(unittest.TestCase):
    def test_btm_counts_only_this_daemon(self):
        self.assertEqual(L.parse_btm(BTM, LABEL), dict(daemon=1, app=1, enabled=1))

    def test_a_duplicate_and_a_disabled_registration_are_told_apart(self):
        twice = BTM + [line.replace("7A2", "7A9") for line in BTM[4:8]]
        self.assertEqual(L.parse_btm(twice, LABEL)["daemon"], 2)
        off = [line.replace("[enabled,", "[disabled,") if "Disposition" in line else line for line in BTM]
        self.assertEqual(L.parse_btm(off, LABEL), dict(daemon=1, app=1, enabled=0))

    def test_one_registration_checks(self):
        ok = L.one_registration_checks(L.service_view(services()))
        self.assertEqual(set(names(ok).values()), {"ok"})
        duplicate = L.one_registration_checks(L.service_view(services(pf=2, btm=BTM + BTM[4:8])))
        self.assertEqual(names(duplicate), {"onePfReference": "FAIL", "oneBackgroundItem": "FAIL"})

    def test_a_failed_btm_or_pf_read_cannot_pass(self):
        for text in (services(read="failed"), services().replace("pfReferences=1\n", ""), services().replace("launchdJob=present\n", "")):
            with self.subTest(text=text[:60]), self.assertRaises(L.Unreadable):
                L.service_view(text)

    def test_service_gone(self):
        gone = L.service_gone_checks(L.service_view(services(job="absent", pid="none", pf=0, btm=[])))
        self.assertEqual(set(names(gone).values()), {"ok"})
        left = L.service_gone_checks(L.service_view(services()))
        self.assertEqual(set(names(left).values()), {"FAIL"})

    def test_untouched_service(self):
        before = L.service_view(services())
        self.assertEqual(set(names(L.service_unchanged_checks(before, L.service_view(services()))).values()), {"ok"})
        moved = L.service_unchanged_checks(before, L.service_view(services(pid="999")))
        self.assertEqual(names(moved)["daemonUntouched"], "FAIL")


class HandshakeTests(unittest.TestCase):
    ANSWER = "1000\nPEERKEYPUBLIC=\t995\n"

    def test_a_handshake_after_the_connect_passes(self):
        self.assertEqual(L.handshake_check(990, self.ANSWER)["status"], "ok")

    def test_an_old_or_future_or_missing_handshake_fails(self):
        self.assertEqual(L.handshake_check(996, self.ANSWER)["status"], "FAIL")
        self.assertEqual(L.handshake_check(990, "1000\nK=\t1100\n")["status"], "FAIL")
        self.assertEqual(L.handshake_check(990, "1000\nK=\t0\n")["status"], "FAIL")

    def test_an_unreadable_peer_is_not_a_pass(self):
        for answer, before in (("", 990), ("garbage\n", 990), (self.ANSWER, None)):
            result = L.handshake_check(before, answer)
            self.assertEqual(result["status"], "FAIL")
            self.assertIn("cannot be made", result["detail"])


class RemovalRuleTests(unittest.TestCase):
    def test_keep_needs_unchanged_data_a_container_and_the_draft(self):
        before = view(store({A: OLD, B: DRAFT}))
        self.assertEqual(set(names(L.keep_checks(before, view(store({A: OLD, B: DRAFT})))).values()), {"ok"})
        no_draft = names(L.keep_checks(before, view(store({A: OLD}))))
        self.assertEqual(no_draft["draftKept"], "FAIL")
        gone = names(L.keep_checks(before, view(store({}, container="false"))))
        self.assertEqual(gone["containerKept"], "FAIL")

    def test_purge_needs_the_container_and_keys_gone(self):
        empty = view(store({}, container="false", journal="absent"))
        self.assertEqual(set(names(L.purge_checks(empty)).values()), {"ok"})
        left = names(L.purge_checks(view(store({A: OLD}))))
        self.assertEqual(set(left.values()), {"FAIL"})

    def test_sentinels(self):
        fine = L.sentinel_checks(L.parse_fields("sentinelFile=intact\nsentinelKeychain=present\n"))
        self.assertEqual(set(names(fine).values()), {"ok"})
        hurt = L.sentinel_checks(L.parse_fields("sentinelFile=changed\nsentinelKeychain=absent\n"))
        self.assertEqual(set(names(hurt).values()), {"FAIL"})
        with self.assertRaises(L.Unreadable):
            L.sentinel_checks(L.parse_fields("sentinelFile=intact\n"))

    def test_sidebar_must_list_exactly_the_stored_tunnels(self):
        lettered = "ABCDEF01-2345-4678-9ABC-DEF012345678"
        v = view(store({lettered: OLD, B: DRAFT}))
        self.assertEqual(L.listed_check(v, [lettered.lower(), B])["status"], "ok")
        self.assertEqual(L.listed_check(v, [lettered])["status"], "FAIL")

    def test_the_interruption_must_land_between_the_steps(self):
        self.assertEqual(L.interruption_landed({"killed": "1", "containerPresent": "true"})["status"], "ok")
        self.assertEqual(L.interruption_landed({"killed": "1", "containerPresent": "false"})["status"], "FAIL")
        self.assertEqual(L.interruption_landed({"killed": "0"})["status"], "FAIL")

    def test_newer_bundle(self):
        self.assertEqual(L.newer_check("7", "8")["status"], "ok")
        self.assertEqual(L.newer_check("8", "8")["status"], "FAIL")
        self.assertEqual(L.newer_check("", "8")["status"], "FAIL")


class UpgradeRuleTests(unittest.TestCase):
    def test_downgrade_refusal_is_the_log_line_and_an_unanswered_request(self):
        refused = L.parse_fields("build=7\nfloor=8\nrefusedLines=2\nanswer=none\n")
        self.assertEqual(L.downgrade_refused(refused)[0]["status"], "ok")
        # Alive for its 60 s before it exits with status 78: still a refusal, because the log line is there and nothing answers.
        alive = L.parse_fields("build=7\nfloor=8\ndaemonPid=412\nrefusedLines=1\nanswer=none\n")
        self.assertEqual(L.downgrade_refused(alive)[0]["status"], "ok")
        # No process but no refusal line: a quick exit is not proof of a refusal.
        quick_exit = L.parse_fields("build=7\nfloor=8\ndaemonPid=none\nrefusedLines=0\nanswer=none\n")
        self.assertEqual(L.downgrade_refused(quick_exit)[0]["status"], "FAIL")
        serving = L.parse_fields("build=7\nfloor=8\nrefusedLines=1\nanswer=ok\n")
        self.assertEqual(L.downgrade_refused(serving)[0]["status"], "FAIL")
        same = L.parse_fields("build=8\nfloor=8\nrefusedLines=1\nanswer=none\n")
        self.assertEqual(L.downgrade_refused(same)[0]["status"], "FAIL")
        with self.assertRaises(L.Unreadable):
            L.downgrade_refused(L.parse_fields("build=7\nfloor=8\nrefusedLines=1\n"))

    def test_the_next_bundle_must_have_the_higher_build(self):
        self.assertTrue(MATRIX.ordered("7", "8"))
        self.assertFalse(MATRIX.ordered("8", "8"))
        self.assertFalse(MATRIX.ordered("9", "8"))


class ToolsRunTests(unittest.TestCase):
    """Argument handling and plans, through the real scripts and the `just lab lifecycle` dispatcher."""

    def run_tool(self, *argv, env=None):
        merged = {key: value for key, value in os.environ.items() if not key.startswith("WGEX_")}
        merged.update(env or {})
        return subprocess.run(["python3", "-I", "-B", *argv], capture_output=True, text=True, timeout=60, env=merged, check=False)

    def test_every_plan_prints_and_changes_nothing(self):
        commands = [("lifecycle/midsave.py", kind) for kind in MID.KINDS]
        commands += [("uninstall/removal.py", "remove", mode) for mode in KEEP.REMOVE_MODES]
        commands += [("uninstall/removal.py", phase) for phase in ("setup", "import", "cancel", "deny", "reboot", "reinstall")]
        commands += [("uninstall/removal.py", "interrupt", variant) for variant in KEEP.INTERRUPT_VARIANTS]
        commands += [("update/matrix.py", scenario) for scenario in MATRIX.SCENARIOS]
        with tempfile.TemporaryDirectory() as scratch:
            for command in commands:
                with self.subTest(command=command):
                    done = subprocess.run(["python3", "-I", "-B", str(LAB / command[0]), *command[1:], "--dry-run"], capture_output=True,
                                          text=True, timeout=60, cwd=scratch, env=dict(os.environ, TMPDIR=scratch), check=False)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertTrue(done.stdout.startswith("dry-run: "))
                    self.assertIn("  1. write the evidence header", done.stdout)
            self.assertEqual(os.listdir(scratch), [])

    def test_the_plan_names_the_authorisation_rule_and_the_kill_order(self):
        remove = self.run_tool(str(LAB / "uninstall/removal.py"), "remove", "ax", "--dry-run").stdout
        self.assertIn("NEEDS-OWNER", remove)
        mid = self.run_tool(str(LAB / "lifecycle/midsave.py"), "edit", "--dry-run").stdout.splitlines()
        self.assertLess(next(i for i, t in enumerate(mid) if "SIGSTOP" in t), next(i for i, t in enumerate(mid) if "SIGKILL" in t))

    def test_the_dispatcher_passes_dry_run_and_refuses_unknown_things(self):
        lab = str(LAB / "tart/lab.sh")
        done = subprocess.run(["bash", lab, "--dry-run", "lifecycle", "upgrade", "downgrade"], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual((done.returncode, done.stdout.startswith("dry-run: upgrade matrix downgrade")), (0, True), done.stderr)
        bad = subprocess.run(["bash", lab, "lifecycle", "bogus"], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("usage:", bad.stderr)

    def test_bad_arguments_are_refused_before_anything_runs(self):
        for command in (("lifecycle/midsave.py", "delete"), ("uninstall/removal.py", "remove"), ("uninstall/removal.py", "remove", "wipe"),
                        ("uninstall/removal.py", "setup", "purge"), ("update/matrix.py", "sideways")):
            with self.subTest(command=command):
                done = self.run_tool(str(LAB / command[0]), *command[1:], "--dry-run")
                self.assertEqual(done.returncode, 2, done.stdout)

    def test_a_real_run_needs_evidence_outside_the_repository_and_a_lab_guest(self):
        script = str(LAB / "lifecycle/midsave.py")
        without = self.run_tool(script, "edit")
        self.assertNotEqual(without.returncode, 0)
        self.assertIn("--out", without.stderr)
        inside = self.run_tool(script, "edit", "--out", str(ROOT / "evidence"))
        self.assertNotEqual(inside.returncode, 0)
        self.assertIn("outside the repository", inside.stderr)
        self.assertFalse((ROOT / "evidence").exists())
        with tempfile.TemporaryDirectory() as directory:
            no_user = self.run_tool(script, "edit", "--out", directory, env={"WGEX_LAB_VM": "macos26-wgex"})
            self.assertNotEqual(no_user.returncode, 0)
            self.assertIn("WGEX_LAB_USER=admin", no_user.stderr)
            self.assertEqual(os.listdir(directory), [])

    def test_a_guest_that_is_not_a_lab_vm_is_refused_before_the_evidence_is_begun(self):
        # The stub raises, so that a driver that lost the check goes no further towards a guest.
        passed = AssertionError("the driver accepted the guest")
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(MID.L, "evidence_begin", side_effect=passed) as begin:
            with self.assertRaises(SystemExit) as raised:
                MID.main(["edit", "--out", directory], environ={"WGEX_LAB_VM": "work-mac", "WGEX_LAB_USER": "admin"})
            self.assertIn("WGEX_LAB_VM=macos26-wgex", str(raised.exception))
            begin.assert_not_called()


class OwnerDialogTests(unittest.TestCase):
    """The wait for the owner's answer: only a closure that was read counts, never an answer that could not be read."""

    UP, UNREADABLE = b"agent=running windows=1\n", b"agent=running windows=unreadable\n"
    INDETERMINATE = (UNREADABLE, b"", b"agent=running windows=2\n", b"agent=running windows=")

    def lab(self, *replies):
        """A driver over scripted agent-state replies; the last one repeats, and each wait ends after five reads."""
        queue = list(replies)
        reads = []

        class Session:
            def gap_action(self, action, **kw):
                reads.append(action)
                return queue.pop(0) if len(queue) > 1 else queue[0]

        class Rows:
            def wait(self, what, seconds, probe, interval=2):
                return next(filter(None, (probe() for _ in range(5))), None)

        lab = L.Lab.__new__(L.Lab)
        lab.session, lab.rows, lab.reads = Session(), Rows(), reads
        return lab

    def test_an_indeterminate_reading_after_the_dialog_is_not_an_answer(self):
        for reply in self.INDETERMINATE:
            with self.subTest(reply=reply):
                lab = self.lab(self.UP, reply)
                self.assertEqual(lab.owner_dialog(60, 60), "waiting")
                self.assertEqual(lab.reads, ["agent-state"] * 6)  # one that saw it, then every read of the second wait

    def test_an_explicit_closure_after_indeterminate_readings_completes_the_wait(self):
        for closed in (b"agent=absent\n", b"agent=running windows=0\n"):
            for reply in self.INDETERMINATE:
                with self.subTest(closed=closed, reply=reply):
                    self.assertEqual(self.lab(self.UP, reply, self.UP, reply, closed).owner_dialog(60, 60), "answered")

    def test_a_dialog_that_stays_up_or_never_comes_keeps_its_own_outcome(self):
        self.assertEqual(self.lab(self.UP).owner_dialog(60, 60), "waiting")
        for reply in (b"agent=absent\n", *self.INDETERMINATE):
            with self.subTest(reply=reply):
                self.assertEqual(self.lab(reply).owner_dialog(60, 60), "never")

    def deny(self, *replies):
        """The removal's deny phase with an unchanged service, against scripted agent-state replies."""
        fake, driver = FakeLab(grant="absent"), self.lab(*replies)
        fake.stores = [store({A: OLD})]
        fake.guest = lambda action, *a, **k: store({A: OLD}) if action == "snapshot" else ""
        fake.owner_dialog = driver.owner_dialog
        report = L.Report(None, io.StringIO())
        args = type("Args", (), {"owner_wait": 1})
        with mock.patch.object(KEEP, "open_sheet"), mock.patch.object(KEEP, "confirm"), mock.patch.object(KEEP.time, "sleep"):
            KEEP.run("deny", None, args, fake, report)
        return report, names(report.items)

    def test_the_denial_leaves_the_owner_step_open_until_the_dialog_is_seen_to_close(self):
        report, seen = self.deny(self.UP, self.UNREADABLE)
        self.assertEqual(report.code(), 3)
        self.assertNotIn("noFinalScreen", seen)
        _, seen = self.deny(self.UP, self.UNREADABLE, b"agent=absent\n")
        self.assertEqual(seen["noFinalScreen"], "ok")
        self.assertNotIn("administratorDialog", seen)

    def test_the_retry_says_when_its_dialog_was_not_seen_to_close(self):
        for outcome, text in (("waiting", "was not seen to close: approve it if it is still up"), ("never", "was not answered: approve it")):
            with self.subTest(outcome=outcome):
                m = mock.MagicMock(report=L.Report(None, io.StringIO()), builds={"base": 7})
                m.args.after_approval = False
                m.pid.return_value = "41"
                m.lab.fields.return_value = {"floor": "7"}
                m.lab.owner_dialog.side_effect = ["answered", outcome]
                m.scenario, m.snapshot_name, m.identities = "decline-retry", "snapshot", {}
                m.await_owner = MATRIX.Matrix.await_owner.__get__(m)  # the real step text and resume advice
                with mock.patch.object(MATRIX.time, "sleep"):
                    MATRIX.decline_retry(m)
                self.assertEqual(m.report.code(), 3)
                self.assertIn(f"the retry's dialog {text}, then rerun with --after-approval", L.line(m.report.items[-1]))


class EvidenceTests(unittest.TestCase):
    def test_header_failure_writes_no_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "e.txt"
            with self.assertRaises(SystemExit):
                L.evidence_begin(target, [], run=lambda *a, **k: subprocess.CompletedProcess(a, 1))
            self.assertFalse(target.exists())

    def test_header_then_scripts_with_their_hashes(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "e.txt"

            def header(argv, check):
                Path(argv[-1]).write_text("revision: x\nadmin authorisation: lab fixture\n")
                return subprocess.CompletedProcess(argv, 0)

            L.evidence_begin(target, ["Tools/lab/lifecycle/guest-lifecycle.sh"], run=header)
            text = target.read_text()
            self.assertTrue(text.startswith("revision: x"))
            self.assertRegex(text, r"script: Tools/lab/lifecycle/guest-lifecycle.sh sha256 [0-9a-f]{64}")
            self.assertTrue((Path(str(target) + ".scripts") / "guest-lifecycle.sh").is_file())

    def test_evidence_never_goes_into_the_repository_or_over_a_file(self):
        with self.assertRaises(SystemExit):
            L.evidence_begin(ROOT / "e.txt", [], run=lambda *a, **k: subprocess.CompletedProcess(a, 0))
        with tempfile.TemporaryDirectory() as directory:
            existing = Path(directory) / "e.txt"
            existing.write_text("keep")
            with self.assertRaises(SystemExit):
                L.evidence_begin(existing, [], run=lambda *a, **k: subprocess.CompletedProcess(a, 0))
            self.assertEqual(existing.read_text(), "keep")

    def removal(self, out, *argv):
        """removal.py's main over a stubbed header writer, with no guest: the phase itself only notes whether it is the continuation."""
        begin = KEEP.L.evidence_begin

        def header(command, check):
            Path(command[-1]).write_text("revision: x\n")
            return subprocess.CompletedProcess(command, 0)

        def phase(name, variant, args, lab, report):
            report.note(f"ran {name} {variant} continue={args.resume}")

        with mock.patch.object(KEEP.L, "evidence_begin", lambda path, scripts: begin(path, scripts, run=header)), \
                mock.patch.object(KEEP.L, "Lab", lambda tag: FakeLab()), mock.patch.object(KEEP, "run", phase), \
                mock.patch("sys.stdout", io.StringIO()) as printed:
            KEEP.main([*argv, "--out", str(out)], {"WGEX_LAB_VM": "macos26-wgex", "WGEX_LAB_USER": "admin"})
        return printed.getvalue()

    def test_a_reinstall_and_its_continuation_share_a_directory(self):
        for variant in ("keep", "purge"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as directory:
                out = Path(directory)
                first, second = out / f"removal-reinstall-{variant}.txt", out / f"removal-reinstall-{variant}-continue.txt"
                self.removal(out, "reinstall", variant)
                before = first.read_text()
                self.removal(out, "reinstall", variant, "--continue")
                self.assertEqual(first.read_text(), before)
                self.assertIn(f"ran reinstall {variant} continue=False", before)
                self.assertIn(f"ran reinstall {variant} continue=True", second.read_text())
                scripts = {Path(script).name for script in KEEP.SCRIPTS}
                for record in (first, second):
                    self.assertEqual(set(os.listdir(f"{record}.scripts")), scripts)
                self.assertEqual(len(os.listdir(out)), 4)
                # A second continuation would write over the first one, so it is refused.
                kept = second.read_text()
                with self.assertRaisesRegex(SystemExit, "must be a new absolute path"):
                    self.removal(out, "reinstall", variant, "--continue")
                self.assertEqual((first.read_text(), second.read_text()), (before, kept))

    def test_the_plan_names_the_file_the_run_writes(self):
        runs = [("reinstall", *variant, *resume) for variant in ((), ("keep",), ("purge",)) for resume in ((), ("--continue",))]
        for argv in (*runs, ("remove", "click"), ("cancel",), ("cancel", "--continue")):
            with self.subTest(argv=argv), tempfile.TemporaryDirectory() as directory:
                plan = self.removal(directory, *argv, "--dry-run")
                self.assertEqual(os.listdir(directory), [])
                self.removal(directory, *argv)
                written = [name for name in os.listdir(directory) if name.endswith(".txt")]
                self.assertEqual(len(written), 1)
                self.assertIn(f"at the top of OUT/{written[0]}\n", plan)


# Order of the destructive steps, against a scripted fake of the guest.

class FakeRows:
    def __init__(self, log):
        self.log = log

    def service_running(self):
        return True

    def profile_id(self, name):
        return None if "-mid-" in name and not self.log.created else A

    def open_app(self):
        self.log.add("open-app")

    def import_file(self, path):
        self.log.add("import-file")

    def await_id(self, identifier, *args):
        return {"frame": (0, 0, 10, 10)}

    def press(self, identifier):
        self.log.add("press " + identifier)

    def select_tunnel(self, ident, name):
        pass

    def tunnels(self):
        return [A]

    def wait(self, what, seconds, probe, interval=2):
        return probe()

    def shown(self, identifier):
        return False

    def dump(self):
        return ""

    def find(self, identifier, **kw):
        return {"frame": (0, 0, 10, 10), "role": "AXButton"}

    def ensure_focus(self, identifier, tag):
        return True

    def read(self, identifier):
        return "0"


class FakeLog:
    def __init__(self):
        self.calls, self.created = [], False

    def add(self, call):
        self.calls.append(call)


class FakeLab:
    """The guest as the drivers see it: a scripted answer per action, every call recorded in order."""

    def __init__(self, answers=None, stop_state="T", grant="present"):
        self.log = FakeLog()
        self.rows = FakeRows(self.log)
        self.answers = answers or {}
        self.stop_state, self.grant = stop_state, grant
        self.stores = []
        self.session = self
        self.m07 = type("M", (), {"centre": staticmethod(lambda frame: (5, 5)), "by_id": staticmethod(lambda dump, ident, prefix=False: [])})
        self.output = Path(tempfile.gettempdir())

    # session
    def lab(self, *args, **kw):
        self.log.add("lab " + " ".join(args[:3]))

    def keystroke(self, text, command=False):
        self.log.add("keystroke " + text)

    def click_id(self, identifier, **kw):
        self.log.add("click " + identifier)

    def cleanup(self):
        return []

    def gap_action(self, *a, **kw):
        return b"agent=absent"

    # lab
    def stage(self):
        self.log.add("stage")

    def guest(self, action, *args, **kw):
        self.log.add("guest " + action + (" " + args[0] if args else ""))
        return ""

    def fields(self, action, *args):
        self.log.add("guest " + action + (" " + args[0] if args else ""))
        if action == "signal-daemon":
            return {"daemonState": self.stop_state if args[0] == "stop" else "S"}
        if action == "grant-state":
            return {"grant": self.grant}
        if action == "pending-wait":
            return {"blocked": "1"}
        if action == "app-kill":
            return {"app": "killed"}
        if action == "make-conf":
            return {"conf": f"/x/{args[0]}.conf"}
        if action == "connect":
            return {"up": "accepted", "phase": "active", "ping": "ok"}
        if action == "store":
            return L.parse_fields(self.stores.pop(0) if len(self.stores) > 1 else self.stores[0])
        return self.answers.get(action, {})

    def import_tunnel(self, name, block, mtu=""):
        self.log.created = True
        return A

    def peer_clock(self):
        return 100

    def peer_handshakes(self):
        return "200\nK=\t150\n"

    def services(self):
        return L.service_view(services())


class ImportTunnelSheetTests(unittest.TestCase):
    """The real Lab.import_tunnel over M07's rows: the sheet's Keep File question never stays for the next step."""

    def test_the_question_is_answered_before_and_after_the_import(self):
        keep = "wgex.importReview.keepFile"
        state = dict(asking=True, review=False, stored=False)

        class Rows(load("t_import_m07", LAB / "m07/m07-rows.py").Rows):
            def __init__(self):
                pass

            def open_app(self):
                pass

            def shown(self, identifier):
                return state["asking"] if identifier == keep else state["review"]

            def await_id(self, identifier, seconds=0, prefix=False):
                return self.shown(identifier)

            def press(self, identifier):
                if identifier == keep:
                    state["asking"] = False
                elif state["asking"]:
                    raise AssertionError("a press behind the import sheet's Keep File question")
                else:
                    state.update(review=False, asking=True, stored=True)

            def profile_id(self, name):
                return "a" if state["stored"] else None

            def wait(self, what, seconds, probe, interval=2):
                return probe() or None

        def fields(action, *args):
            if action == "make-conf":
                return {"conf": f"/x/{args[0]}.conf"}
            state["review"] = not state["asking"]  # a file that arrives behind the question waits
            return {"importDryRunExit": "0", "importExit": "0"}

        lab = types.SimpleNamespace(rows=Rows(), fields=fields)
        self.assertEqual(L.Lab.import_tunnel(lab, "wgex-lab-x", 1), "A")
        self.assertFalse(state["asking"])


class RebootTests(unittest.TestCase):
    """The reboot is credited only for a valid boot id that differs from a valid one read before the restart request."""
    SHUTDOWN = "ssh sudo -n shutdown -r now"

    def reboot(self, *readings):
        """The reboot phase over scripted `boot-id` answers (an exception is raised); the last one repeats until the deadline.
        Returns the fake guest, the status of each check, and the Stop message if the run stopped."""
        lab, pending, clock = FakeLab(), list(readings), [0.0]
        self.guest = lab
        original = lab.fields

        def fields(action, *args):
            answer = original(action, *args)
            if action == "app-state":
                return {"app": "exited"}
            if action == "sentinel":
                return {"sentinelFile": "intact", "sentinelKeychain": "present"}
            if action != "boot-id":
                return answer
            reading = pending.pop(0) if len(pending) > 1 else pending[0]
            if isinstance(reading, Exception):
                raise reading
            return L.parse_fields(reading)

        def ssh(command, **kw):
            lab.log.add("ssh " + command)
            self.assertIs(kw.get("check"), False)  # the disconnect of a working reboot is tolerated
            return b""

        lab.fields, lab.ssh = fields, ssh
        lab.services = lambda: L.service_view(services(job="absent", pid="none", btm=()))
        lab.watch_no_reregister = lambda seconds: lab.services()
        report, stopped = L.Report(None, io.StringIO()), None
        fake_time = mock.Mock(monotonic=lambda: clock[0], sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds))
        with mock.patch.object(KEEP, "time", fake_time):
            try:
                KEEP.run("reboot", None, None, lab, report)
            except KEEP.Stop as error:
                stopped = str(error)
        return lab, names(report.items), stopped

    def test_no_restart_is_requested_without_a_valid_first_reading(self):
        for first in ("", "boot=\n", "boot=0\n", "boot=unknown\n", "boot=1793294280x\n", "boot=-5\n", "boot=1793 294\n", "boot=\u0661\u0662\n"):
            with self.subTest(first=first):
                lab, checks, stopped = self.reboot(first, "boot=1793294280\n")
                self.assertIn("no valid boot id", stopped or "")
                self.assertNotIn(self.SHUTDOWN, lab.log.calls)
                self.assertEqual(checks, {})

    def test_a_failed_first_read_requests_no_restart(self):
        with self.assertRaises(RuntimeError):
            self.reboot(RuntimeError("ssh failed"))
        self.assertNotIn(self.SHUTDOWN, self.guest.log.calls)

    def test_the_same_or_an_unusable_later_reading_is_not_a_reboot(self):
        for later in ("boot=1793294280\n", "", "boot=\n", "boot=unknown\n", "boot=1793294999x\n", RuntimeError("ssh failed")):
            with self.subTest(later=later):
                lab, checks, stopped = self.reboot("boot=1793294280\n", later)
                self.assertIsNone(stopped)
                self.assertEqual(checks, {"rebooted": "FAIL"})
                self.assertEqual(lab.log.calls.count(self.SHUTDOWN), 1)

    def test_a_genuine_change_passes_after_failed_and_repeated_reads(self):
        lab, checks, stopped = self.reboot("boot=1793294280\n", "boot=1793294280\n", RuntimeError("ssh failed"), OSError("closed"),
                                           "boot=\n", "boot=1793294999\n")
        self.assertIsNone(stopped)
        self.assertEqual(checks["rebooted"], "ok")
        self.assertEqual(checks["appNotRunning"], "ok")
        self.assertEqual(set(checks.values()), {"ok"}, checks)
        self.assertEqual(lab.log.calls.count(self.SHUTDOWN), 1)
        self.assertEqual(lab.log.calls.count("guest boot-id"), 6)


class ReinstallLab(FakeLab):
    """The guest after a removal: `present` is the store document and the sidebar, `fixture` whether wgex-lab-default is saved."""

    def __init__(self, present, fixture, baseline=None):
        super().__init__()
        self.stores = [store(present)]
        self.baseline = store(present if baseline is None else baseline)
        self.rows.tunnels = lambda: list(present)
        self.rows.shown = lambda identifier: identifier == "wgex.main.setup"
        self.rows.profile_id = lambda name: A if fixture and name == KEEP.LAB_PROFILE else None

    def guest(self, action, *args, **kw):
        super().guest(action, *args, **kw)
        return self.baseline if action == "snapshot" else ""

    def import_tunnel(self, name, block, mtu=""):
        self.log.add("import " + name)

    def create_draft(self, name):
        self.log.add("draft " + name)

    def watch_no_reregister(self, seconds, step=10):
        return L.service_view(services(job="absent", pid="none", pf=0, btm=[]))

    def daemon_verdict(self):
        return ("ok", "pid 412")


class ReinstallFixtureTests(unittest.TestCase):
    """The connection fixture wgex-lab-default over a purge (removed, so imported again) and a keep (part of the baseline)."""

    IMPORT = "just lab clean import default FILE"

    def reinstall(self, lab, variant, resume):
        args = type("Args", (), dict(resume=resume, app="WGEX.app", newer=False))
        report = L.Report(None, io.StringIO())
        installed = subprocess.CompletedProcess([], 0)
        with mock.patch.object(KEEP.subprocess, "run", return_value=installed):
            KEEP.run("reinstall", variant, args, lab, report)
        return report, {item["name"]: item for item in report.items}

    def test_after_a_purge_the_empty_store_is_proved_before_the_fixture_import_is_asked_for(self):
        report, items = self.reinstall(ReinstallLab({}, fixture=False), "purge", resume=False)
        order = [item["name"] for item in report.items]
        self.assertEqual(items["noTunnelsAfterPurge"]["status"], "ok")
        self.assertLess(order.index("noTunnelsAfterPurge"), order.index("serviceApproval"))
        self.assertEqual(report.code(), 3)
        detail = items["serviceApproval"]["detail"]
        positions = [detail.index(part) for part in ("Login Items", "import wgex-lab-default", self.IMPORT, "reinstall purge --continue")]
        self.assertEqual(positions, sorted(positions))

    def test_a_fixture_that_is_already_there_fails_the_empty_store_check(self):
        report, items = self.reinstall(ReinstallLab({A: OLD}, fixture=True), "purge", resume=False)
        self.assertEqual(items["noTunnelsAfterPurge"]["status"], "FAIL")
        self.assertEqual(report.code(), 1)

    def test_resuming_a_purge_without_the_fixture_names_the_missing_step_and_never_connects(self):
        lab = ReinstallLab({}, fixture=False)
        report, items = self.reinstall(lab, "purge", resume=True)
        self.assertEqual(items["connectionFixture"]["status"], "NEEDS-OWNER")
        self.assertIn(self.IMPORT, items["connectionFixture"]["detail"])
        self.assertEqual(report.code(), 3)
        self.assertNotIn("connected", items)
        self.assertFalse(any(call.startswith("guest connect") for call in lab.log.calls), lab.log.calls)

    def test_resuming_a_purge_with_the_fixture_connects_and_checks_the_handshake(self):
        lab = ReinstallLab({A: OLD}, fixture=True, baseline={B: DRAFT})
        report, items = self.reinstall(lab, "purge", resume=True)
        self.assertEqual((items["connected"]["status"], items["handshake"]["status"]), ("ok", "ok"))
        self.assertNotIn("profileDocumentsUnchanged", items)  # the purge ended the baseline
        self.assertEqual(report.code(), 0)
        lab.peer_handshakes = lambda: "200\nK=\t50\n"
        self.assertEqual(self.reinstall(lab, "purge", resume=True)[1]["handshake"]["status"], "FAIL")

    def test_keep_still_compares_the_digests_and_asks_for_no_import_after_the_reinstall(self):
        report, items = self.reinstall(ReinstallLab({A: OLD}, fixture=True), "keep", resume=False)
        self.assertEqual((items["profileDocumentsUnchanged"]["status"], report.code()), ("ok", 3))
        self.assertNotIn("import", items["serviceApproval"]["detail"])
        self.assertEqual(self.reinstall(ReinstallLab({A: OLD}, fixture=True), "keep", resume=True)[0].code(), 0)
        # A fixture imported only after the baseline changes the tunnel set, so the digests fail.
        late = ReinstallLab({A: OLD, B: DRAFT}, fixture=True, baseline={B: DRAFT})
        self.assertEqual(self.reinstall(late, "keep", resume=True)[1]["profileDocumentsUnchanged"]["status"], "FAIL")

    def test_import_without_the_fixture_stops_before_it_creates_a_tunnel_or_a_baseline(self):
        lab = ReinstallLab({}, fixture=False)
        with self.assertRaises(KEEP.Stop) as stop:
            KEEP.run("import", None, None, lab, L.Report(None, io.StringIO()))
        self.assertIn(self.IMPORT, str(stop.exception))
        self.assertLess(len(f"Stop: {stop.exception}"), 300)
        self.assertEqual(lab.log.calls, ["stage"])

    def test_import_with_the_fixture_saves_the_baseline_after_the_tunnels(self):
        lab = ReinstallLab({A: OLD, B: DRAFT, A.replace("1", "2"): OLD}, fixture=True)
        report = L.Report(None, io.StringIO())
        KEEP.run("import", None, None, lab, report)
        self.assertEqual(report.code(), 0)
        self.assertEqual(lab.log.calls[1:5], ["import wgex-lab-keep-a", "import wgex-lab-keep-b", "draft wgex-lab-keep-draft",
                                              "guest snapshot save"])

    def test_keep_without_the_fixture_fails_and_names_a_restart_that_works(self):
        lab = ReinstallLab({B: DRAFT}, fixture=False)
        with self.assertRaises(KEEP.Stop) as stop:
            self.reinstall(lab, "keep", resume=True)
        advice = str(stop.exception)
        # The kept tunnels go first: import would create them a second time.
        positions = [advice.index(part) for part in ("delete the wgex-lab-keep-* tunnels", self.IMPORT, "start again from import")]
        self.assertEqual(positions, sorted(positions))
        self.assertLess(len(f"Stop: {stop.exception}"), 300)  # main() cuts the FAIL detail there
        self.assertFalse(any(call.startswith("guest connect") for call in lab.log.calls), lab.log.calls)

    def test_the_plans_name_the_fixture_where_it_is_needed(self):
        def plan(*args, **kw):
            return "\n".join(text for _, text in KEEP.steps(*args, **kw))
        self.assertIn(self.IMPORT, plan("reinstall", "purge"))
        self.assertNotIn(self.IMPORT, plan("reinstall", "keep"))
        names_ = [name for name, _ in KEEP.steps("reinstall", "purge", resume=True)]
        self.assertLess(names_.index("fixture"), names_.index("connect"))
        phases = [name for name, _ in KEEP.steps("import")]
        self.assertLess(phases.index("fixture"), phases.index("saved"))
        self.assertIn("must already be saved", plan("import"))


class ScriptedTime:
    """`time` for a driver whose next scripted read, not the wait, changes the result."""

    def __init__(self):
        self.now, self.sleeps = 0.0, []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class OrderTests(unittest.TestCase):
    def midsave(self, lab, kind="edit"):
        report = L.Report(None, io.StringIO())
        self.clock = ScriptedTime()
        try:
            with mock.patch.object(MID, "time", self.clock):
                MID.run(kind, lab, report)
        except MID.Stop as error:
            report.add(L.check("driver", False, str(error)))
        return report

    def good_stores(self):
        return [store({A: OLD}), store({A: OLD}, pending=1), store({A: OLD}), store({A: OLD}), store({A: OLD})]

    def test_the_save_is_blocked_then_killed_then_released_then_relaunched_twice(self):
        lab = FakeLab()
        lab.stores = self.good_stores()
        report = self.midsave(lab)
        calls = lab.log.calls
        order = ["guest signal-daemon stop", "click wgex.editor.save", "guest pending-wait", "guest app-kill", "guest signal-daemon cont"]
        positions = [next(i for i, call in enumerate(calls) if call.startswith(step)) for step in order]
        self.assertEqual(positions, sorted(positions), calls)
        after_kill = calls[next(i for i, call in enumerate(calls) if call.startswith("guest app-kill")):]
        self.assertEqual(after_kill.count("open-app"), 2, after_kill)
        self.assertEqual(self.clock.sleeps, [3], "one wait, for the one pending save")
        self.assertNotIn("FAIL", " ".join(line for line in (L.line(i) for i in report.items) if "driver" in line))

    def test_a_daemon_that_does_not_stop_is_never_saved_against_and_is_released(self):
        lab = FakeLab(stop_state="S")
        lab.stores = self.good_stores()
        report = self.midsave(lab)
        self.assertNotIn("click wgex.editor.save", lab.log.calls)
        self.assertEqual(report.code(), 1)
        self.assertIn("guest signal-daemon cont", lab.log.calls)  # a signal that may have landed is always undone

    def test_a_save_that_never_blocks_fails_and_still_releases_the_daemon(self):
        lab = FakeLab(answers={})
        lab.stores = self.good_stores()
        original = lab.fields
        lab.fields = lambda action, *args: {"blocked": "0"} if action == "pending-wait" else original(action, *args)
        report = self.midsave(lab)
        self.assertEqual(report.code(), 1)
        self.assertFalse(any(call.startswith("guest app-kill") for call in lab.log.calls))
        self.assertIn("guest signal-daemon cont", lab.log.calls)

    def test_a_half_written_revision_after_the_kill_fails_the_run(self):
        lab = FakeLab()
        half = store({A: ("cccccccccccc", "dddddddddddd", 2, 1, "1380", 1)})
        lab.stores = [store({A: OLD}), half, half, half, half]
        report = self.midsave(lab)
        self.assertEqual(report.code(), 1)
        self.assertTrue(any("revisionComplete" in L.line(i) and "FAIL" in L.line(i) for i in report.items))

    def create(self, *relaunches, refused=()):
        """A create run over the stores of its two relaunches: (report, the ids it asked the daemon to connect)."""
        lab, connected = FakeLab(), []
        lab.stores = [store({A: OLD}), *relaunches]
        original = lab.fields

        def fields(action, *args):
            answer = original(action, *args)
            if action == "connect":
                connected.append(args[0])
                if args[0] in refused:
                    return {"up": "refused", "upMessage": "unknown tunnel"}
            return answer
        lab.fields = fields
        return self.midsave(lab, "create"), connected

    def test_a_recovered_create_is_tested_by_its_own_id(self):
        recovered = store({A: OLD, B: NEW})
        report, connected = self.create(recovered, recovered)
        found = names(report.items)
        self.assertEqual([found.get(f"keysLoad@relaunch{number}") for number in (1, 2)], ["ok", "ok"])
        self.assertEqual(found.get("daemonAcceptsTunnel"), "ok")
        self.assertEqual(connected, [B, A, A])  # the recovered tunnel, then the two lab tunnels
        self.assertEqual(report.code(), 0)

    def test_a_recovered_create_that_the_daemon_refuses_fails_the_run(self):
        recovered = store({A: OLD, B: NEW})
        report, connected = self.create(recovered, recovered, refused=(B,))
        self.assertEqual([name for name, status in names(report.items).items() if status != "ok"], ["daemonAcceptsTunnel"])
        self.assertEqual(connected, [B, A, A])
        self.assertEqual(report.code(), 1)

    def test_a_create_that_rolled_back_connects_only_the_lab_tunnels(self):
        report, connected = self.create(store({A: OLD}), store({A: OLD}))
        self.assertFalse([name for name in names(report.items) if name.startswith(("keysLoad", "daemonAcceptsTunnel"))])
        self.assertEqual(connected, [A, A])
        self.assertEqual(report.code(), 0)

    def test_a_create_recovered_only_by_the_second_relaunch_is_tested(self):
        report, connected = self.create(store({A: OLD}), store({A: OLD, B: NEW}))
        found = names(report.items)
        self.assertNotIn("keysLoad@relaunch1", found)
        self.assertEqual(found.get("keysLoad@relaunch2"), "ok")
        self.assertEqual(connected, [B, A, A])

    def test_a_create_that_changed_the_tunnel_set_in_more_than_one_way_fails(self):
        for after in ({A: OLD, B: NEW, C: NEW}, {B: NEW}):
            with self.subTest(after=sorted(after)):
                report, connected = self.create(store(after), store(after))
                self.assertEqual(names(report.items)["revisionComplete@relaunch2"], "FAIL")
                self.assertEqual(connected, [A, A])
                self.assertEqual(report.code(), 1)

    def test_removal_without_the_lab_grant_stops_for_the_owner_and_touches_nothing(self):
        lab = FakeLab(grant="absent")
        report = L.Report(None, io.StringIO())

        class Args:
            owner_at_console = False
            owner_wait = 1
            resume = False
            app = None
            newer = False
        KEEP.run("remove", "click", Args, lab, report)
        self.assertEqual(report.code(), 3)
        self.assertFalse(any(call.startswith(("press", "click", "lab gui")) for call in lab.log.calls), lab.log.calls)

    def test_deny_refuses_to_run_while_the_lab_grant_is_in_force(self):
        lab = FakeLab(grant="present")
        lab.stores = [store({A: OLD})]
        lab.answers["boot-id"] = {}

        class Args:
            owner_at_console = False
            owner_wait = 1
            resume = False
            app = None
            newer = False
        original = lab.fields
        lab.fields = lambda action, *a: {"grant": "present"} if action == "grant-state" else original(action, *a)
        lab.guest = lambda action, *a, **k: store({A: OLD}) if action == "snapshot" else ""
        report = L.Report(None, io.StringIO())
        with self.assertRaises(KEEP.Stop):
            KEEP.run("deny", None, Args, lab, report)
        self.assertFalse(any(call.startswith("press") for call in lab.log.calls))


class UpgradeGuest(FakeLab):
    """One guest that several matrix runs share: its store, its named snapshots, its installed bundle and build floor."""

    def __init__(self):
        super().__init__(grant="absent")
        self.store_text, self.snapshots = store({A: OLD}), {}
        self.builds, self.installed, self.floor = {"base": "7", "next": "8"}, "base", "0"
        self.rows.shown = lambda identifier: True
        self.rows.open_page = lambda page: None

    def ssh(self, command, **kw):
        self.log.add("ssh")

    def guest(self, action, *args, **kw):
        self.log.add(" ".join(("guest", action, *args)))
        if action == "snapshot" and args[0] == "save":
            self.snapshots[args[1]] = self.store_text
        elif action == "snapshot":
            if args[1] not in self.snapshots:
                raise RuntimeError("no such snapshot in the guest")
            return self.snapshots[args[1]]
        return ""

    def fields(self, action, *args):
        if action == "store":
            return L.parse_fields(self.store_text)
        if action == "stage-bundle":
            return {"build": self.builds[args[0]]}
        if action == "swap-bundle":
            self.installed = args[0]
            return {"installed": args[0]}
        if action == "restart-daemon":
            self.floor = self.builds[self.installed]
        if action == "bundle":
            return {"floor": self.floor}
        if action == "answer":
            return {"answer": "ok"}
        return super().fields(action, *args)

    def daemon_verdict(self):
        return "ok", ""


class UpgradeResumeTests(unittest.TestCase):
    """--after-approval continues one attempt and is judged by that attempt's own snapshot, through the real main()."""

    CHANGED = ("cccccccccccc", *OLD[1:])

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.guest = UpgradeGuest()
        self.guest.output = self.root
        for name, build in (("base", "7"), ("next", "8")):
            self.bundle(name, build)
        for target, name, value in ((MATRIX.L, "Lab", lambda tag: self.guest), (MATRIX.L, "evidence_begin", self.evidence_begin),
                                    (MATRIX, "subprocess", types.SimpleNamespace(run=self.tool, CalledProcessError=subprocess.CalledProcessError))):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def bundle(self, name, build):
        contents = self.root / name / "WGEX.app/Contents"
        contents.mkdir(parents=True, exist_ok=True)
        (contents / "Info.plist").write_bytes(plistlib.dumps({"CFBundleVersion": build}))
        (contents / "cdhash").write_text(build * 40)

    @staticmethod
    def evidence_begin(path, scripts):
        path.parent.mkdir(exist_ok=True)
        with open(path, "x") as handle:
            handle.write("header\n")
        return path

    @staticmethod
    def tool(argv, **kw):
        """codesign, ditto and lab.sh reset-btm of the host."""
        shown = ""
        if argv[:2] == ["codesign", "-d"]:
            shown = "CDHash=" + (Path(argv[-1]) / "Contents/cdhash").read_text() + "\n"
        if argv[0] == "ditto":
            Path(argv[-1]).write_bytes(b"zip")
        return subprocess.CompletedProcess(argv, 0, "", shown)

    def upgrade(self, scenario, out, *extra):
        """(exit code, evidence text) of one run of matrix.py."""
        argv = [scenario, "--out", str(self.root / out), "--base", str(self.root / "base/WGEX.app"), "--next", str(self.root / "next/WGEX.app")]
        with mock.patch("sys.stdout", io.StringIO()):
            code = MATRIX.main([*argv, *extra], {"WGEX_LAB_VM": "macos26-wgex", "WGEX_LAB_USER": "admin"})
        suffix = "-after-approval" if "--after-approval" in extra else ""
        return code, (self.root / out / f"upgrade-{scenario}{suffix}.txt").read_text()

    def pause(self, scenario="pending-approval", out="first"):
        code, text = self.upgrade(scenario, out)
        self.assertEqual(code, 3, text)
        self.assertIn("then rerun with --after-approval", text)
        return text

    def assert_refused(self, result, reason):
        code, text = result
        self.assertEqual(code, 1, text)
        self.assertIn(reason, text)
        self.assertNotRegex(text, r"(?m): ok$")  # nothing is credited

    def test_a_save_by_another_scenario_does_not_hide_a_changed_profile(self):
        self.pause()
        self.guest.store_text = store({A: self.CHANGED})
        self.pause("new-app-old-service", "second")
        code, text = self.upgrade("pending-approval", "first", "--after-approval")
        self.assertEqual(code, 1, text)
        self.assertIn("profileDocumentsUnchanged@end: FAIL", text)

    def test_a_save_by_another_scenario_does_not_fail_an_unchanged_resume(self):
        self.pause()
        self.guest.store_text = store({A: self.CHANGED})
        self.pause("new-app-old-service", "second")
        self.guest.store_text = store({A: OLD})
        code, text = self.upgrade("pending-approval", "first", "--after-approval")
        self.assertEqual(code, 0, text)

    def test_an_unchanged_resume_passes_from_the_same_or_a_named_directory(self):
        self.pause()
        for out, extra in (("first", ()), ("again", ("--attempt", str(self.root / "first")))):
            with self.subTest(out=out):
                code, text = self.upgrade("pending-approval", out, "--after-approval", *extra)
                self.assertEqual(code, 0, text)
                self.assertIn("profileDocumentsUnchanged@end: ok", text)

    def test_a_resume_without_a_pending_attempt_fails_before_the_guest_is_touched(self):
        self.pause("new-app-old-service", "other")
        self.guest.log.calls.clear()
        for scenario in ("pending-approval", "downgrade"):
            with self.subTest(scenario=scenario):
                self.assert_refused(self.upgrade(scenario, "other", "--after-approval"), "no pending attempt")
        self.assertEqual(self.guest.log.calls, [])

    def test_a_first_run_with_a_failed_check_leaves_nothing_to_resume(self):
        self.guest.rows.shown = lambda identifier: False
        code, text = self.upgrade("pending-approval", "first")
        self.assertEqual(code, 1, text)
        self.assertIn("then start the scenario again", text)
        self.assertNotIn("--after-approval", text)
        self.assert_refused(self.upgrade("pending-approval", "first", "--after-approval"), "no pending attempt")

    def test_a_resume_with_another_bundle_pair_fails(self):
        self.pause()
        self.bundle("next", "9")
        self.assert_refused(self.upgrade("pending-approval", "first", "--after-approval"), "not the pair of the pending attempt")

    def test_a_record_of_another_scenario_or_a_malformed_one_fails(self):
        evidence = self.pause()
        line = next(raw for raw in evidence.splitlines() if raw.startswith("pending: "))
        cases = {"other": (line.replace("pending-approval", "killed-handoff"), "not one of pending-approval"),
                 "name": (re.sub(r"mx-[0-9a-f]+", "mx-before", line), "not one of pending-approval"),
                 "cut": (line[:-5], "malformed"), "twice": (line + "\n" + line, "no pending attempt")}
        for out, (text, reason) in cases.items():
            with self.subTest(case=out):
                (self.root / out).mkdir()
                (self.root / out / "upgrade-pending-approval.txt").write_text(text + "\n")
                self.assert_refused(self.upgrade("pending-approval", out, "--after-approval"), reason)

    def test_a_snapshot_that_is_gone_from_the_guest_fails(self):
        self.pause()
        self.guest.snapshots.clear()
        self.guest.log.calls.clear()
        self.assert_refused(self.upgrade("pending-approval", "first", "--after-approval"), "no such snapshot")
        self.assertNotIn("ssh", self.guest.log.calls)  # no bundle was sent

    def test_a_missed_cancel_is_run_again_and_leaves_nothing_to_resume(self):
        self.guest.owner_dialog = lambda seen, gone: "waiting"
        code, text = self.upgrade("decline-retry", "first")
        self.assertEqual(code, 3, text)
        self.assertIn("then rerun decline-retry", text)
        self.assert_refused(self.upgrade("decline-retry", "first", "--after-approval"), "no pending attempt")

    def test_the_attempt_option_needs_a_resume(self):
        with mock.patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit) as stopped:
            MATRIX.main(["pending-approval", "--attempt", "/x", "--dry-run"], {})
        self.assertEqual(stopped.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
