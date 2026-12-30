# SPDX-License-Identifier: MIT
"""M07-T08b: the M07 row driver's pure parts (dump and menu parsing, the live-menu checks, verdict outcome and scrubbing,
the synthetic tunnel script) and its row catalogue. Never a VM, never a guest."""
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("m07_rows", ROOT / "Tools/lab/m07/m07-rows.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)
KEY = "A" * 43 + "="
DUMP = "\n".join([
    "AXWindow | name=wgex-lab-default | value= | desc= | id= | pos=0,25 size=1000x700",
    "AXButton | name=missing value | value=missing value | desc=Activate | id=wgex.main.action | pos=700,60 size=90x24 en=true",
    "AXGroup | name=missing value | value=missing value | desc=Public key | id=wgex.editor.publicKey | pos=100,200 size=500x24 en=true",
    f"AXStaticText | name={KEY} | value={KEY} | desc=text | id= | pos=300,204 size=280x16 en=true",
    "AXCheckBox | name=Allow local network | value=1 | desc=Allow local network | id=wgex.protection.allowLocalNetwork | pos=10,10 size=30x16 en=true",
    "AXRow | name=missing value | value=missing value | desc=wgex-lab-default, Inactive | id=wgex.main.tunnel.AAAA | pos=0,80 size=220x24 en=true",
    "AXRow | name=missing value | value=missing value | desc=m07-zip-a-a1, Inactive | id=wgex.main.tunnel.BBBB | pos=0,104 size=220x24 en=true",
    "ax-walk: elements=7 truncated=0 errors=0",
])


def menu(*titles, ticked=()):
    lines = [f"item={t}\tmark={'✓' if t in ticked else 'missing value'}\tenabled=true" for t in titles]
    return "\n".join(lines + ["menu=read"])


def live_menu(download="1.2 kB/s (3.4 kB)", upload="900 B/s (2 kB)", kill_switch="Off", endpoint=M.LAB_ENDPOINT, ticked=True):
    """The open menu of the active lab tunnel, in the order of MacMenuPresentation (header, tunnel, its details, footer)."""
    lines = ["Status: Active", "", M.LAB_TUNNEL, f"Kill Switch: {kill_switch}"]
    lines += [f"Endpoint: {endpoint}"] if endpoint else []
    lines += ["Handshake: 3 s ago", f"Download: {download}", f"Upload: {upload}", "", "Manage Tunnels\u2026"]
    return M.menu_items(menu(*lines, ticked=(M.LAB_TUNNEL,) if ticked else ()))


class DumpTests(unittest.TestCase):
    def test_elements_and_lookup(self):
        self.assertEqual([item["id"] for item in M.by_id(DUMP, "wgex.main.tunnel.", prefix=True)],
                         ["wgex.main.tunnel.AAAA", "wgex.main.tunnel.BBBB"])
        self.assertEqual(M.text_of(M.by_id(DUMP, "wgex.main.action")[0]), "Activate")
        self.assertEqual(M.text_of(M.by_id(DUMP, "wgex.protection.allowLocalNetwork")[0]), "1")
        self.assertEqual(M.centre(M.by_id(DUMP, "wgex.main.action")[0]["frame"]), (745, 72))
        self.assertEqual(M.window_name(DUMP), "wgex-lab-default")

    def test_public_key_is_only_a_digest(self):
        digest = M.public_key_digest(DUMP)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertNotIn(KEY, digest)
        self.assertIsNone(M.public_key_digest(DUMP.replace("id=wgex.editor.publicKey", "id=")))

    def test_public_key_frame_from_ax_find(self):
        # Live run 3: a row whose role gui dump does not print has no dump line; ax-find's frame stands in for it.
        dump = DUMP.replace("id=wgex.editor.publicKey", "id=")
        self.assertIsNone(M.public_key_digest(dump))
        self.assertEqual(M.public_key_digest(dump, (100, 200, 500, 24)), M.public_key_digest(DUMP))
        self.assertIsNone(M.public_key_digest(dump, (0, 0, 10, 10)))


class FindTests(unittest.TestCase):
    def test_found_parses_any_role(self):
        item = M.found("ax-find=found\trole=AXUnknown\tvalue=Running\tlabel=Background service\ttitle=\tenabled=true"
                       "\tframe=20,300,480,36\nax-walk: elements=55 truncated=0 errors=0")
        self.assertEqual((item["role"], item["value"], item["enabled"], item["frame"], item["contains"]),
                         ("AXUnknown", "Running", "true", (20, 300, 480, 36), None))
        self.assertEqual(M.texts(item), ["Running", "Background service"])
        self.assertEqual(M.centre(item["frame"]), (260, 318))

    def test_found_contains_and_omitted_value(self):
        item = M.found("ax-find=found\trole=AXScrollArea\tvalue=<omitted>\tlabel=Edit as Text\ttitle=\tenabled=\tframe=1,2,3,4"
                       "\tcontains=yes\nax-walk: elements=9 truncated=0 errors=0")
        self.assertTrue(item["contains"])
        self.assertEqual(M.texts(item), ["Edit as Text"])
        self.assertFalse(M.found(item_line := "ax-find=found\trole=AXButton\tcontains=no")["contains"])
        self.assertIsNone(M.found(item_line.replace("found", "missing")))

    def test_found_rejects_missing_and_noise(self):
        self.assertIsNone(M.found("ax-find=missing\nax-walk: elements=55 truncated=0 errors=0"))
        self.assertIsNone(M.found(""))
        self.assertIsNone(M.found(None))
        self.assertIsNone(M.found("ax-find=found\trole=AXButton\tframe=1,2,x,4")["frame"])
        self.assertEqual(M.texts(None), [])
        self.assertEqual(M.texts(dict(value="missing value", title="Activate", label="Activate")), ["Activate"])

    def test_finder_never_prints_secret_values(self):
        script = (ROOT / "Tools/lab/m07/ax-find.applescript").read_text()
        for marker in ('r is "AXTextArea"', 'sr is "AXSecureTextField"', 'targetIdent contains "rivateKey"',
                       'targetIdent contains "configurationText"', 'if secret or containsMode then set v to "<omitted>"',
                       'set t to "<omitted>"', 'if not (secret or containsMode) then set t to my textOf(e, 0)'):
            self.assertIn(marker, script)

    def test_text_is_read_in_one_place(self):
        # Live run 4: a SwiftUI button answers no AXTitle or AXDescription; ax-find's text carries what it can find.
        item = M.found("ax-find=found\trole=AXButton\tvalue=\tlabel=\ttitle=\tenabled=true\tframe=905,136,73,24"
                       "\ttext=Activate\tattrs=AXRole,AXIdentifier,AXEnabled\nax-walk: elements=9 truncated=0 errors=0")
        self.assertEqual((M.texts(item), item["attrs"]), (["Activate"], "AXRole,AXIdentifier,AXEnabled"))
        self.assertEqual(M.texts(dict(value="Running", title="", label="Background service", text="Running")),
                         ["Running", "Background service"])
        bare = M.found("ax-find=found\trole=AXButton\tvalue=\tlabel=\ttitle=\tenabled=true\tframe=1,2,3,4\ttext=")
        self.assertEqual(M.texts(bare), [])

    def test_label_checks_fall_back_to_the_tied_state(self):
        read = M.label_check("activateOffered", "Activate", "Activate", False, "daemon unprotected", "offers Activate")
        self.assertTrue(read["met"])
        self.assertIn("'Activate'", read["summary"])
        self.assertFalse(M.label_check("activateOffered", "Deactivate", "Activate", True, "x", "offers Activate")["met"])
        unexposed = M.label_check("activateOffered", "", "Activate", True, "daemon unprotected True", "offers Activate")
        self.assertTrue(unexposed["met"])
        self.assertIn("label not exposed", unexposed["summary"])
        self.assertTrue(M.label_check("n", "Add All -> Add 2", lambda t: t.endswith("2"), False, "x", "y")["met"])

    def test_text_only_checks_become_gaps_when_unreadable(self):
        item, gap = M.text_check("reviewServer", "192.0.2.1:51820 10.77.0.2/32", lambda t: "10.77." in t, "shows server")
        self.assertTrue(item["met"])
        self.assertIsNone(gap)
        item, gap = M.text_check("reviewServer", "", lambda t: True, "shows server")
        self.assertIsNone(item)
        self.assertIn("not exposed to accessibility", gap)

    def test_console_gets_the_job_login_file(self):
        calls = []

        class Console:
            popen = staticmethod(lambda argv, **kwargs: calls.append((argv, kwargs)))
        console = M.with_login_file(Console(), "/tmp/job/wgex-image-login-x")
        console.popen(["python3", "console.py", "approve"], cwd="/r")
        self.assertEqual(calls, [(["python3", "console.py", "approve", "--login-file", "/tmp/job/wgex-image-login-x"], {"cwd": "/r"})])
        self.assertIsNone(M.with_login_file(None, "/x"))
        plain = Console()
        self.assertIs(M.with_login_file(plain, None).popen, Console.popen)


class MenuTests(unittest.TestCase):
    def test_read_needs_its_end_marker(self):
        self.assertIsNone(M.menu_items("item=Status: Active\tmark=\tenabled=true"))
        self.assertEqual(M.menu_items(menu("wgex-lab-default", ticked=("wgex-lab-default",))), [("wgex-lab-default", True, True)])

    LATER = dict(download="1.5 kB/s (9.8 kB)", upload="800 B/s (5 kB)")

    def unmet(self, first, second):
        """The names of the live checks that two menu reads do not meet, as the row calls them."""
        return [item["name"] for item in M.live_checks(first, second, M.LAB_TUNNEL, M.LAB_ENDPOINT, "Off") if not item["met"]]

    def test_live_checks_pass_on_the_current_menu(self):
        self.assertEqual(self.unmet(live_menu(), live_menu(**self.LATER)), [])

    def test_live_checks_refuse_frozen_totals_and_an_unticked_tunnel(self):
        self.assertEqual(self.unmet(live_menu(), live_menu()), ["ratesLive"])
        unticked = live_menu("Unavailable (Unavailable)", "Unavailable (Unavailable)", ticked=False)
        self.assertEqual(self.unmet(unticked, unticked), ["tunnelTicked", "rateLines", "ratesLive"])

    def test_live_checks_need_the_lab_endpoint_in_both_reads(self):
        for endpoint in (None, "Unavailable", "192.0.2.1:51820"):
            with self.subTest(endpoint=endpoint):
                self.assertEqual(self.unmet(live_menu(endpoint=endpoint), live_menu(**self.LATER)), ["endpointLine"])
                self.assertEqual(self.unmet(live_menu(), live_menu(**self.LATER, endpoint=endpoint)), ["endpointLine"])

    def test_live_checks_need_the_expected_switch_state_in_both_reads(self):
        for word in ("On", "Unavailable", "On after you reconnect"):
            with self.subTest(word=word):
                self.assertEqual(self.unmet(live_menu(kill_switch=word), live_menu(**self.LATER)), ["killSwitchLine"])
                self.assertEqual(self.unmet(live_menu(), live_menu(**self.LATER, kill_switch=word)), ["killSwitchLine"])

    def test_lab_endpoint_is_the_one_the_default_profile_carries(self):
        script = (ROOT / "Tools/lab/lima/peer-provision.sh").read_text()
        self.assertIn(f"printf 'Endpoint = {M.LAB_ENDPOINT}\\n'", script)


class CandidateTests(unittest.TestCase):
    """M07-T15: the missing-control error lists the ids the window offered next to the one searched for."""
    def test_exact_count_and_near_ids(self):
        spec = importlib.util.spec_from_file_location("m07_live", ROOT / "Tools/lab/verdict-live.py")
        live = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(live)
        dump = DUMP + "\nAXButton | name=Edit as Text | desc= | id=wgex.editor.editAsText | pos=1,1 size=2x2 en=true"
        self.assertEqual(live.control_candidates(dump, "wgex.editor.editAsForm"), (0, ["wgex.editor.editAsText", "wgex.editor.publicKey"]))
        self.assertEqual(live.control_candidates(dump, "wgex.main.action")[0], 1)
        self.assertEqual(live.control_candidates("", "wgex.x.y"), (0, []))


class OutcomeTests(unittest.TestCase):
    def test_outcomes(self):
        ok, bad = M.check("a", True, "x"), M.check("b", False, "y")
        self.assertEqual(M.outcome([ok]), ("passed", None))
        self.assertEqual(M.outcome([ok, bad]), ("failed", "b: y"))
        self.assertEqual(M.outcome([]), ("failed", "no checks recorded"))
        self.assertEqual(M.outcome([ok], M.Precondition("gone"))[0], "notMeasured")
        self.assertEqual(M.outcome([ok], M.ProductFailure("sheet missing")), ("failed", "sheet missing"))
        self.assertEqual(M.outcome([ok], ValueError("missing or ambiguous accessible control"))[0], "driverFault")
        self.assertEqual(set(M.EXIT), {"passed", "failed", "driverFault", "notMeasured"})

    def test_written_verdict_is_scrubbed_and_never_accepted_without_a_pass(self):
        record = M.verdict("M07-SETUP", 1, [M.check("a", False, KEY)], None, dict(sourceCommit=None), {}, {})
        with tempfile.TemporaryDirectory() as directory:
            M.write(Path(directory) / "M07-SETUP", record, [])
            text = (Path(directory) / "M07-SETUP/verdict.json").read_text()
            self.assertTrue((Path(directory) / "M07-SETUP/verdict-1.json").exists())
        self.assertNotIn(KEY, text)
        written = json.loads(text)
        self.assertEqual((written["result"], written["liveAcceptance"], written["expectationsMet"]), ("failed", False, False))
        passed = M.verdict("M07-SETUP", 2, [M.check("a", True, "x")], None, {}, {}, {})
        with tempfile.TemporaryDirectory() as directory:
            M.write(Path(directory) / "M07-SETUP", passed, ["Provenance: guestOS.buildVersion missing"])
        self.assertFalse(passed["liveAcceptance"])


class CatalogueTests(unittest.TestCase):

    def test_guest_helpers_exist(self):
        for folder, name in M.GUEST_HELPERS:
            self.assertTrue((ROOT / "Tools/lab" / folder / name).is_file(), name)

    def test_synthetic_script_keeps_keys_in_the_guest(self):
        script = M.synthetic_conf_script("/Users/admin/lab/m07", ["m07-zip-a-a1", "m07-zip-b-a1"], 10)
        self.assertIn("umask 077", script)
        self.assertEqual(script.count("head -c 32 /dev/urandom | base64"), 4)
        self.assertIn("Endpoint = 192.0.2.11:51820", script)
        self.assertIn("Address = 10.211.0.2/32", script)
        self.assertIsNone(re.search(r"\becho\b|\bcat\b", script))

    def test_added_tunnel_names_resolve_through_profile_id(self):
        # Live run 5: profile-id.sh refused m07-<base> names, so every tunnel a row added read as not stored.
        script = (ROOT / "Tools/lab/tart/guest/profile-id.sh").read_text()
        pattern = re.search(r'"\$expected" =~ (\^\S+\$) \]\]', script).group(1)
        rows = M.Rows.__new__(M.Rows)
        for attempt in (1, 2):
            rows.attempt = attempt
            for base in ("empty", "text", "zip-a", "zip-b", "zip-c"):
                self.assertRegex(rows.name(base), pattern)
        self.assertEqual(M.PROFILE_NAME.pattern, pattern.strip("^$"))
        with self.assertRaises(ValueError):
            M.tunnel_name("Bad Name", 1)

class FocusTests(unittest.TestCase):
    # M07-T16: focus is read through AXFocusedUIElement; a text editor's identifier sits on its scroll area (an ancestor).
    def test_focus_reading_finds_the_identifier_on_an_ancestor(self):
        reading = M.focus_reading("focus=found\trole=AXTextArea\tid0=\tid1=wgex.editor.configurationText\tid2=missing value")
        self.assertEqual(reading, dict(role="AXTextArea", ids=["wgex.editor.configurationText"]))
        self.assertTrue(M.focus_on(reading, "wgex.editor.configurationText"))
        self.assertFalse(M.focus_on(reading, "wgex.editor.field.name"))

    def test_nothing_focused_is_none(self):
        self.assertIsNone(M.focus_reading("focus=none"))
        self.assertIsNone(M.focus_reading(""))
        self.assertFalse(M.focus_on(None, "wgex.editor.field.name"))
        self.assertEqual(M.describe_focus(None), "nothing")

    def test_focus_mode_targets_the_text_area_of_a_scroll_area(self):
        script = (ROOT / "Tools/lab/m07/ax-find.applescript").read_text()
        for marker in ('item 4 of argv is "focus"', '(first UI element of e whose role is "AXTextArea")',
                       'set value of attribute "AXFocused" of target to true'):
            self.assertIn(marker, script)


class EditorProbeTests(unittest.TestCase):
    """The EDIT-TEXT diagnostic reports a marker as present only when ax-find read contains=yes for it."""

    def note(self, answer):
        """The probe's note when ax-find answers each contains read with answer (an exception is raised instead)."""
        shown = "ax-find=found\trole=AXScrollArea\tvalue=<omitted>\tenabled=true\tframe=1,2,3,4"

        def lab(*args, check=True):
            if "contains" not in args:
                return shown.encode()
            if isinstance(answer, Exception):
                raise answer
            return answer.replace("FOUND", shown).encode()

        rows = M.Rows.__new__(M.Rows)
        rows.session, rows.attempt, rows.notes = SimpleNamespace(stage="/stage", output=None, lab=lab), 1, []
        rows.editor_probe("after Return")
        self.assertEqual(len(rows.notes), 1)
        self.assertIn("text view frame (1, 2, 3, 4)", rows.notes[0])
        return rows.notes[0]

    def test_yes_is_present(self):
        self.assertIn("[Interface] True, MTU = 1380 True", self.note("FOUND\tcontains=yes"))

    def test_a_found_element_without_the_text_is_not_present(self):
        self.assertIn("[Interface] False, MTU = 1380 False", self.note("FOUND\tcontains=no"))

    def test_a_missing_or_unreadable_answer_is_not_present(self):
        for answer in ("ax-find=missing", "", "FOUND", "FOUND\tcontains=", "FOUND\tcontains=maybe", RuntimeError("no answer")):
            with self.subTest(answer=answer):
                self.assertIn("[Interface] False, MTU = 1380 False", self.note(answer))


class FakeSession:
    """A session with one text field on screen: the scripted focus readings in order (the last one repeats), every key recorded."""

    def __init__(self, *readings):
        self.stage, self.output = "/stage", "/nonexistent"
        self.readings, self.keys, self.retries = list(readings), [], 0

    def lab(self, *args, **kw):
        if M.FOCUS_SCRIPT in args:
            reading = self.readings.pop(0) if len(self.readings) > 1 else self.readings[0]
            return reading.encode()
        if args[-1] == "focus":
            self.retries += 1
        return b""

    def keystroke(self, text, command=False):
        self.keys.append(("command " if command else "") + text)


class FakeRows(M.Rows):
    """The real typing and focus code over FakeSession; the screens around it always show."""

    def __init__(self, session):
        super().__init__(session, None, None, 1)

    def ensure_service(self):
        pass

    open_app = prime_capture = ensure_service

    def press(self, identifier):
        self.session.keys.append("press " + identifier)

    def find(self, identifier, contains=None, window="1"):
        return dict(frame=(10, 10, 100, 20), value="", name="", desc="")

    def dump(self, identifier=None, window="1"):
        return DUMP


class ImportRows(M.Rows):
    """The import steps over a guest whose sheet stays after Add until Keep File, holding back a later file."""

    def __init__(self):
        super().__init__(SimpleNamespace(lab=self.lab), SimpleNamespace(GUEST_USER="admin"), None, 1)
        self.asking, self.review, self.stored, self.opened = False, False, set(), None

    def lab(self, *args, **kw):
        if args[:3] == ("gui", "run", "open") and len(args) == 6 and not self.asking:
            self.review, self.opened = True, Path(args[-1]).stem
        return b""

    def ensure_service(self):
        pass

    open_app = ensure_service

    def synthetic(self, names, start):
        return "/x"

    def profile_id(self, name):
        return "uuid" if name in self.stored else None

    def find(self, identifier, contains=None, window="1"):
        shown = self.asking if identifier == M.SHEET.KEEP_FILE else identifier != "wgex.importReview.problems"
        if identifier == "wgex.importReview.importLabel":
            shown = self.review
        return dict(role="AXButton", value="10.77.0.1:1", name=M.LAB_TUNNEL, desc="", title="") if shown else None

    def press(self, identifier):
        if self.asking and identifier != M.SHEET.KEEP_FILE:
            raise AssertionError("a press behind the import sheet's Keep File question")
        if identifier == M.SHEET.KEEP_FILE:
            self.asking = False
        elif identifier == "wgex.importReview.importLabel":
            self.stored.add(self.opened)
            self.review, self.asking = False, True


class ImportSheetTests(unittest.TestCase):
    def test_a_synthetic_tunnel_leaves_no_question_and_the_next_one_gets_its_review(self):
        rows = ImportRows()
        for base in ("first", "second"):
            name, uuid = rows.ensure_tunnel(base, 1)
            self.assertEqual((uuid, rows.asking), ("uuid", False), name)

    def test_the_conf_import_row_answers_the_question(self):
        rows = ImportRows()
        rows.session.lab = lambda *args, **kw: b"" if args[0] == "profile" else rows.lab(*args, **kw)
        rows.import_conf()
        self.assertFalse(rows.asking)

    def test_a_question_an_earlier_run_left_is_answered_before_a_file_is_opened(self):
        rows = ImportRows()
        rows.asking = True
        rows.import_file("/x/left.conf")
        self.assertEqual((rows.asking, rows.review), (False, True))

    def test_an_import_that_brings_no_question_is_a_driver_fault(self):
        rows = ImportRows()
        rows.wait = lambda what, seconds, probe, interval=2: probe() or None
        with self.assertRaisesRegex(RuntimeError, "did not ask"):
            rows.keep_import_source()


class TypingTests(unittest.TestCase):
    """Issue 863: nothing is typed until the focus is confirmed on the field."""
    NAME = "wgex.editor.field.name"
    ON = f"focus=found\trole=AXTextField\tid0={NAME}"
    OTHER = "focus=found\trole=AXTextField\tid0=wgex.editor.field.addresses"

    def setUp(self):
        patcher = mock.patch.object(M.time, "sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_failed_focus_sends_no_keys(self):
        for reading in (self.OTHER, "focus=none", ""):
            with self.subTest(reading=reading):
                session = FakeSession(reading)
                with self.assertRaisesRegex(ValueError, "did not take the keyboard focus"):
                    FakeRows(session).type_into(self.NAME, "wgex-lab-m07")
                self.assertEqual((session.retries, session.keys), (1, []))

    def test_successful_retry_types_once(self):
        session = FakeSession(self.OTHER, self.ON)
        FakeRows(session).type_into(self.NAME, "wgex-lab-m07")
        self.assertEqual((session.retries, session.keys), (1, ["command a", "wgex-lab-m07"]))

    def test_focus_from_the_click_needs_no_retry(self):
        session = FakeSession(self.ON)
        FakeRows(session).type_into(self.NAME, "wgex-lab-m07", replace=False)
        self.assertEqual((session.retries, session.keys), (0, ["wgex-lab-m07"]))

    def test_the_create_row_reports_failed_focus_as_a_driver_fault(self):
        session = FakeSession(self.OTHER)
        rows = FakeRows(session)
        # The key pair check is not under test: two digests, so that the row reaches the Name field with no unmet check.
        with mock.patch.object(M, "public_key_digest", side_effect=["first", "second"]), self.assertRaises(ValueError) as caught:
            M.RUNS["M07-CREATE-EMPTY"](rows)
        self.assertEqual([key for key in session.keys if not key.startswith("press ")], [])
        self.assertNotIn("press wgex.editor.save", session.keys)
        self.assertTrue(all(item["met"] for item in rows.checks))
        record = M.verdict("M07-CREATE-EMPTY", 1, rows.checks, caught.exception, {}, {}, {})
        self.assertEqual((record["result"], record["rowCompleted"]), ("driverFault", False))
        self.assertIn(self.NAME, record["firstCause"])


class ExportRestoreTests(unittest.TestCase):
    """Issue 13: the readings of M07-EXPORT-RESTORE that decide the row, on recorded guest and peer text."""

    def test_the_archive_must_hold_one_configuration_with_a_key_per_tunnel(self):
        good = M.archive_fields("archive entries=3 confs=3 keys=3")
        self.assertEqual([c["met"] for c in M.archive_checks(good, 3)], [True, True])
        short = M.archive_fields("archive entries=3 confs=2 keys=2")
        self.assertEqual([c["met"] for c in M.archive_checks(short, 3)], [False, False])
        keyless = M.archive_fields("archive entries=3 confs=3 keys=0")
        self.assertEqual([c["met"] for c in M.archive_checks(keyless, 3)], [True, False])

    def test_an_unreadable_archive_reading_fails_every_check(self):
        for text in ("", "export-restore: no such archive", "archive entries=x confs=3 keys=3"):
            self.assertEqual(M.archive_fields(text), {}, text)
            self.assertEqual([c["met"] for c in M.archive_checks(M.archive_fields(text), 3)], [False, False])

    def test_missing_names_are_reported_by_file_stem(self):
        self.assertEqual(M.lab_names_in(["wgex-lab-default.conf", "wgex-lab-a.conf"], ["wgex-lab-default", "wgex-lab-b"]), ["wgex-lab-b"])

    def test_only_a_newer_recent_peer_handshake_counts(self):
        text = "AAAA\t1700000100\nBBBB\t0\n1700000130\n"
        self.assertEqual(M.handshake_sample(text), (1700000100, 1700000130))
        self.assertTrue(M.fresh_handshake(1700000000, 1700000100, 1700000130)[0])
        self.assertTrue(M.fresh_handshake(0, 1700000100, 1700000130)[0], "the peer had none before")
        self.assertFalse(M.fresh_handshake(1700000100, 1700000100, 1700000130)[0], "the old handshake of the tunnel before the export")
        self.assertFalse(M.fresh_handshake(1700000101, 1700000100, 1700000130)[0], "older than the first reading")
        self.assertFalse(M.fresh_handshake(0, 1700000100, 1700000400)[0], "too old")
        self.assertFalse(M.fresh_handshake(0, 1700000100, 1700000099)[0], "in the future of the peer's own clock")
        self.assertFalse(M.fresh_handshake(0, 0, 1700000400)[0], "none at all")

    def test_a_peer_without_a_handshake_is_not_an_unreadable_one(self):
        self.assertEqual(M.handshake_sample("AAAA\t0\n1700000130\n"), (0, 1700000130))
        for text in (None, "", "error: wg0 missing", "1700000130\n", "AAAA\t1700000100\n", "AAAA\t17000\nBBBB\t0",
                     "AAAA\t\n1700000130\n", "AAAA\tnever\n1700000130\n", "\t0\n1700000130\n", "AAAA 0\n1700000130\n",
                     "AAAA\t1700000100\nBBBB\n1700000130\n", "AAAA\t0\nsh: date: not found\n"):
            with self.subTest(text=text):
                self.assertEqual(M.handshake_sample(text), (None, None))

    def handshake_check(self, first, second):
        """The verdict on two peer reads, taken as the row takes them. A read is (exit code of wg, its output, the peer clock)."""
        reads = [first, second]

        def peer(*argv, check=True):
            self.assertEqual((argv[:2], check), (("sh", "-c"), False))
            code, output, now = reads.pop(0)
            with tempfile.TemporaryDirectory() as folder:
                # The command's own shell line runs: only sudo (with wg behind it) and date are replaced.
                for name, body in (("sudo", f"printf '%s' \"$WG_OUTPUT\"; exit {code}"), ("date", f"echo {now}")):
                    (Path(folder) / name).write_text("#!/bin/sh\n" + body + "\n")
                    (Path(folder) / name).chmod(0o755)
                return subprocess.run(["/bin/sh", *argv[1:]], env=dict(PATH=folder, WG_OUTPUT=output), stdout=subprocess.PIPE).stdout

        rows = M.Rows(SimpleNamespace(peer=peer), None, None, 1)
        before, _ = rows.peer_handshake()
        return M.fresh_handshake(before, *rows.peer_handshake())

    def test_an_unreadable_first_read_never_makes_an_old_handshake_new(self):
        same = (0, "AAAA\t100\n", 130)
        for first in ((1, "", 90), (0, "", 90), (1, "AAAA\t0\n", 90), (0, "AAAA\t\n", 90)):
            with self.subTest(first=first):
                met, summary = self.handshake_check(first, same)
                self.assertFalse(met)
                self.assertIn("before the restored tunnel started was not readable", summary)
        self.assertEqual(self.handshake_check((0, "AAAA\t0\n", 90), (1, "AAAA\t100\n", 130))[0], False)
        self.assertEqual(self.handshake_check((0, "AAAA\t0\n", 90), same)[0], True)
        self.assertEqual(self.handshake_check(same, same)[0], False)

    def test_the_log_scan_passes_only_when_it_read_lines_and_found_no_key(self):
        self.assertTrue(M.no_key_logged("log-secret-hits 0 lines 42\n"))
        for text in ("log-secret-hits 1 lines 42", "log-secret-hits 0 lines 0", "log-secret-hits 0", ""):
            self.assertFalse(M.no_key_logged(text), text)

    def test_the_row_is_catalogued_and_its_guest_helpers_are_staged(self):
        self.assertIn("M07-EXPORT-RESTORE", M.ROWS)
        self.assertIs(M.RUNS["M07-EXPORT-RESTORE"], M.Rows.export_restore)
        staged = {name for _, name in M.GUEST_HELPERS}
        self.assertTrue({"menu-item.applescript", "export-restore.sh"} <= staged)
        for folder, name in M.GUEST_HELPERS:
            self.assertTrue((ROOT / "Tools/lab" / folder / name).is_file(), name)


class RestartSession:
    """A guest for M07-EXPORT-RESTORE in which every step works; the app-state readings are scripted (the last one repeats)
    and the steps from the quit on are recorded. As in AppKit, a quit with the import sheet open is refused: the request
    fails and the app keeps running."""
    stage = "/stage"

    def __init__(self, *states):
        self.states, self.steps, self.handshake, self.sheet = list(states), [], 1700000000, False

    def lab(self, *args, **kw):
        if args[-1] == 'tell application "WGEX" to quit':
            self.steps.append("quit")
            if self.sheet:
                self.states = ["running"]
            if self.states == ["running"] and kw.get("check", True):
                raise RuntimeError("command failed: User canceled. (-128)")
        return b"menu-item=clicked" if M.EXPORT_COMMAND in args else b""

    def uninstall_fields(self, action):
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        return {} if state is None else dict(app=state)

    def ssh(self, command, **kw):
        if "restart-service" in command:
            self.steps.append("restart")
        if " up " in command:
            self.steps.append("connect")
            self.handshake += 100
        for part, answer in (("test -s", "yes"), ("archive-check", "archive entries=3 confs=3 keys=3"),
                             ("archive-names", "\n".join(f"{name}.conf" for name in RestartRows.NAMES)),
                             ("log-scan", "log-secret-hits 0 lines 42")):
            if part in command:
                return answer.encode()
        return b""

    def peer(self, *args, **kw):
        assert args == ("sh", "-c", M.HANDSHAKE_READ), args
        return f"AAAA\t{self.handshake}\n{self.handshake + 5}\n".encode()

    def guest_action(self, *args, **kw):
        return b""

    def keystroke(self, text, command=False):
        pass


class RestartRows(M.Rows):
    """The real row over RestartSession; the window and the store list the row's three tunnels until the page removes them."""
    closes = True
    NAMES = [M.LAB_TUNNEL, M.tunnel_name("exp-a", 1), M.tunnel_name("exp-b", 1)]

    def __init__(self, session):
        super().__init__(session, SimpleNamespace(GUEST_USER="admin", CLI="wgex"), None, 1)
        self.stored, self.selected = list(self.NAMES), None

    def activation_precondition(self):
        return M.LAB_TUNNEL

    def ensure_tunnel(self, base, start):
        return self.name(base), self.name(base)

    def open_app(self):
        self.session.steps.append("open")

    def tunnels(self, dump=None):
        return list(self.stored)

    def profile_id(self, name):
        return name if name in self.stored else None

    def select_tunnel(self, uuid, name):
        self.selected = uuid

    def press(self, identifier):
        if identifier == "wgex.main.confirmDelete":
            self.stored.remove(self.selected)
        elif identifier == "wgex.importReview.addAll":
            self.stored, self.session.sheet = list(self.NAMES), True
        elif identifier == M.SHEET.KEEP_FILE and self.closes:
            self.session.sheet = False

    def await_id(self, identifier, seconds=0, prefix=False):
        return None if identifier == M.SHEET.KEEP_FILE and not self.session.sheet else identifier

    def shown(self, identifier):
        return self.await_id(identifier) is not None

    def service_running(self):
        return True

    def protection(self):
        return "protected"


class RestartTests(unittest.TestCase):
    """Issue 851: the row restarts the service and opens the app again only after it saw the app exit."""

    def run_row(self, *states):
        """(session, verdict record) of the whole row when app-state answers states."""
        session, clock, error = RestartSession(*states), [0.0], None
        rows = RestartRows(session)
        time = SimpleNamespace(monotonic=lambda: clock[0], sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds))
        with mock.patch.object(M, "time", time):
            try:
                M.RUNS["M07-EXPORT-RESTORE"](rows)
            except (M.ProductFailure, RuntimeError) as caught:
                error = caught
        record = M.verdict("M07-EXPORT-RESTORE", 1, rows.checks, error, {}, {}, {})
        with tempfile.TemporaryDirectory() as directory:
            M.write(Path(directory), record, rows.gaps)
        return session, record

    def quit_check(self, record):
        return [item["met"] for item in record["checks"] if item["name"] == "appQuit"]

    def test_an_observed_exit_reaches_the_restored_connection_checks(self):
        for states in (["running", "exited"], ["running", "running", "unknown", None, "exited"]):
            with self.subTest(states=states):
                session, record = self.run_row(*states)
                self.assertEqual(session.steps, ["open", "quit", "restart", "open", "connect"])
                self.assertEqual((record["result"], record["firstCause"], record["liveAcceptance"]), ("passed", None, True))
                self.assertEqual(self.quit_check(record), [True])
                self.assertLessEqual({"restoredConnects", "peerHandshake", "keysNotInLogs"}, {item["name"] for item in record["checks"]})

    def test_an_app_that_keeps_running_is_a_failed_quit_and_stops_the_row(self):
        for states in (["running"], ["running", "unknown", "running"]):
            with self.subTest(states=states):
                session, record = self.run_row(*states)
                self.assertEqual(session.steps, ["open", "quit"])
                self.assertEqual((record["result"], record["liveAcceptance"]), ("failed", False))
                self.assertIn("still ran", record["firstCause"])
                self.assertEqual(self.quit_check(record), [False])

    def test_an_unreadable_app_state_is_a_driver_fault_and_stops_the_row(self):
        for states, steps in ((["unknown"], ["open"]), ([None], ["open"]), (["running", "unknown"], ["open", "quit"]),
                              (["running", "running", None], ["open", "quit"])):
            with self.subTest(states=states):
                session, record = self.run_row(*states)
                self.assertEqual(session.steps, steps)
                self.assertEqual((record["result"], record["rowCompleted"], record["liveAcceptance"]), ("driverFault", False, False))
                self.assertIn("could not be read", record["firstCause"])
                self.assertEqual(self.quit_check(record), [], "no verdict on the app itself")

    def test_an_app_that_was_gone_before_the_quit_is_not_a_clean_exit(self):
        session, record = self.run_row("exited")
        self.assertEqual(session.steps, ["open"])
        self.assertEqual((record["result"], self.quit_check(record)), ("failed", [False]))

    def test_an_import_sheet_that_stays_open_stops_the_row_before_the_quit(self):
        with mock.patch.object(RestartRows, "closes", False):
            session, record = self.run_row("running", "exited")
        self.assertEqual(session.steps, ["open"])
        self.assertEqual((record["result"], record["liveAcceptance"]), ("driverFault", False))
        self.assertIn("stayed open", record["firstCause"])


if __name__ == "__main__":
    unittest.main()
