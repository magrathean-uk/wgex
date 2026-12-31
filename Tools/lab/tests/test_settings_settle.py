# SPDX-License-Identifier: MIT
"""M1-10m: recognising an app page, the guest-load settle before GUI steps, and press-only's lookup miss told apart from a
swallowed AXPress error. fixtures/ax/run8d-settings-general.txt is rebuilt from a guest run report (window "General"); the
sidebar pages of the current app are in test_sidebar_pages.py. Never a VM."""
import json
from pathlib import Path
import re
import subprocess
import unittest

import test_gui_element as element
import test_live_replay as replay
import test_run8_rows as run8

LIVE, ROOT, AX, GUEST = element.LIVE, element.ROOT, element.AX, element.GUEST
H = LIVE.HARNESS
GENERAL = (AX / "run8d-settings-general.txt").read_text()
MAIN = (AX / "run8d-main-complete.txt").read_text()
NO_WINDOW = "ax-dump=failed exit=1\n"


class PerWindowRunner(element.DumpRunner):
    """Serves AX dumps per window index (the last of each list repeats; a missing index is gui.sh's failure line) and
    press replies in order (the last repeats)."""

    def __init__(self, windows, presses=(b"path=element\n",)):
        super().__init__([NO_WINDOW])
        self.windows, self.presses = {key: list(value) for key, value in windows.items()}, list(presses)

    def run(self, argv, data=None, timeout=100, env=None):
        args = argv[2:] if argv[:1] == ["just"] else []
        if args[:2] == ["gui", "dump"]:
            self.commands.append(list(argv))
            self.clock += 0.01
            queue = self.windows.get(args[3], [NO_WINDOW])
            return self.reply(argv, (queue.pop(0) if len(queue) > 1 else queue[0]).encode())
        if args[:2] == ["gui", "press"]:
            self.commands.append(list(argv))
            self.clock += 0.01
            output = self.presses.pop(0) if len(self.presses) > 1 else self.presses[0]
            return self.reply(argv, output, code=0 if output.startswith(b"path=") else 1)
        return super().run(argv, data, timeout, env)


def session(windows, **kw):
    runner = PerWindowRunner(windows, **kw)
    return runner, LIVE.Session("fixture", {}, runner=runner)


def gui(runner, verb):
    return element.gui(runner, verb)


def loadavg(load1):
    return f"{{ {load1:.2f} 3.00 4.00 }}\n".encode()


def steps(result):
    return json.loads((Path(result["buildRoot"]) / "steps.json").read_text())


class SettingsDetectionTests(unittest.TestCase):
    def test_the_run8d_general_tab_has_no_surface_and_no_tab_identifiers(self):
        self.assertFalse(LIVE.dump_carries(GENERAL, LIVE.SETTINGS_SURFACE))
        self.assertNotIn("wgex.settings.tab.", GENERAL)
        self.assertEqual(LIVE.window_title(GENERAL), "General")
        self.assertEqual(LIVE.window_frame(GENERAL), (62, 30, 900, 738))

    def test_settings_evidence_is_the_surface_or_a_current_page_title(self):
        self.assertEqual(LIVE.settings_evidence(GENERAL), "title:General")
        surface = GENERAL.replace("desc=group | id= | pos=62,30", "desc=group | id=wgex.settings.surface | pos=62,30", 1)
        self.assertEqual(LIVE.settings_evidence(surface), "identifier:wgex.settings.surface", "a build exposing it is still found by it")
        for title in ("General", "Protection", "Background Service", "Log", "About"):
            self.assertEqual(LIVE.settings_evidence(f"AXWindow | name={title} | value= | desc= | id= |\n"), "title:" + title)
        for title in ("Service", "Network", "Transports", "Updates", "Diagnostics", "wgex-lab-default"):
            self.assertIsNone(LIVE.settings_evidence(f"AXWindow | name={title} | value= | desc= | id= |\n"), title)
        self.assertIsNone(LIVE.settings_evidence(MAIN), "a tunnel page is no settings page")
        self.assertIsNone(LIVE.settings_evidence(NO_WINDOW))

    def test_open_settings_finds_the_run8d_window_by_title(self):
        runner, live = session({"1": [MAIN], "2": [GENERAL]})
        self.assertEqual(live.open_settings(), "2")
        self.assertEqual(gui(runner, "dump"), [["dump", "WGEX", "1"], ["dump", "WGEX", "2"]], "found on the first pass")
        self.assertEqual(live.ledger[-1], dict(settingsWindow="2", settingsEvidence="title:General", windowTitle="General"))

    def test_open_settings_still_names_the_gap_when_no_window_shows_settings(self):
        runner, live = session({"1": [MAIN], "2": [NO_WINDOW]})
        with self.assertRaises(LIVE.RowFailure) as raised:
            live.open_settings()
        self.assertEqual(raised.exception.reason, "settingsUnavailable")
        self.assertIn("a page title", str(raised.exception))


class BootSecretsTests(unittest.TestCase):
    def test_boot_secrets_chooses_the_option_in_the_tunnel_page_sheet_and_opens_no_page(self):
        runner = run8.Run8Runner()
        runner.boot_secret_mode = True
        runner, result = run8.run_row("BOOT-SECRETS", runner)
        presses = gui(runner, "press")
        row = next(i for i, argv in enumerate(presses) if argv[3] == LIVE.STARTUP_ROW)
        self.assertEqual(presses[row + 1][3:6], ["-", "press-only", "AXRadioButton"])
        self.assertEqual(presses[row + 2][3], LIVE.SHEET_DONE)
        self.assertEqual(gui(runner, "click"), [])
        self.assertTrue(runner.boot_intent)
        self.assertFalse([entry for entry in steps(result) if "settingsEvidence" in entry])


class GuestSettleTests(unittest.TestCase):
    def test_threshold_and_bound_come_from_the_harness_file(self):
        self.assertEqual(H.threshold("GUEST_SETTLE_LOAD"), 2.0)
        self.assertEqual(H.BASES["HARNESS_GUEST_SETTLE"], 75)
        self.assertIn("GUEST_SETTLE", H.names())
        self.assertNotIn("GUEST_SETTLE_LOAD", H.names(), "a load threshold is never scaled")
        with self.assertRaises(ValueError):
            H.threshold("GUEST_SETTLE")
        self.assertIsNone(LIVE.guest_load1(b"Load Avg: 1.0\n"))
        self.assertEqual(LIVE.guest_load1(b"{ 19.38 25.10 30.02 }\n"), 19.38)

    def test_the_guest_load_action_is_read_only(self):
        source = (GUEST / "verdict-actions.sh").read_text()
        self.assertIn("  guest-load) /usr/sbin/sysctl -n vm.loadavg ;;\n", source)

    def test_prepare_waits_for_a_falling_load_before_the_first_gui_step(self):
        runner = replay.RecordedRunner()
        runner.guest_loads = [loadavg(52.0), loadavg(19.4), loadavg(6.3), loadavg(1.7), loadavg(0.9)]
        runner, result = replay.LiveReplayTests().run_recorded("M5.1-04", runner)
        commands = [" ".join(argv) for argv in runner.commands]
        loads = [i for i, c in enumerate(commands) if c.endswith("verdict-actions.sh guest-load")]
        self.assertEqual(len(loads), 4, "stops at the first reading below the threshold")
        staged = max(i for i, c in enumerate(commands) if "/verdict-actions.sh" in c and "cat >" in c)
        first_gui = next(i for i, c in enumerate(commands) if c.startswith("just lab gui"))
        self.assertLess(staged, loads[0])
        self.assertLess(loads[-1], first_gui)
        self.assertIn("open -a WGEX", next(c for c in commands if c.startswith("just lab gui run open")))
        self.assertEqual(len([c for c in commands if c.endswith("verdict-actions.sh guest-load")]), 4, "no settle after prepare")
        entry = next(item for item in steps(result) if "guestSettle" in item)
        self.assertEqual([reading["load1"] for reading in entry["readings"]], [52.0, 19.4, 6.3, 1.7])
        self.assertEqual((entry["guestSettle"], entry["settled"], entry["thresholdLoad1"], entry["boundSeconds"]),
                         ("restore", True, 2.0, H.seconds("GUEST_SETTLE")))
        self.assertEqual(entry["waitedSeconds"] >= 3 * LIVE.GUEST_SETTLE_POLL_SECONDS, True)
        self.assertNotIn("warning", entry)
        self.assertEqual(result["guestLoadAtGUIStart"], [dict(stage="restore", load1=1.7, settled=True, thresholdLoad1=2.0,
                                                              waitedSeconds=entry["waitedSeconds"], readings=4)])

    def test_a_load_that_never_falls_continues_with_a_ledger_warning_and_no_gap(self):
        for replies, final in (([loadavg(19.0)], 19.0), ([b""], None), ([loadavg(8.0), b"garbage\n"], 8.0)):
            with self.subTest(final=final):
                runner = replay.RecordedRunner()
                runner.guest_loads = replies
                runner, result = replay.LiveReplayTests().run_recorded("M5.1-04", runner)
                self.assertTrue(result["rowCompleted"])
                self.assertFalse([gap for gap in result["gaps"] if "load" in gap.lower()])
                entry = next(item for item in steps(result) if "guestSettle" in item)
                self.assertFalse(entry["settled"])
                self.assertIn("GUI steps start anyway", entry["warning"])
                self.assertIn("unreadable" if final is None else str(final), entry["warning"])
                bound = H.seconds("GUEST_SETTLE")
                self.assertEqual(len(entry["readings"]), bound // LIVE.GUEST_SETTLE_POLL_SECONDS, "one reading per poll within the bound")
                self.assertLessEqual(entry["waitedSeconds"], bound + 1)
                self.assertEqual(result["guestLoadAtGUIStart"][0]["load1"], final)
                self.assertFalse(result["guestLoadAtGUIStart"][0]["settled"])

    def test_a_reboot_settles_again_before_its_first_gui_step_and_never_inside_the_never_open_window(self):
        """M1-10o: REBOOT-LOCKDOWN no longer opens the app after its reboot (it never turns lockdown off), so like
        BOOT-SECRETS it has no GUI step there and no second settle; the reboot settle itself still runs before the next GUI
        step of a session whose reboot left it pending."""
        runner = run8.Run8Runner()
        runner, result = run8.run_row("REBOOT-LOCKDOWN", runner)
        commands = [" ".join(argv) for argv in runner.commands]
        boot = next(i for i, c in enumerate(commands) if c.endswith("verdict-actions.sh reboot"))
        loads = [i for i, c in enumerate(commands) if c.endswith("verdict-actions.sh guest-load")]
        self.assertEqual(len(loads), 1, "one settle after the restore; no GUI step after the reboot")
        self.assertLess(loads[0], boot)
        self.assertFalse(any(c.startswith("just lab gui") for c in commands[boot:]))
        self.assertEqual([item["stage"] for item in result["guestLoadAtGUIStart"]], ["restore"])
        live = LIVE.Session("fixture", {}, runner=run8.Run8Runner())
        live.gui_settle = "reboot"
        live.lab("gui", "activate", "WGEX")
        lines = [" ".join(argv) for argv in live.runner.commands]
        self.assertTrue(lines[0].endswith("verdict-actions.sh guest-load"), lines[:2])
        self.assertTrue(lines[-1].startswith("just lab gui activate"))
        self.assertEqual([item["stage"] for item in live.guest_loads], ["reboot"])

    def test_boot_secrets_has_no_gui_step_after_its_reboot_so_no_second_settle(self):
        runner = run8.Run8Runner()
        runner.boot_secret_mode = True
        runner, result = run8.run_row("BOOT-SECRETS", runner)
        self.assertEqual([item["stage"] for item in result["guestLoadAtGUIStart"]], ["restore"])


class PressOnlyOutcomeTests(unittest.TestCase):
    def test_the_helper_reports_parse_to_miss_and_error_with_its_number(self):
        self.assertEqual(LIVE.action_path(b"path=miss\n"), "miss")
        self.assertEqual(LIVE.action_path(b"path=error number=-25200\n"), "error")
        self.assertEqual(LIVE.press_error(b"path=error number=-25200\n"), -25200)
        self.assertIsNone(LIVE.press_error(b"path=miss\n"))
        self.assertEqual(LIVE.press_reply(b"path=error number=-1728\n"), "error")
        self.assertIsNone(LIVE.action_path(b"path=error number=x\n"))
        self.assertEqual(LIVE.press_outcome("miss"), "lookup miss")
        self.assertEqual(LIVE.press_outcome("error", -25200), "AXPress error -25200")

    def test_gui_sh_passes_only_the_fixed_reports(self):
        pattern = re.search(r'\|\| "\$line" =~ (\^path=\(element\|element-timeout.*?\$) \]\]', (ROOT / "Tools/lab/tart/gui.sh").read_text())[1]
        for line, ok in (("path=miss", True), ("path=error number=-25200", True), ("path=element", True), ("path=none", False),
                         ("path=error number=", False), ("path=error number=-1;id", False), ("path=error", False)):
            code = subprocess.run(["bash", "-c", f'[[ "$1" =~ {pattern} ]]', "fixture", line], check=False).returncode
            self.assertEqual(code == 0, ok, line)

    def test_press_only_records_a_miss_and_an_error_apart_and_names_both_in_the_gap(self):
        runner, live = session({"1": [element.OFFSCREEN]}, presses=[b"path=miss\n", b"path=error number=-25200\n", b"path=miss\n"])
        runner.scroll = b"scroll=none\n"
        with self.assertRaises(LIVE.RowFailure) as raised:
            live.click_id(element.LOCKDOWN)
        self.assertEqual(raised.exception.reason, "guiTargetOffscreen:" + element.LOCKDOWN)
        self.assertIn("3 failed press-only AXPress attempts (lookup miss; AXPress error -25200; lookup miss)", str(raised.exception))
        attempts = [entry for entry in live.ledger if "pressOnlyAttempt" in entry]
        self.assertEqual([(entry["pressOnly"], entry.get("pressOnlyErrorNumber")) for entry in attempts],
                         [("miss", None), ("error", -25200), ("miss", None)])
        self.assertEqual(live.ledger[-1]["pressOnlyOutcomes"], ["lookup miss", "AXPress error -25200", "lookup miss"])

    def test_both_outcomes_are_retried(self):
        for first in (b"path=miss\n", b"path=error number=-25200\n"):
            with self.subTest(first=first):
                runner, live = session({"1": [element.OFFSCREEN]}, presses=[first, b"path=element\n"])
                runner.scroll = b"scroll=none\n"
                self.assertEqual(live.click_id(element.LOCKDOWN), "element")
                self.assertEqual(len(gui(runner, "press")), 2)

    def test_a_press_with_a_point_never_counts_a_miss_or_an_error_as_pressed(self):
        for reply in (b"path=miss\n", b"path=error number=-25200\n"):
            with self.subTest(reply=reply):
                runner, live = session({"1": [element.VISIBLE]}, presses=[reply])
                with self.assertRaises(LIVE.RowFailure) as raised:
                    live.click_id(element.LOCKDOWN)
                self.assertEqual(raised.exception.reason, "guiActionFailed:" + element.LOCKDOWN)

    def test_the_helper_returns_miss_without_an_element_and_error_with_the_number(self):
        helper = (GUEST / "ax-action.applescript").read_text()
        self.assertIn('if pointX is missing value then\n    if pressError is missing value then return "path=miss"\n'
                      '    return "path=error number=" & ((pressError as integer) as text)\n  end if', helper)
        self.assertIn('perform action actionName of found\n          return my pressResult("path=element", pressStamp)\n'
                      '        on error errorText number errorNumber\n          set pressError to errorNumber', helper)
        self.assertIn('if errorNumber is -1712 then return my pressResult("path=element-timeout", pressStamp)\n'
                      '          set pressError to errorNumber', helper)
        self.assertIn('if ident is "-" or (value of attribute "AXIdentifier" of e as text) is ident then', helper)
        self.assertNotIn('return "path=none"', helper)

    def test_gui_sh_refuses_identifier_dash_without_a_role_or_a_label(self):
        gui_sh = (ROOT / "Tools/lab/tart/gui.sh").read_text()
        self.assertIn("[[ \"$role\" != - ]] || lab_die 'identifier - needs an AX role'", gui_sh)
        self.assertIn("(($# == label_index)) || lab_die 'identifier - needs a label or a frame'", gui_sh)


if __name__ == "__main__":
    unittest.main()
