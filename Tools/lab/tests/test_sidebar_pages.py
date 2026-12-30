# SPDX-License-Identifier: MIT
"""The app's one main window: General, Protection, Background Service, Log and About are sidebar rows below the tunnels,
and the window shows one page or one tunnel. Every dump here is synthetic, written in the guest dump format after a
recording of a tunnel page (sidebar frames, roles and identifiers); no page was recorded. Never a VM."""
import unittest
from unittest.mock import patch

import test_gui_element as element
import test_run8_rows as run8

LIVE, ROOT = element.LIVE, element.ROOT
TUNNEL_ID = "4E956F08-4D99-4C8A-9A1A-5B0895864BC4"
TUNNEL = "wgex-lab-default"
# (identifier suffix, title, y of the title's frame, its width)
PAGES = [("general", "General", 177, 47), ("protection", "Protection", 209, 63), ("service", "Background Service", 241, 121),
         ("diagnostics", "Log", 273, 22), ("about", "About", 305, 36)]


def dump(title, window_height=678):
    """One synthetic window dump titled `title`; the sidebar is the same on every page."""
    lines = [f"AXWindow | name={title} | value= | desc= | id= | pos=0,30 size=1024x{window_height}",
             f"AXStaticText | name={TUNNEL} | value={TUNNEL} | desc=text | id=wgex.main.tunnel.{TUNNEL_ID} | pos=24,111 size=104x16 en=true"]
    lines += [f"AXStaticText | name={name} | value={name} | desc=text | id=wgex.settings.tab.{page} | pos=24,{y} size={width}x16 en=true"
              for page, name, y, width in PAGES]
    return "\n".join(lines) + "\nax-walk: elements=76 truncated=0 errors=0\n"


class SidebarRunner(element.DumpRunner):
    """A main window that starts on the tunnel: a click on a sidebar title or arrow keys change what it shows. Switches:
    clicks and keys (False: swallowed)."""

    def __init__(self, window_height=678, clicks=True, keys=True):
        super().__init__([""])
        self.window_height, self.clicks, self.keys, self.row = window_height, clicks, keys, 0
        self.titles = [TUNNEL] + [name for _, name, _, _ in PAGES]

    def run(self, argv, data=None, timeout=100, env=None):
        args = argv[2:] if argv[:1] == ["just"] else []
        if args[:2] == ["gui", "dump"]:
            self.dumps = [dump(self.titles[self.row], self.window_height)]
        elif args[:2] == ["gui", "click"] and self.clicks:
            self.row = 1 + next(i for i, (_, _, y, _) in enumerate(PAGES) if y + 8 == int(args[3]))
        elif args[:2] == ["gui", "keys"] and self.keys:
            step = int(args[6]) * (-1 if args[5] == "up" else 1)
            self.row = max(0, min(len(self.titles) - 1, self.row + step))
        return super().run(argv, data, timeout, env)


def session(**kw):
    runner = SidebarRunner(**kw)
    return runner, LIVE.Session("fixture", {}, runner=runner)


def gui(runner, verb):
    return element.gui(runner, verb)


class SelectPageTests(unittest.TestCase):
    def test_each_callers_name_clicks_the_centre_of_its_sidebar_title(self):
        for caller, title, point in [("General", "General", ["47", "185"]), ("Protection", "Protection", ["55", "217"]),
                                     ("Service", "Background Service", ["84", "249"])]:
            with self.subTest(caller):
                runner, live = session()
                live.select_settings_tab("1", caller)
                self.assertEqual(gui(runner, "click"), [["click", *point]])
                self.assertEqual(gui(runner, "press") + gui(runner, "keys"), [], "a sidebar row ignores AXPress")
                self.assertEqual(live.ledger[-1], dict(settingsTab=caller, settingsTabChoice=0, windowTitle=title))

    def test_a_swallowed_click_falls_back_to_the_arrow_keys(self):
        runner, live = session(clicks=False)
        live.select_settings_tab("1", "Service")
        self.assertEqual([argv[3:6] for argv in gui(runner, "keys")], [["wgex.main.profiles", "up", "6"], ["wgex.main.profiles", "down", "3"]])
        self.assertEqual(live.ledger[-1], dict(settingsTab="Service", settingsTabChoice=1, windowTitle="Background Service"))

    def test_a_title_outside_the_window_is_never_clicked(self):
        runner, live = session(window_height=150)
        live.select_settings_tab("1", "Protection")
        self.assertEqual(gui(runner, "click"), [])
        self.assertEqual(live.ledger[-1]["settingsTabChoice"], 1)

    def test_a_page_that_never_shows_is_the_named_gap_with_the_observed_title(self):
        runner, live = session(clicks=False, keys=False)
        probes = []
        with self.assertRaises(LIVE.RowFailure) as raised:
            live.select_settings_tab("1", "Service", lambda: probes.append(1))
        self.assertEqual(raised.exception.reason, "settingsTabNotSelected:Service")
        self.assertIn(f"titled '{TUNNEL}', not 'Background Service'", str(raised.exception))
        self.assertGreaterEqual(len(probes), 6, "before and after each choice and its re-dump")

    def test_a_page_the_app_no_longer_has_is_the_named_gap_with_nothing_touched(self):
        runner, live = session()
        with self.assertRaises(LIVE.RowFailure) as raised:
            live.select_settings_tab("1", "Network")
        self.assertEqual(raised.exception.reason, "settingsTabNotSelected:Network")
        self.assertEqual(runner.commands, [])


class MainWindowStaysOpenTests(unittest.TestCase):
    def test_no_row_closes_the_window_after_a_page_visit(self):
        for row in ("M5.3-10", "REBOOT-LOCKDOWN"):
            with self.subTest(row):
                runner, _ = run8.run_row(row)
                self.assertFalse([line for line in run8.commands(runner) if 'keystroke "w"' in line])

    def test_the_sign_in_window_scenarios_start_on_the_tunnel_page(self):
        runner, result = run8.run_row("M5.3-10")
        lines = run8.commands(runner)
        duration = next(i for i, line in enumerate(lines) if 'keystroke "1 minute"' in line)
        opened = next(i for i, line in enumerate(lines) if i > duration and run8.replay.actuates(line, 320, 310))
        self.assertTrue(any(" gui keys WGEX 1 wgex.main.profiles " in line for line in lines[duration:opened]), "the tunnel again")
        self.assertEqual(result["gaps"], [])

    def test_lockdown_is_pressed_on_the_protection_page(self):
        runner, _ = run8.run_row("REBOOT-LOCKDOWN")
        lines = run8.commands(runner)
        press = next(i for i, line in enumerate(lines) if run8.replay.actuates(line, 310, 310))
        page = next(i for i, line in enumerate(lines) if run8.replay.actuates(line, 360, 310))
        self.assertLess(page, press)


class CurrentControlTests(unittest.TestCase):
    def test_register_is_the_service_pages_register_again_button(self):
        self.assertEqual((LIVE.REGISTER_SERVICE, LIVE.REGISTER_SERVICE_SETUP),
                         ("wgex.settings.reRegisterBackgroundService", "wgex.onboarding.registerBackgroundService"))
        source = (ROOT / "Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacBackgroundServicePage.swift").read_text()
        self.assertIn('.wgexControl(.settings, "reRegisterBackgroundService"', source)

    def test_the_fresh_install_presses_register_again(self):
        runner, live = session()
        pressed = []

        def stop(identifier, seconds, window="1"):
            return False

        with patch.multiple(live, open_settings=lambda: "1", select_settings_tab=lambda *a: None, await_offer=stop,
                            click=lambda label, identifier=None, window="1", timeout=None: pressed.append(identifier),
                            uninstall_fields=lambda *a: dict(launchdJob="present", daemonPid=7)), self.assertRaises(LIVE.RowFailure):
            live.uninstall_reinstall("default", TUNNEL_ID)
        self.assertEqual(pressed, ["wgex.settings.reRegisterBackgroundService"])

    def test_the_on_demand_toggle_is_pressed_inside_the_tunnel_pages_sheet(self):
        runner, live = session()
        order = []
        with patch.multiple(live, lab=lambda *a, **kw: b"", select_profile=lambda profile: order.append(("select", profile)),
                            click_id=lambda identifier, **kw: order.append(("click", identifier)),
                            toggle_until=lambda identifier, read, wanted: order.append(("toggle", identifier, wanted)) or (wanted, 1, False)):
            self.assertEqual(live.set_on_demand("default", TUNNEL_ID, True), (True, 1, False))
        self.assertEqual(order, [("select", "default"), ("click", "wgex.main.detail.onDemand"),
                                 ("toggle", "wgex.main.onDemandToggle." + TUNNEL_ID, True), ("click", "wgex.main.sheetDone")])


if __name__ == "__main__":
    unittest.main()
