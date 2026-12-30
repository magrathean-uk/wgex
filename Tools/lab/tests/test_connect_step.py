# SPDX-License-Identifier: MIT
"""The connect step: the main action button is found by identifier and pressed only while the daemon is idle, and a row with
killSwitch turns the imported tunnel's kill switch on before any start. Recorded replies only, never a VM."""
import json
from pathlib import Path
import unittest

import test_live_replay as replay
import test_run8_rows as run8

ROOT, LIVE, ROWS, V = replay.ROOT, replay.LIVE, replay.ROWS, replay.V
# The recorded runner's centres of Import, Import and Connect and the main action button.
IMPORT, IMPORT_AND_CONNECT, ACTION = (30, 20), (35, 20), (40, 20)


def commands(runner):
    return [" ".join(argv) for argv in runner.commands]


def indexes(lines, point):
    return [index for index, line in enumerate(lines) if replay.actuates(line, *point)]


def switches(lines):
    return [index for index, line in enumerate(lines) if f"{LIVE.CLI} killswitch " in line]


def ledger(result):
    return json.loads((Path(result["buildRoot"]) / "steps.json").read_text())


class PhaseRunner(replay.RecordedRunner):
    """Status replies with these phases in order, the last one repeating; None is a reply that cannot be read."""

    def __init__(self, *phases, code=0):
        super().__init__()
        self.phases, self.code = list(phases), code
        self.selected = (110, 110)

    def run(self, argv, data=None, timeout=100, env=None):
        result = super().run(argv, data, timeout, env)
        if argv[-1].endswith(" status --json"):
            phase = self.phases.pop(0) if len(self.phases) > 1 else self.phases[0]
            result.stdout = b"not json" if phase is None else V.canonical(dict(phase=phase, protection="unprotected"))
            result.returncode = self.code
        return result


def connect(runner):
    live = LIVE.Session("fixture", {}, runner=runner)
    live.select_profile = lambda profile: None
    live.connect("full4")
    return live


class MainActionTests(unittest.TestCase):
    def test_the_button_is_found_by_identifier_with_its_name_missing(self):
        runner = PhaseRunner("idle")
        dump = runner.run(["just", "lab", "gui", "dump", "WGEX", "1"]).stdout.decode()
        self.assertIn("AXButton | name=missing value | value=missing value | desc=Activate | id=wgex.main.action |", dump)
        live = connect(runner)
        self.assertEqual(len(indexes(commands(runner), ACTION)), 1)
        self.assertIn(dict(phaseBeforeMainAction="idle"), live.ledger)

    def test_a_running_tunnel_is_never_pressed(self):
        for phase in ("active", "reasserting", "failed"):
            with self.subTest(phase=phase):
                runner = PhaseRunner(phase)
                live = LIVE.Session("fixture", {}, runner=runner)
                live.select_profile = lambda profile: None
                with self.assertRaises(LIVE.RowFailure) as raised:
                    live.connect("full4")
                self.assertEqual(raised.exception.reason, "tunnelNotInactive")
                self.assertIn(f"phase is {phase},", str(raised.exception))
                self.assertEqual(indexes(commands(runner), ACTION), [])
                self.assertIn(dict(phaseBeforeMainAction=phase), live.ledger)

    def test_an_unreadable_status_is_not_idle(self):
        for runner in (PhaseRunner(None), PhaseRunner("idle", code=1)):
            with self.assertRaisesRegex(LIVE.RowFailure, "tunnelNotInactive: the daemon phase is unreadable"):
                connect(runner)
            self.assertEqual(indexes(commands(runner), ACTION), [])

    def test_a_stop_that_is_still_finishing_is_waited_for(self):
        runner = PhaseRunner("stopping", None, "idle")
        connect(runner)
        self.assertEqual(len(indexes(commands(runner), ACTION)), 1)


class KillSwitchTests(unittest.TestCase):
    def run_recorded(self, name, runner=None, accepted=True):
        return replay.LiveReplayTests().run_recorded(name, runner, accepted=accepted)

    def test_the_switch_is_on_before_the_first_connect(self):
        runner, result = self.run_recorded("M5.1-01")
        lines = commands(runner)
        self.assertEqual(indexes(lines, IMPORT_AND_CONNECT), [])
        self.assertLess(indexes(lines, IMPORT)[0], switches(lines)[0])
        self.assertLess(switches(lines)[0], indexes(lines, ACTION)[0])
        self.assertTrue(runner.switch_at_start)
        entries = ledger(result)
        identity = runner.profile_named("wgex-lab-full4")
        self.assertIn(dict(killSwitchRequested=identity, exitCode=0, reply="killSwitchOn"), entries)
        self.assertIn(dict(killSwitchReadBack=identity, matches=1, killSwitch=True), entries)
        self.assertFalse(any("stdout" in entry for entry in entries if str(entry.get("argv")).find(" list --json") >= 0))

    def test_the_wrong_key_import_turns_the_switch_on_before_its_start(self):
        runner, _ = self.run_recorded("M5.1-09")
        lines = commands(runner)
        wrong = next(index for index, line in enumerate(lines) if "lab profile wrong-key" in line)
        switch = next(index for index in switches(lines) if index > wrong)
        self.assertIn("killswitch 00000000-0000-4000-8000-000000000003 on --json", lines[switch])
        self.assertLess(switch, next(index for index in indexes(lines, ACTION) if index > wrong))
        self.assertEqual(indexes(lines, IMPORT_AND_CONNECT), [])

    def test_each_en0_loss_variant_turns_the_switch_on(self):
        runner, _ = run8.run_row("EN0-LOSS")
        lines = commands(runner)
        self.assertEqual(len(switches(lines)), len(ROWS["EN0-LOSS"]["profiles"]))
        self.assertEqual(indexes(lines, IMPORT_AND_CONNECT), [])

    def test_a_switch_that_was_already_on_is_accepted(self):
        runner = replay.RecordedRunner()
        identity = runner.profile_named("wgex-lab-full4")
        runner.saved_switches[identity] = True
        live = LIVE.Session("fixture", {}, runner=runner)
        live.profile_ids["full4"] = identity
        live.turn_kill_switch_on("full4")
        self.assertIn(dict(killSwitchRequested=identity, exitCode=0, reply="unchanged"), live.ledger)

    def test_a_switch_that_is_not_applied_stops_the_row_before_any_connect(self):
        cases = [("kill_switch_refusal", "appNotRunning", "answered appNotRunning (exit 1)"),
                 ("kill_switch_silent", True, "answered noAnswer"),
                 ("kill_switch_unsaved", True, "readBackOff")]
        for seam, value, word in cases:
            with self.subTest(seam=seam):
                runner = replay.RecordedRunner()
                setattr(runner, seam, value)
                runner, result = self.run_recorded("M5.1-04", runner, accepted=False)
                self.assertFalse(result["prepareCompleted"])
                gap = next(gap for gap in result["gaps"] if gap.startswith("killSwitchNotApplied"))
                self.assertIn(word, gap)
                lines = commands(runner)
                self.assertEqual(indexes(lines, ACTION) + indexes(lines, IMPORT_AND_CONNECT), [])

    def test_split_tunnel_rows_send_no_killswitch_command(self):
        for name in ("IPERF3", "DNS-TUNNEL"):
            with self.subTest(row=name):
                runner, _ = self.run_recorded(name)
                lines = commands(runner)
                self.assertEqual(switches(lines), [])
                # A row without the flag keeps Import and Connect.
                self.assertEqual(len(indexes(lines, IMPORT_AND_CONNECT)), 1)


class RowsRuleTests(unittest.TestCase):
    def test_rows_that_expect_blocking_on_a_full_tunnel_turn_the_kill_switch_on(self):
        """Off, a tunnel that does not carry traffic is reported unprotected and the local network stays reachable. So every
        row of this driver on a full tunnel that is not the lockdown profile needs it on, unless its state is unprotected,
        and so does EN0-LOSS, which must never read unprotected. No other row has it: a split tunnel's rows expect receipts
        on the underlay, and Lockdown blocks by itself."""
        for name, row in ROWS.items():
            with self.subTest(row=name):
                needed = name == "EN0-LOSS" or (
                    "driver" not in row and row["state"] != "unprotected" and row["profile"] != "lockdown"
                    and not V.split_tunnel(V.tunnel_scope(row["profile"])["allowedIPs"]))
                self.assertIs(row.get("killSwitch"), True if needed else None)


if __name__ == "__main__":
    unittest.main()
