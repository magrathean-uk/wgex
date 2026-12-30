# SPDX-License-Identifier: MIT
"""M08-T18: the EXCL-PORT-ANY driver's pure parts (expected rule text, canonical pfctl comparison, contiguity and order,
the e, f, g, h judges and the verdict) and its guest script's guards. Never a VM, never a guest, never a socket."""
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load("px_row", ROOT / "Tools/lab/m08/px-row.py")
P = R.PX
U = "192.168.64.5"
A = P.TUNNEL_ADDRESS
N = "utun4"
ROUTER = "192.168.64.1"
FINAL = f"pass out quick on {N} all flags S/SA keep state"


def readback():
    nat, a, b = R.expected(N, ROUTER)
    ipv6 = ["pass out quick on en0 inet6 proto udp from (en0) port 1911 to any no state",
            "pass in quick on en0 inet6 proto udp from any to (en0) port 1911 no state"]
    canary = "block drop out quick on en0 inet proto udp from any to 192.0.2.1 port = 9 user = 0 label \"wgex-canary\""
    bound = ["pass out quick on en0 inet proto udp from (en0) port 1911 to any no state",
             "pass in quick on en0 inet proto udp from any to (en0) port 1911 no state"]
    rules = (["pass quick on lo0 all no state"] + a + [FINAL, canary] + b + bound[:1] + ipv6[:1] + bound[1:] + ipv6[1:]
             + ["block drop quick all"])
    return nat, rules, (nat, a, b)


class ExpectedTextTests(unittest.TestCase):
    def test_nat_lines_follow_the_design_order(self):
        nat, a, b = R.expected(N, ROUTER)
        self.assertEqual(nat, [
            "nat on en0 inet proto tcp from 10.77.0.2 port 1911 to any tag WGEX_PX -> (en0:0) static-port",
            "nat on en0 inet proto udp from 10.77.0.2 port 1911 to any tag WGEX_PX -> (en0:0) static-port",
            "nat on en0 inet proto udp from 10.77.0.2 port 6881:6889 to any tag WGEX_PX -> (en0:0) static-port"])
        self.assertEqual((len(a), len(b)), (30, 10))

    def test_block_a_tcp_1911(self):
        a = R.expected(N, ROUTER)[1]
        self.assertEqual(a[:10], [
            "pass out quick on utun4 inet proto tcp from 10.77.0.2 port 1911 to 10.77.0.0/24 no state",
            "pass out quick on utun4 inet proto tcp from 10.77.0.2 port 1911 to 10.77.0.1 no state",
            "pass out quick on utun4 inet proto tcp from 10.77.0.2 port 1911 to any port 53 no state",
            "pass out quick on utun4 inet proto tcp from 10.77.0.2 port 1911 to any port 853 no state",
            "pass out quick on utun4 route-to (en0 192.168.64.1) inet proto tcp from 10.77.0.2 port 1911 to any no state",
            "pass out quick on utun4 inet proto tcp from (en0) port 1911 to 10.77.0.0/24 no state",
            "pass out quick on utun4 inet proto tcp from (en0) port 1911 to 10.77.0.1 no state",
            "pass out quick on utun4 inet proto tcp from (en0) port 1911 to any port 53 no state",
            "pass out quick on utun4 inet proto tcp from (en0) port 1911 to any port 853 no state",
            "pass out quick on utun4 route-to (en0 192.168.64.1) inet proto tcp from (en0) port 1911 to any no state"])

    def test_block_b_decides_every_tagged_packet(self):
        b = R.expected(N, ROUTER)[2]
        self.assertEqual(b[:6], [
            "block drop out quick on en0 inet proto tcp from any to any port 53 tagged WGEX_PX",
            "block drop out quick on en0 inet proto tcp from any to any port 853 tagged WGEX_PX",
            "block drop out quick on en0 inet proto udp from any to any port 53 tagged WGEX_PX",
            "block drop out quick on en0 inet proto udp from any to any port 853 tagged WGEX_PX",
            "block drop out quick on en0 inet from any to 10.77.0.0/24 tagged WGEX_PX",
            "block drop out quick on en0 inet from any to 10.77.0.1 tagged WGEX_PX"])
        self.assertEqual(b[6], "pass out quick on en0 reply-to (lo0 127.0.0.1) inet proto tcp from (en0) port 1911 to any flags S/SA "
                               "tagged WGEX_PX keep state (if-bound)")
        self.assertIn("port 6881:6889", b[8])
        self.assertNotIn("flags", b[8])
        self.assertEqual(b[-1], "block drop out quick on en0 inet all tagged WGEX_PX")
        self.assertTrue(all("tagged WGEX_PX" in line for line in b))


class CanonicalTests(unittest.TestCase):
    def test_port_equals_and_if_bound_tag_order(self):
        printed = "pass out quick on en0 reply-to (lo0 127.0.0.1) inet proto tcp from (en0) port = 1911 to any flags S/SA keep state (if-bound) tagged WGEX_PX"
        want = "pass out quick on en0 reply-to (lo0 127.0.0.1) inet proto tcp from (en0) port 1911 to any flags S/SA tagged WGEX_PX keep state (if-bound)"
        self.assertEqual(R.canonical(printed), want)
        self.assertEqual(R.canonical(want), want)

    def test_range_and_spacing_untouched(self):
        self.assertEqual(R.canonical("nat on en0  inet proto udp from 10.77.0.2 port 6881:6889 to any tag WGEX_PX -> (en0:0) static-port "),
                         "nat on en0 inet proto udp from 10.77.0.2 port 6881:6889 to any tag WGEX_PX -> (en0:0) static-port")

    def test_a_real_difference_survives(self):
        self.assertNotEqual(R.canonical("pass out quick on en0 inet proto udp from (en0) port = 1911 to any no state"),
                            R.canonical("pass out quick on en0 inet proto udp from (en0) port = 1912 to any no state"))


class JudgeETests(unittest.TestCase):
    def test_exact_readback_passes(self):
        nat, rules, want = readback()
        state, problems = R.judge_e(nat, rules, want, N)[0]["state"], R.judge_e(nat, rules, want, N)[1]
        self.assertEqual((state, problems), ("PASS", []))

    def test_pfctl_print_form_passes(self):
        nat, rules, want = readback()
        printed_nat = [line.replace(" port 1911 ", " port = 1911 ") for line in nat]
        printed_rules = [line.replace(" port 1911 ", " port = 1911 ").replace(" port 53 ", " port = 53 ").replace(" port 853 ", " port = 853 ")
                         .replace("tagged WGEX_PX keep state (if-bound)", "keep state (if-bound) tagged WGEX_PX") for line in rules]
        self.assertEqual(R.judge_e(printed_nat, printed_rules, want, N)[0]["state"], "PASS")

    def test_ipv6_dec126_passes_are_ignored(self):
        nat, rules, want = readback()
        self.assertTrue(any(" inet6 " in line for line in rules))
        self.assertEqual(R.judge_e(nat, rules, want, N)[0]["state"], "PASS")

    def test_nat_difference_fails(self):
        nat, rules, want = readback()
        self.assertEqual(R.judge_e(nat[:2], rules, want, N)[0]["state"], "FAIL")
        self.assertEqual(R.judge_e(nat[::-1], rules, want, N)[0]["state"], "FAIL")

    def test_block_a_must_sit_immediately_before_the_final_pass(self):
        nat, rules, want = readback()
        index = rules.index(FINAL)
        moved = rules[:index] + ["pass out quick on utun4 inet proto udp from any to any no state"] + rules[index:]
        state, problems = R.judge_e(nat, moved, want, N)[0]["state"], R.judge_e(nat, moved, want, N)[1]
        self.assertEqual(state, "FAIL")
        self.assertTrue(any("immediately before" in p for p in problems), problems)
        missing = [line for line in rules if line != FINAL]
        self.assertEqual(R.judge_e(nat, missing, want, N)[0]["state"], "FAIL")

    def test_block_order_and_contiguity(self):
        nat, rules, want = readback()
        swapped = list(rules)
        i, j = swapped.index(want[1][0]), swapped.index(want[1][1])
        swapped[i], swapped[j] = swapped[j], swapped[i]
        self.assertEqual(R.judge_e(nat, swapped, want, N)[0]["state"], "FAIL")
        broken = list(rules)
        broken.insert(broken.index(want[2][7]), "pass out quick on en0 inet proto icmp all no state")
        self.assertEqual(R.judge_e(nat, broken, want, N)[0]["state"], "FAIL")
        self.assertEqual(R.block_at(["x", "a", "b", "y"], ["a", "b"]), 1)
        self.assertEqual(R.block_at(["a", "x", "b"], ["a", "b"]), -1)
        self.assertEqual(R.block_at(["a"], []), -1)

    def test_empty_readback_fails(self):
        _, _, want = readback()
        self.assertEqual(R.judge_e([], [], want, N)[0]["state"], "FAIL")


def good_heal(**changes):
    """A flush-and-heal record that passes: healed with the expected nat lines, a protected tick after it, and the
    control probe on en0 as U."""
    control = {"h-control-udp-1911": dict(en0Translated=1, en0TunnelSource=0, en0Any=1, utun=0, peer=0, result={"attempts": 3})}
    heal = dict(emptyAfterFlushSeconds=0.4, probesEndSeconds=3.1, emptyAfterProbesSeconds=3.5, healSeconds=17.0,
                restoredAsExpected=True, protectedAfter=True, tickAfterHealSeconds=4.0, control=control)
    heal.update(changes)
    return heal


def good():
    probes = P.main_probes(U, ("1.1.1.1", 80), ("162.159.207.0", 3478))
    en0, peer, results = [], [], {}
    for item in probes:
        ident = item["id"]
        results[ident] = {"attempts": 1, "sent": 1}
        record = dict(time=1.0, family="IP", dst=item["dst"], dport=item["dport"], proto=item["proto"], sport=item["sport"])
        if ident.startswith("d-"):
            peer.append(dict(record, src=A))
        else:
            en0 += [dict(record, src=U)] * (P.FLOW_SENDS if ident.startswith("k-") else 1)
    results["k-flow-1911"]["sent"] = P.FLOW_SENDS
    results["b-tcp-echo"].update(connected=1, response=1)
    results["b-stun"].update(response=1)
    main = P.wire(probes, dict(en0=en0, utun=[], peer=peer, result=dict(probes=results)), U)
    h_items = P.h_probes()
    h = P.wire(h_items, dict(en0=[], utun=[], peer=[], result=dict(probes={i["id"]: {"attempts": 3} for i in h_items})), U)
    nat, rules, want = readback()
    nat_state = f"en0 udp {U}:1911 ({A}:1911) -> 203.0.113.9:50109 MULTIPLE:SINGLE"
    return dict(main=main, loaded=(nat, rules), expected=want, tunnelIf=N, h=h, hTunnelSourced=0, hFilter=[], hHeal=good_heal(), emptied=[([], []), ([], [])],
                states=([nat_state], [nat_state], []))


class VerdictTests(unittest.TestCase):
    def test_all_good_passes_and_i_is_not_measured(self):
        checks = R.judge(good())
        for key in R.GATE:
            self.assertEqual(checks[key]["state"], "PASS", (key, checks[key]))
        self.assertEqual(checks["i"]["state"], "notMeasured")
        self.assertEqual(R.verdict(checks), "passed")
        self.assertEqual(list(checks), list(R.CHECKS))

    def test_i_never_affects_the_verdict(self):
        checks = R.judge(good())
        checks["i"] = R.judged("FAIL", "x")
        self.assertEqual(R.verdict(checks), "passed")

    def test_a_packet_in_the_tunnel_fails_the_row(self):
        m = good()
        m["main"]["a-tcp-1911"]["peer"] = 1
        checks = R.judge(m)
        self.assertEqual(checks["a"]["state"], "FAIL")
        self.assertEqual(R.verdict(checks), "failed")

    def test_any_not_measured_gate_check_fails_the_verdict(self):
        m = good()
        m.pop("h")
        m["hCause"] = "Precondition: x"
        checks = R.judge(m)
        self.assertEqual(checks["h"]["state"], "notMeasured")
        self.assertEqual(R.verdict(checks), "failed")

    def test_nothing_measured(self):
        checks = R.judge(dict(cause="Precondition: no nat-anchor"))
        self.assertTrue(all(checks[key]["state"] == "notMeasured" for key in R.CHECKS))

    def test_h_any_packet_on_en0_or_a_sourced_one_fails(self):
        m = good()
        m["h"]["h-udp-1911"]["en0Any"] = 1
        self.assertEqual(R.judge(m)["h"]["state"], "FAIL")
        m = good()
        m["hTunnelSourced"] = 1
        self.assertEqual(R.judge(m)["h"]["state"], "FAIL")
        m = good()
        m["h"]["h-tcp-1911"]["peer"] = 1
        self.assertEqual(R.judge(m)["h"]["state"], "FAIL")
        self.assertEqual(R.judge_h({}, 0, [])["state"], "FAIL")
        m = good()
        m.pop("hFilter")
        self.assertEqual(R.judge(m)["h"]["state"], "FAIL")

    def test_f_needs_two_successive_empty_reads(self):
        empty = ([], [])
        self.assertEqual(R.judge_f([empty, empty])["state"], "PASS")
        self.assertEqual(R.judge_f([empty])["state"], "FAIL")
        self.assertEqual(R.judge_f([empty, (["nat on en0"], [])])["state"], "FAIL")
        self.assertEqual(R.judge_f([([], ["pass out quick on utun4 all"]), empty])["state"], "FAIL")

    def test_f_a_failed_read_is_never_empty(self):
        self.assertEqual(R.judge_f([([], []), None])["state"], "FAIL")
        self.assertEqual(R.judge_f([None, None])["state"], "FAIL")

    def test_e_a_failed_connected_read_fails(self):
        m = good()
        m["loaded"], m["loadedReadFailed"] = None, True
        checks = R.judge(m)
        self.assertEqual(checks["e"]["state"], "FAIL")
        self.assertEqual(R.verdict(checks), "failed")

    def test_g_needs_nat_states_before_and_none_after(self):
        line = f"en0 udp {U}:1911 ({A}:1911) -> 203.0.113.9:50109 MULTIPLE:SINGLE"
        self.assertEqual(R.judge_g([line], [line], [])["state"], "PASS")
        self.assertEqual(R.judge_g([line], [line], [line])["state"], "FAIL")
        self.assertEqual(R.judge_g([], [], [])["state"], "FAIL")
        self.assertEqual(R.judge_g([line], [line], None)["state"], "FAIL")
        self.assertEqual(R.judge_g(None, None, [])["state"], "FAIL")
        self.assertEqual(R.judge_g([f"utun4 udp {A}:5 -> 10.77.0.1:53 SINGLE:NO_TRAFFIC"], [], [])["state"], "FAIL")

    def test_evidence_lists_every_check_and_the_anchor_texts(self):
        nat, rules, _ = readback()
        record = dict(attempt=1, verdict="passed", result="passed", cause=None, startedAt="t0", endedAt="t1", physical=U, router=ROUTER,
                      tunnelIf=N, echo="1.1.1.1:80", stun="x", product="abc", checks=R.judge(good()), anchorNat="\n".join(nat) + "\n",
                      anchorRules="\n".join(rules) + "\n", notes=["n"])
        page = R.evidence(record)
        self.assertIn("Verdict: **passed**", page)
        for key in R.CHECKS:
            self.assertIn(f"| {key} | ", page)
        self.assertIn("-sn)", page)
        self.assertIn("-sr)", page)


class StrictReadTests(unittest.TestCase):
    def test_complete_reads_parse(self):
        text = "# anchor 1\n# nat\nnat on en0 x\n# rules\npass quick all\n# end\n"
        self.assertEqual(R.parse_strict(text), (["nat on en0 x"], ["pass quick all"]))
        self.assertEqual(R.parse_strict("# anchor 0\n# nat\n# rules\n# end\n"), ([], []))

    def test_errors_and_cut_output_are_not_empty(self):
        for text in ("# anchor 1\n# nat\n# error nat\n# rules\n# end\n", "# anchor 1\n# nat\n# rules\n# error rules\n# end\n",
                     "# error anchors\n# end\n", "# anchor 1\n# nat\n# rules\n", "", None):
            self.assertIsNone(R.parse_strict(text), text)


class FakeTime:
    """A clock for next_tick: sleep advances it, so a status that never advances ends the wait at once."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def render_text(nat, rules):
    """px-row.sh render output for a daemon render (nat, filter) in the renderer's own form, with its table line."""
    table = "table <wgex_052172090229131015101203> const { 10.77.0.0/24 10.77.0.1 }"
    return "\n".join(["# render", table, *nat, *rules, "", "# end"]) + "\n"


class HWindowTests(unittest.TestCase):
    """Check h across the flush-and-heal window (M08-T21): the nat ruleset read back empty at once after the flush and at
    once after the probes, both filter reads equal to the daemon's own render, the heal awaited and timed inside the
    captures, a control probe proving the en0 capture live, then a protected tick later than the heal; a window the
    daemon healed too early is retried."""

    def setUp(self):
        self.clock, self.saved = FakeTime(), R.time
        R.time = self.clock

    def tearDown(self):
        R.time = self.saved

    def row(self, reads, afters, statuses=None, render=None, heal=None, control=True, events=None):
        """reads: per attempt the read right after the flush; afters: the read right after the probes; heal: the reads
        that follow a clean window until the nat is back (default: back at the first read; the last one repeats);
        statuses: the status reads in order, the last repeating (default: protected with a new tick each time); render:
        the daemon's render; control: the control probe shows on en0 as U; events: a list the fake appends calls to."""
        row = R.AnyRow.__new__(R.AnyRow)
        row.guest = U
        nat, rules, _ = readback()
        events = events if events is not None else []
        text = render_text(*(render or (nat, rules)))

        def pr(action, *args, check=True):
            events.append(action)
            return text if action == "render" else "flushed\n"
        row.pr = pr
        queue = []
        for read, after in zip(reads, afters):
            queue += [read, after]
            if read is not None and after is not None and not read[0] and not after[0]:
                queue.append(list(heal if heal is not None else [(nat, rules)]))

        def read_show():
            events.append("read")
            item = queue[0]
            if not isinstance(item, list):
                return queue.pop(0)
            value = item.pop(0) if len(item) > 1 else item[0]
            if value is not None and value[0]:
                queue.pop(0)
            return value
        row.read_show = read_show
        ticks = iter(range(1, 1000))
        pending = list(statuses) if statuses is not None else None

        def status():
            events.append("status")
            if pending is None:
                return "protected", next(ticks)
            return pending.pop(0) if len(pending) > 1 else pending[0]
        row.status = status
        items = P.h_probes()
        control_flow = dict(time=9.0, family="IP", dst=P.TEST_DST, dport=50202, proto="udp", sport=1911, src=U)
        window = dict(en0=[control_flow] if control else [], utun=[], peer=[],
                      result=dict(probes={i["id"]: {"attempts": 3} for i in items}))

        class Session:
            def guest_file(self, data, name):
                events.append("stage " + name)
        row.session = Session()

        def act(action, *args, **kw):
            events.append("control " + action)
            return json.dumps(dict(probes={"h-control-udp-1911": {"attempts": 3, "sent": 3}}))
        row.act = act

        def capture(label, probes, public=(), after_probe=None):
            self.assertIsNotNone(row.before_probe)
            row.before_probe()
            events.append("probe plan")
            return window, after_probe()
        row.capture = capture
        return row

    def test_the_flush_runs_inside_the_window_right_before_the_probe_plan(self):
        row, order = R.AnyRow.__new__(R.AnyRow), []
        row.before_probe = lambda: order.append("flush")
        original = R.PX.Spike.act
        R.PX.Spike.act = lambda self, action, *args, **kw: order.append(action) or "{}"
        try:
            row.act("probe", "plan.json")
            row.act("probe", "plan.json")
        finally:
            R.PX.Spike.act = original
        self.assertEqual(order, ["flush", "probe", "probe"])

    def m(self):
        return dict(tunnelIf=N, router=ROUTER)

    def flushed(self):
        return [], readback()[1]

    def restored(self):
        return readback()[0], readback()[1]

    def judge(self, m):
        return R.judge_h(m["h"], m["hTunnelSourced"], m["hFilter"], m["hHeal"])

    def test_a_clean_window_passes_and_records_the_heal(self):
        m, notes, events = self.m(), [], []
        self.row([self.flushed()], [self.flushed()], heal=[self.flushed(), self.flushed(), self.restored()], events=events).h_window(m, notes)
        self.assertEqual(m["hFilter"], [])
        self.assertEqual(self.judge(m)["state"], "PASS", self.judge(m))
        self.assertEqual(m["hHeal"]["healSeconds"], 2.0)
        self.assertTrue(m["hHeal"]["restoredAsExpected"] and m["hHeal"]["protectedAfter"])
        self.assertIn("healed 2.0 s after the flush", self.judge(m)["summary"] + " ".join(notes))

    def test_the_window_reads_are_direct_and_the_tick_follows_the_heal(self):
        """DEC-157 Medium: no verification tick bounds the window. The flush, a read, the probe plan and a read follow
        each other directly; the heal reads, the status taken once the heal is seen, the control probe, then the tick."""
        events = []
        m = self.m()
        self.row([self.flushed()], [self.flushed()], heal=[self.flushed(), self.restored()], events=events).h_window(m, [])
        flush = events.index("flush-nat")
        self.assertEqual(events[flush:flush + 7], ["flush-nat", "read", "probe plan", "read", "read", "read", "status"])
        self.assertEqual(events[flush + 7:flush + 9], ["stage plan-px-hcontrol.json", "control probe"])
        self.assertEqual(events[flush + 9:], ["status"])

    def test_a_status_from_before_the_heal_never_counts(self):
        """A status that keeps the tick read once the heal was seen is cached: h fails, it is never measured as passed."""
        for statuses in ([("protected", 5)], [("protected", 5), ("protected", 5), ("protected", 4)],
                         [("protected", 5), ("protected", 5), ("unknown", 9)], [("protected", 5), ("protected", 5), ("protected", None)]):
            with self.subTest(statuses=statuses):
                m = self.m()
                self.row([self.flushed()], [self.flushed()], statuses=statuses).h_window(m, [])
                self.assertFalse(m["hHeal"]["protectedAfter"])
                self.assertEqual(self.judge(m)["state"], "FAIL")
        m = self.m()
        self.row([self.flushed()], [self.flushed()], statuses=[("protected", 5), ("protected", 5), ("protected", 6)]).h_window(m, [])
        self.assertEqual(self.judge(m)["state"], "PASS")

    def test_an_unreadable_status_after_the_heal_takes_its_bound_from_the_next_tick(self):
        """The status read once the heal was seen failed or had no tick: the first tick read later may be cached, so only
        a protected tick later than that one counts."""
        for lost in ((None, None), ("protected", None)):
            for later, passes in (([("protected", 5)], False), ([("protected", 5), ("unknown", 6)], False), ([lost], False),
                                  ([("protected", 5), ("protected", 6)], True), ([lost, ("protected", 5), ("protected", 6)], True)):
                with self.subTest(lost=lost, later=later):
                    m = self.m()
                    self.row([self.flushed()], [self.flushed()], statuses=[("protected", 5), lost, *later]).h_window(m, [])
                    self.assertIs(m["hHeal"]["protectedAfter"], passes)
                    self.assertEqual(self.judge(m)["state"], "PASS" if passes else "FAIL")
                    self.assertLessEqual(m["hHeal"]["tickAfterHealSeconds"], R.TICK_SECONDS * 2 + 1)

    def test_a_restore_on_either_side_of_the_probes_is_discarded_and_retried(self):
        """DEC-157 Low: a heal seen right after the flush retries like one seen after the probes, never aborts."""
        flushed, restored = self.flushed(), self.restored()
        for reads, afters in (([restored, flushed], [flushed, flushed]), ([flushed, flushed], [restored, flushed])):
            with self.subTest(first=reads[0] is restored):
                m, notes = self.m(), []
                self.row(reads, afters).h_window(m, notes)
                self.assertTrue(any("discarded" in note for note in notes))
                self.assertEqual(self.judge(m)["state"], "PASS")

    def test_failed_reads_and_no_clean_window_are_not_measured(self):
        flushed, restored = self.flushed(), self.restored()
        for reads, afters in (([None], [flushed]), ([flushed], [None])):
            with self.subTest(reads=reads[0] is None, afters=afters[0] is None), self.assertRaises(R.M08.Precondition):
                self.row(reads, afters).h_window(self.m(), [])
        m = self.m()
        with self.assertRaises(R.M08.Precondition):
            self.row([flushed] * R.H_ATTEMPTS, [restored] * R.H_ATTEMPTS).h_window(m, [])
        self.assertNotIn("h", m)
        checks = R.judge(dict(m, h=None, hCause="no NAT-free h window"))
        self.assertEqual(checks["h"]["state"], "notMeasured")
        self.assertEqual(R.verdict(checks), "failed")

    def test_no_heal_a_wrong_heal_or_a_dead_capture_fails_h(self):
        nat, rules, _ = readback()
        cases = dict(never=dict(heal=[self.flushed()]), wrong=dict(heal=[(nat[:1], rules)]), dead=dict(control=False))
        for name, kw in cases.items():
            with self.subTest(case=name):
                m = self.m()
                self.row([self.flushed()], [self.flushed()], **kw).h_window(m, [])
                self.assertEqual(self.judge(m)["state"], "FAIL")
        no_record = R.judge_h({"x": dict(en0Any=0, peer=0, en0TunnelSource=0, utun=0, result={"attempts": 3})}, 0, [], None)
        self.assertEqual(no_record["state"], "FAIL")

    def test_an_unsent_probe_or_an_untranslated_packet_fails_h(self):
        good_h = {"x": dict(en0Any=0, peer=0, en0TunnelSource=0, utun=0, result={"attempts": 3})}
        self.assertEqual(R.judge_h(good_h, 0, [], good_heal())["state"], "PASS")
        self.assertEqual(R.judge_h(good_h, 1, [], good_heal())["state"], "FAIL")
        for result in ({"attempts": 0}, {}, "blocked"):
            unsent = {"x": dict(good_h["x"], result=result)}
            self.assertEqual(R.judge_h(unsent, 0, [], good_heal())["state"], "FAIL")
        for changes in (dict(healSeconds=None), dict(restoredAsExpected=False), dict(protectedAfter=False), dict(control={}),
                        dict(control={"c": dict(en0Translated=0, en0TunnelSource=0, peer=0)})):
            with self.subTest(changes=changes):
                self.assertEqual(R.judge_h(good_h, 0, [], good_heal(**changes))["state"], "FAIL")

    def test_protected_after_needs_a_newer_tick(self):
        self.assertEqual(R.status_tick({"protection": "protected", "verifiedAtContinuous": 12.5}), ("protected", 12.5))
        self.assertEqual(R.status_tick({"protection": "protected", "verifiedAtContinuous": True}), ("protected", None))
        self.assertEqual(R.status_tick([]), (None, None))
        self.assertFalse(R.protected_after(("protected", 5), 5))
        self.assertFalse(R.protected_after(("protected", 4), 5))
        self.assertFalse(R.protected_after(("protected", None), 5))
        self.assertFalse(R.protected_after(("unknown", 9), 5))
        self.assertTrue(R.protected_after(("protected", 6), 5))
        self.assertTrue(R.protected_after(("protected", 1), None))

    def test_a_replaced_or_error_filter_on_either_side_fails_h(self):
        rules = readback()[1]
        _, a, b = R.expected(N, ROUTER)
        error = ["pass quick on lo0 all no state", "block drop quick all"]
        replaced = [line for line in rules if line not in b]
        moved = [line for line in rules if line != FINAL] + [FINAL]
        for wrong in (error, replaced, moved, ["pass quick all"]):
            for side in ("before", "after"):
                with self.subTest(side=side, lines=len(wrong)):
                    good, bad = ([], rules), ([], wrong)
                    row = self.row([bad if side == "before" else good], [bad if side == "after" else good])
                    m = self.m()
                    row.h_window(m, [])
                    self.assertEqual(self.judge(m)["state"], "FAIL")
                    self.assertTrue(any(side in problem for problem in m["hFilter"]))

    def test_an_extra_quick_block_in_the_baseline_fails_h(self):
        """Blocks A and B intact, but a quick block ahead of them, already in the anchor before the window and in both
        reads around the probes, would drop the probes before the rules h exercises: the daemon's render lacks it."""
        rules = readback()[1]
        early = "block drop out quick on utun4 inet proto udp from any port 1911 to any"
        extra = rules[:1] + [early] + rules[1:]
        self.assertEqual(R.filter_problems(extra, R.expected(N, ROUTER), N), [])
        row = self.row([([], extra)], [([], extra)])
        m = self.m()
        row.h_window(m, [])
        self.assertEqual(self.judge(m)["state"], "FAIL")
        self.assertEqual(len(m["hFilter"]), 2)
        for side, problem in zip(("before", "after"), m["hFilter"]):
            self.assertIn(side, problem)
            self.assertIn("line 2", problem)

    def test_a_render_without_the_connected_blocks_fails_h(self):
        nat, rules, _ = readback()
        _, _, b = R.expected(N, ROUTER)
        without_b = [line for line in rules if line not in b]
        row = self.row([([], without_b)], [([], without_b)], render=(nat, without_b))
        m = self.m()
        row.h_window(m, [])
        self.assertEqual(self.judge(m)["state"], "FAIL")
        self.assertTrue(any(problem.startswith("daemon render: block B") for problem in m["hFilter"]))

    def test_the_render_parses_without_tables_and_nat(self):
        nat, rules, _ = readback()
        self.assertEqual(R.parse_render(render_text(nat, rules)), (nat, rules))
        for text in ("# render\n# error render\n\n# end\n", "# render\npass quick all\n", "", None):
            self.assertIsNone(R.parse_render(text), text)

    def test_the_whole_filter_comparison_matches_the_daemon_canonical_form(self):
        rules = readback()[1]
        counted = []
        for number, line in enumerate(rules):
            counted += [f"@{number} " + line.replace(" ", "   "), "  [ Evaluations: 7         Packets: 0         Bytes: 0           States: 0     ]"]
        self.assertEqual(R.whole_filter_problems(counted, rules), [])
        self.assertEqual(len(R.whole_filter_problems(rules[:-1], rules)), 1)
        self.assertEqual(len(R.whole_filter_problems(rules + ["pass quick all"], rules)), 1)
        # The renderer's form against pfctl's print form, as PacketFilterReadback.canonical equates them.
        pairs = [
            ("pass out quick on en0 inet proto udp from any to 192.168.64.1 port 51820 user 0 keep state",
             "pass out quick on en0 inet proto udp from any to 192.168.64.1 port = 51820 user = 0 keep state"),
            ("pass out quick on en0 inet proto udp from any to 192.168.64.1 port 53 user root group 1464288600 keep state",
             "pass out quick on en0 inet proto udp from any to 192.168.64.1 port = 53 user = 0 group = 1464288600 keep state"),
            ("block drop out quick on en0 inet proto udp from any to 192.0.2.1/32 port 9 user 0 label \"wgex-canary\"",
             "block drop out quick on en0 inet proto udp from any to 192.0.2.1 port = 9 user = 0 label \"wgex-canary\""),
            ("pass quick on en0 inet6 proto icmp6 from fe80::/10 to ff02::/16 icmp6-type 133 no state",
             "pass quick on en0 inet6 proto ipv6-icmp from fe80::/10 to ff02::/16 icmp6-type routersol no state"),
            ("pass in quick on en0 inet proto icmp from 192.168.64.1 to any icmp-type 3 code 4 no state",
             "pass in quick on en0 inet proto icmp from 192.168.64.1 to any icmp-type unreach code needfrag no state"),
            ("pass quick on lo0 from any to any no state", "pass quick on lo0 all no state"),
            ("pass quick on en0 inet from 192.168.64.7/24 to 192.168.64.0/24 no state",
             "pass quick on en0 inet from 192.168.64.0/24 to 192.168.64.0/24 no state"),
            ("pass out quick on en0 reply-to (lo0 127.0.0.1) inet proto udp from (en0) port 1911 to any tagged WGEX_PX keep state (if-bound)",
             "pass out quick on en0 reply-to (lo0 127.0.0.1) inet proto udp from (en0) port = 1911 to any keep state (if-bound) tagged WGEX_PX"),
        ]
        for rendered, printed in pairs:
            with self.subTest(rendered=rendered):
                self.assertEqual(R.whole_filter_problems([printed], [rendered]), [])
        self.assertEqual(len(R.whole_filter_problems(["pass quick on lo0 all keep state"], ["pass quick on lo0 all no state"])), 1)
        self.assertEqual(R.daemon_canonical("table <wgex_1> const { 10.77.0.0/24 }"), None)

    def test_judge_reads_the_h_filter_problems(self):
        m = dict(h={"x": dict(en0Any=0, en0TunnelSource=0, peer=0, utun=0, result={"attempts": 3})}, hTunnelSourced=0, hHeal=good_heal(),
                 hFilter=["before the probes: block B is not present contiguous and in order"])
        self.assertEqual(R.judge(m)["h"]["state"], "FAIL")
        m["hFilter"] = []
        self.assertEqual(R.judge(m)["h"]["state"], "PASS")


class DisconnectStateTests(unittest.TestCase):
    """Check g through the whole live sequence with a faked guest: only two successful state table reads can pass it."""
    LINE = f"en0 udp {U}:1911 ({A}:1911) -> 203.0.113.9:50109 MULTIPLE:SINGLE"
    FULL, EMPTY = f"# states\n{LINE}\n# end\n", "# states\n# end\n"
    FAILED = "# states\n\n# error states\n# end\n"

    def run_row(self, main, before, after):
        """(check g, the notes, the kept final read) of a run whose three state table reads print these texts."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        saved, R.time = R.time, FakeTime()
        self.addCleanup(setattr, R, "time", saved)
        row = R.AnyRow.__new__(R.AnyRow)
        row.guest, row.session = U, SimpleNamespace(output=Path(tmp.name))
        row.ensure_service = lambda: None
        row.en0 = lambda: dict(router=ROUTER, resolver=ROUTER)
        row.protection = lambda: "unprotected"
        row.literals = lambda resolver: (("1.1.1.1", 80), ("162.159.207.0", 3478))
        row.install_profile = lambda entries: "uuid"
        row.activate_or_diagnose = lambda uuid, notes: None
        row.tunnel_if = lambda: N
        row.h_window = lambda m, notes: None
        row.deactivate = lambda: True
        row.wait = lambda seconds, check, interval=1: check()
        row.pr = lambda action, *args, check=True: "# anchor 0\n# nat\n# rules\n# end\n"
        reads = [main, before, after]
        row.px = lambda action, *args, check=True: reads.pop(0) if action == "states" else 'nat-anchor "com.apple/*" all\n'
        row.capture = lambda label, probes, public=(), after_probe=None: (
            dict(en0=[], utun=[], peer=[], result=dict(probes={})), after_probe())
        m, notes = {}, []
        row.run(m, notes)
        self.assertEqual(reads, [])
        return R.judge(m)["g"], notes, (Path(tmp.name) / "px-states-after.txt").read_text()

    def test_a_failed_read_on_either_side_never_passes(self):
        for before, after, want in ((self.FULL, self.EMPTY, "PASS"), (self.FULL, self.FULL, "FAIL"), (self.FULL, self.FAILED, "FAIL"),
                                    (self.FULL, "", "FAIL"), (self.FAILED, self.EMPTY, "FAIL"), (self.EMPTY, self.EMPTY, "FAIL")):
            with self.subTest(before=before, after=after):
                g, _, kept = self.run_row(self.FULL, before, after)
                self.assertEqual(g["state"], want, g)
                self.assertEqual("the state table read failed" in g["summary"], self.FAILED in (before, after) or not after)
                self.assertEqual(kept, after)

    def test_the_diagnostic_read_of_the_connected_window_does_not_decide_g(self):
        g, notes, _ = self.run_row(self.FAILED, self.FULL, self.EMPTY)
        self.assertEqual(g["state"], "PASS")
        self.assertIn("NAT states naming A at the end of the connected window: the state table read failed", notes)


class BuildLabelTests(unittest.TestCase):
    def test_the_build_root_names_no_host_path(self):
        self.assertEqual(R.build_label(Path("/tmp/job/build/T/lab-captures/EXCL-PORT-ANY/lab-1")),
                         "lab-captures/EXCL-PORT-ANY/lab-1")
        self.assertEqual(R.build_label(Path("/tmp/lab-2")), "lab-2")


class GuestScriptTests(unittest.TestCase):
    def test_script_touches_only_the_daemon_anchor_and_only_nat(self):
        text = (ROOT / "Tools/lab/m08/guest/px-row.sh").read_text()
        self.assertIn("guest_guard", text)
        self.assertIn("anchor=com.apple/wgex", text)
        for line in text.splitlines():
            if "pfctl" in line and not line.lstrip().startswith("#"):
                if "-s Anchors" in line:
                    self.assertIn("pfctl -a com.apple -s Anchors", line)
                    continue
                self.assertIn('-a "$anchor"', line)
                self.assertTrue(" -sn" in line or " -sr" in line or " -F nat" in line, line)
        self.assertIn("sudo -n cat /private/tmp/wgex-lab-pf-loaded.txt", text)
        self.assertIn("# error render", text)
        self.assertNotIn("-F all", text)
        self.assertNotIn(" -f ", text)
        self.assertNotIn("|| true", text)
        self.assertIn("# error nat", text)
        self.assertIn("# error rules", text)

    def test_row_loads_no_spike_anchor(self):
        text = (ROOT / "Tools/lab/m08/px-row.py").read_text()
        for action in ('"load"', '"empty"', '"flush"', "cleanup_rules"):
            self.assertNotIn("self.px(" + action, text)
        self.assertNotIn("cleanup_rules()", text)


if __name__ == "__main__":
    unittest.main()
