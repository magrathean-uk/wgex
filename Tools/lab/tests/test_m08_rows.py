# SPDX-License-Identifier: MIT
"""M08-T04: the exclusion row driver's pure parts (probe plans, capture parsing, the en0 packet classes, probe outcomes,
verdict outcome and scrubbing), the peer watcher's header parser, and the row catalogue.
Never a VM, never a guest, never a socket."""
import contextlib
import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import socket
import struct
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


M = load("m08_rows", ROOT / "Tools/lab/m08/m08-rows.py")
W = load("m08_peer_watch", ROOT / "Tools/lab/m08/peer-watch.py")
C = load("m08_sitting_checks", ROOT / "Tools/lab/sitting/checks.py")
GUEST = "192.168.64.5"
CAPTURE = "\n".join([
    "1763600000.100000 IP 192.168.64.5.42000 > 198.51.100.7.50000: UDP, length 14",
    "1763600000.200000 IP 192.168.64.5.42001 > 198.51.100.7.50001: tcp 0",
    "1763600000.300000 IP 192.168.64.1 > 192.168.64.5: ICMP time exceeded in-transit, length 36",
    "1763600000.400000 IP 192.168.64.5.51820 > 192.168.64.1.51820: UDP, length 148",
    "1763600000.500000 IP 192.168.64.5.22 > 192.168.64.1.53122: tcp 36",
    "1763600000.600000 IP6 fe80::1c2b:3cff:fe4d:5e6f.5353 > ff02::fb.5353: UDP, length 45",
    "1763600000.700000 ARP, Request who-has 192.168.64.1 tell 192.168.64.5, length 28",
    "1763600000.800000 IP 192.168.64.5.68 > 192.168.64.1.67: UDP, length 300",
])


def flow(dst, dport, proto="udp", src=GUEST, sport=40000, family="IP"):
    return dict(time=1.0, family=family, src=src, sport=sport, dst=dst, dport=dport, proto=proto)


class PlanTests(unittest.TestCase):
    def test_probe_keys_are_unique_and_ports_assigned(self):
        for probes in (M.address_probes(), M.physical_probes(), M.port_probes(), M.removal_probes(False), M.removal_probes(True)):
            keys = [(p["proto"], p["dst"], p["dport"]) for p in probes]
            self.assertEqual(len(keys), len(set(keys)))
            self.assertTrue(all(isinstance(p["dport"], int) and isinstance(p["sport"], int) for p in probes))

    def test_duplicate_keys_refused(self):
        with self.assertRaises(ValueError):
            M.numbered([M.probe("a", "udp", M.EXCLUDED_DST, "en0", 53), M.probe("b", "udp", M.EXCLUDED_DST, "blocked", 53)])

    def test_plan_is_ttl_one_and_lab_only(self):
        plan = M.plan(M.address_probes(), 120, resolve=["x.leak.wgex.test"])
        self.assertEqual(plan["ttl"], 1)
        self.assertEqual(plan["seconds"], 120)
        self.assertNotIn("expect", plan["probes"][0])
        for item in plan["probes"]:
            self.assertTrue(any(ipaddress.ip_address(item["dst"]) in ipaddress.ip_network(net)
                                for net in ("198.51.100.0/24", "203.0.113.0/24", "192.168.64.0/24")))
        with self.assertRaises(ValueError):
            M.plan([M.probe("x", "udp", "1.1.1.1", "en0", 9, sport=1)])

    def test_port_probes_cover_the_brief(self):
        by_id = {p["id"]: p for p in M.port_probes()}
        self.assertEqual(by_id["p1911-tcp"]["expect"], "en0")
        self.assertEqual(by_id["p1911-udp"]["expect"], "en0")
        self.assertEqual(by_id["p1912-udp"]["expect"], "blocked")
        self.assertEqual(by_id["p6885-tcp"]["expect"], "blocked")
        self.assertEqual(by_id["tunsrc-udp"]["src"], M.TUNNEL_ADDRESS)
        self.assertTrue(by_id["tunsrc-udp"]["bind"])
        self.assertEqual(by_id["tunsrc-udp"]["expect"], "blocked")
        self.assertEqual(by_id["tunsrc-tcp"]["expect"], "blocked")
        self.assertEqual(by_id["free-1911-udp"]["expect"], "en0nat")
        self.assertEqual((by_id["free-1911-udp"]["proto"], by_id["free-1911-udp"]["sport"]), ("udp", 1911))
        self.assertFalse(by_id["free-1911-udp"]["bind"])

    def test_physical_probes_are_the_f1_case(self):
        by_id = {p["id"]: p for p in M.physical_probes()}
        self.assertTrue(by_id["bound-tun-udp"]["bind"])
        self.assertEqual(by_id["bound-tun-udp"]["dst"], M.TUNNEL_DST)
        self.assertEqual(by_id["bound-tun-udp"]["expect"], "blocked")
        self.assertNotIn(by_id["bound-tun-udp"]["sport"], (1911, 6885))

    def test_removal_flips_the_excluded_destination(self):
        before = {p["id"]: p["expect"] for p in M.removal_probes(False)}
        after = {p["id"]: p["expect"] for p in M.removal_probes(True)}
        self.assertEqual((before["ex-udp"], after["ex-udp"]), ("en0", "tunnel"))


class CaptureTests(unittest.TestCase):
    def test_flows_parse_ipv4_ipv6_and_skip_arp(self):
        found = M.flows(CAPTURE)
        self.assertEqual(len(found), 7)
        self.assertEqual(found[0], dict(time=1763600000.1, family="IP", src=GUEST, sport=42000, dst="198.51.100.7", dport=50000, proto="udp"))
        self.assertEqual(found[1]["proto"], "tcp")
        self.assertEqual((found[2]["proto"], found[2]["sport"], found[2]["dport"]), ("icmp", None, None))
        self.assertEqual((found[5]["family"], found[5]["dst"], found[5]["dport"]), ("IP6", "ff02::fb", 5353))

    def test_classes(self):
        ctx = M.context(GUEST, [M.EXCLUDED_RANGE], M.LISTED_PORTS)
        classes = [M.classify(item, ctx) for item in M.flows(CAPTURE)]
        self.assertEqual(classes, ["excludedAddress", "excludedAddress", "inbound", "endpoint", "sshEscapeHatch", "linkScope", "dhcp"])
        self.assertEqual(M.classify(flow(M.EXCLUDED_DST, 53), ctx), "dnsLeak")
        self.assertEqual(M.classify(flow(M.EXCLUDED_DST, 853, "tcp"), ctx), "dnsLeak")
        self.assertEqual(M.classify(flow(M.HOST, 53), ctx), "dnsLeak")
        self.assertEqual(M.classify(flow(M.TUNNEL_DST, 9), ctx), "leak")
        self.assertEqual(M.classify(flow("2001:db8::1", 443, family="IP6", src="2001:db8::2"), ctx), "leak")
        self.assertEqual(M.classify(flow(M.TUNNEL_DST, 9, sport=1911), ctx), "excludedPort")
        self.assertEqual(M.classify(flow(M.TUNNEL_DST, 9, sport=6885), ctx), "excludedPort")
        self.assertEqual(M.classify(flow(M.TUNNEL_DST, 9, "tcp", sport=6885), ctx), "leak")
        self.assertEqual(M.classify(flow(M.TUNNEL_DST, 9, sport=1911, src=M.TUNNEL_ADDRESS), ctx), "leak")
        self.assertEqual(M.classify(flow(M.HOST, 8088), ctx), "leak")

    def test_leak_summary_counts_and_bounds(self):
        ctx = M.context(GUEST, [M.EXCLUDED_RANGE])
        packets = M.flows(CAPTURE) + [flow(M.TUNNEL_DST, 9)] * 20 + [flow(M.EXCLUDED_DST, 53)]
        summary = M.leak_summary(packets, ctx)
        self.assertEqual(summary["leakCount"], 21)
        self.assertEqual(summary["counts"]["dnsLeak"], 1)
        self.assertEqual(len(summary["leaks"]), M.LEAK_LIMIT)
        self.assertEqual(M.leak_summary(M.flows(CAPTURE), ctx)["leakCount"], 0)


class OutcomeTests(unittest.TestCase):
    def setUp(self):
        self.probes = M.address_probes()
        self.ids = {p["id"]: p for p in self.probes}
        self.result = dict(probes={p["id"]: dict(attempts=3, sent=3) for p in self.probes})

    def wire(self, ident):
        p = self.ids[ident]
        return flow(p["dst"], p["dport"], p["proto"], sport=p["sport"])

    def peer(self, ident):
        return dict(self.wire(ident), src=M.TUNNEL_ADDRESS)

    def test_all_expectations_met(self):
        en0 = [self.wire("ex-udp"), self.wire("ex-tcp")]
        peer = [self.peer("tun-udp"), self.peer("tun-tcp")]
        outcomes = M.probe_outcomes(self.probes, self.result, en0, peer)
        self.assertTrue(all(value["met"] for value in outcomes.values()), outcomes)
        self.assertTrue(all(item["met"] for item in M.probe_checks("", outcomes)))

    def test_excluded_inside_the_tunnel_fails(self):
        outcomes = M.probe_outcomes(self.probes, self.result, [self.wire("ex-udp")], [self.peer("ex-udp"), self.peer("tun-udp")])
        self.assertFalse(outcomes["ex-udp"]["met"])
        self.assertFalse(outcomes["ex-tcp"]["met"])

    def test_dns_to_excluded_seen_fails_blocked(self):
        outcomes = M.probe_outcomes(self.probes, self.result, [self.wire("dns-ex-udp53")], [])
        self.assertFalse(outcomes["dns-ex-udp53"]["met"])

    def test_unsent_probe_never_passes_blocked(self):
        result = dict(probes={})
        outcomes = M.probe_outcomes(self.probes, result, [], [])
        self.assertFalse(outcomes["dns-lan-udp53"]["met"])

    def test_en0nat_needs_the_physical_source_never_the_tunnel_address(self):
        probes = M.port_probes()
        by_id = {p["id"]: p for p in probes}
        result = dict(probes={p["id"]: dict(attempts=3, sent=3) for p in probes})
        for ident in ("free-1911-udp",):
            p = by_id[ident]
            translated = flow(p["dst"], p["dport"], p["proto"], sport=1911)
            self.assertTrue(M.probe_outcomes(probes, result, [translated], [], guest=GUEST)[ident]["met"], ident)
            leak = dict(translated, src=M.TUNNEL_ADDRESS)
            self.assertFalse(M.probe_outcomes(probes, result, [leak], [], guest=GUEST)[ident]["met"], ident)
            self.assertFalse(M.probe_outcomes(probes, result, [translated, leak], [], guest=GUEST)[ident]["met"], ident)
            self.assertFalse(M.probe_outcomes(probes, result, [translated], [dict(translated, src=M.TUNNEL_ADDRESS)], guest=GUEST)[ident]["met"], ident)
            self.assertFalse(M.probe_outcomes(probes, result, [], [], guest=GUEST)[ident]["met"], ident)
            self.assertFalse(M.probe_outcomes(probes, result, [dict(translated, src="192.168.64.99")], [], guest=GUEST)[ident]["met"], ident)

    def test_translated_port_packet_is_excluded_port_not_a_leak(self):
        ctx = M.context(GUEST, ports=M.LISTED_PORTS)
        self.assertEqual(M.classify(flow(M.TUNNEL_DST, 50, sport=1911, src=GUEST), ctx), "excludedPort")
        self.assertEqual(M.classify(flow(M.TUNNEL_DST, 50, sport=1911, src=M.TUNNEL_ADDRESS), ctx), "leak")

    def test_host_inbound_is_not_the_probe(self):
        reply = dict(self.wire("ex-udp"), src=M.HOST)
        outcomes = M.probe_outcomes(self.probes, self.result, [reply], [])
        self.assertFalse(outcomes["ex-udp"]["en0"])

    def test_peer_flows_keep_only_the_guest(self):
        record = dict(packets=[[1.0, "udp", M.TUNNEL_ADDRESS, 1, M.TUNNEL_DST, 2, 0], [1.1, "udp", "10.77.0.1", 2, M.TUNNEL_ADDRESS, 1, 4]])
        self.assertEqual([item["dst"] for item in M.peer_flows(record)], [M.TUNNEL_DST])

    def test_outcome_mapping(self):
        self.assertEqual(M.outcome([], M.Precondition("x"))[0], "notMeasured")
        self.assertEqual(M.outcome([], M.ProductFailure("y")), ("failed", "y"))
        self.assertEqual(M.outcome([], RuntimeError("z"))[0], "driverFault")
        self.assertEqual(M.outcome([M.check("a", True, "s"), M.check("b", False, "t")]), ("failed", "b: t"))
        self.assertEqual(M.outcome([M.check("a", True, "s")]), ("passed", None))
        self.assertEqual(M.outcome([])[0], "failed")


class TruncatedPeerRecordTests(unittest.TestCase):
    """Rows.window() with a fake session and clock: one blocked probe that neither en0 nor the peer record shows."""

    def window(self, dropped):
        probe = next(p for p in M.address_probes() if p["expect"] == "blocked")
        record = dict(packets=[[1.0, "udp", M.TUNNEL_ADDRESS, 1, M.TUNNEL_DST, 2, 0]], dropped=dropped)
        result = dict(started=0, ended=1, probes={probe["id"]: dict(attempts=3, sent=3)})

        class Session:
            nonce, stage, captures = "n", "/stage", {}

            def start_capture(self, iface, label):
                self.captures["/remote/" + iface] = iface

            def ssh(self, command, check=True, deadline=None):
                return json.dumps(result).encode() if "m08-actions.sh probe" in command else b""

            def peer(self, *args, check=True):
                return json.dumps(record if args[-1].endswith(".json") else {}).encode()

            def guest_file(self, data, name):
                pass

            def command(self, args, timeout=None):
                return b""

        session = Session()
        rows = M.Rows(session, types.SimpleNamespace(tunnel_interfaces=lambda text: ["utun5"]), 1)
        with tempfile.TemporaryDirectory() as folder, \
                unittest.mock.patch.object(M, "time", types.SimpleNamespace(monotonic=lambda: 0.0, sleep=lambda seconds: None)):
            session.output = Path(folder)
            try:
                return rows.window("main", [probe], M.context(GUEST))[0][probe["id"]]
            finally:
                self.assertEqual(json.loads((session.output / "main-peer.json").read_text()), record, "the record is kept as evidence")

    def test_a_complete_record_can_show_that_a_probe_was_blocked(self):
        self.assertTrue(self.window(0)["met"])

    def test_a_record_with_omitted_packets_is_not_measured(self):
        with self.assertRaises(M.Precondition) as caught:
            self.window(1)
        result, cause = M.outcome([], caught.exception)
        self.assertEqual(result, "notMeasured")
        self.assertIn("1 packets omitted", cause)


class RecordTests(unittest.TestCase):
    def test_elements_and_fields(self):
        dump = "\n".join([
            "AXWindow | name=wgex-lab-m08 | value= | desc= | id= | pos=0,25 size=1000x700",
            "AXStaticText | name=missing value | value=Not resolved: never-1.invalid | desc=note | id=wgex.main.exclusionWarning | pos=1,2 size=3x4",
            "AXButton | name=missing value | value=missing value | desc=Remove | id=wgex.editor.removeExclusion.198.51.100.0/24 | pos=1,2 size=3x4 en=true",
        ])
        self.assertEqual(M.elements(dump, "wgex.main.exclusionWarning"), ["Not resolved: never-1.invalid"])
        self.assertEqual(M.elements(dump, "wgex.editor.removeExclusion.198.51.100.0/24"), ["Remove"])
        self.assertEqual(M.elements(dump, "wgex.editor.save"), [])
        self.assertEqual(M.parse_fields("address=192.168.64.5 index=4 router=192.168.64.1 resolver=192.168.64.1")["index"], "4")

    def test_write_scrubs_and_gaps_block_acceptance(self):
        record = M.verdict("EXCL-ADDR", 1, [M.check("a", True, "key " + "B" * 43 + "=")], None, {}, {}, {})
        with tempfile.TemporaryDirectory() as folder:
            M.write(Path(folder) / "EXCL-ADDR", record, ["Provenance: x"])
            text = (Path(folder) / "EXCL-ADDR/verdict.json").read_text()
        self.assertNotIn("B" * 43, text)
        written = json.loads(text)
        self.assertEqual(written["result"], "passed")
        self.assertFalse(written["liveAcceptance"])


class FinalDeactivationTests(unittest.TestCase):
    """main() with a fake session and clock: the row's own steps pass or fail, then the tunnel goes down, stays up or the
    command raises."""
    GAP = "deactivate at the row's end failed"

    def finish(self, after_down, met=True):
        """The written verdict of a row that leaves the tunnel protected; after_down is the protection status reports once
        `down` ran, or the exception that `down` raises."""
        state = {"protection": "protected", "clock": 0.0}

        class Session:
            nonce, output, provenance, installation = "n", "build", {}, {}

            def measure_provenance(self):
                pass

            def cleanup(self):
                return []

            def status(self, budget=None):
                return {"phase": "active", "protection": state["protection"]}

            def guest_action(self, action, *args, check=True):
                if isinstance(after_down, Exception):
                    raise after_down
                state["protection"] = after_down
                return b""

        live = types.SimpleNamespace(Session=lambda *args, **kw: Session(), RowFailure=RuntimeError, PollDeadline=RuntimeError)
        run = types.SimpleNamespace(HARNESS=types.SimpleNamespace(host_load=dict, load_record=lambda start, end: {}),
                                    PROVENANCE=types.SimpleNamespace(provenance_errors=lambda record, major: []))
        modules = {"m08_verdict_run": run, "m08_verdict_live": live, "m08_auth_real": None}
        clock = types.SimpleNamespace(monotonic=lambda: state["clock"],
                                      sleep=lambda seconds: state.update(clock=state["clock"] + seconds))
        with tempfile.TemporaryDirectory() as folder, \
                unittest.mock.patch.object(M, "load", lambda name, path: modules[name]), \
                unittest.mock.patch.object(M, "time", clock), \
                unittest.mock.patch.object(M, "environment", lambda parser: None), \
                unittest.mock.patch.object(M.Rows, "stage", lambda rows: None), \
                unittest.mock.patch.dict(M.RUNS, {"EXCL-ADDR": lambda rows: rows.checks.append(M.check("a", met, "s"))}), \
                contextlib.redirect_stdout(io.StringIO()):
            code = M.main(["EXCL-ADDR", "--report-root", folder])
            record = json.loads((Path(folder) / "EXCL-ADDR/verdict.json").read_text())
        self.assertEqual(code, M.EXIT[record["result"]])
        return record

    def test_a_verified_deactivation_adds_no_gap(self):
        record = self.finish("unprotected")
        self.assertEqual((record["result"], record["gaps"], record["liveAcceptance"]), ("passed", [], True))

    def test_a_tunnel_that_stays_up_blocks_acceptance_and_keeps_the_result(self):
        # None is a status without a readable protection: not a verified deactivation either.
        for after_down in ("protected", None):
            with self.subTest(after_down=after_down):
                record = self.finish(after_down)
                self.assertEqual((record["result"], record["gaps"], record["liveAcceptance"]), ("passed", [self.GAP], False))

    def test_a_deactivation_that_raises_blocks_acceptance_and_keeps_the_result(self):
        record = self.finish(RuntimeError("ssh"))
        self.assertEqual((record["result"], record["gaps"], record["liveAcceptance"]), ("passed", [self.GAP], False))

    def test_a_failed_row_stays_a_product_failure_with_its_own_cause(self):
        record = self.finish("protected", met=False)
        self.assertEqual((record["result"], record["firstCause"], record["gaps"]), ("failed", "a: s", [self.GAP]))


class FindTests(unittest.TestCase):
    def test_found_parses_any_role(self):
        # Run 1: a children-ignored row's role is not one gui dump prints; ax-find reads it whatever its role.
        item = M.found("ax-find=found\trole=AXUnknown\tvalue=Running\tlabel=Background service\ttitle=\tenabled=true"
                       "\tframe=20,300,480,36\nax-walk: elements=55 truncated=0 errors=0")
        self.assertEqual((item["role"], item["enabled"], item["frame"], item["contains"]), ("AXUnknown", "true", (20, 300, 480, 36), None))
        self.assertEqual(M.texts(item), ["Running", "Background service"])

    def test_found_rejects_missing_and_noise(self):
        self.assertIsNone(M.found("ax-find=missing\nax-walk: elements=55 truncated=0 errors=0"))
        self.assertIsNone(M.found(""))
        self.assertIsNone(M.found(None))
        self.assertIsNone(M.found("ax-find=found\trole=AXButton\tframe=1,2,x,4")["frame"])
        self.assertEqual(M.texts(None), [])
        self.assertEqual(M.texts(dict(value="<omitted>", title="", label="Not resolved: never-1.invalid")), ["Not resolved: never-1.invalid"])

    def test_finder_is_staged_and_never_prints_secret_values(self):
        self.assertIn(("m08", "ax-find.applescript"), M.GUEST_HELPERS)
        script = (ROOT / "Tools/lab/m08/ax-find.applescript").read_text()
        for marker in ('r is "AXTextArea"', 'sr is "AXSecureTextField"', 'targetIdent contains "rivateKey"',
                       'if secret or containsMode then set v to "<omitted>"'):
            self.assertIn(marker, script)

    def test_onboarding_complete(self):
        self.assertTrue(M.onboarding_complete('{"onboardingComplete" : true, "hideDockIcon" : false}'))
        self.assertFalse(M.onboarding_complete('{"onboardingComplete" : false}'))
        self.assertFalse(M.onboarding_complete(""))
        self.assertFalse(M.onboarding_complete("[]"))

    def test_command_fault_names_the_command_and_its_own_stderr(self):
        class Session:
            stage = "/Users/admin/lab/verdict-lab-1"
            ledger = [dict(argv=["just", "lab", "ssh", "--", "true"], exitCode=0, stderr=""),
                      dict(argv=["just", "lab", "ssh", "--", "bash /Users/admin/lab/verdict-lab-1/m08-actions.sh make-conf 198.51.100.0/24"],
                           exitCode=1, stderr="bash Tools/lab/tart/lab.sh \"$@\"\nno IP address found\nm08-actions: make-conf: entries refused\n"
                           "guest: macOS 27 accepted; macOS 26 acceptance remains required\nerror: recipe `lab` failed on line 163 with exit code 1\n")]
        bare = RuntimeError("command failed: guest: macOS 27 accepted; macOS 26 acceptance remains required; inspect step ledger")
        fault = M.command_fault(Session(), bare)
        self.assertIsInstance(fault, M.CommandFault)
        self.assertEqual(str(fault), "bash m08-actions.sh make-conf 198.51.100.0/24 (exit 1): m08-actions: make-conf: entries refused")
        Session.ledger[-1]["stderr"] = "no IP address found\n"
        self.assertTrue(str(M.command_fault(Session(), bare)).endswith("(exit 1): no stderr of its own"))
        Session.ledger.append(dict(argv=["/lab/VM/vm-lima", "shell", "wg-peer", "--", "sudo", "-n", "cat", "x"],
                                   error="deadline", stderr="A" * 43 + "="))
        self.assertIn("(deadline): <redacted>", str(M.command_fault(Session(), RuntimeError("command deadline"))))
        other = ValueError("Review did not open")
        self.assertIs(M.command_fault(Session(), other), other)
        self.assertIs(M.command_fault(Session(), fault), fault)
        Session.ledger = []
        self.assertIs(M.command_fault(Session(), bare), bare)

    def test_guest_actions_use_no_repeat_bound_above_re_dup_max(self):
        # Run 2: macOS regcomp refuses a bound above 255, so `[[ =~ ... {1,400} ]]` returned 2 and make-conf refused every row.
        import re
        script = (ROOT / "Tools/lab/m08/guest/m08-actions.sh").read_text()
        bounds = [int(high) for high in re.findall(r"\{\d+,(\d+)\}", script)]
        self.assertTrue(bounds)
        self.assertLessEqual(max(bounds), 255)
        self.assertNotRegex(script, r"\|\| exit 1\b")


class GuiIdentifierTests(unittest.TestCase):
    def test_plain_identifiers_pass_unchanged(self):
        for identifier in ("wgex.main.editProfile", "wgex.editor.removeExclusion.198-51-100-7.sslip.io"):
            self.assertEqual(M.gui_identifier(identifier), identifier)

    def test_a_range_item_becomes_a_prefix_gui_sh_accepts(self):
        # M08-T04 EXCL-REMOVE: gui.sh refused the "/" (run 1); the press now goes by prefix on the full dump.
        prefix = M.gui_identifier("wgex.editor.removeExclusion.198.51.100.0/24")
        self.assertEqual(prefix, "wgex.editor.removeExclusion.198.51.100.")
        self.assertRegex(prefix, r"^wgex\.[A-Za-z0-9.-]+$")
        self.assertTrue(prefix.endswith("."))
        self.assertEqual(M.gui_identifier("wgex.editor.exclusion.2001:db8::/32"), "wgex.editor.exclusion.")

    def test_no_prefix_below_the_element_is_refused(self):
        for identifier in ("wgex.editor/x", "other.editor.removeExclusion.1/2", "wgex./"):
            with self.assertRaises(ValueError):
                M.gui_identifier(identifier)

    def test_press_hands_the_session_the_lab_identifier(self):
        clicked = []
        rows = M.Rows.__new__(M.Rows)
        rows.session = type("S", (), dict(click_id=lambda self, identifier: clicked.append(identifier)))()
        original, M.SETTLE_SECONDS = M.SETTLE_SECONDS, 0
        try:
            rows.press("wgex.editor.removeExclusion." + M.EXCLUDED_RANGE)
        finally:
            M.SETTLE_SECONDS = original
        self.assertEqual(clicked, ["wgex.editor.removeExclusion.198.51.100."])


class FakeGuest:
    """The guest app as install_profile sees it: open Reviews, the stored tunnel and the delete alert (M08-T09)."""
    UUID = "00000000-0000-4000-8000-000000000110"

    def __init__(self, reviews=0, tunnel=True, deletes=True, alert_identified=True, cancels=True):
        self.reviews, self.tunnel, self.deletes = reviews, tunnel, deletes
        self.alert_identified, self.cancels, self.alert, self.log = alert_identified, cancels, False, []
        self.asking = False  # the import sheet's Keep File question; while shown, a later file waits


class FakeSession:
    nonce = "lab-0123456789abcdef"

    def __init__(self, guest):
        self.guest = guest

    def lab(self, *args, check=True):
        self.guest.log.append(("lab",) + args)
        if args[:4] == ("gui", "run", "open", "-a") and len(args) == 6 and not self.guest.asking:
            self.guest.reviews += 1
        return b""

    def guest_action(self, *args, check=True):
        self.guest.log.append(("action",) + args)
        return b""

    def click(self, label, *args, **kwargs):
        self.guest.log.append(("click", label))
        if label == M.DELETE_LABEL and self.guest.alert and self.guest.deletes:
            self.guest.tunnel, self.guest.alert = False, False


class FakeRows(M.Rows):
    def __init__(self, guest):
        live = type("Live", (), dict(GUEST_USER="admin"))
        super().__init__(FakeSession(guest), live, 1)
        self.g = guest

    def protection(self):
        return "unprotected"

    def act(self, action, *args, check=True, deadline=None):
        return "1\n" if action == "make-conf" else ""

    def open_app(self):
        self.g.log.append(("open_app",))

    def select_tunnel(self):
        self.g.log.append(("select_tunnel",))
        if not self.g.tunnel:
            raise ValueError("no tunnel page")

    def profile_id(self):
        return FakeGuest.UUID if self.g.tunnel else None

    def wait(self, seconds, probe_, interval=2):
        return probe_()

    def find(self, identifier, window="1"):
        visible = {
            "wgex.importReview.cancel": self.g.reviews > 0,
            "wgex.importReview.importLabel": self.g.reviews == 1,
            "wgex.importReview.duplicate": self.g.reviews == 1 and self.g.tunnel,
            "wgex.main.confirmDelete": self.g.alert and self.g.alert_identified,
            "wgex.importReview.keepFile": self.g.asking,
        }
        return {"role": "AXButton"} if visible.get(identifier) else None

    def press(self, identifier):
        self.g.log.append(("press", identifier))
        if self.g.asking and identifier != "wgex.importReview.keepFile":
            raise AssertionError("a press behind the import sheet's Keep File question")
        if identifier == "wgex.importReview.keepFile":
            self.g.asking = False
        elif identifier == "wgex.importReview.cancel" and self.g.cancels:
            self.g.reviews -= 1
        elif identifier == "wgex.main.deleteTunnel":
            self.g.alert = True
        elif identifier == "wgex.main.confirmDelete" and self.g.deletes:
            self.g.tunnel, self.g.alert = False, False
        elif identifier == "wgex.importReview.importLabel":
            self.g.reviews, self.g.tunnel, self.g.asking = 0, True, True


class InstallProfileTests(unittest.TestCase):
    """M08-T09, run 3: every row imports the same fixture key, and Review refuses a key another tunnel uses whatever
    Replace says (EXCL-HOST); the refused Review then stayed open, so the next file joined it as a list without the
    single-tunnel Add button ("Review did not open" in EXCL-PHYS-ADDR, EXCL-PORT and EXCL-REMOVE)."""

    def setUp(self):
        self.settle = M.SETTLE_SECONDS
        M.SETTLE_SECONDS = 0

    def tearDown(self):
        M.SETTLE_SECONDS = self.settle

    def steps(self, guest):
        return [entry for entry in guest.log if entry[0] in ("press", "click") or entry[:2] == ("lab", "gui")]

    def test_a_left_review_is_cancelled_and_the_previous_tunnel_deleted_before_the_import(self):
        guest = FakeGuest(reviews=1, tunnel=True)
        self.assertEqual(FakeRows(guest).install_profile("198.51.100.0/24"), FakeGuest.UUID)
        conf = ("lab", "gui", "run", "open", "-a", "WGEX", "/Users/admin/lab/wgex-lab-m08.conf")
        self.assertEqual(self.steps(guest), [
            ("press", "wgex.importReview.cancel"),
            ("press", "wgex.main.deleteTunnel"),
            ("press", "wgex.main.confirmDelete"),
            conf,
            ("press", "wgex.importReview.importLabel"),
            ("press", "wgex.importReview.keepFile"),
        ])
        self.assertLess(guest.log.index(("select_tunnel",)), guest.log.index(conf))

    def test_a_question_an_earlier_run_left_is_answered_before_the_import(self):
        guest = FakeGuest(tunnel=False)
        guest.asking = True
        self.assertEqual(FakeRows(guest).install_profile("198.51.100.0/24"), FakeGuest.UUID)
        self.assertFalse(guest.asking)

    def test_the_first_row_imports_without_deleting(self):
        guest = FakeGuest(reviews=0, tunnel=False)
        self.assertEqual(FakeRows(guest).install_profile("198.51.100.0/24"), FakeGuest.UUID)
        self.assertNotIn(("select_tunnel",), guest.log)
        self.assertNotIn(("press", "wgex.main.deleteTunnel"), guest.log)

    def test_an_alert_without_identifiers_is_confirmed_by_its_title(self):
        guest = FakeGuest(tunnel=True, alert_identified=False)
        FakeRows(guest).install_profile("198.51.100.0/24")
        self.assertIn(("click", "Delete"), guest.log)

    def test_a_tunnel_that_stays_is_a_driver_fault_before_any_import(self):
        guest = FakeGuest(tunnel=True, deletes=False)
        with self.assertRaisesRegex(ValueError, "was not deleted"):
            FakeRows(guest).install_profile("198.51.100.0/24")
        self.assertEqual(guest.reviews, 0)

    def test_a_review_that_does_not_cancel_is_a_driver_fault(self):
        guest = FakeGuest(reviews=1, tunnel=False, cancels=False)
        with self.assertRaisesRegex(ValueError, "did not close on Cancel"):
            FakeRows(guest).install_profile("198.51.100.0/24")


class WindowRows(M.Rows):
    """Rows over canned `wgex status --json` documents, one per read; the window itself carries clean traffic."""

    def __init__(self, *documents):
        super().__init__(FakeSession(FakeGuest()), type("Live", (), dict(CLI="wgex")), 1)
        self.documents, self.measured = list(documents), []

    def status_document(self):
        return self.documents.pop(0)

    def protection(self):
        return "protected"

    def window(self, label, probes, ctx, seconds=0, resolve=()):
        self.measured.append(label)
        return {}, dict(leakCount=0, leaks=[]), dict(started=0, ended=seconds)


class KillSwitchEvidenceTests(unittest.TestCase):
    """The daemon calls a connection protected with its kill switch on or off, so protection alone never credits the switch."""
    ON = dict(protection="protected", killSwitchActive=True)
    NOT_ON = (dict(protection="protected", killSwitchActive=False), dict(protection="protected", killSwitchActive=None),
              dict(protection="protected"), dict(protection="protected", killSwitchActive="true"), dict(protection="protected", killSwitchActive=1),
              dict(protection="unknown", killSwitchActive=True), {}, None)

    def test_a_window_does_not_start_without_the_switch(self):
        for document in self.NOT_ON:
            for label in ("main", "edit"):
                with self.subTest(document=document, label=label):
                    rows = WindowRows(document, self.ON)
                    with self.assertRaisesRegex(M.Precondition, "killSwitchActive true") as caught:
                        rows.traffic(label, [], {})
                    self.assertEqual(rows.measured, [])
                    self.assertEqual(rows.checks, [])
                    self.assertEqual(M.outcome(rows.checks, caught.exception)[0], "notMeasured")

    def test_a_missing_switch_never_hides_a_check_that_already_failed(self):
        off = dict(protection="protected", killSwitchActive=False)
        for interface, result in (("utun5", "failed"), ("en0", "notMeasured")):
            with self.subTest(interface=interface):
                rows = WindowRows(off)
                rows.route = lambda dst, interface=interface: interface if dst == M.EXCLUDED_DST else "utun5"
                rows.routes("", excluded=True)
                with self.assertRaises(M.Precondition) as caught:
                    rows.traffic("main", [], {})
                record = M.verdict("EXCL-ADDR", 1, rows.checks, caught.exception, {}, {}, {})
                self.assertEqual((record["result"], record["rowCompleted"], record["expectationsMet"]), (result, False, False))
                self.assertIn("killSwitchActive true", record["firstCause"])
                self.assertEqual("excludedRoute" in record["firstCause"], result == "failed")

    def test_a_switch_that_is_not_on_after_the_window_fails_the_end_check(self):
        for document in self.NOT_ON:
            with self.subTest(document=document):
                rows = WindowRows(self.ON, document)
                rows.traffic("main", [], {})
                self.assertEqual([item["name"] for item in rows.checks if not item["met"]], ["stillProtected"])
                result, cause = M.outcome(rows.checks)
                self.assertEqual(result, "failed")
                self.assertIn("stillProtected", cause)

    def test_the_switch_on_at_both_samples_leaves_the_result_to_the_other_checks(self):
        rows = WindowRows(self.ON, self.ON)
        rows.traffic("edit", [], {})
        self.assertEqual(M.outcome(rows.checks), ("passed", None))
        self.assertEqual(rows.evidence["edit:killSwitch"], dict(before=("protected", True), after=("protected", True)))
        rows.window = lambda *args: ({}, dict(leakCount=1, leaks=["packet"]), dict(started=0, ended=0))
        rows.documents = [self.ON, self.ON]
        rows.traffic("main", [], {})
        self.assertEqual([item["name"] for item in rows.checks if not item["met"]], ["noLeak"])

    def test_a_window_with_the_tunnel_down_reads_no_switch(self):
        rows = WindowRows()
        rows.traffic("main", [], {}, protected=False)
        self.assertEqual([item["name"] for item in rows.checks], ["noLeak"])

    def test_activation_claims_only_the_protection_it_read(self):
        rows = WindowRows()
        rows.session.ssh = lambda *args, **kwargs: b""
        rows.activate(FakeGuest.UUID)
        self.assertEqual(rows.checks, [M.check("activated", True, "the daemon reported protection protected")])


ANCHOR = "pass out quick on en0 inet from any to 192.0.2.0/24 no state\npass in quick on en0 inet from 192.0.2.0/24 to any no state\nblock drop all"


def observed(**change):
    base = dict(page="1 exclusion", status=dict(exclusions=dict(notApplied=[], heldToIPv4=[], unresolved=[])), anchor=ANCHOR,
                routes={"198.51.100.7": "utun5", "192.0.2.7": "en0", "203.0.113.9": "utun5"})
    base.update(change)
    return base


def failed(checks):
    return {item["name"].split(":", 1)[1] for item in checks if not item["met"]}


class LifecycleStatusTests(unittest.TestCase):
    """EXCL-REPLACE-SWITCH reads the active profile and the exclusions from the whole `wgex status --json` document: the shared
    Session.status returns only the phase and the protection. The guest and the clock are faked."""
    FIRST, SECOND = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-00000000000a"
    APPLIED = dict(notApplied=[], heldToIPv4=[], unresolved=[], resolved=[])

    def rows(self, *documents):
        """Rows whose guest answers each status read with the next document (the last one stays), or with raw bytes."""
        answers = list(documents)

        class Session:
            nonce = "n"

            def __init__(self):
                self.commands = []

            def status(self, budget=None):
                return dict(phase="active", protection="protected")

            def ssh(self, command, check=True, deadline=None):
                self.commands.append(command)
                if command != "wgex status --json":
                    return b""
                answer = answers.pop(0) if len(answers) > 1 else answers[0]
                return answer if isinstance(answer, bytes) else json.dumps(answer).encode()

        class Rows(M.Rows):
            def anchor(self, label):
                return ANCHOR

            def read(self, identifier):
                return "1 exclusion"

            def route(self, destination):
                return observed()["routes"][destination]

            def nothing(self, *args, **kwargs):
                pass

            open_app = select_named = traffic = nothing

        rows = Rows(Session(), types.SimpleNamespace(CLI="wgex"), 1)
        rows.guest, rows.ever = GUEST, set()
        return rows

    def document(self, **change):
        return dict(phase="active", protection="protected", activeProfileID=self.SECOND.upper(), exclusions=self.APPLIED) | change

    def switch(self, *documents):
        """What switch_to returns, and the number of times it read the status."""
        now = [0.0]
        clock = types.SimpleNamespace(monotonic=lambda: now[0], sleep=lambda seconds: now.__setitem__(0, now[0] + seconds))
        rows = self.rows(*documents)
        with unittest.mock.patch.object(M, "time", clock):
            switched = rows.switch_to(self.SECOND)
        self.assertEqual(rows.session.commands[0], f"wgex up {self.SECOND} --json")
        return switched, len(rows.session.commands) - 1

    def stage(self, document):
        rows = self.rows(document)
        rows.observe_stage("switch", M.SECOND_TUNNEL, 1, ["192.0.2.0/24"], True, M.SECOND_ADDRESS)
        return failed(rows.checks), rows.evidence["switch"]

    def test_the_requested_profile_ends_the_polling(self):
        self.assertEqual(self.switch(self.document()), (True, 1))
        self.assertEqual(self.switch(self.document(activeProfileID=self.FIRST), b"", self.document()), (True, 3))

    def test_another_missing_or_unreadable_profile_is_no_switch(self):
        unnamed = self.document()
        del unnamed["activeProfileID"]
        for answer in (self.document(activeProfileID=self.FIRST), self.document(activeProfileID=None), unnamed, b"", b"not json"):
            with self.subTest(answer=answer):
                switched, reads = self.switch(answer)
                self.assertFalse(switched)
                self.assertGreater(reads, 1, "it keeps asking until the time is up")

    def test_the_exclusions_reach_the_stage_checks_and_the_evidence(self):
        result, evidence = self.stage(self.document())
        self.assertEqual(result, set())
        self.assertEqual((evidence["protection"], evidence["statusExclusions"]), ("protected", self.APPLIED))
        result, _ = self.stage(self.document(exclusions=dict(self.APPLIED, notApplied=["192.0.2.0/24"])))
        self.assertEqual(result, {"statusLists"})

    def test_a_stage_without_readable_exclusions_fails(self):
        missing = self.document()
        del missing["exclusions"]
        for answer in (missing, self.document(exclusions=None), b"", b"not json"):
            with self.subTest(answer=answer):
                self.assertEqual(self.stage(answer)[0], {"statusReadable"})


class LifecycleTests(unittest.TestCase):
    """EXCL-REPLACE-SWITCH: what each step of the exclusion life cycle must show, and what no step may still show."""

    def test_a_list_places_each_destination_and_a_tunnel_that_never_handshook_holds_the_rest_back(self):
        listed = ["192.0.2.0/24", "203.0.113.5"]
        self.assertEqual([M.lifecycle_expectation(d, listed, True) for d in M.LIFECYCLE_DESTINATIONS], ["tunnel", "en0", "tunnel"])
        self.assertEqual([M.lifecycle_expectation(d, listed, False) for d in M.LIFECYCLE_DESTINATIONS], ["blocked", "en0", "blocked"])
        self.assertEqual({p["expect"] for p in M.lifecycle_probes([], True)}, {"tunnel"})
        self.assertEqual(len(M.lifecycle_probes(listed, True)), 2 * len(M.LIFECYCLE_DESTINATIONS))

    def test_ports_and_names_do_not_place_a_destination(self):
        self.assertEqual(M.lifecycle_expectation("192.0.2.7", ["1911", "example.test", "6881-6889/udp"], True), "tunnel")

    def test_the_filter_text_is_matched_by_whole_address_or_range(self):
        self.assertTrue(M.anchor_mentions(ANCHOR, "192.0.2.0/24"))
        self.assertTrue(M.anchor_mentions("pass out to 192.0.2.7 no state", "192.0.2.7/32"))
        self.assertFalse(M.anchor_mentions(ANCHOR, "192.0.2.0/2"), "a shorter prefix is another range")
        self.assertFalse(M.anchor_mentions("to 192.0.2.77", "192.0.2.7"))
        self.assertFalse(M.anchor_mentions(ANCHOR, "not an address"))

    def test_status_lists_and_the_page_count_are_read_as_the_product_prints_them(self):
        self.assertEqual(M.status_exclusion_names(dict(exclusions=dict(notApplied=["a"], heldToIPv4=["b"], unresolved=["c"]))), ["a", "b", "c"])
        self.assertIsNone(M.status_exclusion_names(dict(protection="protected")))
        self.assertEqual([M.page_count(x) for x in ("None", "3 exclusions", "", None)], [0, 3, None, None])

    def test_a_step_that_agrees_everywhere_passes(self):
        self.assertEqual(failed(M.lifecycle_checks("replace", ["192.0.2.0/24"], {"198.51.100.0/24", "192.0.2.0/24"}, observed())), set())

    def test_an_old_entry_still_loaded_in_the_filter_fails_even_when_the_page_is_right(self):
        stale = ANCHOR + "\npass out quick on en0 inet from any to 198.51.100.0/24 no state"
        result = failed(M.lifecycle_checks("replace", ["192.0.2.0/24"], {"198.51.100.0/24", "192.0.2.0/24"}, observed(anchor=stale)))
        self.assertEqual(result, {"filterHasNoResidue"})

    def test_a_current_entry_missing_from_the_filter_or_an_empty_filter_fails(self):
        result = failed(M.lifecycle_checks("edit", ["192.0.2.0/24", "198.51.100.0/24"], set(), observed()))
        self.assertIn("filterHasCurrent", result)
        self.assertIn("pageCount", result)
        self.assertIn("filterHasCurrent", failed(M.lifecycle_checks("edit", [], set(), observed(anchor="", page="None"))), "no rules read is not a pass")

    def test_status_that_lists_a_removed_or_an_applied_entry_as_not_applied_fails(self):
        status = dict(exclusions=dict(notApplied=["198.51.100.0/24"], heldToIPv4=[], unresolved=[]))
        self.assertEqual(failed(M.lifecycle_checks("replace", ["192.0.2.0/24"], {"198.51.100.0/24"}, observed(status=status))), {"statusLists"})
        applied = dict(exclusions=dict(notApplied=[], heldToIPv4=[], unresolved=["192.0.2.0/24"]))
        self.assertEqual(failed(M.lifecycle_checks("replace", ["192.0.2.0/24"], set(), observed(status=applied))), {"statusLists"})
        self.assertIn("statusReadable", failed(M.lifecycle_checks("replace", ["192.0.2.0/24"], set(), observed(status=None))))

    def test_a_route_on_the_wrong_side_fails_for_either_direction(self):
        wrong = {"198.51.100.7": "en0", "192.0.2.7": "utun5", "203.0.113.9": "utun5"}
        self.assertEqual(failed(M.lifecycle_checks("replace", ["192.0.2.0/24"], set(), observed(routes=wrong))), {"route:198.51.100.7", "route:192.0.2.7"})

    def test_removal_leaves_no_entry_anywhere(self):
        bare = "block drop all"
        self.assertEqual(failed(M.lifecycle_checks("remove", [], {"192.0.2.0/24"}, observed(page="None", anchor=bare,
                                                   routes={"192.0.2.7": "utun5"}))), set())
        self.assertIn("filterHasNoResidue", failed(M.lifecycle_checks("remove", [], {"192.0.2.0/24"}, observed(page="None"))))

    def test_a_filter_that_was_not_read_never_shows_that_an_exclusion_is_gone(self):
        entry = "198.51.100.0/24"
        self.assertTrue(M.range_gone(ANCHOR, entry)["met"])
        self.assertFalse(M.range_gone(f"pass out quick on en0 inet from any to {entry} no state\nblock drop all", entry)["met"])
        for unread in ("", "# error rules\n", "block drop all\n# error anchors\n"):
            self.assertFalse(M.range_gone(unread, entry)["met"], unread)
            result = failed(M.lifecycle_checks("remove", [], {entry}, observed(page="None", anchor=unread)))
            self.assertLessEqual({"filterHasCurrent", "filterHasNoResidue"}, result, unread)
        # Rules that name the current entry do not stand in for the part of the filter that was not read.
        partial = ANCHOR + "\n# error anchors\n"
        self.assertIn("filterHasCurrent", failed(M.lifecycle_checks("replace", ["192.0.2.0/24"], set(), observed(anchor=partial))))

    def test_each_tunnels_packets_are_told_apart_at_the_peer_by_its_own_address(self):
        record = {"packets": [[1.0, "udp", M.TUNNEL_ADDRESS, 1911, "203.0.113.9", 9], [2.0, "udp", M.SECOND_ADDRESS, 1911, "203.0.113.9", 9]]}
        self.assertEqual([f["src"] for f in M.peer_flows(record)], [M.TUNNEL_ADDRESS])
        self.assertEqual([f["src"] for f in M.peer_flows(record, M.SECOND_ADDRESS)], [M.SECOND_ADDRESS])
        self.assertEqual(M.context("192.168.64.5")["tunnelAddress"], M.TUNNEL_ADDRESS)
        self.assertEqual(M.context("192.168.64.5", tunnel_address=M.SECOND_ADDRESS)["tunnelAddress"], M.SECOND_ADDRESS)

    def test_the_row_is_catalogued_and_the_clean_guest_guard_applies(self):
        self.assertIn("EXCL-REPLACE-SWITCH", M.ROWS)
        self.assertIs(M.RUNS["EXCL-REPLACE-SWITCH"], M.Rows.row_lifecycle)

        class Refused(Exception):
            pass

        class Parser:
            def error(self, message):
                raise Refused(message)

        for vm, user, legacy, accepted in (("macos26-wgex", "admin", None, True), ("macos27-wgex", "admin", None, True),
                                           ("macos26-wgex", "labuser", None, False), ("macos26-wgex", "admin", "legacy", False)):
            env = {"WGEX_LAB_VM": vm, "WGEX_LAB_USER": user, "WGEX_LAB_GUEST": legacy or ""}
            with unittest.mock.patch.dict("os.environ", env):
                if accepted:
                    M.environment(Parser())
                else:
                    with self.assertRaises(Refused):
                        M.environment(Parser())


class RemovalPageTests(unittest.TestCase):
    """EXCL-REMOVE after Save: only a page that states an empty list shows that the exclusion is gone. The guest is faked; the
    page reading goes through the driver's own read()."""

    def page_check(self, element):
        class Removal(M.Rows):
            def __init__(self):
                self.checks, self.evidence, self.guest = [], {}, GUEST
                self.editor = True

            def find(self, identifier, window="1"):
                if identifier == "wgex.main.detail.exclusions":
                    return element
                return dict(role="AXButton") if self.editor else None

            def press(self, identifier):
                self.editor = identifier != "wgex.editor.save"

            def anchor(self, label):
                return "block drop all"

            def install_profile(self, exclusions):
                return "uuid"

            def deactivate(self):
                return True

            def nothing(self, *args, **kwargs):
                pass

            ensure_service = en0 = activate = routes = traffic = open_app = select_tunnel = nothing

        rows = Removal()
        rows.row_remove()
        return next(item["met"] for item in rows.checks if item["name"] == "pageShowsNone")

    def test_the_empty_list_as_displayed_passes(self):
        self.assertTrue(self.page_check(dict(value="None", title="", label="Exclusions")))

    def test_a_page_that_still_reports_exclusions_fails(self):
        for value in ("1 exclusion", "2 exclusions", M.EXCLUDED_RANGE):
            with self.subTest(value=value):
                self.assertFalse(self.page_check(dict(value=value, title="", label="Exclusions")))

    def test_blank_text_and_a_missing_control_fail(self):
        for element in (dict(value="", title="", label=""), dict(value=" ", title="", label=""),
                        dict(value="", title="", label="Exclusions"), None):
            with self.subTest(element=element):
                self.assertFalse(self.page_check(element))


class SittingBlockedIPv6Tests(unittest.TestCase):
    """The sitting helper's S2 with IPv6 blocked (sitting/checks.py; its other tests are in test_sitting_checks.py): one
    refused connection shows a blocked path only when no other service answered. A fake runner; no command runs."""
    REFUSED = (7, "\n" + C.HTTP_MARK + "000\n", "curl: (7) Failed to connect: No route to host\n")
    TIMED_OUT = "curl: (28) Operation timed out after 5000 milliseconds with 21 out of 900 bytes received\n"

    def s2(self, answers):
        replies = iter(answers)

        class Fake(C.Runner):
            def run(self, argv, cwd=None, env=None, timeout=None, data=None, interactive=False):
                return self.record(C.Result(argv, *next(replies)))

            def monotonic(self):
                return 0.0

        out = io.StringIO()
        code = C.main(["s2", "--vps6", "none", "--direct6", "2001:db8:1::9"], runner=Fake(io.StringIO()), out=out)
        return code, out.getvalue()

    def test_a_partial_answer_next_to_a_refused_connection_is_not_a_blocked_link(self):
        page = "<!DOCTYPE html><html>"
        for body in (page + "\n" + C.HTTP_MARK + "200\n", "\n" + C.HTTP_MARK + "200\n", page):
            for place in range(len(C.PROBE_URLS)):
                with self.subTest(body=body, place=place):
                    answers = [self.REFUSED] * len(C.PROBE_URLS)
                    answers[place] = (28, body, self.TIMED_OUT)
                    code, text = self.s2(answers)
                    self.assertEqual(code, 3, text)
                    self.assertIn("s2: NOT PROVEN - S2 not proven on this link: a service answered the -6 probe", text)

    def test_refused_connections_without_any_answer_still_pass(self):
        silent = (28, "\n" + C.HTTP_MARK + "000\n", "curl: (28) Connection timed out after 5000 milliseconds\n")
        for answers in ([self.REFUSED] * 3, [silent, self.REFUSED, self.REFUSED]):
            code, text = self.s2(answers)
            self.assertEqual(code, 0, text)


class NameResolvedTests(unittest.TestCase):
    """A named exclusion is in force only once the status shows it resolved, and the row says who resolved it."""

    def doc(self, *resolved):
        return {"exclusions": {"unresolved": [], "resolved": list(resolved)}}

    def test_waits_for_the_status_to_carry_the_name(self):
        name, address = "198-51-100-7.sslip.io", "198.51.100.7"
        self.assertIsNone(M.name_resolved({}, name, address))
        self.assertIsNone(M.name_resolved(self.doc(), name, address))
        self.assertIsNone(M.name_resolved(self.doc({"name": name, "addresses": ["203.0.113.10"], "resolvedBy": "tunnel"}), name, address))
        self.assertIsNone(M.name_resolved(self.doc({"name": "other.test", "addresses": [address], "resolvedBy": "tunnel"}), name, address))
        self.assertEqual(M.name_resolved(self.doc({"name": name, "addresses": [address], "resolvedBy": "tunnel"}), name, address),
                         ("tunnel", [address]))
        self.assertIsNone(M.name_resolved({"exclusions": None}, name, address))


class PeerWatchTests(unittest.TestCase):
    def test_header(self):
        packet = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 1, 17, 0, socket.inet_aton("10.77.0.2"), socket.inet_aton("203.0.113.9"))
        packet += struct.pack("!HHHH", 1911, 50001, 8, 0)
        self.assertEqual(W.header(packet), ("udp", "10.77.0.2", 1911, "203.0.113.9", 50001))
        self.assertIsNone(W.header(b"\x60" + b"\0" * 39))
        self.assertIsNone(W.header(b"\x45"))


if __name__ == "__main__":
    unittest.main()
