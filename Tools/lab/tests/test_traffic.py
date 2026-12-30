# SPDX-License-Identifier: MIT
"""The judge of `just lab traffic` (issue 9). The raw record below has the shape the guest and peer scripts print; every
test changes one thing in a passing record and expects the named check to fail. No VM: recorded text only."""
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("traffic", Path(__file__).resolve().parents[1] / "traffic.py")
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)

ADDRESS, DNS, TUN = "10.77.0.2", "10.77.0.1", "utun5"
SYSTEM = "192.168.64.1"
RESOLVER_SET = "resolver set to the lab's changed resolver"
IDLE = "disconnect result=idle"
TOKEN, QUERY_A, QUERY_B = "tok-up-1", "a-1.wgex-lab.test", "b-1.wgex-lab.test"
ROUTES = """Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.64.1       UGScg                 en0
192.168.64.0/24    link#4             UCS                   en0
192.168.64.1       aa:bb:cc:dd:ee:ff  UHLWIir               en0   1180
"""
RESOLVERS = """DNS configuration

resolver #1
  search domain[0] : lab.example
  nameserver[0] : 192.168.64.1
  if_index : 4 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.64.1
  if_index : 4 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
"""


def packet(stamp, src, sport, dst, dport, rest="UDP, length 16"):
    return f"{stamp} IP {src}.{sport} > {dst}.{dport}: {rest}"


def query(stamp, dst, name, src=ADDRESS):
    return packet(stamp, src, 5353, dst, 53, f"4242+ A? {name}. (40)")


def snapshot(routes=ROUTES, resolvers=RESOLVERS):
    return f"== routes\n{routes}== routes6\n== resolvers\n{resolvers}"


def record(profile="split", **change):
    """A passing record for the profile; keyword arguments replace whole steps."""
    spec = T.PROFILES[profile]
    full, dns = spec["full"], spec["dns"]
    allowed = "0.0.0.0/1,128.0.0.0/1" if full else "10.77.0.0/24"
    neg = (T.NEGATIVE_DESTINATION, T.NEGATIVE_PORT)
    route = "tunnel" if full else "outsideTunnel"
    # Where the system resolver's query goes without a DNS line follows the claimed route.
    dns_dst, dns_iface = (DNS, TUN) if dns else (SYSTEM, TUN if full else "en0")
    probe_up_tunnel = [packet(100.0, ADDRESS, 4000, *neg)] if full else []
    probe_up_en0 = [] if full else [packet(100.0, "192.168.64.5", 4000, *neg)]
    peer_probe = [packet(100.0, ADDRESS, 4000, *neg)] if full else []
    steps = dict(
        facts=f"facts address={ADDRESS} dns={DNS if dns else 'none'} allowed={allowed}",
        killswitch=f"killswitch value=true\n{IDLE}",
        before=snapshot(),
        down="\n".join([
            "== capture down en0", packet(50.0, "192.168.64.5", 4000, *neg),
            "== wg0 down", "payload local=none sent=tok-down-1 reply=", "udp-probe dst=203.0.113.9 port=9 sent=3"]),
        connect=f"connect result=protected iface={TUN}",
        **{"status-up": f"status phase=active protection=protected systemDNSRoute={route if not dns else 'tunnel'}"},
        **{"counters-0": f"peer handshake=1000 rx=100 tx=100 now=1010\nguest iface={TUN} ibytes=500 obytes=500"},
        up="\n".join([
            f"== capture up en0", *probe_up_en0, *([query(101.0, dns_dst, QUERY_A, "192.168.64.5")] if dns_iface == "en0" else []),
            f"== capture up {TUN}", *probe_up_tunnel, *([query(101.0, dns_dst, QUERY_A)] if dns_iface == TUN else []),
            "== wg0 up", *peer_probe, *([query(101.0, dns_dst, QUERY_A)] if dns_iface == TUN else []),
            f"payload local={ADDRESS} sent={TOKEN} reply=ack:{T.sha(TOKEN)}", f"udp-probe dst=203.0.113.9 port=9 sent=3",
            f"dns-query name={QUERY_A}", f"102.000 from={ADDRESS} token={TOKEN}"]),
        **{"counters-1": f"peer handshake=1005 rx=900 tx=800 now=1020\nguest iface={TUN} ibytes=9000 obytes=8000"},
        **{"status-resolver": f"{RESOLVER_SET}\nstatus phase=active protection=protected systemDNSRoute={route if not dns else 'tunnel'}"},
        resolver="\n".join([
            "== capture resolver en0", *([] if dns or full else [query(110.0, T.CHANGED_RESOLVER, QUERY_B, "192.168.64.5")]),
            f"== capture resolver {TUN}",
            *([query(110.0, DNS, QUERY_B)] if dns else [query(110.0, T.CHANGED_RESOLVER, QUERY_B)] if full else []),
            "== wg0 resolver", *([query(110.0, DNS, QUERY_B)] if dns else []),
            f"dns-query name={QUERY_B}"]),
        after=snapshot())
    steps.update(change)
    return "".join(f"@@ {name}\n{text}\n" for name, text in steps.items())


def failed_start_record():
    """A passing record of the failstart profile."""
    return "".join(f"@@ {n}\n{t}\n" for n, t in dict(
        facts=f"facts address={ADDRESS} dns={DNS} allowed=0.0.0.0/1,128.0.0.0/1", before=snapshot(),
        connect=f"connect result=not-protected iface=none\n{IDLE}", after=snapshot()).items())


def verdicts(profile, **change):
    checks = T.judge(profile, record(profile, **change))
    return {name: (met, detail) for name, met, detail in checks.items}


class PassingRecordsTests(unittest.TestCase):
    def test_every_profile_passes_a_record_that_shows_what_it_should(self):
        for profile in ("split", "full", "nodns", "nodns-split"):
            result = verdicts(profile)
            failing = {name: detail for name, (met, detail) in result.items() if not met}
            self.assertEqual(failing, {}, profile)

    def test_a_window_names_each_interface_once_as_the_guest_does(self):
        for profile in ("split", "full", "nodns", "nodns-split"):
            for step, text in T.split_steps(record(profile)).items():
                with self.subTest(profile=profile, step=step):
                    headings = [line for line in text.splitlines() if line.startswith("== ")]
                    self.assertEqual(len(headings), len(set(headings)), headings)

    def test_a_missing_step_is_a_failed_check_not_a_pass(self):
        broken = record("split").replace("@@ resolver\n", "@@ other\n")
        checks = T.judge("split", broken)
        self.assertTrue(checks.failed())
        self.assertIn("resolver", checks.lines()[0])


def met(profile, text):
    return {name: ok for name, ok, _ in T.judge(profile, text).items}


class ObserverFailureTests(unittest.TestCase):
    """An observer that failed proves nothing: the checks that read it fail, also those that pass when nothing is seen."""

    def fail_in(self, step, profile="split"):
        return met(profile, record(profile).replace(f"@@ {step}\n", f"@@ {step}\nFAIL tcpdump on en0 did not start\n"))

    def test_a_fail_line_fails_every_check_of_its_step(self):
        for step, names in {
            "killswitch": ("downPayloadFails", "downFarEndSilent", "downEgressIsPhysical"),
            "down": ("downPayloadFails", "downFarEndSilent", "downEgressIsPhysical"),
            "connect": ("connected",),
            "counters-1": ("handshake", "peerCountersRise", "guestCountersRise"),
            "up": ("payloadTwoWay", "egressAddress", "splitNegativeControl", "dnsInTunnel", "dnsNotOnPhysical", "dnsAtFarEnd"),
            "status-resolver": ("resolverChangeNotOnPhysical", "resolverChangeKeepsTunnelResolver"),
            "resolver": ("resolverChangeNotOnPhysical", "resolverChangeKeepsTunnelResolver"),
            "after": ("routesRestored", "resolversRestored"),
        }.items():
            with self.subTest(step=step):
                self.assertEqual({name for name, ok in self.fail_in(step).items() if not ok}, set(names))

    def test_a_disconnect_without_an_idle_acknowledgement_fails_the_tunnel_down_control(self):
        for line in ("", "disconnect result=", "FAIL command failed: guest"):
            with self.subTest(line=line):
                result = met("split", record("split").replace(IDLE, line))
                self.assertEqual({name for name, ok in result.items() if not ok}, {"downPayloadFails", "downFarEndSilent", "downEgressIsPhysical"})

    def test_a_missing_capture_is_not_an_empty_one(self):
        for window, name in (("up", "dnsNotOnPhysical"), ("resolver", "resolverChangeNotOnPhysical")):
            for block in (f"== capture {window} en0\n", f"== capture {window} {TUN}\n", f"== wg0 {window}\n"):
                with self.subTest(block=block):
                    text = record("full")
                    self.assertIn(block, text)
                    self.assertFalse(met("full", text.replace(block, ""))[name])
        self.assertFalse(met("full", record("full").replace("== wg0 down\n", ""))["downFarEndSilent"])

    def test_a_probe_that_was_not_sent_is_no_negative_control(self):
        for line in ("udp-probe dst=203.0.113.9 port=9 sent=0", ""):
            text = record("split")
            head, up = text.split("@@ up\n")
            up = up.replace("udp-probe dst=203.0.113.9 port=9 sent=3", line)
            self.assertFalse(met("split", head + "@@ up\n" + up)["splitNegativeControl"], line)

    def test_a_payload_that_was_not_tried_did_not_fail_because_the_tunnel_is_down(self):
        self.assertFalse(met("split", record("split").replace("payload local=none sent=tok-down-1 reply=\n", ""))["downPayloadFails"])

    def test_a_resolver_change_that_did_not_happen_proves_nothing(self):
        for profile in ("full", "nodns"):
            result = met(profile, record(profile).replace(RESOLVER_SET + "\n", ""))
            names = [name for name in result if name.startswith("resolverChange")]
            self.assertTrue(names)
            self.assertFalse(any(result[name] for name in names), profile)


class RepeatedBlockTests(unittest.TestCase):
    """A second block of the same capture adds to the first: no packet that fails a check is lost to a later heading."""
    PROBE = (T.NEGATIVE_DESTINATION, T.NEGATIVE_PORT)

    def test_a_packet_in_either_block_fails_its_check(self):
        for profile, heading, line, name in (
                ("full", "== capture up en0", query(101.0, SYSTEM, QUERY_A, "192.168.64.5"), "dnsNotOnPhysical"),
                ("full", "== capture resolver en0", query(110.0, SYSTEM, QUERY_B, "192.168.64.5"), "resolverChangeNotOnPhysical"),
                ("split", f"== capture up {TUN}", packet(100.0, ADDRESS, 4000, *self.PROBE), "splitNegativeControl"),
                ("split", "== wg0 up", packet(100.0, ADDRESS, 4000, *self.PROBE), "splitNegativeControl"),
                ("full", "== wg0 down", packet(50.0, ADDRESS, 4000, DNS, T.ECHO_PORT), "downFarEndSilent")):
            text = record(profile)
            self.assertEqual(text.count(heading + "\n"), 1, heading)
            for order, blocks in (("first", f"{heading}\n{line}\n{heading}\n"), ("second", f"{heading}\n{heading}\n{line}\n")):
                with self.subTest(heading=heading, packet=order):
                    result = met(profile, text.replace(heading + "\n", blocks))
                    self.assertEqual([check for check, ok in result.items() if not ok], [name])

    def test_blocks_are_joined_in_the_order_of_the_record(self):
        one, two = (packet(stamp, ADDRESS, 4000, *self.PROBE) for stamp in (1.0, 2.0))
        guest, peer = T.captures(f"== capture up en0\n{one}\n== wg0 up\n{one}\n== capture up en0\n{two}\n== wg0 up\n{two}")
        self.assertEqual([p["time"] for p in guest["en0"]], [1.0, 2.0])
        self.assertEqual([p["time"] for p in peer], [1.0, 2.0])

    def test_a_repeated_snapshot_section_still_replaces_the_earlier_one(self):
        self.assertEqual(T.sections("== routes\nold\n== resolvers\nkept\n== routes\nnew"), {"routes": ["new"], "resolvers": ["kept"]})


class BaselineTests(unittest.TestCase):
    def test_a_stale_handshake_or_flat_counters_fail(self):
        self.assertFalse(verdicts("split", **{"counters-1": "peer handshake=500 rx=900 tx=800 now=1020\nguest iface=utun5 ibytes=9000 obytes=8000"})["handshake"][0])
        flat = verdicts("split", **{"counters-1": "peer handshake=1005 rx=100 tx=800 now=1020\nguest iface=utun5 ibytes=9000 obytes=500"})
        self.assertFalse(flat["peerCountersRise"][0])
        self.assertFalse(flat["guestCountersRise"][0])

    def test_unreadable_counters_say_they_cannot_be_checked(self):
        result = verdicts("split", **{"counters-1": "FAIL wg0 has no peer"})
        self.assertIn("cannot be checked", result["handshake"][1])
        self.assertFalse(result["peerCountersRise"][0])

    def test_payload_needs_the_right_answer_and_the_peer_log(self):
        text = record("split").replace(f"ack:{T.sha(TOKEN)}", "ack:wrong")
        self.assertFalse(dict((n, m) for n, m, _ in T.judge("split", text).items)["payloadTwoWay"])
        lost = record("split").replace(f"102.000 from={ADDRESS} token={TOKEN}", "")
        self.assertFalse(dict((n, m) for n, m, _ in T.judge("split", lost).items)["payloadTwoWay"])

    def test_the_far_end_must_see_the_profile_address(self):
        text = record("split").replace(f"from={ADDRESS}", "from=192.168.64.5")
        self.assertFalse(dict((n, m) for n, m, _ in T.judge("split", text).items)["egressAddress"])


class NegativeControlTests(unittest.TestCase):
    def test_a_split_probe_that_enters_the_tunnel_fails(self):
        probe = packet(100.0, ADDRESS, 4000, T.NEGATIVE_DESTINATION, T.NEGATIVE_PORT)
        text = record("split").replace(f"== capture up {TUN}\n", f"== capture up {TUN}\n{probe}\n")
        self.assertEqual([name for name, ok in met("split", text).items() if not ok], ["splitNegativeControl"])

    def test_a_full_probe_on_en0_instead_of_the_tunnel_fails(self):
        text = record("full").replace("== capture up en0", "== capture up en0\n" + packet(100.0, "192.168.64.5", 4000, T.NEGATIVE_DESTINATION, T.NEGATIVE_PORT))
        self.assertFalse(dict((n, m) for n, m, _ in T.judge("full", text).items)["fullUsesTunnel"])

    def test_with_the_tunnel_down_the_far_end_must_stay_silent_and_the_probe_leave_on_en0(self):
        noisy = record("full").replace("== wg0 down", "== wg0 down\n" + packet(50.0, ADDRESS, 4000, "10.77.0.1", 7777))
        result = dict((n, m) for n, m, _ in T.judge("full", noisy).items)
        self.assertFalse(result["downFarEndSilent"])
        nowhere = record("full").replace("== capture down en0\n" + packet(50.0, "192.168.64.5", 4000, T.NEGATIVE_DESTINATION, T.NEGATIVE_PORT), "== capture down en0")
        self.assertFalse(dict((n, m) for n, m, _ in T.judge("full", nowhere).items)["downEgressIsPhysical"])


class RouteEvidenceTests(unittest.TestCase):
    """The AllowedIPs of the record must be exactly the routes that make the profile full or split."""
    FULL = ("0.0.0.0/1,128.0.0.0/1", "128.0.0.0/1,0.0.0.0/1", "0.0.0.0/0")
    SPLIT = ("10.77.0.0/24",)
    NEITHER = ("0.0.0.0/1", "128.0.0.0/1", "0.0.0.0/1,0.0.0.0/1", "0.0.0.0/10", "0.0.0.0/10,128.0.0.0/1", "10.0.0.0/0", "0.0.0.0/01",
               "0.0.0.0/1,", "10.77.0.0/2", "10.78.0.0/24", "10.77.0.0/24,0.0.0.0/1", "unreadable", "")

    def judged(self, profile, allowed):
        """The failed checks of a record that passes but for its AllowedIPs; None leaves the whole field out."""
        change = dict(connect=f"connect result=not-protected iface=none\n{IDLE}") if profile == "failstart" else {}
        text = record(profile, **change)
        self.assertFalse(T.judge(profile, text).failed())
        field = " allowed=" + ("0.0.0.0/1,128.0.0.0/1" if T.PROFILES[profile]["full"] else "10.77.0.0/24")
        self.assertEqual(text.count(field), 1)
        checks = T.judge(profile, text.replace(field, "" if allowed is None else " allowed=" + allowed))
        failed = [name for name, ok, _ in checks.items if not ok]
        self.assertEqual(checks.failed(), bool(failed))
        return failed

    def test_only_the_complete_routes_of_the_profile_pass(self):
        for profile, spec in T.PROFILES.items():
            right, wrong = (self.FULL, self.SPLIT) if spec["full"] else (self.SPLIT, self.FULL)
            for allowed in right:
                with self.subTest(profile=profile, allowed=allowed):
                    self.assertEqual(self.judged(profile, allowed), [])
            for allowed in (*wrong, *self.NEITHER, None):
                with self.subTest(profile=profile, allowed=allowed):
                    self.assertEqual(self.judged(profile, allowed), ["routesAsNamed"])


class DnsTests(unittest.TestCase):
    def test_a_configured_resolver_must_be_used_in_the_tunnel_and_never_on_en0(self):
        leak = record("full").replace("== capture up en0", "== capture up en0\n" + query(101.0, SYSTEM, QUERY_A, "192.168.64.5"))
        result = dict((n, m) for n, m, _ in T.judge("full", leak).items)
        self.assertFalse(result["dnsNotOnPhysical"])
        self.assertTrue(result["dnsInTunnel"])

    def test_a_query_to_another_resolver_inside_the_tunnel_is_not_the_tunnel_resolver(self):
        text = record("full").replace(f"{ADDRESS}.5353 > {DNS}.53: 4242+ A? {QUERY_A}.", f"{ADDRESS}.5353 > {SYSTEM}.53: 4242+ A? {QUERY_A}.", 1)
        self.assertFalse(dict((n, m) for n, m, _ in T.judge("full", text).items)["dnsInTunnel"])

    def test_without_a_dns_line_the_status_must_claim_a_route_and_the_queries_follow_it(self):
        silent = record("nodns", **{"status-up": "status phase=active protection=protected systemDNSRoute=none"})
        result = dict((n, m) for n, m, _ in T.judge("nodns", silent).items)
        self.assertFalse(result["dnsRouteClaimed"])
        self.assertFalse(result["dnsFollowsRoute"], "no claim, nothing to compare with")
        lying = record("nodns", **{"status-up": "status phase=active protection=protected systemDNSRoute=outsideTunnel"})
        self.assertFalse(dict((n, m) for n, m, _ in T.judge("nodns", lying).items)["dnsFollowsRoute"])

    def test_the_dns_free_run_says_the_system_resolvers_stayed_in_use(self):
        notes = T.judge("nodns-split", record("nodns-split")).notes
        self.assertTrue(any("system resolvers stay in use" in note and "system resolver" in note for note in notes), notes)

    def test_a_resolver_change_that_leaks_or_takes_over_fails(self):
        taken = record("split", resolver="\n".join(["== capture resolver en0", query(110.0, T.CHANGED_RESOLVER, QUERY_B, "192.168.64.5"),
                                                    f"== capture resolver {TUN}", "== wg0 resolver", f"dns-query name={QUERY_B}"]))
        result = dict((n, m) for n, m, _ in T.judge("split", taken).items)
        self.assertFalse(result["resolverChangeNotOnPhysical"])
        self.assertFalse(result["resolverChangeKeepsTunnelResolver"])


class RestorationTests(unittest.TestCase):
    def test_routes_left_behind_after_disconnect_fail_and_neighbour_noise_does_not(self):
        leftover = ROUTES + "0/1                utun5               USc                 utun5\n"
        self.assertFalse(verdicts("split", after=snapshot(routes=leftover))["routesRestored"][0])
        noise = ROUTES.replace("UHLWIir               en0   1180", "UHLWIir               en0   1011")
        self.assertTrue(verdicts("split", after=snapshot(routes=noise))["routesRestored"][0])

    def test_a_resolver_that_stays_changed_fails_and_reachability_noise_does_not(self):
        changed = RESOLVERS.replace("192.168.64.1", T.CHANGED_RESOLVER)
        self.assertFalse(verdicts("split", after=snapshot(resolvers=changed))["resolversRestored"][0])
        noise = RESOLVERS.replace("0x00020002", "0x00000002")
        self.assertTrue(verdicts("split", after=snapshot(resolvers=noise))["resolversRestored"][0])

    def test_an_empty_before_snapshot_cannot_pass_the_compare(self):
        result = verdicts("split", before=snapshot(routes="", resolvers=""), after=snapshot(routes="", resolvers=""))
        self.assertFalse(result["routesRestored"][0])
        self.assertIn("no routes to compare", result["routesRestored"][1])

    def test_failed_start_must_not_protect_and_must_restore(self):
        good = failed_start_record()
        self.assertFalse(T.judge("failstart", good).failed())
        refused = T.judge("failstart", good.replace("result=not-protected", "result=refused"))
        self.assertFalse(any(ok for name, ok, _ in refused.items if name not in ("profile", "routesAsNamed")), "nothing was started")
        protected = good.replace("result=not-protected", "result=protected")
        self.assertTrue(T.judge("failstart", protected).failed())
        left = good.replace("@@ after\n", "@@ after\n").replace("== resolvers\n", "== resolvers\n", 1)
        left = left[:left.rindex("@@ after")] + "@@ after\n" + snapshot(routes=ROUTES + "0/1 utun5 USc utun5\n") + "\n"
        self.assertTrue(T.judge("failstart", left).failed())


class SectionParsingTests(unittest.TestCase):
    """The judge splits a step into sections only where a check needs them."""

    def parsed(self, action):
        """The texts that `action` had split into sections, in order."""
        with mock.patch.object(T, "sections", wraps=T.sections) as sections:
            action()
        return [call.args[0] for call in sections.call_args_list]

    def test_a_check_that_needs_no_capture_parses_no_sections(self):
        steps = T.split_steps(record("split"))
        self.assertEqual(self.parsed(lambda: self.assertIsNone(T.observer_failure(steps, ("before", "after")))), [])
        steps["before"] += "\nFAIL netstat"
        self.assertEqual(self.parsed(lambda: self.assertIn("step before", T.observer_failure(steps, ("before", "after")))), [])

    def test_each_snapshot_is_split_once(self):
        # Different snapshots, so that the two steps can be told apart.
        after = snapshot(routes=ROUTES + "\n")
        for profile in T.PROFILES:
            with self.subTest(profile=profile):
                text = failed_start_record() if profile == "failstart" else record(profile)
                text = text[:text.rindex("@@ after\n")] + "@@ after\n" + after
                steps = T.split_steps(text)
                parsed = self.parsed(lambda: self.assertFalse(T.judge(profile, text).failed()))
                self.assertEqual([parsed.count(steps[step]) for step in ("before", "after")], [1, 1])

    def test_a_missing_snapshot_block_fails_only_its_own_check(self):
        for profile, suffix in (("split", "Restored"), ("failstart", "RestoredAfterFailedStart")):
            text = failed_start_record() if profile == "failstart" else record(profile)
            for kind, other in (("routes", "resolvers"), ("resolvers", "routes")):
                for step in ("before", "after"):
                    with self.subTest(profile=profile, kind=kind, step=step):
                        head, tail = text.split(f"@@ {step}\n")
                        checks = T.judge(profile, head + f"@@ {step}\n" + tail.replace(f"== {kind}\n", "== absent\n", 1))
                        result = {name: (ok, detail) for name, ok, detail in checks.items}
                        self.assertEqual(result[kind + suffix], (False, f"cannot be checked: the {kind} snapshot is missing"))
                        self.assertTrue(result[other + suffix][0])


class OutputTests(unittest.TestCase):
    def test_lines_have_the_documented_shape_and_ipv6_is_named_unverified(self):
        import io, contextlib, tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".txt") as handle:
            handle.write(record("split"))
            handle.flush()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                status = T.main(["traffic.py", "judge", "split", handle.name])
        lines = out.getvalue().splitlines()
        self.assertEqual(status, 0)
        self.assertTrue(all(line.startswith("note ") or line.endswith(": ok") or ": FAIL " in line for line in lines), lines)
        self.assertTrue(any(line.startswith("note ipv6: UNVERIFIED") for line in lines))
        self.assertFalse(any(SYSTEM in line or "192.168.64" in line for line in lines), "no network addresses in summary lines")


if __name__ == "__main__":
    unittest.main()
