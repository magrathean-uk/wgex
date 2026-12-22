# SPDX-License-Identifier: MIT
"""`just lab check exclusions` compares the pf rules and routes read before and after the UI dump. Samples are recorded
`netstat -rn` / `pfctl -sr` output from the guest (synthetic addresses)."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("exclusions_compare", Path(__file__).resolve().parents[1] / "exclusions-compare.py")
X = importlib.util.module_from_spec(spec)
spec.loader.exec_module(X)

RULES = 'block drop quick on en0 inet proto udp from any to 192.0.2.10 port = 51820\npass out quick on utun4 all flags S/SA keep state'


def read(stamp, expire_gateway="1186", expire_peer="1192", rules=RULES, routes_extra=""):
    return "\n".join([
        f"at {stamp}", "== pf anchor", rules, "== routes", "Routing tables", "", "Internet:",
        "Destination        Gateway            Flags               Netif Expire",
        "default            192.168.64.1       UGScg                 en0",
        "192.168.64.0/24    link#4             UCS                   en0      !",
        f"192.168.64.1       0:1c:42:11:22:33   UHLWIir               en0   {expire_gateway}",
        f"192.168.64.5       link#4             UHRLWIi               en0   {expire_peer}",
        f"10.20.0.7          0:1c:42:44:55:66   UHLWIi                en0 {expire_peer}", routes_extra]).rstrip("\n")


def evidence(before, after, between="AXWindow | name=WGEX | value= | desc= | id= |"):
    return f"evidence header\n\n## before the dump\n{before}\n## UI dump\n{between}\n## after the dump\n{after}\n"


class ExclusionsCompareTests(unittest.TestCase):
    def test_only_the_expire_countdown_and_stamps_differ_so_it_passes(self):
        ok, message = X.judge(evidence(read("100.100", "1186", "1192"), read("131.500", "1155", "1161")))
        self.assertTrue(ok, message)
        self.assertEqual(message, "pf rules and routes unchanged across the dump")

    def test_a_changed_rule_fails(self):
        changed = RULES.replace("51820", "51821")
        ok, message = X.judge(evidence(read("1.0"), read("2.0", rules=changed)))
        self.assertFalse(ok)
        self.assertIn("changed while the UI was dumped", message)

    def test_a_new_or_moved_route_fails_even_with_the_expire_column_ignored(self):
        for after in (read("2.0", routes_extra="10.99.0.0/24   link#9   UCS   utun4"),
                      read("2.0").replace("192.168.64.1       0:1c:42:11:22:33", "192.168.64.1       0:1c:42:11:22:34")):
            with self.subTest(after=after[-60:]):
                ok, _ = X.judge(evidence(read("1.0"), after))
                self.assertFalse(ok)

    def test_a_flag_change_on_a_neighbour_row_fails(self):
        ok, _ = X.judge(evidence(read("1.0"), read("2.0").replace("UHLWIir", "UHLWIi ")))
        self.assertFalse(ok)

    def test_a_comparison_that_cannot_be_made_fails_instead_of_passing_empty(self):
        for text in ("evidence header\n", evidence("", ""), evidence(read("1.0"), "at 2.0\n== pf anchor\nrule"),
                     evidence(read("1.0"), read("2.0"), between="x") + "FAIL the UI dump did not run\n",
                     evidence(read("1.0") + "\nFAIL pfctl anchor read", read("2.0"))):
            with self.subTest(text=text[:40]):
                ok, message = X.judge(text)
                self.assertFalse(ok)
                self.assertTrue(message)


if __name__ == "__main__":
    unittest.main()
