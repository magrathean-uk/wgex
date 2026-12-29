# SPDX-License-Identifier: MIT
"""The guest helper of the cutover rehearsal (cutover-supplements.sh), run on this host against fake system tools: a read
that fails is never a confirmed absence, neither in the manual recovery drill nor in the teardown of the unrelated fixtures.

The tables the tools print are files that the fake commands change. Every read is logged with its number among the reads of
that kind, so a test can repeat an action with exactly one read failing. Nothing here touches the machine's own network."""
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

GUEST = Path(__file__).resolve().parents[1] / "tart/guest"
PROFILE = "0A1B2C3D-0000-4000-8000-000000000108"
BOOT = "0A1B2C3D-0000-4000-8000-0000000000B0"
ADDRESS = "10.77.0.2"
DONE = "drill: anchor empty, reference released, address, canary and DNS key absent, job booted out"

UTUN_ROUTE = "10.77.0/24 utun4 USc utun4\n"
CANARY_ROUTE = "192.0.2.1 192.168.64.1 UGHS2I en0\n"
FIXTURE_ROUTE = "198.51.100.7 192.168.64.1 UGHSI en0\n"
TABLES = {
    "routes": "Destination Gateway Flags Netif Expire\ndefault 192.168.64.1 UGScg en0\n" + UTUN_ROUTE + CANARY_ROUTE,
    "references": "TOKENS:\nPID Process Name TOKEN TIMESTAMP\n4242 pfctl 9001 0 days 00:00:10\n",
    "interfaces": "en0: flags=8863 mtu 1500\n\tinet 192.168.64.7 netmask 0xffffff00\n",
    "rules": "block drop quick all\n",
    "dns": "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 10.77.0.1\n  }\n}\n",
}

# One program for every tool. A line in `failing` names a read (kind and number) that prints nothing and exits 1; a line in
# `stuck` names a change that reports success and does nothing, so that its resource remains.
TOOL = r"""#!/bin/bash
tool="${0##*/}"
cd "$STATE" || exit 99
reads() {
  local number
  printf '%s\n' "$1" >>calls
  number="$(grep -c -x -F -- "$1" calls)"
  printf '%s %s\n' "$1" "$number" >>reads
  if grep -q -x -F -- "$1 $number" failing; then exit 1; fi
}
changes() { ! grep -q -x -F -- "$1" stuck || exit 0; }
drop() { awk "$2" "$1" >"$1.next" && mv "$1.next" "$1"; }
case "$tool $*" in
  'sudo -n '*) shift; exec "$@" ;;
  'sleep '*) ;;
  'sysctl -n kern.bootsessionuuid') echo "$BOOT" ;;
  'perl '*) cat journal ;;
  'plutil -extract '*) python3 -I "$TOOLS/field.py" "$2" journal ;;
  'netstat -rn' | 'netstat -rn -f inet') reads "$tool $*"; cat routes ;;
  'ifconfig -a') reads "$tool $*"; cat interfaces ;;
  'pfctl -s References') reads "$tool $*"; cat references ;;
  'pfctl -a com.apple/wgex -sr') reads "$tool $*"; cat rules ;;
  'pfctl -a com.apple/wgex -F all') changes rules; : >rules ;;
  'pfctl -X '*) changes references; drop references "\$3 != \"$2\"" ;;
  'route -n delete -net '*) changes routes; drop routes "\$NF != \"$6\"" ;;
  'route -n delete -host '*) changes "$4"; drop routes "\$1 != \"$4\"" ;;
  'launchctl bootout '*) ;;
  'launchctl print '*)
    echo print >>prints
    number="$(grep -c . prints)"
    code="$(sed -n "${number}p" jobs)"
    exit "${code:-$(tail -n 1 jobs)}"
    ;;
  'scutil ')
    input="$(cat)"
    case "$input" in
      remove*) changes dns; : >dns ;;
      show*) reads 'scutil show'; cat dns ;;
    esac
    ;;
  *) echo "unexpected: $tool $*" >&2; exit 98 ;;
esac
"""
FIELD = """import json, sys
value = json.load(open(sys.argv[2]))
try:
    for part in sys.argv[1].split("."):
        value = value[int(part)] if isinstance(value, list) else value[part]
except (KeyError, IndexError):
    sys.exit(1)
print(value)
"""
NAMES = ("sudo", "sleep", "sysctl", "perl", "plutil", "netstat", "ifconfig", "pfctl", "route", "launchctl", "scutil")


class SupplementsHarness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.stage, self.state, self.tools = self.root / "stage", self.root / "state", self.root / "tools"
        self.cutover = self.root / "labuser/lab/cutover"
        for directory in (self.stage, self.state, self.tools, self.cutover):
            directory.mkdir(parents=True)
        for name in NAMES:
            (self.tools / name).write_text(TOOL)
            (self.tools / name).chmod(0o755)
        (self.tools / "field.py").write_text(FIELD)
        (self.stage / "guard.sh").write_text("guest_guard() { :; }\n")
        source = (GUEST / "cutover-supplements.sh").read_text()
        # Every absolute tool path goes to the fakes; none may be left that could reach this host's own tools.
        source = re.sub(r"(?<![\w/])/(?:usr/)?s?bin/(" + "|".join(NAMES) + r")\b", r"\1", source)
        self.assertEqual(re.findall(r"(?<![\w!])/(?:usr/)?s?bin/\w+", source), ["/usr/bin/chflags"] * 2)
        self.assertEqual(source.count("/Users/*/lab/cutover"), 1)
        (self.stage / "script.sh").write_text(source.replace("/Users/*/lab/cutover", f"{self.root}/*/lab/cutover"))
        self.reset()

    def reset(self, **tables):
        """The guest before the action, with no fault; a keyword replaces one table or file."""
        for path in list(self.state.iterdir()) + list(self.stage.glob("unrelated.*")):
            path.unlink()
        resource = dict(generation=7, identity=dict(name="utun4"), dnsKey=f"State:/Network/Service/{PROFILE}/DNS",
                        routes=[dict(destination="10.77.0.0", prefixLength=24, interfaceName="utun4")],
                        canaryRoute=dict(identity=dict(name="en0"), router="192.168.64.1"))
        journal = dict(generation=7, pfToken="9001", pfTokenPID=4242, pfBootSession=BOOT, cutover=dict(profileID=PROFILE),
                       resources=[resource])
        files = dict(TABLES, journal=json.dumps(journal), jobs="113\n", failing="", stuck="", calls="", reads="", prints="")
        for name, text in {**files, **tables}.items():
            (self.state / name).write_text(text)
        (self.cutover / "address").write_text(ADDRESS + "\n")

    def run_action(self, *args):
        env = dict(PATH=f"{self.tools}:/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin", STATE=str(self.state),
                   TOOLS=str(self.tools), BOOT=BOOT, TMPDIR=str(self.root))
        result = subprocess.run(["/bin/bash", str(self.stage / "script.sh"), *args], env=env, capture_output=True, text=True,
                                timeout=60, check=False)
        self.assertNotIn("unexpected:", result.stderr)
        return result

    def reads(self):
        return (self.state / "reads").read_text().splitlines()


class ManualDrillTests(SupplementsHarness):
    def drill(self):
        return self.run_action("manual-drill", PROFILE, str(self.cutover))

    def assert_refused(self, result, message=None):
        self.assertNotEqual(result.returncode, 0, message)
        self.assertNotIn("drill:", result.stdout, message)

    def test_successful_empty_reads_and_an_absent_job_pass(self):
        # After the drill's own steps the anchor, the DNS key and, here, every other table read back empty.
        self.reset(interfaces="")
        result = self.drill()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[-1], DONE)
        self.assertEqual((self.state / "rules").read_text() + (self.state / "dns").read_text(), "")
        self.assertNotIn("9001", (self.state / "references").read_text())

    def test_each_failed_read_stops_the_drill(self):
        self.assertEqual(self.drill().returncode, 0)
        reads = self.reads()
        # The final checks: the anchor, the references, both halves of the address check, the canary and the DNS key.
        self.assertEqual(reads[-6:], ["pfctl -a com.apple/wgex -sr 1", "pfctl -s References 2", "ifconfig -a 1", "netstat -rn 1",
                                      "netstat -rn -f inet 3", "scutil show 1"])
        for read in reads:
            with self.subTest(read=read):
                self.reset(failing=read + "\n")
                self.assert_refused(self.drill(), read)
                self.assertEqual(self.reads()[-1], read, "the drill stops at the failed read")

    def test_an_unreadable_or_empty_address_record_stops_the_drill(self):
        (self.cutover / "address").write_text("")
        self.assert_refused(self.drill(), "an empty address matches nothing")
        self.reset()
        (self.cutover / "address").unlink()
        self.assert_refused(self.drill())

    def test_the_job_is_absent_only_at_status_113(self):
        for jobs, passes in (("113\n0\n", False), ("113\n1\n", False), ("113\n113\n", True),  # the final check
                             ("0\n", False), ("1\n", False), ("0\n1\n113\n", True)):  # the wait after the bootout
            with self.subTest(jobs=jobs.split()):
                self.reset(jobs=jobs)
                result = self.drill()
                if passes:
                    self.assertEqual((result.returncode, result.stdout.splitlines()[-1]), (0, DONE), result.stderr)
                else:
                    self.assert_refused(result)

    def test_a_remaining_resource_fails(self):
        remaining = {
            "anchor rule": dict(stuck="rules\n"),
            "pf reference": dict(stuck="references\n"),
            "canary route": dict(stuck="192.0.2.1\n"),
            "DNS key": dict(stuck="dns\n"),
            "address on an interface": dict(interfaces=f"utun5: flags=8051\n\tinet {ADDRESS} --> {ADDRESS} netmask 0xffffffff\n"),
            "address in the routes": dict(routes=f"{ADDRESS}%utun5 link#9 UHS lo0\n"),
        }
        for name, change in remaining.items():
            with self.subTest(resource=name):
                self.reset(**change)
                self.assert_refused(self.drill(), name)


class UnrelatedFixtureTests(SupplementsHarness):
    RECORDS = ("unrelated.router", "unrelated.token")

    def fixture(self, **tables):
        """Both fixtures in place, with the records that unrelated-up leaves."""
        self.reset(**{"routes": TABLES["routes"] + FIXTURE_ROUTE, **tables})
        (self.stage / "unrelated.router").write_text("192.168.64.1\n")
        (self.stage / "unrelated.token").write_text("9001\n")

    def records(self):
        return tuple(name for name in self.RECORDS if (self.stage / name).exists())

    def test_teardown_removes_the_fixtures_and_then_the_records(self):
        self.fixture()
        result = self.run_action("unrelated-down")
        self.assertEqual((result.returncode, result.stdout), (0, "unrelated=down\n"), result.stderr)
        self.assertEqual(self.records(), ())
        self.assertNotIn("198.51.100.7", (self.state / "routes").read_text())
        self.assertNotIn("9001", (self.state / "references").read_text())
        self.assertEqual(self.run_action("unrelated-down").returncode, 0, "a second teardown has nothing left to do")

    def test_teardown_accepts_successful_empty_reads(self):
        self.fixture(routes="", references="")
        self.assertEqual(self.run_action("unrelated-down").returncode, 0)
        self.assertEqual(self.records(), ())

    def test_teardown_keeps_the_records_after_each_failed_read(self):
        self.fixture()
        self.assertEqual(self.run_action("unrelated-down").returncode, 0)
        reads = self.reads()
        self.assertEqual(reads, ["netstat -rn -f inet 1", "netstat -rn -f inet 2", "pfctl -s References 1", "pfctl -s References 2"])
        for read in reads:
            with self.subTest(read=read):
                self.fixture(failing=read + "\n")
                result = self.run_action("unrelated-down")
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("unrelated=down", result.stdout)
                self.assertEqual(self.records(), self.RECORDS)
                # The next teardown finishes from the records.
                (self.state / "failing").write_text("")
                self.assertEqual(self.run_action("unrelated-down").returncode, 0)
                self.assertEqual(self.records(), ())
                self.assertNotIn("198.51.100.7", (self.state / "routes").read_text())
                self.assertNotIn("9001", (self.state / "references").read_text())

    def test_teardown_keeps_the_records_of_a_remaining_fixture(self):
        for stuck in ("198.51.100.7", "references"):
            with self.subTest(stuck=stuck):
                self.fixture(stuck=stuck + "\n")
                self.assertNotEqual(self.run_action("unrelated-down").returncode, 0)
                self.assertEqual(self.records(), self.RECORDS)

    def test_the_check_tells_a_failed_read_from_an_absent_fixture(self):
        route, reference = "netstat -rn -f inet 1\n", "pfctl -s References 1\n"
        for tables, line in (({}, "route=present reference=present"), (dict(routes=""), "route=absent reference=present"),
                             (dict(references=""), "route=present reference=absent"),
                             (dict(failing=route), "route=unknown reference=present"),
                             (dict(failing=reference), "route=present reference=unknown")):
            with self.subTest(line=line):
                self.fixture(**tables)
                result = self.run_action("unrelated-check")
                self.assertEqual(result.stdout, f"unrelated {line}\n")
                self.assertEqual(result.returncode == 0, not tables)


if __name__ == "__main__":
    unittest.main()
