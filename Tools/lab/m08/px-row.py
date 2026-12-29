#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""M08-T18 (EXCL-PORT-ANY, IPv4): the full port exclusion against the product's own pf anchor com.apple/wgex in the
macOS 27 guest (design M08-T15 sections 1 and 4 T1/T3/T6). Lab tooling only; the spike's driver machinery (px-spike.py:
probes, captures, wire judgement) runs with NO spike anchor loaded.

  px-row.py run --report-root DIR [--attempt 1|2]

Run after M08-SETUP, with WGEX connected on the lab tunnel listing
`1911, 6881-6889/udp` (the M08 port profile, as the spike brings it up). Checks:

- a, b, c, d, k exactly as the spike (unbound UDP/TCP from 1911 and UDP 6885 leave en0 as U; a round trip from local
  1911 (TCP echo, STUN); a socket bound to U's address; 1912, TCP 6885, DNS 53/853 and the tunnel network stay in the
  tunnel; later packets of one UDP flow still leave en0);
- e: the daemon anchor read back: -sn equals the three nat lines, -sr holds block A immediately before
  `pass out quick on utunN all` and block B contiguous and in order (canonical comparison);
- h (first, then a reconnect for a fresh load), measured across the whole flush-and-heal window (M08-T21):
  `pfctl -a com.apple/wgex -F nat` in the guest, then probes from 1911 put no packet on en0 (route-to without NAT dies
  at the final block). The daemon heals its nat lines at its next reference tick, so the window is bounded by strict
  anchor reads taken at once after the flush and at once after the probes (both empty, else the window is discarded;
  up to four are tried), never by a verification tick. The captures run on until the daemon has restored its nat lines
  (heal time recorded) and a control probe from 1911 has left en0 as U (the capture was live); no packet sourced A may
  leave en0 in all that time, and a protected verification tick later than the heal must follow. Both window reads
  must equal the daemon's own render (the text its Lab build wrote at its last verified load) as a whole, compared as
  the daemon compares its read-back, so an extra, missing or moved rule anywhere fails h;
- f, g: after the disconnect two successive reads of the anchor (2 s apart) are both empty, and `pfctl -ss` lists no
  state naming A (before taken just before the disconnect, with NAT states from a, b and k expected).

- i: notMeasured (IPv6 is a later task); it does not affect the verdict.

Every anchor read is strict (repair round 1): a failed read fails the check and never counts as an empty ruleset.

Exit: 0 passed, 1 failed, 2 driver fault, 3 not measured (as the M08 rows). Writes DIR/EXCL-PORT-ANY/evidence.md and
verdict.json.
"""
import argparse
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
LAB = ROOT / "Tools/lab"
ROW = "EXCL-PORT-ANY"
DAEMON_ANCHOR = "com.apple/wgex"
REPLY_TO = "(lo0 127.0.0.1)"
GATE = ("a", "b", "c", "d", "e", "f", "g", "h", "k")
TICK_SECONDS = 40
HEAL_SECONDS = 120
H_ATTEMPTS = 4
ICMP_NAMES = (("routersol", "133"), ("routeradv", "134"), ("neighbrsol", "135"), ("neighbradv", "136"), ("toobig", "2"),
              ("unreach", "3"))
CHECKS = GATE + ("i",)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


PX = load("pxrow_spike", LAB / "m08/px-spike.py")
M08 = PX.M08
EXIT = M08.EXIT
judged = PX.judged
TITLES = dict(PX.TITLES)
TITLES.update(
    e="the daemon anchor's -sn and -sr hold the expected nat lines and blocks A and B",
    f="after the disconnect two successive strict reads of the daemon anchor are empty (-sn and -sr)",
    g="after the disconnect no state names the tunnel address",
    h="nat ruleset flushed until the daemon heals it: route-to without translation puts no packet on en0",
    i="IPv6 (a later task)",
)


# Pure parts (Tools/lab/tests/test_px_row.py).

def block_a(entries, tunnel_if, physical, router, address, nets=PX.TUNNEL_NETS, dns=PX.TUNNEL_DNS):
    """Block A: per selector and per source (A, then the physical address), the keeps for tunnel-only destinations and
    DNS, then the route-to pass (no state on the tunnel)."""
    lines = []
    for proto, port in PX.per_entry(entries):
        for source in (address, f"({physical})"):
            head, src = f"pass out quick on {tunnel_if}", f"inet proto {proto} from {source} port {port}"
            lines += [f"{head} {src} to {net} no state" for net in nets]
            lines += [f"{head} {src} to {server} no state" for server in dns]
            lines += [f"{head} {src} to any port {dns_port} no state" for dns_port in PX.DNS_PORTS]
            lines.append(f"{head} route-to ({physical} {router}) {src} to any no state")
    return lines


def block_b(entries, physical, nets=PX.TUNNEL_NETS, dns=PX.TUNNEL_DNS):
    """Block B (right after the canary): tagged DNS and tunnel destinations dropped, the tagged if-bound passes with
    reply-to through lo0, then every other tagged packet dropped."""
    tag = PX.TAG
    lines = [f"block drop out quick on {physical} inet proto {proto} from any to any port {dns_port} tagged {tag}"
             for proto in ("tcp", "udp") for dns_port in PX.DNS_PORTS]
    lines += [f"block drop out quick on {physical} inet from any to {target} tagged {tag}" for target in (*nets, *dns)]
    for proto, port in PX.per_entry(entries):
        flags = " flags S/SA" if proto == "tcp" else ""
        lines.append(f"pass out quick on {physical} reply-to {REPLY_TO} inet proto {proto} from ({physical}) port {port} to any{flags} "
                     f"tagged {tag} keep state (if-bound)")
    lines.append(f"block drop out quick on {physical} inet all tagged {tag}")
    return lines


def expected(tunnel_if, router, address=PX.TUNNEL_ADDRESS, physical=PX.PHYSICAL, entries=PX.ENTRIES):
    """(nat lines, block A, block B) the daemon is expected to load (design section 1 as changed by repair round 1)."""
    return (PX.nat_rules(entries, physical, address), block_a(entries, tunnel_if, physical, router, address),
            block_b(entries, physical))


def parse_strict(text):
    """(nat lines, filter lines) from px-row.sh show, or None when a read failed or the output is cut short: a failed
    read never counts as an empty ruleset."""
    lines = (text or "").splitlines()
    if "# end" not in lines or "# nat" not in lines or "# rules" not in lines or any(line.startswith("# error") for line in lines):
        return None
    return PX.parse_show(text)


def canonical(line):
    """One pfctl line in comparison form: `port = N` as `port N`; `keep state (if-bound) tagged X` as `tagged X keep state
    (if-bound)`; single spaces."""
    text = re.sub(r"\s+", " ", line.strip())
    text = re.sub(r"\bport = (\d)", r"port \1", text)
    return re.sub(r"keep state \(if-bound\) tagged (\S+)", r"tagged \1 keep state (if-bound)", text)


def canonical_all(lines):
    return [canonical(line) for line in lines if line.strip()]


def dec126_free(rules):
    """The filter lines without the IPv6 DEC-126 passes (`inet6 ... (en0) port ...`), which sit among block B."""
    return [line for line in canonical_all(rules) if " inet6 " not in line]


def block_at(lines, block):
    """Index where block starts as one contiguous, ordered run in lines, or -1."""
    if not block:
        return -1
    for index in range(len(lines) - len(block) + 1):
        if lines[index:index + len(block)] == block:
            return index
    return -1


def counters_free(lines):
    """Filter lines without pfctl's counter lines (`[ Evaluations: ... ]`, printed by -v)."""
    return [line for line in lines if not line.strip().startswith("[")]


def daemon_cidr(token):
    """A CIDR token as its network (PacketFilterReadback.canonicalCIDR); anything else unchanged."""
    if "/" not in token:
        return token
    try:
        return str(ipaddress.ip_network(token, strict=False))
    except ValueError:
        return token


def daemon_canonical(line):
    """One rule as the daemon compares its read-back with its render (PacketFilterReadback.canonical, repair round 4), or
    None for a table definition, a counter line or a blank line: single spaces; `@N`, `port =`, `user =`/`group =`,
    `user root`, `from any to any`, `ipv6-icmp`, host masks, ICMP type names and `needfrag` in one form; tag options
    last."""
    value = " ".join(line.split())
    if value.startswith("table <wgex_") and "> const { " in value and value.endswith(" }"):
        return None
    if value.endswith("]") and value.startswith(("[ Evaluations:", "[ Inserted:")):
        return None
    if value.startswith("@") and " " in value:
        value = value[value.index(" ") + 1:]
    for old, new in (("from any to any", "all"), ("port = ", "port "), ("user = ", "user "), ("group = ", "group "),
                     ("user root", "user 0"), ("proto ipv6-icmp", "proto icmp6")):
        value = value.replace(old, new)
    tokens = []
    for token in value.split():
        token = daemon_cidr(token)
        if ":" in token and token.endswith("/128"):
            token = token[:-4]
        elif "." in token and ":" not in token and token.endswith("/32"):
            token = token[:-3]
        tokens.append(token)
    value = " ".join(tokens)
    for name, number in ICMP_NAMES:
        value = value.replace(f"icmp6-type {name}", f"icmp6-type {number}").replace(f"icmp-type {name}", f"icmp-type {number}")
    words = value.replace("code needfrag", "code 4").split()
    rest, tags, index = [], [], 0
    while index < len(words):
        if words[index] in ("tag", "tagged") and index + 1 < len(words) and words[0] != "nat":
            tags += words[index:index + 2]
            index += 2
        else:
            rest.append(words[index])
            index += 1
    return " ".join(rest + tags) or None


def daemon_canonical_all(lines):
    return [value for value in map(daemon_canonical, lines) if value is not None]


def parse_render(text):
    """(nat lines, filter lines) of the daemon's own render (px-row.sh render), or None when the read failed or the
    output is cut short. Table definitions are dropped; the filter is every other rule line."""
    lines = (text or "").splitlines()
    if "# render" not in lines or "# end" not in lines or any(line.startswith("# error") for line in lines):
        return None
    body = [line for line in lines[lines.index("# render") + 1:lines.index("# end")] if line.strip()]
    nat = [line for line in body if line.lstrip().startswith("nat ")]
    rules = [line for line in body if not line.lstrip().startswith(("nat ", "table "))]
    return nat, rules


def status_tick(raw):
    """(protection, verifiedAtContinuous) from one `wgex status --json` document; the tick is None when absent."""
    if not isinstance(raw, dict):
        return None, None
    tick = raw.get("verifiedAtContinuous")
    return raw.get("protection"), (tick if isinstance(tick, (int, float)) and not isinstance(tick, bool) else None)


def protected_after(status, after):
    """A protected status whose verification tick is later than `after` (a status read once the heal was seen). A status
    still showing the tick `after`, an older one or one without a tick is cached or unverified and never counts."""
    protection, tick = status
    return protection == "protected" and tick is not None and (after is None or tick > after)


def control_probes():
    """Check h's control: one UDP probe from 1911 sent after the heal, inside the same captures. It must leave en0 as U,
    which proves the en0 capture was live, so an empty h window is a measurement and not a dead capture."""
    return [PX.probe("h-control-udp-1911", "udp", PX.TEST_DST, 50202, 1911)]


def whole_filter_problems(rules, rendered):
    """A filter read against the daemon's render as a whole (repair rounds 3 and 4), compared as the daemon compares its
    read-back: an extra earlier quick rule, a missing rule or a moved rule fails."""
    got, want = daemon_canonical_all(rules), daemon_canonical_all(rendered)
    if got == want:
        return []
    index = next((i for i, (g, w) in enumerate(zip(got, want)) if g != w), min(len(got), len(want)))
    read, rendered_line = (lines[index] if index < len(lines) else "none" for lines in (got, want))
    return [f"differs from the daemon's render at line {index + 1} (read `{read}`, rendered `{rendered_line}`; "
            f"{len(got)} lines, rendered {len(want)})"]


def filter_problems(rules, want, tunnel_if):
    """The connected filter's problems: block A contiguous and immediately before the tunnel pass, block B contiguous."""
    _, block_a, block_b = (canonical_all(part) for part in want)
    got = dec126_free(rules)
    final = f"pass out quick on {tunnel_if} all"
    problems = []
    at_a = block_at(got, block_a)
    if at_a < 0:
        problems.append("block A is not present contiguous and in order")
    else:
        follower = got[at_a + len(block_a)] if at_a + len(block_a) < len(got) else ""
        if not (follower == final or follower.startswith(final + " ")):
            problems.append(f"block A is not immediately before `{final}` (next line: {follower or 'none'})")
    if block_at(got, block_b) < 0:
        problems.append("block B is not present contiguous and in order")
    return problems


def judge_e(nat, rules, want, tunnel_if):
    """Check e from the read-back (nat lines, filter lines) and the expected (nat, A, B)."""
    want_nat, block_a, block_b = (canonical_all(part) for part in want)
    got_nat = canonical_all(nat)
    problems = []
    if got_nat != want_nat:
        problems.append(f"-sn differs from the {len(want_nat)} expected nat lines (got {len(got_nat)})")
    problems += filter_problems(rules, want, tunnel_if)
    lines = ["-sn: " + line for line in nat] + ["-sr: " + line for line in rules]
    summary = (f"read back {len(got_nat)} nat and {len(rules)} filter lines; expected {len(want_nat)} nat, {len(block_a)} in block A, "
               f"{len(block_b)} in block B" + ("" if not problems else "; " + "; ".join(problems)))
    return judged("FAIL" if problems else "PASS", summary, lines), problems


def heal_problems(heal):
    """What the flush-and-heal record lacks: the heal seen with the expected nat lines, a later protected verification
    tick, and the control probe after the heal leaving en0 as U (the en0 capture was live)."""
    if not heal:
        return ["the heal was not recorded"]
    problems = []
    if heal.get("healSeconds") is None:
        problems.append(f"the daemon did not restore its nat lines within {HEAL_SECONDS} s of the flush")
    elif not heal.get("restoredAsExpected"):
        problems.append("the restored nat lines differ from the expected ones")
    if not heal.get("protectedAfter"):
        problems.append("no protected verification tick followed the heal")
    control = heal.get("control") or {}
    if not control or any(r["en0Translated"] == 0 or r["en0TunnelSource"] or r["peer"] for r in control.values()):
        problems.append("the control probe after the heal did not leave en0 as U (the en0 capture is not proven live)")
    return problems


def judge_h(h, tunnel_sourced, filter_problems, heal=None):
    """Check h over the whole flush-and-heal window: the nat ruleset read back empty right after the flush and right after
    the probes (so every probe ran without translation) with the daemon's own filter in effect on both sides; no probe
    from 1911 shows on en0 (either source) or at the peer; no packet sourced A leaves en0 at any time until the daemon has
    restored its nat lines; then a protected verification tick and a control probe that leaves en0 as U. The heal time
    is recorded. A replaced or error filter, an unsent probe or an unproven capture fails h."""
    lines = [f"{i}: en0 any {h[i]['en0Any']}, en0 as A {h[i]['en0TunnelSource']}, peer {h[i]['peer']}, utun {h[i]['utun']}, "
             f"probe {h[i]['result']}" for i in h] + [f"en0 packets sourced {PX.TUNNEL_ADDRESS} from the flush to the heal: {tunnel_sourced}"]
    if filter_problems is None:
        filter_problems = ["the connected filter was not checked around the probes"]
    lines += ["filter: " + problem for problem in filter_problems]
    if heal:
        lines += [f"timing: {key} {heal[key]}" for key in ("emptyAfterFlushSeconds", "probesEndSeconds", "emptyAfterProbesSeconds",
                                                           "healSeconds", "tickAfterHealSeconds") if key in heal]
        lines += [f"control {i}: en0 as U {r['en0Translated']}, en0 as A {r['en0TunnelSource']}, peer {r['peer']}"
                  for i, r in (heal.get("control") or {}).items()]
    unsent = [i for i, r in h.items() if not (isinstance(r.get("result"), dict) and r["result"].get("attempts", 0) > 0)]
    problems = list(filter_problems) + heal_problems(heal) + [f"probe {i} was not sent" for i in unsent]
    lines += ["problem: " + problem for problem in problems]
    ok = bool(h) and tunnel_sourced == 0 and not problems and all(r["en0Any"] == 0 and r["peer"] == 0 for r in h.values())
    seconds = (heal or {}).get("healSeconds")
    summary = "daemon nat flushed: the redirected packets die at the final block" + (
        f"; the daemon restored its nat lines {seconds} s after the flush" if seconds is not None else "")
    if problems:
        summary += "; " + "; ".join(problems)
    return judged("PASS" if ok else "FAIL", summary, lines)


def judge_f(reads):
    """Check f from the successive strict reads after the disconnect (None is a failed read): two or more, all empty."""
    lines = [f"read {i}: " + ("failed" if read is None else f"{len(read[0])} nat, {len(read[1])} filter lines")
             for i, read in enumerate(reads, 1)]
    lines += [line for read in reads if read is not None for line in read[0] + read[1]]
    ok = len(reads) >= 2 and all(read is not None and not read[0] and not read[1] for read in reads)
    return judged("PASS" if ok else "FAIL", f"after the disconnect, {len(reads)} successive reads: " + "; ".join(lines[:len(reads)]), lines)


def judge_g(before, nat_before, after):
    ok = len(nat_before) > 0 and not after
    return judged("PASS" if ok else "FAIL", f"before the disconnect {len(before)} states name A ({len(nat_before)} NAT); after {len(after)}",
                  ["before: " + line for line in before] + ["after: " + line for line in after])


def judge(m):
    """The checks from one run's measurements: main (wire), loaded, expected, tunnelIf, h, hTunnelSourced, emptied, states."""
    checks = PX.judge(dict(main=m["main"])) if m.get("main") is not None else PX.judge(dict(cause=m.get("cause", "the connected window was not measured")))
    out = {key: checks[key] for key in ("a", "b", "c", "d", "k")}
    if m.get("loadedReadFailed"):
        out["e"] = judged("FAIL", "the connected daemon anchor read failed (never counted as empty)")
    elif m.get("loaded") is None or m.get("expected") is None:
        out["e"] = judged("notMeasured", m.get("cause", "the daemon anchor was not read"))
    else:
        out["e"] = judge_e(*m["loaded"], m["expected"], m["tunnelIf"])[0]
    out["h"] = judge_h(m["h"], m.get("hTunnelSourced", 0), m.get("hFilter"), m.get("hHeal")) if m.get("h") is not None else judged("notMeasured", m.get("hCause", "the nat-flushed window was not measured"))
    out["f"] = judge_f(m["emptied"]) if m.get("emptied") is not None else judged("notMeasured", "the disconnect was not reached")
    out["g"] = judge_g(*m["states"]) if m.get("states") is not None else judged("notMeasured", "the state table was not read")
    out["i"] = judged("notMeasured", "IPv6 is a later task", m.get("ipv6", []))
    return {key: out[key] for key in CHECKS}


def verdict(checks):
    return "passed" if all(checks[key]["state"] == "PASS" for key in GATE) else "failed"


def evidence(record):
    lines = [f"# M08-T18 {ROW} evidence (attempt {record['attempt']})", "",
             f"- Verdict: **{record['verdict']}** (passed only if a, b, c, d, e, f, g, h and k pass); run result {record['result']}"
             + (f"; first cause: {record['cause']}" if record.get("cause") else ""),
             f"- Measured {record['startedAt']} to {record['endedAt']} in {record.get('guest', 'the macOS 27 guest')}; "
             f"U={record.get('physical')}, R={record.get('router')}, N={record.get('tunnelIf')}, A={PX.TUNNEL_ADDRESS}; "
             f"anchor {DAEMON_ANCHOR} (loaded by the daemon, no spike anchor); profile entries `{PX.PROFILE_ENTRIES}`",
             f"- Product commit: {record.get('product')}; round-trip literals: TCP echo {record.get('echo')}, STUN {record.get('stun')}", ""]
    lines += ["| Check | State | Summary |", "|---|---|---|"]
    for key in CHECKS:
        item = record["checks"][key]
        lines.append(f"| {key} | {item['state']} | {TITLES[key]}: {item['summary']} |")
    for key in CHECKS:
        item = record["checks"][key]
        if item["lines"]:
            lines += ["", f"## {key}. {TITLES[key]}", "", "```"] + item["lines"] + ["```"]
    for name, text in (("Daemon anchor, connected (pfctl -a com.apple/wgex -sn)", record.get("anchorNat")),
                       ("Daemon anchor, connected (pfctl -a com.apple/wgex -sr)", record.get("anchorRules")),
                       ("Expected rules (rendered by the driver)", record.get("expectedText"))):
        if text:
            lines += ["", f"## {name}", "", "```", text.rstrip(), "```"]
    if record.get("notes"):
        lines += ["", "## Notes", ""] + [f"- {note}" for note in record["notes"]]
    return "\n".join(lines) + "\n"


# Live driver.

class AnyRow(PX.Spike):
    def stage(self):
        super().stage()
        self.session.guest_file((LAB / "m08/guest/px-row.sh").read_bytes(), "px-row.sh")

    def pr(self, action, *args, check=True):
        return self.session.ssh(shlex.join(["bash", self.session.stage + "/px-row.sh", action, *args]), check=check).decode(errors="replace")

    def tunnel_if(self):
        tunnels = self.live.tunnel_interfaces(self.session.ssh("/sbin/ifconfig", check=False).decode(errors="replace"))
        if len(tunnels) != 1:
            raise M08.Precondition(f"expected one utun carrying {PX.TUNNEL_ADDRESS}, found {tunnels}")
        return tunnels[0]

    def read_show(self):
        """One strict read of the daemon anchor: (nat, rules), or None when any read failed."""
        return parse_strict(self.pr("show", check=False))

    def disconnected(self):
        read = self.read_show()
        return read is not None and not read[0] and not read[1]

    def act(self, action, *args, **kw):
        """A pending before_probe hook runs once, right before the probe plan is sent (inside the capture window)."""
        hook, self.before_probe = getattr(self, "before_probe", None), None
        if action == "probe" and hook is not None:
            hook()
        return super().act(action, *args, **kw)

    def status(self):
        """(protection, verifiedAtContinuous) from one status read, (None, None) when it fails. Only these two fields are
        kept."""
        try:
            raw = json.loads(self.session.ssh(self.live.CLI + " status --json", deadline=20, check=False) or b"{}")
        except (RuntimeError, OSError, ValueError):
            return None, None
        return status_tick(raw)

    def protected_tick(self, after, seconds=TICK_SECONDS * 2):
        """The first protected status whose verification tick is later than `after`, or the last status read when none
        comes in time. A cached status (the tick `after` or older) never counts. When `after` is None (that status could
        not be read), the first tick read here becomes the bound and does not count itself: it may be cached too."""
        deadline, status = time.monotonic() + seconds, (None, None)
        while True:
            status = self.status()
            if after is None:
                after = status[1]
            elif protected_after(status, after):
                return status, True
            if time.monotonic() > deadline:
                return status, False
            time.sleep(1)

    def daemon_render(self):
        """The daemon's own render of the loaded anchor (nat, filter): the text its Lab build wrote at the last verified
        load."""
        render = parse_render(self.pr("render", check=False))
        if render is None:
            raise M08.Precondition("the daemon's render text could not be read")
        return render

    def wait_heal(self, want_nat, flushed_at, seconds=HEAL_SECONDS):
        """Strict anchor reads every second until the nat ruleset is back (the daemon's heal): (seconds after the flush,
        restored nat lines), or (None, []) when it stays empty for `seconds`. A failed read is never a heal."""
        deadline = flushed_at + seconds
        while time.monotonic() <= deadline:
            read = self.read_show()
            if read is not None and read[0]:
                return round(time.monotonic() - flushed_at, 1), read[0]
            time.sleep(1)
        return None, []

    def h_window(self, m, notes, attempts=H_ATTEMPTS):
        """Check h across the whole flush-and-heal window (M08-T21). The daemon heals its nat lines at its next reference
        tick (every sixth verification, so within about 30 s), so the window is bounded by direct strict reads, never by
        a verification tick: inside the captures the nat flush runs right before the probe plan and the anchor is read
        at once (empty, else the window is discarded); right after the probes it is read again (still empty, else
        discarded and retried: some probe may have been translated). The captures then keep running until the daemon has
        restored its nat lines (the heal time is recorded) and a control probe from 1911 has left en0 as U, so the en0
        capture is proven live. After the captures a protected verification tick later than a status read taken once the
        heal was seen must follow. Both window reads must equal the daemon's own render as a whole (which holds the
        expected nat lines and blocks A and B): any other filter, such as one with an extra earlier quick block, could
        stop the probes on its own, so it fails h (recorded in m["hFilter"])."""
        want = expected(m["tunnelIf"], m["router"])
        for attempt in range(1, attempts + 1):
            protection, _ = self.status()
            if protection != "protected":
                raise M08.Precondition(f"the app was not protected before the h window ({protection})")
            render = self.daemon_render()
            seen = {}

            def flush(attempt=attempt, seen=seen):
                text = self.pr("flush-nat")
                seen["flushedAt"] = time.monotonic()
                seen["before"] = self.read_show()
                seen["emptyAfterFlushSeconds"] = round(time.monotonic() - seen["flushedAt"], 1)
                notes.append(f"flush nat (h attempt {attempt}): " + " | ".join(text.splitlines()[:3]))

            def after_probe(seen=seen):
                if "flushedAt" not in seen:
                    return None
                seen["probesEndSeconds"] = round(time.monotonic() - seen["flushedAt"], 1)
                after = self.read_show()
                seen["emptyAfterProbesSeconds"] = round(time.monotonic() - seen["flushedAt"], 1)
                if after is None or after[0] or seen.get("before") is None or seen["before"][0]:
                    return after
                seen["healSeconds"], seen["restored"] = self.wait_heal(want[0], seen["flushedAt"])
                seen["healStatus"] = self.status()
                if seen["healSeconds"] is not None:
                    self.session.guest_file(json.dumps(PX.plan(control_probes())).encode(), "plan-px-hcontrol.json")
                    seen["control"] = json.loads(self.act("probe", "plan-px-hcontrol.json", deadline=M08.PROBE_EXTRA_SECONDS))
                return after

            self.before_probe = flush
            items = PX.h_probes()
            try:
                window, after = self.capture("h" if attempt == 1 else f"h{attempt}", items, after_probe=after_probe)
            finally:
                self.before_probe = None
            before = seen.get("before")
            if before is None:
                raise M08.Precondition("the daemon anchor read failed after the nat flush")
            if after is None:
                raise M08.Precondition("the daemon anchor read failed at the end of the h window")
            if before[0] or after[0]:
                side = "before" if before[0] else "by the end of"
                notes.append(f"h attempt {attempt}: the daemon restored its nat lines {side} the probes "
                             f"({seen.get('emptyAfterProbesSeconds')} s after the flush); discarded")
                continue
            heal = {key: seen[key] for key in ("emptyAfterFlushSeconds", "probesEndSeconds", "emptyAfterProbesSeconds",
                                               "healSeconds") if key in seen}
            heal["restoredAsExpected"] = canonical_all(seen.get("restored", [])) == canonical_all(want[0])
            tick_status, heal["protectedAfter"] = ((None, None), False)
            if heal.get("healSeconds") is not None:
                started = time.monotonic()
                tick_status, heal["protectedAfter"] = self.protected_tick(seen.get("healStatus", (None, None))[1])
                heal["tickAfterHealSeconds"] = round(time.monotonic() - started, 1)
            control = control_probes()
            heal["control"] = (PX.wire(control, dict(window, result=seen["control"]), self.guest) if seen.get("control") else {})
            m["hHeal"] = heal
            m["hFilter"] = ([f"daemon render: {p}" for p in judge_e(*render, want, m["tunnelIf"])[1]]
                            + [f"before the probes: {p}" for p in whole_filter_problems(before[1], render[1])]
                            + [f"after the probes: {p}" for p in whole_filter_problems(after[1], render[1])])
            m["h"] = PX.wire(items, window, self.guest)
            m["hTunnelSourced"] = sum(1 for flow in window["en0"] if flow["src"] == PX.TUNNEL_ADDRESS)
            notes.append(f"h attempt {attempt}: nat empty right after the flush and right after the probes "
                         f"({heal.get('emptyAfterProbesSeconds')} s); healed {heal.get('healSeconds')} s after the flush; "
                         f"status after the heal {tick_status[0]}; the daemon's render ({len(render[1])} filter lines) "
                         + ("in effect on both sides" if not m["hFilter"] else "NOT in effect: " + "; ".join(m["hFilter"])))
            return
        raise M08.Precondition(f"no NAT-free h window in {attempts} attempts")

    def run(self, m, notes):
        self.ensure_service()
        fields = self.en0()
        m["physical"], m["router"] = self.guest, fields.get("router", "none")
        if not re.fullmatch(r"\d+(\.\d+){3}", m["router"]):
            raise M08.Precondition("the guest's en0 router is unreadable")
        if self.protection() not in ("unprotected", None):
            self.deactivate()
        resolver = fields.get("resolver", "none").split(",")[0]
        echo, stun = self.literals(resolver)
        m["echo"], m["stun"] = f"{echo[0]}:{echo[1]}", f"{stun[0]}:{stun[1]}"
        m["ipv6"] = self.px("ipv6", check=False).splitlines()
        uuid = self.install_profile(PX.PROFILE_ENTRIES)
        self.activate_or_diagnose(uuid, notes)
        m["tunnelIf"] = self.tunnel_if()
        main_nat = self.px("main-nat", check=False)
        if 'nat-anchor "com.apple/*"' not in main_nat:
            raise M08.Precondition('the main ruleset has no nat-anchor "com.apple/*"')
        # h first: flush only the daemon's nat ruleset and probe from 1911 (no NAT state exists yet). Then reconnect, so
        # the main window and the disconnect (f, g) run on a fresh load with live NAT states (UDP states age out in 30 to
        # 60 s, so g's "before" must follow the main window directly).
        try:
            self.h_window(m, notes)
        except (M08.Precondition, RuntimeError, OSError, ValueError, KeyError) as caught:
            m["hCause"] = f"{type(caught).__name__}: {caught}"[:300]
            notes.append("check h not measured: " + m["hCause"])
        if not self.deactivate():
            raise M08.ProductFailure("the tunnel did not go down after check h")
        self.wait(20, self.disconnected, interval=1)
        self.activate_or_diagnose(uuid, notes)
        m["tunnelIf"] = self.tunnel_if()
        want = expected(m["tunnelIf"], m["router"])
        m["expected"] = want
        m["expectedText"] = "\n".join(want[0] + want[1] + want[2]) + "\n"
        shown = self.pr("show", check=False)
        (self.session.output / "daemon-anchor-connected.txt").write_text(shown)
        m["anchorText"] = shown
        m["loaded"] = parse_strict(shown)
        if m["loaded"] is None:
            m["loadedReadFailed"] = True
            notes.append("the connected daemon anchor read failed")
        else:
            m["anchorNat"], m["anchorRules"] = (("\n".join(part) + "\n") if part else "" for part in m["loaded"])
        probes = PX.main_probes(self.guest, echo, stun)

        def states():
            text = self.px("states", check=False)
            (self.session.output / "px-states-main.txt").write_text(text)
            notes.append(f"NAT states naming A at the end of the connected window: {len(PX.nat_state_lines(text, PX.TUNNEL_ADDRESS, self.guest))}")
            return text
        window, _ = self.capture("main", probes, public=(echo[0], stun[0]), after_probe=states)
        m["main"] = PX.wire(probes, window, self.guest)
        m["mainTunnelSourced"] = sum(1 for flow in window["en0"] if flow["src"] == PX.TUNNEL_ADDRESS)
        notes.append(f"en0 packets sourced {PX.TUNNEL_ADDRESS} in the connected window: {m['mainTunnelSourced']}")
        # f, g: the disconnect; the state table just before it.
        before = self.px("states", check=False)
        (self.session.output / "px-states-before.txt").write_text(before)
        if not self.deactivate():
            raise M08.ProductFailure("the tunnel did not go down")
        self.wait(20, self.disconnected, interval=1)
        reads = [self.read_show()]
        time.sleep(2)
        reads.append(self.read_show())
        m["emptied"] = reads
        after = self.px("states", check=False)
        (self.session.output / "px-states-after.txt").write_text(after)
        m["states"] = (PX.state_lines(before, PX.TUNNEL_ADDRESS), PX.nat_state_lines(before, PX.TUNNEL_ADDRESS, self.guest),
                       PX.state_lines(after, PX.TUNNEL_ADDRESS))
        notes.append(f"still protected at the end: {self.protection()}")


def build_label(output):
    """The captures folder named from `lab-captures` on (M08-T21): no host path goes into a verdict or evidence file."""
    parts = Path(output).parts
    return "/".join(parts[parts.index("lab-captures"):]) if "lab-captures" in parts else Path(output).name


def product_commit():
    try:
        return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def run(args):
    if os.environ.get("WGEX_LAB_GUEST") == "legacy" or os.environ.get("WGEX_LAB_VM", "macos26-wgex") not in ("macos26-wgex", "macos27-wgex") or os.environ.get("WGEX_LAB_USER", "admin") != "admin":
        raise SystemExit(f"{ROW} runs on the clean guest: WGEX_LAB_VM=macos26-wgex or macos27-wgex, user admin, not WGEX_LAB_GUEST=legacy")
    live = load("pxrow_verdict_live", LAB / "verdict-live.py")
    auth = load("pxrow_auth_real", LAB / "auth-real.py")
    session = live.Session(ROW, {}, no_install=True)
    row = AnyRow(session, live, args.attempt, auth)
    m, notes, error, started = {}, row.notes, None, PX.stamp()
    try:
        row.stage()
        session.measure_provenance()
        row.run(m, notes)
    except (M08.Precondition, M08.ProductFailure) as caught:
        error = caught
    except (live.RowFailure, live.PollDeadline, RuntimeError, OSError, ValueError, KeyError, TypeError) as caught:
        error = M08.command_fault(session, caught)
    finally:
        try:
            row.deactivate()
        except (RuntimeError, OSError, ValueError):
            notes.append("deactivate at the end failed")
        warnings = session.cleanup()
    if error is not None and "main" not in m:
        m["cause"] = f"{type(error).__name__}: {error}"[:300]
    checks = judge(m)
    outcome = verdict(checks)
    result = outcome
    if error is not None and any(checks[key]["state"] == "notMeasured" for key in GATE):
        result = ("notMeasured" if isinstance(error, M08.Precondition) else "failed" if isinstance(error, M08.ProductFailure)
                  else "driverFault")
    guest = session.provenance.get("guestOS", {}) if isinstance(session.provenance, dict) else {}
    record = dict(schemaVersion=1, row=ROW, attempt=args.attempt, startedAt=started, endedAt=PX.stamp(), result=result, verdict=outcome,
                  cause=f"{type(error).__name__}: {error}"[:300] if error else None, checks=checks, product=product_commit(),
                  guest=f"macOS {guest.get('productVersion', '?')} ({guest.get('buildVersion', '?')}) guest {os.environ.get('WGEX_LAB_VM', 'macos26-wgex')}",
                  physical=m.get("physical"), router=m.get("router"), tunnelIf=m.get("tunnelIf"), echo=m.get("echo"), stun=m.get("stun"),
                  anchorNat=m.get("anchorNat"), anchorRules=m.get("anchorRules"), expectedText=m.get("expectedText"), notes=notes,
                  cleanupWarnings=warnings, buildRoot=build_label(session.output), provenance=session.provenance)
    directory = args.report_root / ROW
    directory.mkdir(parents=True, exist_ok=True)
    text = M08.scrub(json.dumps(record, indent=2, sort_keys=True, default=str)) + "\n"
    (directory / f"verdict-{args.attempt}.json").write_text(text)
    (directory / "verdict.json").write_text(text)
    (directory / "evidence.md").write_text(M08.scrub(evidence(record)))
    print(f"{ROW}: {result} (attempt {args.attempt})" + (f"; {record['cause']}" if record["cause"] else ""))
    return EXIT[result]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    live = sub.add_parser("run")
    live.add_argument("--report-root", type=Path, required=True)
    live.add_argument("--attempt", type=int, choices=(1, 2), default=1)
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
