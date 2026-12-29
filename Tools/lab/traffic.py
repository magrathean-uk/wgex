#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Judge of `just lab traffic` (issue 9). The guest and peer scripts only observe and print; every decision about what a
run proves is made here, so it can be tested on recorded text without a VM. A check that cannot be made is a FAIL that says
so; nothing passes by default.

  traffic.py plan                              the run matrix as commands
  traffic.py variant PROFILE                   the lab profile variant the run imports (wgex-lab-<variant>)
  traffic.py judge PROFILE RAWFILE             one `name: ok` or `name: FAIL detail` line per check; exit 1 if any failed
  traffic.py normalise routes|resolvers FILE   the comparable form of a snapshot (for the restoration compare)

RAWFILE is the host script's raw record: `@@ STEP` lines, each followed by that step's guest and peer output. It holds
addresses of the lab networks and stays in the local evidence folder; judge's output holds counts and roles only.
"""
import hashlib
import re
import sys

PROFILES = {
    "split": dict(variant="default", dns=True, full=False),
    "full": dict(variant="full4", dns=True, full=True),
    "nodns": dict(variant="nodns", dns=False, full=True),
    "nodns-split": dict(variant="nodns-split", dns=False, full=False),
    "failstart": dict(variant="wrong-key", dns=True, full=True),
}
STEPS = ("facts", "killswitch", "before", "down", "connect", "status-up", "counters-0", "up", "counters-1", "resolver",
         "status-resolver", "after")
FAILSTART_STEPS = ("facts", "before", "connect", "after")
NEGATIVE_DESTINATION = "203.0.113.9"  # TEST-NET-3: outside every lab route, never answered; the probes use TTL 1 as well
NEGATIVE_PORT = 9
ECHO_PORT = 7777
TUNNEL_DNS = "10.77.0.1"
# The AllowedIPs of the lab profiles (Tools/lab/lima/peer-provision.sh). A full profile may also carry the plain default.
SPLIT_ROUTES = {"10.77.0.0/24"}
FULL_ROUTES = ({"0.0.0.0/0"}, {"0.0.0.0/1", "128.0.0.0/1"})
CHANGED_RESOLVER = "192.0.2.53"  # TEST-NET-1: the resolver the resolver-change step installs
HANDSHAKE_MAX_AGE = 180
DNS_PORTS = (53, 853)
FLOW = re.compile(r"^(\d+\.\d+) (IP6?) (\S+) > (\S+): (.*)$")
QUERY = re.compile(r"\b(?:A|AAAA|HTTPS|SVCB|ANY)\? (\S+?)\.? ")
IPV6_NOTE = "IPv6 is not available in the lab: nothing here verifies it, and no result below claims it"


def plan():
    """Every observer run for one build, as commands (the order a VM session takes)."""
    return [f"just lab traffic run --profile {name} --out DIR" for name in PROFILES]


def split_steps(text):
    """The raw record as {step: text}; text before the first marker is dropped."""
    steps, name = {}, None
    for line in text.splitlines():
        if line.startswith("@@ "):
            name = line[3:].strip()
            steps[name] = []
        elif name:
            steps[name].append(line)
    return {key: "\n".join(value) for key, value in steps.items()}


def sections(text):
    """Guest output is `== name` followed by that block's lines. A repeated capture or peer (wg0) block adds to the earlier
    one, so that no packet is lost; any other repeated section replaces it."""
    found, name = {}, None
    for line in text.splitlines():
        if line.startswith("== "):
            name = line[3:].strip()
            if name not in found or not name.startswith(("capture ", "wg0 ")):
                found[name] = []
        elif name:
            found[name].append(line)
    return found


def fields(text, prefix):
    """key=value words of the first line that starts with prefix; {} when there is none."""
    for line in text.splitlines():
        if line.startswith(prefix + " ") or line == prefix:
            return dict(word.split("=", 1) for word in line.split()[1:] if "=" in word)
    return {}


def endpoint(text):
    """tcpdump's address.port (or a bare address) as (address, port or None)."""
    if text.count(".") == 4 or (":" in text and re.search(r"\.\d+$", text)):
        address, port = text.rsplit(".", 1)
        return address, int(port)
    return text, None


def flows(text):
    """Packets of `tcpdump -nn -tt` text as dicts; lines that are not IP packets are skipped."""
    found = []
    for line in text.splitlines():
        match = FLOW.match(line.strip())
        if not match:
            continue
        stamp, family, source, destination, rest = match.groups()
        src, sport = endpoint(source)
        dst, dport = endpoint(destination)
        proto = "tcp" if rest.startswith("Flags [") else "icmp" if rest.startswith("ICMP") else "udp"
        found.append(dict(time=float(stamp), family=family, src=src, sport=sport, dst=dst, dport=dport, proto=proto, rest=rest))
    return found


def captures(text):
    """{interface: flows} of a window's `== capture LABEL IFACE` blocks, and the peer's `== wg0 LABEL` packets."""
    guest, peer = {}, []
    for name, lines in sections(text).items():
        words = name.split()
        if words[:1] == ["capture"] and len(words) == 3:
            guest.setdefault(words[2], []).extend(flows("\n".join(lines)))
        elif words[:1] == ["wg0"]:
            peer.extend(flows("\n".join(lines)))
    return guest, peer


def queries(packets, name):
    """The packets that are a DNS query for `name` (to port 53 or 853)."""
    name = name.lower()
    return [p for p in packets if p["dport"] in DNS_PORTS and (m := QUERY.search(p["rest"] + " ")) and m.group(1).lower() == name]


def role(address, context):
    """What an address is, without printing it: the lab's names for the few that matter."""
    if address == context.get("tunnelDns"):
        return "tunnel resolver"
    if address == CHANGED_RESOLVER:
        return "changed resolver"
    if address in context.get("systemResolvers", ()):
        return "system resolver"
    return "other address"


def system_resolvers(snapshot_text):
    """The nameserver addresses of a `resolvers` snapshot."""
    return sorted(set(re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", snapshot_text)))


# The restoration compare.

def normalise_routes(text):
    """The routing table without what changes by itself: cloned neighbour entries (W), counters and expiry. Sorted
    (destination, gateway, flags, interface) lines."""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] in ("Destination", "Routing", "Internet:", "Internet6:"):
            continue
        destination, gateway, flags, netif = parts[:4]
        if "W" in flags or not re.fullmatch(r"[A-Za-z0-9]+", flags) or not re.fullmatch(r"[a-z]+[0-9]+", netif):
            continue
        rows.append(" ".join((destination, gateway, flags, netif)))
    return sorted(rows)


KEPT = re.compile(r"^\s*(nameserver\[\d+\]|domain|search domain\[\d+\]|if_index|flags|order)\s*:")


def normalise_resolvers(text):
    """`scutil --dns` as sorted resolver blocks of their stable lines (reachability and notify keys change by themselves)."""
    blocks, current, scoped = [], None, False
    for line in text.splitlines():
        if "scoped queries" in line:
            scoped = True
        if re.match(r"^resolver #\d+", line):
            current = [("scoped" if scoped else "default")]
            blocks.append(current)
        elif current is not None and KEPT.match(line):
            current.append(re.sub(r"\s+", " ", line.strip()))
    return sorted(";".join(block) for block in blocks)


def compare(before, after, kind):
    """(ok, detail): the two snapshots normalised alike. The detail names counts only."""
    normal = normalise_routes if kind == "routes" else normalise_resolvers
    one, two = normal(before), normal(after)
    if not one:
        return False, f"the before snapshot has no {kind} to compare"
    if one == two:
        return True, f"{len(one)} {kind} entries identical before and after"
    gone, added = [x for x in one if x not in two], [x for x in two if x not in one]
    return False, f"{len(gone)} {kind} entries missing after, {len(added)} left over (lines are in the raw record)"


# Checks.

def observer_failure(steps, names, captures=()):
    """Why the text of these steps proves nothing, or None: a FAIL line of an observer in one of them, or no capture block in
    the last one for an interface in `captures` (wg0 is the peer's). No block is a capture that never ran, not an empty one."""
    for name in names:
        if any(line.startswith("FAIL") for line in steps[name].splitlines()):
            return f"an observer failed in step {name} (the FAIL line is in the raw record)"
    if not captures:
        return None
    blocks = sections(steps[names[-1]])
    absent = [i for i in captures if (f"wg0 {names[-1]}" if i == "wg0" else f"capture {names[-1]} {i}") not in blocks]
    return f"no capture of {', '.join(absent)} in step {names[-1]}" if absent else None


class Checks:
    def __init__(self):
        self.items, self.notes, self.blocked = [], [], None

    def reading(self, steps, *names, captures=()):
        """The checks added from here on read these steps; when an observer failed there, none of them can be made."""
        self.blocked = observer_failure(steps, names, captures)

    def add(self, name, met, detail):
        if self.blocked:
            self.cannot(name, self.blocked)
            return
        self.items.append((name, bool(met), detail))

    def cannot(self, name, why):
        self.items.append((name, False, "cannot be checked: " + why))

    def lines(self):
        return [f"{name}: ok" if met else f"{name}: FAIL {detail}" for name, met, detail in self.items] + ["note " + n for n in self.notes]

    def failed(self):
        return any(not met for _, met, _ in self.items)


def sha(token):
    return hashlib.sha256(token.encode()).hexdigest()


def window(step):
    """What one window's text holds: capture flows, the probe and DNS lines, the payload reply, the echo log."""
    guest, peer = captures(step)
    log = [dict(word.split("=", 1) for word in line.split()[1:] if "=" in word) for line in step.splitlines()
           if re.match(r"^\d+\.\d+ from=", line)]
    payload = fields(step, "payload")
    qnames = [line.split("=", 1)[1].strip() for line in step.splitlines() if line.startswith("dns-query name=")]
    return dict(guest=guest, peer=peer, echo=log, payload=payload, qnames=qnames, text=step)


def seen_on(guest, iface, destination, port, protocol="udp"):
    return [p for p in guest.get(iface, []) if p["dst"] == destination and p["dport"] == port and p["proto"] == protocol]


def reached_idle(step):
    """Whether the guest acknowledged in this step that the tunnel was idle after `down`; silence is no acknowledgement."""
    return fields(step, "disconnect").get("result") == "idle"


def probe_sent(win):
    """Whether the guest says that at least one datagram of the outside probe was sent in this window."""
    sent = fields(win["text"], "udp-probe").get("sent", "")
    return sent.isdigit() and int(sent) > 0


def judge_routes(checks, allowed, spec):
    """The AllowedIPs of the imported profile, as whole routes: exactly those that make a lab profile full or split."""
    if not allowed:
        checks.cannot("routesAsNamed", "the record does not name the AllowedIPs")
        return
    routes = set(allowed.split(","))
    found = "full" if routes in FULL_ROUTES else "split" if routes == SPLIT_ROUTES else "neither the full nor the split lab routes"
    wanted = "full" if spec["full"] else "split"
    checks.add("routesAsNamed", found == wanted, f"AllowedIPs are {found}, the variant says {wanted}")


def judge(profile, raw):
    """The checks of one run as a Checks object. `raw` is the host script's record."""
    spec, steps, checks = PROFILES[profile], split_steps(raw), Checks()
    wanted = FAILSTART_STEPS if profile == "failstart" else STEPS
    missing = [step for step in wanted if step not in steps]
    if missing:
        checks.cannot("record", "steps missing from the record: " + ", ".join(missing))
        return checks
    checks.reading(steps, "facts")
    facts = fields(steps["facts"], "facts")
    address, dns = facts.get("address", ""), facts.get("dns", "")
    expect_dns = spec["dns"]
    if not address or (dns == "none") == expect_dns:
        checks.add("profile", False, f"the imported profile does not match the variant (dns line {dns or 'unreadable'})")
        return checks
    checks.add("profile", True, f"variant {spec['variant']}: {'DNS line' if expect_dns else 'no DNS line'}, "
               f"{'full' if spec['full'] else 'split'} routes ({facts.get('allowed', '?')})")
    judge_routes(checks, facts.get("allowed", ""), spec)
    if profile == "failstart":
        return failed_start(steps, checks)
    context = dict(tunnelDns=dns if expect_dns else None, systemResolvers=system_resolvers(steps["before"]))
    connect = fields(steps["connect"], "connect")
    iface = connect.get("iface", "")
    status = fields(steps["status-up"], "status")
    checks.reading(steps, "connect", "status-up")
    checks.add("connected", connect.get("result") == "protected" and status.get("protection") == "protected",
               f"connect result {connect.get('result', 'missing')}, status protection {status.get('protection', 'missing')}")
    if not re.fullmatch(r"utun\d+", iface):
        checks.cannot("tunnelInterface", "the tunnel interface is not named in the record")
        return checks
    # The echo server of every window is started in the killswitch step, and the tunnel is taken down there.
    checks.reading(steps, "killswitch", "down", captures=("en0", "wg0"))
    if not reached_idle(steps["killswitch"]):
        checks.blocked = checks.blocked or "the record does not show that the tunnel was idle before the tunnel-down control"
    judge_down(checks, window(steps["down"]), spec, address)
    up = window(steps["up"])
    checks.reading(steps, "counters-0", "counters-1")
    judge_counters(checks, steps, iface)
    checks.reading(steps, "up")
    judge_payload(checks, up, address)
    checks.reading(steps, "status-up", "up", captures=("en0", iface, "wg0"))
    judge_negative(checks, up, spec, iface, address)
    judge_dns(checks, "dns", up, iface, status, spec, context)
    checks.reading(steps, "status-resolver", "resolver", captures=("en0", iface, "wg0"))
    if not any(line.startswith("resolver set ") for line in steps["status-resolver"].splitlines()):
        checks.blocked = checks.blocked or "the record does not show that the system resolver was changed"
    judge_resolver_change(checks, window(steps["resolver"]), iface, fields(steps["status-resolver"], "status"), spec, context)
    checks.reading(steps, "before", "after")
    judge_restoration(checks, steps, "Restored")
    return checks


def judge_restoration(checks, steps, suffix):
    """The routes and resolvers after the run against those before it."""
    before, after = sections(steps["before"]), sections(steps["after"])
    for kind in ("routes", "resolvers"):
        if kind not in before or kind not in after:
            checks.cannot(kind + suffix, f"the {kind} snapshot is missing")
        else:
            checks.add(kind + suffix, *compare("\n".join(before[kind]), "\n".join(after[kind]), kind))


def judge_counters(checks, steps, iface):
    """Handshake and counters (the peer's own `wg show`, an observer outside the app)."""
    zero, one = fields(steps["counters-0"], "peer"), fields(steps["counters-1"], "peer")
    try:
        handshake, now = int(one["handshake"]), int(one["now"])
        age = now - handshake
        checks.add("handshake", handshake > 0 and 0 <= age <= HANDSHAKE_MAX_AGE, f"the peer's latest handshake is {age} s old (limit {HANDSHAKE_MAX_AGE})")
    except (KeyError, ValueError):
        checks.cannot("handshake", "the peer's wg counters are unreadable")
    try:
        rx, tx = int(one["rx"]) - int(zero["rx"]), int(one["tx"]) - int(zero["tx"])
        checks.add("peerCountersRise", rx > 0 and tx > 0, f"peer received {rx} bytes and sent {tx} bytes during the window")
    except (KeyError, ValueError):
        checks.cannot("peerCountersRise", "the peer's counters before or after are unreadable")
    g0, g1 = fields(steps["counters-0"], "guest"), fields(steps["counters-1"], "guest")
    try:
        sent, received = int(g1["obytes"]) - int(g0["obytes"]), int(g1["ibytes"]) - int(g0["ibytes"])
        checks.add("guestCountersRise", sent > 0 and received > 0, f"{iface} carried {sent} bytes out and {received} bytes in")
    except (KeyError, ValueError):
        checks.cannot("guestCountersRise", "the guest interface counters are unreadable")


def judge_payload(checks, up, address):
    """The two-way payload and the egress address."""
    token, reply = up["payload"].get("sent", ""), up["payload"].get("reply", "")
    checks.add("payloadTwoWay", bool(token) and reply == "ack:" + sha(token) and any(e.get("token") == token for e in up["echo"]),
               "the peer logged the token and the guest read the peer's answer" if token and reply == "ack:" + sha(token) else
               "no matching answer for the token the guest sent (or the peer never logged it)")
    seen = {e.get("from") for e in up["echo"] if e.get("token") == token}
    checks.add("egressAddress", seen == {address} and up["payload"].get("local") == address,
               f"the far end saw the tunnel address of the profile ({len(seen)} address seen, guest source {'matches' if up['payload'].get('local') == address else 'differs'})")


def judge_negative(checks, up, spec, iface, address):
    """A destination outside every lab route: through the tunnel on a full profile, never through it on a split one."""
    if not probe_sent(up):
        checks.cannot("fullUsesTunnel" if spec["full"] else "splitNegativeControl", "the record does not show that the probe was sent")
        return
    in_tunnel = seen_on(up["guest"], iface, NEGATIVE_DESTINATION, NEGATIVE_PORT)
    on_en0 = seen_on(up["guest"], "en0", NEGATIVE_DESTINATION, NEGATIVE_PORT)
    at_peer = [p for p in up["peer"] if p["dst"] == NEGATIVE_DESTINATION and p["dport"] == NEGATIVE_PORT and p["src"] == address]
    if spec["full"]:
        checks.add("fullUsesTunnel", in_tunnel and at_peer and not on_en0,
                   f"probe outside the lab routes: {len(in_tunnel)} in the tunnel, {len(at_peer)} at the far end from the tunnel address, {len(on_en0)} on en0")
    else:
        where = "left on en0" if on_en0 else "was held back by policy (seen nowhere)"
        checks.add("splitNegativeControl", not in_tunnel and not at_peer,
                   f"probe outside the split routes: {len(in_tunnel)} in the tunnel, {len(at_peer)} at the far end; it {where}")


def judge_down(checks, down, spec, address):
    """The same probes with the tunnel down: the payload fails, nothing reaches the far end, the probe leaves on en0."""
    on_en0 = seen_on(down["guest"], "en0", NEGATIVE_DESTINATION, NEGATIVE_PORT)
    at_peer = [p for p in down["peer"] if p["src"] == address]
    if down["payload"].get("sent"):
        checks.add("downPayloadFails", not down["payload"].get("reply") and not down["echo"],
                   "with the tunnel down the echo server is out of reach and logged nothing")
    else:
        checks.cannot("downPayloadFails", "the record does not show that the payload was tried")
    checks.add("downFarEndSilent", not at_peer, f"{len(at_peer)} packets from the tunnel address reached the far end while the tunnel was down")
    checks.add("downEgressIsPhysical", bool(on_en0), f"the probe left on en0 {len(on_en0)} times with the tunnel down (the egress address differs from the tunnel run)")


def dns_where(window_, iface, qname, context):
    """(packets on the tunnel interface, packets on en0, roles of the destinations seen) for one query name."""
    tunnel, physical = queries(window_["guest"].get(iface, []), qname), queries(window_["guest"].get("en0", []), qname)
    roles = sorted({role(p["dst"], context) for p in tunnel + physical})
    return tunnel, physical, roles


def judge_dns(checks, prefix, win, iface, status, spec, context):
    qname = win["qnames"][0] if win["qnames"] else None
    if not qname:
        checks.cannot(prefix + "Query", "no DNS query was sent in this window")
        return
    tunnel, physical, roles = dns_where(win, iface, qname, context)
    at_peer = queries(win["peer"], qname)
    if spec["dns"]:
        checks.add(prefix + "InTunnel", tunnel and all(p["dst"] == TUNNEL_DNS for p in tunnel),
                   f"{len(tunnel)} queries on the tunnel interface to the tunnel resolver ({', '.join(roles) or 'none seen'})")
        checks.add(prefix + "NotOnPhysical", not physical, f"{len(physical)} queries for the probe name left on en0")
        checks.add(prefix + "AtFarEnd", bool(at_peer), f"{len(at_peer)} queries reached the far end through the tunnel")
        return
    route = status.get("systemDNSRoute", "none")
    checks.add(prefix + "RouteClaimed", route in ("tunnel", "outsideTunnel"),
               f"wgex status systemDNSRoute is {route}; a DNS-free profile must say where the system resolvers are routed")
    checks.notes.append(f"{prefix}: this profile has no DNS line; the system resolvers stay in use; queries went to: {', '.join(roles) or 'nowhere seen'}")
    if route == "tunnel":
        checks.add(prefix + "FollowsRoute", bool(tunnel) and not physical, f"status says tunnel: {len(tunnel)} queries in the tunnel, {len(physical)} on en0 ({', '.join(roles)})")
    elif route == "outsideTunnel":
        checks.add(prefix + "FollowsRoute", bool(physical) and not tunnel, f"status says outside the tunnel: {len(physical)} queries on en0, {len(tunnel)} in the tunnel ({', '.join(roles)})")
    else:
        checks.cannot(prefix + "FollowsRoute", "the status makes no route claim to compare with")


def judge_resolver_change(checks, win, iface, status, spec, context):
    """A resolver change while connected: a configured tunnel resolver stays the destination and nothing leaves on en0."""
    if not win["qnames"]:
        checks.cannot("resolverChange", "no DNS query was sent after the change")
        return
    if spec["dns"]:
        tunnel, physical, roles = dns_where(win, iface, win["qnames"][0], context)
        checks.add("resolverChangeNotOnPhysical", not physical, f"{len(physical)} queries left on en0 after the system resolver changed")
        checks.add("resolverChangeKeepsTunnelResolver", tunnel and all(p["dst"] == TUNNEL_DNS for p in tunnel),
                   f"after the change the queries went to: {', '.join(roles) or 'nowhere seen'}")
    else:
        context = dict(context, systemResolvers=list(context.get("systemResolvers", ())) + [CHANGED_RESOLVER])
        judge_dns(checks, "resolverChange", win, iface, status, spec, context)


def failed_start(steps, checks):
    """A start that cannot complete (the wrong-key profile): never protected, and nothing is left behind after `down`."""
    connect = fields(steps["connect"], "connect")
    checks.reading(steps, "before", "connect", "after")
    if connect.get("result") == "refused":
        checks.blocked = checks.blocked or "the connect command was refused, so no start was attempted"
    if not reached_idle(steps["connect"]):
        checks.blocked = checks.blocked or "the record does not show that the tunnel was idle after the failed start"
    checks.add("startFailed", connect.get("result") == "not-protected",
               f"connect result {connect.get('result', 'missing')} (the tunnel must not reach protected with a wrong key)")
    judge_restoration(checks, steps, "RestoredAfterFailedStart")
    return checks


def main(argv):
    if len(argv) == 2 and argv[1] == "plan":
        print("\n".join(plan()))
        return 0
    if len(argv) == 3 and argv[1] == "variant" and argv[2] in PROFILES:
        print(PROFILES[argv[2]]["variant"])
        return 0
    if len(argv) == 4 and argv[1] == "judge" and argv[2] in PROFILES:
        with open(argv[3], encoding="utf-8") as handle:
            checks = judge(argv[2], handle.read())
        print("\n".join(checks.lines()))
        print(f"note ipv6: UNVERIFIED {IPV6_NOTE}")
        return 1 if checks.failed() else 0
    if len(argv) == 4 and argv[1] == "normalise" and argv[2] in ("routes", "resolvers"):
        with open(argv[3], encoding="utf-8") as handle:
            text = handle.read()
        print("\n".join(normalise_routes(text) if argv[2] == "routes" else normalise_resolvers(text)))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
