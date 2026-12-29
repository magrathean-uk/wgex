#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""M04-T43 routed-endpoint repro: a full-tunnel profile whose endpoint is NOT on-link to the guest.

The lab's own endpoint (192.168.64.1:51820, the `just lab relay` hop on the vmnet gateway) is on-link, so the guest's
interface route keeps it on en0 whatever the tunnel's 0/1 and 128/1 routes do. In routed mode this script runs a second
user-space relay on the host's own en0 address (read at run time) and a spare port, forwarding to wg-peer
192.168.64.12:51820; the guest reaches that address only through its default gateway, exactly as a remote VPS. No host
route, pf, interface or DNS change; the relay is stopped by its recorded pid.

usage: routed-endpoint.sh [--mode routed|control] [--window SECONDS] [--port PORT] [--report DIR] [--experiment host|scoped]
       routed-endpoint.sh relay LISTEN_ADDR PORT STATS_FILE     (internal: the routed hop)

Preconditions (installs nothing): the clean guest macos26-wgex (or another named by WGEX_LAB_VM) running a Lab build with the service registered and approved, the
app running, wg-peer up with the full4 fixture (`just lab peer up --variant full4`), the lab relay running and the
full4 file copied (`just lab profile full4`). The profile wgex-lab-routed is the full4 fixture with only its Endpoint
replaced (control: the fixture's own endpoint), imported idle through Review on every run in place of an earlier one
(each `peer up` makes new keys, which a stored import does not show), then started with `wgex up`. Samples before
connect, right after, +10 s and +30 s; the verdict at +WINDOW.

Exit 0 green: wg-peer's latest handshake for the client advanced (the responder records one only when the first transport
packet arrives), its rx kept growing after the +10 s sample (keepalive 25 and the ping guarantee traffic) and the ping
through the tunnel at +10 s got replies. Exit 1 red: the host's symptom, initiation(s) reached wg-peer and then nothing
more (no rx after +10 s and no ping reply). Exit 2: lab fault (no initiation reached wg-peer, setup failed) or
inconclusive (only one of the two signals, such as a working tunnel whose ping is filtered, or no readable ping summary:
a ping that was not measured is not a ping without replies).
Env: WGEX_LAB_VM etc. default to the clean macos26-wgex guest (admin user, snapshot ready); set them for another guest.
"""
import argparse
import importlib.util
import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LAB = ROOT / "Tools/lab"
TUNNEL = "wgex-lab-routed"
PEER_TARGET = ("192.168.64.12", 51820)
INITIATION = 148
SAMPLES = (("before", None), ("connect", 0), ("t+10", 10), ("t+30", 30))
# The clean guest by default; another guest is chosen with the usual WGEX_LAB_* variables (setdefault below keeps them).
LAB_ENV = dict(WGEX_LAB_VM="macos26-wgex", WGEX_LAB_USER="admin", WGEX_LAB_SNAPSHOT="ready")
PEER_DUMP = ("set -eu; sudo -n wg show wg0 dump | tail -n +2 | "
             "awk '{print \"peer endpoint=\" $3 \" handshake=\" $5 \" rx=\" $6 \" tx=\" $7}'")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def route_added(output, ip):
    """True only for route(8)'s own success line for this host: `add host IP: gateway ROUTER`. A refusal (File exists:
    the guest already held a matching route, or a sudo or argument refusal) appends its error or says something else, and
    that route is never this run's to delete."""
    first = output.splitlines()[0].strip() if output.strip() else ""
    return re.fullmatch(r"add host " + re.escape(ip) + r": gateway \d+\.\d+\.\d+\.\d+", first) is not None


def ping_replies(output):
    """The reply count from ping(8)'s own summary line, or None when nothing was measured: no summary (empty output, a
    failed ssh, only an error text) or no packet sent. ping exits non-zero without replies, so its status says nothing."""
    match = re.search(r"^(\d+) packets transmitted, (\d+) packets received\b", output, re.MULTILINE)
    return int(match[2]) if match and int(match[1]) > 0 else None


# The routed hop: the lab relay's own Relay class (Tools/lab/tart/host/udp-relay.py) on another front address.
def relay_main(listen, port, stats):
    relay_module = load("m04t43_udp_relay", LAB / "tart/host/udp-relay.py")
    import select
    front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    front.bind((listen, port))
    relay = relay_module.Relay(front, PEER_TARGET)
    counts = dict(front=0, back=0)
    receive_front, receive_back = relay.receive_front, relay.receive_back

    def counted_front(now):
        counts["front"] += 1
        receive_front(now)

    def counted_back(sock, now):
        counts["back"] += 1
        receive_back(sock, now)

    def write_stats(*_):
        Path(stats).write_text(json.dumps(counts) + "\n")

    running = [True]
    signal.signal(signal.SIGTERM, lambda *_: running.__setitem__(0, False))
    parent = os.getppid()
    next_write = 0
    try:
        while running[0] and os.getppid() == parent:  # never outlives the repro that started it
            ready, _, _ = select.select([front] + [s for s, _ in relay.backs.values()], [], [], 0.2)
            now = time.monotonic()
            for sock in ready:
                if sock is front:
                    counted_front(now)
                else:
                    counted_back(sock, now)
            relay.trim(now)
            if now >= next_write:
                write_stats()
                next_write = now + 1
    finally:
        write_stats()
        relay.close()
    return 0


def parse_peer(text):
    match = re.search(r"peer endpoint=(\S+) handshake=(\d+) rx=(\d+) tx=(\d+)", text)
    if not match:
        raise RuntimeError("wg-peer dump unreadable")
    return dict(endpoint=match[1], handshake=int(match[2]), rx=int(match[3]), tx=int(match[4]))


class Repro:
    def __init__(self, args):
        for key, value in LAB_ENV.items():
            os.environ.setdefault(key, value)
        os.environ.pop("WGEX_LAB_HEADLESS", None)
        self.args = args
        self.live = load("m04t43_live", LAB / "verdict-live.py")
        self.m08 = load("m04t43_m08", LAB / "m08/m08-rows.py")
        self.auth = load("m04t43_auth", LAB / "auth-real.py")
        self.m08.TUNNEL = TUNNEL  # the row helpers name their tunnel by this module global
        self.session = self.live.Session("M04-T43-" + args.mode, {}, no_install=True)
        self.rows = self.m08.Rows(self.session, self.live, 1, self.auth)
        self.rows.select_tunnel = self.select_tunnel  # the row helper takes the first sidebar row; other tunnels may stand above
        self.report = Path(args.report) if args.report else Path(self.session.output)
        self.report.mkdir(parents=True, exist_ok=True)
        self.log_path = self.report / f"routed-endpoint-{args.mode}.log"
        self.log_handle = self.log_path.open("w")
        self.relay = None
        self.relay_stats = self.report / f"relay-{args.mode}.json"
        self.capturing = False
        self.endpoint_ip = None
        self.route_added = False  # cleanup deletes the experiment's route only when this run added it

    def log(self, text):
        line = text.rstrip("\n")
        self.log_handle.write(line + "\n")
        self.log_handle.flush()
        print(line, flush=True)

    def act(self, *argv, check=True):
        return self.session.ssh(shlex.join(["bash", self.session.stage + "/routed-endpoint-guest.sh", *argv]),
                                check=check).decode(errors="replace")

    def peer(self):
        return parse_peer(self.session.peer("bash", "-c", PEER_DUMP).decode(errors="replace"))

    # Setup.
    def endpoint(self):
        if self.args.mode == "control":
            raw = self.act("conf-endpoint").strip()
            if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+:\d+", raw):
                raise RuntimeError("full4 endpoint unreadable: " + raw[:60])
            host, port = raw.rsplit(":", 1)
            return host, int(port)
        address = subprocess.run(["ipconfig", "getifaddr", "en0"], capture_output=True, text=True, check=False).stdout.strip()
        if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", address) or address.startswith("192.168.64."):
            raise RuntimeError("host en0 address unreadable or on the vmnet bridge")
        return address, self.args.port

    def start_relay(self, address, port):
        listeners = load("m04t43_listener", LAB / "tart/host/relay-listener.py")
        if listeners.listener_pids(address, port):
            raise RuntimeError(f"UDP {address}:{port} already has a listener")
        self.relay = subprocess.Popen([sys.executable, "-I", "-B", str(Path(__file__)), "relay", address, str(port),
                                       str(self.relay_stats)], stdin=subprocess.DEVNULL)
        for _ in range(25):
            if self.relay.pid in listeners.listener_pids(address, port):
                self.log(f"relay pid={self.relay.pid} listen={address}:{port} target={PEER_TARGET[0]}:{PEER_TARGET[1]}")
                return
            if self.relay.poll() is not None:
                break
            time.sleep(0.2)
        raise RuntimeError("routed relay did not start")

    def stop_relay(self):
        if self.relay is None:
            return
        if self.relay.poll() is None:
            self.relay.terminate()  # our own child, by its recorded Popen pid
            try:
                self.relay.wait(5)
            except subprocess.TimeoutExpired:
                self.relay.kill()
                self.relay.wait(5)
        self.log(f"relay pid={self.relay.pid} stopped rc={self.relay.returncode}")
        self.relay = None

    def stage(self):
        self.rows.stage()
        self.session.guest_file((HERE / "routed-endpoint-guest.sh").read_bytes(), "routed-endpoint-guest.sh")
        self.rows.ensure_service()

    def select_tunnel(self):
        """The tunnel page of wgex-lab-routed, whatever other lab tunnels the guest holds."""
        self.session.lab("gui", "activate", "WGEX")
        self.session.select_profile(TUNNEL.removeprefix("wgex-lab-"))

    def ensure_profile(self, endpoint):
        """wgex-lab-routed for this endpoint, always imported idle through Review from the guest's current full4 file. An
        import of an earlier run is deleted, never reused: its keys may be older than the file's, and nothing here may read
        keys to compare them."""
        wanted = f"{endpoint[0]}:{endpoint[1]}"
        self.act("make-conf", wanted)
        self.rows.open_app()
        if self.rows.shown("wgex.importReview.keepFile"):  # an earlier import's Keep File question holds back later files
            self.rows.press("wgex.importReview.keepFile")
        self.rows.dismiss_reviews()
        earlier = self.rows.profile_id()
        self.rows.delete_previous()
        self.session.lab("gui", "run", "open", "-a", "WGEX", f"/Users/{self.live.GUEST_USER}/lab/{TUNNEL}.conf")
        if not self.rows.await_id("wgex.importReview.importLabel"):
            raise RuntimeError("Review did not open for the profile")
        self.rows.press("wgex.importReview.importLabel")

        def imported():
            # An earlier tunnel that outlived its deletion keeps the name, and Review then adds the new one under another.
            found = self.rows.profile_id()
            return found if found != earlier else None

        uuid = self.rows.wait(30, imported)
        if not uuid:
            raise RuntimeError("the profile was not stored after Import")
        self.log(f"profile {TUNNEL} {uuid} imported (endpoint {wanted})")
        return uuid

    def ensure_down(self):
        if self.rows.protection() not in ("unprotected", None):
            self.session.guest_action("down", check=False)
            if not self.rows.wait(60, lambda: self.rows.protection() == "unprotected", interval=1):
                raise RuntimeError("the guest did not reach unprotected before the run")

    def start(self, uuid):
        """`wgex up` in the console user's session (over plain SSH the daemon answers unauthorised); the tunnel page's
        Connect action is the fallback. Returns the monotonic time the start was issued."""
        for attempt in (1, 2):
            t0 = time.monotonic()
            up = self.session.lab("gui", "run", self.live.CLI, "up", uuid, "--json", check=False).decode(errors="replace")
            self.log(f"## wgex up (console session, attempt {attempt}): " + up.strip()[-300:])
            if '"started"' in up:
                return t0
            # An answer other than started can still have started the tunnel: never press Connect over a live start.
            if self.rows.wait(10, lambda: self.rows.protection() not in ("unprotected", None), interval=1):
                self.log("## the start took effect despite the answer")
                return t0
        self.rows.select_tunnel()
        t0 = time.monotonic()
        self.rows.press("wgex.main.action")
        self.log("## started through the tunnel page's Connect action")
        return t0

    # Measurement.
    def sample(self, label, ip):
        text = self.act("sample", ip, check=False)
        peer = self.peer()
        peer["at"] = time.monotonic()
        self.log(f"### sample {label}")
        self.log(text)
        self.log(f"## wg-peer client: endpoint={peer['endpoint']} handshake={peer['handshake']} rx={peer['rx']} tx={peer['tx']}")
        return peer

    def run(self):
        mode = self.args.mode
        self.log(f"# M04-T43 routed-endpoint repro mode={mode} window={self.args.window}s "
                 f"start={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
        self.stage()
        endpoint = self.endpoint()
        ip = self.endpoint_ip = endpoint[0]
        if mode == "routed":
            self.start_relay(*endpoint)
        self.ensure_down()  # first: an interrupted run can leave the tunnel up, and the import deletes that tunnel
        uuid = self.ensure_profile(endpoint)
        before = self.sample("before", ip)
        self.act("capture-stop", check=False)  # an interrupted earlier run's capture
        self.act("capture-start", ip)
        self.capturing = True
        t0 = self.start(uuid)
        samples = {}
        for label, offset in SAMPLES[1:]:
            delay = t0 + offset - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            samples[label] = self.sample(label, ip)
            if label == "connect" and self.args.experiment != "none":
                added = self.act("route-add", self.args.experiment, ip, check=False).strip()
                self.route_added = route_added(added, ip)
                self.log(f"## experiment {self.args.experiment} (added={self.route_added}): " + added)
            if label == "t+10":
                ping = self.act("ping", "10.77.0.1", check=False)
                self.log("## ping 10.77.0.1 (through the tunnel)\n" + ping)
                self.log("## send trace 8 s\n" + self.act("send-trace", "8", check=False))
        delay = t0 + self.args.window - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        after = self.sample(f"t+{self.args.window}", ip)
        self.log(self.act("rules", check=False))
        self.log("## ip statistics\n" + self.act("ipstats", check=False))
        self.log("## daemon log (send, bind, error lines)\n" + self.act("daemon-log", "5", check=False))
        self.act("capture-stop", check=False)
        self.capturing = False
        capture = self.act("capture-read", check=False)
        self.log("### guest capture (pktap, udp and host %s)\n%s" % (ip, capture.rstrip()))
        rx, tx = after["rx"] - before["rx"], after["tx"] - before["tx"]
        handshake = after["handshake"] > before["handshake"] and after["handshake"] > 0
        # Persistent keepalive 25 and the ping at +10 s guarantee client traffic after +10 s on a working tunnel; the host
        # symptom is the first exchange and then nothing more at the peer.
        later = after["rx"] - samples["t+10"]["rx"]
        replies = ping_replies(ping)
        relay = {}
        if mode == "routed":
            self.stop_relay()
            try:
                relay = json.loads(self.relay_stats.read_text())
            except (OSError, ValueError):
                relay = {}
        if handshake and later > 0 and replies:
            verdict, code = "green", 0
        elif rx < INITIATION:
            verdict, code = "lab-fault (no initiation reached wg-peer)", 2
        elif replies is None:
            verdict, code = "inconclusive (no readable ping summary at +10 s)", 2
        elif later == 0 and replies == 0:
            verdict, code = "red", 1
        else:
            # One signal alone is not the rc11 symptom: peer rx kept growing with a filtered ping, or a ping reply while
            # the peer saw nothing more.
            verdict, code = "inconclusive (peer rx after +10 s or ping replies, not both)", 2
        summary = dict(mode=mode, endpoint=f"{endpoint[0]}:{endpoint[1]}", verdict=verdict, peerRxDelta=rx, peerTxDelta=tx,
                       peerHandshakeAdvanced=handshake, peerRxAfterT10=later, pingReplies=replies,
                       sampleOffsets={k: round(v["at"] - t0, 1) for k, v in samples.items()} | {"final": round(after["at"] - t0, 1)},
                       peerEndpoint=after["endpoint"], relayDatagrams=relay or None,
                       capturePackets=sum(1 for line in capture.splitlines() if " IP " in line or "UDP" in line))
        self.log("## RESULT " + json.dumps(summary))
        return code

    def cleanup(self):
        try:
            if self.route_added:
                self.log("## experiment cleanup: " + self.act("route-delete", self.args.experiment, self.endpoint_ip, check=False).strip())
            if self.capturing:
                self.act("capture-stop", check=False)
            self.session.guest_action("down", check=False)
        except (RuntimeError, OSError, ValueError) as error:
            self.log(f"cleanup: guest down failed ({type(error).__name__})")
        self.stop_relay()
        self.session.cleanup()
        self.log_handle.close()


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["relay"]:
        if len(argv) != 4:
            sys.stderr.write(__doc__)
            return 2
        return relay_main(argv[1], int(argv[2]), argv[3])
    parser = argparse.ArgumentParser(description="M04-T43 routed-endpoint repro")
    parser.add_argument("--mode", choices=("routed", "control"), default="routed")
    parser.add_argument("--window", type=int, default=40)
    parser.add_argument("--port", type=int, default=51830)
    parser.add_argument("--report")
    parser.add_argument("--experiment", choices=("none", "host", "scoped"), default="none",
                        help="H1/H2 probe only, never the repro itself: after the connect sample add a guest host route "
                             "for the endpoint via the underlay router (host: unscoped, wg-quick style; scoped: -ifscope en0, "
                             "seen only by sockets bound to en0); removed at cleanup")
    args = parser.parse_args(argv)
    if not 1024 < args.port < 65536 or args.port == 51820 or not 30 < args.window <= 300:
        parser.error("port or window out of range")
    repro = Repro(args)
    try:
        return repro.run()
    except Exception as error:  # every failure is a lab fault (exit 2), cleanup always runs
        repro.log(f"## RESULT lab-fault: {type(error).__name__}: {str(error)[:300]}")
        return 2
    finally:
        repro.cleanup()


if __name__ == "__main__":
    sys.exit(main())
