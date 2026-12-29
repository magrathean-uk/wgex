#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Issue 2: the real Mac app killed in the middle of a save, in the guest. No product seam.

  midsave.py create|edit|draft --out DIR [--dry-run]

The procedure (the same for all three kinds): SIGSTOP the daemon so the save's call into it blocks, press Save (or Import) in
the real app, wait until the save journal names the pending save and the document store changed (the save has written its
intent, its keys and its document and is blocked installing the profile), SIGKILL the app, SIGCONT the daemon, relaunch the
app twice (a clean quit in between). After each relaunch the checks read the guest independently of the app's own screens:

  revisionComplete     the tunnel is the old or the new COMPLETE revision (create: no tunnel and no stray key file, or the
                       complete new one); never a document of one revision with the keys of the other
  pendingRepair        no pending save in the journal, or a Retry row shown for each
  keysLoad             every key the document references exists (create: of the recovered tunnel, when there is one)
  noKeyMaterialInJournal   no key file's value appears in the recovery record
  daemonAcceptsTunnel  the daemon accepts `wgex up` for the tunnel under test (it is registered and its keys load there); a
                       create that rolled back to no tunnel has none to test, so this line and keysLoad are not printed
  handshake            the lab-default tunnel connects and the lab peer's latest handshake is newer than the connect

The tunnel under test is a synthetic tunnel WITH a preshared key and a TEST-NET endpoint, so it cannot handshake itself; it is
proved loadable by its key files and accepted by the daemon. The handshakes are real on two lab tunnels the peer authorises:
wgex-lab-default (after the kill) and wgex-lab-psk, whose peer entry on BOTH sides holds a preshared key (peer variant psk),
so a handshake with it shows the daemon loads a preshared key and the app's stores survived the kill. Both must be saved in
the app first (`just lab peer client-conf --variant psk`, `just lab clean import psk FILE`, then Add Tunnel).

Run on the clean guest route over the guarded SSH session of the M07 rows: `just lab clean ssh` is the route the parallel worker
adds; WGEX_LAB_VM=macos26-wgex or macos27-wgex, WGEX_LAB_USER=admin. Exit 0 all checks ok, 1 a check failed, 3 needs the owner.
"""
import argparse
import importlib.util
import os
import re
import shlex
import sys
import time
from pathlib import Path


def _lifecycle():
    spec = importlib.util.spec_from_file_location("lifecycle_shared", Path(__file__).with_name("lifecycle.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = _lifecycle()
KINDS = ("create", "edit", "draft")
LAB_PROFILE = "wgex-lab-default"
PSK_PROFILE = "wgex-lab-psk"  # the peer variant whose peer entry holds a preshared key on both sides
NEW_MTU = "1380"
BLOCK = dict(create=60, edit=61, draft=63)
PENDING_SECONDS = 40
SETTLE_SECONDS = 40
KEY_SHAPE = re.compile(r"[A-Za-z0-9+/]{43}=")
SCRIPTS = ("Tools/lab/lifecycle/lifecycle.py", "Tools/lab/lifecycle/midsave.py", "Tools/lab/lifecycle/guest-lifecycle.sh")

PREPARE = dict(
    create="write a synthetic conf with a preshared key and MTU 1380 in the guest (never printed); the tunnel must not exist yet",
    edit="import a synthetic tunnel with a preshared key through the app; write the replacement conf (new keys, MTU 1380)",
    draft="Create Empty Tunnel in the app, name and address, Save (a draft: no registration); write the completing conf (new keys, "
          "a peer, MTU 1380)")
SAVE = dict(
    create="open the conf with the app (Add a Tunnel review), then SIGSTOP the daemon and press Import",
    edit="open the tunnel's editor, Edit as Text, paste the replacement conf, then SIGSTOP the daemon and press Save",
    draft="open the draft's editor, Edit as Text, paste the completing conf, then SIGSTOP the daemon and press Save")


def steps(kind):
    """The plan, in order; `run` executes exactly these."""
    return [
        ("header", f"write the evidence header (revision, guest, admin authorisation) at the top of OUT/midsave-{kind}.txt"),
        ("stage", "stage guest-lifecycle.sh and the M07 helpers; the service must run and wgex-lab-default must be saved"),
        ("prepare", PREPARE[kind]),
        ("snapshot", "save the store digests in the guest (snapshot mid-before)"),
        ("save", SAVE[kind]),
        ("blocked", f"wait up to {PENDING_SECONDS} s until the journal has a pending save and the document changed, daemon state T read back"),
        ("kill", "SIGKILL the app, read back that it is gone; SIGCONT the daemon"),
        ("relaunch1", "relaunch the app; wait for reconcile; read the store, the journal and the Retry rows"),
        ("relaunch2", "quit the app cleanly, relaunch it a second time; read again"),
        ("judge", "revisionComplete, pendingRepair, keysLoad, noKeyMaterialInJournal after each relaunch; daemonAcceptsTunnel"),
        ("peer", f"connect {LAB_PROFILE}; the lab peer's latest handshake must be newer than the connect"),
        ("psk", f"connect {PSK_PROFILE} (preshared key on both sides); the lab peer's latest handshake must be newer than the connect"),
    ]


class Stop(Exception):
    """The run cannot go on; the message is the FAIL detail."""


def scrub(text):
    return KEY_SHAPE.sub("<redacted>", str(text))


def paste_config(lab, conf):
    """Edit as Text with the whole replacement configuration pasted from the console session's clipboard (never typed, never
    printed); the clipboard is emptied afterwards."""
    rows, session = lab.rows, lab.session
    rows.press("wgex.editor.editAsText")
    text = rows.await_id("wgex.editor.configurationText")
    if not text or not text["frame"]:
        raise Stop("Edit as Text showed no text view (wgex.editor.configurationText)")
    session.lab("gui", "run", "bash", "-c", f"pbcopy < {shlex.quote(conf)}")
    x, y = lab.m07.centre(text["frame"])
    session.lab("gui", "click", str(x), str(y))
    if not rows.ensure_focus("wgex.editor.configurationText", "before paste"):
        raise Stop("the configuration text view did not take the keyboard focus")
    session.keystroke("a", command=True)
    session.keystroke("v", command=True)
    session.lab("gui", "run", "bash", "-c", "pbcopy </dev/null")


def make_conf(lab, name, block, mtu=""):
    out = lab.fields("make-conf", name, str(block), mtu)
    path = out.get("conf", "")
    if not path.endswith(f"{name}.conf"):
        raise Stop(f"the guest did not write the synthetic conf for {name}")
    return path


def view_now(lab):
    return L.store_view(lab.fields("store"))


def wait_stable(lab):
    """The store after the app had time to reconcile: until nothing is pending, at most SETTLE_SECONDS."""
    deadline = time.monotonic() + SETTLE_SECONDS
    while True:
        view = view_now(lab)
        if view["pendingSaves"] == 0 or time.monotonic() > deadline:
            return view
        time.sleep(3)


def retry_rows(lab, view):
    """Retry rows shown (read only when something is pending: a full window dump is slow)."""
    if view["pendingSaves"] == 0:
        return 0
    return len(lab.m07.by_id(lab.rows.dump(), "wgex.main.retryRepair", prefix=True))


def judge(lab, report, kind, before, view, ident, tag):
    """Reports the checks of one relaunch; returns the id of the tunnel under test. A create learns it here, from the store: None
    after a clean rollback."""
    if kind == "create":
        ident = L.created_id(before, view)
    items = L.revision_checks(kind, before, view, ident, NEW_MTU)
    items.append(L.pending_repair_check(view, retry_rows(lab, view)))
    items.append(L.journal_key_check(view))
    if ident in view["profiles"]:
        items.append(L.keys_load_check(view, ident))
    for item in items:
        item["name"] += f"@{tag}"
    report.add(*items)
    return ident


def run(kind, lab, report):
    rows, session = lab.rows, lab.session
    lab.stage()
    report.note("admin authorisation state in the guest: " + lab.fields("grant-state").get("grant", "unknown"))
    if not rows.service_running():
        raise Stop("precondition: the background service is not running (set it up first, then rerun)")
    lab_id = rows.profile_id(LAB_PROFILE)
    if not lab_id:
        raise Stop(f"precondition: {LAB_PROFILE} is not saved (just lab clean import default FILE, then import it in the app)")
    psk_id = rows.profile_id(PSK_PROFILE)
    if not psk_id:
        raise Stop(f"precondition: {PSK_PROFILE} is not saved (just lab peer client-conf --variant psk, just lab clean import psk FILE, then Add Tunnel)")
    name = f"wgex-lab-mid-{kind}"
    existing = rows.profile_id(name)
    if kind == "create":
        if existing:
            raise Stop(f"precondition: {name} already exists; delete it in the app first")
        conf = make_conf(lab, name, BLOCK[kind], NEW_MTU)
        ident = None
    else:
        if existing:
            raise Stop(f"precondition: {name} already exists; delete it in the app first")
        ident = lab.import_tunnel(name, BLOCK[kind]) if kind == "edit" else lab.create_draft(name)
        conf = make_conf(lab, name + "-new", BLOCK[kind] + 1, NEW_MTU)
    lab.guest("snapshot", "save", "mid-before")
    before = view_now(lab)
    report.note(f"before: {len(before['profiles'])} tunnel(s), {before['keyFiles']} key file(s), pending {before['pendingSaves']}")
    daemon_stopped = False
    try:
        rows.open_app()
        if kind == "create":
            rows.import_file(conf)
            if not rows.await_id("wgex.importReview.importLabel"):
                raise Stop("the review sheet did not open for the synthetic tunnel")
        else:
            rows.select_tunnel(ident, name)
            rows.press("wgex.main.editProfile")
            if not rows.await_id("wgex.editor.editAsText"):
                raise Stop("the editor did not open")
            paste_config(lab, conf)
        stopped = lab.fields("signal-daemon", "stop")
        daemon_stopped = True
        if stopped.get("daemonState") != "T":
            raise Stop(f"the daemon did not stop (state {stopped.get('daemonState')})")
        session.click_id("wgex.importReview.importLabel" if kind == "create" else "wgex.editor.save")
        blocked = lab.fields("pending-wait", "mid-before", str(PENDING_SECONDS))
        if blocked.get("blocked") != "1":
            raise Stop("the save never reached the blocked step (no pending save with a changed document within the bound)")
        report.note("save blocked in the daemon call; killing the app")
        killed = lab.fields("app-kill")
        if killed.get("app") != "killed":
            raise Stop("the app is still running after SIGKILL")
        lab.fields("signal-daemon", "cont")
        daemon_stopped = False
        for number in (1, 2):
            rows.open_app()
            view = wait_stable(lab)
            ident = judge(lab, report, kind, before, view, ident, f"relaunch{number}")
            if number == 1:
                session.lab("gui", "run", "osascript", "-e", 'tell application "WGEX" to quit', check=False)
                if not rows.wait("app exited", 20, lambda: lab.fields("app-state").get("app") == "exited"):
                    report.note("the app did not quit in 20 s; the driver stopped it")
                    lab.fields("app-kill")
        if ident and ident in view["profiles"]:
            accepted = lab.fields("connect", ident.upper(), "2")
            lab.fields("disconnect")
            report.add(L.check("daemonAcceptsTunnel", accepted.get("up") == "accepted", f"up {accepted.get('up')}: {accepted.get('upMessage', '')}"))
        elif kind != "create":
            report.add(L.check("daemonAcceptsTunnel", False, "the tunnel under test vanished"))
        before_epoch = lab.peer_clock()
        connected = lab.fields("connect", lab_id.upper(), "60")
        report.add(L.check("labProfileConnects", connected.get("phase") == "active" and connected.get("ping") == "ok",
                           f"up {connected.get('up')} phase {connected.get('phase')} ping {connected.get('ping')}"))
        report.add(L.handshake_check(before_epoch, lab.peer_handshakes()))
        lab.fields("disconnect")
        # The tunnel with a preshared key on both sides: a real handshake after the kill and the two relaunches.
        before_epoch = lab.peer_clock()
        connected = lab.fields("connect", psk_id.upper(), "60")
        report.add(L.check("pskConnects", connected.get("phase") == "active" and connected.get("ping") == "ok",
                           f"up {connected.get('up')} phase {connected.get('phase')} ping {connected.get('ping')}"))
        report.add(dict(L.handshake_check(before_epoch, lab.peer_handshakes()), name="pskHandshake"))
        lab.fields("disconnect")
    finally:
        if daemon_stopped:
            lab.fields("signal-daemon", "cont")
        session.lab("gui", "run", "bash", "-c", "pbcopy </dev/null", check=False)


def main(argv=None, environ=None):
    environ = os.environ if environ is None else environ
    parser = L.add_common(argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter))
    parser.add_argument("kind", choices=KINDS)
    args = parser.parse_args(argv)
    if args.dry_run:
        L.print_plan(f"midsave {args.kind}", [text for _, text in steps(args.kind)])
        return 0
    out = L.evidence_dir(args, environ)
    if environ.get("WGEX_LAB_VM") not in ("macos26-wgex", "macos27-wgex") or environ.get("WGEX_LAB_USER") != "admin":
        raise SystemExit("run with WGEX_LAB_VM=macos26-wgex or macos27-wgex and WGEX_LAB_USER=admin")
    path = L.evidence_begin(out / f"midsave-{args.kind}.txt", SCRIPTS)
    report = L.Report(path)
    lab = L.Lab(f"midsave-{args.kind}")
    try:
        run(args.kind, lab, report)
    except (Stop, RuntimeError, OSError, ValueError, KeyError, TypeError, L.Unreadable) as error:
        report.add(L.check("driver", False, scrub(f"{type(error).__name__}: {error}")[:300]))
    finally:
        lab.session.cleanup()
    return report.code()


if __name__ == "__main__":
    sys.exit(main())
