#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Issue 7: the upgrade matrix over two identified bundles, in the guest.

  matrix.py SCENARIO --out DIR [--base WGEX.app] [--next WGEX.app] [--dry-run] [--owner-wait S] [--after-approval [--attempt DIR]]

The base bundle and the next bundle are Lab builds of one commit whose CURRENT_PROJECT_VERSION differs (the next one is built
by Tools/lab/update/build.sh, version above the base; M5.3-07 builds the same pair). Their versions and code-directory hashes
are written into the evidence. Each scenario starts by making the guest run a known bundle and ends with the same two
checks, after the product has recovered to a compatible pair:

  unchanged  profile documents and key references equal the digests taken before the scenario
  works      one pf reference, one background-item registration, and the tunnel wgex-lab-default handshakes with the lab peer
             (the lab peer's latest handshake is newer than the connect, read on the peer's own clock)

Scenarios:
  downgrade             the older bundle is put back and its daemon started: it refuses (the build floor), data intact; then
                        the newer bundle returns and works
  old-app-new-service   the older app against the newer daemon: Settings shows App is out of date, the sidebar still lists
                        every tunnel (an incompatible service is never diagnosed as a missing profile)
  new-app-old-service   the newer app against the older daemon: Finish update is offered, tunnels listed; with the lab grant the
                        hand-off is pressed and the pair ends compatible
  killed-handoff        Finish update is pressed and the app is SIGKILLed the moment launchd has no job (after the unregister,
                        before the register); the next launch recovers
  decline-retry         Finish update, the owner declines the real administrator dialog (the old daemon stays), then retries
  pending-approval      the background item registration is reset; the app shows approval needed, not a missing profile

Needs the owner (exit 3, never a pass): the administrator dialog in decline-retry, the Login Items approval in System Settings
(pending-approval, and killed-handoff when the registration was lost). Rerun with --after-approval once done, with the same
bundles and the same --out (or --attempt DIR, the first run's --out, when this evidence goes elsewhere): a first run that ends
waiting for that step, with no failed check, closes its evidence with a `pending:` line naming its own guest snapshot and bundle
pair, and the rerun fails before any check unless that line is there and matches. A missed Cancel at the first dialog of
decline-retry is not such a step: a resume would skip the decline, so run the scenario again. Administrator
authorisation otherwise comes only from the lab grant (`just lab admin-grant`); the evidence header records it. A password is never
typed or scripted. Exit 0 all checks ok, 1 a check failed, 3 needs the owner.
"""
import argparse
import importlib.util
import json
import os
import plistlib
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path


def _lifecycle():
    spec = importlib.util.spec_from_file_location("lifecycle_shared", Path(__file__).parents[1] / "lifecycle/lifecycle.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = _lifecycle()
LAB = L.LAB
ROOT = L.ROOT
SCENARIOS = ("downgrade", "old-app-new-service", "new-app-old-service", "killed-handoff", "decline-retry", "pending-approval")
LAB_PROFILE = "wgex-lab-default"
ATTEMPT = re.compile(r"mx-[0-9a-f]{32}")  # one guest snapshot name per attempt, so no other run can replace it
PENDING = "pending: "
RUN_SECONDS = 120
REFUSAL_SECONDS = 150  # a refusing daemon lives 60 s before it exits; its log line comes first
OFFER_SECONDS = 120
KEY_SHAPE = re.compile(r"[A-Za-z0-9+/]{43}=")
SCRIPTS = ("Tools/lab/lifecycle/lifecycle.py", "Tools/lab/update/matrix.py", "Tools/lab/lifecycle/guest-lifecycle.sh")

SETUP = dict(
    downgrade="the newer bundle runs (install, re-trust the wrapping key, restart the daemon): the build floor becomes its build",
    **{"old-app-new-service": "the newer bundle runs; the older app bundle is then put on disk, the daemon is not restarted"},
    **{"new-app-old-service": "the older bundle runs (floor cleared, daemon restarted); the newer app bundle is then put on disk"},
    **{"killed-handoff": "the older bundle runs; the newer app bundle is then put on disk"},
    **{"decline-retry": "the older bundle runs; the newer app bundle is then put on disk; the lab grant must be absent"},
    **{"pending-approval": "the newer bundle runs"})
BODY = {
    "downgrade": ["put the older bundle on disk and restart the daemon: it must refuse (floor above its build, daemon not serving)",
                  "profile documents and key references still equal the snapshot",
                  "put the newer bundle back, restart the daemon: a compatible pair again"],
    "old-app-new-service": ["open the older app; Settings > Service shows wgex.settings.appTooOldState",
                            "the sidebar lists exactly the stored tunnels; digests equal the snapshot",
                            "put the newer bundle back and reopen the app"],
    "new-app-old-service": ["open the newer app; Settings > Service offers Finish update (wgex.service.finishUpdate)",
                            "the sidebar lists exactly the stored tunnels; digests equal the snapshot",
                            "with the lab grant: press Finish update and wait for the newer daemon; without it NEEDS-OWNER "
                            "(finish by hand, then rerun with --after-approval)"],
    "killed-handoff": ["open the newer app and see Finish update offered; arm a guest watcher that SIGKILLs the app when launchd has no job",
                       "press Finish update (needs the lab grant); the app is killed between the unregister and the register",
                       "launchd has no job, at most one background item, data intact",
                       "relaunch the app: the service comes back by itself, or NEEDS-OWNER when System Settings approval is needed"],
    "decline-retry": ["open the newer app; press Finish update; NEEDS-OWNER: the owner presses Cancel in the real dialog",
                      "the old daemon still runs (same pid, same floor), Finish update is offered again, digests equal the snapshot",
                      "press Finish update again; the owner approves the dialog; the newer daemon runs"],
    "pending-approval": ["just lab reset-btm --yes-reset; open the app: it shows the service needs approval (Open Login Items), tunnels listed",
                         "digests equal the snapshot; NEEDS-OWNER: approve WGEX in System Settings > Login Items, rerun with --after-approval",
                         "after the approval the service runs"]}


def steps(scenario, after_approval=False):
    """The plan, in order; `run` executes exactly these."""
    first = [("header", f"write the evidence header at the top of OUT/upgrade-{scenario}.txt (revision, guest, admin authorisation)"),
             ("bundles", "identify both bundles: version and code-directory hash from the host, signature checked; the next build must exceed "
                         "the base; send both to the guest and stage them"),
             ("setup", SETUP[scenario]),
             ("snapshot", "save the store digests in the guest under a name of this attempt alone and read the registrations")]
    body = [("scenario", text) for text in BODY[scenario]]
    if after_approval:
        first = [first[0], ("pending", f"read the pending attempt from upgrade-{scenario}.txt of the first run: same scenario, same bundle pair, "
                                       "its own snapshot still in the guest; anything else fails here"), first[1]]
        body = [("resume", "after the owner's step: the service must run (that attempt's snapshot is the reference)")]
    last = [("end", "unchanged: profile documents and key references equal the snapshot; works: one pf reference, one background item, "
                    f"{LAB_PROFILE} connects and the lab peer's latest handshake is newer than the connect")]
    return first + body + last


class Stop(Exception):
    """The run cannot go on; the message is the FAIL detail."""


def scrub(text):
    return KEY_SHAPE.sub("<redacted>", str(text))


# Bundles (host side).

def bundle_identity(app):
    """(CFBundleVersion, daemon-or-app code-directory hash prefix) of a bundle on the host. The version must be a plain integer."""
    app = Path(app)
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    version = str(info.get("CFBundleVersion", ""))
    if not re.fullmatch(r"[1-9][0-9]{0,8}", version):
        raise Stop(f"{app}: CFBundleVersion is not a plain integer")
    shown = subprocess.run(["codesign", "-d", "--verbose=4", str(app)], capture_output=True, text=True, check=False)
    found = re.search(r"^CDHash=([0-9a-f]{40})$", shown.stderr + shown.stdout, re.M)
    if not found:
        raise Stop(f"{app}: no code-directory hash")
    return version, found[1]


def ordered(base_version, next_version):
    """Base then next: the next build must be higher (the daemon's anti-downgrade floor admits nothing lower)."""
    return int(next_version) > int(base_version)


def pending_line(scenario, snapshot, bundles):
    """The last evidence line of a first run that waits for the owner: what a resume has to match."""
    return PENDING + json.dumps(dict(scenario=scenario, snapshot=snapshot, bundles=bundles), sort_keys=True)


def read_pending(path, scenario):
    """(snapshot name, bundle pair) of the attempt that waits in the evidence file `path`; Stop when there is none or it is not
    an attempt of `scenario`."""
    try:
        lines = Path(path).read_text().splitlines()
    except FileNotFoundError:
        lines = []
    found = [raw[len(PENDING):] for raw in lines if raw.startswith(PENDING)]
    if len(found) != 1:
        raise Stop(f"no pending attempt of {scenario} in {Path(path).name} of the first run: start the scenario again without --after-approval")
    try:
        record = json.loads(found[0])
        snapshot, bundles, owner = record["snapshot"], record["bundles"], record["scenario"]
    except (ValueError, KeyError, TypeError):
        raise Stop("the pending attempt's line is malformed") from None
    if owner != scenario or not isinstance(snapshot, str) or not ATTEMPT.fullmatch(snapshot):
        raise Stop(f"the pending attempt is not one of {scenario}")
    return snapshot, bundles


def default_paths():
    update = L.load("matrix_update", LAB / "update/update.py")
    return update.build_base().parent / "derived-data/Build/Products/Lab/WGEX.app", update.app_path()


class Matrix:
    def __init__(self, scenario, lab, report, args):
        self.scenario, self.lab, self.report, self.args = scenario, lab, report, args
        self.rows, self.session = lab.rows, lab.session
        self.snapshot_name = self.pending_bundles = None
        if args.after_approval:
            self.snapshot_name, self.pending_bundles = read_pending((args.attempt or args.out) / f"upgrade-{scenario}.txt", scenario)

    # Bundles in the guest.
    def stage_bundles(self):
        identities = {}
        for name, path in (("base", self.args.base), ("next", self.args.next)):
            path = Path(path)
            if not (path / "Contents/Info.plist").is_file():
                raise Stop(f"{name} bundle not found: {path}")
            if subprocess.run(["codesign", "--verify", "--deep", "--strict", str(path)], capture_output=True, check=False).returncode != 0:
                raise Stop(f"{name} bundle signature is not valid: {path}")
            identities[name] = list(bundle_identity(path))
            self.report.note(f"bundle {name}: build {identities[name][0]} cdhash {identities[name][1]}")
        if not ordered(identities["base"][0], identities["next"][0]):
            raise Stop("the next bundle's build must exceed the base bundle's (build it with Tools/lab/update/build.sh)")
        if self.args.after_approval and identities != self.pending_bundles:
            raise Stop("the bundles are not the pair of the pending attempt: resume with the same --base and --next")
        self.identities = identities
        for name, path in (("base", self.args.base), ("next", self.args.next)):
            archive = self.session.output / f"{name}.zip"
            subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(path), str(archive)], check=True)
            self.session.ssh("umask 077; mkdir -p ~/lab/lifecycle; cat > ~/lab/lifecycle/" + name + ".zip", data=archive.read_bytes(), deadline=900)
            staged = self.lab.fields("stage-bundle", name)
            if staged.get("build") != identities[name][0]:
                raise Stop(f"the staged {name} bundle in the guest has build {staged.get('build')}")
        self.builds = {name: int(value[0]) for name, value in identities.items()}

    def put(self, name):
        """The installed bundle becomes base or next (either direction); the running daemon is not touched."""
        done = self.lab.fields("swap-bundle", name)
        if done.get("installed") != name:
            raise Stop(f"swap-bundle {name} did not complete")

    def run_daemon_of(self, name, clear_floor=False):
        """Put `name` on disk and start its daemon. clear_floor is lab only: the older bundle must be admitted (set-up for the
        old-service scenarios); the downgrade scenario never clears it."""
        self.put(name)
        if clear_floor:
            self.lab.fields("reset-floor")
        self.lab.fields("retrust")
        self.lab.fields("restart-daemon")
        latest = []

        def installed_build_answers():
            latest[:] = [self.lab.daemon_verdict()]
            return latest[0][0] == "ok"

        # The process has to be the installed build and has to answer a real request; a pid in launchctl is not proof.
        if not self.rows.wait("the installed build's daemon answering", RUN_SECONDS, installed_build_answers):
            raise Stop(f"the {name} bundle's daemon is not running and answering ({latest[0][0]}: {latest[0][1]}; see the daemon log)")
        floor = int(self.lab.fields("bundle").get("floor", "0"))
        if floor != self.builds[name]:
            raise Stop(f"the {name} daemon runs but the recorded floor is {floor}, not its build {self.builds[name]}")

    def snapshot(self):
        self.snapshot_name = "mx-" + uuid.uuid4().hex
        self.lab.guest("snapshot", "save", self.snapshot_name)
        self.load_snapshot()
        self.report.note(f"snapshot {self.snapshot_name}: {len(self.before['profiles'])} tunnel(s), registrations {self.lab.services()['btm']}")

    def load_snapshot(self):
        """This attempt's snapshot, never another one's, is the reference of every `unchanged` check."""
        self.before = L.store_view(L.parse_fields(self.lab.guest("snapshot", "show", self.snapshot_name)))
        if not self.before["profiles"]:
            raise Stop("precondition: the guest has no saved tunnels (import wgex-lab-default and a synthetic tunnel first)")
        self.lab_id = self.rows.profile_id(LAB_PROFILE)
        if not self.lab_id:
            raise Stop(f"precondition: {LAB_PROFILE} is not saved")

    def await_owner(self, name, step):
        """The owner's step that a rerun with --after-approval continues from. A run with a failed check is over: it leaves nothing
        to resume and says so."""
        failed = any(item["status"] == L.FAIL for item in self.report.items)
        after = "start the scenario again: a check failed, so this run cannot be resumed" if failed else "rerun with --after-approval"
        self.report.add(L.needs_owner(name, f"{step}, then {after}"))
        if not failed:
            self.report.emit(pending_line(self.scenario, self.snapshot_name, self.identities))

    # Common ends.
    def unchanged(self, tag):
        view = L.store_view(self.lab.fields("store"))
        items = L.digests_unchanged(self.before, view)
        for item in items:
            item["name"] += f"@{tag}"
        self.report.add(*items)

    def listed(self, tag):
        item = L.listed_check(L.store_view(self.lab.fields("store")), self.rows.tunnels())
        item["name"] += f"@{tag}"
        self.report.add(item)

    def works(self):
        self.report.add(*L.guarded("registrations", lambda: L.one_registration_checks(self.lab.services())))
        epoch = self.lab.peer_clock()
        connected = self.lab.fields("connect", self.lab_id.upper(), "60")
        self.report.add(L.check("connects", connected.get("phase") == "active" and connected.get("ping") == "ok",
                                f"up {connected.get('up')} phase {connected.get('phase')} ping {connected.get('ping')}"),
                        L.handshake_check(epoch, self.lab.peer_handshakes()))
        self.lab.fields("disconnect")

    def service_page(self):
        self.rows.open_app()
        self.rows.open_page("service")

    def offered(self, identifier="wgex.service.finishUpdate"):
        return self.rows.await_id(identifier, OFFER_SECONDS)

    def need_grant(self, wanted):
        grant = self.lab.fields("grant-state").get("grant")
        self.report.note(f"lab admin grant in the guest: {grant}")
        return grant == ("present" if wanted else "absent")

    def daemon_is(self, name, seconds=RUN_SECONDS):
        """The daemon of bundle `name` runs and serves: a pid, the recorded floor is that bundle's build, and a real status
        request is answered (a pid alone is also what a daemon that is refusing to start shows for its first 60 s)."""
        return self.rows.wait("daemon", seconds, lambda: self.lab.services()["pid"].isdigit() and
                              int(self.lab.fields("bundle").get("floor", "0")) == self.builds[name] and
                              self.lab.fields("answer").get("answer") == "ok")

    def pid(self):
        return self.lab.services()["pid"]


def downgrade(m):
    m.run_daemon_of("next")
    m.snapshot()
    m.put("base")
    since = m.lab.fields("restart-daemon").get("restartedAt", "")
    # A daemon that refuses on purpose stays alive for 60 s and then exits with status 78: wait for its own log line, not for it to go.
    m.rows.wait("the daemon's refusal line", REFUSAL_SECONDS, lambda: L.guarded_number(m.lab.fields("floor-state", since), "refusedLines") > 0)
    m.report.add(*L.guarded("downgradeRefused", lambda: L.downgrade_refused(m.lab.fields("floor-state", since))))
    m.unchanged("refused")
    m.run_daemon_of("next")
    m.unchanged("recovered")


def old_app_new_service(m):
    m.run_daemon_of("next")
    m.snapshot()
    m.put("base")
    m.service_page()
    shown = m.rows.await_id("wgex.settings.appTooOldState", 60)
    m.report.add(L.check("appTooOldShown", bool(shown), "the older app against the newer service did not show App is out of date"))
    m.listed("old-app")
    m.unchanged("old-app")
    m.lab.session.lab("gui", "run", "osascript", "-e", 'tell application "WGEX" to quit', check=False)
    m.rows.wait("app exited", 20, lambda: m.lab.fields("app-state").get("app") == "exited")
    m.put("next")
    m.rows.open_app()


def finish_update(m, tag):
    """Press Finish update in the open Settings > Service page and wait for the newer daemon (lab grant)."""
    before = m.pid()
    m.session.click_id("wgex.service.finishUpdate")
    done = m.rows.wait("hand-off", RUN_SECONDS * 2, lambda: m.pid().isdigit() and m.pid() != before and m.daemon_is("next", 5))
    m.report.add(L.check(f"handoffCompleted@{tag}", bool(done), "the newer daemon did not take over after Finish update"))
    return bool(done)


def new_app_old_service(m):
    if m.args.after_approval:
        m.report.add(L.check("handoffCompleted", bool(m.daemon_is("next", 30)), "the newer daemon is not running"))
        return
    m.run_daemon_of("base", clear_floor=True)
    m.snapshot()
    m.put("next")
    m.service_page()
    m.report.add(L.check("finishUpdateOffered", bool(m.offered()), "the newer app did not offer Finish update"))
    m.listed("new-app")
    m.unchanged("new-app")
    if not m.need_grant(True):
        m.await_owner("finishUpdate", "no lab grant: press Finish update and approve the dialog yourself")
        return
    finish_update(m, "new-app")


def killed_handoff(m):
    if m.args.after_approval:
        m.report.add(L.check("recovered", bool(m.daemon_is("next", 30)), "the newer daemon is not running"))
        return
    if not m.need_grant(True):
        m.report.add(L.needs_owner("authorisation", "no lab grant: run `just lab admin-grant`, then rerun"))
        return
    m.run_daemon_of("base", clear_floor=True)
    m.snapshot()
    m.put("next")
    m.service_page()
    m.report.add(L.check("finishUpdateOffered", bool(m.offered()), "the newer app did not offer Finish update"))
    m.lab.guest("interrupt-arm", "launchd-absent", "180")
    m.session.click_id("wgex.service.finishUpdate")
    landed = m.rows.wait("watcher", 200, lambda: m.lab.fields("interrupt-result").get("killed") not in (None, "pending"))
    result = m.lab.fields("interrupt-result")
    m.report.add(L.check("killedBetweenUnregisterAndRegister", bool(landed) and result.get("killed") == "1",
                         f"the watcher did not confirm the kill: killed={result.get('killed')} reason={result.get('reason')}"))
    view = m.lab.services()
    m.report.add(L.check("jobAbsentAtKill", view["job"] == "absent" or view["pid"] == "none", f"job {view['job']} pid {view['pid']}"),
                 L.check("noDuplicateItem", view["btm"]["daemon"] <= 1, f"{view['btm']['daemon']} daemon registrations"))
    m.unchanged("killed")
    m.rows.open_app()
    back = m.rows.wait("service back", RUN_SECONDS * 2, lambda: m.pid().isdigit() and m.daemon_is("next", 5))
    if not back:
        m.await_owner("serviceApproval", "the service did not come back by itself: approve WGEX in System Settings > Login Items")
        return
    m.report.add(L.check("recoveredOnRelaunch", True))


def decline_retry(m):
    if m.args.after_approval:
        m.report.add(L.check("handoffCompleted", bool(m.daemon_is("next", 30)), "the newer daemon is not running"))
        return
    if not m.need_grant(False):
        raise Stop("the lab grant is in force; remove it (just lab admin-grant --restore) so the real dialog appears")
    m.run_daemon_of("base", clear_floor=True)
    m.snapshot()
    m.put("next")
    m.service_page()
    m.report.add(L.check("finishUpdateOffered", bool(m.offered()), "the newer app did not offer Finish update"))
    pid = m.pid()
    m.session.click_id("wgex.service.finishUpdate")
    m.report.note(f"OWNER STEP 1: press Cancel in the administrator dialog at the guest console (up to {m.args.owner_wait} s)")
    outcome = m.lab.owner_dialog(60, m.args.owner_wait)
    m.report.add(L.check("administratorDialogShown", outcome != "never", "no administrator dialog appeared"))
    if outcome != "answered":
        if outcome == "waiting":
            m.report.add(L.needs_owner("decline", "the dialog was not seen to close: press Cancel at the guest console if it is still up, then rerun decline-retry"))
        return
    time.sleep(5)
    m.report.add(L.check("oldDaemonStays", m.pid() == pid and int(m.lab.fields("bundle").get("floor", "0")) == m.builds["base"],
                         "the daemon changed although the administrator dialog was declined"))
    m.report.add(L.check("finishUpdateOfferedAgain", bool(m.offered()), "Finish update is not offered again after a decline"))
    m.unchanged("declined")
    m.session.click_id("wgex.service.finishUpdate")
    m.report.note(f"OWNER STEP 2: approve the administrator dialog at the guest console (up to {m.args.owner_wait} s)")
    outcome = m.lab.owner_dialog(60, m.args.owner_wait)
    if outcome != "answered":
        step = "was not seen to close: approve it if it is still up" if outcome == "waiting" else "was not answered: approve it"
        m.await_owner("retry", f"the retry's dialog {step}")
        return
    m.report.add(L.check("handoffCompleted@retry", bool(m.daemon_is("next")), "the newer daemon did not take over after the retry"))


def pending_approval(m):
    if m.args.after_approval:
        up = m.rows.wait("service", RUN_SECONDS * 2, lambda: m.pid().isdigit())
        m.report.add(L.check("serviceRunsAfterApproval", bool(up), "the daemon is not running after the approval"))
        return
    m.run_daemon_of("next")
    m.snapshot()
    reset = subprocess.run(["bash", str(LAB / "tart/lab.sh"), "reset-btm", "--yes-reset"], check=False)
    m.report.add(L.check("btmReset", reset.returncode == 0, "just lab reset-btm --yes-reset failed"))
    if reset.returncode != 0:
        return
    m.rows.open_app()
    approval = m.rows.wait("approval state", 90, lambda: m.rows.shown("wgex.main.openLoginItems") or m.rows.shown("wgex.main.serviceNotice"))
    m.report.add(L.check("approvalNeededShown", bool(approval), "the app shows no service notice or Login Items action after the reset"))
    m.listed("pending")
    m.unchanged("pending")
    m.await_owner("serviceApproval", "approve WGEX in System Settings > Login Items (this cannot be driven)")


RUNNERS = {"downgrade": downgrade, "old-app-new-service": old_app_new_service, "new-app-old-service": new_app_old_service,
           "killed-handoff": killed_handoff, "decline-retry": decline_retry, "pending-approval": pending_approval}


def run(scenario, lab, report, args):
    m = Matrix(scenario, lab, report, args)  # a resume without a pending attempt stops here, before the guest is touched
    lab.stage()
    if args.after_approval:
        m.load_snapshot()  # before the bundles are sent: without it there is nothing to compare with
    m.stage_bundles()
    RUNNERS[scenario](m)
    if any(item["status"] != L.OK for item in report.items):
        return  # a failed check or the owner's step ends the run here; the end checks need a compatible pair
    m.unchanged("end")
    m.works()


def main(argv=None, environ=None):
    environ = os.environ if environ is None else environ
    parser = L.add_common(argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter))
    parser.add_argument("scenario", choices=SCENARIOS)
    parser.add_argument("--base", help="the base WGEX.app (default: the ordinary Lab build)")
    parser.add_argument("--next", help="the next WGEX.app (default: the Tools/lab/update/build.sh output)")
    parser.add_argument("--owner-wait", type=int, default=300, help="seconds to wait for the owner at an administrator dialog")
    parser.add_argument("--after-approval", action="store_true", help="the owner's step is done: continue from there")
    parser.add_argument("--attempt", type=Path, metavar="DIR", help="with --after-approval: the first run's --out (default: this --out)")
    args = parser.parse_args(argv)
    if args.attempt and not args.after_approval:
        parser.error("--attempt goes with --after-approval")
    if args.owner_wait < 1:
        parser.error("--owner-wait is whole seconds")
    if args.dry_run:
        L.print_plan(f"upgrade matrix {args.scenario}", [text for _, text in steps(args.scenario, args.after_approval)])
        return 0
    default_base, default_next = default_paths()
    args.base, args.next = args.base or str(default_base), args.next or str(default_next)
    out = args.out = L.evidence_dir(args, environ)
    if environ.get("WGEX_LAB_VM") not in ("macos26-wgex", "macos27-wgex") or environ.get("WGEX_LAB_USER") != "admin":
        raise SystemExit("run with WGEX_LAB_VM=macos26-wgex or macos27-wgex and WGEX_LAB_USER=admin")
    tag = args.scenario + ("-after-approval" if args.after_approval else "")
    path = L.evidence_begin(out / f"upgrade-{tag}.txt", SCRIPTS)
    report = L.Report(path)
    lab = L.Lab("upgrade-" + args.scenario)
    try:
        run(args.scenario, lab, report, args)
    except (Stop, RuntimeError, OSError, ValueError, KeyError, TypeError, L.Unreadable, subprocess.CalledProcessError) as error:
        report.add(L.check("driver", False, scrub(f"{type(error).__name__}: {error}")[:300]))
    finally:
        lab.session.cleanup()
    return report.code()


if __name__ == "__main__":
    sys.exit(main())
