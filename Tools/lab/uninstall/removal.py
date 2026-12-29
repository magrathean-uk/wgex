#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Issue 6: removal from Settings > Service in the real Mac app, one phase per run, in the guest.

  removal.py PHASE [VARIANT] --out DIR [--dry-run] [--owner-at-console] [--owner-wait S] [--app WGEX.app] [--continue]

Phases (run them in this order; each is one process, the guest keeps the baseline between them):
  setup                  plant the sentinels (a file beside the app container, a keychain item of another service)
  import                 two saved tunnels with preshared keys and one draft; the store digests are saved as the baseline.
                         wgex-lab-default must already be saved, else the phase stops before it changes anything: reinstall
                         keep --continue connects it, and the store must still equal this baseline then
  remove click|ax|purge  Settings > Service > Uninstall WGEX; confirm by a mouse click (click, purge) or by an accessibility
                         press with no click (ax); purge ticks "also remove profiles and settings". Then read launchd and the
                         background item list independently of the app's screen, Quit, and check the data
  cancel                 the sheet's Cancel: nothing is removed
  deny                   the administrator dialog refused (needs the owner: no lab grant, the owner presses Cancel)
  interrupt keep|purge   kill the app between the service step and the app-data step (a guest watcher), relaunch, retry
  reboot                 reboot the guest; then the service is still gone and nothing registers itself again
  reinstall              install WGEX.app (same or newer build) over the removed state; no unexpected registration, onboarding
                         offered, kept profiles readable (keep) or no profile left (purge); needs the owner for the Login
                         Items approval and, after a purge, the import of wgex-lab-default, then reinstall --continue
                         connects it and checks the handshake

Administrator authorisation: the lab grant only (`just lab admin-grant`; the evidence header says so). Without the grant a
removal stops with NEEDS-OWNER unless --owner-at-console says the owner is at the guest console to approve the real dialog;
that run's header says system dialog. This driver never types a password and never touches a system dialog.
Evidence: OUT/removal-PHASE[-VARIANT].txt, with -continue before .txt for reinstall --continue, so both reinstall runs can share
OUT. A run never writes over an earlier file.
Exit 0 all checks ok, 1 a check failed, 3 needs the owner.
"""
import argparse
import importlib.util
import os
import re
import subprocess
import sys
import time
from pathlib import Path


def _lifecycle():
    spec = importlib.util.spec_from_file_location("lifecycle_shared", Path(__file__).parents[1] / "lifecycle/lifecycle.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = _lifecycle()
PHASES = ("setup", "import", "remove", "cancel", "deny", "interrupt", "reboot", "reinstall")
REMOVE_MODES = ("click", "ax", "purge")
INTERRUPT_VARIANTS = ("keep", "purge")
LAB_PROFILE = "wgex-lab-default"
FIXTURE_IMPORT = (f"import {LAB_PROFILE} (just lab peer client-conf --variant default, just lab clean import default FILE, "
                  "then Add Tunnel in the app)")
SAVED = (("wgex-lab-keep-a", 70), ("wgex-lab-keep-b", 71))
DRAFT = "wgex-lab-keep-draft"
BASELINE = "keep-base"
ADMIN_SECONDS = 300
SHEET_SECONDS = 45
SETTLE_SECONDS = 2
WATCH_SECONDS = 30
KEY_SHAPE = re.compile(r"[A-Za-z0-9+/]{43}=")
BOOT_ID = re.compile(r"[1-9][0-9]*")
SCRIPTS = ("Tools/lab/lifecycle/lifecycle.py", "Tools/lab/uninstall/removal.py", "Tools/lab/lifecycle/guest-lifecycle.sh")


def run_tag(phase, variant=None, resume=False):
    """The name of one run, for its evidence file and its session: a reinstall and its --continue are two runs."""
    return "-".join([phase, *([variant] if variant else []), *(["continue"] if resume and phase == "reinstall" else [])])


def steps(phase, variant=None, app=None, resume=False):
    """The plan of a phase, in order; `run` executes exactly these."""
    head = [("header", f"write the evidence header at the top of OUT/removal-{run_tag(phase, variant, resume)}.txt"),
            ("stage", "stage guest-lifecycle.sh and the M07 helpers; read whether the lab admin grant is in force")]
    sheet = [("sheet", "open Settings > Service > Uninstall WGEX... and wait for the confirmation sheet")]
    removal = [("authorisation", "the lab grant is in force, or --owner-at-console says the owner approves the real dialog; else NEEDS-OWNER"),
               ("confirm", "confirm the sheet (click = a mouse click at the button's centre; ax = AXPress with no click)"),
               ("final", f"wait up to {ADMIN_SECONDS} s for the final screen (Quit WGEX)"),
               ("service", "read launchd, the daemon pid and the background item list in the guest: job gone, no enabled item"),
               ("quit", "press Quit WGEX; the app exits"),
               ("data", "keep: every document and key reference digest equals the baseline, the draft and the container are kept; "
                        "purge: the container and every key file are gone"),
               ("sentinel", "the sentinel file and the other service's keychain item are intact"),
               ("watch", f"watch {WATCH_SECONDS} s: no job, no enabled item, nothing registers itself again")]
    purged = phase == "reinstall" and variant == "purge"
    table = dict(
        setup=[("plant", "plant the sentinel file beside the container and a keychain item of another service; read both back")],
        **{"import": [("fixture", f"{LAB_PROFILE} must already be saved, because the baseline of the keep path must hold it; else FAIL, nothing changed"),
                      ("saved", "import two synthetic tunnels with preshared keys through the app; they connect nowhere"),
                      ("draft", "Create Empty Tunnel (name, address, Save): a draft with no peer"),
                      ("baseline", f"save the store digests as snapshot {BASELINE}; check two saved tunnels and one draft")]},
        remove=sheet + ([("purge", "tick Also remove profiles and settings; read the toggle back")] if variant == "purge" else [])
        + removal,
        cancel=sheet + [("cancel", "press Cancel in the sheet; the sheet closes"),
                        ("unchanged", "daemon pid and registration unchanged, no administrator dialog, digests equal the baseline, sentinels intact")],
        deny=sheet + [("authorisation", "the lab grant must be absent (just lab admin-grant --restore), else FAIL"),
                      ("confirm", "confirm the sheet"),
                      ("owner", "NEEDS-OWNER: the owner presses Cancel in the real administrator dialog; wait --owner-wait s for the app's answer"),
                      ("unchanged", "daemon and registration untouched, no final screen, digests equal the baseline, sentinels intact")],
        interrupt=sheet + [("purge", "purge: tick the option") if variant == "purge" else ("keep", "keep: leave the option off"),
                           ("authorisation", "the lab grant is in force, or --owner-at-console"),
                           ("arm", "arm a guest watcher that SIGKILLs the app the moment launchd has no job (service step done)"),
                           ("confirm", "confirm the sheet"),
                           ("landed", "the watcher killed the app while the container was still there, else FAIL (rerun)"),
                           ("relaunch", "relaunch the app; it offers to finish; press Finish/Retry"),
                           ("final", "wait for the final screen; read the service independently; Quit"),
                           ("data", "keep: digests equal the baseline; purge: container and keys gone"),
                           ("sentinel", "sentinels intact")],
        reboot=[("boot", "read the boot id, which must be a number, else FAIL; sudo shutdown -r now over the guarded session"),
                ("back", "wait for the guest and a different, equally valid boot id"),
                ("service", "launchd has no job, no enabled item"),
                ("watch", f"watch {WATCH_SECONDS} s: nothing registers itself again; the app is not running"),
                ("sentinel", "sentinels intact")],
        reinstall=([("service", "the service from the approval is running: one pf reference, one background item"),
                    ("fixture", f"{LAB_PROFILE} was imported after the purge, else NEEDS-OWNER and no connection") if purged else
                    ("data", f"keep: digests equal the baseline; {LAB_PROFILE} is saved, else no connection"),
                    ("connect", f"connect {LAB_PROFILE}; the lab peer's latest handshake is newer than the connect")] if resume else
                   [("install", f"just lab clean install {app or 'WGEX.app'} (same or newer build; --newer demands a higher build)"),
                    ("first", "open the app; for 30 s no job and no enabled item (no unexpected onboarding registration)"),
                    ("onboarding", "the app offers setting up the service (wgex.main.setup)"),
                    ("readable", "keep: the sidebar lists exactly the stored tunnels and the digests equal the baseline; purge: none"),
                    ("owner", "NEEDS-OWNER: Set Up in the app, then approve WGEX in System Settings > Login Items; "
                              + (f"then {FIXTURE_IMPORT}; " if purged else "") + "rerun with --continue")]))
    return head + table[phase]


class Stop(Exception):
    """The run cannot go on; the message is the FAIL detail."""


def scrub(text):
    return KEY_SHAPE.sub("<redacted>", str(text))


def has_authorisation(lab, report, owner_at_console):
    """True when the removal may start: the lab grant is in force, or the owner says they approve the real dialog."""
    grant = lab.fields("grant-state").get("grant")
    report.note(f"lab admin grant in the guest: {grant}")
    if grant == "present" or owner_at_console:
        return True
    report.add(L.needs_owner("authorisation", "no lab grant: run `just lab admin-grant`, or pass --owner-at-console and approve the dialog yourself"))
    return False


def open_sheet(lab):
    rows = lab.rows
    rows.open_app()
    rows.open_page("service")
    rows.press("wgex.service.uninstallOpen")
    if not rows.await_id("wgex.service.uninstallConfirm", SHEET_SECONDS):
        raise Stop("the uninstall sheet (wgex.service.uninstallConfirm) did not open")


def tick_purge(lab):
    rows = lab.rows
    if rows.read("wgex.service.uninstallPurge") != "0":
        raise Stop("the purge option is not offered off")
    rows.press("wgex.service.uninstallPurge")
    if rows.read("wgex.service.uninstallPurge") != "1":
        raise Stop("the purge option did not turn on")


def confirm(lab, mode):
    """click: a mouse click at the confirm button's centre; ax: AXPress only, no click, no coordinate fallback."""
    rows, session = lab.rows, lab.session
    item = rows.find("wgex.service.uninstallConfirm")
    if not item or not item["frame"]:
        raise Stop("the confirm button is not shown")
    if mode == "ax":
        session.lab("gui", "press", "WGEX", "1", "wgex.service.uninstallConfirm", "press-only", item["role"] or "AXButton")
    else:
        x, y = lab.m07.centre(item["frame"])
        session.lab("gui", "click", str(x), str(y))


def finish_removal(lab, report, variant):
    """From the confirmed sheet to the verdict: final screen, the service read from the guest, Quit, the data, the sentinels,
    the watch."""
    rows = lab.rows
    final = rows.wait("final screen", ADMIN_SECONDS, lambda: rows.shown("wgex.service.uninstallQuit"), interval=2)
    report.add(L.check("finalScreen", bool(final), "the sheet never reached WGEX is uninstalled (Quit WGEX)"))
    if not final:
        return
    report.add(*L.guarded("service", lambda: L.service_gone_checks(lab.services())))
    rows.press("wgex.service.uninstallQuit")
    quit_ok = rows.wait("app exited", 20, lambda: lab.fields("app-state").get("app") == "exited")
    report.add(L.check("appQuit", bool(quit_ok), "Quit WGEX did not end the app"))
    if not quit_ok:
        lab.fields("app-kill")
    view = L.store_view(lab.fields("store"))
    if variant == "purge":
        report.add(*L.purge_checks(view))
    else:
        before = L.store_view(parse_snapshot(lab))
        report.add(*L.keep_checks(before, view))
    report.add(*L.guarded("sentinel", lambda: L.sentinel_checks(lab.fields("sentinel", "check"))))
    report.add(*L.guarded("noReregister", lambda: _watch(lab)))


def _watch(lab):
    last = lab.watch_no_reregister(WATCH_SECONDS)
    return L.service_gone_checks(last)


def parse_snapshot(lab):
    return L.parse_fields(lab.guest("snapshot", "show", BASELINE))


def boot_id(lab):
    """The guest's boot id (kern.boottime in seconds), or None when the answer holds no usable number."""
    value = lab.fields("boot-id").get("boot", "")
    return value if BOOT_ID.fullmatch(value) else None


def run(phase, variant, args, lab, report):
    rows = lab.rows
    lab.stage()
    if phase == "setup":
        planted = lab.fields("sentinel", "plant")
        report.add(L.check("sentinelFilePlanted", planted.get("filePlanted") == "1", "the file beside the container could not be written"),
                   L.check("sentinelKeychainPlanted", planted.get("keychainPlanted") == "1",
                           "the keychain item could not be added (is the login keychain unlocked in the console session?)"))
        report.add(*L.guarded("sentinel", lambda: L.sentinel_checks(lab.fields("sentinel", "check"))))
    elif phase == "import":
        if not rows.profile_id(LAB_PROFILE):
            raise Stop(f"precondition: {LAB_PROFILE} is not saved and the baseline must hold it: {FIXTURE_IMPORT}, then rerun import with a new --out")
        for name, block in SAVED:
            lab.import_tunnel(name, block)
        lab.create_draft(DRAFT)
        lab.guest("snapshot", "save", BASELINE)
        view = L.store_view(parse_snapshot(lab))
        saved = sum(1 for p in view["profiles"].values() if int(p["peers"]) >= 1)
        drafts = sum(1 for p in view["profiles"].values() if int(p["peers"]) == 0)
        report.add(L.check("savedTunnels", saved >= 2, f"{saved} saved tunnel(s) with a peer"),
                   L.check("draftTunnel", drafts == 1, f"{drafts} draft tunnel(s)"))
    elif phase in ("remove", "interrupt"):
        if not has_authorisation(lab, report, args.owner_at_console):
            return
        lab.fields("disconnect")
        before = lab.services()
        if before["job"] != "present":
            raise Stop("precondition: the background service is not running (reinstall and set it up first)")
        purge = variant == "purge"
        open_sheet(lab)
        if purge:
            tick_purge(lab)
        if phase == "remove":
            confirm(lab, "ax" if variant == "ax" else "click")
            finish_removal(lab, report, "purge" if purge else "keep")
        else:
            lab.guest("interrupt-arm", "launchd-absent", str(ADMIN_SECONDS))
            confirm(lab, "click")
            # Longer than the watcher, which still confirms the app's exit after its own limit.
            landed = rows.wait("watcher", ADMIN_SECONDS + 20, lambda: lab.fields("interrupt-result").get("killed") not in (None, "pending"))
            report.add(L.interruption_landed(lab.fields("interrupt-result")) if landed else
                       L.check("interruptedBetweenSteps", False, "the watcher never fired within the bound"))
            rows.open_app()
            again = rows.wait("finish offered", 60, lambda: next(
                (i for i in ("wgex.service.uninstallRetry", "wgex.service.uninstallConfirm") if rows.shown(i)), None))
            if not again:
                raise Stop("the relaunched app did not offer to finish the removal (no Retry or Uninstall control)")
            rows.press(again)
            finish_removal(lab, report, "purge" if purge else "keep")
    elif phase in ("cancel", "deny"):
        before_services = lab.services()
        before_store = L.store_view(parse_snapshot(lab))
        if phase == "deny":
            grant = lab.fields("grant-state").get("grant")
            report.note(f"lab admin grant in the guest: {grant}")
            if grant == "present":
                raise Stop("the lab grant is in force; remove it first (just lab admin-grant --restore) so the real dialog appears")
        open_sheet(lab)
        if phase == "cancel":
            rows.press("wgex.service.uninstallCancel")
            closed = rows.wait("sheet closed", 15, lambda: not rows.shown("wgex.service.uninstallConfirm"))
            report.add(L.check("sheetClosed", bool(closed), "the sheet is still open after Cancel"))
        else:
            confirm(lab, "click")
            report.note(f"OWNER STEP: press Cancel in the administrator dialog at the guest console (waiting up to {args.owner_wait} s)")
            outcome = lab.owner_dialog(60, args.owner_wait)
            report.add(L.check("administratorDialogShown", outcome != "never", "no administrator dialog appeared although the lab grant is absent"))
            if outcome != "answered":
                if outcome == "waiting":
                    report.add(L.needs_owner("administratorDialog", "the dialog was not seen to close: press Cancel at the guest console if it is still up, then rerun deny"))
                return
            time.sleep(5)
            report.add(L.check("noFinalScreen", not rows.shown("wgex.service.uninstallQuit"), "the sheet reached the final screen after a refusal"))
        after = lab.services()
        report.add(*L.service_unchanged_checks(before_services, after))
        report.add(*L.digests_unchanged(before_store, L.store_view(lab.fields("store"))))
        report.add(*L.guarded("sentinel", lambda: L.sentinel_checks(lab.fields("sentinel", "check"))))
    elif phase == "reboot":
        boot = boot_id(lab)
        if not boot:
            raise Stop("precondition: the guest gave no valid boot id before the reboot, so no restart was requested")
        # Unchecked: a reboot that works can cut this SSH session. Only the boot id read afterwards counts.
        lab.session.ssh("sudo -n shutdown -r now", check=False)
        back = None
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            time.sleep(10)
            try:
                back = boot_id(lab)
            except (RuntimeError, OSError):
                back = None
            if back and back != boot:
                break
        report.add(L.check("rebooted", bool(back) and back != boot, "the guest did not come back with a new boot id"))
        if back and back != boot:
            report.add(*L.guarded("service", lambda: L.service_gone_checks(lab.services())))
            report.add(*L.guarded("noReregister", lambda: _watch(lab)))
            report.add(L.check("appNotRunning", lab.fields("app-state").get("app") == "exited", "the app relaunched itself after the reboot"))
            report.add(*L.guarded("sentinel", lambda: L.sentinel_checks(lab.fields("sentinel", "check"))))
    elif phase == "reinstall":
        reinstall(lab, report, variant, args)


def reinstall(lab, report, variant, args):
    rows = lab.rows
    if args.resume:
        view = lab.services()
        report.add(*L.one_registration_checks(view))
        # The service started from the owner's approval, not from `clean bootstrap` (which would register it and so defeat the
        # removal check): it has to be the installed build and answer a real status request, not just show a pid.
        latest = []

        def serving():
            latest[:] = [lab.daemon_verdict()]
            return latest[0][0] == "ok"

        rows.wait("the installed build's daemon answering", 90, serving)
        report.add(L.check("daemonIsInstalledBuild", bool(latest) and latest[0][0] == "ok",
                           f"{latest[0][0]}: {latest[0][1]}" if latest else "no verdict"))
        before = L.store_view(lab.fields("store"))
        if variant != "purge":
            report.add(*L.digests_unchanged(L.store_view(parse_snapshot(lab)), before))
        ident = rows.profile_id(LAB_PROFILE)
        if not ident and variant == "purge":
            report.add(L.needs_owner("connectionFixture", f"{LAB_PROFILE} is not saved, the purge removed every tunnel: {FIXTURE_IMPORT}, "
                                                          "then rerun with a new --out: reinstall purge --continue"))
            return
        if not ident:
            raise Stop(f"{LAB_PROFILE} is not saved, but it belongs in the baseline: delete the wgex-lab-keep-* tunnels in the app, "
                       f"{FIXTURE_IMPORT}, then start again from import with a new --out")
        epoch = lab.peer_clock()
        connected = lab.fields("connect", ident.upper(), "60")
        report.add(L.check("connected", connected.get("phase") == "active" and connected.get("ping") == "ok",
                           f"phase {connected.get('phase')} ping {connected.get('ping')}"),
                   L.handshake_check(epoch, lab.peer_handshakes()))
        lab.fields("disconnect")
        return
    if not args.app:
        raise Stop("reinstall needs --app WGEX.app (the same build, or the newer one from Tools/lab/update/build.sh)")
    installed = lab.fields("bundle").get("build", "")
    result = subprocess.run(["bash", str(L.LAB / "tart/clean-guest.sh"), "install", args.app], check=False)
    report.add(L.check("installed", result.returncode == 0, "just lab clean install failed"))
    if result.returncode != 0:
        return
    now = lab.fields("bundle").get("build", "")
    if args.newer:
        report.add(L.newer_check(installed, now))
    else:
        report.note(f"installed build {installed} then {now}")
    rows.open_app()
    last = lab.watch_no_reregister(WATCH_SECONDS)
    report.add(*L.service_gone_checks(last))
    report.add(L.check("onboardingOffered", rows.shown("wgex.main.setup") or rows.shown("wgex.main.serviceNotice"),
                       "the app shows neither Set Up nor a service notice after the reinstall"))
    view = L.store_view(lab.fields("store"))
    listed = rows.tunnels()
    if variant == "purge":
        report.add(L.check("noTunnelsAfterPurge", not view["profiles"] and not listed, f"{len(view['profiles'])} stored, {len(listed)} listed"))
    else:
        report.add(L.listed_check(view, listed), *L.digests_unchanged(L.store_view(parse_snapshot(lab)), view))
    fixture = f"then {FIXTURE_IMPORT}, " if variant == "purge" else ""
    report.add(L.needs_owner("serviceApproval", "press Set Up in the app and approve WGEX in System Settings > Login Items, "
                                                 f"{fixture}then rerun: reinstall {variant or 'keep'} --continue"))


def main(argv=None, environ=None):
    environ = os.environ if environ is None else environ
    parser = L.add_common(argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter))
    parser.add_argument("phase", choices=PHASES)
    parser.add_argument("variant", nargs="?")
    parser.add_argument("--owner-at-console", action="store_true", help="the owner approves the real administrator dialog")
    parser.add_argument("--owner-wait", type=int, default=300, help="seconds to wait for the owner at the dialog (deny)")
    parser.add_argument("--app", help="the WGEX.app to install (reinstall)")
    parser.add_argument("--newer", action="store_true", help="reinstall: the bundle must have a higher build than the installed one")
    parser.add_argument("--continue", dest="resume", action="store_true", help="reinstall: after the owner's approval")
    args = parser.parse_args(argv)
    allowed = dict(remove=REMOVE_MODES, interrupt=INTERRUPT_VARIANTS, reinstall=("keep", "purge", None))
    if args.phase in allowed and args.variant not in allowed[args.phase]:
        parser.error(f"{args.phase} takes one of: {', '.join(str(v) for v in allowed[args.phase] if v)}")
    if args.phase not in allowed and args.variant is not None:
        parser.error(f"{args.phase} takes no variant")
    if args.owner_wait < 1:
        parser.error("--owner-wait is whole seconds")
    if args.dry_run:
        L.print_plan(f"removal {args.phase} {args.variant or ''}".rstrip(),
                     [text for _, text in steps(args.phase, args.variant, args.app, args.resume)])
        return 0
    out = L.evidence_dir(args, environ)
    if environ.get("WGEX_LAB_VM") not in ("macos26-wgex", "macos27-wgex") or environ.get("WGEX_LAB_USER") != "admin":
        raise SystemExit("run with WGEX_LAB_VM=macos26-wgex or macos27-wgex and WGEX_LAB_USER=admin")
    tag = run_tag(args.phase, args.variant, args.resume)
    path = L.evidence_begin(out / f"removal-{tag}.txt", SCRIPTS)
    report = L.Report(path)
    lab = L.Lab("removal-" + tag)
    try:
        run(args.phase, args.variant, args, lab, report)
    except (Stop, RuntimeError, OSError, ValueError, KeyError, TypeError, L.Unreadable) as error:
        report.add(L.check("driver", False, scrub(f"{type(error).__name__}: {error}")[:300]))
    finally:
        lab.session.cleanup()
    return report.code()


if __name__ == "__main__":
    sys.exit(main())
