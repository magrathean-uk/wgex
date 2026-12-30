# SPDX-License-Identifier: MIT
"""Lifecycle lab tooling (issues 2, 6, 7): the rules, parsers and plumbing the three guest drivers share.

  Tools/lab/lifecycle/midsave.py          app killed in the middle of a save (create, edit, draft completion)
  Tools/lab/uninstall/removal.py    Settings > Service removal: keep, purge, cancel, denied, interrupted, reinstall
  Tools/lab/update/matrix.py              upgrade matrix over a base and a next bundle

Everything judged here is a pure function over text the guest script (guest-lifecycle.sh) printed: NAME=VALUE lines of
fixed words, counts and 12-hex digests, never a key, a token or a document. A value that cannot be read is a FAIL naming
what could not be read; nothing passes by default. A check prints `name: ok` or `name: FAIL detail`; a step only the
owner can do (an administrator dialog's Cancel, a Login Items approval) prints `name: NEEDS-OWNER detail` and the run
exits 3, never 0. Drivers write the evidence header (Tools/lab/evidence-header.py, through `clean-guest.sh header`) at the
top of every file they create, so the file says whether the lab admin grant was in force.
"""
import argparse
import hashlib
import importlib.util
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LAB = ROOT / "Tools/lab"
GUEST_SCRIPT = LAB / "lifecycle/guest-lifecycle.sh"
OK, FAIL, OWNER = "ok", "FAIL", "NEEDS-OWNER"
EXIT_FAILED, EXIT_OWNER = 1, 3
UUID = re.compile(r"[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}")
FIELD = re.compile(r"^([A-Za-z][A-Za-z0-9.-]{0,63})=(.{0,300})$")
DIGEST = re.compile(r"[0-9a-f]{12}")


class Unreadable(Exception):
    """A value a rule needs was not printed (a failed guest read): the check says so instead of passing."""


# Results.

def check(name, met, detail=""):
    return dict(name=name, status=OK if met else FAIL, detail=detail)


def needs_owner(name, detail):
    return dict(name=name, status=OWNER, detail=detail)


def line(item):
    """The one line a check prints: `name: ok`, `name: FAIL detail` or `name: NEEDS-OWNER detail`."""
    if item["status"] == OK:
        return f"{item['name']}: ok"
    return f"{item['name']}: {item['status']} {item['detail']}".rstrip()


def exit_code(items):
    """0 only when at least one check ran and every one is ok; FAIL beats NEEDS-OWNER; no check at all is a failure."""
    if not items or any(item["status"] == FAIL for item in items):
        return EXIT_FAILED
    return EXIT_OWNER if any(item["status"] == OWNER for item in items) else 0


def guarded(name, rule, *args):
    """rule(*args) as a list of checks; an Unreadable value becomes one FAIL, so a failed read never reads as a pass."""
    try:
        return rule(*args)
    except Unreadable as error:
        return [check(name, False, f"cannot be made: {error}")]


class Report:
    """Collects checks, prints each line and appends it to the evidence file."""

    def __init__(self, path=None, out=None):
        self.items, self.path, self.out = [], path, out or sys.stdout

    def emit(self, text):
        print(text, file=self.out)
        if self.path:
            with open(self.path, "a") as handle:
                handle.write(text + "\n")

    def add(self, *items):
        for item in items:
            self.items.append(item)
            self.emit(line(item))

    def note(self, text):
        self.emit("note: " + text)

    def code(self):
        return exit_code(self.items)


# Guest output.

def parse_fields(text):
    """NAME=VALUE lines of a guest answer as a dict (the last one wins); lines that are not fields are ignored."""
    fields = {}
    for raw in (text or "").splitlines():
        found = FIELD.match(raw.strip())
        if found:
            fields[found[1]] = found[2]
    return fields


def parse_multi(text, name):
    """Every value of a repeated field (the btm lines), in order."""
    prefix = name + "="
    return [raw.strip()[len(prefix):] for raw in (text or "").splitlines() if raw.strip().startswith(prefix)]


def number(fields, name):
    value = fields.get(name, "")
    if not re.fullmatch(r"[0-9]{1,9}", value):
        raise Unreadable(f"{name} not printed")
    return int(value)


def guarded_number(fields, name):
    """number() for a wait loop: a value that is not printed yet counts as 0 instead of ending the wait."""
    try:
        return number(fields, name)
    except Unreadable:
        return 0


def word(fields, name, allowed):
    value = fields.get(name)
    if value not in allowed:
        raise Unreadable(f"{name} not printed")
    return value


# The profile store as the guest's `store` action prints it.

def store_view(fields):
    """The saved tunnels' public facts: per profile id the document digest, key-reference digest, referenced and missing key
    counts, MTU and peer count; plus the journal counts. Raises Unreadable when the store read failed."""
    word(fields, "containerPresent", ("true", "false"))
    profiles = {}
    for name, value in fields.items():
        if name.startswith("profile."):
            ident = name[len("profile."):]
            if not UUID.fullmatch(ident) or not DIGEST.fullmatch(value):
                raise Unreadable("a profile line is malformed")
            profiles[ident] = dict(
                doc=value, keys=fields.get("keyRefs." + ident, ""), referenced=fields.get("keysReferenced." + ident, ""),
                missing=fields.get("keysMissing." + ident, ""), mtu=fields.get("docMtu." + ident, ""),
                peers=fields.get("docPeers." + ident, ""))
            for key in ("referenced", "missing", "peers"):
                if not re.fullmatch(r"[0-9]{1,6}", profiles[ident][key]):
                    raise Unreadable(f"{key} of a profile not printed")
            if not DIGEST.fullmatch(profiles[ident]["keys"]):
                raise Unreadable("key-reference digest of a profile not printed")
    if "unreadableDocument" in fields:
        raise Unreadable("a profile document could not be read")
    view = dict(profiles=profiles, container=fields["containerPresent"] == "true", keyFiles=number(fields, "labSecretFiles"))
    if fields.get("journal") not in ("absent", "present"):
        raise Unreadable("the save journal could not be read")
    view["journal"] = fields["journal"]
    for key in ("pendingSaves", "retiring", "deleting", "failedDeletions", "unregistering"):
        view[key] = number(fields, key) if view["journal"] == "present" else 0
    view["journalKeyMatches"] = number(fields, "journalKeyMatches")
    return view


def digests_unchanged(before, after):
    """Profile documents and key references are the same set with the same digests (one check per kind, so a failure names
    which changed)."""
    same_ids = set(before["profiles"]) == set(after["profiles"])
    docs = same_ids and all(before["profiles"][i]["doc"] == after["profiles"][i]["doc"] for i in before["profiles"])
    keys = same_ids and all(before["profiles"][i]["keys"] == after["profiles"][i]["keys"] for i in before["profiles"])
    gone = sorted(set(before["profiles"]) ^ set(after["profiles"]))
    return [check("profileDocumentsUnchanged", docs, f"tunnels that appeared or vanished: {len(gone)}" if not same_ids else "a document digest differs"),
            check("keyReferencesUnchanged", keys, "a key reference digest differs" if same_ids else "the tunnel set differs")]


def created_id(before, after):
    """The id of the one tunnel an interrupted create added to the store of before; None when there is none, or when the tunnel
    set changed in any other way (revision_checks fails that)."""
    new_ids = set(after["profiles"]) - set(before["profiles"])
    if len(new_ids) != 1 or set(before["profiles"]) - set(after["profiles"]):
        return None
    return new_ids.pop()


def revision_checks(kind, before, after, target=None, mtu="1380"):
    """After an interrupted save the tunnel is the old or the new COMPLETE revision, never half of each.

    Old: the document digest of before, every referenced key present (create: no new tunnel and no stray key file). New:
    the edit's markers (MTU and a peer), at least a private and a preshared key referenced, every referenced key present.
    A tunnel with a missing key, or with the document of one revision and nothing of the other, is a FAIL."""
    new_ids = sorted(set(after["profiles"]) - set(before["profiles"]))
    if kind == "create":
        if len(new_ids) > 1 or set(before["profiles"]) - set(after["profiles"]):
            return [check("revisionComplete", False, "the tunnel set changed in more than one way")]
        if not new_ids:
            clean = after["keyFiles"] == before["keyFiles"]
            return [check("revisionComplete", clean, "old revision (no tunnel) but key files were left behind" if not clean else "")]
        item = after["profiles"][new_ids[0]]
    else:
        if target not in before["profiles"] or set(before["profiles"]) != set(after["profiles"]):
            return [check("revisionComplete", False, "the tunnel under test is missing or the tunnel set changed")]
        item = after["profiles"][target]
        if item["doc"] == before["profiles"][target]["doc"]:
            return [check("revisionComplete", item["missing"] == "0", f"old revision but {item['missing']} referenced keys are missing")]
    complete = (item["mtu"] == mtu and int(item["peers"]) >= 1 and int(item["referenced"]) >= 2 and item["missing"] == "0")
    return [check("revisionComplete", complete,
                  f"neither the old nor the new revision: mtu={item['mtu']} peers={item['peers']} referenced={item['referenced']} "
                  f"missing={item['missing']}")]


def keys_load_check(view, ident):
    """Every key the tunnel's document references exists as a readable key file."""
    item = view["profiles"].get(ident)
    if item is None:
        return check("keysLoad", False, "the tunnel under test is not in the store")
    return check("keysLoad", item["missing"] == "0" and int(item["referenced"]) >= 1,
                 f"{item['missing']} of {item['referenced']} referenced keys are missing")


def pending_repair_check(view, retry_rows):
    """A pending repair is either absent or shown as a Retry row (one per pending save)."""
    pending = view["pendingSaves"]
    if pending == 0:
        return check("pendingRepair", True)
    return check("pendingRepair", retry_rows >= pending,
                 f"{pending} pending save(s) in the journal but {retry_rows} Retry row(s) shown")


def journal_key_check(view):
    return check("noKeyMaterialInJournal", view["journalKeyMatches"] == 0, f"{view['journalKeyMatches']} key value(s) found in the journal")


# Registrations.

def parse_btm(lines, label):
    """Counts of background-item registrations for the daemon label from the guest's trimmed `sfltool dumpbtm` lines (UUID,
    Type, Identifier, Disposition). Blocks start at a UUID line. Returns dict(daemon=, app=, enabled=): entries of type daemon
    with Identifier 16.<label>, entries of type app with 2.<label minus .daemon>, and how many of the daemon entries are enabled."""
    app_id = "2." + label[:-len(".daemon")] if label.endswith(".daemon") else "2." + label
    counts = dict(daemon=0, app=0, enabled=0)
    kind = disposition = None
    block = []
    for raw in lines + ["UUID: end"]:
        text = raw.strip()
        if text.startswith("UUID:"):
            for entry_kind, ident, enabled in block:
                if entry_kind == "daemon" and ident == "16." + label:
                    counts["daemon"] += 1
                    counts["enabled"] += 1 if enabled else 0
                elif entry_kind == "app" and ident == app_id:
                    counts["app"] += 1
            block, kind, disposition = [], None, None
        elif text.startswith("Type:"):
            kind = text.split()[1] if len(text.split()) > 1 else ""
        elif text.startswith("Disposition:"):
            disposition = "enabled" in text.split("(0x")[0]
        elif text.startswith("Identifier:") and len(text.split()) > 1:
            block.append((kind, text.split()[1], bool(disposition)))
    return counts


def service_view(text):
    """The guest's `services` answer: launchd job, daemon pid, one pf reference count and the BTM registrations."""
    fields = parse_fields(text)
    view = dict(job=word(fields, "launchdJob", ("present", "absent")), pid=fields.get("daemonPid", ""),
                pf=number(fields, "pfReferences"))
    if not re.fullmatch(r"[0-9]{1,9}|none", view["pid"]):
        raise Unreadable("daemonPid not printed")
    if fields.get("btmRead") != "ok" or not fields.get("label"):
        raise Unreadable("the background item list could not be read")
    view["btm"] = parse_btm(parse_multi(text, "btm"), fields["label"])
    return view


def one_registration_checks(view):
    """Exactly one pf reference and one background-item registration (no duplicate after a hand-off or reinstall)."""
    return [check("onePfReference", view["pf"] == 1, f"{view['pf']} pf references"),
            check("oneBackgroundItem", view["btm"]["daemon"] == 1, f"{view['btm']['daemon']} daemon registrations")]


def service_gone_checks(view):
    """The service after a removal, read from launchd and the background item list independently of the app's own screen."""
    return [check("launchdJobAbsent", view["job"] == "absent", "launchd still has the daemon job"),
            check("daemonNotRunning", view["pid"] == "none", f"daemon pid {view['pid']}"),
            check("noEnabledBackgroundItem", view["btm"]["enabled"] == 0, f"{view['btm']['enabled']} enabled daemon item(s)")]


def service_unchanged_checks(before, after):
    return [check("daemonUntouched", after["job"] == "present" and after["pid"] == before["pid"] and before["pid"] != "none",
                  f"daemon pid {before['pid']} then {after['pid']}"),
            check("registrationUnchanged", after["btm"] == before["btm"], "the background item registration changed")]


def parse_handshakes(answer):
    """The peer's `date +%s` then `wg show wg0 latest-handshakes` as dict(now, epochs), or None when it is not readable. The
    public keys on those lines are not kept."""
    rows = [raw.split() for raw in (answer or "").splitlines() if raw.strip()]
    if not rows or len(rows[0]) != 1 or not rows[0][0].isdigit():
        return None
    return dict(now=int(rows[0][0]), epochs=[int(row[1]) for row in rows[1:] if len(row) == 2 and row[1].isdigit()])


def handshake_check(before_epoch, answer):
    """The peer's clock read BEFORE the connect, then its handshake list read after: some handshake is not older than that read
    (one clock, so no skew) and not in the future."""
    sample = parse_handshakes(answer)
    if sample is None or not isinstance(before_epoch, int):
        return check("handshake", False, "cannot be made: the peer's clock or handshake list was not readable")
    epochs = sample["epochs"]
    fresh = [epoch for epoch in epochs if before_epoch <= epoch <= sample["now"] + 5]
    return check("handshake", bool(fresh), f"no handshake since the connect ({len(epochs)} listed, newest {max(epochs) if epochs else 'none'}, "
                                           f"connect at {before_epoch}, peer now {sample['now']})")


def peer_epoch(text):
    first = (text or "").split()
    return int(first[0]) if first and first[0].isdigit() else None


def downgrade_refused(fields):
    """The daemon under an older bundle refused to serve: the recorded build floor is above the bundle's build, the daemon's own
    refusal is in its log since the restart, and a real status request is not answered. A refusing daemon stays alive for 60 s
    before it exits with status 78, so a missing process proves nothing (and a running one is not a failure): the log line does."""
    floor, build, refused = number(fields, "floor"), number(fields, "build"), number(fields, "refusedLines")
    answer = word(fields, "answer", ("ok", "none"))
    return [check("downgradeRefused", floor > build and refused > 0 and answer == "none",
                  f"floor {floor}, bundle build {build}, refusal lines since the restart {refused}, status request answered: {answer == 'ok'}")]


# Removal and reinstall.

def sentinel_checks(fields):
    """Data of other owners survives: the file beside the app container (same digest) and the keychain item of another service."""
    return [check("sentinelFileIntact", word(fields, "sentinelFile", ("intact", "changed")) == "intact", "the file beside the container changed or is gone"),
            check("sentinelKeychainItemPresent", word(fields, "sentinelKeychain", ("present", "absent")) == "present",
                  "the keychain item of another service is gone")]


def keep_checks(before, after):
    """Default removal keeps the owner's data: every saved and draft profile document and key reference unchanged, the container
    still there, and no save left half done."""
    return digests_unchanged(before, after) + [
        check("containerKept", after["container"], "the app container is gone after a removal that keeps data"),
        check("draftKept", any(int(p["peers"]) == 0 for p in after["profiles"].values()), "the draft tunnel is gone")]


def purge_checks(after):
    """Opt-in purge removes what WGEX owns: the container (documents, journal, settings) and every key file."""
    return [check("containerRemoved", not after["container"], "the app container is still there after a purge"),
            check("noProfilesLeft", not after["profiles"], f"{len(after['profiles'])} profile document(s) left"),
            check("noKeyFilesLeft", after["keyFiles"] == 0, f"{after['keyFiles']} key file(s) left")]


def listed_check(view, listed):
    """The sidebar shows exactly the saved tunnels (a draft included): profiles are readable, not diagnosed as missing."""
    expected = set(view["profiles"])
    return check("profilesListed", {item.upper() for item in listed} == expected,
                 f"sidebar shows {len(listed)} tunnel(s), the store holds {len(expected)}")


def interruption_landed(fields):
    """The kill came after the service step and before the app-data step: the watcher confirmed the kill (killed=1, see
    interrupt_watch in guest-lifecycle.sh), and the container was still there once the app was gone."""
    return check("interruptedBetweenSteps", fields.get("killed") == "1" and fields.get("containerPresent") == "true",
                 f"killed={fields.get('killed')} containerPresent={fields.get('containerPresent')} reason={fields.get('reason')}; "
                 "the interruption did not land between the steps, rerun")


def newer_check(installed, staged):
    ok = installed.isdigit() and staged.isdigit() and int(staged) > int(installed)
    return check("newerBundle", ok, f"installed build {installed}, bundle build {staged}")

# Plumbing shared by the drivers.

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def add_common(parser):
    parser.add_argument("--dry-run", action="store_true", help="print the plan; change nothing, contact no guest")
    parser.add_argument("--out", type=Path, help="evidence directory outside the repository (or WGEX_LAB_EVIDENCE_DIR)")
    return parser


def evidence_dir(args, environ):
    """The evidence directory: --out, else WGEX_LAB_EVIDENCE_DIR; absolute, outside the repository. A real run needs one."""
    chosen = args.out or (Path(environ["WGEX_LAB_EVIDENCE_DIR"]) if environ.get("WGEX_LAB_EVIDENCE_DIR") else None)
    if chosen is None:
        if args.dry_run:
            return None
        raise SystemExit("say where the evidence goes: --out DIR (outside the repository) or WGEX_LAB_EVIDENCE_DIR")
    chosen = Path(chosen)
    if not chosen.is_absolute() or ROOT == chosen or ROOT in chosen.parents:
        raise SystemExit("evidence is an absolute path outside the repository")
    return chosen


def print_plan(title, steps, out=None):
    out = out or sys.stdout
    print(f"dry-run: {title}", file=out)
    for number_, text in enumerate(steps, 1):
        print(f"  {number_}. {text}", file=out)


def evidence_begin(path, scripts, run=subprocess.run):
    """Creates `path` with the evidence header (computed now, by clean-guest.sh header: revision, tree state, guest, and
    whether the lab admin grant was used) and saves the scripts used beside it with their hashes. No file when the header fails."""
    path = Path(path)
    if path.exists() or not path.is_absolute() or ROOT in path.parents:
        raise SystemExit("evidence file must be a new absolute path outside the repository")
    path.parent.mkdir(parents=True, exist_ok=True)
    result = run(["bash", str(LAB / "tart/clean-guest.sh"), "header", "--out", str(path)], check=False)
    if result.returncode != 0 or not path.exists():
        raise SystemExit(f"evidence header failed; no evidence written: {path}")
    copy = Path(str(path) + ".scripts")
    copy.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as handle:
        for script in scripts:
            source = ROOT / script
            shutil.copyfile(source, copy / source.name)
            handle.write(f"script: {script} sha256 {hashlib.sha256(source.read_bytes()).hexdigest()}\n")
        handle.write("\n")
    return path


class Lab:
    """The session of one run: the verdict-live Session (guarded SSH, the same route as the M07 rows), the M07 Rows for the
    GUI and the staged guest script. Built only for a real run."""

    def __init__(self, tag):
        self.live = load("lifecycle_verdict_live", LAB / "verdict-live.py")
        m07 = load("lifecycle_m07_rows", LAB / "m07/m07-rows.py")
        self.session = self.live.Session(tag, {}, no_install=True)
        self.rows = m07.Rows(self.session, self.live, None, 1)
        self.m07 = m07

    def stage(self):
        self.rows.stage()
        for folder, name in (("tart/guest", "gap-status.pl"), ("tart/guest", "wrapping-key.sh"), ("lifecycle", "guest-lifecycle.sh")):
            self.session.guest_file((LAB / folder / name).read_bytes(), name)

    def guest(self, action, *args, check_status=True):
        """One guest-lifecycle.sh action as text."""
        command = shlex.join(["bash", self.session.stage + "/guest-lifecycle.sh", action, *args])
        return self.session.ssh(command, check=check_status, record_stdout=True).decode(errors="replace")

    def fields(self, action, *args):
        return parse_fields(self.guest(action, *args))

    def daemon_verdict(self):
        """(word, detail) of Tools/lab/bootstrap-verdict.py over the guest's facts: is the process that answers a status request
        the installed build (a start after the install, the installed binary, a real answer). `launchctl print` saying running is
        not proof."""
        return load("lifecycle_bootstrap_verdict", LAB / "bootstrap-verdict.py").judge(self.guest("daemon-facts", check_status=False))

    def import_tunnel(self, name, block, mtu=""):
        """A synthetic tunnel with a preshared key, imported through the app's own Add a Tunnel review (the daemon runs);
        returns its profile id (upper case) or raises RuntimeError."""
        rows = self.rows
        conf = self.fields("make-conf", name, str(block), mtu).get("conf", "")
        if not conf.endswith(f"{name}.conf"):
            raise RuntimeError(f"the guest did not write the synthetic conf for {name}")
        rows.open_app()
        rows.keep_import_source(required=False)  # an earlier run's question holds back this file
        # The product's own `wgex import` hands the file to the running app (its review still asks); the click route stays as the
        # fallback so a first run that finds the CLI route unusable still sets up, and says so.
        sent = self.fields("cli-import", conf)
        if sent.get("importDryRunExit") != "0" or sent.get("importExit") != "0":
            print(f"note: wgex import did not take {name} (dry run exit {sent.get('importDryRunExit')}, import exit {sent.get('importExit')}); "
                  "the file was opened through the app instead", file=sys.stderr)
            rows.import_file(conf)
        if not rows.await_id("wgex.importReview.importLabel"):
            raise RuntimeError("the review sheet did not open for the synthetic tunnel")
        rows.press("wgex.importReview.importLabel")
        ident = rows.wait("tunnel stored", 30, lambda: rows.profile_id(name))
        if not ident:
            raise RuntimeError(f"the synthetic tunnel {name} was not stored")
        rows.keep_import_source()
        return ident.upper()

    def create_draft(self, name):
        """Create Empty Tunnel with a name and an address, Save: a draft (no peer, so nothing is registered in the daemon)."""
        rows = self.rows
        rows.open_app()
        rows.press("wgex.main.sidebarImport")
        if not rows.await_id("wgex.importReview.createEmpty"):
            raise RuntimeError("Add a Tunnel did not show Create Empty Tunnel")
        rows.press("wgex.importReview.createEmpty")
        if not rows.await_id("wgex.editor.publicKey"):
            raise RuntimeError("the editor did not open for an empty tunnel")
        rows.type_into("wgex.editor.field.name", name)
        rows.type_into("wgex.editor.field.addresses", "10.250.0.2/32")
        rows.press("wgex.editor.save")
        ident = rows.wait("draft stored", 30, lambda: rows.profile_id(name))
        if not ident:
            raise RuntimeError(f"the draft tunnel {name} was not stored")
        return ident.upper()

    def services(self):
        return service_view(self.guest("services"))

    def watch_no_reregister(self, seconds, step=10):
        """The service stays absent for `seconds` (sampled every `step`): launchd has no job and no daemon item is enabled."""
        import time
        end, last = time.monotonic() + seconds, None
        while True:
            last = self.services()
            if last["job"] != "absent" or last["btm"]["enabled"] != 0 or time.monotonic() >= end:
                return last
            time.sleep(step)

    def dialog_state(self):
        """The real administrator dialog: "up" (SecurityAgent shows its one window), "closed" (no SecurityAgent, or one with no
        window) or "unknown" (any other answer: unreadable, empty, several windows). Read only; nothing is typed or pressed."""
        answer = self.session.gap_action("agent-state", check=False).strip()
        if answer == b"agent=running windows=1":
            return "up"
        return "closed" if answer in (b"agent=absent", b"agent=running windows=0") else "unknown"

    def owner_dialog(self, seen_seconds, gone_seconds):
        """The owner's step at a real administrator dialog: "never" (none appeared), "waiting" (not seen to close
        within the bound: still up, or its state could not be read) or "answered" (it came and went; what the owner chose is
        read from the product's state, not from here)."""
        if not self.rows.wait("administrator dialog", seen_seconds, lambda: self.dialog_state() == "up"):
            return "never"
        if not self.rows.wait("owner answer", gone_seconds, lambda: self.dialog_state() == "closed"):
            return "waiting"
        return "answered"

    def peer_clock(self):
        return peer_epoch(self.session.peer("date", "+%s", check=False).decode(errors="replace"))

    def peer_handshakes(self):
        answer = self.session.peer("sh", "-c", "date +%s; sudo -n wg show wg0 latest-handshakes", check=False)
        return answer.decode(errors="replace")


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
