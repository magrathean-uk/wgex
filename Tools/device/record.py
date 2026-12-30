#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""`just device record`: create or resume the acceptance record of one device (docs/acceptance/iphone-ipad.md).

Writes record-<device>.json and record-<device>.md into --out and saves after every answer, so a sitting can stop at any
prompt (q, end of input or Ctrl-C) and continue by running the same command again. The revision, the state of its tree and the
version come from the build file that `just device build` left beside the app (stamp.py), not from what is checked out now.
With --sha they are stated by hand, and the record says that the tree was not checked. The record holds results and one-line
notes only: synthetic data, never tunnel keys, endpoints or addresses, and a note that looks like one is refused.
Exit status: 0 complete, 3 saved but steps still open, 1 refused, 2 usage.
"""
import argparse
import datetime
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import check  # noqa: E402  (xcconfig_value, shared with `just device check`)
import stamp  # noqa: E402  (the build file beside the app)

LABELS = {"pass": "pass", "fail": "FAIL", "not-available": "not available", None: "open"}
ANSWERS = {"p": "pass", "f": "fail", "n": "not-available"}
FIELD = {
    "sha": re.compile(r"[0-9a-f]{7,40}"),
    "version": re.compile(r"[0-9A-Za-z.]{1,20}"),
    "build": re.compile(r"[0-9A-Za-z.]{1,20}"),
    "model": re.compile(r"[A-Za-z0-9 ().,+/-]{1,60}"),
    "os": re.compile(r"[A-Za-z0-9 ().,+/-]{1,60}"),
}
# What a note must not contain: a WireGuard key, a key or endpoint line, an IPv4 or IPv6 address, or host:port.
PRIVATE = re.compile(
    r"[A-Za-z0-9+/]{43}=|\b(?:PrivateKey|PublicKey|PresharedKey|Endpoint)\b\s*=|\b\d{1,3}(?:\.\d{1,3}){3}\b"
    r"|(?:[0-9A-Fa-f]{1,4}:){3,}[0-9A-Fa-f]{0,4}|\b[\w-]+(?:\.[\w-]+)+:\d{2,5}\b",
    re.I,
)


class Refused(Exception):
    pass


class Interrupted(Exception):
    pass


def ask(prompt):
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise Interrupted


def ask_field(name, prompt):
    while True:
        value = ask(prompt)
        if FIELD[name].fullmatch(value):
            return value
        print("  Not accepted: letters, digits, spaces and . , ( ) + / - only, one line.")


def names_ipv6(note):
    """Whether a word of the note is an IPv6 address, compressed or not; brackets, ports and zones are cut off."""
    for word in re.split(r"[^0-9A-Za-z:.]+", note):
        word = re.sub(r"^[A-Za-z]*[G-Zg-z][A-Za-z]*:", "", word.strip("."))  # a label such as "address:"
        if word.endswith(":") and not word.endswith("::"):
            word = word[:-1]
        if ":" not in word or not any(c.isalnum() for c in word):
            continue
        try:
            ipaddress.IPv6Address(word)
        except ValueError:
            continue
        return True
    return False


def private_note_problem(note):
    if PRIVATE.search(note) or names_ipv6(note):
        return "that looks like a key, an address or an endpoint; describe what you saw without it"
    if len(note) > 200:
        return "keep the note to one short line (200 characters)"
    return None


def attached_device(family, udid, json_file, use_devicectl):
    """(model, OS) of the attached device of this family from `devicectl list devices`, or None to type them instead.

    Only the marketing name and OS version are read: never the device name, UDID or serial number."""
    if json_file is None:
        if not use_devicectl:
            return None
        with tempfile.TemporaryDirectory() as scratch:
            target = Path(scratch) / "devices.json"
            try:
                subprocess.run(["xcrun", "devicectl", "list", "devices", "--quiet", "--json-output", str(target)],
                               check=True, capture_output=True, timeout=60)
                devices = json.loads(target.read_text())
            except (OSError, subprocess.SubprocessError, ValueError):
                return None
    else:
        try:
            devices = json.loads(Path(json_file).read_text())
        except (OSError, ValueError):
            raise Refused(f"cannot read the devicectl listing {json_file}")
    try:
        entries = devices["result"]["devices"]
        found = []
        for entry in entries:
            hardware, connection = entry.get("hardwareProperties") or {}, entry.get("connectionProperties") or {}
            ids = {str(entry.get("identifier", "")).lower(), str(hardware.get("udid", "")).lower()}
            if udid:
                if udid.lower() in ids:
                    found.append(entry)
            elif hardware.get("deviceType") == family and connection.get("tunnelState") not in (None, "unavailable"):
                found.append(entry)
        if len(found) != 1:
            return None
        hardware, properties = found[0].get("hardwareProperties") or {}, found[0].get("deviceProperties") or {}
        if hardware.get("deviceType") not in (None, family):
            raise Refused(f"that device is an {hardware.get('deviceType')}, but the record is for an {family}")
        model = hardware.get("marketingName") or hardware.get("productType")
        version = properties.get("osVersionNumber")
        return (model, f"{hardware.get('platform', 'iOS')} {version}") if model and version else None
    except (KeyError, TypeError, AttributeError):
        return None


def build_file(args):
    if args.app is None:
        raise Refused("nothing says which build is on the device; run this through `just device record`, or state it with --sha")
    try:
        return stamp.verified(args.app)
    except (stamp.Mismatch, OSError) as error:
        raise Refused(f"{error}; or state the revision on the device with --sha")


def same_build(args, record, path):
    """A resumed record keeps to one build: answers about another one would stand under the wrong revision."""
    if args.sha:
        if not record["candidate_sha"].startswith(args.sha) and not args.sha.startswith(record["candidate_sha"]):
            raise Refused(f"{path} belongs to revision {record['candidate_sha']}, not {args.sha}; use another --out")
        return
    built = build_file(args)
    digest = record.get("app_digest")
    if not built["revision"].startswith(record["candidate_sha"]) or (digest and digest != built["app_digest"]):
        raise Refused(f"{path} belongs to another build (revision {record['candidate_sha'][:12]}) than the one made now (revision "
                      f"{built['revision'][:12]}); use another --out, or pass --sha {record['candidate_sha']} if the device still holds "
                      "the recorded build")


def new_record(args, template):
    family = {"iphone": "iPhone", "ipad": "iPad"}[args.device]
    facts = {"sha": args.sha, "version": args.version, "build": args.build}
    tree = digest = None
    if not facts["sha"]:
        built = build_file(args)
        facts["sha"], tree, digest = built["revision"], built["tree_clean"], built["app_digest"]
        # The record vouches for this app by its digest, so its version and build number are the app's own.
        for key in ("version", "build"):
            stamped = built.get(key)
            if stamped and facts[key] not in (None, stamped):
                raise Refused(f"--{key} {facts[key]!r} is not the {key} of the built app ({stamped}); leave --{key} out")
            facts[key] = stamped or facts[key]
    facts["version"] = facts["version"] or check.xcconfig_value(ROOT, "MARKETING_VERSION") or ""
    facts["build"] = facts["build"] or check.xcconfig_value(ROOT, "CURRENT_PROJECT_VERSION") or ""
    for key, value in facts.items():
        if not FIELD[key].fullmatch(value):
            raise Refused(f"--{key} {value!r} is not acceptable")
    model, os_version = args.model, args.os
    if not (model and os_version):
        read = attached_device(family, args.udid, args.devicectl_json, not args.no_devicectl)
        if read:
            model, os_version = model or read[0], os_version or read[1]
            print(f"Read from devicectl: {model}, {os_version}")
    for key, prompt, value in (("model", f'Device model (for example "{family} 17"): ', model),
                               ("os", 'OS and version (for example "iOS 27.0"): ', os_version)):
        if value and not FIELD[key].fullmatch(value):
            raise Refused(f"--{key} {value!r} is not acceptable")
    model = model or ask_field("model", f'Device model (for example "{family} 17"): ')
    os_version = os_version or ask_field("os", 'OS and version (for example "iOS 27.0"): ')
    return {
        "format": template["format"], "notice": template["notice"], "device": args.device, "candidate_sha": facts["sha"],
        "version": facts["version"], "build": facts["build"], "tree_clean": tree, "app_digest": digest, "model": model, "os": os_version,
        "date": args.date or datetime.date.today().isoformat(), "steps": [],
    }


def sync_steps(record, template):
    """Add template steps the record lacks (a new record has none) and fill the ones that wait for a feature."""
    ids = [step["id"] for step in record["steps"]]
    repeated = sorted({step for step in ids if ids.count(step) > 1})
    if repeated:
        raise Refused("the record has steps more than once: " + ", ".join(repeated))
    known = {step["id"]: step for step in record["steps"]}
    template_ids = {step["id"] for step in template["steps"]}
    if set(known) - template_ids:
        raise Refused("the record has steps this template does not: " + ", ".join(sorted(set(known) - template_ids)))
    record["steps"] = [known.get(step["id"]) or {"id": step["id"], "result": None, "note": ""} for step in template["steps"]]
    for entry, step in zip(record["steps"], template["steps"]):
        if step.get("after") and entry["result"] is None:
            entry.update(result="not-available", note=f"after {step['after']}")


def render(record, template):
    steps = {step["id"]: step for step in template["steps"]}
    counts = {key: sum(e["result"] == key for e in record["steps"]) for key in ("pass", "fail", "not-available")}
    answered = sum(counts.values())
    tree = {True: "clean", False: "had uncommitted changes", None: "not checked"}[record["tree_clean"]]
    lines = [
        f"# {'iPhone' if record['device'] == 'iphone' else 'iPad'} acceptance record", "",
        f"> **{record['notice']}**", "",
        "| | |", "|---|---|",
        f"| Candidate revision | `{record['candidate_sha']}` (working tree {tree}) |",
        f"| Version and build | {record['version']} ({record['build']}) |",
        f"| App digest | {'`' + record['app_digest'][:12] + '`' if record.get('app_digest') else 'not checked'} |",
        f"| Device | {record['model']} |", f"| OS | {record['os']} |", f"| Date | {record['date']} |",
        f"| Progress | {answered} of {len(record['steps'])} answered: {counts['pass']} pass, {counts['fail']} fail, "
        f"{counts['not-available']} not available |", "",
    ]
    for letter, title in template["sections"].items():
        lines += [f"## Part {letter}. {title}", "", "| Step | Needs | Result | Note |", "|---|---|---|---|"]
        for entry in record["steps"]:
            if entry["id"].startswith(letter):
                step = steps[entry["id"]]
                note = entry["note"].replace("|", "\\|")
                lines.append(f"| {entry['id']} {step['title']} | {', '.join(step['needs']) or 'none'} | "
                             f"{LABELS[entry['result']]} | {note} |")
        lines.append("")
    return "\n".join(lines)


def save(out, record, template):
    """Atomic writes: an interruption never leaves a half-written record."""
    for name, text in ((f"record-{record['device']}.json", json.dumps(record, indent=2) + "\n"),
                       (f"record-{record['device']}.md", render(record, template) + "\n")):
        temporary = out / f".{name}.tmp"
        temporary.write_text(text)
        os.replace(temporary, out / name)


def sit(record, template, out):
    steps = {step["id"]: step for step in template["steps"]}
    for entry in record["steps"]:
        if entry["result"] is not None:
            continue
        step = steps[entry["id"]]
        needs = ", ".join(step["needs"]) or "none"
        print(f"\n[{entry['id']}] {step['title']}   (needs: {needs})\n    look for: {step['look']}")
        while entry["result"] is None:
            answer = ask("    Result: p = pass, f = fail, n = not available, s = skip for now, q = quit: ").lower()
            if answer == "q":
                raise Interrupted
            if answer == "s":
                break
            if answer not in ANSWERS:
                continue
            while True:
                note = ask("    One-line note" + (" (Enter for none): " if answer == "p" else " (required): "))
                problem = private_note_problem(note) or (None if note or answer == "p" else "a note is required here")
                if not problem:
                    break
                print(f"  Not accepted: {problem}.")
            entry["result"], entry["note"] = ANSWERS[answer], note
            save(out, record, template)


def main(argv):
    parser = argparse.ArgumentParser(prog="just device record", description=__doc__.split("\n\n")[0])
    parser.add_argument("--device", choices=("iphone", "ipad"), required=True)
    parser.add_argument("--out", required=True, type=Path, help="directory for the record files (created if needed)")
    parser.add_argument("--app", type=Path, help="the device build; `just device record` passes it")
    parser.add_argument("--sha", help="state the revision on the device by hand (default: the build file beside the app)")
    parser.add_argument("--version")
    parser.add_argument("--build")
    parser.add_argument("--model", help="skip the model prompt")
    parser.add_argument("--os", help="skip the OS prompt")
    parser.add_argument("--udid", help="read model and OS of this attached device with devicectl")
    parser.add_argument("--devicectl-json", help="use this saved `devicectl list devices` JSON instead of running devicectl")
    parser.add_argument("--no-devicectl", action="store_true", help="do not run devicectl; type model and OS")
    parser.add_argument("--date", help="YYYY-MM-DD (default: today)")
    args = parser.parse_args(argv)
    template = json.loads((HERE / "template.json").read_text())
    try:
        if args.sha is not None and not FIELD["sha"].fullmatch(args.sha):
            raise Refused(f"--sha {args.sha!r} is not a revision of 7 to 40 lower-case hexadecimal characters")
        if args.out.exists() and not args.out.is_dir():
            raise Refused(f"{args.out} exists and is not a directory")
        args.out.mkdir(parents=True, exist_ok=True)
        path = args.out / f"record-{args.device}.json"
        if path.exists():
            try:
                record = json.loads(path.read_text())
            except ValueError:
                raise Refused(f"{path} is not valid JSON; move it away to start again")
            if record.get("device") != args.device or record.get("format") != template["format"]:
                raise Refused(f"{path} is not a format-{template['format']} record for {args.device}")
            same_build(args, record, path)
            print(f"Resuming {path} (revision {record['candidate_sha'][:12]}).")
        else:
            record = new_record(args, template)
        sync_steps(record, template)
        save(args.out, record, template)
        sit(record, template, args.out)
    except Refused as error:
        print(f"device record: {error}", file=sys.stderr)
        return 1
    except Interrupted:
        print("Saved. Run the same command again to resume.")
        return 3
    open_steps = sum(e["result"] is None for e in record["steps"])
    print(f"\nRecord written to {args.out}/record-{args.device}.md")
    if open_steps:
        print(f"{open_steps} steps are still open; run the same command again to answer them.")
        return 3
    print("Complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
