#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The generated list of lab rows that cannot run unattended on the clean guest, with the reason, and the table of every row
in rows.json with whether it runs on the clean guest after `just lab clean ssh`, what it still needs and its command line.

  pending-rows.py            the pending list: ROW | kind | reason (rows.json gaps, rows that need the owner, the on-demand
                             rows that need hardware or a fixture)
  pending-rows.py --table    every rows.json row: runnable on the clean guest, needs, command
  pending-rows.py --row ROW  the one reason for one pending row (exit 1 when it is not pending)

The reasons of gap rows are read from rows.json itself, so the list cannot drift from the catalogue. NEEDS below is the one place
that records what each runnable row needs; a test fails when a row is added to rows.json without an entry here.
Standard library only.
"""
import importlib.util
import json
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parent
COMMON = "clean guest after `just lab clean ssh`, Lab app installed and daemon approved, snapshot `ready` taken, peer and relay up"
# row -> (needs, kind). kind is "ready" (runs unattended), "owner" (the owner at the console), "fixture" (an extra fixture or
# bundle the lab must supply), "gap" (declared gap, see rows.json) or "os" (tied to one macOS release on purpose).
NEEDS = {
    "M5.1-02": ("routable IPv6 topology and a dual-stack peer", "gap"),
    "M5.1-03": ("an IPv6-only network with NAT64/DNS64", "gap"),
    "M5.1-10": ("a controlled DNS endpoint and a live Lockdown setting", "gap"),
    "M5.1-11": ("controlled A/AAAA endpoint DNS and an IPv6 fixture", "gap"),
    "M5.2-01": ("two routable guest adapters with distinct gateways, or Wi-Fi hardware", "gap"),
    "M5.2-03": ("a second DHCP gateway the owner controls", "gap"),
    "M5.3-08": ("a deterministic transaction barrier in the daemon", "gap"),
    "M5.4-05": ("Internet Sharing setup and a second adapter", "gap"),
    "M5.4-06": ("AirDrop and Continuity hardware and an authorised test device", "gap"),
    "M5.3-09": ("the owner at the guest console for the relogin (the driver never types a password)", "owner"),
    "LOGIN-SILENT": ("the owner at the guest console for the login that must start the app silently", "owner"),
    "BOOT-SECRETS": ("the owner at the guest console for the login after the boot-before-login check", "owner"),
    "M5.3-07": ("a second bundle (the update build, made by the row) and the Finish update approval: `just lab admin-grant` first", "fixture"),
    "UNINSTALL": ("the console driver (`WGEX_LAB_VNC_FILE` set to an absolute path), which types the four administrator approvals; an approval typed by "
                  "hand does not pass: see UNINSTALL in Tools/lab/tart/README.md", "fixture"),
    "RT-17": ("Rosetta in the guest (the row installs it; needs the guest's route to Apple during the install)", "fixture"),
    "IPERF3": ("`just lab iperf3 fetch` once on the host", "fixture"),
    "DNS-TUNNEL": ("the dns profile (`just lab profile dns`)", "fixture"),
    "M04-T13-NAME": ("the full4-name profile and the wildcard-DNS endpoint name", "fixture"),
    "M04-T13-NAME-FAIL": ("the full4-name profile and the wildcard-DNS endpoint name", "fixture"),
    "M04-T13-VPS-LOOKUP": ("the full4-name profile and the wildcard-DNS endpoint name", "fixture"),
    "OD-SLOW-STOP-START": ("the profile's Ethernet rule saved once through the app (`just lab verdict ONDEMAND-ETH`)", "fixture"),
    "OD-DUP-EVENTS": ("the profile's Ethernet rule saved once through the app (`just lab verdict ONDEMAND-ETH`)", "fixture"),
    "OD-OFFLINE-BOOT": ("the profile's Ethernet rule saved once through the app; a reboot of the guest", "fixture"),
    "OD-SIGNIN-LINKLOSS": ("the profile's Ethernet rule saved once through the app; the lab relay on the host", "fixture"),
    "OD-MANUAL-STOP-CYCLE": ("the profile's Ethernet rule saved once through the app; a Lab daemon with the power injection", "fixture"),
    "OD-SIGNIN-EXTEND": ("a lab driver that asks for the extension and compares the close times (see rows.json)", "gap"),
    "AUTH-REAL": ("a macOS 27 guest restored from macos27-base and the real system administrator dialog; the lab admin grant would void it", "os"),
}
SIMPLE = ("M5.1-01", "M5.1-04", "M5.1-05", "M5.1-06", "M5.1-07", "M5.1-08", "M5.1-09", "M5.2-04", "M5.3-01", "M5.3-02", "M5.3-03", "M5.3-10", "M5.4-01",
          "M5.4-02", "M5.4-03", "M5.4-04", "M5.4-07", "RT-16", "RT-21", "RT-22", "CRASH-TERM", "CRASH-TOKEN", "CRASH-PF-DISABLE",
          "REBOOT-INTENT", "REBOOT-LOCKDOWN", "POWER-WAKE", "CRASH-KILL-APP", "CRASH-KILL-NO-APP", "EN0-LOSS", "ONDEMAND-ETH")
for _row in SIMPLE:
    NEEDS[_row] = ("nothing beyond the common setup", "ready")
# Rows with their own entry in rows.json that do not run through `just lab verdict ROW`.
COMMANDS = {row: f"just lab ondemand run {row} --out DIR" for row in ("OD-SLOW-STOP-START", "OD-DUP-EVENTS", "OD-OFFLINE-BOOT", "OD-SIGNIN-LINKLOSS", "OD-MANUAL-STOP-CYCLE")}
COMMANDS["OD-SIGNIN-EXTEND"] = "pending: no lab driver"
COMMANDS.update({"AUTH-REAL": "WGEX_LAB_VM=macos27-wgex WGEX_LAB_USER=admin WGEX_LAB_SNAPSHOT_PREFIX=macos27- just lab verdict AUTH-REAL --report-root DIR"})


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def catalogue():
    return json.loads((LAB / "rows.json").read_text())["rows"]


def brief(text, limit=240):
    text = " ".join(str(text).split())
    return text if limit is None or len(text) <= limit else text[:limit - 1].rstrip() + "…"


def runnable(row):
    """Whether a rows.json row runs on the clean guest once the SSH step is done; False for gaps and the macOS 27 row."""
    return NEEDS[row][1] in ("ready", "owner", "fixture")


def command(row):
    return COMMANDS.get(row, f"just lab verdict {row}")


def pending(limit=240):
    """[(row, kind, reason)] in a stable order: rows.json gaps, rows that need the owner, then the on-demand rows."""
    rows = catalogue()
    scenarios = load("pending_scenarios", LAB / "ondemand/scenarios.py")
    found = []
    for row, item in rows.items():
        if item.get("gap"):
            found.append((row, "gap", brief(item["gap"], limit)))
    for row, (needs, kind) in NEEDS.items():
        if kind == "owner":
            found.append((row, "owner", needs))
    for row, (kind, reason) in scenarios.PENDING.items():
        found.append((row, kind, reason))
    return found


def table():
    rows = catalogue()
    lines = ["row | runs on the clean guest | still needs | command"]
    for row, item in rows.items():
        needs, kind = NEEDS[row]
        lines.append(f"{row} | {'yes' if runnable(row) else 'no'} | {needs} | {command(row)}")
    return lines


def missing_entries():
    return sorted(set(catalogue()) - set(NEEDS))


def main(argv):
    if argv == []:
        for row, kind, reason in pending():
            print(f"{row} | {kind} | {reason}")
        return 0
    if argv == ["--table"]:
        print("\n".join(table()))
        return 0
    if len(argv) == 2 and argv[0] == "--row":
        for row, kind, reason in pending(None):
            if row == argv[1]:
                print(f"{row} is pending ({kind}): {reason}")
                return 0
        sys.stderr.write(f"{argv[1]} is not a pending row\n")
        return 1
    sys.stderr.write("usage: pending-rows.py [--table | --row ROW]\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
