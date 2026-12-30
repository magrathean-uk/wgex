#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""`just device check`: do the iOS app and its packet tunnel extension agree, and can this Mac sign them?

Reads project.yml, Config/*.xcconfig, the entitlements and the Info.plists of the iPhone and iPad targets; edits nothing and
needs no device. Every problem is reported, then the exit status is 1. Usage: check.py [--root DIR]
"""
import plistlib
import re
import sys
from pathlib import Path
from xml.parsers.expat import ExpatError

PLACEHOLDER_TEAM = "ABCDE12345"
APP, EXTENSION = "WGEXiOS", "WGEXTunnel-iOS"
POINT = "com.apple.networkextension.packet-tunnel"
GROUPS, NE, KEYCHAIN = (
    "com.apple.security.application-groups",
    "com.apple.developer.networking.networkextension",
    "keychain-access-groups",
)


def xcconfig_value(root, name, configuration="Debug"):
    """Local.xcconfig outranks Base.xcconfig; a [config=...] line outranks a plain one; the last line wins."""
    for file in ("Local.xcconfig", "Base.xcconfig"):
        path = root / "Config" / file
        if not path.is_file():
            continue
        text = path.read_text()
        for pattern in (rf"^{name}\[config={configuration}\]\s*=\s*(.*?)\s*$", rf"^{name}\s*=\s*(.*?)\s*$"):
            found = re.findall(pattern, text, re.M)
            if found:
                return found[-1]
    return None


def expand(value, variables):
    return re.sub(r"\$\((\w+)\)", lambda m: variables.get(m.group(1), m.group(0)), value)


def target_settings(project, name):
    """The few build settings read from one target's block of project.yml (a two-space-indented key under `targets:`)."""
    block = re.search(rf"^  {re.escape(name)}:\n((?:(?:   .*)?\n)*)", project, re.M)
    if not block:
        return None
    body = block.group(1)
    return {
        key: (m.group(1).strip() if (m := re.search(rf"^\s+{key}:\s*(\S.*)$", body, re.M)) else None)
        for key in ("PRODUCT_BUNDLE_IDENTIFIER", "CODE_SIGN_ENTITLEMENTS", "INFOPLIST_FILE")
    } | {"embeds": re.findall(r"- target: (\S+)\n\s+embed: true", body)}


def load_plist(root, relative, problems):
    path = root / relative
    try:
        value = plistlib.loads(path.read_bytes())
    except (OSError, plistlib.InvalidFileException, ValueError, ExpatError):
        problems.append(f"{relative} is missing or is not a property list")
        return {}
    if not isinstance(value, dict):
        problems.append(f"{relative} is not a property list dictionary")
        return {}
    return value


def main(argv):
    root = Path(__file__).resolve().parents[2]
    if argv[:1] == ["--root"] and len(argv) == 2:
        root = Path(argv[1])
    elif argv:
        print("usage: check.py [--root DIR]", file=sys.stderr)
        return 2
    problems = []
    report = []

    # Signing team: Local.xcconfig must supply one, and it must not be the placeholder.
    local = root / "Config" / "Local.xcconfig"
    team = None
    if not local.is_file():
        problems.append("Config/Local.xcconfig is missing: copy Config/Local.xcconfig.example to it and set WGEX_TEAM to your team")
    else:
        local_text = local.read_text()
        if not re.search(r"^WGEX_TEAM(\[config=\w+\])?\s*=", local_text, re.M):
            problems.append("Config/Local.xcconfig does not set WGEX_TEAM, so the placeholder team in Base.xcconfig would be used")
        team = xcconfig_value(root, "WGEX_TEAM")
        if team == PLACEHOLDER_TEAM:
            problems.append(f"WGEX_TEAM is still the placeholder {PLACEHOLDER_TEAM}; set your own team in Config/Local.xcconfig")
        elif not team or not re.fullmatch(r"[A-Z0-9]{10}", team):
            problems.append("WGEX_TEAM in Config/Local.xcconfig is not a ten-character team identifier")
        else:
            report.append("development team set in Config/Local.xcconfig")
    # No placeholder team hard-coded anywhere a build reads it (Base.xcconfig is the documented fallback that Local overrides).
    for path in [root / "project.yml", *sorted((root / "Config").glob("*.xcconfig"))]:
        if path.name not in ("Base.xcconfig", "Local.xcconfig") and path.is_file() and PLACEHOLDER_TEAM in path.read_text():
            problems.append(f"{path.relative_to(root)} contains the placeholder team {PLACEHOLDER_TEAM}")

    # Bundle identifiers: the app derives from the base; every embedded extension sits under the app's identifier.
    base = xcconfig_value(root, "WGEX_BUNDLE_ID_BASE")
    if not base or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", base):
        problems.append("WGEX_BUNDLE_ID_BASE is missing or not a valid bundle identifier prefix")
        base = "invalid"
    variables = {
        "WGEX_BUNDLE_ID_BASE": base,
        "WGEX_ENTITLEMENTS_VARIANT": "",  # the device build forces WGEX_RESTRICTED_ENTITLEMENTS=YES
    }
    try:
        project = (root / "project.yml").read_text()
    except OSError:
        problems.append("project.yml is missing")
        project = ""
    app, extension = target_settings(project, APP), target_settings(project, EXTENSION)
    if not app or not extension:
        problems.append(f"project.yml has no {APP} or {EXTENSION} target")
        return finish(problems, report)
    mark = len(problems)
    app_id = expand(app["PRODUCT_BUNDLE_IDENTIFIER"] or "", variables)
    ext_id = expand(extension["PRODUCT_BUNDLE_IDENTIFIER"] or "", variables)
    if app_id != base:
        problems.append(f"the app's bundle identifier is {app_id!r}, expected the base {base!r}")
    if ext_id != f"{base}.tunnel":
        problems.append(f"the tunnel extension's bundle identifier is {ext_id!r}, expected {base + '.tunnel'!r}")
    if EXTENSION not in app["embeds"]:
        problems.append(f"the app does not embed {EXTENSION}")
    for name in app["embeds"]:
        embedded = target_settings(project, name)
        embedded_id = expand((embedded or {}).get("PRODUCT_BUNDLE_IDENTIFIER") or "", variables)
        if not embedded_id.startswith(app_id + "."):
            problems.append(f"embedded {name} has identifier {embedded_id!r}, which is not under the app's {app_id!r}")
    if len(problems) == mark:
        report.append(f"bundle identifiers agree: {app_id} and {ext_id}")

    mark = len(problems)
    # Entitlements of the restricted (profile-backed) variant, as the device build selects them.
    entitlements = {}
    for label, settings in ((APP, app), (EXTENSION, extension)):
        relative = expand(settings["CODE_SIGN_ENTITLEMENTS"] or "", variables)
        entitlements[label] = {k: [expand(v, variables) if isinstance(v, str) else v for v in vs] if isinstance(vs, list) else vs
                               for k, vs in load_plist(root, relative, problems).items()}
    expected_group = f"group.{base}"
    for label, values in entitlements.items():
        if values.get(GROUPS) != [expected_group]:
            problems.append(f"{label} application groups are {values.get(GROUPS)!r}, expected [{expected_group!r}]")
        if not isinstance(values.get(NE), list) or "packet-tunnel-provider" not in values[NE]:
            problems.append(f"{label} lacks the packet-tunnel-provider NetworkExtension entitlement")
    if entitlements[APP].get(KEYCHAIN) != entitlements[EXTENSION].get(KEYCHAIN) or not entitlements[APP].get(KEYCHAIN):
        problems.append("the app and the extension do not share the same keychain access group")
    # Info.plists.
    for label, settings in ((APP, app), (EXTENSION, extension)):
        plist = load_plist(root, settings["INFOPLIST_FILE"] or "", problems)
        if plist.get("CFBundleIdentifier") != "$(PRODUCT_BUNDLE_IDENTIFIER)":
            problems.append(f"{label} Info.plist does not take its identifier from PRODUCT_BUNDLE_IDENTIFIER")
        if label == EXTENSION:
            nse = plist.get("NSExtension")
            nse = nse if isinstance(nse, dict) else {}
            if nse.get("NSExtensionPointIdentifier") != POINT:
                problems.append(f"{label} Info.plist is not a {POINT} extension")
            if not nse.get("NSExtensionPrincipalClass"):
                problems.append(f"{label} Info.plist names no NSExtensionPrincipalClass")
    if len(problems) == mark:
        report.append(f"application group {expected_group}, NetworkExtension and keychain entitlements agree")
    return finish(problems, report)


def finish(problems, report):
    for line in report:
        print(f"device check: ok   {line}")
    for line in problems:
        print(f"device check: FAIL {line}", file=sys.stderr)
    if problems:
        return 1
    print("device check: all checks passed (nothing was edited, no device was used)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
