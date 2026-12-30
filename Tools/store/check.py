# SPDX-License-Identifier: MIT
"""Static App Store readiness check for the iPhone and iPad app (`just store check`).

Reads local files only. It never contacts Apple or any other server, and it signs, uploads and notarises nothing.

    check.py check           the source tree and any iOS build that is present
    check.py sources         the source tree alone (`just lint`; a build may be half written while lint runs)
    check.py archive APP     the app inside the archive that would be submitted (`just build ios-store`)
    check.py selftest

Fails when: a listing field is over its limit; a banned mark appears in the name, subtitle, promotional text,
description or keywords (two exact sentences in the description excepted); a privacy manifest is missing from the source
or from a built iOS bundle (skipped, with a line saying so, when no build is present); the iPhone app or a package it
links uses user defaults and the app's manifest does not declare them; or the export-compliance key is absent from an iOS
Info.plist.
"""

import plistlib
import re
import subprocess
import sys
from pathlib import Path
from xml.parsers.expat import ExpatError

ROOT = Path(__file__).resolve().parents[2]

# Field name -> (limit, unit). Apple's Platform version information page states 170 characters (promotional text),
# 4000 characters (description), 100 bytes (keywords) and 4000 bytes (review notes). Name and subtitle are 30 characters.
LIMITS = {
    "Name": (30, "characters"),
    "Subtitle": (30, "characters"),
    "Promotional text": (170, "characters"),
    "Description": (4000, "characters"),
    "Keywords": (100, "bytes"),
    "App Review notes": (4000, "bytes"),
}
# Fields that may not name a third party. Only the review notes, which Apple alone reads, may.
MARK_FREE = ("Name", "Subtitle", "Promotional text", "Description", "Keywords")
# The exact sentences that may name a mark: what the app works with, and the trademark notice. In the description only.
ALLOWED_SENTENCES = {
    "Description": (
        "Works with standard WireGuard configuration files.",
        "WireGuard is a registered trademark of Jason A. Donenfeld. WGEX is not affiliated with or endorsed by the WireGuard project.",
    ),
}
REQUIRED_FIELDS = tuple(LIMITS) + ("Support URL", "Marketing URL", "Privacy policy URL", "Copyright")

# Each source manifest, and the iOS bundle that must hold it: (source path, bundle-relative path under the .app).
MANIFESTS = (
    ("Apps/WGEXiOS/PrivacyInfo.xcprivacy", "PrivacyInfo.xcprivacy"),
    ("Extensions/WGEXTunnel-iOS/PrivacyInfo.xcprivacy", "PlugIns/WGEXTunnel.appex/PrivacyInfo.xcprivacy"),
)
# The Info.plists that must carry ITSAppUsesNonExemptEncryption: the app and the extension that holds the cryptography.
EXPORT_PLISTS = ("Apps/WGEXiOS/Info.plist", "Extensions/WGEXTunnel-iOS/Info.plist")
EXPORT_KEY = "ITSAppUsesNonExemptEncryption"

# Apple's required-reason API categories and their approved reason codes. The category names share one prefix, added here
# so that no long literal in this file looks like key material to the repository's secret-shape check.
_CATEGORY = "NSPrivacyAccessedAPICategory"
API_REASONS = {
    _CATEGORY + "FileTimestamp": {"DDA9.1", "C617.1", "3B52.1", "0A2A.1"},
    _CATEGORY + "SystemBootTime": {"35F9.1", "8FFB.1", "3D61.1"},
    _CATEGORY + "DiskSpace": {"85F4.1", "E174.1", "7D9E.1", "B728.1"},
    _CATEGORY + "ActiveKeyboards": {"3EC4.1", "54BD.1"},
    _CATEGORY + "UserDefaults": {"CA92.1", "1C8F.1", "C56D.1", "AC6B.1"},
}

# Swift that reads or writes user defaults, and where the iPhone app's code lives: its own sources and every shared
# package except the ones only the Mac or the tests link.
USER_DEFAULTS = re.compile(r"\b(?:NS)?UserDefaults\b|@(?:AppStorage|SceneStorage)\b")
APP_MANIFEST = MANIFESTS[0][0]
UNLINKED_PACKAGES = {"WGEXBackendMac", "WGEXTesting", "WGEXUITesting"}


def parse_listing(text):
    """Heading -> text of the first fenced block under it (headings without a block are left out)."""
    fields = {}
    for match in re.finditer(r"^## (.+?)\n(.*?)(?=^## |\Z)", text, re.S | re.M):
        block = re.search(r"```[a-z]*\n(.*?)\n```", match.group(2), re.S)
        if block:
            fields[match.group(1).strip()] = block.group(1)
    return fields


def load_banned(path):
    terms = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            terms.append(line)
    return terms


def mark_pattern(term):
    return re.compile(r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])", re.I)


def check_listing(listing_path, banned_path):
    errors = []
    try:
        fields = parse_listing(Path(listing_path).read_text(encoding="utf-8"))
    except OSError as error:
        return [f"listing: cannot read {listing_path}: {error}"], {}
    for name in REQUIRED_FIELDS:
        if name not in fields or not fields[name].strip():
            errors.append(f"listing: field '{name}' is missing or empty")
    for name, (limit, unit) in LIMITS.items():
        value = fields.get(name)
        if value is None:
            continue
        size = len(value.encode("utf-8")) if unit == "bytes" else len(value)
        if size > limit:
            errors.append(f"listing: '{name}' is {size} {unit}, over the limit of {limit}")
    keywords = fields.get("Keywords", "")
    if ", " in keywords or " ," in keywords:
        errors.append("listing: 'Keywords' has a space beside a comma; spaces cost bytes (comma separated, no padding)")
    try:
        banned = load_banned(banned_path)
    except OSError as error:
        return errors + [f"listing: cannot read banned marks {banned_path}: {error}"], fields
    if not banned:
        errors.append(f"listing: {banned_path} lists no marks")
    for name in MARK_FREE:
        text = fields.get(name, "")
        for sentence in ALLOWED_SENTENCES.get(name, ()):
            text = text.replace(sentence, "")
        for term in banned:
            if mark_pattern(term).search(text):
                errors.append(f"listing: '{name}' contains the third-party mark '{term}'")
    return errors, fields


def read_plist(path):
    """The root of the property list; OSError or ValueError (InvalidFileException is one) when it cannot be read."""
    with open(path, "rb") as handle:
        try:
            return plistlib.load(handle)
        except ExpatError as error:  # broken or truncated XML
            raise ValueError(f"invalid XML: {error}") from error


def check_export_key(path, shown):
    try:
        plist = read_plist(path)
    except (OSError, ValueError) as error:
        return [f"export: cannot read {shown}: {error}"]
    if not isinstance(plist, dict):
        return [f"export: {shown} is not a dictionary"]
    if not isinstance(plist.get(EXPORT_KEY), bool):
        return [f"export: {shown} has no boolean {EXPORT_KEY}"]
    return []


def accessed_api_entries(manifest):
    """The dictionaries of NSPrivacyAccessedAPITypes, and whether the value is an array of nothing else."""
    declared = manifest.get("NSPrivacyAccessedAPITypes", []) if isinstance(manifest, dict) else None
    entries = [entry for entry in declared if isinstance(entry, dict)] if isinstance(declared, list) else []
    return entries, isinstance(declared, list) and len(entries) == len(declared)


def check_manifest_content(path):
    """A manifest must say: no tracking, no tracking domains, no collected data, and only known API reasons."""
    try:
        manifest = read_plist(path)
    except (OSError, ValueError) as error:
        return [f"manifest: {path} is not a readable property list: {error}"]
    if not isinstance(manifest, dict):
        return [f"manifest: {path} is not a dictionary"]
    errors = []
    if manifest.get("NSPrivacyTracking") is not False:
        errors.append(f"manifest: {path} must set NSPrivacyTracking to false")
    if manifest.get("NSPrivacyTrackingDomains") != []:
        errors.append(f"manifest: {path} must list no NSPrivacyTrackingDomains")
    if manifest.get("NSPrivacyCollectedDataTypes") != []:
        errors.append(f"manifest: {path} must list no NSPrivacyCollectedDataTypes (the app collects no data)")
    entries, well_formed = accessed_api_entries(manifest)
    if not well_formed:
        errors.append(f"manifest: {path} must declare NSPrivacyAccessedAPITypes as an array of dictionaries")
    for entry in entries:
        category = entry.get("NSPrivacyAccessedAPIType")
        reasons = entry.get("NSPrivacyAccessedAPITypeReasons")
        if not isinstance(category, str) or category not in API_REASONS:
            errors.append(f"manifest: {path} declares an unknown API category {category}")
        elif not isinstance(reasons, list) or not reasons or not all(isinstance(reason, str) and reason in API_REASONS[category]
                                                                     for reason in reasons):
            errors.append(f"manifest: {path} gives {category} reasons {reasons} that are not valid for it")
    return errors


def user_defaults_sources(root):
    """The Swift files of the iPhone app and its packages that use user defaults (text after // is ignored)."""
    folders = [Path(root) / "Apps/WGEXiOS"]
    folders += [path for path in (Path(root) / "Packages").glob("*/Sources") if path.parent.name not in UNLINKED_PACKAGES]
    found = []
    for folder in folders:
        for path in sorted(folder.rglob("*.swift")):
            lines = path.read_text(encoding="utf-8").splitlines()
            if any(USER_DEFAULTS.search(line.split("//", 1)[0]) for line in lines):
                found.append(path.relative_to(root).as_posix())
    return found


def check_user_defaults(root):
    used = user_defaults_sources(root)
    if not used:
        return []
    try:
        entries, _ = accessed_api_entries(read_plist(Path(root) / APP_MANIFEST))
    except (OSError, ValueError):
        return []  # check_sources reports a missing or unreadable manifest.
    if any(entry.get("NSPrivacyAccessedAPIType") == _CATEGORY + "UserDefaults" for entry in entries):
        return []
    return [f"manifest: {APP_MANIFEST} does not declare user defaults, used in {', '.join(used)}"]


def check_sources(root):
    errors = check_user_defaults(root)
    for source, _ in MANIFESTS:
        path = Path(root) / source
        if not path.is_file():
            errors.append(f"manifest: source {source} is missing")
        else:
            errors += check_manifest_content(path)
    for source in EXPORT_PLISTS:
        errors += check_export_key(Path(root) / source, source)
    return errors


def built_apps(products_root):
    """iOS Simulator apps under a derived-data Products directory: .../Products/<Configuration>-iphonesimulator/WGEX.app."""
    base = Path(products_root)
    if not base.is_dir():
        return []
    return sorted(path for path in base.glob("*-iphone*/WGEX.app") if path.is_dir())


def check_archived(app):
    """The archived app must hold every privacy manifest, each valid, and the export key: this is what Apple receives."""
    errors = check_built([app])
    for _, relative in MANIFESTS:
        if (app / relative).is_file():
            errors += check_manifest_content(app / relative)
    for relative in ("Info.plist", "PlugIns/WGEXTunnel.appex/Info.plist"):
        errors += check_export_key(app / relative, app / relative)
    return errors


def check_built(apps):
    errors = []
    for app in apps:
        for _, relative in MANIFESTS:
            if not (app / relative).is_file():
                errors.append(f"bundle: {app} has no {relative}")
    return errors


def products_directory(root):
    result = subprocess.run(
        ["python3", "-I", "-B", str(Path(root) / "Config/Scripts/build_root.py"), str(root)],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0 or not result.stdout.strip():
        return None
    return Path(result.stdout.strip()) / "derived-data" / "Build" / "Products"


def finish(errors):
    for error in errors:
        print(f"store: FAIL {error}", file=sys.stderr)
    if errors:
        print(f"store: FAILED ({len(errors)} problem(s))", file=sys.stderr)
        return 1
    print("store: ok")
    return 0


def run_archive(app):
    app = Path(app)
    if not app.is_dir():
        return finish([f"bundle: no app at {app}"])
    print("store: checking the archived app for privacy manifests and the export key")
    return finish(check_archived(app))


def run_check(root=ROOT, products=None, built=True):
    root = Path(root)
    errors, fields = check_listing(root / "docs/store/ios-listing.md", root / "Tools/store/banned-marks.txt")
    errors += check_sources(root)
    if built and products is None:
        products = products_directory(root)
        if products is None:
            errors.append("build: Config/Scripts/build_root.py gave no build directory; built bundles were not checked")
    apps = built_apps(products) if built and products else []
    if apps:
        errors += check_built(apps)
        print(f"store: checked {len(apps)} built iOS app(s) for privacy manifests")
    elif not built:
        print("store: source tree only; `just store check` also reads a build that is present")
    elif products:
        print("store: no iOS build present (run `just build ios`); built-bundle manifest check skipped")
    if "[[PLACEHOLDER" in fields.get("App Review notes", ""):
        print("store: note: the review notes still hold the demo-configuration placeholder (owner action before submission)")
    return finish(errors)


def main(argv):
    command = argv[1] if len(argv) > 1 else "check"
    if command == "check":
        return run_check()
    if command == "sources":
        return run_check(built=False)
    if command == "archive" and len(argv) == 3:
        return run_archive(argv[2])
    if command == "selftest":
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import unittest

        import test_check

        suite = unittest.defaultTestLoader.loadTestsFromModule(test_check)
        return 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1
    print("usage: just store [check|sources|selftest]; check.py archive APP", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
