# SPDX-License-Identifier: MIT
"""Self-test for check.py (`just store selftest`): each rule must fail on a bad input and pass on a good one."""

import io
import plistlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check  # noqa: E402

GOOD_LISTING = """# Listing

## Name

```text
Tunnels
```

## Subtitle

```text
Connect to your own server
```

## Promotional text

```text
A free client for your own server.
```

## Description

```text
Import a configuration and connect.
```

## Keywords

```text
vpn,tunnel
```

## Support URL

```text
https://example.invalid/issues
```

## Marketing URL

```text
https://example.invalid
```

## Privacy policy URL

```text
https://example.invalid/privacy
```

## Copyright

```text
2026 Example
```

## App Review notes

```text
Notes. [[PLACEHOLDER: demo configuration]]
```
"""

GOOD_MANIFEST = {
    "NSPrivacyTracking": False,
    "NSPrivacyTrackingDomains": [],
    "NSPrivacyCollectedDataTypes": [],
    "NSPrivacyAccessedAPITypes": [
        {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryFileTimestamp", "NSPrivacyAccessedAPITypeReasons": ["C617.1"]}
    ],
}


def write_plist(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(value))


def run(tree, products=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = check.run_check(tree, products=products if products is not None else tree / "no-products")
    return code, out.getvalue(), err.getvalue()


def make_app(products, with_manifests=True):
    app = products / "Debug-iphonesimulator/WGEX.app"
    app.mkdir(parents=True)
    if with_manifests:
        for _, relative in check.MANIFESTS:
            write_plist(app / relative, GOOD_MANIFEST)
    return app


class StoreCheckTests(unittest.TestCase):
    def make_tree(self, listing=GOOD_LISTING, export_key=True):
        tree = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="wgex-store-selftest.")))
        (tree / "docs/store").mkdir(parents=True)
        (tree / "docs/store/ios-listing.md").write_text(listing, encoding="utf-8")
        (tree / "Tools/store").mkdir(parents=True)
        (tree / "Tools/store/banned-marks.txt").write_text("# comment\nWireGuard\nApple\nMullvad\n", encoding="utf-8")
        for source, _ in check.MANIFESTS:
            write_plist(tree / source, GOOD_MANIFEST)
        for source in check.EXPORT_PLISTS:
            write_plist(tree / source, {check.EXPORT_KEY: True} if export_key else {})
        return tree

    def test_good_tree_passes_and_says_the_build_part_was_skipped(self):
        code, out, err = run(self.make_tree())
        self.assertEqual(code, 0, err)
        self.assertIn("no iOS build present", out)
        self.assertIn("placeholder", out)

    def test_each_field_over_its_limit_fails(self):
        for field, text in (("Subtitle", "x" * 31), ("Promotional text", "x" * 171), ("Description", "x" * 4001), ("Keywords", "k" * 101)):
            with self.subTest(field=field):
                listing = GOOD_LISTING.replace(check.parse_listing(GOOD_LISTING)[field], text, 1)
                code, _, err = run(self.make_tree(listing))
                self.assertEqual(code, 1)
                self.assertIn(f"'{field}' is", err)

    def test_keywords_limit_counts_bytes_not_characters(self):
        listing = GOOD_LISTING.replace("vpn,tunnel", "é" * 51)  # 51 characters, 102 bytes
        code, _, err = run(self.make_tree(listing))
        self.assertEqual(code, 1)
        self.assertIn("102 bytes", err)

    def test_banned_mark_fails_in_the_description_and_in_the_keywords(self):
        listing = GOOD_LISTING.replace("Import a configuration and connect.", "Works like the apple of mullvad.")
        code, _, err = run(self.make_tree(listing))
        self.assertEqual(code, 1)
        self.assertIn("'Description' contains the third-party mark 'Apple'", err)
        self.assertIn("'Mullvad'", err)
        code, _, err = run(self.make_tree(GOOD_LISTING.replace("vpn,tunnel", "vpn,wireguard,tunnel")))
        self.assertEqual(code, 1)
        self.assertIn("'Keywords' contains the third-party mark 'WireGuard'", err)

    def test_only_the_exact_allowed_sentences_may_name_a_mark_and_only_in_the_description(self):
        works, notice = check.ALLOWED_SENTENCES["Description"]
        plain = "Import a configuration and connect."
        self.assertEqual(run(self.make_tree(GOOD_LISTING.replace(plain, f"{plain}\n\n{works}\n\n{notice}")))[0], 0)
        for field, old, new in (
            ("Description", plain, f"{works} The best WireGuard app."),
            ("Description", plain, "Works with WireGuard configuration files."),
            ("Promotional text", "A free client for your own server.", works),
        ):
            with self.subTest(field=field, new=new):
                code, _, err = run(self.make_tree(GOOD_LISTING.replace(old, new)))
                self.assertEqual(code, 1)
                self.assertIn(f"'{field}' contains the third-party mark 'WireGuard'", err)

    def test_a_mark_inside_a_longer_word_is_not_a_hit(self):
        listing = GOOD_LISTING.replace("Import a configuration and connect.", "Pineapples and appleseed.")
        self.assertEqual(run(self.make_tree(listing))[0], 0)

    def test_missing_export_key_fails(self):
        code, _, err = run(self.make_tree(export_key=False))
        self.assertEqual(code, 1)
        self.assertIn(check.EXPORT_KEY, err)

    def test_manifest_claiming_tracking_or_an_invalid_reason_fails(self):
        tree = self.make_tree()
        bad = dict(GOOD_MANIFEST, NSPrivacyTracking=True)
        write_plist(tree / check.MANIFESTS[0][0], bad)
        bad_reason = dict(GOOD_MANIFEST)
        bad_reason["NSPrivacyAccessedAPITypes"] = [
            {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryFileTimestamp", "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]}
        ]
        write_plist(tree / check.MANIFESTS[1][0], bad_reason)
        code, _, err = run(tree)
        self.assertEqual(code, 1)
        self.assertIn("NSPrivacyTracking", err)
        self.assertIn("not valid for it", err)

    def test_privacy_reasons_and_api_entries_of_the_wrong_type_fail(self):
        category = "NSPrivacyAccessedAPICategoryFileTimestamp"
        entry = {"NSPrivacyAccessedAPIType": category, "NSPrivacyAccessedAPITypeReasons": ["C617.1"]}
        bad_values = (
            [dict(entry, NSPrivacyAccessedAPITypeReasons={"C617.1": True})],
            [dict(entry, NSPrivacyAccessedAPITypeReasons=["C617.1", {}])],
            [dict(entry, NSPrivacyAccessedAPIType=[category])],
            [entry, "text"],
            {category: entry},
        )
        for value in bad_values:
            with self.subTest(value=value):
                tree = self.make_tree()
                # The user-defaults scan reads the app manifest too, and must leave the report to the manifest check.
                (tree / "Apps/WGEXiOS").mkdir(parents=True, exist_ok=True)
                (tree / "Apps/WGEXiOS/Marker.swift").write_text("let store = UserDefaults.standard\n", encoding="utf-8")
                app = make_app(tree / "Products")
                for path in (app / "Info.plist", app / "PlugIns/WGEXTunnel.appex/Info.plist"):
                    write_plist(path, {check.EXPORT_KEY: True})
                self.assertEqual(self.archive(app), (0, ""))
                bad = dict(GOOD_MANIFEST, NSPrivacyAccessedAPITypes=value)
                write_plist(tree / check.APP_MANIFEST, bad)
                write_plist(app / check.MANIFESTS[0][1], bad)
                code, _, err = run(tree)
                self.assertEqual(code, 1)
                self.assertIn(f"manifest: {tree / check.APP_MANIFEST}", err)
                code, err = self.archive(app)
                self.assertEqual(code, 1)
                self.assertIn(f"manifest: {app / check.MANIFESTS[0][1]}", err)

    def test_undeclared_user_defaults_fail_and_declared_ones_pass(self):
        for source in ("Apps/WGEXiOS/Marker.swift", "Packages/WGEXUI/Sources/WGEXUI/Marker.swift"):
            with self.subTest(source=source):
                tree = self.make_tree()
                (tree / source).parent.mkdir(parents=True, exist_ok=True)
                (tree / source).write_text("// UserDefaults in a comment\n", encoding="utf-8")
                self.assertEqual(run(tree)[0], 0)
                (tree / source).write_text("let seen = UserDefaults.standard.bool(forKey: key)\n", encoding="utf-8")
                code, _, err = run(tree)
                self.assertEqual(code, 1)
                self.assertIn(f"does not declare user defaults, used in {source}", err)
                declared = dict(GOOD_MANIFEST, NSPrivacyAccessedAPITypes=[
                    {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults", "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]}
                ])
                write_plist(tree / check.APP_MANIFEST, declared)
                self.assertEqual(run(tree)[0], 0)

    def test_missing_source_manifest_fails(self):
        tree = self.make_tree()
        (tree / check.MANIFESTS[1][0]).unlink()
        code, _, err = run(tree)
        self.assertEqual(code, 1)
        self.assertIn("source Extensions/WGEXTunnel-iOS/PrivacyInfo.xcprivacy is missing", err)

    def test_built_bundle_missing_a_manifest_fails_and_a_complete_one_passes(self):
        tree = self.make_tree()
        products = tree / "Products"
        app = make_app(products)
        code, out, err = run(tree, products)
        self.assertEqual(code, 0, err)
        self.assertIn("checked 1 built iOS app", out)
        (app / check.MANIFESTS[1][1]).unlink()
        code, _, err = run(tree, products)
        self.assertEqual(code, 1)
        self.assertIn("PlugIns/WGEXTunnel.appex/PrivacyInfo.xcprivacy", err)

    def test_the_source_check_never_reads_a_build(self):
        tree = self.make_tree()
        products = tree / "Products"
        make_app(products, with_manifests=False)
        self.assertEqual(run(tree, products)[0], 1)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(check.run_check(tree, products=products, built=False), 0)
        self.assertIn("source tree only", out.getvalue())

    def test_a_failed_build_directory_lookup_is_not_a_missing_build(self):
        tree = self.make_tree()
        resolver = tree / "Config/Scripts/build_root.py"
        resolver.parent.mkdir(parents=True)
        for script, want in (("raise SystemExit('refused')", 1), ("pass", 1), (f"print({str(tree / 'none')!r}, end='')", 0)):
            with self.subTest(script=script):
                resolver.write_text(script + "\n")
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(check.run_check(tree), want, err.getvalue())
                    self.assertEqual(check.run_check(tree, built=False), 0)
                self.assertEqual("gave no build directory" in err.getvalue(), bool(want))
                self.assertEqual("no iOS build present" in out.getvalue(), not want)

    def archive(self, app):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = check.main(["check.py", "archive", str(app)])
        return code, err.getvalue()

    def broken_plists_fail(self, content, source_report, archive_report):
        """Each plist in turn holds `content`: a failed check names it, in the source tree and in the archived app."""
        tree = self.make_tree()
        # The user-defaults scan reads the app manifest too, and must leave the report to the manifest check.
        (tree / "Apps/WGEXiOS").mkdir(parents=True, exist_ok=True)
        (tree / "Apps/WGEXiOS/Marker.swift").write_text("let store = UserDefaults.standard\n", encoding="utf-8")
        write_plist(tree / check.APP_MANIFEST, dict(GOOD_MANIFEST, NSPrivacyAccessedAPITypes=[
            {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults", "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]}
        ]))
        app = make_app(tree / "Products")
        archived = ["Info.plist", "PlugIns/WGEXTunnel.appex/Info.plist"]
        for relative in archived:
            write_plist(app / relative, {check.EXPORT_KEY: True})
        self.assertEqual((run(tree)[0], self.archive(app)), (0, (0, "")))
        for base, names, report in ((tree, source_report[0], source_report[1]), (app, archive_report[0], archive_report[1])):
            for name in names:
                with self.subTest(plist=name):
                    path = base / name
                    good = path.read_bytes()
                    path.write_bytes(content)
                    code, err = self.archive(app) if base == app else run(tree)[::2]
                    self.assertEqual(code, 1)
                    self.assertIn(report(path, name), err)
                    path.write_bytes(good)

    def test_truncated_xml_is_a_failed_check(self):
        truncated = plistlib.dumps(GOOD_MANIFEST)[:-40]
        manifests = [source for source, _ in check.MANIFESTS]
        bundled = [relative for _, relative in check.MANIFESTS]
        unreadable = "is not a readable property list: invalid XML"
        self.broken_plists_fail(truncated, (manifests, lambda path, name: f"manifest: {path} {unreadable}"),
                                (bundled, lambda path, name: f"manifest: {path} {unreadable}"))
        self.broken_plists_fail(truncated,
                                (check.EXPORT_PLISTS, lambda path, name: f"export: cannot read {name}: invalid XML"),
                                (["Info.plist", "PlugIns/WGEXTunnel.appex/Info.plist"],
                                 lambda path, name: f"export: cannot read {path}: invalid XML"))

    def test_an_export_plist_whose_root_is_not_a_dictionary_is_a_failed_check(self):
        for value in ([check.EXPORT_KEY], "text", True):
            with self.subTest(value=value):
                self.broken_plists_fail(plistlib.dumps(value),
                                        (check.EXPORT_PLISTS, lambda path, name: f"export: {name} is not a dictionary"),
                                        (["Info.plist", "PlugIns/WGEXTunnel.appex/Info.plist"],
                                         lambda path, name: f"export: {path} is not a dictionary"))

    def test_an_archived_app_needs_every_manifest_valid_and_the_export_key(self):
        app = make_app(self.make_tree() / "Products")
        plists = [app / "Info.plist", app / "PlugIns/WGEXTunnel.appex/Info.plist"]
        for path in plists:
            write_plist(path, {check.EXPORT_KEY: True})
        self.assertEqual(self.archive(app), (0, ""))
        write_plist(plists[1], {})
        code, err = self.archive(app)
        self.assertEqual(code, 1)
        self.assertIn(f"WGEXTunnel.appex/Info.plist has no boolean {check.EXPORT_KEY}", err)
        write_plist(plists[1], {check.EXPORT_KEY: True})
        write_plist(app / check.MANIFESTS[1][1], dict(GOOD_MANIFEST, NSPrivacyTracking=True))
        self.assertIn("NSPrivacyTracking", self.archive(app)[1])
        (app / check.MANIFESTS[1][1]).unlink()
        code, err = self.archive(app)
        self.assertEqual(code, 1)
        self.assertIn("has no PlugIns/WGEXTunnel.appex/PrivacyInfo.xcprivacy", err)
        self.assertEqual(self.archive(app / "missing")[0], 1)


if __name__ == "__main__":
    unittest.main()
