# Mac release (Developer ID, notarisation, Sparkle)

Status: the pipeline is built and tested in dry-run. Nothing is signed, notarised, uploaded or sent to Apple until the owner supplies signing material and runs a stage. Decisions: [ADR-020](adr/ADR-020-distribution-updates-publication.md), [Mac updates](updates.md).

`just release mac` runs six stages, each on its own, from `Config/Scripts/release-mac.sh`. Every stage takes `--dry-run`, which prints exactly the commands it would run and runs none of them. `just release check` proves the script logic with no identity at all.

| Stage | What it does | Contacts anyone? |
|---|---|---|
| `preflight` | Checks the tree, tag, version, build number, engine, test marker, keychain identity, Sparkle settings and notary profile name. Reports every failure, then stops. On success records the HEAD commit in `PREFLIGHT`. | No |
| `build` | Needs `PREFLIGHT` for this very HEAD, a clean tree and the tag on HEAD. Release build with Hardened Runtime under the same hygiene as `build-own-mac.sh` (allowlisted environment, package pins checked before and after, redacted output, no build logs kept). Signs Sparkle's helpers and framework, the daemon, the CLI and the app with one identity, then checks the signed bundle: `codesign --verify --deep --strict`, the daemon's parent launch constraint, no lab or test symbols, `check-entitlements.sh --configuration Release --developer-id`, and that the embedded profile is `WGEX_RELEASE_PROFILE`. Deletes `NOTARISED`, `APPCAST-OK` and the `appcast` folder. | **Apple's timestamp service** (see below) |
| `package` | A DMG (plain layout: the app and an Applications link) signed with the same identity, a zip for Sparkle, and `SHA256SUMS`. Refuses a bundle other accounts cannot read. Deletes `NOTARISED`, `APPCAST-OK` and the `appcast` folder. | Apple's timestamp service |
| `notarise` | `notarytool submit --wait`, then `stapler staple` on the DMG and the app, `spctl` on both, a zip rebuilt from the stapled app and checked as extracted (`codesign --verify`, `stapler validate`, `spctl`). Records the DMG and zip hashes in `NOTARISED`. | **Yes, uploads to Apple.** Refuses unless `WGEX_RELEASE_SEND_TO_APPLE=<version>` |
| `appcast` | Needs the zip and DMG to match `NOTARISED`. `sign_update` and `generate_appcast` with the EdDSA key from the keychain; checks the signature, the build number and the signed feed. Records the zip and `appcast.xml` hashes in `APPCAST-OK`. | No |
| `publish` | Prints the exact `gh release create` command and stops. | Only with `--publish` **and** `WGEX_RELEASE_PUBLISH=<version>` |

**What `build` and `package` send to Apple.** Every `codesign --timestamp` signature (Xcode's and the script's) asks Apple's timestamp service (`timestamp.apple.com`) for a timestamp over the signature hash. Notarisation requires a secure timestamp, so this cannot be switched off and is not gated. Nothing else leaves the Mac in these stages: the script makes no `spctl` assessment before notarisation, because that would look up a ticket at Apple for a build that was never submitted.

`just release mac` with no stage runs all six in order. Every stage runs with errexit on, so the first failing command stops the run (the message names the stage); the checks that matter also end in `|| die`. `notarise` stops it with exit status 3 unless the owner has set the flag for this version.

**Owner terminal only.** `WGEX_RELEASE_SEND_TO_APPLE` and `WGEX_RELEASE_PUBLISH` are the owner's decisions. They are set inline, to the exact version, in the owner's own terminal, one command at a time. An agent must never set or export either of them, and must not continue past `notarise` or `publish --publish` on its own. A bare `1`, or the version of an earlier release, is refused, so an old `export` cannot approve a new release.

**Markers bind to the files.** `NOTARISED` holds the stapled DMG and zip hashes; `APPCAST-OK` the zip and `appcast.xml` hashes. `build` and `package` delete both and the `appcast` folder. `appcast` and `publish` compare the files on disk with those hashes, so a rebuilt or edited file is refused until the stages after it run again. `publish` also requires the tag `v<version>` to point at the built commit, locally and on `origin`.

Also: `just release mac green` runs `just check` and records the commit it passed for, and `just release next-version` prints the next calendar version.

## One-time owner setup

Do this in the owner's own terminal. Nothing below is stored in the repository.

1. **Developer ID Application certificate.** In the Apple Developer account create a *Developer ID Application* certificate and install it, with its private key, in the login keychain. `security find-identity -v -p codesigning` must list it once. The name reads `Developer ID Application: Name (TEAMID)`.
2. **Developer ID provisioning profile.** The app's keychain-access-groups and application-groups entitlements are restricted, so the build needs a Developer ID provisioning profile for the app identifier. Install it (double-click) and note its UUID: the file `~/Library/Developer/Xcode/UserData/Provisioning Profiles/<UUID>.provisionprofile` must exist.
3. **Notary profile.** Create an app-specific password for the Apple ID, then store credentials under a name of the owner's choice: `xcrun notarytool store-credentials "<name>" --apple-id <id> --team-id <TEAMID>`. This talks to Apple once, by the owner's hand. The pipeline stores no password.
4. **Sparkle tools.** Download the Sparkle 2.9.6 archive named in `Toolchain.lock` `[sparkle]` into an empty directory outside the repository, check `shasum -a 256` against the lock, extract it, and point `WGEX_SPARKLE_BIN` at its `bin` directory.
5. **EdDSA key, into the keychain.** `"$WGEX_SPARKLE_BIN/generate_keys" --account wgex-release` creates the key pair in the login keychain and prints the public key. The private key never leaves the keychain and is never written to a file; the pipeline names the keychain account only (`--account`) and never passes `--ed-key-file`. Back it up with the rotation runbook in ADR-020.
6. **Where the public key goes.** Into the git-ignored local xcconfig (copy the `.example` file next to it, dropping the suffix), with the rest:

   ```
   WGEX_TEAM = <TEAMID>
   WGEX_RELEASE_IDENTITY = Developer ID Application: Name (TEAMID)
   WGEX_RELEASE_PROFILE = <profile UUID>
   WGEX_NOTARY_PROFILE = <notary profile name>
   WGEX_SPARKLE_PUBLIC_ED_KEY = <the public key printed by generate_keys>
   WGEX_SPARKLE_FEED_URL = https:/$(WGEX_SLASH)<host>/<path>/appcast.xml
   WGEX_RELEASE_REPO = <github owner>/<repository>
   ```

   `//` starts an xcconfig comment, so the feed URL spells its second slash `$(WGEX_SLASH)`. Preflight compares the public key with the one the keychain reports for the account, so a mismatch is caught before anything is built. That file does not exist in a fresh git worktree: release from the main checkout, or copy the file.

Preflight refuses every placeholder (`ABCDE12345`, `REPLACE_WITH…`, `*.invalid`, the example identity, `OWNER/REPO`, an empty value) and any key that is not 32 base64 bytes.

## Per release

1. Bump `MARKETING_VERSION` and `CURRENT_PROJECT_VERSION` in `Config/Base.xcconfig` and commit. The version is calendar `YYYY.MM.N`: a two-digit month, `N` counting releases in that month from 0 and without leading zeros (`2026.12.0`, `2026.12.1`, `2027.01.0`). `just release next-version` prints the next one. The build number must exceed the one at the previous release tag, because Sparkle orders updates by it.
2. Tag the commit `v<version>`: `git tag v2026.12.1`.
3. `just release mac green` (runs `just check`; records the commit).
4. `just release mac preflight`.
5. `just release mac build`, then `just release mac package`. Look at the recorded `codesign-verify.log` in the version directory.
6. In the owner's terminal only: `WGEX_RELEASE_SEND_TO_APPLE=2026.12.1 just release mac notarise` (the version being sent). This uploads the DMG to Apple. The flag is read from the environment alone, never from a file or an argument. If the result cannot be read, the script prints what notarytool said and stops: check `xcrun notarytool history --keychain-profile <name>` and do not submit again.
7. `just release mac appcast`. Serve the resulting `appcast.xml` at `WGEX_SPARKLE_FEED_URL`; do not edit it afterwards, any change needs another `generate_appcast` run (docs/updates.md).
8. `just release mac publish` prints the `gh release create` command. Read it. **Owner terminal only:** run `WGEX_RELEASE_PUBLISH=2026.12.1 just release mac publish --publish`. It first checks that notarise and appcast both finished, that the DMG, zip and `appcast.xml` still match their markers and `SHA256SUMS`, and that the tag points at the built commit on this Mac and on `origin`, which must be `WGEX_RELEASE_REPO`. The release is created as a **draft**; publish the draft when the feed is in place.

Output goes to `<build root>/release/<version>/` (override with `WGEX_RELEASE_OUT`, an absolute path outside the repository). The appcast lists the current release only: its download URL points at that release's tag.

## Withdrawing a release

Do this when a published release breaks connections or has a security flaw. All of it is the owner's work.

1. **Stop the offer.** Replace `appcast.xml` at the feed address with the signed feed of the release before it, unchanged from that release's version directory. If there is none, take the file down. A Mac that already runs the faulty build is then offered nothing, and other Macs stop downloading it. A copy that was already downloaded still installs.
2. **Mark it on GitHub.** Turn the release into a pre-release, write "Withdrawn" and the reason at the top of its notes, and remove the DMG and the zip from it. Keep the tag.
3. **Publish a fixed version** with a higher `CURRENT_PROJECT_VERSION` than the withdrawn one, through all the steps above. If the fix is not ready, publish the last good code again under a new version and a higher build number: that is the only way back for people who keep WGEX installed.
4. **For a security flaw**, publish a GitHub security advisory that names the affected versions, the fixed version and what to do until it is installed.
5. **Say what to do** in the release notes and the advisory.

**An older version cannot be installed over a newer one.** The background service records the highest build that has run on a Mac and refuses to run below it, so the older app reports "Downgrade detected" and cannot connect. Never advise people to put the previous version back. Until the fix is out they can turn the tunnel off, and Lockdown if it is on, and use another WireGuard client, or uninstall WGEX with **Also remove tunnels and settings** after exporting the tunnels; that also removes the record, so an older version can be installed afterwards.

## Proving the script without a certificate

`just release check` runs every stage in dry-run on the current tree, runs preflight against a throwaway repository with a fake identity and fake keychain and Sparkle tools, then runs `Config/Scripts/tests/release-mac-test.sh`. `just tooling-selftest`, and so `just check`, runs those tests too. They cover stage order, `all` stopping at the first failing command and at `notarise` without the flag, the version-bound owner flags, the build hygiene and product checks, markers that bind to the files, placeholder and keychain checks, calendar version arithmetic, no stapling after a rejected or unreadable submission, the unsigned-feed refusal and the publish guards. Every tool that signs, uploads or contacts Apple is replaced by a stand-in that only records that it was called.
