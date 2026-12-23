# Mac updates (Sparkle)

Status: prepared, not released. Nothing is signed, notarised or uploaded, and the repository holds no real key or feed URL. Decisions: [ADR-020](adr/ADR-020-distribution-updates-publication.md), [ADR-025](adr/ADR-025-privileged-helper-placement-and-the-admin-to-root-boundary.md), [architecture §15](architecture.md).

## What the app does

- **Checks and downloads automatically** (Sparkle 2.9.6, pinned exactly). The General page has "Check for updates automatically", on by default (`SUEnableAutomaticChecks`, so Sparkle never shows its own permission prompt). Menu: **WGEX > Check for Updates…**, and the same item in the menu bar item's menu.
- **Installs only at a safe moment.** A downloaded update waits until `UpdateInstallPolicy` (`Packages/WGEXPolicy`) says the tunnel is idle: no active, reconnecting, connecting or stopping tunnel, no kill switch holding traffic for an intended tunnel, no armed cutover trial, and a measured status. It also waits while an editor, import, export or setup sheet is open. Then it installs and relaunches without further UI.
- **Or when the user says so.** While it waits, the menu item reads **Install Update and Restart…**; its alert is the user's OK and installs over an active or connecting tunnel. An armed trial is never installed over, even with OK.
- **Quit installs.** Sparkle always installs a downloaded update when WGEX quits. Quitting WGEX does not stop a tunnel (the daemon keeps it), and replacing the bundle does not touch the running daemon.
- **A manual check** shows Sparkle's standard window; its Install button is the user's OK. Sparkle then asks the app whether to relaunch (`shouldPostponeRelaunchForUpdate`); the controller holds the relaunch while `UpdateInstallPolicy` still waits with the user's approval (an armed trial) and releases it when that ends.
- **Idle install is debounced.** A downloaded update installs on an idle tunnel only after the idle state has held for 45 s, with no editor, import, export or setup sheet open and no Connect or Disconnect pending; any change in that time restarts the wait.
- **Uninstall** removes a downloaded update (`~/Library/Caches/<bundle id>/org.sparkle-project.Sparkle`) and stops the Sparkle installer that waits for WGEX to quit, before the final quit.
- **Debug and Lab builds never check.** The Sparkle engine is not compiled into them (`MacSparkleEngine` is `#if !DEBUG && !WGEX_LAB_BUILD`) and their feed and key settings are empty. A Release build with a placeholder, non-https or empty feed, or a key that is not 32 base64 bytes, has no updater and no menu item (`UpdateFeedConfiguration`).

## The daemon goes with the app

The root daemon lives inside `WGEX.app` and the two must match exactly. Sparkle replaces the bundle only; the new app then finds the older daemon and offers **Update Service…**, the existing `DaemonUpdateHandoff`: `prepareForUpdate` (admin right), unregister, bootout wait, register, approval if needed. This also works when the wire protocol changed: the app speaks to the older daemon in that daemon's own version, for these two requests only ([architecture §15](architecture.md)). pf rules and the token stay in the kernel across it: the blocking rules with the kill switch or Lockdown on, and with both off only rules that block nothing, because macOS may ask you to allow the new service first. The new daemon reconciles blocking first and restarts the engine from its store. What you will see after the relaunch: the app does not open a window by itself, but the menu bar menu shows "WGEX was updated. The background service must be updated before a tunnel can connect." with **Update Service…** under the status line (the usual state rows stay below it), and the first time you open the window it opens on **Background Service**, with the same line and button at the top of every page. **Update Service…** asks for your administrator password, then shows "Finishing the update…". If macOS needs the service allowed again, the approval line takes its place. Until the service is updated the app cannot connect a tunnel; a tunnel that was already up stays up. The update controller never starts that hand-off, because it needs the user's authorisation. Build 1 to 2 keeps data (M5.3-07 lab evidence: `Tools/lab/update`); the anti-downgrade floor means every release needs a higher `CURRENT_PROJECT_VERSION`, which is also what Sparkle compares.

## Configuration

| Setting (build settings, `Config/Base.xcconfig`) | Info.plist key | Repository value |
|---|---|---|
| `WGEX_SPARKLE_FEED_URL` | `SUFeedURL` | placeholder on `updates.example.invalid`; empty in Debug and Lab |
| `WGEX_SPARKLE_PUBLIC_ED_KEY` | `SUPublicEDKey` | placeholder text; empty in Debug and Lab |

The release machine sets both in its git-ignored local xcconfig (see `Config/Local.xcconfig.example` for the form). In an xcconfig, write `https:/$(WGEX_SLASH)host/path` because `//` starts a comment. Also fixed in `Info.plist`: `SUEnableAutomaticChecks`, `SUAutomaticallyUpdate`, `SUAllowsAutomaticUpdates`, `SUScheduledCheckInterval` (86400 s) and `SUVerifyUpdateBeforeExtraction`. `SUEnableSystemProfiling` is false and no system profile is sent; the only request is the appcast and the download. The feed is always the validated one: the engine answers `feedURLString(for:)` with `UpdateFeedConfiguration.feed` and clears any feed URL saved in user defaults at start. `SURequireSignedFeed` is true (Sparkle needs `SUVerifyUpdateBeforeExtraction`, also set), so an appcast without a valid EdDSA signature is refused.

## Signing the appcast

Run Sparkle's `generate_appcast` (2.9.6 tools) on the folder of release archives with the release machine's private key (`--account` names the keychain item, or `--ed-key-file`). It reads `SURequireSignedFeed` from the archived app's Info.plist and then signs `appcast.xml` itself, in addition to each archive's `sparkle:edSignature`. Edit nothing by hand afterwards: any change needs another `generate_appcast` run, or the app refuses the feed. Upload the archive and the regenerated `appcast.xml` together.

## Supply chain

`project.yml` declares Sparkle with `exactVersion: 2.9.6` (the version in `Toolchain.lock [sparkle]`). `Config/Package.resolved` holds the reviewed revision; `just gen` installs it into the generated project and `Config/Scripts/verify-package-resolved.py` fails when the version, URL or revision differs, or when any other remote package appears. To move Sparkle, change `Toolchain.lock` (version, archive, URL and SHA-256 of the release tarball), `project.yml` and `Config/Package.resolved` (the commit the release tag points to) together in one reviewed commit.

### Delta updates and the symlink advisory

Sparkle 2.9.3 had a published advisory (GHSA-gmj2-gq3j-vqmj, medium): a crafted binary-diff (delta) update could make the installer write through a symbolic link to a file outside the app, as root when the installer runs for the root-owned bundle. Sparkle 2.9.5 fixed it, and 2.9.6, the version pinned now, also closes two further installer symlink issues. The fix is entirely in the client: the code that applies an update (the installer and its `bspatch`) now refuses symbolic links at the destination. Nothing about how updates are produced has to change, so the release pipeline keeps `generate_appcast` as it is and does not need to stop making deltas. The attack also needs a delta that carries a valid signature, which means the signing key, so a producer that guards its key does not create it. The one real exposure is an installed app that is still older than 2.9.5: it keeps its old installer and can only be moved forward by a full update. No release has been published yet, so no such app exists.
