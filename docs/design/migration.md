# Guided migration off the official WireGuard app

Status: built on the Mac (guided setup, first-connect self-test, watcher) and on iPhone and iPad (guided setup, first-connect self-test, takeover banner). This note began as the design and prototype of branch `p2-migration-spike` and was corrected against the code on 22 December 2026; where it still says "proposed" or "unmeasured", that is the state of the evidence, not of the code. Owner decisions of 20 December 2026 are binding and are restated in section 1.

Evidence labels used below:

- **Verified (source)**: read in wireguard-apple `master` (`2fec12a`) or in this repository today.
- **Recalled**: from documentation or experience, not checked on a machine in this spike.
- **Unmeasured**: an inference that a lab run must confirm. Section 8 lists every item that gates wiring.

The author of this spike ran no `scutil` command, simulator, VM or network setting. The `scutil` list and show fixtures follow real output the lead captured on macOS 27.2 with the official app installed, sanitised (names, UUIDs, team id, hex and endpoint replaced); the on-demand-armed fixture is inferred (`Tests/Fixtures/scutil/README.md` marks each fixture).

## 1. Decisions and flow

1. **Import.** First run on Mac and iOS asks the user to pick, or on Mac drag-drop, exported `.conf` files or the official app's export zip, and imports them. Standard WireGuard `.conf` only; English only; native controls only; no telemetry.
2. **Turn the other app off.** WGEX tells the user to turn off the WireGuard app's tunnel **and** its On-Demand, then double-checks both before going on. WGEX never stops, edits or removes another app's VPN configuration.
3. **Last step: kill switch.** One native switch, default off. It is the per-tunnel kill switch: it blocks traffic while that tunnel is meant to be up (pf on the Mac, `includeAllNetworks` on iOS). It is **not** Lockdown; "always-on lockdown" is a separate advanced option, off by default (owner decision 8a), and onboarding does not offer it. The switch carries the same warning text as the Settings switch. The offer to move the export file to the Trash is **not** a step here: on the Mac the import sheet makes it right after files were added, per file and only for a file whose tunnels were all added (section 2.6). iPhone and iPad make no such offer (section 3.3).
4. **First connect = self-test**, up to about 2 minutes. There is no "Connect and Test" button: the person connects an imported tunnel the ordinary way, and on that tunnel's first successful connection WGEX runs the test: handshake, a DNS query through the tunnel's DNS server, an HTTPS HEAD to `captive.apple.com` (section 4.2). On the Mac the app stops the tunnel and starts it again as a cutover trial that carries the test (section 4.1). On failure WGEX disconnects, removes its own blocks and tells the user to switch WireGuard back on.
5. **After success** (on iPhone and iPad once every tunnel the run brought in has passed): once every migrated tunnel has passed its own first connection, a one-time notice suggests deleting the old WireGuard tunnels or uninstalling the app, names the tunnels that must stay there, and says how to go back to WireGuard. A Mac without the official app and its tunnels gets no such notice.
6. **Keep watching:** warn if another VPN, or the official app's tunnel or On-Demand, is on again while a WGEX tunnel is wanted. The Mac scans `scutil`; iPhone and iPad can only see a hint (section 3).
7. **Leaving and coming back.** "Finish Later" (or Esc, or closing the window) keeps an unfinished run; the main window then shows "Finish setting up" (a banner on the Mac with a "Finish Setting Up…" button, plus a menu row; on iPhone and iPad a row in Settings and on the home list). "Stop Migration" ends the run and keeps what was imported. A run is saved with the preferences (step, imported tunnel ids and names, kill-switch choice), so a relaunch resumes it. The Mac resumes on "Turn off WireGuard" and scans again when the saved step was the kill-switch step: a look is never reused.

Order matters in one place: the kill-switch choice made on the last onboarding step is **stored and applied only after the self-test passes** (section 4.4), per tunnel, on that tunnel's own first connection. A failing test with blocking armed would black-hole the device, and on the Mac the existing cutover trial is refused while Lockdown is on (`!settings.lockdown` in `armCutover`, `TunnelController+Cutover.swift`).

## 2. macOS

### 2.1 Seeing other apps' VPN configurations without privileges

Other apps' Network Extension configurations are readable through System Configuration, not NetworkExtension:

| Need | Mechanism | Privilege |
|---|---|---|
| List VPN services, name, state, owning app, provider | `/usr/sbin/scutil --nc list` | none (list shape verified on macOS 27.2) |
| Current state of one service | `/usr/sbin/scutil --nc status <service UUID>` | none (first lines verified on macOS 27.2) |
| Service details incl. on-demand | `/usr/sbin/scutil --nc show <service UUID>` | none (shape verified on macOS 27.2) |
| Same data in process | `SCNetworkServiceCopyAll` over `SCPreferencesCreate` (read-only), `SCNetworkInterfaceGetInterfaceType == kSCNetworkInterfaceTypeVPN`, `SCNetworkConnectionCreateWithServiceID`, `SCNetworkConnectionGetStatus`, `SCNetworkConnectionCopyExtendedStatus` | none (recalled) |
| Change notifications | Not built. The design proposed an `SCDynamicStore` session on `State:/Network/Global/IPv4`, `State:/Network/Interface`, `State:/Network/Connection/.*` and `Setup:/Network/Service/.*`; the app uses none. It scans at app start, when the menu opens and when the running tunnel reports a network change or a wake (section 2.7). | none |

What does **not** work:

- `NEConfigurationManager` is not public API.
- `NEVPNManager` / `NETunnelProviderManager.loadAllFromPreferences` return only configurations created by the calling app (recalled from the API documentation). WGEX cannot see the official app's configurations that way, and must never try to save into them.

Output shapes (real, macOS 27.2 with the official app installed; names, UUIDs, team id, hex and endpoint sanitised). Names are padded with spaces after the closing quote:

```
Available network connection services in the current set (*=enabled):
* (Connected)      AAAAAAAA-0000-4000-8000-000000000001 VPN (com.wireguard.macos) "home-split"                     [VPN:com.wireguard.macos]
* (Disconnected)   AAAAAAAA-0000-4000-8000-000000000002 VPN (com.wireguard.macos) "home-full"                      [VPN:com.wireguard.macos]
```

The bracket carries the **app** id, not the extension id. `--nc show <uuid>` prints the list line, then:

```
VPN <dictionary> {
  AuthenticationMethod : Password
  DesignatedRequirement : (anchor apple generic and ... leaf[subject.OU] = TEAMID0000) and identifier "com.wireguard.macos.network-extension"
  DisconnectOnFastUserSwitch : 0
  ... (other Disconnect* keys)
  NEProviderBundleIdentifier : com.wireguard.macos.network-extension
  OnDemandEnabled : FALSE
  PasswordReference : <data> 0x<redacted-hex>
  RemoteAddress : vpn.example.net:51820
}
com.wireguard.macos <dictionary> {
  UID : 501
}
```

There is no `UserDefinedName`, and no `OnDemandRules` unless on-demand is configured. `OnDemandEnabled` is `TRUE`/`FALSE` here; the parser also accepts `1`/`0` and `yes`/`no`. A value it does not recognise, or a missing key, is `unverified`, never off. A show with `OnDemandEnabled : TRUE` plus an `OnDemandRules` array is **inferred**, not captured (the rules' inner keys are a guess); the parser only reads the `OnDemandEnabled` line, so the guess does not matter to it. `--nc status` prints the state word on its first line (`Connected`, then `Extended Status <dictionary> {`).

Per-user caveat (recalled, unmeasured): NE configurations belong to the user session that created them. Under fast user switching the list shows only what the current user's session can see. The copy in 2.6 therefore says "on this Mac, in your account".

### 2.2 What runs where

| Piece | Runs in | Why |
|---|---|---|
| `scutil --nc` calls, parsing, `OfficialWireGuardDetector`, watching, copy | **unprivileged app** | needs no privilege. The Mac app carries no App Sandbox entitlement (`Apps/WGEXMac/WGEXMac.entitlements`), so it may spawn `/usr/sbin/scutil`. The daemon's documented external-process list is only `pfctl` and `scutil --dns` (`docs/threat-model.md`); adding a third root-run process for information that needs no root would grow the root attack surface for nothing. |
| Process spawn rules | app | absolute path, fixed argv (service id validated as a UUID by the parser before it is passed), no shell, cleared environment with `LC_ALL=C`, 5 s timeout, output capped at `ScutilNCParser.maximumInputBytes` (1 MiB). |
| Starting the trial, rollback, probes, kill-switch apply | **daemon** (existing XPC) | the daemon owns tunnel sockets, routes, pf and the journal. UI processes hold no tunnel sockets (`docs/architecture.md` section 1). |
| Refusing to run beside a foreign route | daemon, existing | section 4.5. |

The in-process `SCNetworkConnection` route is the preferred production path (no process spawn, typed values). `scutil` text parsing stays as the fallback and as the diagnostics format, and is what the app uses today (`ScutilNCScanner`, `MacScutilRunner`). The in-process route is not built. One whole look (the list and every show) is cut off after 10 s and then reads as "could not look".

### 2.3 Identifying the official app

- App bundle id **`com.wireguard.macos`**; provider (Network Extension) bundle id **`com.wireguard.macos.network-extension`**; login-item helper `com.wireguard.macos.login-item-helper`.
- Verified (source): `project.pbxproj` sets `PRODUCT_BUNDLE_IDENTIFIER = "$(APP_ID_MACOS)"`, `"$(APP_ID_MACOS).network-extension"` and `"$(APP_ID_MACOS).login-item-helper"`. The `APP_ID_MACOS` value is a developer-supplied placeholder in `Developer.xcconfig.template`, so the shipped value comes from the capture above rather than the source. The capture's `DesignatedRequirement` also names `identifier "com.wireguard.macos.network-extension"`.
- Verified (macOS 27.2 capture): the list shows `(com.wireguard.macos)` and the bracket `[VPN:com.wireguard.macos]`; `--nc show` shows `NEProviderBundleIdentifier : com.wireguard.macos.network-extension`. The bracket is therefore not the extension id; the parser keeps it as `NCService.listTag`, and the provider id comes only from the show block (`providerBundleID`).
- Match rule (implemented in `OfficialWireGuardIdentity.isOfficialMac`): kind is NE VPN **and** (the list's `(app id)` equals `com.wireguard.macos` **or** the show block's `NEProviderBundleIdentifier` equals `com.wireguard.macos.network-extension`). Either one suffices, so a half-read service is still treated as official. Exact equality, never prefix: `com.wireguard.macos.lookalike` is a different vendor (tested).
- Installed / running, for copy only: `NSWorkspace.urlForApplication(withBundleIdentifier:)` and `NSRunningApplication.runningApplications(withBundleIdentifier:)`. Neither decides the verdict, because tunnels and on-demand live in the system, not in the app (next section).
- Builds signed by other teams (self-compiled wireguard-apple) have other ids and are treated as "another VPN", which is the safe direction.

### 2.4 What changes when its On-Demand is armed

- Verified (source): the official app stores rules on its `NETunnelProviderManager` (`ActivateOnDemandOption.apply`). Its own "On-Demand is on" test is `isOnDemandEnabled && isEnabled` (`TunnelContainer`). Its rule sets: Wi-Fi only (+ SSID lists), Ethernet only, or any interface; `.anyInterface(.anySSID)` is a single `NEOnDemandRuleConnect(interfaceType: .any)`.
- Verified (source): when the user starts another tunnel in the official app it first calls `setOnDemandEnabled(false, ...)` on the running one and then deactivates it. `TunnelsManager.startDeactivation` itself only stops the session; whether the UI's Deactivate button disables On-Demand first was not read, so the copy never promises that Deactivate also turns On-Demand off.
- Recalled: NE on-demand is evaluated by the system (`nesessionmanager`), not by the WireGuard app. Quitting or uninstalling the app does not stop the rules from firing while the configuration exists. Rules fire on network change, wake and link-up, so after a user deactivates the tunnel the system may bring it straight back.
- Consequence for WGEX (unmeasured, section 8 item 4): a re-armed official tunnel starting while WGEX is up would install its own routes and DNS next to ours. WGEX's full tunnel uses `/1` splits (ADR-011), which are more specific than a `/0` and would still win for IPv4, but DNS service order and the endpoint-loop guarantees were designed assuming no second tunnel. This is why the double-check refuses to continue while On-Demand is armed, and why the watcher in 2.7 exists.
- Detector rule: an official service counts as armed when `OnDemandEnabled` is truthy **whatever its `*` enabled flag**. This is deliberately stricter than the official app's own `isOnDemandEnabled && isEnabled`, because the meaning of `*` for NE services is unmeasured (the captured list shows `*` on both a connected and a disconnected official service); a rare false "armed" blocks the user once, a false "clear" breaks their connection.

### 2.5 Detector verdicts (`Packages/WGEXCore/Sources/WGEXCore/Migration`)

| Verdict | Condition |
|---|---|
| `tunnelActive` | an official service is connecting, connected, disconnecting or in a state word the parser does not know |
| `onDemandArmed` | none active; at least one official service has on-demand armed |
| `unverified` | none active or armed; an official service's on-demand state could not be read, **or** the list had lines the parser did not understand |
| `clear` | none active, none armed, evidence complete (also: no official services at all) |

`MigrationVPNScan.otherActiveVPNs` lists connected or connecting services of other vendors, for 2.7.

### 2.6 User-facing copy, Mac

Every control is a native `Button`, `Toggle`, `ProgressView` or `GroupBox`; no custom styling on the migration steps. The copy lives in `MigrationCopy` (`MacMigrationCopy.swift`) and not in `MacStrings`, because the shared catalogue keeps the word "On-Demand" out. `%@` below is a list of tunnel names: up to three, then "and N more". Setup is a sequence of steps shown in one window: welcome, background service, then the migration steps below; the progress dots show the migration path once something was imported.

Every migration step has two small links, "Stop Migration" and "Finish Later" (also Esc), see section 1 item 7.

**Step 1: "Bring your WireGuard tunnels"**

- Body: "Choose the .conf files you exported from the WireGuard app, or the zip it creates. You can also drag them onto this window." Hint: "To export: in the WireGuard app choose Manage Tunnels, then the menu, then Export Tunnels to Zip." (the menu wording is recalled; verify on a lab install). There is no "How do I export?" sheet. "Open WireGuard" shows when the app is installed.
- **A Mac without WireGuard**: when the app is not installed and a complete look finds none of its tunnels (`wireGuardAbsent`), the step uses neutral text, and Continue looks once more and then goes straight to step 3. A look that failed or was incomplete never counts as "absent". The failed-test and cancelled-test notices then say what to check instead of how to go back.
- Buttons: "Choose Files…" (default) and "Skip" while nothing is imported; after an import "Choose More Files…" and Continue.
- Result: "Imported 1 tunnel." / "Imported N tunnels." with the names below it. Under the names, once: "On-Demand rules are not in the export. Set them again on each tunnel's page." (the export has no On-Demand data, section 5; the guide says it too.) There is no "Imported N of M" line; files that were skipped are listed by the import sheet.
- Reconciliation: once `scutil` has been read, the step lists every tunnel the official app has with its state (on, off, off with On-Demand on, state unknown) and, after an import, "N found in WireGuard, M imported" and "Not imported: names." with a hint that a renamed tunnel may still be listed under its old name (`MigrationReconciliation`). Names only: WGEX cannot read another app's tunnel settings.
- Choosing or dropping files closes the setup window, runs the ordinary import sheet over the main window, and setup comes back on the same step. While a run is open, tunnels the import saves are not connected and count as migrated.
- Per-file and archive failures are the import sheet's own wording (`ImportCopy`), not migration copy: for example "This is not a valid WireGuard export archive. None of its tunnels were added." and "This archive is larger than WGEX reads."
- IPv4-only full tunnel (an ordinary official export): the parser picks **"block IPv6"** (owner decision 6a) and the review sheet says so in one line (`ipv6BlockedIPv4Only`) with the IPv6 policy picker beside it (`ImportReviewModel`). The user can change it; the choice is never made silently, and it is no longer an error that stops the import.
- **Move to Trash offer** (import sheet, after the last tunnel of a file was saved): title "Tunnels added", per file "“%@” still holds private keys as plain text. You can move it to the Trash." Buttons "Keep File" (Esc) and "Move to Trash"; neither is the default, so a Return meant for Add never moves a file. Nothing moves before the click, and it is `FileManager.trashItem`, never a delete. A file is offered only when every tunnel in it was added and it is not a link, not replaced by a later import, not holding a removed key-material command and not an archive with entries WGEX did not import; otherwise the sheet says why it is not offered. A file changed since WGEX read it is left alone and said so. Failure: "The file could not be moved to the Trash. It still holds private keys in plain text." and the offer stays. The offer is the import sheet's, so it appears for any import from a file, in or out of a migration.

**Step 2: "Turn off WireGuard"**

- Body: "WGEX never switches off another app's VPN, so please do it yourself. In the WireGuard app, disconnect every tunnel that is on, then turn off On-Demand for each one. You can leave the app open."
- Controls: "Back", "Check Again", "Continue Anyway…" (only while Continue is off) and "Continue" (the default action). The step looks on every arrival, a resume included, and never shows an earlier look; "Check Again" looks again, and so does coming back to WGEX from another app (`returnedToApp`). "Open WireGuard" shows when the app is installed.
- **On-Demand memory**: the names seen with On-Demand on during the run are kept with it (`setupOnDemandNames`), because this step has the person switch it off. The step names them and suggests noting their Wi-Fi rules; Done turns them into a reminder.
- States:
  - checking: "Checking WireGuard…" with a spinner.
  - `tunnelActive`: "WireGuard still has a tunnel on: %@. Disconnect it in the WireGuard app, then choose Check Again."
  - `onDemandArmed`: "On-Demand is still on for %@. WireGuard would turn the tunnel back on by itself. Turn On-Demand off in the WireGuard app, then choose Check Again."
  - `unverified` (also scutil unavailable, timed out or unreadable): "WGEX can't tell whether WireGuard's On-Demand is off. Check each tunnel in the WireGuard app, then confirm below." plus `Toggle`: "I turned off every WireGuard tunnel and its On-Demand". Continue needs the toggle.
  - `clear`: "WireGuard is off, and nothing there will turn it back on."
- Continue is off for `tunnelActive`, `onDemandArmed`, a look in progress and an unconfirmed `unverified`. **"Continue Anyway…" is an override**: it asks "Continue with WireGuard still on?" ("WireGuard may take traffic back: a tunnel that is on, or On-Demand that is still armed, can switch itself on while WGEX is connected."), and "Continue Anyway" in that dialog goes on to step 3. The design had no override.

**Step 3: "Choose your protection" (last step)**

- Body "One last choice for the tunnels you brought in." Switch (`Toggle`, default off): "Block internet if the tunnel drops", then the protection warning shown for the Settings switch, then "Applies after your first successful connection."
- Button "Done" (default). No Trash checkbox and no "Connect and Test": Done stores the choice and the list of tunnels that are due their first connection (section 4.4) and closes setup. It connects nothing; the step says to choose Activate on a tunnel's page.

**Self-test (after the person connects an imported tunnel)**

- "Testing your connection" with a `ProgressView`, the line "WGEX checks the handshake, a name lookup and a small secure web request through the tunnel. This takes up to two minutes.", and three rows named as the guide names them: "Handshake with the server", "DNS lookup through the tunnel", "Secure web request through the tunnel". Button "Cancel Test" (it reads "Cancelling…" once pressed). It shows in the migration's own notice area of the main window, above the verdict notice, and goes away when the test ends; there is no new window. Lead decision of 22 December 2026.
  - What the rows know: the service runs the three checks and answers once, at the end (4.2), so the window shows only what it can see itself. The handshake row is "Checking…" until the tunnel's own status shows a handshake newer than the start of the test, then "Passed". The lookup and web-request rows are "Waiting" until then and "Checking…" together after it, because the service runs them one after the other inside one pass. Their verdicts are not shown row by row; the verdict notice names the cause. Streaming per-step progress from the service would need a new status field and a protocol change, and is not done.
  - Which tunnels: the migrated tunnels' first connection. A tunnel added outside the migration (**Add**, import from the menu) has no WireGuard to go back to and gets no self-test, only its own handshake (`plainFirstConnectIDs`); it shows no test.
- Pass: no message of its own; the kill-switch choice is saved on that tunnel and the "remove the old setup" suggestion is queued.
- Fail: "The test failed: %@. WGEX has disconnected and removed its changes. To get back online, open WireGuard and turn your tunnel back on, and On-Demand too if you used it. WGEX never starts or stops WireGuard for you." with "Open WireGuard" (when installed; it only opens the app) and "Dismiss". Causes: "no handshake with the server" / "the tunnel's DNS didn't answer" / "no traffic came back through the tunnel" / "the test ran out of time" / "the tunnel stopped during the test". "WGEX's service isn't running" is not a special cause in the test: a missing daemon or a start refused for another reason makes the test **interrupted** ("WGEX couldn't finish the test: %@. WGEX ends an unfinished test by itself and removes its changes." and the same switch-back sentence), with the usual error title as the reason. Another VPN is its own case: the test never started, so the notice says that instead (section 4.5): "The test could not start: another VPN, or the official WireGuard app, seems to be connected on this Mac. WGEX did not connect and changed nothing. Turn the other VPN off first, then connect again." It does not tell the person to switch WireGuard back on.
- Cancel Test: "You cancelled the test. WGEX disconnected and removed its changes. Your tunnel is saved, and the kill switch has not been turned on. WGEX never starts or stops WireGuard for you; to get back online, turn your tunnel on in the WireGuard app." The verdict notice is the existing one, with **Open WireGuard** and **Dismiss**.
- A tunnel that was not part of the migration is not tested; its own handshake stands in as proof before the kill switch is saved.
- Rollback failures (`cutoverRollbackFailures`) are the existing End Trial path: "Open WGEX's menu and choose End Trial, or run wgex cutover abort."

**After success**

- A notice, once, with "Dismiss" and "Check Again" (a dismissal is final), shown only when no migrated tunnel is left waiting for its first connection: "The tunnels you moved have connected in WGEX." Then what a look made at that moment says, compared by name with the tunnels in WGEX that can start: "Keep these tunnels in WireGuard, because WGEX does not have them or cannot start them yet: %@." with every name, or that none is missing, or that WireGuard's tunnels could not be read. Then that deleting a tunnel deletes its private key and to export first, the steps "1. Open the WireGuard app and choose Manage Tunnels. 2. Select each tunnel that now works in WGEX and delete it. When nothing you need is left there, you can move the WireGuard app to the Trash.", then "To go back to WireGuard:" with "1. Disconnect in WGEX. 2. Open the WireGuard app and turn your tunnel on, and On-Demand if you used it. If you deleted it there, import it from your export first." and "WGEX keeps watching and warns you if another VPN comes back. It never changes the WireGuard app for you." There is no "Open WireGuard / Not Now" pair on it. Deleting the app without first deleting its tunnels may leave its VPN entries behind in System Settings (unmeasured); the copy puts tunnels first for that reason.
- On-Demand reminder: "On-Demand was on in WireGuard for: %@. In WGEX these tunnels do not connect by themselves until you set up On-demand activation for each one." with a button to each tunnel's page and "Dismiss". A tunnel leaves it once it has a rule in WGEX.
- A tunnel deleted from WGEX leaves the open run, the list of first connections and the pending kill switch; a resumed run drops imports that no longer exist.
- Kill switch not saved: "WGEX couldn't turn on blocking. To turn it on, open the tunnel's page, choose Edit… and turn on “Kill switch: block internet if the tunnel drops”." (shown after a failed save, with Dismiss; survives a relaunch).
- A first tunnel added outside a migration gets a one-time offer in the main window: "Choose your protection", "One choice for your first tunnel.", the same switch and warning, "Done".

**Watcher warning** (section 2.7): "WireGuard turned a tunnel on again (%@). Turn it off, and turn off On-Demand, or WGEX may lose its connection." / "On-Demand is on again in WireGuard for %@. It can turn a tunnel on and conflict with WGEX. Turn On-Demand off in the WireGuard app." / "Another VPN is on: %@. Two VPNs fight over routes, so traffic can go the wrong way or WGEX can lose its connection. Turn it off in its own app, or disconnect WGEX." Buttons "Check Again" and "Dismiss"; the menu shows a row ("WireGuard is on again" or "Another VPN is on").

### 2.7 Keep watching

App-side and event-driven (matches "UI never polls on timers while invisible"): one scan at app start, one when the menu opens, and one each time the running tunnel reports a network change or a wake (the engine's own reassertion status, `watchTrigger`; WGEX adds no monitor of its own, and no `SCDynamicStore` session). While setup is open it uses its own check instead. A new look replaces an older one; a slower older look never wins. The warning appears only while a WGEX tunnel is running, starting or set to start by itself (at login, before login, or On-Demand), and shows in the main window and the menu. Dismissing hides that exact warning; a different one (other tunnels, or On-Demand turning into a running tunnel) shows again, and a look that could not be made does not reset a dismissal. There is no debounce, no system notification and no use of the Mac `notifications` setting. While the app is quit, the daemon's refusal (4.5) is the backstop and surfaces as the failure cause. An always-on watcher inside the daemon would need `scutil --nc` as root and is not recommended.

## 3. iOS and iPadOS

### 3.1 What an app can and cannot see

- Verified from Apple's API contract (recalled, not re-read today): `NETunnelProviderManager.loadAllFromPreferences` / `NEVPNManager` give an app only **its own** configurations. There is no public way to list, read or change the official app's configuration, its connection state or its On-Demand setting. `scutil` and SystemConfiguration preference reads are not available to iOS apps.
- What can be observed is indirect: `NWPathMonitor` path (`usesInterfaceType(.other)`, `availableInterfaces` names beginning `utun`/`ipsec`/`ppp`) and the `__SCOPED__` keys of `CFNetworkCopySystemProxySettings()`. Both show **that some VPN-like interface is up**, never whose it is, and they say nothing about On-Demand. Both can be wrong in both directions (system `utun` interfaces exist on a clean device; a tunnel that is momentarily down shows nothing). Unmeasured.
- Starting WGEX's tunnel while another packet tunnel is active makes iOS stop one of them (recalled). That is why WGEX asks the user first, but it is also a safety net, not a check.

### 3.2 The double-check is heuristic plus user confirmation

1. The step shows two native `Toggle`s, both off: "I turned off every tunnel in the WireGuard app" and "I turned off On-Demand for each tunnel". "Continue" needs both.
2. Beside them WGEX runs the interface heuristic (`IOSVPNHint`: an interface named `utun`, `ipsec` or `ppp`, or a path that uses an "other" interface), on view appearance, on `NWPathMonitor` updates and on "Check Again". A hit shows "A VPN may be on. This is only a hint, and it can be wrong. If you just turned WireGuard off, wait a moment and choose Check Again." **It never disables Continue** (`IOSVPNHint.canContinue` ignores the hint, because the heuristic is wrong in both directions); only the two toggles gate it. The user is never told the heuristic proves On-Demand is off.
3. There is no scan for On-Demand on iOS, and the step does not say where to find the setting in Settings (the design proposed the path; it is not in the copy).
4. The WireGuard iOS app has no URL scheme WGEX may rely on (recalled), so there is no "Open WireGuard" button; the copy tells the user to switch apps.

Copy, iOS:

- Heading: "Turn off WireGuard"
- Body: "iOS keeps one VPN active, and WGEX can't see or control another app's VPN. Connecting WGEX switches the other VPN off. Open the WireGuard app, turn off each tunnel, and turn off On-Demand for each tunnel, or WireGuard may take over again."
- Step 1 heading "Bring your WireGuard tunnels", body "If your tunnels are in the WireGuard app, choose Settings there, then Export Tunnels to Zip, save the zip to Files and choose it here. You can also pick .conf files, scan a QR code or paste a configuration. Tunnels are only added. Nothing connects yet." Buttons: Choose Files, scan a QR code, paste a configuration, Skip. (The export label is recalled; verify on a device.)
- Once a tunnel was added, the same step asks "Did any of these tunnels come from the WireGuard app on this device?" Only a yes shows the "Turn off WireGuard" step, Stop Migration, the way back to WireGuard and the clean-up advice (`IOSMigrationProgress.origin`). A file opened from another app during setup is reviewed on step 1.
- The last step is "Connect now": a switch for each tunnel that was brought in, and its self-test. Without a tunnel, Skip ends the setup.

### 3.3 Other iOS differences

- **Kill-switch switch** maps to the per-tunnel `includeAllNetworks` ("Force all traffic", ADR-009), default off; it is not the separate always-on lockdown option. The step's warning reads "This blocks the local network too: printers, AirPlay, CarPlay and other local devices stop working while the tunnel is on." The design wanted the existing consent sheet (App Store lockout, CarPlay and hotspot, real-IP leak during updates) shown before the choice is stored; the step shows the one warning above and no consent sheet (a finding, see WORKER-NOTES.md). As on the Mac the setting is **applied per tunnel after that tunnel's first self-test passes**, because a failing test with `includeAllNetworks` armed would itself black-hole the device. WGEX then restarts the tunnel once so that it takes effect. After Stop Migration the first-tunnel sheet asks once for the tunnels the run brought in.
- **Export file**: there is no offer to delete the export file on iPhone and iPad and no `trashItem` call. The "WGEX is connected" alert comes once every tunnel the run brought in has passed. It names those tunnels and says that they can be deleted in the WireGuard app. The run remembers the names an import held but did not add (`leftOut`). If there are any, the alert names them and says to keep the app and the zip until they are added; if not, it says that the app and the zip can go, because the zip contains private keys. It gives the three steps back to WireGuard.
- **Run state**: Finish Later, Stop Migration (with a confirmation: "Tunnels you already added stay in WGEX. Nothing is changed in the WireGuard app.") and "Finish setting up" work as on the Mac (section 1 item 7). A stopped run is over and its tunnels are ordinary ones.
- **Watching**: there is no scan. For any WGEX tunnel (not only imported ones), a banner "Another VPN took over" ("Turn WGEX Back On", which switches the other VPN off) appears when iOS switched WGEX's configuration off for another VPN, or when WGEX's tunnel is off and the interface hint sees another VPN (worded as a hint).
- **Self-test**: see 4.6; no daemon exists on iOS.

## 4. The self-test

### 4.1 What the Mac already has

All in `Packages/WGEXBackendMac/Sources/WGEXDaemonCore/Controller/TunnelController+Cutover.swift` (verified):

- `startCutover(profileID:connectionUID:confirmWithin:)`, `confirmWithin` in 60...3600 s, **arms a journalled trial before the ordinary start** (`armCutover`), on the awake-time clock (sleep pauses the deadline).
- A weak timer calls `expireCutover`; `confirmCutover` commits only an active trial before the deadline; `abortCutover(onlyTrial:)` ends it.
- `rollbackCutover` reasons: `timeout`, `aborted`, `daemonRestart`, `startFailed`. Rollback clears the intent, lockdown flag, captive window, pf policy (blocking text until the verified empty anchor), routes, DNS and engine, and **schedules deletion of the profile's daemon-held secrets** (`pendingSecretDeletions`, unless uninstalling). A retry therefore needs the app to hand the secrets over again (`appSecrets`), which the running app does; the CLI says "keep it running with this profile imported" (`WGEXCLICore.swift`).
- An unconfirmed trial that survives a daemon restart or reboot is rolled back at startup (`reconcileCutoverAtStartup`). This is the safety net if the app dies mid-test: **the self-test needs no app-side timer to be safe.**
- CLI twin: `wgex cutover start <profile UUID> --confirm-within <60s..60m>`, `confirm`, `abort`, `status`.

The self-test is the migration's use of that machinery, in `DaemonClient.firstConnectWithSelfTest`: `startCutover(confirmWithin: budget + 60)` (120 s test budget + 60 s slack, so a slow last check is not rolled back by the trial timer first), then the test request bound to that trial, then `confirmCutover` on pass, naming the trial that was tested, so another trial armed meanwhile is refused with `cutoverTrialChanged` instead of confirmed (a busy refusal is retried while the trial lasts), or the trial ended on fail. The tunnel under test is the migrated tunnel the person just connected, not one chosen in the setup steps: the app first stops that tunnel (`MacFirstConnectSelfTest`), because the daemon arms a trial only for a tunnel it starts itself.

The daemon arms no trial while Lockdown is on or while a tunnel of the Mac starts before login. The app checks both before it touches the connection and then lets the tunnel's own handshake stand in for the test (4.4). If the daemon still refuses the trial (the tunnel that starts before login can belong to another user), the app starts the tunnel again the ordinary way, does not ask for a trial of it again until the next launch, and waits for its handshake.

### 4.2 What is new

The existing trial confirms only on a human's word. Three checks are new and belong in the daemon, because probes must leave through the tunnel interface and UI processes hold no tunnel sockets:

| Check | Pass condition | Source |
|---|---|---|
| Handshake | `TunnelHealth.lastHandshake` is newer than the start of the trial | existing health in `TunnelStatus` |
| DNS through the tunnel | one UDP query, socket bound to the tunnel interface as the daemon's other resolver sockets are (`IP_BOUND_IF`, ADR-011), to the first of the profile's DNS servers that lies inside the routes the tunnel installed, for an `A` record of `captive.apple.com`, gets any well-formed answer, even one without an address. Without such a server the step does not run (see the outcomes below) | new probe |
| Real traffic | an HTTPS `HEAD /` to `captive.apple.com` (TLS with that host name, certificate validated), connecting to an address from the DNS step, over a socket bound to the tunnel interface. Pass: any HTTP status line is received. macOS already contacts this host for captive-portal detection, so it is no new third party. Where the HEAD does not run, the fallback gives the evidence, unless the step fails instead (see the outcomes below) | new probe |

**What the daemon reports.** Once the handshake has passed, the case decides which steps run. A step that does not run is `notApplicable` with its reason, not failed, except where the table says that it fails. While the DNS query has not passed, the two steps after it are `notAttempted` (`SelfTestRunner`, `SelfTestRunnerTests`, `SelfTestFullTunnelTests`):

| Case | `dns` | `traffic` (the HEAD) | `fallback` |
|---|---|---|---|
| A resolved address is inside the installed routes | runs | runs | `notNeeded` |
| Split tunnel: the resolved addresses are all outside the installed routes, even where `AllowedIPs` would cover them | runs | `splitTunnel` | runs: a TCP connect to the DNS server's port 53 (a reset counts as an answer), then growth of the received bytes |
| The DNS answer holds no address the HEAD can use (none, or only a sinkhole's), and the peers do not route all IPv4 or the DNS is split | runs | `noUsableAddress` | runs, as for a split tunnel |
| The same, but the peers route all IPv4 and the DNS is not split | runs and stays passed; the name is looked up again on each retry | fails with `noTraffic` while no answer holds a usable address, although no HEAD was sent | `notAttempted` |
| No usable DNS server, and the peers do not route all IPv4 | `noDNS` | `noDNS` | runs: one datagram into the tunnel, then growth of the received bytes (weak evidence) |
| No usable DNS server, and the peers route all IPv4 | `noDNS` | runs, with an address from the daemon's own resolver; only that lookup leaves the tunnel | `notNeeded` |
| The same, but that lookup gives no usable address | `noDNS` | fails with `noTraffic` or `timedOut`, although no HEAD was sent | `notAttempted` |
| The same, but the usable addresses are all outside the installed routes | `noDNS` | `splitTunnel` | runs: one datagram, then growth of the received bytes |

No usable DNS server means that the profile has none, that its DNS policy leaves the system's resolvers in charge, or that none of its servers lies inside the installed routes.

**What the Mac shows.** The progress rows (2.6) know only "Waiting", "Checking…" and "Passed", and follow the tunnel's own handshake. The daemon's outcomes arrive once, at the end, when the rows go away. So the Mac shows neither a skipped step nor which evidence was used: until the test ends, the row of a skipped step reads "Checking…" like the others. A failure notice names the cause of the first step that failed. iPhone and iPad run the test in the app and do show skipped steps (4.6).

**History (superseded).** The lead decision that closed owner question 7 set the order handshake, DNS query, HTTPS HEAD, and left the split tunnel open: the resolved address is usually outside `AllowedIPs`, so the HEAD would fail through no fault of the tunnel. The rule proposed here for that case also had the UI show which evidence was used. The lead decision of 20 December 2026 at the end of this document settled the fallback; the Mac was not given such a display.

The three checks run in order, retrying every 5 s until 120 s elapse; one pass of all three, in one trial, is success. The integration point is the daemon request `Request.runSelfTest(deadlineSeconds:)` (clamped to 10...300 s by the client), a new `RequestKind`. The protocol version is an exact match (ADR-030) and the app and daemon ship in one bundle. As built (`Packages/WGEXBackendMac/Sources/WGEXDaemonProtocol/Messages/SelfTest.swift`):

```swift
// Request.runSelfTest(deadlineSeconds: Int). The trial and the tunnel's generation travel in the envelope
// (onlyCutoverTrial, expectedGeneration); any other trial, or none, is refused with cutoverTrialChanged.
enum SelfTestStepOutcome { case passed, failed(SelfTestFailure), notApplicable(SelfTestSkipReason) }
enum SelfTestFailure { case noHandshake, dnsNoAnswer, noTraffic, timedOut, tunnelDown }
enum SelfTestSkipReason { case noDNS, splitTunnel, noUsableAddress, notNeeded, notAttempted }
struct SelfTestResult {
    var handshake, dns, traffic, fallback: SelfTestStepOutcome   // fallback is the split-tunnel / no-DNS evidence
    var elapsedSeconds: Int
    var disconnected: Bool                                       // the daemon rolled the trial back because the test failed
}
// reply: .selfTestResult(SelfTestResult), once, at pass, fail or deadline.
```

The request is accepted only from the peer that holds the trial. Passing (`SelfTestResult.passed`) means the handshake passed, no step failed, and the HEAD passed or, in the cases above where it does not run, the fallback passed. The received-bytes counter must have grown since the first handshake for that. A step is skipped, never failed, when in doubt. The app then calls `confirmCutover` and applies the kill-switch choice (4.4).

### 4.3 Fail path and Cancel Test

On fail, timeout or a refused start: the daemon rolls the trial back (a failed test ends only its own trial, as an abort; or the rollback `startFailed` already performed), then the failure copy in 2.6, which tells the user to switch WireGuard back on. WGEX does not itself touch the other app, so this is the only possible instruction. The profile and its imported tunnels stay in WGEX so the user can retry after fixing the cause.

**Cancel Test** (lead decision of 22 December 2026) takes the same road, on the person's word. The flow cancels the task the test runs in and asks the seam to end what the test has going: the armed trial by its own id (`abortCutover` naming it, so the daemon rolls it back and disconnects), or, when no trial of that tunnel is armed or the abort is refused because it was just confirmed, the tunnel itself by a stop that names it, which also withdraws a start the daemon has received and not carried out yet. This clean-up runs outside the cancelled task, because the client sends nothing for a cancelled one. If the daemon's answer arrives after that (a trial that still passed, or one that was not armed yet when Cancel was pressed), the tunnel is ended again before the flow reports `cancelled`, so a cancelled test never leaves the tunnel up. What stays: the tunnel is saved, still on the list of first connections (the next connection is tested again, whether or not the notice was dismissed; the same connection never is), the kill-switch choice is still pending (nothing was armed: the choice is applied only after a pass, 4.4), the suggestion to remove the old setup does not appear, and nothing of the official app was touched.

### 4.4 Kill switch ordering

The per-tunnel kill switch (pf on the Mac) is not Lockdown, and always-on lockdown is a separate advanced option that onboarding does not touch. The ordering still holds: blocking armed during the test would cut off a tunnel that has not yet proved itself, and the existing `armCutover` refuses to start a trial while blocking state (today `settings.lockdown`) is on; rollback clears it. So setup's Done stores the user's choice per imported tunnel (`killSwitchPending`) and the tunnel's first connection (`firstConnectIDs`). After the self-test passes and `confirmCutover` succeeds, the app saves the kill switch on that tunnel through the ordinary protection save (`saveProtection`, which restarts a running tunnel in place); it never saves one on a tunnel that has not connected, nor on one the migration did not import, nor while an editor is open on that tunnel. A save that fails is not retried until the next launch. If it fails the user is told "WGEX couldn't turn on blocking. You can turn it on in Settings." and the tunnel stays up. When no real test is available (no daemon, or no trial can be armed, 4.1), the tunnel's own handshake after its connection began stands in for the test.

### 4.5 Foreign-route refusal

`RouteTable.installRoute` refuses any pre-existing route it does not own with `DaemonFailure` `.foreignRoute` (only WGEX's own leaked canary is replaced, and a range that the Mac's own local network uses is left out and shown instead of refused). If the official tunnel is still up (or comes back by On-Demand) when WGEX connects, the start fails; `armCutover` then rolls back with `startFailed`. The onboarding maps that failure to the cause "another VPN is active on this Mac", not to a generic error.

**What the code does now** (22 December 2026). The refusal is its own failure, `DaemonFailure.Code.foreignRoute` (904, CLI name `anotherVPNActive`, exit 26), raised only where `RouteTable` meets a route it does not own; the other ownership refusals stay `portNotOwned` (901). On the wire it is `DaemonError.tunnel(.anotherVPNActive)`, and the failed phase after a refused start is `failed(.anotherVPNActive, ...)`, so a status read after the fact says the same thing as the reply. `TunnelError.anotherVPNActive` is the shared case; the iOS and tvOS backends never raise it. Where it surfaces, each with the one sentence (title "Another VPN is active": "Another VPN, or the official WireGuard app, seems to be connected on this Mac, so WGEX did not connect. Nothing was changed. Turn the other VPN off first, then try again."):

| Place | What shows |
|---|---|
| Activate from the tunnel page, the menu bar menu, Add and Activate, a protection edit that restarts the tunnel | the error toast carries that sentence (`MacErrorCopy.anotherVPN`) |
| The tunnel page after the refused start (failed state) | a note: "Another VPN, or the official WireGuard app, seems to be connected. Turn it off first, then choose Activate again." followed by the way out of the failed state (section 4.7) |
| The tunnel's event list | "Activation failed: another VPN is active" |
| The first-connection test (migration) | the notice in 4.3 and 2.6; the test never ran, so nothing says "removed its changes" |
| `wgex up`, `wgex cutover start` | `{"error":"anotherVPNActive","message":"Another VPN, or the official WireGuard app, seems to be connected on this Mac, so WGEX did not connect.","nextStep":"Turn the other VPN off first, then try again."}`, exit 26; the text form prints the same on one line |
| `wgex status` after the refused start | the failed phase plus `failure`, `message` and `nextStep` in JSON, and a `failure:` line in text |

"Continue Anyway…" stays where the migration already offered it, on the "Turn off WireGuard" step, and is not added anywhere else: a refused start has nothing to continue past. This is the daemon-side backstop for everything the app-side detector missed, and it works without `scutil`. It is not a substitute for the double-check, because it only fires when WGEX's routes collide with a foreign one: a split-tunnel official configuration may not collide at all (unmeasured).

### 4.6 iOS self-test

iOS has no daemon and no trial machinery (`cutover` appears nowhere under `Packages/WGEXBackendNE`). As built, the test runs **in the app**, not in the provider (`AppModel+SelfTest.swift`, `IOSSelfTestRunner`):

- It starts when an imported tunnel connects for the first time (`IOSMigrationProgress.selfTestDue`). Handshake and received bytes come from the provider through its statistics message; the DNS query and the HTTPS HEAD are the app's probes with a 120 s budget. The screen "Testing your connection" shows three rows (handshake, DNS lookup through the tunnel, secure web request through the tunnel) and a fourth, "Data received from the server", only when the web request was skipped for a split tunnel. They stand on the tunnel's page and on the last setup step; the list has one row that opens the page. Until a handshake is seen, each pass sends one datagram into the tunnel, because the engine handshakes only when it has something to send. The datagram goes to a documentation address the tunnel routes, else to the first host of its first route. A tunnel is full when its peers route all IPv4, also as two halves. The app must stay open: the test pauses in the background and starts again when the person returns.
- On fail the app stops WGEX's tunnel (`backend.stop`) and shows "The test failed: %@." with whether it disconnected, What to Check, and the three steps back to WireGuard when the tunnels came from that app. A test the person ended by turning the tunnel off is not a failure. The provider does not call `cancelTunnelWithError`.
- The kill switch is saved only after a recorded pass (`selfTestPassed`), per tunnel, and WGEX restarts the tunnel once so that it takes effect. The tunnel is not started with WGEX's own On-Demand or `includeAllNetworks` disarmed for the test; it simply has not been given the kill switch yet. A failed or interrupted test leaves the tunnel due, so the next connection tests it again.
- No unconfirmed marker is kept in a shared container, and the next launch does not call `stopVPNTunnel` for an unfinished test: an interrupted test is simply run again on the next connection.
- Stopping WGEX's tunnel never touches the official app.

### 4.7 Why names do not resolve while a tunnel is reconnecting

With the kill switch off the service still blocks other apps' DNS while a tunnel that should be up is connecting, reconnecting or has failed (by design, `docs/protection-semantics.md`; the packet filter rules are unchanged). The Protection page says it next to the kill switch explanation: "Even with the kill switch off, other apps cannot look up names while a tunnel that should be up is connecting, reconnecting or has failed. This keeps names from leaking outside the tunnel." The tunnel page's failed state says how to get out: "Other apps cannot look up names until the tunnel connects. Choose Deactivate to go back to normal, or Sign In to This Network… if this is a hotel or café Wi-Fi." The sign-in half is shown only while the service offers the Sign-in window.

## 5. The official WireGuard export zip

Source: wireguard-apple the files ZipExporter.swift, ZipArchive.swift and ZipImporter.swift (in its ZipArchive folder) and TunnelConfiguration+WgQuickConfig.swift, and the two call sites (macOS `TunnelsListTableViewController.handleExportTunnelsAction`, iOS `SettingsTableViewController.exportConfigurationsAsZipFile`), all verified at `2fec12a` (MIT).

- **Shape**: a flat ZIP. One entry per tunnel named `<tunnel name>.conf` (the tunnel name is the user's display name, any characters, including spaces). No directories, no manifest, no metadata file, no tunnel ordering file, no On-Demand data, no icon. Entries follow the app's tunnel list order, which is `tunnelNameIsLessThan` (case-, diacritic- and width-insensitive, numeric: `office split 2` before `office split 10`).
- **Skips**: a tunnel with an empty name is skipped, and a tunnel whose name equals the previous one's is skipped (an adjacent duplicate check only; names are normally unique in the app).
- **Default file name**: `wireguard-export.zip`, both platforms (macOS save panel default; iOS writes it to the app's Documents directory and hands it to a document picker, `.exportToService`).
- **Writer**: bundled minizip 1.1-era code. `zipOpenNewFileInZip(..., Z_DEFLATED, Z_DEFAULT_COMPRESSION)`: **deflate**, general-purpose flags 0 (names are **not** flagged UTF-8), version-made-by 0, **DOS date and time 0**, no extra field, no comment. The WGEX reader accepts this (fixture test).
- **Contents**: `asWgQuickConfig()` output, LF line endings, no comments, no blank line at the end of a section except before `[Peer]`. `[Interface]` keys in the order `PrivateKey`, `ListenPort`, `Address`, `DNS` (servers then search domains in one comma-separated line), `MTU`. `[Peer]` keys `PublicKey`, `PresharedKey`, `AllowedIPs`, `Endpoint`, `PersistentKeepalive`. The app's model carries no `PostUp`, `PreDown`, `Table`, `FwMark` or `SaveConfig`, so an export has none (the official parser throws `interfaceHasUnrecognizedKey` / `peerHasUnrecognizedKey` on them, so it cannot have imported them either).
- **Import side** (for round-trips): the official importer keeps only entries with a `.conf` extension (case-insensitive) and uses `lastPathComponent` without extension as the name, trimmed; WGEX's `ZipArchiveReader` takes the leaf the same way and ignores other entries.
- **Consequences**: (a) the zip **cannot** carry On-Demand settings, so migration cannot reproduce them. The migration says so once, under the list of imported tunnels: "On-Demand rules are not in the export. Set them again on each tunnel's page." (lead decision of 22 December 2026; the guide says it too). (b) Names are user-chosen and may contain `/`; the leaf rule splits them, which is the same as the official app's own import. (c) Private keys are inside, in clear text, which is why the Trash offer exists.
- **Fixture**: `Tests/Fixtures/wireguard-export/wireguard-export.zip`, rebuilt byte for byte by `make-fixture.py` in the same directory, with three synthetic tunnels using the committed test keys. Tests: `Packages/WGEXProfileStore/Tests/WGEXProfileStoreTests/OfficialExportFixtureTests.swift`.

## 6. Failure modes

| Step | Failure | Behaviour |
|---|---|---|
| Import | zip corrupt, encrypted, ZIP64, too many or too large entries | `ZipArchiveReader.Failure`; archive copy in 2.6; nothing imported |
| Import | some entries fail | the rest import; skipped names listed (2.6) |
| Import | non-standard fields (e.g. Amnezia) | entry skipped, existing rejection |
| Detect (Mac) | `scutil` missing, timeout, nonzero exit | treated as `unverified` |
| Detect (Mac) | `--nc show` has no on-demand key | `unverified` for that service (section 8 item 1) |
| Detect (Mac) | list has unknown lines | `unverified` |
| Detect (Mac) | user's NE configs belong to another account | cannot be seen; copy says "in your account" |
| Detect (iOS) | any | heuristic only, user toggles gate |
| Test | start refused (`slotRefused`: another trial, lockdown, unregister lease) | the test is reported as interrupted with the daemon's ordinary error title; nothing is applied |
| Test | foreign route | the test never started; notice "another VPN ... seems to be connected", nothing applied, kill switch still pending (4.5) |
| Test | Cancel Test | trial ended by id, tunnel disconnected, saved and untested; the kill-switch choice stays pending (4.3) |
| Test | app quits or crashes mid-test | daemon rolls back at the awake deadline or at restart; the tunnel is due its first connection again, so the next connection is tested again |
| Test | Mac sleeps mid-test | the trial deadline is on the awake clock; the test budget runs on the continuous clock, the clock the client's own wait uses, so a long sleep ends the test (and the request) instead of leaving the daemon testing for nobody; a failed or unfinished test rolls the trial back, and a pass whose confirm never arrived rolls back at the trial deadline |
| Test | reassert (endpoint rotation, path change, wake) or captive window mid-test | the same tunnel: the test goes on and a late handshake still passes; a failed counter read skips that pass |
| Test | rollback incomplete | `cutoverRollbackFailures` shown; End Trial / `wgex cutover abort` |
| After | kill-switch apply fails | tunnel stays up; "WGEX couldn't turn on blocking. You can turn it on in Settings." (4.4) |
| After | Trash move fails (Mac only) | "The file could not be moved to the Trash. It still holds private keys in plain text." The offer stays so it can be retried or kept; a file that changed since WGEX read it is not moved |
| Watch | another VPN appears | warning (2.6), no automatic action |

## 7. Where the pieces live

The detector, parser and scanner types are pure parsing and classification in `WGEXCore` (`Migration`, Foundation only, so it also compiles for iOS and tvOS, where it is unused) and in `WGEXUI` (`Screens/Mac/Migration`, `ScutilNCScanner`). The Mac app supplies the `scutil` runner and the daemon-backed self-test (`Apps/WGEXMac/MacAppModel+Migration.swift`, `MacSelfTestClient.swift`, `MacFirstConnectSelfTest.swift`); the run record is `MacMigrationRecord` in the preferences. iPhone and iPad keep their run in `IOSMigrationProgress`. Strings: `MigrationCopy` (Mac) and `PlatformStrings+Migration` / `+SelfTest` (iPhone and iPad). No ADR was needed: no new package.

## 8. Open verification items (gate wiring)

1. ~~Capture real `scutil --nc list|status|show`~~ **Done for list, show (on-demand off) and status's first lines, macOS 27.2.** Still open: a capture with On-Demand **on** (replaces the inferred `nc-show-ondemand-armed`: is `OnDemandRules` printed, and in what shape), the meaning of `*`, state words beyond Connected/Disconnected (Connecting, Disconnecting, Reasserting), and the list lines of other vendors' VPNs.
2. ~~Confirm the official ids~~ **Done** via the capture (list `(com.wireguard.macos)`, show `NEProviderBundleIdentifier`). Not checked: the iOS ids `com.wireguard.ios*` in `OfficialWireGuardIdentity` are still recalled and unused on the Mac.
3. Confirm the wording of the official app's menus and toggles quoted in the copy (gear menu "Export tunnels to zip", Deactivate, On-Demand), and the iOS Settings path.
4. Measure what happens when an armed official tunnel starts while WGEX is up (routes, DNS order, endpoint loop).
5. Measure whether deleting the official app first leaves its VPN entries.
6. iOS: measure the interface heuristic on a clean device and with WireGuard on.
7. ~~Real-traffic probe~~ **Decided:** handshake, DNS query through the tunnel's DNS, HTTPS HEAD to `captive.apple.com`; skip DNS when there is none. The split-tunnel fallback is decided too (lead decision of 20 December 2026, below; outcomes in 4.2).
8. ~~Meaning of "kill switch"~~ **Decided:** per-tunnel kill switch (pf on the Mac, `includeAllNetworks` on iOS), not Lockdown; always-on lockdown is separate, off by default (8a). Implemented (sections 4.4 and 3.3).
9. Per-user visibility of NE configurations under fast user switching.
10. ~~IPv6 policy for IPv4-only official exports~~ **Done:** owner decision 6a, "block IPv6" is preselected in the review (2.6, `ImportReviewModel`).
11. Self-test probes (lab, not unit-testable): whether `NWPathMonitor(requiredInterfaceType: .other)` lists the utun by index (if it does not, every test fails and rolls its trial back); whether `preferNoProxies` is honoured for the HEAD with a system proxy configured (the HEAD must not leave over the underlay); whether a pf local-port exclusion that covers the ephemeral port range (`PacketFilterRenderer.swift:606-609`) sends a utun-bound probe out of the physical interface.
12. Self-test no-DNS evidence: whether the peer's passive keepalive answers the one datagram within the retry window on a real server (the evidence is weak by design; idle split tunnels without DNS may still fail it).

## Lead decision, 20 December 2026: split-tunnel probe

Accepted. When no resolved address for `captive.apple.com` falls inside the tunnel's `AllowedIPs`, the HTTPS HEAD step is marked not applicable. The self-test then falls back to a TCP connect to the tunnel DNS server on port 53 and checks that the tunnel's received-bytes counter grows. Only a full tunnel requires the HEAD step to pass.

As built, the daemon compares the addresses with the routes the tunnel installed, not with `AllowedIPs`, so an excluded range counts as outside. Section 4.2 lists the outcomes, also for a tunnel without a usable DNS server.
