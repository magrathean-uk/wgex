# Guided migration off the official WireGuard app

Status: design plus a small prototype (branch `p2-migration-spike`). Nothing here is wired into an app. Owner decisions of 20 December 2026 are binding and are restated in section 1; everything else is a recommendation for the lead to accept or change.

Evidence labels used below:

- **Verified (source)**: read in wireguard-apple `master` (`2fec12a`) or in this repository today.
- **Recalled**: from documentation or experience, not checked on a machine in this spike.
- **Unmeasured**: an inference that a lab run must confirm. Section 8 lists every item that gates wiring.

The author of this spike ran no `scutil` command, simulator, VM or network setting. The `scutil` list and show fixtures follow real output the lead captured on macOS 27.2 with the official app installed, sanitised (names, UUIDs, team id, hex and endpoint replaced); the on-demand-armed fixture is inferred (`Tests/Fixtures/scutil/README.md` marks each fixture).

## 1. Decisions and flow

1. **Import.** First run on Mac and iOS asks the user to pick, or on Mac drag-drop, exported `.conf` files or the official app's export zip, and imports them. Standard WireGuard `.conf` only; English only; native controls only; no telemetry.
2. **Turn the other app off.** WGEX tells the user to turn off the WireGuard app's tunnel **and** its On-Demand, then double-checks both before going on. WGEX never stops, edits or removes another app's VPN configuration.
3. **Last step: kill switch.** One native switch, default off. It is the per-tunnel kill switch: it blocks traffic while that tunnel is meant to be up (pf on the Mac, `includeAllNetworks` on iOS). It is **not** Lockdown; "always-on lockdown" is a separate advanced option, off by default (owner decision 8a), and onboarding does not offer it. Another worker builds both on `p1-killswitch`. Optional offer to move the export file to the Trash.
4. **First connect = self-test**, about 2 minutes: handshake, a DNS query through the tunnel's DNS server, an HTTPS HEAD to `captive.apple.com` (section 4.2). On failure WGEX disconnects, removes its own blocks and tells the user to switch WireGuard back on.
5. **After success:** suggest deleting the old WireGuard tunnels or uninstalling the app.
6. **Keep watching:** warn if another VPN reappears.

Order matters in one place: the kill-switch choice made on the last onboarding step is **stored and applied only after the self-test passes** (section 4.4). A failing test with blocking armed would black-hole the device, and on the Mac the existing cutover trial is refused while Lockdown is on (`!settings.lockdown` in `armCutover`, `TunnelController+Cutover.swift`). The ordering holds whichever way `p1-killswitch` reshapes that check.

## 2. macOS

### 2.1 Seeing other apps' VPN configurations without privileges

Other apps' Network Extension configurations are readable through System Configuration, not NetworkExtension:

| Need | Mechanism | Privilege |
|---|---|---|
| List VPN services, name, state, owning app, provider | `/usr/sbin/scutil --nc list` | none (list shape verified on macOS 27.2) |
| Current state of one service | `/usr/sbin/scutil --nc status <service UUID>` | none (first lines verified on macOS 27.2) |
| Service details incl. on-demand | `/usr/sbin/scutil --nc show <service UUID>` | none (shape verified on macOS 27.2) |
| Same data in process | `SCNetworkServiceCopyAll` over `SCPreferencesCreate` (read-only), `SCNetworkInterfaceGetInterfaceType == kSCNetworkInterfaceTypeVPN`, `SCNetworkConnectionCreateWithServiceID`, `SCNetworkConnectionGetStatus`, `SCNetworkConnectionCopyExtendedStatus` | none (recalled) |
| Change notifications | `SCDynamicStore` watching `State:/Network/Global/IPv4`, `State:/Network/Interface`, `State:/Network/Connection/.*` and `Setup:/Network/Service/.*` (the last two patterns are unmeasured) | none |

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

The in-process `SCNetworkConnection` route is the preferred production path (no process spawn, typed values). `scutil` text parsing stays as the fallback and as the diagnostics format, and is what the prototype implements because it is testable from text.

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

### 2.5 Detector verdicts (prototype: `Packages/WGEXCore/Sources/WGEXCore/Migration`)

| Verdict | Condition |
|---|---|
| `tunnelActive` | an official service is connecting, connected, disconnecting or in a state word the parser does not know |
| `onDemandArmed` | none active; at least one official service has on-demand armed |
| `unverified` | none active or armed; an official service's on-demand state could not be read, **or** the list had lines the parser did not understand |
| `clear` | none active, none armed, evidence complete (also: no official services at all) |

`MigrationVPNScan.otherActiveVPNs` lists connected or connecting services of other vendors, for 2.7.

### 2.6 User-facing copy, Mac

Every control is a native `Button`, `Toggle` or `Table`; no custom styling. Strings follow the existing sentence-case style (`MacStrings`). `%@` is a tunnel name; more than three names are shown as the first three plus "and %d more".

**Step 1: Import** (window title "Welcome to WGEX")

- Heading: "Bring in your WireGuard tunnels"
- Body: "Choose the .conf files you exported from WireGuard, or the zip it created. You can also drag them onto this window."
- Buttons: "Choose Files…" (default), "How do I export?"
- Help sheet "How do I export?": "In the WireGuard app, open the gear menu below the tunnel list and choose Export tunnels to zip. Save the zip anywhere, then choose it here." (the gear-menu wording is recalled; verify on a lab install)
- Result: "Imported %d tunnels." / "Imported %d of %d tunnels. Skipped: %@."
- Per-file failure, reusing the existing import diagnostics: "“%@” uses settings that standard WireGuard doesn't have, so it was skipped." / "“%@” couldn't be read as a WireGuard configuration, so it was skipped."
- Archive failure: "This isn't a WireGuard export. Choose .conf files or the zip WireGuard created." / too large: "This archive is larger than WGEX can import."
- IPv4-only full tunnel (an ordinary official export hits `ipv6PolicyRequired`; the fixture test shows it): the existing review sheet question is shown before the tunnel is saved, not hidden. Owner decision 6a: IPv6 is blocked while an IPv4-only tunnel is connected, so onboarding answers the `ipv6PolicyRequired` question with **"block IPv6" preselected**. The user can change it; the choice is never made silently.

**Step 2: Turn off WireGuard**

- Heading: "Turn off the WireGuard app"
- Body: "WGEX never switches off another app's VPN, so please do it yourself. In the WireGuard app, deactivate every tunnel that is on, then turn On-Demand off for every tunnel that has it. You can leave the app open."
- Buttons: "Open WireGuard" (only when installed), "Check Again" (default). WGEX also re-checks when it becomes active and on network-configuration events; there is no timer.
- States:
  - `tunnelActive`: "WireGuard still has a tunnel on: %@. Deactivate it in the WireGuard app, then choose Check Again."
  - `onDemandArmed`: "On-Demand is still on for %@. WireGuard would turn the tunnel back on by itself. Turn On-Demand off in the WireGuard app, then choose Check Again."
  - `unverified`: "WGEX can't tell whether WireGuard's On-Demand is off. Check each tunnel in the WireGuard app, then confirm below." plus `Toggle`: "I turned off every WireGuard tunnel and its On-Demand". "Continue" stays disabled until the toggle is on **and** no tunnel is active.
  - `clear`: "WireGuard is off, and nothing there will turn it back on."
  - scutil unavailable or timed out: treated as `unverified` with the same copy.
- "Continue" is disabled for `tunnelActive` and `onDemandArmed`; there is no override, because a second tunnel on is the failure this step prevents.

**Step 3: Options (last step)**

- Switch (`Toggle`, default off): "Block all traffic if the tunnel drops"
- Caption: "While on, your Mac can only reach the network through WGEX. If the tunnel can't connect, you'll have no internet until you turn this off or it reconnects. Applies after your first successful connection."
- Checkbox (shown only when the files came from the file picker or drag-drop and Trash is possible), default off: "Move the export file to the Trash"
- Caption: "It contains your private keys. Emptying the Trash removes it for good."
- Button: "Connect and Test" (default).

**Step 4: Self-test running**

- "Testing your connection… about two minutes." with a `ProgressView` and three rows, each with a native status glyph: "Handshake with the server", "DNS answer through the tunnel", "A web request through the tunnel". Button "Cancel Test".
- Skipped rows read "Skipped: this tunnel has no DNS server" (no DNS) or "Skipped: split tunnel" (4.2) and are never shown as passed.
- Pass: "Everything works. WGEX is now your VPN." Buttons "Done" (default), and the suggestion in step 5.
- Fail, per cause (all end with the same rollback and the same instruction): "The test failed: %@. WGEX disconnected and removed its changes. Switch the tunnel back on in the WireGuard app to keep your connection." Causes: "no handshake with the server" / "the tunnel's DNS didn't answer" / "no traffic came back through the tunnel" / "another VPN is active on this Mac" (foreign-route refusal) / "WGEX's service isn't running" / "the test ran out of time".
- If rollback reports failures (`cutoverRollbackFailures`): "WGEX couldn't remove all of its changes. Open WGEX's menu and choose End Trial, or run wgex cutover abort." (existing strings and CLI; `MacStrings+Menu.swift`)

**Step 5: After success**

- "You can remove the old setup now. Delete your tunnels in the WireGuard app, or move the app to the Trash. WGEX won't do it for you." Buttons "Open WireGuard", "Not Now". Deleting the app without first deleting its tunnels may leave its VPN entries behind in System Settings (unmeasured); the copy puts tunnels first for that reason.

**Watcher warning** (section 2.7): "Another VPN is on: %@. It can conflict with WGEX. Turn it off, or WGEX may lose its connection." / for the official app: "WireGuard turned a tunnel on again (%@). Turn it off, and turn off On-Demand, or WGEX may lose its connection." Buttons "Check Again", "Dismiss".

### 2.7 Keep watching

App-side, event-driven only (matches "UI never polls on timers while invisible"): an `SCDynamicStore` session on the keys in 2.1; on any event, debounce 1 s, run one scan, compare `otherActiveVPNs` and the official verdict with the last result, and notify only on a transition into a worse state (honouring the existing Mac `notifications` global setting, default on). The scan runs only while the app is running; while it is quit, the daemon's refusal (4.5) is the backstop and surfaces as the failure cause "another VPN is active". An always-on watcher inside the daemon would need `scutil --nc` as root and is not recommended.

## 3. iOS and iPadOS

### 3.1 What an app can and cannot see

- Verified from Apple's API contract (recalled, not re-read today): `NETunnelProviderManager.loadAllFromPreferences` / `NEVPNManager` give an app only **its own** configurations. There is no public way to list, read or change the official app's configuration, its connection state or its On-Demand setting. `scutil` and SystemConfiguration preference reads are not available to iOS apps.
- What can be observed is indirect: `NWPathMonitor` path (`usesInterfaceType(.other)`, `availableInterfaces` names beginning `utun`/`ipsec`/`ppp`) and the `__SCOPED__` keys of `CFNetworkCopySystemProxySettings()`. Both show **that some VPN-like interface is up**, never whose it is, and they say nothing about On-Demand. Both can be wrong in both directions (system `utun` interfaces exist on a clean device; a tunnel that is momentarily down shows nothing). Unmeasured.
- Starting WGEX's tunnel while another packet tunnel is active makes iOS stop one of them (recalled). That is why WGEX asks the user first, but it is also a safety net, not a check.

### 3.2 The double-check is heuristic plus user confirmation

1. The step shows two native `Toggle`s, both off: "I turned off the tunnel in the WireGuard app" and "I turned off Connect On Demand for it". "Continue" needs both.
2. Beside them WGEX runs the interface heuristic, on view appearance, on `NWPathMonitor` updates and on "Check Again". If a VPN-like interface other than WGEX's own is up, "Continue" is disabled and the copy below is shown; the user is never told the heuristic proves On-Demand is off.
3. There is no scan for On-Demand on iOS. The only thing WGEX can say is where the user finds it: Settings, General, VPN & Device Management, VPN, the (i) next to the WireGuard configuration, "Connect On Demand" (recalled; verify on a device).
4. The WireGuard iOS app has no URL scheme WGEX may rely on (recalled), so there is no "Open WireGuard" button; the copy tells the user to switch apps.

Copy, iOS:

- Heading: "Turn off the WireGuard app"
- Body: "WGEX can't switch off another app's VPN. Open the WireGuard app, turn off every tunnel that is on, and turn off Connect On Demand. Then confirm below."
- Toggles: "I turned off the tunnel in the WireGuard app" / "I turned off Connect On Demand for it"
- Heuristic hit: "A VPN seems to be on. If you just turned WireGuard off, wait a moment and choose Check Again."
- Heuristic clear: no message (absence is not evidence).
- Step 1 import copy is the Mac copy with "Choose Files" and Files-app wording: "Choose the .conf files or the zip you exported from WireGuard. In WireGuard, open Settings and choose Export zip archive, then save it to Files." (the label is verified in source as `settingsExportZipButtonTitle`; the English text itself is recalled.)

### 3.3 Other iOS differences

- **Kill-switch switch** maps to the per-tunnel `includeAllNetworks` ("Force all traffic", ADR-009), default off; it is not the separate always-on lockdown option. Turning it on must show the existing consent sheet (App Store lockout, CarPlay and hotspot, real-IP leak during updates) before the choice is stored; the one-switch onboarding does not bypass it. As on the Mac the setting is **applied after the self-test passes**, because a failing test with `includeAllNetworks` armed would itself black-hole the device.
- **Export file**: "Move the export file to the Trash" becomes "Delete the export file" and is best effort (`FileManager.trashItem` on the security-scoped URL; if the provider refuses, "WGEX couldn't delete the file. Delete it in the Files app.").
- **Self-test**: see 4.6; no daemon exists on iOS.

## 4. The self-test

### 4.1 What the Mac already has

All in `Packages/WGEXBackendMac/Sources/WGEXDaemonCore/Controller/TunnelController+Cutover.swift` (verified):

- `startCutover(profileID:connectionUID:confirmWithin:)`, `confirmWithin` in 60...3600 s, **arms a journalled trial before the ordinary start** (`armCutover`), on the awake-time clock (sleep pauses the deadline).
- A weak timer calls `expireCutover`; `confirmCutover` commits only an active trial before the deadline; `abortCutover(onlyTrial:)` ends it.
- `rollbackCutover` reasons: `timeout`, `aborted`, `daemonRestart`, `startFailed`. Rollback clears the intent, lockdown flag, captive window, pf policy (blocking text until the verified empty anchor), routes, DNS and engine, and **schedules deletion of the profile's daemon-held secrets** (`pendingSecretDeletions`, unless uninstalling). A retry therefore needs the app to hand the secrets over again (`appSecrets`), which the running app does; the CLI says "keep it running with this profile imported" (`WGEXCLICore.swift`).
- An unconfirmed trial that survives a daemon restart or reboot is rolled back at startup (`reconcileCutoverAtStartup`). This is the safety net if the app dies mid-test: **the self-test needs no app-side timer to be safe.**
- CLI twin: `wgex cutover start <profile UUID> --confirm-within <60s..60m>`, `confirm`, `abort`, `status`.

The self-test is the onboarding's use of that machinery: `startCutover(confirmWithin: 180)` (120 s test budget + 60 s slack, so a slow last check is not rolled back by the trial timer first), `confirmCutover` on pass, `abortCutover(onlyTrial: id)` on fail or "Cancel Test". The profile used is the first imported one the user selects (default: the first in the list).

### 4.2 What is new

The existing trial confirms only on a human's word. Three checks are new and belong in the daemon, because probes must leave through the tunnel interface and UI processes hold no tunnel sockets:

| Check | Pass condition | Source |
|---|---|---|
| Handshake | `TunnelHealth.lastHandshake` is newer than the start of the trial | existing health in `TunnelStatus` |
| DNS through the tunnel | one UDP query, socket bound to the tunnel interface as the daemon's other resolver sockets are (`IP_BOUND_IF`, ADR-011), to the profile's first tunnel DNS server, for an `A` record of `captive.apple.com`, gets a well-formed answer with at least one address. If the profile has **no DNS**, the step is skipped, reported "not applicable" and the UI row says "Skipped: this tunnel has no DNS server" | new probe |
| Real traffic | an HTTPS `HEAD /` to `captive.apple.com` (TLS with that host name, certificate validated), connecting to an address from the DNS step, over a socket bound to the tunnel interface. Pass: any HTTP status line is received. macOS already contacts this host for captive-portal detection, so it is no new third party. Without a DNS step, a **split** tunnel reports "not applicable" and the handshake plus `rxBytes` growth is the only evidence; the UI says so. A **full** tunnel (a peer routes all IPv4) must still pass the HEAD: the daemon resolves the name with its own resolver (only that lookup leaves the tunnel) and the HEAD goes through the tunnel; keepalive growth alone never passes a full tunnel, and an answer with no usable address fails the step | new probe |

Lead decision (owner question 7 closed): the probe is handshake, then the DNS query, then the HTTPS HEAD. **Gap to confirm:** for a split tunnel the resolved address is usually outside `AllowedIPs`, so a socket bound to the tunnel interface would be dropped by the engine and the HEAD would fail through no fault of the tunnel. Proposed rule: if no resolved address is inside `AllowedIPs`, the HEAD is "not applicable (split tunnel)" and the fallback is a TCP connect to the DNS server's port 53 (or the first tunnelled address) with `rxBytes` growth. The UI shows which evidence was used.

The three checks run in order, retrying every 5 s until 120 s elapse; one pass of all three, in one trial, is success. A new daemon request is the integration point. The XPC protocol version is an exact match (ADR-030) and the lead accepts the bump, because the app and daemon ship in one bundle. Not implemented in this spike. Proposed shape, following the existing `RequestKind` style:

```swift
// new RequestKind case: .runSelfTest (a trial-scoped request like .confirmCutover / .abortCutover)
struct SelfTestRequest: Codable, Sendable {
    var trial: UUID                 // the armed cutover trial; mismatch => refused, like onlyTrial today
    var deadlineSeconds: Int        // 120 default, daemon clamps to 10...300
}
enum SelfTestStepOutcome: Codable, Sendable {
    case passed
    case failed(SelfTestFailure)
    case notApplicable(SelfTestSkipReason)   // noDNS, splitTunnelNoProbeTarget
}
enum SelfTestFailure: String, Codable, Sendable { case noHandshake, dnsNoAnswer, noTraffic, timedOut, tunnelDown }
struct SelfTestResult: Codable, Sendable {
    var handshake: SelfTestStepOutcome
    var dns: SelfTestStepOutcome
    var traffic: SelfTestStepOutcome
    var elapsedSeconds: Int
}
// reply: .selfTestResult(SelfTestResult); sent once at pass, fail or deadline. Progress comes from existing status polling.
```

The request is accepted only from the peer that holds the trial (same check as `confirmCutover`). Passing means no step is `failed` and the handshake step is `passed`; the app then calls `confirmCutover` and applies the kill-switch choice (4.4).

### 4.3 Fail path

On fail, timeout, Cancel Test or a refused start: `abortCutover(onlyTrial:)` (or the rollback `startFailed` already performed), then the failure copy in 2.6, which tells the user to switch WireGuard back on. WGEX does not itself touch the other app, so this is the only possible instruction. The profile and its imported tunnels stay in WGEX so the user can retry after fixing the cause.

### 4.4 Kill switch ordering

The per-tunnel kill switch (pf on the Mac) is not Lockdown, and always-on lockdown is a separate advanced option that onboarding does not touch. The ordering still holds: blocking armed during the test would cut off a tunnel that has not yet proved itself, and the existing `armCutover` refuses to start a trial while blocking state (today `settings.lockdown`) is on; rollback clears it. So the onboarding stores the user's choice; after the self-test passes and `confirmCutover` succeeds the app applies it through the request `p1-killswitch` defines (today the global-settings request is the only one; this design does not choose its name). If that call fails the user is told "The test passed, but WGEX couldn't turn on blocking. You can turn it on in Settings." and the tunnel stays up.

### 4.5 Foreign-route refusal

`RouteTable.installRoute` refuses any pre-existing route it does not own with `DaemonFailure` `.foreignRoute` (only WGEX's own leaked canary is replaced). If the official tunnel is still up (or comes back by On-Demand) when WGEX connects, the start fails; `armCutover` then rolls back with `startFailed`. The onboarding maps that failure to the cause "another VPN is active on this Mac", not to a generic error. This is the daemon-side backstop for everything the app-side detector missed, and it works without `scutil`. It is not a substitute for the double-check, because it only fires when WGEX's routes collide with a foreign one: a split-tunnel official configuration may not collide at all (unmeasured).

### 4.6 iOS self-test

iOS has no daemon and no trial machinery (`cutover` appears nowhere under `Packages/WGEXBackendNE`). Recommendation, to be built when wiring:

- The provider (outlives the app) runs the same three checks through its own interface (the engine's utun), with its own 120 s deadline. On fail it calls `cancelTunnelWithError`.
- WGEX's own On-Demand rules and `includeAllNetworks` stay **disarmed during the test** and are saved to its manager only after a pass; so a fail needs no blocks removed. If the app is killed mid-test, the next launch finds an unconfirmed marker in its shared container and calls `stopVPNTunnel`, removes any armed rule and reports the failure.
- "Removes its blocks" on iOS therefore means: stop WGEX's tunnel, ensure its own On-Demand is off, `includeAllNetworks` false. It never touches the official app.

## 5. The official WireGuard export zip

Source: wireguard-apple the files ZipExporter.swift, ZipArchive.swift and ZipImporter.swift (in its ZipArchive folder) and TunnelConfiguration+WgQuickConfig.swift, and the two call sites (macOS `TunnelsListTableViewController.handleExportTunnelsAction`, iOS `SettingsTableViewController.exportConfigurationsAsZipFile`), all verified at `2fec12a` (MIT).

- **Shape**: a flat ZIP. One entry per tunnel named `<tunnel name>.conf` (the tunnel name is the user's display name, any characters, including spaces). No directories, no manifest, no metadata file, no tunnel ordering file, no On-Demand data, no icon. Entries follow the app's tunnel list order, which is `tunnelNameIsLessThan` (case-, diacritic- and width-insensitive, numeric: `office split 2` before `office split 10`).
- **Skips**: a tunnel with an empty name is skipped, and a tunnel whose name equals the previous one's is skipped (an adjacent duplicate check only; names are normally unique in the app).
- **Default file name**: `wireguard-export.zip`, both platforms (macOS save panel default; iOS writes it to the app's Documents directory and hands it to a document picker, `.exportToService`).
- **Writer**: bundled minizip 1.1-era code. `zipOpenNewFileInZip(..., Z_DEFLATED, Z_DEFAULT_COMPRESSION)`: **deflate**, general-purpose flags 0 (names are **not** flagged UTF-8), version-made-by 0, **DOS date and time 0**, no extra field, no comment. The WGEX reader accepts this (fixture test).
- **Contents**: `asWgQuickConfig()` output, LF line endings, no comments, no blank line at the end of a section except before `[Peer]`. `[Interface]` keys in the order `PrivateKey`, `ListenPort`, `Address`, `DNS` (servers then search domains in one comma-separated line), `MTU`. `[Peer]` keys `PublicKey`, `PresharedKey`, `AllowedIPs`, `Endpoint`, `PersistentKeepalive`. The app's model carries no `PostUp`, `PreDown`, `Table`, `FwMark` or `SaveConfig`, so an export has none (the official parser throws `interfaceHasUnrecognizedKey` / `peerHasUnrecognizedKey` on them, so it cannot have imported them either).
- **Import side** (for round-trips): the official importer keeps only entries with a `.conf` extension (case-insensitive) and uses `lastPathComponent` without extension as the name, trimmed; WGEX's `ZipArchiveReader` takes the leaf the same way and ignores other entries.
- **Consequences**: (a) the zip **cannot** carry On-Demand settings, so migration cannot reproduce them; WGEX should say so after import ("On-Demand settings aren't part of WireGuard's export. Set them up in WGEX if you want them."). (b) Names are user-chosen and may contain `/`; the leaf rule splits them, which is the same as the official app's own import. (c) Private keys are inside, in clear text, which is why the Trash offer exists.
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
| Test | start refused (`slotRefused`: another trial, lockdown, unregister lease) | "WGEX is busy with another change. Finish or end it, then try again." |
| Test | foreign route | cause "another VPN is active on this Mac" |
| Test | app quits or crashes mid-test | daemon rolls back at the awake deadline or at restart; next launch shows the failure copy |
| Test | Mac sleeps mid-test | the trial deadline is on the awake clock; the test budget runs on the continuous clock, the clock the client's own wait uses, so a long sleep ends the test (and the request) instead of leaving the daemon testing for nobody; a failed or unfinished test rolls the trial back, and a pass whose confirm never arrived rolls back at the trial deadline |
| Test | reassert (endpoint rotation, path change, wake) or captive window mid-test | the same tunnel: the test goes on and a late handshake still passes; a failed counter read skips that pass |
| Test | rollback incomplete | `cutoverRollbackFailures` shown; End Trial / `wgex cutover abort` |
| After | kill-switch apply fails | tunnel stays up; Settings pointer (4.4) |
| After | Trash move fails | "WGEX couldn't move the file to the Trash. It contains your private keys, so please delete it yourself." |
| Watch | another VPN appears | warning (2.6), no automatic action |

## 7. Not in this spike

No UI, no daemon request, no XPC change, no `Package.swift` change, no strings added to `MacStrings`, no ADR. The prototype is pure parsing and classification in `WGEXCore` (Foundation only, so it also compiles for iOS and tvOS, where it is unused). WGEXCore is the right home because the types are value types and the parser has no dependency; a new package would need an ADR for the dependency table in `docs/architecture.md`.

## 8. Open verification items (gate wiring)

1. ~~Capture real `scutil --nc list|status|show`~~ **Done for list, show (on-demand off) and status's first lines, macOS 27.2.** Still open: a capture with On-Demand **on** (replaces the inferred `nc-show-ondemand-armed`: is `OnDemandRules` printed, and in what shape), the meaning of `*`, state words beyond Connected/Disconnected (Connecting, Disconnecting, Reasserting), and the list lines of other vendors' VPNs.
2. ~~Confirm the official ids~~ **Done** via the capture (list `(com.wireguard.macos)`, show `NEProviderBundleIdentifier`). Not checked: the iOS ids `com.wireguard.ios*` in `OfficialWireGuardIdentity` are still recalled and unused on the Mac.
3. Confirm the wording of the official app's menus and toggles quoted in the copy (gear menu "Export tunnels to zip", Deactivate, On-Demand), and the iOS Settings path.
4. Measure what happens when an armed official tunnel starts while WGEX is up (routes, DNS order, endpoint loop).
5. Measure whether deleting the official app first leaves its VPN entries.
6. iOS: measure the interface heuristic on a clean device and with WireGuard on.
7. ~~Real-traffic probe~~ **Decided:** handshake, DNS query through the tunnel's DNS, HTTPS HEAD to `captive.apple.com`; skip DNS when there is none. Open: the split-tunnel gap in 4.2.
8. ~~Meaning of "kill switch"~~ **Decided:** per-tunnel kill switch (pf on the Mac, `includeAllNetworks` on iOS), not Lockdown; always-on lockdown is separate, off by default (8a). Implemented on `p1-killswitch`, not here.
9. Per-user visibility of NE configurations under fast user switching.
10. IPv6 policy for IPv4-only official exports: owner decision 6a, preselect "block IPv6" (2.6). Not yet in any UI.
11. Self-test probes (lab, not unit-testable): whether `NWPathMonitor(requiredInterfaceType: .other)` lists the utun by index (if it does not, every test fails and rolls its trial back); whether `preferNoProxies` is honoured for the HEAD with a system proxy configured (the HEAD must not leave over the underlay); whether a pf local-port exclusion that covers the ephemeral port range (`PacketFilterRenderer.swift:606-609`) sends a utun-bound probe out of the physical interface.
12. Self-test no-DNS evidence: whether the peer's passive keepalive answers the one datagram within the retry window on a real server (the evidence is weak by design; idle split tunnels without DNS may still fail it).

## Lead decision, 20 December 2026: split-tunnel probe

Accepted. When no resolved address for `captive.apple.com` falls inside the tunnel's `AllowedIPs`, the HTTPS HEAD step is marked not applicable. The self-test then falls back to a TCP connect to the tunnel DNS server on port 53 and checks that the tunnel's received-bytes counter grows. Only a full tunnel requires the HEAD step to pass.
