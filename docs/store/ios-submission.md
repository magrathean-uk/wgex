# iPhone and iPad submission: what must hold, and the steps

Status at 21 December 2026. Nothing has been sent to Apple. This file is the checklist for the owner once the Apple organisation account exists. Rules are quoted from Apple's pages linked in each row; where Apple's wording changes, the page wins.

Related: [listing text](ios-listing.md), [export compliance](export-compliance.md), [privacy policy](../privacy.md). `just store check` covers the mechanical parts (listing limits, banned marks, privacy manifests in the built bundles, the export-compliance key).

## What the app and the listing must satisfy

Sources: App Review Guidelines, [5.4 VPN Apps](https://developer.apple.com/app-store/review/guidelines/#vpn-apps) and the other sections named; [NEPacketTunnelProvider](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider); [Network Extension entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension).

| # | Requirement | Source | Met? | Evidence or what is missing |
|---|---|---|---|---|
| 1 | VPN apps "must utilize the NEVPNManager API" | 5.4 | Yes | The app saves and starts its tunnel through `NETunnelProviderManager`, a subclass of `NEVPNManager` (`Packages/WGEXBackendNE/Sources/WGEXNEClient/NetworkExtensionManagerSystem.swift`). |
| 2 | VPN apps "may only be offered by developers enrolled as an organization" | 5.4 | Pending (owner) | Needs the organisation account. Individual accounts are refused. |
| 3 | A clear declaration of what user data is collected and how it is used, on an app screen before any user action to purchase or otherwise use the service | 5.4 | Yes | The first onboarding screen reads: "Your configuration stays on your device. Only your chosen VPN server receives tunnel traffic. WGEX does not collect analytics." (`IOSOnboardingScreen.swift`). It appears before any import or connection. Optional wording improvement: say outright that WGEX collects no data. |
| 4 | No selling, using or disclosing data to third parties, and a commitment to that in the privacy policy | 5.4 | Yes | The app collects nothing and has no third-party SDK (iOS links no remote package); [`docs/privacy.md`](../privacy.md) says so. |
| 5 | VPN apps must not violate local laws; where a territory requires a VPN licence and the app is offered there, give the licence information in App Review Notes | 5.4 | Pending (owner) | The notes state that the app is not offered in a territory that needs a licence. The owner must choose the availability list to make that true, and change the notes if it is not. |
| 6 | A privacy policy link in the App Store Connect metadata and "within the app in an easily accessible manner" | 5.1.1(i) | **No** | The metadata URL is ready ([listing](ios-listing.md)). The app has no screen or link for the policy. A small app change is needed before submission: an About or Settings row that opens the policy URL. Not done here (outside this task's area). |
| 7 | The policy says what is collected, how, all uses, retention and deletion, and how to revoke consent | 5.1.1(i) | Yes | [`docs/privacy.md`](../privacy.md): nothing collected; what is stored locally and how to remove it. |
| 8 | Honest App Privacy answers | App Privacy rules | Yes | "No, we do not collect data from this app" (Data Not Collected); reasoning in the [listing](ios-listing.md). |
| 9 | Privacy manifests, with required-reason API declared | [Describing use of required reason API](https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api) | Yes | `PrivacyInfo.xcprivacy` in the app, the tunnel extension and the Live Activity extension, present in the built bundles (`just store check`). Reasons are explained in the notes below. |
| 10 | Export compliance answered | [Complying with Encryption Export Regulations](https://developer.apple.com/documentation/security/complying-with-encryption-export-regulations) | Yes in code; steps pending (owner) | `ITSAppUsesNonExemptEncryption` is `true`; the owner steps are in [export-compliance.md](export-compliance.md). |
| 11 | The Network Extension capability on the App ID; the `com.apple.developer.networking.networkextension` entitlement with `packet-tunnel-provider` in the app and the extension | NEPacketTunnelProvider ("is required in order to use the NEPacketTunnelProvider class. Enable this entitlement when creating an App ID"); entitlement page ("enable the Network Extensions capability in Xcode") | Yes in code; owner enables on the account | Both entitlement files carry it. The owner enables the capability on the App ID, the extension's App ID and the app group in the developer account; Xcode then makes the profiles. |
| 12 | Extension declared as a packet tunnel provider | NEPacketTunnelProvider | Yes | `NSExtensionPointIdentifier` `com.apple.networkextension.packet-tunnel` and a principal class in the extension's Info.plist. |
| 13 | Full access for the reviewer: a demo configuration or resources needed to review | [2.1(a)](https://developer.apple.com/app-store/review/guidelines/#app-completeness), App Store Connect "Notes" | Pending (owner) | One clearly marked placeholder in the review notes; Guideline 2.1 forbids placeholder text at submission, so it must be replaced. |
| 14 | Metadata is accurate; no trademarked terms packed into it; no names of other apps or companies in keywords | [2.3.7](https://developer.apple.com/app-store/review/guidelines/#accurate-metadata); [Platform version information](https://developer.apple.com/help/app-store-connect/reference/app-information/platform-version-information) | Yes, one risk | Name, subtitle, promotional text and description name no third party (`just store check`). The keywords field contains "wireguard" because it is what people search for. Apple's page says names of other apps or companies are not allowed in keywords, so if review objects, remove that one word. |
| 15 | Do not imply Apple's endorsement; no use of protected third-party material | [5.2.1, 5.2.4](https://developer.apple.com/app-store/review/guidelines/#intellectual-property) | Yes | The listing text names no Apple or other marks. |
| 16 | Age rating answered honestly | [2.3.6](https://developer.apple.com/app-store/review/guidelines/#accurate-metadata) | Yes | Answers in the [listing](ios-listing.md). |
| 17 | Contact information reachable from the app and the Support URL | [1.5](https://developer.apple.com/app-store/review/guidelines/#developer-information); Platform version information (the support URL "must lead to actual contact information") | Partly (owner decision) | The support URL is the GitHub issues page, as chosen. It is a way to reach the project but shows no address, email or telephone number. The owner decides whether to add a contact address to the repository. |
| 18 | Self-contained: no downloading or executing code that changes features | [2.5.2](https://developer.apple.com/app-store/review/guidelines/#software-requirements) | Yes | The iOS app and its extensions download nothing. The Mac build's update check is a separate product. |
| 19 | Permission strings for what the app asks for | [5.1.1(ii)](https://developer.apple.com/app-store/review/guidelines/#data-collection-and-storage) | Yes | `NSCameraUsageDescription` (QR scan) and `NSLocalNetworkUsageDescription` are in the app's Info.plist. The Wi-Fi information entitlement is used to read the current network name for the "Add current network" on-demand rule; the name stays on the device. |
| 20 | Final build, no placeholder text, working URLs | 2.1(a) | Pending (owner) | The three URLs resolve once the branch is merged to `main`; replace the review-notes placeholder. |

Privacy manifest notes (item 9). No tracking, no tracking domains, no collected data types. Declared required-reason APIs, from the shipped code and from the symbols the Go engine archive links:

- Tunnel extension: file timestamp APIs, reason `C617.1` (files inside the app container or app group container: the shared log file's `fstat`, and the Go runtime's `stat`, `lstat`, `fstat` and `fstatat`); system boot time, reason `35F9.1` (measuring elapsed time between events inside the app: `mach_continuous_time` in the provider clock and `mach_absolute_time` in the Go runtime). The `sysctl` symbol the archive links reads no boot time: the archive holds no `kern.boottime` string.
- App: file timestamp APIs, reasons `C617.1` (profile store and export-folder clean-up read modification dates of files in the app's own storage) and `3B52.1` (the size of a file the person picked, read before import); system boot time, reason `35F9.1`. The last one was declared because the iOS binary contained `ProcessInfo.systemUptime`, which only the Apple TV pairing timer in `WGEXUI` (`TVPairingModel.monotonicNow`) called. That file is now compiled out of the iPhone and iPad app (`#if !os(iOS)`), and a Debug iPhone build no longer contains the call. The declaration stays until a Release archive has been checked for the symbol; then the reason can be dropped from the privacy manifest. User defaults, reason `CA92.1`: the app reads and writes only its own values, such as the marker of the first launch.
- Live Activity extension: none used.
- Not declared because not used on iPhone and iPad: disk space, active keyboards.

## Required screenshot sizes

Screenshots are a later task. Apple's [Screenshot specifications](https://developer.apple.com/help/app-store-connect/reference/app-information/screenshot-specifications) page requires at least one and allows up to ten per device size, as .jpeg, .jpg or .png, without alpha or transparency.

- iPhone with Dynamic Island (medium display): at least one. Sizes: 1179 × 2556 or 1206 × 2622 pixels portrait (2556 × 1179 or 2622 × 1206 landscape).
- iPad 13-inch display (the app supports iPad): at least one. Sizes: 2064 × 2752 or 2048 × 2732 pixels portrait (2752 × 2064 or 2732 × 2048 landscape).
- Apple scales the largest set down to smaller devices when the interface is consistent. Check the page again at capture time: it lists further sizes, including new ones planned for April 2027.

## Steps, in order

Marked **Owner** where a person with the account must act.

1. **Owner:** enrol the organisation in the Apple Developer Program (item 2). Individuals cannot offer a VPN app.
2. **Owner:** in Certificates, Identifiers and Profiles, create the App IDs for the app and the tunnel extension (and the Live Activity extension), the app group, and enable Network Extensions (packet tunnel) and Access Wi-Fi Information. Match the bundle identifiers in `Config/Base.xcconfig`.
3. **Owner:** put the team and the bundle base in your own git-ignored local xcconfig (form: `Config/Local.xcconfig.example`).
4. Engineering done in this repository: manifests, export key, listing, policy, checks. Still open for an engineer: the in-app privacy policy link (item 6).
5. **Owner:** confirm the export classification and follow [export-compliance.md](export-compliance.md) (item 10).
6. Run `just build ios` and `just store check`; both must pass.
7. **Owner:** archive with the repository's own step, never with a plain Xcode archive: `just build ios-store release <TEAM_ID>`, with the organisation's ten-character team ID on the command line (it refuses without one, and refuses Debug). `Config/Release.xcconfig` signs ad hoc with empty entitlements, so an archive made in Xcode without the step's settings carries no Network Extension, app group or keychain-access-groups entitlement and cannot store or start a tunnel. The step archives Release with automatic signing for that team and the full entitlements, then checks that the archived app and its tunnel carry the three restricted entitlements; the archive is `WGEX.xcarchive` under the build root's `ios-store` folder. It never exports or uploads. Open the archive in Xcode's Organizer to validate and to distribute with the organisation's distribution signing (step 11).
8. **Owner:** create the app record in App Store Connect (name, bundle ID, primary language English (UK), SKU). Paste the [listing](ios-listing.md): subtitle, promotional text, description, keywords, URLs, copyright, category.
9. **Owner:** answer the age rating questions and the App Privacy questions as in the listing; add the privacy policy URL.
10. **Owner:** complete App Encryption Documentation (step 5).
11. **Owner:** validate and upload the archive from step 7 with Xcode's Organizer (or export it and use Transporter); wait for processing. No script in this repository exports or uploads.
12. **Owner:** add the screenshots (later task), choose the build, set the availability list so that no territory needing a VPN licence is included (item 5).
13. **Owner:** replace the placeholder in the App Review notes with the demo configuration; keep the server online during review (item 13). Add App Review contact name, email and phone.
14. **Owner:** submit for review. Answer reviewer messages in App Store Connect.
