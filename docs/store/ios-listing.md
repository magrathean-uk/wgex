# WGEX for iPhone and iPad: App Store listing

The text to paste into App Store Connect. `just store check` reads the fenced blocks under the headings below and fails when a field is over its limit or when a listed third-party mark (`Tools/store/banned-marks.txt`) appears in the name, subtitle, promotional text, description or keywords. Two sentences in the description are allowed to name WireGuard, word for word as `Tools/store/check.py` lists them: the statement of what the app works with, and the trademark notice. Keep the headings and the one fenced block under each.

Limits come from Apple's [Platform version information](https://developer.apple.com/help/app-store-connect/reference/app-information/platform-version-information) page (promotional text 170 characters, description 4000 characters, keywords 100 bytes, review notes 4000 bytes) and from App Review Guideline [2.3.7](https://developer.apple.com/app-store/review/guidelines/#accurate-metadata) (name 30 characters; subtitles follow the standard metadata rules and make no unverifiable claims). The 30-character subtitle limit is the one set for this task; Apple's pages above do not state it.

Nothing here has been sent to Apple. Language: English (UK) is the primary language.

## Name

```text
WGEX
```

## Subtitle

```text
Connect to your own server
```

## Promotional text

```text
A free, open-source VPN client for the server you run yourself. Import a standard configuration file, review it, then connect. No account and no data collection.
```

## Description

```text
WGEX connects your phone or tablet to a VPN server that you run or that someone you trust runs for you. It does not provide servers, accounts or subscriptions. You bring the configuration; WGEX keeps it on your device and uses it to make the connection.

Works with standard WireGuard configuration files. Other VPN protocols are not supported.

Import
- Import a tunnel from a .conf file, a ZIP file of them, the clipboard, or by scanning a QR code.
- Review every tunnel before it is saved, then edit it as a form or as text.
- Only standard configuration files are supported. Hook lines in a file (such as PostUp) are never run.

Connect
- Turn a tunnel on and off from the app, and see its status and traffic counts.
- Connect on demand on cellular, on Wi-Fi, or on Wi-Fi networks you choose.
- Optional kill switch for each tunnel, off by default, and an advanced lockdown setting. Read the warnings in the app before using them.

Privacy
- No account, no analytics, no advertising and no crash reporting.
- Private keys and preshared keys are stored in the device Keychain. The other tunnel settings are stored in the app's private storage on the device. Private keys are hidden in the editor until you reveal them.
- What leaves the device because of WGEX: your tunnel traffic, sent to your own server, DNS as your configuration sets it, and a small test the first time a tunnel you added during setup connects.
- A local event log stays on the device. You can share it yourself; it never contains private keys.

WGEX is free and open source under the MIT licence. The source code, the documentation and the privacy policy are public at https://github.com/magrathean-uk/wgex.

You need a tunnel configuration from a server you control or are allowed to use. WGEX does not make a connection safe by itself: what it protects depends on your server and your settings.

WireGuard is a registered trademark of Jason A. Donenfeld. WGEX is not affiliated with or endorsed by the WireGuard project.
```

## Keywords

```text
vpn,tunnel,self-hosted,conf,config,qr,kill switch,open source,private,network,server
```

## Support URL

```text
https://github.com/magrathean-uk/wgex/issues
```

Apple asks that the support URL lead to contact information (Platform version information page above; Guideline [1.5](https://developer.apple.com/app-store/review/guidelines/#developer-information)). A GitHub issues page offers a way to reach the project, not a postal address or telephone number. The owner decides whether that is enough or adds a contact address to the repository.

## Marketing URL

```text
https://github.com/magrathean-uk/wgex
```

## Privacy policy URL

```text
https://github.com/magrathean-uk/wgex/blob/main/docs/privacy.md
```

The policy is [`docs/privacy.md`](../privacy.md). The URL works once this branch is merged to `main`.

## Category

Primary: Utilities. Secondary: none.

## Copyright

```text
2026 WGEX contributors
```

This matches `LICENSE`. The owner may replace it with the legal name of the organisation that holds the account.

## Age rating answers

Questionnaire: [Set an app age rating](https://developer.apple.com/help/app-store-connect/manage-app-information/set-an-app-age-rating); categories: [Age ratings values and definitions](https://developer.apple.com/help/app-store-connect/reference/app-information/age-ratings-values-and-definitions).

| Question group | Answer |
|---|---|
| In-app controls: parental controls, age assurance | None |
| Unrestricted web access (a browser or freely browsing the web inside the app) | No. WGEX has no web view or browser. |
| User-generated content, social media, messaging and chat, shared location, advertising | No to each |
| Profanity or crude humour; horror or fear themes; alcohol, tobacco or drug references; dating and relationships | None |
| Medical or treatment information; health or wellness topics | None |
| Mature or suggestive themes; sexual content or nudity | None |
| Cartoon, fantasy or realistic violence; gun or weapon content | None |
| Simulated or real gambling, contests, loot boxes | None |
| Age category and override | Not applicable (not Made for Kids; no override) |

Expected result: the lowest rating (4+). Confirm what App Store Connect calculates.

## App Privacy answers

Answer in App Store Connect under App Privacy ([Manage app privacy](https://developer.apple.com/help/app-store-connect/manage-app-information/manage-app-privacy)): **No, we do not collect data from this app.** The product page then shows **Data Not Collected**.

Why this is true. Apple defines "collect" as transmitting data off the device so that you or a partner can access it for longer than it takes to serve the request in real time ([App privacy details](https://developer.apple.com/app-store/app-privacy-details/)). The app has no analytics, crash reporting, accounts or servers of its own, and no third-party SDK on iPhone and iPad; the iOS app links no remote package. Tunnel traffic goes to the user's own server, which is not run by or for the project. See [`docs/privacy.md`](../privacy.md). The Mac build's update check is not part of this app and is described in the policy.

## App Review notes

```text
WGEX is a client for a VPN that the user sets up with their own server. It does not provide servers, accounts or purchases. There is no sign-in, no in-app purchase, no advertising and no analytics.

The tunnel runs in a Network Extension packet tunnel provider (the app's PlugIn "WGEXTunnel"), using the packet-tunnel-provider entitlement. The app manages it through NETunnelProviderManager, a subclass of NEVPNManager. WGEX is submitted by an organisation account. The app collects no user data; the first screen says so before any use, and the privacy policy is linked in the store metadata.

How to review:
1. Install and open WGEX. Read the two welcome screens and tap Continue on each. At "Bring your WireGuard tunnels" tap Skip; this ends setup.
2. Tap Add Tunnel… and continue past the explanation of the VPN request. Choose Paste Configuration…, paste the configuration below and tap Review Configuration (or save it as a .conf file and import it, or scan its QR code). Then tap Add.
3. The first save makes iOS ask to add a VPN configuration. Allow it and confirm with the passcode.
4. WGEX then asks once "Block traffic if the tunnel drops?". Leave the kill switch off and tap Done.
5. Open the tunnel and turn it on. The status reads Active, and the traffic counts start to move when the demo server answers.
6. Turn it off. The Log page shows the events; private keys are never in it.

If you add the tunnel during setup instead of tapping Skip, WGEX tests its first connection for up to two minutes: a handshake, an answer from the tunnel's DNS server, and a small HTTPS request to captive.apple.com through the tunnel. If the test fails, WGEX turns the tunnel off and says why.

Demo configuration:
[[PLACEHOLDER: the owner supplies a demo configuration here before submission: a complete, working .conf for a server that stays online during review, forwards internet traffic and answers DNS, with synthetic or dedicated keys. Delete this line and the brackets.]]

The app is not offered in any territory that requires a VPN licence, so no licence information is given. Standard, published cryptography (the WireGuard protocol) is used for the tunnel; the export-compliance answers are in the app's Info.plist.
```
