# Privacy policy

Applies to WGEX for iPhone and iPad, and to the Mac app where stated. Last updated 21 December 2026.

WGEX is a free, open-source client for a VPN that you set up with your own server. The project has no accounts, no servers of its own and no way to see what you do with the app.

## What WGEX collects

Nothing. WGEX has no telemetry, no analytics, no advertising, no crash reporting and no accounts. The project receives no data from the app and does not share, sell or use any data about you. The iPhone and iPad app contains no third-party software that collects data.

## What is stored on your device

- **Tunnel settings** (names, addresses, endpoints, routes, and the Wi-Fi network names you choose for connect-on-demand rules) are stored as files in the app's private storage, which the app shares only with its own tunnel extension.
- **Private keys and preshared keys** are stored in the Keychain on this device only. They do not sync to other devices.
- **A local log** of connection events is kept on the device, limited to 256 KiB, with the oldest lines removed first. It never contains private keys. It leaves the device only if you choose to share or export it.
- **App settings**, such as the order of your tunnels and your protection choices, are stored on the device.

Deleting a tunnel in the app removes its settings and its keys from the Keychain. iOS can keep Keychain items after an app is deleted, so delete your tunnels in the app before you delete the app.

## What leaves your device

- **Tunnel traffic**, sent to the server in your own configuration. That server is run by you or by someone you chose. Its operator's policy applies to what it sees. WGEX has no part in it.
- **DNS requests**, as your configuration sets them: through the tunnel to the DNS servers you listed, or otherwise as the system does.
- **Connection attempts to the endpoint** in your configuration, to set the tunnel up.
- **On the Mac build only: an update check.** The Mac app asks the update server whose address is built into the app for a signed list of releases, and downloads an update from it when you allow that. The request carries no system profile. The server operator can see the usual details of a web request, such as your IP address. This can be turned off on the app's General page. The iPhone and iPad app has no update check and makes no such request.

WGEX uses the camera only if you choose to scan a QR code that holds a configuration. The picture is not stored or sent anywhere. It reads files only that you pick or open with the app.

## Sharing

You can export tunnels or the log with the system share sheet. The exported tunnels hold private keys; treat them like passwords. Nothing is shared unless you do it.

## Your choices and requests

Because the project holds no data about you, there is nothing for it to delete or return. To remove what is on your device, delete the tunnels in the app and then the app.

## Children

WGEX does not knowingly collect data from anyone, including children.

## Changes and contact

If this policy changes, the new text and its date are published in this file in the [WGEX repository](https://github.com/magrathean-uk/wgex), where the full history is visible. Questions or concerns: [open an issue](https://github.com/magrathean-uk/wgex/issues). Report security problems privately as described in [SECURITY.md](../SECURITY.md).
