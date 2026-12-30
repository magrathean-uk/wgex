# Privacy policy

Applies to WGEX for iPhone and iPad, and to the Mac app where stated. Last updated 30 December 2026.

WGEX is a free, open-source client for a VPN that you set up with your own server. The project has no accounts, no servers of its own and no way to see what you do with the app.

## What WGEX collects

Nothing. WGEX has no telemetry, no analytics, no advertising, no crash reporting and no accounts. The project receives no data from the app and does not share, sell or use any data about you. The iPhone and iPad app contains no third-party software that collects data.

## What is stored on your device

- **Tunnel settings** (names, addresses, endpoints, routes, and the Wi-Fi network names you choose for connect-on-demand rules) are stored as files in the app's private storage, which the app shares only with its own tunnel extension.
- **Private keys and preshared keys** are stored in the Keychain on this device only. They do not sync to other devices.
- **A local log** of connection events is kept on the device, limited to 256 KiB, with the oldest lines removed first. It never contains private keys. It leaves the device only if you choose to share or export it, or as part of a device backup (see below).
- **App settings**, such as the order of your tunnels and your protection choices, are stored on the device.

If you back up your iPhone or iPad to iCloud or to a computer, the backup includes the app's storage: your tunnel settings, the log and the app settings. Private keys and preshared keys are marked for this device only, so a backup does not move them to another device.

Deleting a tunnel in the app removes its settings and its keys from the Keychain. iOS can keep Keychain items after an app is deleted, so delete your tunnels in the app before you delete the app.

## What leaves your device

- **Tunnel traffic**, sent to the server in your own configuration. That server is run by you or by someone you chose. Its operator's policy applies to what it sees. WGEX has no part in it.
- **DNS requests**, as your configuration sets them: through the tunnel to the DNS servers you listed, or otherwise as the system does.
- **Connection attempts to the endpoint** in your configuration, to set the tunnel up.
- **A test of the first connection.** The first time a tunnel you brought in through the setup guide connects, WGEX checks that it works. If the tunnel has a DNS server that can be reached through it, WGEX asks that server for the address of `captive.apple.com`, a host of Apple that your device already uses to detect sign-in pages. If the tunnel carries all IPv4 traffic, or on the Mac traffic to that host, WGEX also sends a small HTTPS request to that host through the tunnel. When it does not send that request, for example on a split tunnel, the Mac opens a TCP connection on port 53 to the DNS server, if there was one to ask and it answered, and sends no data over it. Some tests also send a one-byte UDP datagram through the tunnel. A test sends it while there is no handshake with the server yet, whether or not the tunnel has a DNS server, because a tunnel starts its handshake only when it has something to send. A test also sends it after the handshake, to get an answer from the server, if there was no DNS server to ask, the HTTPS request does not apply and no data has come back yet. Other tests send none. The datagram goes to `192.0.2.1`, an address reserved for documentation, if the tunnel routes it. If not, it goes to `2001:db8::1`, an IPv6 address reserved for the same purpose, if the tunnel routes that; the Mac uses this one only for a tunnel that routes no IPv4 range. Otherwise, as on many split tunnels, the datagram goes to one of the first addresses in a range the tunnel does route, which can belong to a device on your server's network. A step that fails is tried again every five seconds, for up to two minutes. If a tunnel that carries all IPv4 traffic has no such DNS server, the name is looked up without it: on the Mac outside the tunnel, on iPhone and iPad as the system does. WGEX adds no identifier to these requests. Apple can see the usual details of a web request, such as the address it comes from, which is normally that of your VPN server.
- **On the Mac only, in a signed release with an update address: an update check.** The app asks the update server whose address is built into it for a signed list of releases. It does this once a day and downloads a new release in the background, without asking first, until you turn off **Check for updates automatically** on the General page. The downloads are hosted on GitHub. The requests carry no system profile. The operators of the update server and of GitHub can see the usual details of a web request, such as your IP address. Builds without an update address make no such request, and no release has been published yet. The iPhone and iPad app has no update check and makes no such request.

WGEX uses the camera only if you choose to scan a QR code that holds a configuration. The picture is not stored or sent anywhere. It reads files only that you pick or open with the app.

On the Mac, WGEX asks for Location access only so that macOS lets it read the name of your current Wi-Fi network for on-demand rules. It does not read your position, and the name stays on this Mac. On iPhone and iPad, WGEX reads the name of the current network only to add it to a rule, without Location access.

## Sharing

You can export tunnels or the log with the system share sheet. The exported tunnels hold private keys; treat them like passwords. Nothing is shared unless you do it.

## Your choices and requests

Because the project holds no data about you, there is nothing for it to delete or return. To remove what is on your device, delete the tunnels in the app and then the app.

## Children

WGEX does not knowingly collect data from anyone, including children.

## Changes and contact

If this policy changes, the new text and its date are published in this file in the [WGEX repository](https://github.com/magrathean-uk/wgex), where the full history is visible. Questions or concerns: [open an issue](https://github.com/magrathean-uk/wgex/issues). Report security problems privately as described in [SECURITY.md](../SECURITY.md).
