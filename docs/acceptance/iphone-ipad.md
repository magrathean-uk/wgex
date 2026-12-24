# iPhone and iPad acceptance

One short sitting per device, from a development-signed build of a public revision, ending with a complete record. Run it once on an iPhone and once on an iPad. Nothing is uploaded anywhere except what Xcode's normal development signing sends Apple from your own Mac.

**Synthetic data only.** Use throwaway keys, a throwaway tunnel and a lab server. Never paste a private key, a public key, an endpoint or an address from a real tunnel into the record, a note or an issue. The record tool refuses notes that look like keys or endpoints.

Steps below carry the same identifiers as the checklist in `Tools/device/template.json`; `just device record` walks you through them and writes `record-<device>.md` and `record-<device>.json`.

## Before you sit down

On your Mac, from a clean checkout of the revision under test:

```sh
just device check           # team, bundle identifiers, entitlements; no device needed
just device build           # development-signed build for a generic iOS device
just device list            # attached devices
just device install <device>
just device record --device iphone --out ~/wgex-acceptance
```

Every command takes `--dry-run` and prints the exact commands without running them. `just device check` needs your Apple Developer team in the git-ignored local xcconfig (copy `Config/Local.xcconfig.example` to the same name without `.example` and set `WGEX_TEAM`). `just device build` refuses a dirty tree unless you pass `--allow-dirty`. It leaves a small build file beside the app with the revision, the state of the tree and a digest of the app. `just device install` refuses an app that this file does not describe, and `just device record` reads the revision from it, so the record names the build and not what you have checked out by then. A record made from a dirty tree says so.

A record belongs to one build. If you build again before the sitting is complete, resuming is refused: start a new record in another folder, or pass `--sha` with the recorded revision if the device still holds the old build. A new record whose revision you state by hand with `--sha` says that the tree was not checked, and the decision record does not accept it.

On the device: turn on Developer Mode (Settings > Privacy & Security > Developer Mode, then restart), unlock it and trust the Mac when asked.

What the sitting needs, and the markers used below:

- **wireguard-server**: a WireGuard peer your device can reach over UDP. Use the lab's Linux peer on your own network (`Tools/lab/lima/wg-peer.yaml`; see the section "Guest captures and Linux peer" in `Tools/lab/tart/README.md`, including its approval note before creating the VM). Reaching it from the device is your network's business; this procedure changes no network setting and invents no address. The lab's profile pipe is made for the Mac guest, so for a phone or tablet add one throwaway client entry to the peer's wg0 by hand (on the peer: `umask 077; wg genkey | tee client.key | wg pubkey`) and write the peer's real endpoint only into the device or a scratch `.conf`. Keep every such file in one scratch folder and delete it at step E3.
- **cellular-sim**: a SIM with data (iPhone, or an iPad with cellular).
- **debug-launch**: the Mac with the device attached by cable or network. Steps D1 to D3 and D7 start the Debug build with a launch argument through `xcrun devicectl device process launch --device <device> <bundle identifier> -WGEXTerminateAfter <save point>`; the bundle identifier is the one `just device check` prints for the app. The argument exists only in Debug builds, which is what `just device build` makes. A step whose argument is missing in your build is answered "not available".
- **second-device**: another phone, tablet or screen (a Mac display is enough where a step says so).
- **official-wireguard-app**: the official WireGuard app installed with one throwaway tunnel.

A step you cannot do is answered "not available" with a one-line note. Do not skip silently.

A scratch `.conf` (placeholders, not real values):

```
[Interface]
PrivateKey = <throwaway client private key>
Address = <client tunnel address from the lab README>
DNS = <tunnel DNS from the lab README>

[Peer]
PublicKey = <the peer's public key>
AllowedIPs = <tunnel network from the lab README>
Endpoint = <peer endpoint, typed by you>
PersistentKeepalive = 25
```

Build a second file with `AllowedIPs = 0.0.0.0/0, ::/0` for the full-tunnel steps and a `.zip` holding two `.conf` files with different names.

## Steps

### Part A. Install and first run

#### A1. Install the development build

**Needs:** none

1. On the Mac run `just device install <device>` (`just device list` shows the device identifier).
2. If iOS says the developer is not trusted: Settings > General > VPN & Device Management, choose your developer app entry, Trust.
3. Find the WGEX icon on the Home Screen and open it.

Look for: the app opens (no immediate crash), the icon is the WGEX icon, and `just device install` printed no error.

#### A2. First launch

**Needs:** none

1. On the first screen ("Welcome to WGEX" in the bar, "Your connection. Your server." as the heading) read the text and tap Continue.
2. On the next screen, "Allow a VPN connection", read that iOS will ask to add a VPN configuration when you first save a tunnel, and tap Continue.
3. You are now at "Bring your WireGuard tunnels" (step A3).

Look for: the heading appears once (the title in the bar is compact, not a second large heading); the text says "No accounts. No provided servers. No analytics." and iOS has not yet asked to add a VPN (it only asks when a tunnel is first saved). After the first run finishes, open the Settings group at the bottom of the tunnel list > About and check that "Version … (build)" matches the version and build number printed by `just device build`, and that "Tunnel engine (wireguard-go)" shows a revision.

#### A3. Migration from the official WireGuard app (guided)

**Needs:** official-wireguard-app

This is part of the first run, so do it now, on a fresh install. If you are not testing it, tap Skip, answer "not available" and continue; you can run it again after deleting the app (E3) and reinstalling.

1. In the official WireGuard app: Settings > Export Tunnels to Zip, save the zip in Files.
2. In WGEX at "Bring your WireGuard tunnels" tap Choose Files and pick that zip. On "Review Tunnels" ("Review Tunnel" if the zip holds one) tap the add button. iOS asks to add a VPN: approve with Face ID, Touch ID or your passcode. WGEX explained this one page earlier, so it does not show "iOS will ask to add a VPN" here.
3. Look for "N tunnels added." with the names under it. Answer "Did any of these tunnels come from the WireGuard app on this device?" with "Yes, from the WireGuard app" and tap Continue.
4. At "Turn off WireGuard": in the WireGuard app turn off each tunnel and its On-Demand, then switch on "I turned off every tunnel in the WireGuard app" and "I turned off On-Demand for each tunnel". If a hint says a VPN may be on, wait and tap Check Again. Continue.
5. At "Block traffic if the tunnel drops" leave "Kill switch" off for now (steps C9 and C12 cover it), or switch it on and read the local-network warning. Continue through the remaining first-run steps to "Finish setup".
6. Activate an imported tunnel. Look for the alert "WGEX is connected" and its three numbered steps back to WireGuard; tap OK.
7. Then follow the steps back: turn off the WGEX tunnel, open the WireGuard app and turn its tunnel on. The WGEX tunnel must show Inactive and WireGuard must be the active VPN.

Look for: tunnels are only added, nothing connects before you ask, WGEX never claims to see or control the other VPN, "Finish Later" leaves a "Setup is not finished" notice with "Finish setting up", and delete the exported zip from Files when done (it holds keys).

#### A4. Migration with WireGuard still connected

**Needs:** official-wireguard-app

1. Delete WGEX (E3) and reinstall it, or use a device that has not run the migration. In the official WireGuard app turn on one tunnel and leave it connected.
2. In WGEX start the guided migration and import the exported zip (A3 step 2). Approve the iOS prompt.
3. At the moment WGEX saves ("N tunnels added."), watch the official WireGuard app and Settings > VPN. Do this before you reach "Turn off WireGuard".

Look for: record whether the official WireGuard VPN drops (disconnects, or Settings > VPN selects another configuration) when WGEX saves its tunnels, and which configuration Settings > VPN shows as selected afterwards. Saving a tunnel must not turn off or replace the other VPN, and must not turn a WGEX tunnel on.

#### A5. Self-test after relaunch

**Needs:** official-wireguard-app, wireguard-server

1. With a migrated tunnel whose first-connect test has not passed, connect it in WGEX. While "Testing the connection" shows, swipe WGEX away and reopen it within 10 seconds.
2. Separately, on a fresh migration, turn the migrated tunnel on from Settings > VPN first (do not open WGEX), wait half a minute, then open WGEX.
3. Let the test finish in each case.

Look for: the test passes on a working tunnel in both cases and no "no handshake" failure appears; the working tunnel is never disconnected by the test. If a test fails, record whether the tunnel really had no handshake (Latest handshake on the tunnel page) and whether WGEX switched it off.

### Part B. Getting tunnels in

#### B1. Import by file

**Needs:** none

1. Put the scratch `.conf` in Files (AirDrop from the Mac, or iCloud Drive).
2. In WGEX tap "Add Tunnel…" at the end of the list. If the list holds no tunnel yet, read "iOS will ask to add a VPN" and tap Continue. Then tap "Import from File…" and pick the file.
3. On "Review Tunnel" read what will take effect and tap Add. For the first tunnel iOS then asks to add a VPN: approve it.

Look for: the notice comes before iOS asks, the sheet closes and the tunnel appears in the list. (From eight tunnels on, a + in the bar of the list opens the same sheet.)

#### B2. Import a ZIP

**Needs:** none

1. Put the two-config `.zip` in Files.
2. Tap "Add Tunnel…" > "Import from File…" and pick the zip.
3. On "Review Tunnels" check both tunnels are listed and ticked; untick one and add.

Look for: only the ticked tunnel is added; an entry that cannot be imported is listed as left out with its reason, and nothing is half-added.

#### B3. Import with "Open in"

**Needs:** none

1. In Files, long-press the `.conf` (then the `.zip`) > Share, or tap the share button, and choose WGEX. Or open an AirDropped file and choose WGEX.
2. WGEX opens on the review.

Look for: WGEX is offered for `.conf` and `.zip`, the review shows the right tunnel names, and a name clash is shown in the review rather than silently replacing a tunnel.

#### B4. Import by QR code

**Needs:** second-device

1. Show the scratch `.conf` text as a QR code on a second screen (any QR generator on your own Mac; keep it local and off the web).
2. In WGEX tap "Add Tunnel…" > "Scan QR Code…". On the first use iOS asks for camera access; allow it.
3. Fit the code inside the frame ("Fit the QR code inside the frame.").
4. Repeat once with camera access refused (Settings > WGEX > Camera off): look for "Camera access is off" with "Open Settings" and "Choose Another Source".
5. On an iPad open the scanner again with another app beside WGEX, then with the Camera app open there: either the scan works, or the page says "The camera is paused" and goes on by itself when WGEX has the screen again.

Look for: the review opens with the scanned tunnel; an unreadable code says "That code could not be read".

#### B5. Paste Configuration

**Needs:** none

1. Copy the scratch `.conf` text on the Mac (Universal Clipboard) or in Notes.
2. Tap "Add Tunnel…" > "Paste Configuration…", paste, tap Done on the keyboard bar, then "Review Configuration".

Look for: the review opens; a configuration without an IPv6 address shows one warning line, "IPv6 is blocked while this tunnel is on, because it carries IPv4 only. You can choose another IPv6 policy."

#### B6. Create a tunnel from scratch

**Needs:** wireguard-server

1. Tap "Add Tunnel…" > "Create Empty Tunnel". Enter a name.
2. Tap Generate under the interface key; the new key appears as a public key only.
3. Add a peer with the server's public key, endpoint, allowed addresses and Keepalive 25, then Save.
4. Open the tunnel and, under Advanced, read "This iPhone's public key" (or "This iPad's public key"). Add that as a throwaway peer on the lab Linux peer.

Look for: the private key is never displayed in clear; the tunnel saves and the page shows its Traffic, Addresses, Server, Protection and Advanced groups.

#### B7. Export all tunnels and import the archive

**Needs:** none

1. Settings > General > "Export all tunnels with keys…". Read the warning and tap "Prepare Archive with Keys".
2. In the share sheet choose Save to Files.
3. Delete one imported tunnel (see E2), then import the saved zip (B2).

Look for: "The archive is ready…", the zip appears in Files, and the deleted tunnel returns. Delete the zip afterwards: it holds throwaway keys, but treat it as secret anyway.

#### B8. Export one tunnel

**Needs:** none

1. Open the tunnel's page and find the export section (Share, Save as a file with keys, Show as a QR code with keys). Read the lines under it: if the tunnel was imported from a file, a note says when the saved file cannot repeat the original exactly ("Comments and unsupported lines from the original file are not included.") or keeps lines WGEX does not use.
2. Tap "Save as .conf file with keys" (the wording on screen may differ slightly), read the warning that the file holds private keys and confirm. Save to Files; the suggested name is the tunnel's name with `.conf`.
3. Delete the tunnel in the app (E2 describes it) and import the saved file (B1).

Look for: the notes appear before you confirm, the file saves, and it re-imports with the same addresses, peers and settings (the name comes from the file name). Delete the saved file afterwards: it holds throwaway keys, but treat it as secret anyway. Settings > General > "Export all tunnels with keys…" shows the same notes for the tunnels together.

#### B9. Show a tunnel as a QR code

**Needs:** second-device

1. Open the tunnel's page and tap "Show as a QR code with keys". Read the warning and confirm.
2. The code shows on its own sheet and the screen stays awake. On the second device open WGEX and scan it as in B4 ("Add Tunnel…" > "Scan QR Code…").
3. Back on the first device, tap Done. Show the code again and send WGEX to the Home Screen or lock the device.

Look for: the code appears only after the confirmation, the second device opens the review with the same tunnel, and the code is gone when the app leaves the foreground or you tap Done.

#### B10. Import while connected

**Needs:** wireguard-server

1. With tunnel A Active and on-demand set to Wi-Fi (C5), add a second `.conf` with plain Add (not Add and Activate), as in B1.
2. Then edit another idle tunnel's DNS and save.
3. Look at Settings > VPN after each of the two changes.
4. Toggle Wi-Fi off and on in Control Center.

Look for: tunnel A stays Active through both changes and does not reconnect; record which configuration Settings > VPN shows as selected after each change (it should stay A's); and record whether A's Connect On Demand still fires after toggling Wi-Fi.

#### B11. AllowedIPs with host bits

**Needs:** wireguard-server

1. Make a `.conf` whose peer has `AllowedIPs = <the server's own tunnel address>/24` (host bits set, for example the server's address with a /24), and import it (B1).
2. Connect and wait for Active.
3. Reach a second address in that subnet, and the server's tunnel address, from Safari or a ping app.

Look for: the tunnel connects with a handshake and reaches the subnet. Record whether the review showed the entry as written or normalised, and whether the page's routes list the network.

#### B12. Several files, a drop and deleting the picked files

**Needs:** none

1. Put two scratch `.conf` files (different names) in Files, outside WGEX. Tap + > "Import from File…", select both files in the picker and open them.
2. On "Review Tunnels" check both tunnels are listed and ticked, and tap the add button.
3. Look at the screen after the last tunnel is added: "Tunnels added", the two file names, and "Delete File" or "Delete Selected" and "Keep File" or "Keep Files". Tap Keep once (the files must still be in Files), repeat the import, and this time tap Delete.
4. Repeat with a file in a place WGEX cannot change (a read-only folder, or a file shared with you by another app that keeps it) and tap Delete.
5. On an iPad, drag a `.conf` from Files onto the tunnel list, then, on a fresh install, onto the "Bring your WireGuard tunnels" step. On an iPhone answer "not available" for this item.

Look for: nothing is deleted before Delete is tapped; Delete moves the files to Recently Deleted where the folder has one and removes them otherwise, and they are gone from Files; where WGEX has no permission to remove a file it says so and tells you to delete it in Files, and the file stays; a file dropped on the list or on the step opens the same review as a picked file. A file that is not offered (an archive holding other files) is named with the reason. A dropped file that the system handed over as a copy is not offered for deletion either: it is named, and the original stays in Files.

### Part C. Running a tunnel

#### C1. Start, traffic and handshake

**Needs:** wireguard-server

1. Open the working tunnel's page and turn on the switch at the top. If another tunnel is active the app asks to switch. The switch at the end of its row in the list does the same.
2. Wait for the status word to read Active.
3. Open a page in Safari that you reach only through the tunnel (or note your public address changes with a full-tunnel config).
4. Read the page: Traffic > "Latest handshake", "Data received", "Data sent".

Look for: Active within a few seconds, a handshake age that counts up and resets to a few seconds after traffic, totals that rise, and "No handshake yet" only before traffic. The VPN indicator shows in the status bar.

#### C2. Stop from the app

**Needs:** wireguard-server

1. Turn the switch off.
2. Look at Settings > VPN (or Settings > General > VPN & Device Management > VPN).

Look for: Inactive, the VPN indicator gone, Safari works normally and Settings agrees that the VPN is not connected.

#### C3. Start and stop from the Settings app

**Needs:** wireguard-server

1. In Settings > VPN (or General > VPN & Device Management > VPN) switch the WGEX configuration on.
2. Return to WGEX within a few seconds. Then switch it off in Settings and return again.

Look for: WGEX follows both changes without being force-quit or relaunched; it never shows Active while Settings shows Not Connected.

#### C4. Edit while active

**Needs:** wireguard-server

1. With the tunnel Active, tap Edit on the tunnel page.
2. Change Keepalive from 25 to 30 and tap Save.
3. Repeat with a change that affects routing (for example a DNS server).

Look for: "Applying changes to the running tunnel", then Active again with a fresh handshake; a failed edit says "The edit to … was not saved" and keeps the old settings; the tunnel is never left in a half state.

#### C5. On-demand on Wi-Fi

**Needs:** wireguard-server

1. On the tunnel page tap Edit, under "On-demand activation" switch on Wi-Fi, leave "Any SSID", Save. (The page row "Connect on demand" now reads "Wi-Fi only".)
2. Test "Only these SSIDs": tap "Add current network" while on Wi-Fi (the tunnel's VPN configuration must be saved first), Save.
3. Turn the tunnel off, switch Wi-Fi off and on in Control Center.
4. Test "Except these SSIDs" with the current network listed.

Look for: the tunnel activates by itself on a listed network, stays off on an excluded one, and "Add current network" reports "That network is already listed." the second time.

#### C6. On-demand on cellular

**Needs:** wireguard-server, cellular-sim

1. Edit the tunnel, switch on Cellular (leave Wi-Fi off), Save ("Cellular only").
2. Turn Wi-Fi off in Control Center so the device uses cellular.

Look for: the tunnel activates over cellular; with "Wi-Fi or cellular" it activates on either. Turn both off afterwards ("Off").

#### C7. Sleep and wake

**Needs:** wireguard-server

1. With the tunnel Active, lock the device and wait three minutes. Then lock it for at least 15 minutes.
2. Wake and unlock, open WGEX.

Look for: Active with a recent handshake within a minute, traffic flows, and no stuck "Connecting…".

#### C8. Network loss

**Needs:** wireguard-server

1. With the tunnel Active, turn on Airplane Mode for 30 seconds, then off.
2. Repeat by leaving the Wi-Fi network (turn Wi-Fi off) and rejoining it.

Look for: the status word leaves Active honestly while the network is gone and returns to Active with a new handshake after; it never claims Active with no network.

#### C9. Kill switch

**Needs:** wireguard-server, second-device

1. Import the full-tunnel config. Settings group > Protection > switch on "Kill switch"; read the warning ("What changes", "What can go wrong", "How to recover") and confirm, then Save.
2. With the tunnel already Active, the page must not show the switch as simply on: it says "On after the tunnel restarts" and offers "Restart now". Tap "Restart now". (Step C12 does the same without "Restart now"; this step is the one that uses it.)
3. With the tunnel Active, load a page in Safari.
4. With "Kill switch" on, try to reach the second device on your local network, and look at the "Allow local network" switch.
5. Make the server unreachable (stop wg0 on the lab peer) and try Safari again, then restore it.
6. Turn the tunnel off in WGEX and try Safari.

Look for: traffic goes through the tunnel; with "Kill switch" on, the second device on the local network is unreachable and the "Allow local network" switch is off and disabled (it cannot be turned on while the kill switch is on); while the server is unreachable Safari fails rather than loading outside the tunnel; after the tunnel is turned off ordinary connectivity returns.

#### C10. Extension termination and restart

**Needs:** wireguard-server

1. With the tunnel Active, find the extension process on the Mac: `xcrun devicectl device info processes --device <device>` and note the PID of WGEXTunnel.
2. Kill it: `xcrun devicectl device process signal --device <device> --signal SIGKILL --pid <PID>`.
3. Watch WGEX and Settings > VPN. Do this once with on-demand off and once with on-demand on.

Look for: with on-demand on, iOS restarts the tunnel and WGEX returns to Active; with it off, WGEX shows the tunnel is no longer protecting (never Active). With "Kill switch" on, traffic is blocked, not leaked. Record what you saw in the note.

#### C11. Device restart

**Needs:** wireguard-server

1. With the tunnel Active, restart the device and unlock it.
2. Open WGEX before and after the first unlock if you can.

Look for: with on-demand off the tunnel is Inactive and connectivity is normal; with on-demand on it comes back by itself; WGEX never shows a stale Active.

#### C12. Kill switch without Restart now

**Needs:** wireguard-server, second-device

1. Import the full-tunnel config, connect it and wait for Active. Do not tap "Restart now" at any point in this step. Turn on "Kill switch" in Protection, confirm and Save. The page must say "On after the tunnel restarts".
2. Force-quit WGEX from the app switcher. In Settings > VPN turn the WGEX configuration off, then on again.
3. Without opening WGEX, try to reach the second device on your local network, and load a page in Safari. Then open WGEX and read the Protection page and the tunnel page.
4. Repeat from a fresh connection: turn the kill switch off, Save and restart; connect, turn the kill switch on while connected, Save, then turn the tunnel off and on from Control Center instead of Settings.
5. Repeat the first part through the migration's kill switch (A3 step 5) or the first-tunnel offer: leave the kill switch on, let it apply after the first connection and watch the status line "Turning on the kill switch…".

Look for: after the restart from Settings or Control Center the second device is unreachable (the system flag is in force), Safari loads through the tunnel, and WGEX shows the kill switch on without the "after the tunnel restarts" note. In the migration or offer case WGEX restarts the tunnel itself, shows "Turning on the kill switch…" and then Active, and nothing needs tapping. If the restart fails WGEX says so at once, without waiting: when the tunnel is off it says the tunnel is off and the kill switch will be on the next time it connects.

#### C13. First seconds after connect

**Needs:** wireguard-server

1. Turn the tunnel on and watch the status word and Settings > VPN for 30 seconds, as in C1.
2. Repeat with PersistentKeepalive removed from the tunnel (edit, save, restart).

Look for: the status goes Connecting then Active and stays there; record any flip from Active to Reasserting or "Reconnecting" in the first 30 seconds, and the time to the first handshake, with and without keepalive.

#### C14. iPad one window

**Needs:** wireguard-server

1. On an iPad (answer "not available" on an iPhone), try to open a second WGEX window: Stage Manager, Split View or the app switcher's "Show All Windows".
2. With the tunnel Active, turn it off and on from Control Center and watch WGEX.
3. Start the first-connect test of a migrated tunnel (A5) and look for how many progress rows show.

Look for: WGEX offers no second window; the one window follows Control Center and Settings both ways; at most one self-test progress row appears.

#### C15. Profile without DNS

**Needs:** wireguard-server, cellular-sim

1. Import a `.conf` with no `DNS =` line (B1). Connect it on home Wi-Fi with the kill switch off, and open a page by name in Safari.
2. Repeat on cellular (Wi-Fi off).
3. Turn the kill switch on (restart the tunnel) and repeat both.

Look for: record in each of the four cases whether Safari resolves names. With the kill switch on, home Wi-Fi often hands out a LAN resolver; record whether names stop resolving, because queries to a LAN resolver are forced into the tunnel where the server cannot reach it.

#### C16. Provider failure with the kill switch on

**Needs:** wireguard-server

1. Turn the kill switch on, restart (C12) and turn on-demand off. With the tunnel Active, edit the endpoint to a host name that does not resolve and save, so the in-place reload fails.
2. Load a page in Safari and read the tunnel page.

Look for: record whether traffic is blocked or flows, what WGEX shows (never Active) and whether a reason for the failure is given. Restore the endpoint afterwards.

#### C17. App update over a running tunnel

**Needs:** wireguard-server, debug-launch

1. With the tunnel Active, run `just device install <device>` again from the Mac. Do this four times: kill switch off and on, each with on-demand off and on.
2. During each install keep a page loading in Safari; afterwards open WGEX.

Look for: record in each case whether the tunnel comes back by itself and how long it took, and whether traffic was blocked or leaked meanwhile (with the kill switch on it must be blocked, not leaked). WGEX never shows Active while Settings shows Not Connected.

#### C18. Host-name endpoint and IPv6-only network

**Needs:** wireguard-server

1. Use `Endpoint = name:port` with a host name for the lab peer and connect (C1).
2. If you can, join an IPv6-only NAT64 Wi-Fi (the Mac's Internet Sharing with NAT64 makes one) and connect there.
3. While Active, switch directly between two Wi-Fi networks.

Look for: the tunnel connects by host name; record whether it connects on the IPv6-only network and whether it recovers by itself after switching networks. Answer "not available" for the parts you cannot set up and say which.

#### C19. Local Network privacy

**Needs:** wireguard-server, second-device

1. With the lab peer on your local network, open Settings > Privacy & Security > Local Network and check that WGEX is listed.
2. Turn it off for WGEX, disconnect and reconnect the tunnel.
3. Run the first-connect test of a migrated tunnel (A5) if one is available, with the tunnel's DNS server on the local network.

Look for: record whether the handshake still works with the permission off, and whether the test's DNS probe to a tunnel DNS server prompts for access or fails. Turn the permission back on afterwards.

#### C20. Before first unlock with kill switch and on-demand

**Needs:** wireguard-server

1. Turn the kill switch on and on-demand on (any interface) for the tunnel and restart it. Restart the device and do not unlock it.
2. Wait 2 minutes on the lock screen. If you can, call the device and send it a push message.
3. Unlock and time how long until the tunnel is Active.

Look for: record whether traffic was blocked while locked, whether the call and the push arrived, and the seconds from unlock to Active.

#### C21. Always-on lockdown

**Needs:** wireguard-server

1. If the tunnel's editor offers Always-on lockdown on this device, turn it on and Save, then restart the tunnel. Otherwise answer "not available".
2. With the tunnel Active, switch the WGEX configuration off in Settings > VPN.
3. Look at Connect On Demand for it in Settings, load a page in Safari and open WGEX.

Look for: record whether iOS turns Connect On Demand off, whether traffic flows, and whether WGEX still claims lockdown or protection.

#### C22. Allow local network off without the kill switch

**Needs:** wireguard-server, second-device

1. Import the full-tunnel config. With the kill switch off, turn "Allow local network" off, Save and restart the tunnel.
2. Try to reach the second device on your local network. Then turn the switch on, Save, restart and try again.

Look for: record whether the second device becomes unreachable with the switch off. iOS may ignore the setting unless the kill switch is on; if it does, the page's wording must not promise a block.

#### C23. System default DNS on a full tunnel

**Needs:** wireguard-server

1. On a full tunnel (`AllowedIPs = 0.0.0.0/0, ::/0`) open Protection > DNS and choose System default, Save and restart the tunnel.
2. Open a DNS-leak test page you trust in Safari and read which resolver answers.
3. Repeat with the tunnel's own DNS.

Look for: record whether the tunnel's resolver or the network's resolver answers under System default, and that the page's warning ("System DNS …") says so.

#### C24. Extension memory

**Needs:** wireguard-server, debug-launch

1. In Xcode choose Debug > Attach to Process by PID or Name and attach to WGEXTunnel while the tunnel is Active.
2. Watch the memory gauge during the C1 traffic and during a large download.
3. Repeat with a configuration that has a few thousand AllowedIPs entries.

Look for: record the peak memory in each case against the extension's limit of roughly 50 MB, and whether the tunnel ever stops by itself.

#### C25. Kill switch on an on-demand tunnel, with Restart now

**Needs:** wireguard-server, second-device

1. Import the full-tunnel config, give it a Connect On Demand rule (Wi-Fi only) and save. Connect from the app and wait for Active; in Settings > VPN the configuration shows Connect On Demand on.
2. In Protection turn on "Kill switch", confirm and Save. The tunnel page and the Protection page must say "On after the tunnel restarts" for the kill switch and "Not allowed after the tunnel restarts" for the local network, and offer "Restart now".
3. Tap "Restart now" and wait for Active. Try to reach the second device on your local network and load a page in Safari.
4. Turn the tunnel off in WGEX, then connect it from Settings > VPN without opening WGEX, and try the second device again.

Look for: after "Restart now" the second device is unreachable and WGEX shows the kill switch on with no "after the tunnel restarts" note; Settings > VPN still shows Connect On Demand on; the same holds after the start from Settings. Record anything that shows the kill switch on while the second device is still reachable.

#### C26. Kill switch on a tunnel first started from Settings

**Needs:** wireguard-server, second-device

1. Import the full-tunnel config and do not connect it from WGEX. In Settings > VPN select the WGEX configuration and turn it on; wait for Active.
2. Open WGEX. In Protection turn on "Kill switch", confirm and Save, then tap "Restart now" and wait for Active.
3. Try the second device and Safari. Turn the tunnel off in Settings > VPN and on again without opening WGEX, and try again.

Look for: the same as C25: after the restart and after the start from Settings the local network is unreachable and WGEX shows the kill switch on without the pending note. Record whether Settings > VPN ever showed the configuration turned off or another VPN selected during this step.

#### C27. Kill switch saved while Connecting

**Needs:** wireguard-server, second-device

1. With the tunnel off, tap the switch in WGEX and, while the status still says Connecting (put the lab peer behind a delay or stop wg0 so the connection takes several seconds), open Protection, turn on "Kill switch", confirm and Save.
2. Let the tunnel finish connecting and read the tunnel page and the Protection page. Try the second device.
3. Tap "Restart now" if offered, wait for Active and try the second device again.

Look for: the pages say "On after the tunnel restarts" for as long as that connection runs, even after it reaches Active, and the second device is reachable until the restart; after "Restart now" it is unreachable and the note is gone. Record whether the second device was reachable or not right after the first connection.

#### C28. Refused VPN permission when saving protection

**Needs:** none

1. With one tunnel saved, open Settings > VPN, choose Delete VPN for the WGEX configuration, and return to WGEX.
2. Save a change in Protection (for example turn "Allow local network" off). If iOS asks to add the VPN configuration, tap Don't Allow. Read the message WGEX shows and note it exactly.
3. If you can see the device log (Xcode > Window > Devices and Simulators > Open Console), note the exact error domain and code logged for the refused save. Save again and allow the prompt.

Look for: WGEX says the change was not saved and the permission was refused; iOS asked once; the second save works. Record the exact error domain and code, and whether the same code appears for any failure other than the refusal (a locked device, a full disk); if it does, the message "permission refused" is wrong for that case.

#### C29. Sockets at the first connect

**Needs:** wireguard-server

1. With the tunnel off, connect from WGEX on Wi-Fi. Open the log and read the lines from the first seconds ("Tunnel active", "Path changed", handshake lines).
2. Repeat on cellular, and once more with Wi-Fi on and cellular off.

Look for: the first handshake completes within a few seconds of Connecting, with no retry about five seconds later (a handshake response lost while the sockets were rebound). Record the time to the first handshake on each network.

#### C30. Pause for Sign-In

**Needs:** wireguard-server

Use a network with a sign-in page (hotel, airport or café Wi-Fi) if you can; otherwise only the first part is meaningful, and the rest is answered with what you saw.

1. Import the full-tunnel config, turn "Kill switch" on in Protection, Save, connect and wait for Active. On the tunnel's page find "Pause for Sign-In" (it is not there while the kill switch is off or the tunnel is off). Tap it and read the warning: "Your traffic is not protected until the window ends. Use it only to sign in." and that the kill switch stays off until WGEX is opened again. Confirm. The first time, iOS asks to allow notifications: allow them (and in a second run, refuse them and check that nothing else changes).
2. Look at the page: the tunnel restarts, a countdown from 2:00 and "End Now" show. Open Safari on the sign-in network and complete the sign-in. Load an ordinary page.
3. Return to WGEX and tap "End Now" before the two minutes pass. Look at Protection: "Kill switch" is still on (it never changed). Load a page, then try the second device on your local network.
4. Start the pause again and leave WGEX open and untouched for two minutes.
5. Start the pause again, switch to Safari and leave WGEX in the background for longer than two minutes. While it is there, turn the WGEX tunnel off and on from Settings > VPN. Then open WGEX.
6. Start the pause again, force-quit WGEX from the app switcher, wait more than two minutes, then open WGEX.

Look for: while the window is open the sign-in page loads and traffic is not protected, and WGEX says so; End Now and the two-minute end both restart the tunnel with the kill switch in force again (the second device is unreachable again) with the saved switch unchanged throughout; in 5 and 6 a notification "The sign-in time is over, but the kill switch is still off. Open WGEX to turn it back on." arrives when the two minutes are up (not after End Now, and not when you refused notifications), WGEX cannot end the window while suspended or closed, and ends it as soon as it opens (record whether the tunnel started from Settings in between had the kill switch); no step leaves the countdown showing after the window ended.

### Part D. Interrupted saves and a locked store

These steps prove that an app killed in the middle of saving or deleting a tunnel comes back consistent, and that a locked device never looks like a fresh install. Use throwaway tunnels from the scratch folder. Save points, in the order a save passes them: `intentWritten` (the intention is journalled), `keysStored` (new Keychain items exist), `documentSaved` (the tunnel document is on disk), `installed` (iOS has the VPN configuration), `committed` (the journal entry is closed), `retired` (replaced Keychain items are deleted). A deletion passes `deletionIntentWritten`, then `retired`. The launch argument makes the app end itself abruptly (no clean-up) right after the named point.

For one launch with a point named: quit the app from the app switcher, run `xcrun devicectl device process launch --device <device> <bundle identifier> -WGEXTerminateAfter <save point>`, do the action in the step, wait for the app to disappear, then reopen it normally **twice** (open, look, quit, open, look). The first reopen resolves the interrupted work; the second proves that resolving it left nothing pending. A launch without the argument is normal.

#### D1. Terminate after each save point of a new tunnel, reopen twice

**Needs:** debug-launch

1. For each of `intentWritten`, `keysStored`, `documentSaved`, `installed` and `committed`: launch with that point, add the scratch `.conf` (B1) and approve the iOS prompt if it comes.
2. After the app ends, reopen it twice as described above. Then, before the next point, delete the tunnel if it is listed (E2) so each point starts from the same state.
3. After each reopen compare three things: the tunnel list, Settings > VPN (or General > VPN & Device Management > VPN), and the tunnel's page (open its Edit page: the keys are present, the private key is not shown).

Look for: after the second reopen the tunnel is either fully there (listed, one VPN configuration, keys present) or fully absent (not listed, no WGEX VPN configuration). Never a listed tunnel with no configuration, a configuration with no listed tunnel, or two copies. An earlier tunnel stays untouched throughout. A message that earlier changes "could not be finished" is acceptable on the first reopen only if it is gone after the second; note what you saw. Do not skip a point silently: answer "not available" with the points you could not reach.

#### D2. Terminate after each save point of an edit, reopen twice

**Needs:** debug-launch

1. With a saved tunnel and a second one beside it, launch with `intentWritten`, then (separately) with each of `keysStored`, `documentSaved`, `installed`, `committed` and `retired`. In each launch edit the first tunnel and save: change Keepalive from 25 to 30 and replace its preshared key by generating a new one (a keys-changing edit passes every point).
2. Repeat once with `intentWritten`, `documentSaved` and `installed` for an edit of the on-demand options only (the tunnel page > Edit > On-demand activation > Save): no key is replaced, so `keysStored` and `retired` do not occur.
3. After each kill reopen twice and open the first tunnel's page.

Look for: the tunnel shows either all of the old values or all of the new ones, the same on both reopens; it is listed once; Settings > VPN has one configuration for it; the second tunnel is unchanged; after a reopen with a tunnel that was active, the status never claims Active unless Settings > VPN agrees.

#### D3. Terminate during a deletion, reopen twice

**Needs:** debug-launch

1. With two tunnels saved, launch with `deletionIntentWritten`, open the first tunnel's page, tap "Delete Tunnel…" and confirm. The app ends.
2. Reopen twice. Repeat with `retired` (the app ends after the tunnel's old Keychain items are retired).

Look for: the deleted tunnel is not listed after the second reopen and its VPN configuration is gone from iOS Settings; the other tunnel is listed and works; no message about unfinished changes remains after the second reopen.

#### D4. Duplicate edit

**Needs:** wireguard-server

1. Open the working tunnel's Edit page, change Keepalive to 30 and tap Save twice in quick succession (or Save, then at once reopen Edit and Save a second change before the first banner clears).
2. Repeat with a change made while the tunnel is Active (C4).

Look for: one tunnel with the last values that were saved, one VPN configuration in Settings > VPN, and a second save never starts on top of one that is still running (the page waits or says it is busy). Nothing half-saved appears after you quit and reopen.

#### D5. Cancel a save

**Needs:** none

1. On a fresh install with no WGEX configuration in Settings > VPN, import the scratch `.conf` (B1) and tap Continue at "iOS will ask to add a VPN".
2. At the iOS prompt to add a VPN configuration tap Don't Allow.
3. Quit and reopen WGEX twice.

Look for: the app says the tunnel was not saved; no tunnel is listed and Settings > VPN has no WGEX configuration; importing the same file again afterwards works and the tunnel is saved once. Note how many times iOS asked for the permission (it should be once for the one save), the exact message WGEX showed after you refused and, from the device console, the exact error domain and code; the message should say that the permission was refused, not only that the save failed.

#### D6. Failed install

**Needs:** none

1. With one tunnel saved, open Settings > VPN, tap the information button next to the WGEX configuration and choose Delete VPN, so the system no longer has the configuration. Return to WGEX.
2. Edit the tunnel (change Keepalive) and save. iOS may ask again to add the configuration: tap Don't Allow. If iOS does not ask and the save succeeds, or you cannot make an install fail on this device, answer "not available" and say which.
3. Read the message and reopen twice. Then save the same edit again and allow the prompt.

Look for: a failed save says so and the tunnel keeps its previous values; nothing is listed twice and no key is left half-replaced; the retry saves once and Settings > VPN shows one WGEX configuration again.

#### D7. Remove the active tunnel, terminate and reopen

**Needs:** wireguard-server, debug-launch

1. Turn a tunnel on and wait for Active. Launch with `retired`, open the tunnel's page, tap "Delete Tunnel…" and confirm. The app ends after the deletion's Keychain items are retired.
2. Reopen twice. Check Settings > VPN and load a page in Safari.
3. Repeat with `deletionIntentWritten`.
4. To check retirement after access returns, lock the device with a passcode right after a launch with `deletionIntentWritten`, wait a minute, then unlock and reopen.

Look for: the tunnel is deactivated and gone; no WGEX configuration (no orphaned manager) in iOS Settings; connectivity is normal; a second tunnel that was saved beforehand survives; no unfinished-changes message remains after the second reopen.

#### D8. Locked store at launch

**Needs:** none

1. With one or more tunnels saved, restart the device. Do not unlock it yet. Wake the screen: the lock screen shows. (Nothing opens WGEX on its own; an on-demand tunnel may start without the app.)
2. Unlock and open WGEX at once, and again after the device has been unlocked for a while.
3. If you can catch the app open while protected data is not yet readable (for example opened right after the restart), read what it shows.

Look for: on every open the saved tunnels are listed and the welcome pages are never shown to a person who has tunnels. If the app shows "Locked" (a lock symbol and "Your tunnels cannot be read while this device is locked…"), it leaves that state by itself after unlock without a relaunch. Nothing is saved or deleted while it shows. Most devices cannot be made to show the locked state by hand; if you did not see it, say so in the note and answer pass for the rest. The locked state is covered in unit tests; this step records the device.

### Part E. Logs and removal

#### E1. Log view and export

**Needs:** none

1. Settings group > Log. Use the Events and Raw tabs.
2. Tap "Save Log…" in the navigation bar and choose Save to Files (or AirDrop it to the Mac).
3. Open the saved file.

Look for: lines run oldest to newest ("Newest at the bottom."), "Events" shows plain sentences, the saved file matches the tab, and it contains no private key. Read it before you share it anywhere.

#### E2. Delete a tunnel

**Needs:** wireguard-server

1. With the tunnel Active, open its page, scroll to the end and tap "Delete Tunnel…".
2. Read "Delete <name>?" and "This cannot be undone. … will be deactivated first." and confirm with Delete.
3. Open Settings > VPN (or General > VPN & Device Management > VPN) and load a page in Safari.

Look for: the tunnel is deactivated, then gone from the list; its VPN configuration is gone from iOS Settings; connectivity is normal. Swipe-to-delete in the list does the same.

#### E3. Delete the app

**Needs:** none

1. With a tunnel saved, touch and hold the WGEX icon > Remove App > Delete App > Delete.
2. Look at Settings > VPN (or General > VPN & Device Management > VPN) and load a page in Safari.
3. Delete your scratch folder of `.conf`, `.zip` and QR images, the exported zip and the saved log in Files, and remove the throwaway client from the lab peer.

Look for: no WGEX VPN configuration remains in Settings, the VPN indicator is gone, ordinary connectivity works and no tunnel keeps running. To repeat the sitting, reinstall with `just device install`.

#### E4. Log flood

**Needs:** wireguard-server

1. With a full tunnel Active and Safari reloading a page, turn on Airplane Mode for 2 minutes, then off.
2. Export the log (E1).

Look for: count the "Failed to send" lines (a few, not thousands) and check that lines from before the outage are still in the file.

#### E5. Reinstall leaves nothing behind

**Needs:** none

1. With tunnels saved, delete the app (E3) and install it again with `just device install <device>`.
2. Open WGEX.

Look for: the welcome pages and an empty list (no tunnel from before), and no VPN configuration in Settings. iOS keeps Keychain items when an app is deleted; WGEX removes its own leftover items on the first launch after an install, and only when it finds no tunnel of its own.

#### E6. Tunnels restored to another device

**Needs:** second-device

1. Restore a backup of the device that holds WGEX tunnels onto a second device (or restore this one to a new device). Answer "not available" if you cannot.
2. Open WGEX on the restored device and look at the tunnel list and each tunnel's page.

Look for: a tunnel whose key was not carried over is listed as "Key missing. Import the file again." and cannot be switched on; it never connects, and importing its file again repairs it.
