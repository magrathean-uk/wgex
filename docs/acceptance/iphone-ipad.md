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

Every command takes `--dry-run` and prints the exact commands without running them. `just device check` needs your Apple Developer team in the git-ignored local xcconfig (copy `Config/Local.xcconfig.example` to the same name without `.example` and set `WGEX_TEAM`). `just device build` refuses a dirty tree unless you pass `--allow-dirty`; a record made from a dirty tree says so.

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

1. On the first screen read "Welcome to WGEX" and tap Continue.
2. On the next screen read the explanation that WGEX uses the iOS VPN configuration; "Read the warning" opens the warning sheet with "What changes", "What can go wrong" and "How to recover". Close it and tap Continue.
3. You are now at "Bring your WireGuard tunnels" (step A3).

Look for: the text says "No accounts. No provided servers. No analytics." and iOS has not yet asked to add a VPN (it only asks when a tunnel is first saved). After the first run finishes, open the Settings group at the bottom of the tunnel list > About and check that "Version … (build)" matches the version and build number printed by `just device build`, and that "WireGuard backend" shows a revision.

#### A3. Migration from the official WireGuard app (guided)

**Needs:** official-wireguard-app

This is part of the first run, so do it now, on a fresh install. If you are not testing it, tap Skip, answer "not available" and continue; you can run it again after deleting the app (E3) and reinstalling.

1. In the official WireGuard app: Settings > Export Tunnels to Zip, save the zip in Files.
2. In WGEX at "Bring your WireGuard tunnels" tap Choose Files and pick that zip. iOS asks to add a VPN: read "iOS will ask to add a VPN", tap Continue and approve with Face ID, Touch ID or your passcode.
3. Look for "N tunnels added." and the names under "Added to WGEX". Tap Continue.
4. At "Turn off WireGuard": in the WireGuard app turn off each tunnel and its On-Demand, then switch on "I turned off every tunnel in the WireGuard app" and "I turned off On-Demand for each tunnel". If a hint says a VPN may be on, wait and tap Check Again. Continue.
5. At "Block traffic if the tunnel drops" leave "Kill switch" off for now (step C9 covers it), or switch it on and read the local-network warning. Continue through the remaining first-run steps to "Finish setup".
6. Activate an imported tunnel. Look for the alert "WGEX is connected" and its three numbered steps back to WireGuard; tap OK.
7. Then follow the steps back: turn off the WGEX tunnel, open the WireGuard app and turn its tunnel on. The WGEX tunnel must show Inactive and WireGuard must be the active VPN.

Look for: tunnels are only added, nothing connects before you ask, WGEX never claims to see or control the other VPN, "Finish Later" leaves a "Setup is not finished" notice with "Finish setting up", and delete the exported zip from Files when done (it holds keys).

### Part B. Getting tunnels in

#### B1. Import by file

**Needs:** none

1. Put the scratch `.conf` in Files (AirDrop from the Mac, or iCloud Drive).
2. In WGEX tap + ("Add Tunnel…"), then "Import from File…", and pick the file.
3. On "Review Tunnels" leave the tunnel ticked and tap the add button.

Look for: "… was saved." and, if this is the first tunnel saved, the "iOS will ask to add a VPN" notice before iOS asks (Continue, then approve). The tunnel appears in the list.

#### B2. Import a ZIP

**Needs:** none

1. Put the two-config `.zip` in Files.
2. Tap + > "Import from File…" and pick the zip.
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
2. In WGEX tap + > "Scan QR Code…". On the first use iOS asks for camera access; allow it.
3. Fit the code inside the frame ("Fit the QR code inside the frame.").
4. Repeat once with camera access refused (Settings > WGEX > Camera off): look for "Camera access is off" with "Open Settings" and "Choose Another Source".

Look for: the review opens with the scanned tunnel; an unreadable code says "That code could not be read".

#### B5. Paste Configuration

**Needs:** none

1. Copy the scratch `.conf` text on the Mac (Universal Clipboard) or in Notes.
2. Tap + > "Paste Configuration…", paste, tap Done on the keyboard bar, then "Review Configuration".

Look for: the review opens; a configuration without an IPv6 address shows "IPv6 traffic outside this IPv4 tunnel will be blocked by policy."

#### B6. Create a tunnel from scratch

**Needs:** wireguard-server

1. Tap + > "Create Empty Tunnel". Enter a name.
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
2. Tap "Save as .conf file with keys" (the wording on screen may differ slightly), read the warning that the file holds private keys and confirm. Save to Files; the suggested name is `WireGuard.conf`.
3. Delete the tunnel in the app (E2 describes it) and import the saved file (B1).

Look for: the notes appear before you confirm, the file saves, and it re-imports with the same addresses, peers and settings (the name comes from the file name). Delete the saved file afterwards: it holds throwaway keys, but treat it as secret anyway. Settings > General > "Export all tunnels with keys…" shows the same notes for the tunnels together.

#### B9. Show a tunnel as a QR code

**Needs:** second-device

1. Open the tunnel's page and tap "Show as a QR code with keys". Read the warning and confirm.
2. The code shows on its own sheet and the screen stays awake. On the second device open WGEX and scan it as in B4 (+ > "Scan QR Code…").
3. Back on the first device, tap Done. Show the code again and send WGEX to the Home Screen or lock the device.

Look for: the code appears only after the confirmation, the second device opens the review with the same tunnel, and the code is gone when the app leaves the foreground or you tap Done.

### Part C. Running a tunnel

#### C1. Start, traffic and handshake

**Needs:** wireguard-server

1. Open the working tunnel's page and turn on the switch at the top. If another tunnel is active the app asks to switch.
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

#### C9. Force all traffic (kill switch)

**Needs:** wireguard-server, second-device

1. Import the full-tunnel config. Settings group > Protection > switch on "Force all traffic"; read the warning ("What changes", "What can go wrong", "How to recover") and confirm.
2. Tap "Restart now" if the page says "Saved. The change to … applies after it restarts."
3. With the tunnel Active, load a page in Safari.
4. Switch "Allow local network" on and reach the second device on your local network; then switch it off and try again.
5. Make the server unreachable (stop wg0 on the lab peer) and try Safari again, then restore it.
6. Turn the tunnel off in WGEX and try Safari.

Look for: traffic goes through the tunnel; with "Allow local network" off the second device is unreachable, with it on it is reachable; while the server is unreachable Safari fails rather than loading outside the tunnel; after the tunnel is turned off ordinary connectivity returns.

#### C10. Extension termination and restart

**Needs:** wireguard-server

1. With the tunnel Active, find the extension process on the Mac: `xcrun devicectl device info processes --device <device>` and note the PID of WGEXTunnel.
2. Kill it: `xcrun devicectl device process signal --device <device> --signal SIGKILL --pid <PID>`.
3. Watch WGEX and Settings > VPN. Do this once with on-demand off and once with on-demand on.

Look for: with on-demand on, iOS restarts the tunnel and WGEX returns to Active; with it off, WGEX shows the tunnel is no longer protecting (never Active). With "Force all traffic" on, traffic is blocked, not leaked. Record what you saw in the note.

#### C11. Device restart

**Needs:** wireguard-server

1. With the tunnel Active, restart the device and unlock it.
2. Open WGEX before and after the first unlock if you can.

Look for: with on-demand off the tunnel is Inactive and connectivity is normal; with on-demand on it comes back by itself; WGEX never shows a stale Active.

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

Look for: the app says the tunnel was not saved; no tunnel is listed and Settings > VPN has no WGEX configuration; importing the same file again afterwards works and the tunnel is saved once.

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
3. If you can catch the app open while protected data is not yet readable (for example opened from a notification or Live Activity right after the restart), read what it shows.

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
