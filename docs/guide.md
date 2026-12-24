# WGEX user guide

This guide covers WGEX on the Mac and on the iPhone and iPad. Every button, menu and label below is the text the app shows. A name in **bold** is something you can see on screen.

## What WGEX is, and is not

WGEX is a WireGuard client. It connects your device to a WireGuard server that you already have.

- **You bring the server and the configuration.** WGEX provides neither.
- **There are no accounts.** You do not sign up or sign in to anything.
- **There are no servers to rent.** WGEX is free and open source.
- **There is no telemetry.** WGEX sends no analytics and no crash reports. The tunnel is its main network use. The first connection of a tunnel you brought in through the setup guide is also [tested](#the-first-connection-self-test), which contacts `captive.apple.com`. A signed Mac release checks for updates (see [Updates on the Mac](#updates-on-the-mac)), and you can turn that off.
- **It reads standard WireGuard `.conf` files.** Settings that standard WireGuard does not have are reported, not guessed.
- **It is English only.**

WGEX is pre-alpha software. Some builds differ from this guide, for example a build without an updater.

## The Mac app

### Install

1. Open the download and drag **WGEX** onto the **Applications** link.
2. Open WGEX from the Applications folder.

Keep WGEX in the Applications folder, under the name WGEX. If it is somewhere else, the app says "Move WGEX to the Applications folder" in setup and on the **Background Service** page, and no tunnel can start.

If you build WGEX yourself, the [build guide](build.md) shows how. There is no prebuilt release yet.

### First launch

The first time you open WGEX, a setup window leads you through these steps:

1. **Welcome to WGEX.** It says WGEX connects this Mac to your own WireGuard server, with no accounts, no provided servers and no analytics. Choose **Continue**.
2. **Allow WGEX in the Background.** WGEX keeps your tunnel running after you close its window. macOS asks you to allow that once. The same step then secures the app, which asks for an administrator's password. See the next section.
3. **Bring your WireGuard tunnels.** You can import tunnels you already have. Choose **Skip** to leave this step.
4. If you skipped, **Add a Tunnel** appears instead. Choose a way to add one, or choose **Not Now** to leave with an empty window.

**Not Now** on the first two steps leaves the setup, and it does not open again by itself. The window then says at the top what the background service still needs. Before you activate a tunnel, choose **Set Up WGEX…** or open the **Background Service** page.

If you imported tunnels, the setup goes on with **Turn off WireGuard** and **Choose your protection**. On a Mac without the WireGuard app and its tunnels, **Turn off WireGuard** is left out. See [Moving from the official WireGuard app](#moving-from-the-official-wireguard-app).

You can run setup again later with **Set Up WGEX…**. It is in the WGEX menu while WGEX is the front app.

### Approve the background service in Login Items

The tunnel runs in a background service, not in the app window. macOS must allow it before it starts.

1. In the setup step, choose **Open System Settings…**. Later, on the **Background Service** page, the button is **Open Login Items Settings…**.
2. In System Settings, find **Login Items and Extensions**.
3. Turn on **WGEX**.
4. Go back to WGEX. The **Background service** row changes from **Needs approval** to **Starting…** and then **Running**.
5. Choose **Secure install** and enter an administrator's password. WGEX then belongs to the system, so that no other app can change it. No tunnel can connect before this. **Continue** stays disabled until it is done.

If macOS did not register the service, choose **Register Again**. You may be asked for an administrator's approval.

If you left setup before step 5, the window and the menu say "Secure install needed." **Open Background Service** leads to the page with the same button.

**Register Again** also restarts a service that is running. An active tunnel disconnects for a moment, so WGEX asks first.

### Where WGEX is

By default WGEX is a menu bar app. It has **no Dock icon**. Look for its icon at the right of the menu bar.

- Click the icon for the menu. Choose **Manage Tunnels…** to open the window.
- Opening WGEX again from the Applications folder also opens the window.
- To get a Dock icon, open the window, choose **General** in the sidebar and turn on **Show WGEX in the Dock**. It is off by default.

Closing the window does not stop the tunnel. **Quit WGEX** does not stop it either. The menu item reads **Quit WGEX (Tunnel Stays Up)** while a tunnel is active. Quit also works while a sheet such as setup is open; if you are editing a tunnel, WGEX asks before it drops your changes.

### The menu bar menu

The menu is plain text. It shows:

- A **Status** line, for example **Status: Active**.
- Your tunnels. The active one has a tick. Choose a tunnel without a tick to activate it. Choose the ticked one to deactivate it.
- Under the active tunnel, lines such as **Kill Switch**, **Endpoint**, **Handshake**, **Download** and **Upload**.
- **Manage Tunnels…**, **Import Tunnels from File…** and **About WGEX**.
- **Check for Updates…**, if your copy of WGEX can update itself.
- **Report a Problem…** and **Export Diagnostics…**.
- **Quit WGEX**.

The menu also offers **Sign In to This Network…** when traffic is blocked, and when a tunnel that is meant to be up is connecting, reconnecting or has failed, even with the kill switch off. While a sign-in window is open it offers **End Sign-In Now**. With Lockdown on it offers no sign-in window and says so. If the background service is not answering, or WGEX cannot use what it reports, the menu says why and offers **Open WGEX…**.

### The window

The sidebar has two groups. Under **Tunnels** are your tunnels and **Add Tunnel…**. Under **Settings** are **General**, **Protection**, **Background Service**, **Log** and **About**.

A tunnel's page starts with its status and an **Activate** or **Deactivate** button. Below that are groups: **Traffic** (only while it is up), **Addresses**, **Server**, **Protection** and **Advanced**. At the bottom are **Edit…**, **Export…** and **Delete Tunnel…**. You can select and copy any value. The private key is never shown on this page.

## The iPhone and iPad app

### Install

There is no public release yet. You install a build you made yourself; the [build guide](build.md) shows how.

### First launch

The first time you open WGEX, a full-screen setup leads you through these steps:

1. **Your connection. Your server.** It says that WGEX connects to your own WireGuard server, with no accounts, no provided servers and no analytics. Choose **Continue**.
2. **Allow a VPN connection.** It explains that iOS asks to add a VPN configuration when you save your first tunnel. Nothing is saved yet.
3. **Bring your WireGuard tunnels.** You can import tunnels you already have. A file that you share to WGEX from another app opens here too. Choose **Skip** if you have none, or want to add one later. That ends the setup: nothing is saved, and you can add a tunnel at any time. If you added one, WGEX asks whether any of them came from the WireGuard app on this device.
4. **Turn off WireGuard** appears only if you answered yes. See [Moving from the official WireGuard app](#moving-from-the-official-wireguard-app).
5. **Block traffic if the tunnel drops** offers the kill switch for the tunnels you added. The same section explains it.
6. **Connect now** has a switch for each tunnel you added. WGEX [tests the first connection](#the-first-connection-self-test) and shows the result there. Choose **Finish setup** when you are done, or without connecting.

When you save your first tunnel, iOS asks to add a VPN configuration for WGEX. Allow it with Face ID, Touch ID or your passcode. If you add that tunnel after setup, WGEX first shows **iOS will ask to add a VPN**. Choose **Continue**. Choose **Not Now** to stop; nothing is saved.

You can remove the configuration later under VPN in the iOS Settings app.

### Where things are

The first screen lists **Tunnels**, then **Settings** with **General**, **Protection**, **Log** and **About**, then **Add Tunnel…**. On an iPad the list stays beside the page.

The switch at the end of a tunnel's row turns it on or off; the rest of the row opens its page. If another tunnel is on, WGEX asks before it switches, because only one can be active. A problem with one tunnel shows on that tunnel's page, and the list names the tunnel.

On a tunnel's page, the switch at the top turns the tunnel on or off. Its label is the current status. The groups below match the Mac: **Traffic**, **Addresses**, **Server**, **Protection** and **Advanced**. **Edit** is at the top right. **Export** and **Delete Tunnel…** are at the bottom.

A saved tunnel that this version of WGEX cannot read, for example because a newer version saved it, is listed under the others with a note. WGEX cannot start or export it, and keeps it until you choose **Delete Tunnel…** there. The other tunnels work as usual, and you can add new ones.

Closing WGEX does not deactivate the tunnel.

## Adding a tunnel

You need a WireGuard configuration made for this device. Do not reuse the same private key on two devices at once. If you do, WGEX warns you, because it can interrupt both connections.

### On the Mac

Choose **Add Tunnel…** in the sidebar. The **Add a Tunnel** sheet offers:

- **Import from File…** for a `.conf` file, a ZIP of them, or a folder.
- **Paste from Clipboard** for configuration text you copied. If the clipboard holds something else, WGEX says "The clipboard does not hold a WireGuard configuration."
- **Create Empty Tunnel**, which you then fill in.

You can also drop a `.conf` file, a ZIP or a folder anywhere on the window. The menu item **Import Tunnels from File…** goes straight to the file picker.

A folder is read as the `.conf` and ZIP files directly inside it. WGEX does not look in subfolders and skips hidden files. It follows nothing: a link, a subfolder, a bundle or a device inside the folder is listed as not read and never opened, and so is a file that was swapped for one of those while WGEX was reading. Any other file is also listed as not read. The folder's files are read one after another with a progress bar, and **Cancel** stops the rest. A folder is refused whole, and the **Not read** list says which limit it went over: more than 16,384 items to look through (hidden ones count), more than 1,024 `.conf` and ZIP files, a `.conf` file larger than 256 KiB, a ZIP larger than a ZIP may be (a ZIP inside a folder has the ZIP limits), or more than a ZIP's total in all. A folder with nothing to read is named in the **Not read** list: "Nothing to import: it holds no .conf or .zip files directly inside it."

WGEX reads a configuration saved as UTF-8, or as UTF-16 with a byte-order mark, which is what a PowerShell redirect on Windows writes. It does the same inside a ZIP. Keys and values must be UTF-8 text. A comment (everything after a `#` on a line) may hold any bytes, such as an accented name saved in an old Windows code page: the file is still imported, and the review says so (see the warnings table). A file name inside a ZIP may be in an old code page too. It only gives the tunnel its name, which you can change.

### On iPhone and iPad

Choose **Add Tunnel…**. The **Add a Tunnel** screen offers:

- **Scan QR Code…**. Fit the QR code inside the frame. If the camera is off, WGEX says **Camera access is off**. Choose **Open Settings**, or add the tunnel another way. If another app is using the camera, or WGEX is beside another app on an iPad that gives the camera to one app at a time, WGEX says **The camera is paused** and goes on scanning when the camera is free.
- **Import from File…** for `.conf` or ZIP files. The picker takes several files at once. On an iPad you can also drag a file onto the tunnel list or onto the **Bring your WireGuard tunnels** step.
- **Paste Configuration…**, then **Review Configuration**.
- **Create Empty Tunnel**.

After the last tunnel from the files you picked or dropped is added, WGEX offers **Delete File** or **Keep File**, because an export from the official WireGuard app holds every private key in plain text. It uses the system's trash for the file where there is one and deletes it otherwise. If WGEX has no permission to remove the file it says so; delete it in Files.

You can also open a `.conf` or ZIP file with WGEX from Files or another app. If WGEX is saving another tunnel at that moment, the file is shown for review afterwards.

### The review before saving

Nothing is saved until you review it. The sheet is **Review Tunnel**, or **Review Tunnels** for several. It shows the name, which you can change, the server, the tunnel address and the routes. Then choose **Cancel**, **Add** or **Add and Activate**. With several tunnels the buttons are **Add All** or **Add** with a number. On the Mac, open **Details** of a tunnel in the list to change its name and make the other choices. When two tunnels in the list have the same name, the later one gets a number, and its row shows the name it will have. A tunnel that cannot be added is left out; the others can still be added. On iPhone and iPad each tunnel of that list shows its exclusions and warnings under its name.

A valid file may still be unfinished, which means it cannot run: it has no `Address`, no `[Peer]`, or no peer with an `AllowedIPs` range. On the Mac the review lists what it needs, as a warning, and you can add it. It becomes a tunnel you finish in the editor. The review offers only **Add** for it, never **Add and Activate**. Until it is finished the tunnel cannot be connected from the list, the menu or `wgex up`, cannot be set to connect on demand or at start-up, and is not offered as a QR code. An unfinished file never replaces a saved tunnel that can run, and never one that is running: the review says "Finish it in the editor first, or add it as a new tunnel." and offers only **Add**. If at least one peer has a range, the tunnel is complete, and a peer of it with an empty `AllowedIPs` only gets the warning "This peer routes nothing." A file with no private key, or one that is not a configuration, is refused. On iPhone and iPad the same file is offered with the same warning and added the same way: the review offers only **Add**, never **Add and Connect**, and the tunnel is listed as **Needs finishing** with what it needs. Its switch is off and disabled with that reason, WGEX installs no VPN configuration for it, and its page offers no export, QR code or connect on demand. It stays saved across a relaunch like any other tunnel. The editor finishes it, and the save that completes it installs the VPN configuration (iOS then asks for permission if it has not before). An unfinished file never replaces a saved tunnel that can run. A file whose tunnels were all added, an unfinished one included, is still offered for deletion afterwards.

### After a file import on the Mac

When every tunnel from a file has been added, the sheet turns into **Tunnels added**. The file still holds your private keys as plain text, so it asks: “NAME” still holds private keys as plain text. You can move it to the Trash.

With several files (a folder, or several you chose) the sheet lists them in a box that scrolls. Each row has a checkbox, ticked by default, and the button says how many will move, for example **Move 3 Files to Trash**. Only the ticked files move.

- **Move to Trash** moves the file, or the ticked files, to the Trash. Nothing is deleted, and nothing moves until you choose it. If one cannot be moved, the sheet says so and it stays.
- **Keep File** closes the sheet and leaves every file where it is. **Esc** does the same.

Return does not choose either one. A file is not offered when moving it would lose something: a link, a ZIP with files WGEX did not import, a file whose tunnel a later import replaced, a file with a command removed because it held key material, or a file that changed after WGEX read it. The sheet says why and offers **Done**. Each file in a folder is offered on its own, only if it is still the exact file WGEX read when you answer; the folder is never moved.

If you open or drop more files while this question is showing, they wait. WGEX reads them after you answer, and never decides for you.

If a tunnel with the same name or key already exists, you see **A tunnel with this name or key already exists**. Choose **Keep both** or **Replace**. With several tunnels this choice is in **Details**. A tunnel whose key a saved tunnel already has starts without a tick there, so that importing the same export again does not add everything twice: choose **Replace**, or tick it to keep both.

### Warnings you may see

| What you see | What it means |
|---|---|
| No DNS is set. DNS queries will use the network's resolver and can leak outside the tunnel. Add a DNS line with your VPN's resolver. | The configuration has no `DNS` line. The tunnel works, but name lookups may not use it. Add a DNS line in the editor. |
| This setting is not used by WGEX and was ignored. Nothing else is needed for the tunnel to work. | A line that WGEX does not use was dropped. |
| This setting is not recognised and cannot be applied. | A line WGEX does not know. |
| Commands such as PostUp are kept in the text but are not run. | The file has hook lines. See [Hook lines](#hook-lines). |
| A setting that does not apply on the Mac was removed. | WGEX removed a setting it cannot use here. |
| This is an AmneziaWG configuration (found Jc). WGEX imports standard WireGuard .conf files only. | Export a standard WireGuard configuration instead. The setting that was found is named in brackets. |
| Needs an address before it can connect. | The file has no `Address`. It is added, and you add the address in the editor. |
| Needs a server before it can connect. | The file has no `[Peer]`. It is added, and you add a server in the editor. |
| No server has an AllowedIPs range, so nothing would use the tunnel and it cannot connect. | No peer has an `AllowedIPs` range. It is added, and you add one in the editor. |
| This peer routes nothing. | One peer's `AllowedIPs` is empty but another peer has a range. The tunnel can run. |
| IPv6 is blocked while this tunnel is on, because it carries IPv4 only. You can choose another IPv6 policy. | Nothing is required. See [IPv6 on IPv4-only tunnels](#ipv6-on-ipv4-only-tunnels). |
| DNS traffic to a configured resolver may leave outside the tunnel because its address is outside AllowedIPs. | Your lookups go to that server without the tunnel. To send them through it, add the server's address to AllowedIPs, if the VPN allows it. |
| MTU = 1200 is outside the usual 1280 to 1500. It is unusual, kept as written. | WGEX can apply the value, so it keeps it. Check it only if the tunnel is slow or drops large packets. |
| WGEX cannot apply MTU = 9000 to this tunnel and will use 1500 instead. The original line is kept. | The value is below what the tunnel can use (1280 with an IPv6 address, 576 with IPv4 only) or above 1500. The tunnel is still added with the nearest value, and you can change it in the editor. `MTU = 0` means the MTU is chosen automatically. |
| A comment in this file had characters that are not plain text. They are shown as � in WGEX's saved copy of the file; the tunnel is not affected. | A comment held bytes that are not UTF-8 text, or control characters. Only WGEX's saved copy of the comment changes; every setting is read as written. |
| Two servers have the same public key. Remove one of them. | A configuration with duplicate peers cannot be used. |
| Another tunnel uses this key. Using one key twice can interrupt both tunnels. | Use a separate key for each tunnel. |
| This line is not UTF-8 text. Keys and values must be UTF-8; only a comment (after #) may hold other characters. | The line number is shown. The tool that made the file must save it as UTF-8 text. WGEX cannot convert it for you. |
| This file is not UTF-8 text. WGEX reads UTF-8, or UTF-16 with a byte-order mark. | The file is UTF-16 without a byte-order mark, UTF-32, or damaged. Save it as UTF-8 text. |

Errors stop you from importing. WGEX says "Import unavailable until errors are fixed." Warnings do not stop you. An MTU never stops an import: write a whole number (or leave it empty) and the tunnel is added. Only text that is not a number, such as `MTU = abc`, is an error.

### Editing a tunnel

On the Mac, choose **Edit…** on the tunnel's page. On iPhone and iPad, choose **Edit**. You see a form: the name, the private key (dots until you click it), addresses and DNS, then each server. To add another server, choose **Set up a new link** or **Use an existing server** on the Mac, or **Add peer** on iPhone and iPad. **Edit as Text** shows the raw configuration, and **Edit as Form** swaps back. Both views edit the same tunnel. For an imported tunnel the text is your file with your changes in place, so its comments and the lines WGEX does not use stay; WGEX says so under the text when your changes cannot be put into the file. On iPhone and iPad the text hides keys until you choose **Show Keys**.

On the Mac, **Paste Key** beside the private key and beside each preshared key puts the key on the clipboard there. Use it for a key your provider gave you.

**Generate Key Pair** changes this device's public key. Update the server before you activate the tunnel.

## Moving from the official WireGuard app

WGEX can help you move your tunnels over. It never turns off, edits or removes anything in the other app. You do those steps yourself.

### On the Mac

1. **Bring your WireGuard tunnels.** In the WireGuard app, use **Manage Tunnels**, then the menu, then **Export Tunnels to Zip**. In WGEX choose **Choose Files…**, or drag the files or the ZIP onto the window. WGEX only adds tunnels. It shows how many it found in WireGuard and how many it imported. It also says: "On-Demand rules are not in the export. Set them again on each tunnel's page." The export from the WireGuard app has no On-Demand settings, so set them up again in each tunnel's **On-demand activation** section. Before you turn On-Demand off in the WireGuard app, note its Wi-Fi rules.
2. **Turn off WireGuard.** WGEX never switches off another app's VPN, so you do it. In the WireGuard app, disconnect every tunnel that is on. Then turn off On-Demand for each one. You can leave the app open. **Open WireGuard** opens it for you. WGEX looks again when you come back, or when you choose **Check Again**. It says one of these:
   - "WireGuard still has a tunnel on". Disconnect it, then choose **Check Again**.
   - "On-Demand is still on". Turn it off in the WireGuard app, then choose **Check Again**.
   - "WGEX can't tell whether WireGuard's On-Demand is off." Check each tunnel yourself, then turn on **I turned off every WireGuard tunnel and its On-Demand**.
   - "WireGuard is off, and nothing there will turn it back on."
   **Continue** is available when WireGuard is clear. **Continue Anyway…** asks you to confirm, because WireGuard may take traffic back.
3. **Choose your protection.** One switch, **Block internet if the tunnel drops**. It is off by default. It applies after your first successful connection.
4. **First connection.** Setup ends with **Done**, and WGEX is not connected yet. Choose **Activate** on a tunnel's page. WGEX connects that tunnel and runs the [self-test](#the-first-connection-self-test). Do this for each tunnel you brought in.
5. **Set on-demand up again.** If WGEX saw tunnels with On-Demand on in WireGuard, it names them after setup, with buttons that open their pages in WGEX.
6. **Afterwards.** When every tunnel you brought in has connected, WGEX says so and explains how to delete the old ones in the WireGuard app. WGEX does not do it for you. It also names the tunnels that WireGuard has and WGEX does not have, or cannot start yet. Keep those. It compares by name, so a tunnel you renamed is named too. WireGuard deletes a tunnel's private key with the tunnel, so export your tunnels there first if you may want to go back.

**Finish Later** and **Stop Migration** leave the setup. The tunnels you imported stay. A **Finish Setting Up…** item brings you back.

WGEX keeps watching. If the WireGuard app turns a tunnel on again, or another VPN comes on, the menu warns you. It tells you to turn it off in that app.

**To go back to WireGuard:** disconnect in WGEX. Open the WireGuard app and turn your tunnel on, and On-Demand if you used it. If you deleted it there, import it from your export first.

### On iPhone and iPad

1. **Bring your WireGuard tunnels.** In the WireGuard app, choose Settings, then **Export Tunnels to Zip**, and save the ZIP to Files. In WGEX choose **Choose Files**. You can also share the ZIP straight to WGEX, pick `.conf` files, scan a QR code or paste a configuration. Tunnels are only added. Nothing connects yet. Then answer **Yes, from the WireGuard app** to the question below the list. If you answer **No**, WGEX leaves out everything about that app.
2. **Turn off WireGuard.** iOS keeps one VPN active, and WGEX can't see or control another app's VPN. Connecting WGEX switches the other VPN off. Open the WireGuard app, turn off each tunnel, and turn off On-Demand for each tunnel, or WireGuard may take over again. Then turn on **I turned off every tunnel in the WireGuard app** and **I turned off On-Demand for each tunnel**. If WGEX says a VPN may be on, that is only a hint and it can be wrong. Wait a moment and choose **Check Again**.
3. **Block traffic if the tunnel drops.** The **Kill switch** switch is off by default. WGEX saves it for each tunnel only after that tunnel has connected once. WGEX then restarts that tunnel once, so the setting is really in force, and shows "Turning on the kill switch…" meanwhile. If the restart fails, the kill switch is on the next time the tunnel connects. If it cannot save it, you see **Kill switch not saved**. You can turn it on under **Protection** in WGEX.
4. **Connect now.** Turn a tunnel on. The [self-test](#the-first-connection-self-test) runs.
5. **Afterwards.** Once every tunnel you brought in has passed the test, WGEX names them and says that you can delete them in the WireGuard app. It also names the tunnels that an import left out. Keep the WireGuard app and the exported ZIP until you have added those too: they hold the only copy. If nothing was left out, you can delete the app and the ZIP, which holds your private keys. WGEX can't do that for you.

**Finish Later** and **Stop Migration** leave the setup. Tunnels you already added stay. **Finish setting up** brings you back after **Finish Later**. After **Stop Migration** WGEX asks once whether to use the kill switch for the tunnels you added.

**To go back to WireGuard:**

1. Turn off the WGEX tunnel, in WGEX or under VPN in the iOS Settings app.
2. Open the WireGuard app and turn on its tunnel. That switches WGEX off.
3. If you deleted the tunnels or the app, install WireGuard again and add your tunnels from your own backup.

If another VPN takes over later, WGEX says **Another VPN took over**. Choose **Turn WGEX Back On**. That switches the other VPN off.

## Connecting

### Mac

Choose **Activate** on the tunnel's page, or choose the tunnel in the menu bar menu. **Deactivate** stops it. While a tunnel starts, **Cancel** stops the attempt. While WGEX is the front app, the **Tunnel** menu has one command for the running tunnel, or for the selected one while none runs, such as **Activate “name”**.

### iPhone and iPad

Turn on the switch at the top of the tunnel's page. Turn it off to stop. Activating one tunnel deactivates the one that is running.

After **Add and Activate** WGEX says that the tunnel is active only once the server has answered. If no answer has come after about 15 seconds, it says so and offers **What to Check** and **Turn Off**. The tunnel's page says **No reply from the server yet** in the same case. **What to Check** shows the server address and this device's public key, and lists the usual causes: the server is off, the address, the port or a key is wrong, the network blocks UDP, or another device uses the same key. A tunnel that carries only some addresses can stay quiet until something uses one of them.

### What the status says

The headline is one of these. The line under it adds detail.

| Status | What it means |
|---|---|
| **Active** | The tunnel is up and WGEX has checked it. |
| **Inactive** | The tunnel is off. |
| **Activating…** | The tunnel is starting. On the Mac, "Waiting for the server to answer" means that everything is set up here and only the server's answer is missing. |
| **Reconnecting…** | The tunnel is coming back after a change, such as sleep or a new network. |
| **Traffic blocked** | The kill switch is blocking traffic because the tunnel is down. |
| **Unprotected for 1:30** (Mac) | A sign-in window is open. The time left counts down. |
| **Not protected** | Traffic can leave outside the tunnel. |
| **Unknown** | WGEX cannot check. Protection is not verified. |

These lines can follow **Active**:

- **Connected, transferring**: data is moving.
- **Connected, last handshake 40 seconds ago**: the peer answered recently.
- **Connected, idle**: nothing is moving. This is normal.
- **Connected** (iPhone and iPad): the tunnel is up. WGEX does not check there whether the server answers. Look at **Last handshake** on the tunnel's page.
- **Connected, waiting for the peer**: the peer has been slow to answer.
- **Connected, peer not responding**: the peer has stopped answering. Check the server and your network.
- **Connected, no network available**: your device has no network.

If WGEX has not had a report for a while, it says "Last report … Values shown are stale and may be wrong." If it has none, it says **Status unknown** and "No status received yet. Protection cannot be verified."

### The first-connection self-test

The first time a tunnel you brought in through the setup guide connects, WGEX tests it. This takes up to two minutes. Keep WGEX open on iPhone and iPad. The test pauses in the background and starts again when you come back.

On the Mac the main window shows **Testing your connection** while the test runs, with **Cancel Test**. **Cancel Test** disconnects the tunnel and leaves it saved. The kill switch choice is not applied, the WireGuard app is not touched, and the tunnel is tested again the next time it connects. The handshake row follows the tunnel as it connects. The two rows after it read **Checking…** together until the test finishes, because the Mac's service reports one result at the end.

If another VPN, or the official WireGuard app, is connected, the Mac refuses to start the tunnel and the test does not run. The notice says that another VPN seems to be connected and that you should turn it off first. The same message appears wherever you start a tunnel.

On iPhone and iPad the test shows on the tunnel's page and on the **Connect now** step of setup; the list of tunnels only says that a test runs or failed. It has three rows:

1. **Handshake with the server.**
2. **DNS lookup through the tunnel.**
3. **Secure web request through the tunnel.** This is a small HTTPS request to `captive.apple.com`, the host your device already uses to detect sign-in pages.

The Mac makes the same checks. A step that fails is tried again every five seconds. If a tunnel that carries all IPv4 traffic has no DNS server that can be reached through it, the Mac looks up `captive.apple.com` outside the tunnel, and the iPhone and iPad leave the lookup to the system. The web request itself goes through the tunnel.

A step can be skipped, for example **Skipped: this tunnel has no DNS server** or **Skipped: split tunnel**.

A quiet tunnel starts its handshake only when it has something to send, so the test sends one small packet through it.

On the Mac the test does not run while Lockdown is on or while a tunnel starts before login. The tunnel then simply stays connected, and its first handshake counts instead.

If the test passes, WGEX saves your kill switch choice. If it fails, WGEX says "The test failed" and gives the cause, such as "no handshake with the server", "the tunnel's DNS didn't answer", "no traffic came back through the tunnel" or "the test ran out of time". WGEX then disconnects and removes its own changes. The kill switch stays off, so your traffic is not blocked. WGEX never starts or stops WireGuard for you. To get back online, turn your tunnel back on in the WireGuard app if you use it. On a Mac without the WireGuard app, WGEX tells you what to check on the server instead. On iPhone and iPad, **What to Check** lists what usually stops a server from answering, with **Edit** and **Try Again**.

## Protection

### Kill switch

The kill switch is a setting of one tunnel. It is **off by default** for a new tunnel.

When it is on, traffic that does not use the tunnel is blocked while the tunnel is meant to be up. That includes the local network. WGEX warns you: "Printers, NAS and other local devices will be unreachable while this tunnel is active."

On the Mac there is one exception. If the tunnel has no DNS server, or uses **System DNS** or **Split DNS**, lookups still go to the network's own DNS server, and that server can see the names of the sites you visit. The editor says so. To keep lookups in the tunnel, give it a DNS server that Allowed IPs cover and choose **All DNS through the tunnel**.

Where to change it:

- **Mac:** **Edit…** on the tunnel's page, then the **Protection** group, then **Kill switch: block internet if the tunnel drops**.
- **iPhone and iPad:** Settings > **Protection**, then **Kill switch**, or **Edit** on the tunnel's page. It is the same switch in both places and you can turn it off again there. WGEX asks you to confirm, because of what it can do. App Store and TestFlight updates can leave the device without internet until you restart it. Traffic can leave outside the tunnel during an update. With local access allowed, CarPlay and Personal Hotspot can stop working. If you lose internet after an update, restart the device.

  WGEX saves the change at once, also while the tunnel is connected, so a start from Settings, Control Centre, connect on demand or after a restart of the phone uses it. A tunnel that is already connected keeps the setting it started with: its page says **On after the tunnel restarts**, with **Restart now**, until it restarts. That note survives closing WGEX.

On the tunnel's page the **Kill switch** row reads **On**, **Blocking**, **Paused**, **Off**, **On after you reconnect**, **Off after you reconnect** or **Unavailable**. The **Local network** row reads **Allowed** or **Not allowed**. It reads **Not allowed** with Lockdown on too, whatever the tunnel's own kill switch says.

### The sign-in window (Mac)

Hotel and café Wi-Fi often needs a sign-in page. With the kill switch on, that page is blocked. With it off, the tunnel may still not come up until you have signed in, and apps get no name resolution in the meantime. So the tunnel's page asks "Using hotel or café Wi-Fi?" and offers **Sign In to This Network…** whenever traffic is blocked, or a tunnel that is meant to be up is connecting, reconnecting or has failed. The menu offers the same. Both ask you to confirm first and warn that your traffic is not protected.

Choose **Open Sign-In Window**. Your traffic is not protected until the window ends. Use it only to sign in. The window lasts two minutes by default. On the **Protection** page, **Sign-in window** offers 1, 2, 5 or 10 minutes. **End Sign-In Now** closes it early. If you need longer, **More Time** gives a full window's length from that moment, once; after that the page says "This window was extended once." You can open the window first and join the Wi-Fi afterwards: changing the network does not end it. `wgex signin extend` and `wgex signin end` do the same from the terminal; only the app opens a window. There is no sign-in window while Lockdown is on, whether you turned Lockdown on or a tunnel's always-on option did: the tunnel page and the menu say "No sign-in window while Lockdown is on." and offer nothing, and the terminal says "Lockdown is on, so there is no sign-in window. Turn Lockdown off to sign in to this network, then turn it back on." Turning Lockdown on while a window is open closes the window at once.

### Pause for Sign-In (iPhone and iPad)

With the kill switch on, a hotel or airport sign-in page cannot load. While the kill switch is on and the tunnel is up, the tunnel's page offers **Pause for Sign-In**. WGEX shows the same warning as the Mac: "Your traffic is not protected until the window ends. Use it only to sign in." It restarts the tunnel without the kill switch for two minutes and shows a countdown with **End Now**. When the window ends, WGEX restarts the tunnel again with the kill switch.

Your saved kill switch never changes; only the VPN configuration does. WGEX can end the window only while it is open: **Open WGEX to end the pause early.** If you leave WGEX for longer than two minutes, it ends the window as soon as you open it again, and until then a start of the tunnel from Settings or Control Centre does not have the kill switch.

### Lockdown

Lockdown is an advanced option. It is **off by default**.

- **Mac:** the **Protection** page has a **Lockdown** switch. It keeps blocking even after a restart, until a tunnel is up. A tunnel can also have **Always-on lockdown**, under **Advanced** in its editor. Turning the tunnel's option off does not release Lockdown. Use the **Lockdown** switch for that.
- **iPhone and iPad:** **Always-on lockdown**, under **Advanced** in the tunnel's editor. It means no traffic at all unless this tunnel is up.

With Lockdown on, printers, NAS and other local devices are unreachable. The migration setup does not offer Lockdown.

### IPv6 on IPv4-only tunnels

If a tunnel routes all IPv4 traffic but not IPv6, IPv6 traffic could leave outside it. WGEX blocks IPv6 outside the tunnel while that tunnel is connected. This holds with the kill switch on or off.

On import, WGEX does not ask. It blocks IPv6 outside the tunnel and says so in one line ("IPv6 is blocked while this tunnel is on, because it carries IPv4 only"). The command line does the same. The choice is **Block IPv6 outside the tunnel** by default. In the review and in the editor you can also choose **Tunnel IPv6** or **Allow IPv6 outside the tunnel** in the editor, under **IPv6 policy**. The review on iPhone, iPad and Apple TV says the same, once.

If you later change such a tunnel to carry only some addresses, the block stays until you choose another **IPv6 policy** in the editor, which says so.

### What WGEX cannot protect

The **Protection** page lists these on the Mac:

- During a sign-in window, traffic is unprotected.
- IPv4 outside split routes and a tunnel's exclusions go direct.
- Before the disk is unlocked at start-up, WGEX is not running.

The page does not list every gap. For example, if you log out with Lockdown off, traffic is no longer protected.

The fuller list is in [protection semantics](protection-semantics.md).

## Exclusions

An exclusion sends some traffic outside the tunnel. In WGEX's words: "Traffic to these addresses and names skips the tunnel and the kill switch."

Add one in the editor, in the **Exclusions** group. Type an **Address, range or host name** and choose **Add**. You can add:

- an address, such as `203.0.113.9`;
- a range, such as `203.0.113.0/24`;
- a host name, such as `example.com`; on iPhone and iPad WGEX looks it up on the network you are on, not through the tunnel, so that network sees the name and its answer decides which addresses skip the tunnel; the Mac asks the tunnel's DNS, see below;
- on the Mac, a local port such as `1911`, `1911/tcp` or `6881-6889/udp`.

A host name on the Mac stands for the addresses the tunnel's own DNS gives it, asked through the tunnel once the tunnel is up. Until the tunnel has answered, the name excludes nothing and its traffic stays in the tunnel. The network you are on is not asked, so a hotel or café network cannot choose what leaves the tunnel. If the tunnel has no DNS server inside it (none set, or none that Allowed IPs carry), the Mac uses the network's resolver; then the network you are on decides which addresses the name stands for, and the editor says so under the name. The tunnel page and `wgex status` show the addresses each name stands for and who looked them up.

A tunnel holds up to 64 exclusions and up to 16 port exclusions. A port exclusion cannot cover 49152 to 65535. An exclusion cannot cover the tunnel's own address, DNS server or endpoint.

Open the **Exclusions** row on the tunnel's page to see the state of each one:

| State on the Mac | State on iPhone and iPad | Meaning |
|---|---|---|
| applies when connected | Applies when connected | The tunnel is not up, so nothing is applied yet. |
| | Not known yet: the VPN extension has not reported on it. | The tunnel has just connected, or its extension did not answer. |
| applied | Applied | Traffic to it skips the tunnel. |
| applied: 198.51.100.7 (looked up through the tunnel) | | A host name on the Mac, with the addresses it stands for now. "Looked up on the local network" means the tunnel has no DNS server inside it. |
| applied to IPv4 only, IPv6 traffic stays in the tunnel | Applied to IPv4 only. Its IPv6 traffic stays in the tunnel. | A port exclusion holds for IPv4 only. |
| not applied: the kill switch is on | Not applied: the kill switch is on. | iPhone and iPad do not apply exclusions while the kill switch is on. |
| not applied: port exclusions are not supported here | Not applied: port exclusions are not supported on this device. | Port exclusions work on the Mac only. |
| not applied: the name could not be looked up, so its traffic stays in the tunnel | Not applied: the name was not found or its addresses cannot be excluded, so its traffic stays in the tunnel. | The tunnel's DNS has not answered for the host name yet, or found no address, or only addresses that cannot be excluded: those of the tunnel's own network, its DNS servers or its server. |

Excluded traffic can leave outside the tunnel. Use exclusions only for traffic you are happy to send directly.

## Connect on demand

Connect on demand starts and stops a tunnel by network, without you.

**Mac.** Edit the tunnel and use **On-demand activation**. Turn on **Ethernet**, **Wi-Fi** or both. For Wi-Fi, choose **Any network**, **Only these networks** or **Except these networks**, and add **Network name** entries. **Add connected network** adds the one you are on. Names need Location access for WGEX, and WGEX must be running to read the name. The background service applies rules without names, such as Ethernet or Wi-Fi on any network, also while WGEX is closed. A rule that lists Wi-Fi names stops working after a restart until WGEX is open: an **Only these networks** rule leaves the tunnel as it is, and an **Except these networks** rule connects everywhere. WGEX does not open at login by itself. When a saved tunnel has such a rule and **Open WGEX at login** is off, the editor, the tunnel page and **General** show a line with a button that turns it on. **Check for updates automatically** also works only while WGEX is running.

To open WGEX at login, turn on **Open WGEX at login** on the **General** page. It is off on a first install. A tunnel set to **When I log in** opens WGEX at login too.

The tunnel's page has a **Connect on demand** row that shows the rule, and **Connect automatically** with **Never**, **When I log in** or **At start-up**. "At start-up" connects before anyone logs in. It needs secure install and the Mac must be unlocked before the encrypted startup disk is available. While a tunnel is enabled for on-demand its rules decide, also at login: **When I log in** then connects nothing by itself.

The **Tunnel** menu's one command can also read **Enable on-demand for “name”** or **Disable on-demand for “name”**. **Disable on-demand and deactivate “name”** stops the tunnel and keeps the rule from starting it again. A plain **Deactivate** does not change the rule. Starting such a tunnel by hand, with **Activate** or from the menu bar menu, turns its rule off until you enable it again.

**iPhone and iPad.** Edit the tunnel and use **On-demand activation**. Turn on **Cellular**, **Wi-Fi** or both. For Wi-Fi, choose **Any SSID**, **Only these SSIDs** or **Except these SSIDs**. If another WGEX tunnel is in use, WGEX leaves it alone: the new rule starts to work when you next turn this tunnel on.

With Lockdown on, networks where on-demand keeps the tunnel off have no connectivity.

## Hook lines

Hook lines are `PreUp`, `PostUp`, `PreDown` and `PostDown`. They are commands. A configuration file you did not write could use them to take over your Mac.

- WGEX **never runs them by default.** It keeps them with the tunnel and shows the exact text.
- On iPhone and iPad they are never run. WGEX says "WGEX never runs them."
- On the Mac the review shows **Hook commands**. You can choose **Convert**, which replaces lines that only set DNS or routes with WGEX's own settings. A route goes to the server whose `AllowedIPs` already cover it; with several servers and no such range, the line stays and the review says why. Lines that only clean up at the end are removed, unless a start line that uses the same tool stays. Other lines stay off. Or you can choose **Run anyway**.

**Run anyway** means WGEX runs the text as root with `/bin/sh` when the tunnel connects and disconnects. WGEX asks for your administrator password when you save. You approve that exact text. If the text changes, hooks turn off and WGEX asks again. WGEX refuses to run a hook when a full path written in its text (one that starts with `/`), or a folder above it, is not owned by root or can be written to by others. It does not check paths built with `~`, variables or wildcards. Approve such a hook only if you know what it runs.

`PreDown` and `PostDown` run once each time the tunnel goes down, also when WGEX restarts a running tunnel after an edit. If the edit changed the hook text, the old text no longer has your approval, so its `PreDown` and `PostDown` do not run and the log says so.

What a hook prints is kept in the tunnel's log on the **Log** page, so do not let a hook print a password. **Export Diagnostics…** leaves this output out and keeps only the lines that say a hook started, finished or failed. **Save Log…** saves what the page shows.

Choose **Keep hooks off** to cancel a request, or **Turn hooks off** to withdraw it later. Both take effect when you save the tunnel; until then an approval stays in force. Only choose **Run anyway** for text you have read and trust.

## Export, QR codes and sharing

On the Mac, choose **Export…** on the tunnel's page. On iPhone and iPad, use the **Export** group at the bottom of the tunnel's page.

- **Share without keys.** Shares the tunnel's settings with the keys left out. It cannot connect on its own. WGEX does not learn whether a share was completed.
- **Save this tunnel as a .conf file with keys…** Writes one tunnel, with its private key and any preshared keys, to a file you choose. Confirm with **Save with Keys**. Save it only where you trust.
- **Show this tunnel as a QR code with keys.** Draws the tunnel on screen. Confirm with **Show QR Code**. Show it only where nobody else can see it. It disappears when you close the window. A configuration that is too large for a QR code is refused. Export a file instead.
- **Export All Tunnels…** on the Mac (File menu), or **Export all tunnels with keys…** on the iPhone and iPad **General** page. This writes a ZIP with every tunnel and every key. WGEX can open it again as an import. On the Mac, if the keys of one tunnel cannot be read, nothing is written and the message names that tunnel. On iPhone and iPad WGEX makes the ZIP in its own temporary folder and deletes it when you close the share sheet. If the app is ended before that, the next start of WGEX deletes it.

Anyone who has a file or QR code with keys can use that tunnel. Delete exported files when you no longer need them.

## Updates on the Mac

A signed Mac release with an update feed checks for updates. None has been published yet. In **General**, **Check for updates automatically** is on by default. Turn it off to stop the checks. **Check for Updates…** in the menu checks once when you ask.

- WGEX downloads an update in the background. After **Secure install**, which WGEX needs for normal use, it is installed only when you choose: the menu item reads **Install Update…** and opens the update window. After **Install** there, macOS asks for an administrator's password.
- Without secure install WGEX may install an update by itself while no tunnel is running and nothing is open in WGEX. While one waits, the menu item reads **Install Update and Restart…**.
- **The app restarts.** A running tunnel stays connected while WGEX itself restarts, because the background service runs it. Afterwards the menu bar menu offers **Update Service…**, and the window opens on **Background Service** with the same button, and the menu bar mark shows a small dot until it is done.
- **The service restarts.** Choose **Update Service…** (or **Finish Update…** on that page) and enter your administrator password. If a tunnel is active, it disconnects while the service is replaced and connects again afterwards. Any kill switch rules stay loaded meanwhile. Do not do this in the middle of a call or a remote session.
- WGEX asks the update server for the list of releases and downloads them from GitHub. No profile of your Mac is sent.
- You cannot go back to an older version. Its background service refuses to run, and the **Background Service** page says **Downgrade detected**. Install the newer version again, or one that is newer still.
- Builds made from source may have no updater. Then the menu item and the switch do not appear.

iPhone and iPad update the way you installed them.

## Diagnostics and reporting a problem

**Export Diagnostics…** is in the menu, the Help menu and the **Log** page. The sheet lists what goes in: tunnel and service log lines, without the output of hook commands (only with **Include logs**), firewall rules the service holds, routes and DNS settings, and a manifest. Keys, preshared keys and configuration text are removed from everything. If the service cannot read one of its stored tunnels or keys, it could not remove all of them, so the archive then holds only the manifest and notes that say so. Choose **Export…**, then **Reveal in Finder**.

WGEX does not upload the file. If you report a problem, attach it yourself.

**Report a Problem…** opens the WGEX issues page on GitHub in your browser. WGEX sends nothing itself.

On iPhone and iPad, the **Log** page has **Save Log…**. **Events** lists what WGEX saw since it started, with the running tunnel's handshakes.

The **Log** page also shows **Events**: a time, a category and a plain sentence. **Raw** shows the log text. Newest entries are at the bottom.

## Removing WGEX from a Mac

1. Open the window. Choose **Background Service** in the sidebar.
2. At the bottom, choose **Uninstall WGEX…**.
3. Choose what happens afterwards: **Keep my tunnels and settings**, or **Also remove tunnels and settings**. Your tunnels and keys stay on the Mac unless you ask.
4. Choose **Uninstall…**. You are asked for an administrator's approval.

WGEX stops the tunnel, turns the kill switch off, and removes its firewall rules, routes and DNS settings, the background service and the login item. When it says **WGEX is uninstalled**, move WGEX from the Applications folder to the Bin.

If you kept your tunnels and install WGEX again, it gives them back to the new service with their **Connect automatically** choice. On-demand has to be enabled again.

If an uninstall started from the command line did not finish, WGEX offers **Finish Uninstall**. If one you started in the app did not finish, WGEX offers to go on with it the next time it opens.

If the background service is not running, for example because you never allowed it, WGEX says so and offers **Remove the Rest**. That removes the service's registration, the login item and, if you choose it, your tunnels and settings. What the service itself kept in `/Library/Application Support/WGEX` stays on the Mac.

## Troubleshooting

| What you see | What to do |
|---|---|
| The background service is not approved yet. | Choose **Open Login Items Settings…** and turn on WGEX. |
| The background service is not installed. / macOS cannot find the background service. Move WGEX to Applications. | Move WGEX to the Applications folder, open it, choose **Open Background Service** and then **Register Again**. |
| Secure install needed. Secure the app before activating a tunnel. | Choose **Open Background Service**, then **Secure install**, and enter an administrator's password. |
| Move WGEX to the Applications folder … | Quit WGEX, drag it to the Applications folder and open it there. The name must be WGEX, not "WGEX 2". Then choose **Register Again** on the **Background Service** page. |
| Downgrade detected | A newer version of WGEX has already run on this Mac. Install that version or a newer one. |
| Lockdown is on, but you did not turn it on | The service's own record was damaged, for example by a disk error. It could not tell whether Lockdown was on, so it chose the safe side. Until the service restarts, the **Log** page says so under **Raw**. Turn **Lockdown** off on the **Protection** page if you do not want it. |
| Background service is not answering | Choose **Open Background Service**, then **Register Again**. If you have no internet, see [My Mac has no internet](#my-mac-has-no-internet). |
| The background service is older than this app. | Choose **Update Service…** in the menu bar menu or at the top of the window. |
| Traffic blocked | The tunnel is down with the kill switch or Lockdown on. To get the internet back without the tunnel, choose **Deactivate**; with Lockdown on, turn that off too. To try the tunnel again, choose **Activate**. On hotel Wi-Fi, use **Sign In to This Network…**. On a Mac, see [My Mac has no internet](#my-mac-has-no-internet). |
| Names do not resolve while a tunnel is connecting, reconnecting or failed (Mac) | By design, even with the kill switch off, other apps cannot look up names while a tunnel that should be up is not connected. Wait for it to connect, choose **Deactivate**, or on hotel Wi-Fi choose **Sign In to This Network…**. The Protection page says this too. |
| Another VPN is active (Mac) | Another VPN, or the official WireGuard app, seems to be connected, so WGEX did not connect. Turn the other VPN off first, then activate again. `wgex up` reports it as `anotherVPNActive`. |
| The network this Mac is on also uses … | One of the tunnel's ranges is also the range of the network you are on, often `192.168.1.0/24`. WGEX connects without that route. While the tunnel is up those addresses reach neither the tunnel nor the local network; the rest of the tunnel works. Use a network with another range, or add the range to the tunnel's exclusions to reach the local devices. If the tunnel's DNS server is in that range, names cannot be looked up through the tunnel either, and the range cannot be excluded: use a network with another range, or disconnect. |
| Connected, peer not responding | Check that the server is up and your network works. |
| No status received yet. Protection cannot be verified. | Open WGEX. Check the background service. |
| The clipboard does not hold a WireGuard configuration. | Copy the whole configuration text and try again. |
| This setting is not recognised and cannot be applied. | Remove the line, or fix its spelling, in the editor. |
| The test failed … | Read the cause. Your traffic is not blocked. If you came from the WireGuard app, turn your tunnel back on there. Check the server. On iPhone and iPad, choose **What to Check**. |
| No reply from the server yet (iPhone and iPad) | The tunnel is on but the server has not answered. Choose **What to Check**. |
| Another VPN took over | Choose **Turn WGEX Back On**. |
| WireGuard still has a tunnel on / On-Demand is still on | Turn it off in the WireGuard app, then choose **Check Again**. |
| Camera access is off | In Settings, allow WGEX to use the camera, or add the tunnel from a file. |
| That code could not be read | Hold the camera steady with the whole code in the frame. |
| Keys unavailable | Unlock the device so the keys can be read. |
| The background service does not have this tunnel's keys (Mac) | Choose **Deactivate**, then **Activate**. The app hands the keys over again. |
| Allow Location for WGEX in System Settings, Privacy and Security | On-demand rules that list Wi-Fi names need the network name. Allow Location for WGEX. |
| This version of WGEX cannot read this tunnel … (iPhone and iPad) | A newer version of WGEX probably saved it, or its file is damaged. Update WGEX, or delete the tunnel and import its file again. |
| WGEX could not read its own settings, so they were reset. (iPhone and iPad) | The tunnels and their keys are as they were. The order of the list and which tunnel is selected start again. |
| Tunnel was not deleted | Another tunnel is active, or traffic is blocked. Deactivate it first. |
| WGEX’s record of unfinished changes was damaged and has been set aside. (Mac) | Look at the tunnel you last added, edited or deleted, and repeat the change if it is missing. No tunnel or key was deleted because of the damage. |

If none of these fit, export diagnostics and report the problem.

### My Mac has no internet

The kill switch and Lockdown block traffic on purpose, and the block stays if the background service stops, for example when you turn WGEX off in Login Items or when macOS asks you to allow the service again after an update. It ends when you allow the service and the tunnel connects, or when the Mac restarts. Closing or quitting WGEX does not lift it. Try these steps in order, and stop when the internet is back. Your traffic is then not protected.

1. **Deactivate the tunnel.** Choose **Deactivate** on the tunnel's page, or choose the ticked tunnel in the menu bar menu. If the button reads **Disable on-demand and deactivate**, choose that. If it reads **Cancel**, choose that.
2. **Turn Lockdown off.** Open the **Protection** page and turn off **Lockdown**. You are asked for an administrator's approval. Lockdown can be on because a tunnel has **Always-on lockdown**, and deactivating that tunnel does not release it.
3. **Register the service again.** If the background service is not answering, open **Background Service** and choose **Register Again**. When the service is running, repeat steps 1 and 2.
4. **Restart the Mac.** Do this if the service still does not answer. The block does not outlast a restart by itself: WGEX's firewall rules are not there until its service has started and loads them again.

After a restart the service can block again if Lockdown is on, or if a tunnel connects **At start-up** or on demand and cannot reach its server. Repeat steps 1 and 2 once the service is running.

You need this section when you are offline, so consider saving a copy of this page.

## The command line

The Mac app includes a `wgex` command-line tool for status, checks and bringing a tunnel up or down.
It can also list tunnels, import a file, export a tunnel without its keys and switch the kill switch; see [the command line page](command-line.md).
