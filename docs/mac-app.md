# WGEX on the Mac

A guide to the Mac app's screens. WGEX keeps to the system look: a standard text menu, one window in the System Settings style, and the system font and controls. State is said in words, never in coloured dots or badges.

## Words

- A WireGuard configuration the app manages is a **tunnel**.
- A tunnel is **Active** or **Inactive**. You **Activate** and **Deactivate** it. While it starts or restarts the status reads **Activating…** or **Reconnecting…**.
- **Kill switch** blocks all traffic if the tunnel drops. **Lockdown** keeps blocking after a restart until a tunnel is up.
- The **Sign-in window** pauses protection for a short time so you can reach a Wi-Fi sign-in page.
- The **Background service** keeps the tunnel running after you close the window.
- A value the app cannot read says **Unavailable**; it is never shown as zero.

Buttons and menu items use title case. Row labels use sentence case. An ellipsis marks anything that opens a sheet or a window.

## Menu

WGEX is a menu bar app. It has no Dock icon unless **Show WGEX in the Dock** on the General page is on (off by default). The status item's menu is plain text with no icons, switches or buttons:

- A **Status** line: **Status: Active**, **Inactive**, **Activating…**, **Reconnecting…**, **Traffic blocked**, **Unprotected for m:ss**, **Not protected** or **Unknown**. A report that is out of date adds "last report" and its age.
- Your tunnels, in the same order as the window's sidebar. The active tunnel is ticked; choosing an unticked tunnel activates it and choosing the ticked one deactivates it. A tunnel with no address or server says "Needs editing: add an address and a server".
- While a tunnel is up, detail lines under it: **Kill Switch**, **Endpoint**, **Handshake**, **Download** and **Upload**. While it connects, the kill switch, the endpoint and "Waiting for the server to answer". A line with no value is left out.
- **Manage Tunnels…**, **Import Tunnels from File…** and **About WGEX**.
- **Check for Updates…** (or **Install Update…** or **Install Update and Restart…**) when this build has an updater.
- **Report a Problem…** and **Export Diagnostics…**.
- **Quit WGEX**, which reads **Quit WGEX (Tunnel Stays Up)** while a tunnel is active.

The mark in the menu bar gets a small dot in its lower right corner while something needs you: another VPN or the official WireGuard app has come back while a WGEX tunnel is wanted, or the background service must be updated. It is drawn as a template image like the mark itself, so it follows light, dark and tinted menu bars. The dot goes when the warning is dismissed or fixed. There is no notification and no sound. The mark's tooltip names the reason.

The menu offers **Sign In to This Network…** when traffic is blocked, and also when a tunnel that is meant to be up is connecting, reconnecting or has failed, even with the kill switch off (but not when only its keys are missing); while the Sign-in window is open it offers **End Sign-In Now** and, once, **More Time**. With Lockdown on (the global switch or a tunnel's always-on option) it offers no window and says "No sign-in window while Lockdown is on." When the Background service is not answering, or its reports cannot be verified, it names the cause and offers **Open WGEX…**. An unfinished guided migration adds **Finish setting up**, and a returning official WireGuard tunnel or another VPN adds a warning line.

While WGEX is the front app its own menu bar also has **Set Up WGEX…**, **Settings…**, **Create Empty Tunnel**, **Export All Tunnels…** and a **Tunnel** menu whose one command acts on the running tunnel, or on the selected one while none runs. For a tunnel with an on-demand rule it turns the rule on and off; choosing a tunnel in the status item's menu, or its page's button, starts and stops it by hand.

## Window

One window with a sidebar. Under **Tunnels** are your tunnels, each with a short grey status word when it is not inactive, and **Add Tunnel…** at the foot. Under **Settings** are the app pages: General, Protection, Background Service, Log and About. The window opens on the active tunnel, else the default tunnel, else the first tunnel. With no tunnels it shows an empty page with **Import from File…** and **Paste from Clipboard**, and you can drop a `.conf` file on it.

### Tunnel page

The page is titled with the tunnel's name and starts with its status and an **Activate** or **Deactivate** button. Groups follow in a fixed order:

- **Traffic** (only while the tunnel is up): download, upload and last handshake.
- **Addresses**: tunnel address, IPv6 address, DNS and routes. While the tunnel runs, **Name lookups** says where lookups go that the listed DNS servers do not answer through the tunnel.
- **Server**: name, address, public key and keepalive. A tunnel with several servers shows **Server 1**, **Server 2** and so on.
- **Protection**: the kill switch state (a tunnel's own option, set in its editor), **Lockdown**, and the **Sign-in window** length (1, 2, 5 or 10 minutes), then what WGEX cannot protect: traffic during a Sign-in window, IPv4 outside split routes and exclusions, and the time before the disk is unlocked at start-up. A tunnel's local network row only shows whether the kill switch blocks it. The full list of known gaps is in [protection-semantics.md](protection-semantics.md).
- **Advanced**: interface, MTU and this Mac's public key.

**Edit…**, **Export…** and **Delete Tunnel…** sit at the foot. Every value can be selected and copied; keys are shortened on screen and copied in full. The private key is never shown here.

In the same situations (blocked, or a tunnel meant to be up that is connecting, reconnecting or has failed) the page offers the Sign-in window with a short explanation (with Lockdown on it offers none and gives the one line "No sign-in window while Lockdown is on."; the service refuses a window then, and the app says: "Lockdown is on, so there is no sign-in window. Turn Lockdown off to sign in to this network, then turn it back on."); while the window is open it offers **End Sign-In Now** and, until it has been used, **More Time** (one extension; afterwards the page says "This window was extended once."). When nothing can be activated because the Background service is not answering or its reports cannot be verified, the page names the one cause it knows (the app is not in Applications, the install check failed, or the app and the service do not fit together) and offers **Open Background Service**, which has the button that resolves it. The menu names the same cause. A failed tunnel says **The connection failed** and the cause, and the **Log** page keeps the cause under Events. After a start that failed, the page adds how to get out: other apps cannot look up names until the tunnel connects, so choose **Deactivate**, or **Sign In to This Network…** if this is a hotel or café Wi-Fi. When the service does not have the tunnel's keys and the kill switch is off, nothing is held back, and the page says to choose **Deactivate**, then **Activate**, to hand the keys over again. When the service refused the start because another VPN or the official WireGuard app is connected, the page and the error say so and say to turn that VPN off first; the same sentence is shown wherever a start can be refused (the tunnel page, the menu, Add and Activate, the first-connection test) and in `wgex up` as `anotherVPNActive`.

### Add, Review and Edit sheets

- **Add a Tunnel** offers **Import from File…** (a `.conf` file, a ZIP or a folder), **Paste from Clipboard** and **Create Empty Tunnel**. Use a WireGuard configuration made for this Mac. A folder is its `.conf` and ZIP files directly inside it: nothing is followed or searched below it, and each file is read in turn with progress and **Cancel**.
- **Review Tunnel** appears after any import and before anything is saved. It shows the name (which you can change), server, tunnel address and routes, and lists problems in plain words, such as hook commands (PreUp, PostUp and the like). For those it offers **Convert** (lines that only set DNS or routes become WGEX's own settings; other lines stay off) or **Run anyway** (asks for an administrator password and approves that exact text); see [Hook lines](guide.md#hook-lines). Choose **Cancel**, **Add** or **Add and Activate**. Several tunnels are shown as a list with a tick for each; **Details** of a row has the same choices, including **Keep both** or **Replace**. A file that cannot run yet (no address, no server, or no `AllowedIPs` range on any server) is added as a tunnel to finish in the editor, with **Add** only; it cannot be connected, armed or exported as a QR code until it is finished, and it never replaces a tunnel that can run. After the last save, **Tunnels added** offers to move the files to the Trash: with several files each has a checkbox and the button counts the ticked ones (**Move 3 Files to Trash**).
- **Edit** shows a grouped form: name, private key (shown as dots until you click it, with **Paste Key** beside it and beside each preshared key), addresses and DNS, each server, **Advanced** (listen port, MTU, search domains, **Always-on lockdown**), **Protection** (IPv6 policy, DNS policy, the kill switch), **Exclusions**, **On-demand activation**, **Hook commands** when the file has hook lines, and **Start-up**. **Set up a new link** and **Use an existing server** add a server. **Edit as Text** swaps the form for the raw configuration and **Edit as Form** swaps back; both views edit the same tunnel. The text of an imported tunnel is the file with the edits in place, comments and unused lines included.
- **Delete Tunnel…** asks for confirmation. Deleting the active tunnel deactivates it first and says so.

## First-run setup

Sheets on the main window, with progress dots. **Not Now** on the first two leaves setup, which then does not open again by itself; the notice about the background service stays at the top of the window:

1. **Welcome to WGEX**: what the app is and is not (no accounts, no provided servers, no analytics).
2. **Allow WGEX in the Background**: macOS asks once to allow the Background service. Once it runs, **Secure install** asks for an administrator's password and hands the app to the system. Continue stays disabled until the service is running and the app is secured.
3. **Bring your WireGuard tunnels**: **Choose Files…** imports `.conf` files or the ZIP the official app exports (or drag them onto the window). Once tunnels are imported the step lists them and says "On-Demand rules are not in the export. Set them again on each tunnel's page." **Skip** leaves the step.
4. With tunnels imported, **Turn off WireGuard** (WGEX checks, you turn the other app's tunnels and On-Demand off yourself with **Open WireGuard**, and WGEX looks again when you come back or choose **Check Again**) and then **Choose your protection** (**Block internet if the tunnel drops**, off by default). A Mac without the WireGuard app and its tunnels passes over **Turn off WireGuard**. Done does not connect: choose **Activate** on a tunnel's page. After a skip, **Add a Tunnel** instead, or **Not Now** to leave with the empty window.

The first connection of an imported tunnel runs a self-test of up to two minutes. While it runs, the main window shows **Testing your connection** with its steps (**Handshake with the server**, **DNS lookup through the tunnel**, **Secure web request through the tunnel**) and **Cancel Test**. The handshake row follows the tunnel's own status; the other two read **Checking…** together until the test answers, because the service reports one verdict at the end. **Cancel Test** disconnects, leaves the tunnel saved and tested again on its next connection, applies nothing (the kill switch choice stays waiting) and does not touch the WireGuard app. A pass or a failure replaces the steps with the verdict notice. If another VPN or the official WireGuard app is connected, the start is refused and the notice says so: turn the other VPN off first. **Finish Later** and **Stop Migration** leave the guided steps, and both keep the imported tunnels. **Finish Later** (also Esc or closing the window) keeps the progress once a tunnel is imported: **Finish Setting Up…** in the main window and **Finish setting up** in the menu return to the steps. With nothing imported it closes the run, and there is nothing to return to. **Stop Migration** always clears the progress, so the steps cannot be resumed. Anything else you might change later lives on an app page. The [user guide](guide.md) walks through each step.

## App pages

- **General**: **Selected tunnel** (the tunnel the window shows), **Show WGEX in the Dock** (off by default), **Open WGEX at login** (off by default; WGEX never adds a login item by itself), **Check for updates automatically** and **Check for Updates…** (only where this build has an updater). How a tunnel starts on its own (Never, When I log in, At start-up) is on that tunnel's page; a tunnel set to **When I log in** also opens WGEX at login, and the switch then shows on and stays on. **Open WGEX at login** says that Wi-Fi network rules and automatic update checks only work while WGEX is running. When a saved tunnel has an on-demand rule that lists Wi-Fi names and WGEX does not open at login, one line says so beside the switch, in the editor's on-demand section and on the tunnel's Connect on demand sheet, each with a button that turns the switch on. **Command line tool** shows where `wgex` is (**Copy Path**) and offers the one line that links it into `/usr/local/bin` (**Copy Command**); see [the command line page](command-line.md).
- **Protection**: the kill switch state, with the sentence that, even with it off, other apps cannot look up names while a tunnel that should be up is connecting, reconnecting or has failed (by design: it keeps names from leaking outside the tunnel); Lockdown and the Sign-in window length (there is no Allow local network switch: a tunnel's kill switch and Lockdown block the local network), then what WGEX cannot protect: traffic during a Sign-in window, IPv4 outside split routes, traffic to a tunnel's [exclusions](protection-semantics.md#tunnel-exclusions), and the time before the disk is unlocked at start-up. The full list of known gaps is in [protection-semantics.md](protection-semantics.md).
  While a split profile is connected, IPv4 traffic outside its tunnel routes goes directly over the physical network. Name lookups go through the tunnel if its DNS server is in Allowed IPs.
- **Background Service**: whether it is running, whether macOS has allowed it, and whether the copy in Applications is verified. **Open Login Items Settings…**, **Register Again** and **Secure install** are here. Register Again restarts the service, so it asks first while a tunnel is active. **Uninstall WGEX…** sits alone at the foot and lets you choose whether to keep your tunnels.
- **Log**: Events (time, category, plain sentence) and a Raw log, with **Save Log…** and **Export Diagnostics…**. Newest entries are at the bottom. Diagnostics exports never include private keys.
- **About**: version and build, the MIT licence, thanks to the WireGuard project, acknowledgements and the WireGuard trademark notice.
