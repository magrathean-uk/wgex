# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions are calendar versions (`YYYY.MM.N`: a two-digit month, then a counter
without leading zeros), as the [release steps](docs/release.md#per-release) describe.

## [Unreleased]

### Added

- Mac: the first-connection test after migration shows its steps in the main window while it runs, and **Cancel Test** disconnects, keeps the tunnel saved, applies nothing and leaves the WireGuard app alone.
- Mac: when another VPN or the official WireGuard app is connected and WGEX's start is refused, every place that shows the refusal now says so and says to turn the other VPN off first. `wgex up` reports `anotherVPNActive` (exit 26) with a message and next step.
- Mac: the setup step that lists imported tunnels says On-Demand rules are not in the official export. The Protection page and a failed tunnel page explain why other apps cannot look up names while a tunnel is connecting, reconnecting or failed, and how to get out.
- `wgex list` shows every tunnel with its UUID, state, kill switch and on-demand setting. Every `wgex` command that takes a tunnel now accepts its exact name or its UUID, and refuses a name two tunnels share.
- `wgex export <tunnel> [--out FILE]` writes a tunnel without its private key or preshared keys, to a new file or standard output; the tool does it itself. Exporting with keys happens only in the app: `wgex export <tunnel> --with-keys` and `wgex export --all` open the app's own export sheet and write nothing. The app asks before it opens the sheet, naming the tunnel, and the sheet and the suggested file name (`<name>.conf`) now say which tunnel they hold.
- `wgex killswitch <tunnel> on|off`: the running app turns it on at once, and asks you before turning it off (the alert says a program on this Mac asked). After a refusal the app ignores further requests of that kind for ten minutes. The command checks what is actually saved before it reports success.
- `wgex import FILE` hands the file to the app's own review; `--dry-run` prints the review without saving.
- Under `sudo`, `wgex` refuses commands that use your tunnels or your app and says to run without it. Names and paths in the output no longer carry control, format or separator characters.
- General settings show where the `wgex` tool is and one line that links it into `/usr/local/bin`; the line stops without changing anything if that name already exists in any form.
- Mac: you can import a folder. Its `.conf` and ZIP files directly inside it are read one by one with a progress bar and **Cancel**, and nothing inside it is followed, so a swapped link cannot pull in files from somewhere else.
- Mac: after a file import, the **Tunnels added** sheet offers **Move to Trash** for the file that still holds your private keys in plain text. With several files each has a checkbox, and only the ticked files move.
- Mac: a file with no `Address`, no `[Peer]` or no `AllowedIPs` range is added as an unfinished tunnel to finish in the editor. It cannot connect, be set to connect on demand or be shown as a QR code until it is finished, and it never replaces a tunnel that can run.
- Mac: the import review warns when a configuration has no DNS line, and the hook lines in a file can be converted to WGEX's own settings (**Convert**) or run after consent (**Run anyway**). The tunnel editor has **Edit as Text** and **Edit as Form**.
- Mac: a host name in a tunnel's exclusions stands for the addresses the tunnel's own DNS gives it, and the tunnel page shows them.
- Mac: **Open WGEX at login** in General, off by default. An on-demand rule that names Wi-Fi networks says when it needs this, with a button that turns it on. A small dot on the menu bar mark shows that something needs you.
- Mac: the sign-in window can be extended once with **More Time**, and says plainly that there is no sign-in window while Lockdown is on.
- iPhone and iPad: a configuration saved as UTF-16 (what PowerShell writes) imports, alone or inside a ZIP.
- Command line: `wgex signin status|extend|end` checks, extends once and closes the sign-in window. Every exit code the tool can return, with its error name, is now in `docs/command-line.md` and in the usage text, and a test fails if one goes missing.
- Import and export: a UTF-16 `.conf` file with a byte-order mark is read like UTF-8, and a file in any other encoding is refused with "This file is not UTF-8 text". Export All still writes a ZIP that WGEX can import again.

### Changed

- Mac: the setup step for secure install no longer says that no other app can change WGEX afterwards. It says that this is made harder, and names the two ways that remain.
- iPhone and iPad: **Connect now** and **Try Again** ask before they turn off another running tunnel, and **Add and Activate** asks again if a different tunnel is running by the time you agree.

### Security

- Mac: no connection outlives the rule that allowed it. When a sign-in window closes, a rule is withdrawn or the service is updated, the connections it had let out are ended, also those an older service's rules left behind.
- Mac: there is no sign-in window while Lockdown is on, and only the app can open one; the command line and root cannot.
- Mac: with Lockdown on, "allow IPv6 outside" holds only while the tunnel is connected.
- Mac: starting a tunnel whose kill switch is on, or switching between two tunnels, loads the blocking rules before anything else.
- Mac: excluded host names are looked up through the tunnel's own DNS, so the network you are on cannot choose what leaves the tunnel. A tunnel without a DNS server still asks the local network, and the page says so.
- Mac: "kill switch: on" is said only when the packet filter was measured to enforce it. Another program's rule ahead of WGEX's, and a packet filter that is off, are named as the reason that protection is unknown. Neither keeps a tunnel from being deactivated.
- Mac: an excluded host name can no longer resolve to one of the tunnel's own server addresses, or to an IPv4 link-local address, and so take that address out of the tunnel.
- Mac: with System DNS, a local network DNS server that only the tunnel's configuration lists is no longer added to the rules for name lookups.
- Mac: a `wgex` request that waited in the queue can no longer be approved after the command has given up, because the two minutes now include the wait.

### Fixed

- Mac: the main window could look empty before the first tunnel was added and while it asked for the kill switch choice, because its content was laid out taller than the window. It now keeps to the window.
- Mac: an `MTU` above 1420 in a configuration is used on a network whose frames are large enough for it. Without an `MTU` line it stays at 1420 or less.
- Mac: the first-connection test no longer fails a quiet tunnel that carries only IPv6. It sends its one-byte datagram into a range of that tunnel.
- iPhone and iPad: a VPN configuration that you deleted or changed in Settings during a save is no longer created again or replaced when WGEX was ended before it had undone that save.
- iPhone and iPad: if another tunnel came up while the tunnel list or a tunnel page asked to turn one off, agreeing no longer turns off the new one; WGEX asks again with its name.
- Mac: preferences that cannot be read at launch are no longer overwritten with the defaults shown meanwhile. Nothing is saved until they can be read again, and a damaged preferences file is kept as `mac-preferences.json.unreadable`.
- Exported key files (single tunnel and archive) no longer keep access-control entries inherited from the folder they are saved in, so their 0600 mode means owner-only.
- Mac: opening a `.conf` file while WGEX was starting could review it before the saved tunnels were read, so no warning came and it was added beside a tunnel of the same name. Adding now waits for the saved tunnels, and an open review follows every change to them.
- Mac: the status no longer says system lookups use the tunnel while a resolver for some domains points at another network connection.
- Mac: a tunnel is no longer still called healthy after the answer behind that has expired.
- Mac: a server that has just been added or replaced is no longer reported lost because of packets sent to the old one.
- Mac: the first-connection test no longer passes a tunnel that carries all traffic when its DNS server gives no usable address and no web request got through. With split DNS, such an answer does not fail the test.
- Mac: the first-connection test no longer fails a working tunnel because the web reply arrived in pieces, tests only tunnels that came in through setup, shows only the tested tunnel's handshake, and **Cancel Test** also counts during its last check.
- Mac: a start or stop that takes long, for example because of hooks, no longer makes the app give up and drop its connection to the service.
- Mac: `wgex down` sends the stop at once, without first reading the status, which could fail.
- Mac: the app asks the service for live updates again after being refused them, and an older connection attempt that fails no longer closes a newer connection.
- Mac: a late or failed step no longer disturbs what came after it: a slow stop leaves the next tunnel's server addresses alone, and **More Time** is not cut short by the first deadline of the sign-in window.
- Mac: an on-demand change whose clean-up failed is no longer reported as done, and on-demand no longer keeps trying to connect while WGEX is being updated or removed.
- Mac: a settings change no longer overwrites a newer value, such as Lockdown being on, and a startup choice is saved to the tunnel it was made for.
- Mac: saving a tunnel in the editor is refused if the tunnel was changed meanwhile by another copy of WGEX, instead of writing over that change.
- Mac: removing WGEX's data is no longer undone by the app creating its command line request folder again.
- Mac: a failed read of the service's saved data is reported as an error, not taken as fewer files, and data written by a newer version is reported as such and left alone.
- Mac: hook time limits no longer move when the clock is corrected.
- Command line: `wgex signin status` and `extend` exit with 12, and `end` no longer says none was open, when it is not known whether a sign-in window is open.
- Command line: `wgex list` shows on-demand as unknown, not off, when the service cannot say.
- iPhone and iPad: a tunnel stopped or removed outside WGEX, or restarted, no longer keeps an old status, counters or exclusions.
- iPhone and iPad: the reason for a failed start is no longer lost, and a slow server name lookup no longer uses up the time for a server written as an IP address.
- iPhone and iPad: a change being saved to the system's VPN settings no longer undoes a newer selection, edit or deletion, including one made in the Settings app.
- iPhone and iPad: a working split tunnel is no longer reported as failed by the first-connection test.
- iPhone and iPad: a scan result that arrives after you leave the scan page no longer replaces your current import, and files queued behind a refused one are imported next.
- iPhone and iPad: **Save** in **Edit as Text** now says what is wrong with the Wi-Fi network list instead of seeming to do nothing.
- Mac: **Hide Keys** no longer brings back the old key over one you have just typed in **Edit as Text**.
- Mac: in the tunnel editor, an address you typed in Allowed IPs is no longer removed by a later DNS change, and a bad search domain marks the Search Domains field.
- Mac: importing a tunnel now shows its DNS search domains before you add it, and warns when its DNS lines name no server.
- Import and export: an export with comments that had to be cleaned no longer fails its own check, **Save** is blocked before a tunnel grows too long to import again, and an exclusion that repeats the server's name with a final dot is caught.
- Mac: setup no longer forgets earlier imports when you import another tunnel after reopening the app.
- Mac: a saved tunnel that cannot be read is no longer treated as missing, and one from an older version that would grow too large when updated is kept as it is, also on iPhone and iPad.
- Mac: the diagnostics export stays within what the service can send, shows **Done** to VoiceOver after saving, and no longer opens a save panel after you dismiss it.
- Mac: the licence notices name the copyright holder of WireGuard Go, also in the iPhone and iPad app.

### Documentation

- Added a user guide for the Mac and the iPhone and iPad apps (`docs/guide.md`), written from the strings the apps show.
- Corrected the overview, support matrix, threat model, Mac screens page and updates page: the Mac app is a menu bar app by default, the Mac download has an update check that can be turned off, and a Mac tunnel can convert or run hook lines after consent.

## [2026.12.0] - 16 December 2026

First tagged pre-alpha, on calendar version numbering.

### 26 October 2026

- First packet through the macOS daemon in the lab guest (macOS 26.6.2, Lab build): app Connect → daemon → kill switch → Linux peer, clean teardown.
- Fixed on the way: pfctl `Token : N` and `-s References` table parsing on macOS 26, rule loads with `-o none`, idle status heartbeat, one shared secret store, imported secret references, clock-based install revisions, wrapping-key provisioning in the lab, secure install grant lifetime.
- Audit and cleanup: dead code removed (placeholder views, `RateSampler`, `WGEXEngineStub`, `ProviderMessageKind`, `LabPendingNetworkAdapters`, unused health helpers, two unused C shims), `BundleLayout` split out of the macOS-only `CodeIdentity` so the Mac backend package builds in the iOS/tvOS matrix again, stray SwiftPM build directories and committed bytecode removed, public docs regenerated from the plan, README status corrected. Findings and the revision 3 plan live in the private plan repository.

### Added

- Repository layout, MIT licence, pinned toolchain (`Toolchain.lock`).
- `just doctor` toolchain check and `just lint` gate with linter self-tests.
- pre-commit configuration and an opt-in pre-push hook running `just check`.
