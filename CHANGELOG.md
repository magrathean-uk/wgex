# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions are calendar versions (`YYYY.M.N`).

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
- iPhone and iPad: **Pause for Sign-In** on a tunnel with the kill switch on. It turns the kill switch off for two minutes so a hotel or airport sign-in page can load, and turns it back on when the time is up (while WGEX is open), at **End Now**, or the next time WGEX runs; a notification says when it is still off. It is not offered while always-on lockdown is on.
- iPhone and iPad: import several `.conf` or ZIP files at once (up to 64 files and 1,024 tunnels), drag files onto the app on iPad, and delete the imported files afterwards, one choice per file.
- iPhone and iPad: a configuration that lacks an address, a server or an AllowedIPs range can be added and finished later in the editor. It is listed as **Needs finishing** and cannot be switched on until then, as on the Mac.

### Changed

- iPhone and iPad: there is one control called **Kill switch**, in place of "Force all traffic". While a change to it waits for the tunnel to restart, or a sign-in pause is open, it is not shown as simply on. The editor refuses port exclusions there.

### Security

- Mac: no connection outlives the rule that allowed it. When a sign-in window closes, a rule is withdrawn or the service is updated, the connections it had let out are ended, also those an older service's rules left behind.
- Mac: there is no sign-in window while Lockdown is on, and only the app can open one; the command line and root cannot.
- Mac: with Lockdown on, "allow IPv6 outside" holds only while the tunnel is connected.
- Mac: starting a tunnel whose kill switch is on, or switching between two tunnels, loads the blocking rules before anything else.
- Mac: excluded host names are looked up through the tunnel's own DNS, so the network you are on cannot choose what leaves the tunnel. A tunnel without a DNS server still asks the local network, and the page says so.
- Mac: "kill switch: on" is said only when the packet filter was measured to enforce it. Another program's rule ahead of WGEX's, and a packet filter that is off, are named as the reason that protection is unknown. Neither keeps a tunnel from being deactivated.

### Fixed

- Exported key files (single tunnel and archive) no longer keep access-control entries inherited from the folder they are saved in, so their 0600 mode means owner-only.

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
