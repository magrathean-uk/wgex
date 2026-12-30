# The `wgex` command line tool

`wgex` is the Mac app's command line tool. It lives inside the app at `WGEX.app/Contents/Helpers/wgex`. **General** in the app's settings shows its path with **Copy Path**, and the one line that links it into `/usr/local/bin`:

```
if [ -e '/usr/local/bin/wgex' ] || [ -L '/usr/local/bin/wgex' ]; then echo '/usr/local/bin/wgex already exists; nothing changed'; else sudo mkdir -p '/usr/local/bin' && sudo ln -sh '/Applications/WGEX.app/Contents/Helpers/wgex' '/usr/local/bin/wgex'; fi
```

The line does nothing if `/usr/local/bin/wgex` already exists in any form (a file, a folder or a link, including a link to a folder), and `ln -sh` never follows such a link, so nothing is replaced and nothing is created inside another folder as the administrator. WGEX does not create the link itself: that needs an administrator, and the app's administrator approval is for the background service only.

Every command accepts `--json` for machine output. Human output is short and plain.

An error goes to standard error, so `wgex export Office > office.conf` with a mistyped name shows the error in the terminal and leaves the file empty. A report stays on standard output even when it ends badly: `status`, the state after `down`, `doctor` and the review of `import`. With `--json` everything is on standard output, errors too (`"error"` holds the name). Check the exit code in either case.

## Text in the output

Names and paths in the output come from files that may not be yours. Control, format (including bidirectional and zero-width), line-separator and paragraph-separator characters are shown as `?` in text, and written as `\u` escapes in `--json`.

## Tunnels by name

A command that takes a `<tunnel>` accepts the tunnel's **exact name** or its **UUID**. A name is matched exactly (capital letters count). A name that two tunnels share is refused, with their UUIDs listed, and so is a UUID that is also the name of another tunnel. While some saved tunnel cannot be read by the tool, names are not trusted at all: use the UUID. A name that starts with a dash is reached by its UUID.

## Commands

| Command | What it does |
| --- | --- |
| `wgex list` | Name, UUID, state, kill switch and on-demand for every saved tunnel. State is `connected`, `idle`, another phase while the tunnel is changing, or `unknown` when the background service does not answer. On-demand is then `unknown` too; in `--json`, `daemonReachable` is `false` and an `onDemand` of `false` says nothing. |
| `wgex status` | Phase and protection of the active tunnel, with the next step. It prints `kill switch: on` only when the service has verified a blocking policy in force now (not while a sign-in window is open, nor when verification failed or protection is unknown); `--json` carries `killSwitchActive` (null from an older service). A line `left out, also used by this network:` (in `--json` the list `localNetworkOverlaps`) names ranges of the tunnel that the network this Mac is on uses too. A DNS server of the tunnel in such a range cannot be asked. |
| `wgex doctor` | The version and build of this tool and of the background service, the service's state and secure install. A service that runs but is from another version of WGEX is named as that (`protocol` or `appTooOld`), with what to do, and not as unavailable; its own version is then `unknown`. `downgradeDetected` means that a newer WGEX has already run on this Mac: install that version or a newer one. |
| `wgex up <tunnel>` / `wgex down [tunnel]` | Ask for a start or a stop. A start is a request, not proof of protection; `wgex status` shows that. |
| `wgex on-demand <tunnel> on\|off` | Arm or disarm connect on demand. |
| `wgex boot-intent <tunnel> on\|off` | Start before login. |
| `wgex killswitch <tunnel> on\|off` | Turn the tunnel's kill switch on or off. The running app makes the change: `on` at once, `off` after you approve a prompt there (see below). |
| `wgex export <tunnel> [--out FILE]` | Write one tunnel **without** its private key or preshared keys, in the text the app's "share without keys" gives (keys appear as placeholders). With `--out`, to a new file that is never replaced; without, to standard output. No app needed. |
| `wgex export <tunnel> --with-keys` | Ask the running app to open its own export sheet for that tunnel. The app first asks whether to open it, naming the tunnel (**Cancel** is the default). You then choose the file and confirm the keys in the sheet; the command writes nothing and names no path. |
| `wgex export --all` | Ask the running app to open its Export All flow. Same: the app asks first, and you finish there. |
| `wgex import FILE.conf\|FILE.zip [--dry-run]` | Review a file with the app's own rules, then hand it to the running app. `--dry-run` prints the review and stops. |
| `wgex signin status\|extend\|end` | The sign-in window (the app's menu says "Sign In", its setting "Sign-in window"; the command uses the one word `signin`, as the other commands use `on-demand` and `boot-intent`). `status` prints whether a window is open, the seconds left and whether it was extended. `extend` asks for the one extension, as **More Time** does; it never opens a window, and the command line cannot open one (only the app, for the owner at the console, may). `end` closes the window. These go straight to the background service, which checks them itself (the tunnel's owner, at the console); the app need not be running. |
| `wgex cutover start <tunnel> --confirm-within <60s..60m>`, `confirm`, `abort`, `status` | A bounded trial of a tunnel with rollback. Each prints the state and, while a trial is armed, its deadline. If the service does not answer, see [below](#if-the-service-does-not-answer-during-a-trial). |
| `wgex uninstall [--purge] [--yes]` | Remove the background service. |

### If the service does not answer during a trial

A trial that is not confirmed ends by itself at its deadline, and the service undoes one that was not confirmed each time it starts. So the way out is to start the service again, in this order, until the network is back:

1. `wgex cutover abort`
2. `sudo /bin/launchctl kickstart -k system/<daemon>`, with the name that `wgex doctor` prints after `daemon:`. This ends the service, hung or not, and starts it again.
3. Restart the Mac. Routes, DNS settings and packet filter rules of WGEX do not survive a restart, and the trial's tunnel does not start again.

If the service cannot start at all, these two commands take it out and lift its blocking until the next restart. They switch the kill switch and Lockdown off, so traffic is no longer protected:

```
sudo /bin/launchctl bootout system/<daemon>
sudo /sbin/pfctl -a com.apple/wgex -F all
```

The command prints the first three steps only when the service did not answer or could not finish the rollback.

### What `signin` prints

`wgex signin status` prints `no sign-in window is open`, or `sign-in window open; 87 seconds left; extended: no` (`yes`, or `unknown` from a service that does not report it). With `--json`: `{"open":false}`, or `open`, `secondsLeft`, `expiresAt` and `extended` (true, false or null). When the service has not confirmed the protection, or its last check is too old, nobody can say whether a window is open: `status` and `extend` then print `protectionUnknown` and exit 12 (`"open":null` with `--json`), and `extend` asks for nothing. `wgex signin extend` prints `extended` and the same line with the time the service granted, which can be less than a full window because the service applies its own limit. With no window open it prints `noSignInWindow`, and after the extension has been used `alreadyExtended`; both exit 10 and nothing changes. If the background service is older than this tool and cannot say whether the window was extended, it prints `serviceTooOld`, exits 17 and asks for nothing. Under Lockdown there is no window to extend: it prints `lockdownOn` with "Lockdown is on, so there is no sign-in window. Turn Lockdown off to sign in to this network, then turn it back on." and exits 10; nothing changes. A fault while extending keeps its own status, for example 12 when protection cannot be confirmed. `wgex signin end` always asks the service to close the window. It prints `sign-in window closed`, or `no sign-in window was open`, or `close accepted` when the state before could not be read (`result` is `closed`, `notOpen` or `closeAccepted`), and the protection that follows. A window that ends on its own, or an `end` with none open, is not an error.

### What import prints

For each configuration in the file: **ready** (it would be added), **ready, added as "Name 2"** (the name is in use, so a number is added, as Add All does), or **cannot be added** (with the errors). Under each, `warning:` lines say what the review says: a missing DNS line, hook lines that are kept but never run, settings that are not supported, an IPv6 choice. `note:` lines say that a saved tunnel has the same name or private key; the app then offers Replace or Add as a new tunnel, or, for an unfinished file that would replace a complete tunnel, only Add. Messages are fixed phrases; the file's own text and keys are never printed. A file that lacks an `Address`, a `[Peer]` or a peer's `AllowedIPs` is **ready** with a `warning:` line ("Needs an address before it can connect." and the like): the app adds it as a tunnel to finish. A file saved as UTF-16 with a byte-order mark is read like UTF-8. Comments may hold any bytes: one `warning:` line says a comment had characters that are not plain text (they are replaced in WGEX's saved copy). A setting whose key or value is not UTF-8 text is an error that names the line. An `MTU` never stops an import: a value outside 1280 to 1500 gets a `warning:` line that says it is unusual and kept as written, or that WGEX will use a different value. A full IPv4-only tunnel blocks IPv6 by default and a `warning:` line says so. A file with no private key, or a non-standard variant such as AmneziaWG, is **cannot be added**. A file over 256 KiB, an archive over its limits, or a file that is not a configuration is named and refused. The limits are the app's: they come from the same parser and archive reader.

### Keys and exporting

Keys leave WGEX only through the app's own export screens, never through the command line. `wgex export` on its own, and with `--out`, never contains a private key or a preshared key. `--with-keys` and `--all` write nothing and accept no `--out` or `--stdout`: they only ask the app to open its export sheet (or Export All) and exit 0 once the app has opened it. The app asks first: "A program on this Mac asked to export “NAME” with its keys.", with **Cancel** as the default button, because it cannot tell your command from another program. What you export in the sheet is up to you, with the app's own save panel and keys confirmation; the sheet names the tunnel and suggests `<name>.conf`. If you choose Cancel, or close the sheet without exporting, WGEX ignores further open-export requests for ten minutes (the command says `declinedRecently`, exit 10).

`--out` creates the file exclusively: an existing file, or a link at that name, is never replaced.

### Why some commands go through the app

Tunnels are saved by the app, and their keys are in your Keychain under the app's access group. The command line tool has no access to either, and it never writes a second copy of a key. So:

- `list`, name lookup, `export` without keys and `import --dry-run` read the saved tunnels' public documents, read-only. They write nothing (apart from the export file you name), migrate nothing and take no lock.
- `import`, `export --with-keys`, `export --all` and `killswitch` are done by **the running WGEX app**. If the app is not running the command stops with exit 3 and does nothing.
- `import` opens the file in the app's review sheet, where you choose **Add**. Nothing is saved before that.
- `killswitch <tunnel> on` is applied at once (turning protection on needs no approval). `killswitch <tunnel> off` shows one alert in the app: "A program on this Mac asked to turn off the kill switch for “NAME”." with **Cancel** as the default button. It does not claim that your command asked, because the app cannot know who wrote the request. After you cancel, further `off` requests are ignored for ten minutes. A request that arrives while an alert is showing is answered busy at once. When the command stops waiting, after two minutes, the alert closes by itself and nothing changes; that is not a refusal. After a "done", the command reads the saved tunnel again and reports what is actually stored; if it does not match (a program answered on the app's behalf), it exits 25.
- The app reads the tunnel again after you approve and changes only its kill-switch setting, so an edit or import that finished meanwhile is never overwritten. If the tunnel was renamed or an import or save is running, the answer is busy and nothing changes.

The command line leaves a small request (an action, a tunnel identifier or "all", on or off; no key, no path, no text) in a private folder, `~/Library/Application Support/WGEX/cli-requests`, readable and writable by you only, and waits up to two minutes for the app's answer. A request that is not answered is withdrawn. Any program running as you could write there as well, which is why the app orders requests by the file system's own times, ignores requests older than two minutes, looks at no more than four at a time, shows one prompt at a time, and never writes a key because a request asked.

### Not under sudo

`import`, `export`, `killswitch` and `list`, and any command that looks a tunnel up by name, refuse to run as root (`runWithoutSudo`, exit 2): under sudo the tool would read root's saved tunnels and spool, not yours. A UUID given to `up`, `down` and the like still works.

## Exit codes

| Code | Error name | Meaning for a script |
| --- | --- | --- |
| 0 | | Done. |
| 1 | `daemonUnavailable` | The background service is not answering. Open WGEX, then try again. |
| 2 | `usage`, `runWithoutSudo` | The command line is wrong, or the command refuses to run under `sudo`. |
| 3 | `secretsUnavailable`, `appNotRunning` | WGEX is not running (`import`, `export --with-keys`, `export --all`, `killswitch`), or `up` found no app to hand over the secrets (also `secretsHandoffDisconnected`: the app went away mid-request). Open WGEX. |
| 4 | `unauthorised` | Authorisation refused. Also `downgradeDetected`, `appTooOld` and `secureInstallRequired`: open WGEX to update or finish the install. `appTooOld` means that this tool is older than the background service. |
| 5 | `recovering` | The service is recovering from a restart. Try again in a few seconds. |
| 6 | `anotherTunnelActive` | `wgex up` was refused because another WGEX tunnel is running. Run `wgex down` first. |
| 7 | `invalidConfiguration` | The tunnel's settings cannot be used for this. Also `multipleBootProfiles` (only one tunnel may start before login) and `onDemandNotConfigured` (the tunnel has no on-demand rules to arm). Fix it in the app. |
| 8 | `timedOut` | The app or the service did not answer in time. Also `underlayResolverNoAnswer`. Try again. |
| 9 | `engine` | The WireGuard engine failed, for example because another program already uses the tunnel's fixed listen port. The background service itself is running; the **Log** page has the cause. |
| 10 | `declined`, `cancelled` | Declined, in the terminal or in the app, or ignored for ten minutes after a refusal in the app (`declinedRecently`); or a start or stop that a later request replaced; or `signin extend` found no window open (`noSignInWindow`) or the extension already used (`alreadyExtended`); or `signin extend` under Lockdown (`lockdownOn`, `captiveLockdown`). Nothing changed. |
| 11 | `profileNotFound` | The service has no tunnel with that UUID. Run `wgex list`. |
| 12 | `protectionUnknown` | Protection or stop result unknown, or `signin status` and `signin extend` could not tell whether a sign-in window is open. Run `wgex status`. Also `canaryFailed`, `earlierPassRule` (another program's packet filter rule lets traffic through first), `captiveUnavailable`, `captiveDNSFailed`, `captiveRoutesFailed` and `captivePolicyFailed`. |
| 13 | `busy` | The service is busy with another change, or a cutover trial is armed (`cutoverArmed`, `cutoverTrialChanged`). Try again. |
| 14 | `staleGeneration` | The state changed while the request was on its way. Run `wgex status`, then try again. |
| 15 | `rateLimited` | Too many requests too fast. Wait, then try again. |
| 16 | `storeUnreadable`, `system` | The saved tunnels could not be read (`import`, `list`, name lookup), or any other failure with no more specific name. Use the UUID, or open WGEX. |
| 17 | `protocol` | The tool and the background service do not understand each other, usually because the service is from another version of WGEX: open the app to finish the update. Also `signin extend` when the service is too old to say whether the window was extended (`serviceTooOld`). |
| 18 | `revisionConflict` | The tunnel was changed while the request was running: read it again and repeat. Also: stop accepted but teardown incomplete. Repeat `wgex down` until `wgex status` says idle. |
| 19 | `uninstallFailed` | An uninstall cleanup step failed. The message names it. Run the command again. |
| 20 | `resultUnknown` | The uninstall result is unknown. Run it again. |
| 21 | `tunnelNotFound` | No such tunnel, or no such file. |
| 22 | `tunnelAmbiguous`, `nameUnreliable` | A name matches more than one tunnel, a UUID is also another tunnel's name, or a name cannot be trusted because some saved tunnel cannot be read here. Use the UUID. |
| 23 | `outputExists`, `outputFolderMissing`, `outputFailed` | A file could not be read, is too large, or the output file already exists or its folder is missing. |
| 24 | | Import refused: nothing in the file can be added. |
| 25 | `answerMismatch`, `noAnswer`, `unexpectedAnswer`, `spoolUnsafe` | The app could not do it (busy, failed), did not answer in time, or its answer did not match what is saved. |
| 26 | `anotherVPNActive` | The service refused to start because another VPN, or the official WireGuard app, seems to be connected. The JSON has a fixed `message` and `nextStep`: turn the other VPN off first, then try again. Nothing was changed. `wgex status` shows the same as the `failure` of a failed phase; for other causes it shows the name alone, such as `engine` or `secretsUnavailable`. |

`wgex` with no arguments or an unknown one prints the usage and exits 2.
