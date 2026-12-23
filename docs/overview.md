# Overview

WGEX is a WireGuard client for Apple devices. It is free and open source. The source is public so that anyone can check what it does; builders use their own Apple accounts (see the [build guide](build.md)).

## Product rules

- **Standard WireGuard `.conf` only.** The importer reads the standard format (`WgQuickParser`). Fields it cannot honour are reported by name, not guessed. WGEX's own exclusions travel in a comment line that other WireGuard apps ignore. A file saved as UTF-8, or as UTF-16 with a byte-order mark, is read the same way. As in the stock client, empty items in a list add nothing, `ListenPort = 0` is no fixed port, host names and search domains may have underscores, and the sections may come in any order. On the Mac a valid file that lacks an address, a server or a server's `AllowedIPs` is added as a tunnel to finish and is never connected from the review; a file with no private key, an `MTU` that is not a number, or a non-standard variant such as AmneziaWG is refused. An `MTU` is never otherwise a reason to refuse: a value the tunnel can apply is kept (a warning outside 1280 to 1500), and one it cannot is replaced by the nearest usable value with the original line kept. Bytes that are not UTF-8 in a comment are replaced in the saved copy with a warning; keys and values must be UTF-8. A tunnel that routes all IPv4 and has no IPv6 address blocks IPv6 without asking. A Mac folder is read as the `.conf` and ZIP files directly inside it, with a ZIP's limits.
- **Hooks are off by default.** `PreUp`, `PostUp`, `PreDown` and `PostDown` lines are classified, kept verbatim and never run (`HookClassifier`, `TunnelProfile.hooks`). On the Mac the review offers **Convert**, which replaces lines that only set DNS or routes with native settings (`HookConversion`), and **Run anyway**, which needs administrator authentication and a consent pinned to the exact hook text (`hooksConsentHash`, `HookConsentStore`). Only a consented tunnel runs hooks, as root through `/bin/sh` in the daemon (`HookService`, `HookShell`). Any change to the text withdraws the consent. iPhone and iPad never run hooks.
- **No telemetry.** No accounts, analytics or crash reports. Network use is the tunnel itself and what setting it up needs, plus two other things. The first connection of a tunnel brought in through the setup guide runs a self-test that contacts `captive.apple.com` (see the [privacy policy](privacy.md)). A signed Mac release with an update feed checks for updates and downloads them, which can be turned off (see [updates](updates.md)).
- **English only.** Strings are in English; there is no localisation.
- **Free, open source.** MIT licence. No paid tier, no provided servers.
- **Native platform controls.** System menus, toolbars and controls; state is said in words.

## What ships today

| Platform | Status |
|---|---|
| macOS 26 | A menu bar app (no Dock icon unless you turn it on) plus a root launch daemon (`WGEXDaemon`) that owns the tunnel, routes, DNS and a `pf` kill switch. The kill switch is a per-tunnel option, **off by default**. |
| iPhone and iPad (iOS 27) | App plus a packet tunnel provider (NetworkExtension). The kill switch maps to `includeAllNetworks`. |
| Linux | **Paused.** A service contract, Linux helpers and `wgexctl` exist; there is no daemon entry point, so nothing runs. |
| Apple TV (tvOS 27) | **Parked.** The target and a shared provider build, but a release build of the app has no tunnel: it says so on every screen, and its connect, add, edit and pairing actions are switched off. |

See the [support matrix](support-matrix.md) for detail and the [architecture](architecture.md) for how the parts fit.

## Status

Pre-alpha. There is no public notarised release yet. The Mac app has an update check for the download, which only a signed release build with a configured feed has ([updates](updates.md)). Builders compile and sign it themselves.

For how to use the apps, see the [user guide](guide.md).
