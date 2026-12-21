# Overview

WGEX is a WireGuard client for Apple devices. It is free and open source. The source is public so that anyone can check what it does; builders use their own Apple accounts (see the [build guide](build.md)).

## Product rules

- **Standard WireGuard `.conf` only.** The importer reads the standard format (`WgQuickParser`). Fields it cannot honour are reported by name, not guessed. WGEX's own exclusions travel in a comment line that other WireGuard apps ignore.
- **Hooks are off by default.** `PreUp`, `PostUp`, `PreDown` and `PostDown` lines are classified, kept verbatim and never run (`HookClassifier`, `TunnelProfile.hooks`). On the Mac the intended choices are to **convert** a hook to a native setting (DNS, `AllowedIPs`, exclusions) or to **run it anyway** after consent, pinned by `hooksConsentHash`. Today the classification and the consent pin exist; the convert action and the run-anyway runner do not, so no hook runs.
- **No telemetry.** No accounts, analytics, crash reports or update check. Network use is the tunnel itself.
- **English only.** Strings are in English; there is no localisation.
- **Free, open source.** MIT licence. No paid tier, no provided servers.
- **Native platform controls.** System menus, toolbars and controls; state is said in words.

## What ships today

| Platform | Status |
|---|---|
| macOS 26 | App plus a root launch daemon (`WGEXDaemon`) that owns the tunnel, routes, DNS and a `pf` kill switch. The kill switch is a per-tunnel option, **off by default**. |
| iPhone and iPad (iOS 27) | App plus a packet tunnel provider (NetworkExtension). The kill switch maps to `includeAllNetworks`. |
| Linux | **Paused.** A service contract, Linux helpers and `wgexctl` exist; there is no daemon entry point, so nothing runs. |
| Apple TV (tvOS 27) | **Parked.** The target and a shared provider build, but a release build of the app uses an unwired backend and reports protection as unknown. |

See the [support matrix](support-matrix.md) for detail and the [architecture](architecture.md) for how the parts fit.

## Status

Pre-alpha. There is no public notarised release and no update mechanism. Builders compile and sign it themselves.
