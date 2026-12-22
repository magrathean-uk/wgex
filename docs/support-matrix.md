# Support matrix

Each cell was checked against the code on `main`. "Not wired" means the code exists but no shipping path reaches it.

| | macOS 26 | iPhone, iPad (iOS 27) | Apple TV (tvOS 27) | Linux |
|---|---|---|---|---|
| State | Ships (pre-alpha) | Ships (pre-alpha) | Parked | Paused |
| Tunnel runs in | Root launch daemon (`WGEXDaemon`), engine embedded | Packet tunnel provider (`PacketTunnelProvider`) | Same provider source, not wired to the app | Nothing: no daemon entry point |
| Kill switch | `pf` anchor, per tunnel, off by default | `includeAllNetworks`, per tunnel, off by default | None | None |
| Lockdown | Daemon-wide, off by default | Per-tunnel option | None | None |
| Sign-in window | Yes (default two minutes) | No | No | No |
| Connect on demand | Yes (ADR-030) | Yes | Not wired | No |
| Import | `.conf`, clipboard, ZIP, folder | `.conf`, ZIP, QR, paste | Paste only; fake backend | `wgexctl` connects only profiles already registered |
| Hooks | Off by default; **Convert** or **Run anyway** (administrator consent, pinned to the text) | Never run | Never run | Linux-only hook lines are classified, never run |
| Command line | `wgex` (`status`, `doctor`, `list`, `up`, `down`, `on-demand`, `boot-intent`, `killswitch`, `signin`, `import`, `export`, `cutover`, `uninstall`; [details](command-line.md)) | None | None | `wgexctl status`, `connect`, `disconnect` |
| Transport | Plain UDP | Plain UDP | Plain UDP | Plain UDP |
| Updates | Sparkle check in a signed release build with a feed; can be turned off; none in Debug or Lab builds ([updates](updates.md)) | Builder's own install | None | None |

Notes:

- The Mac app is a menu bar app by default: no Dock icon unless **Show WGEX in the Dock** is on (`LSUIElement` in `Apps/WGEXMac/Info.plist`, `MacLaunchPresentation`).
- Floors come from `project.yml`: macOS 26.0, iOS 27.0, tvOS 27.0, Apple silicon only.
- Relay transports are a settings flag, off by default, with no transport behind it (`TransportSpec` has only `.udp`).
- Send to Apple TV pairing (`WGEXPairing`) is a tested library. No shipping app has a sender, and the TV receiver is not reachable while the TV backend is unwired.
- The Linux service contract and helpers live under `Engine/go/wgexd`; the unit file is `Daemon/Linux/wgexd.service`. `wgexctl` is `Engine/go/cmd/wgexctl`.
