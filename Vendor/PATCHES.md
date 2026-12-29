# Vendor ledger (provenance and patches)

The third-party source files that WGEX adapted or read are not copied into this
repository. Each row below links to the file in its upstream repository at the
pinned commit, and records its SHA-256 there. The licence texts are copied:
each origin directory under `Vendor/` holds its licence text and our `NOTICE`.
`Tools/lint/notices.py` generates `THIRD_PARTY_NOTICES.md` from this file.
`python3 -I Tools/lint/notices.py --check` works offline. It checks every link
against the pins, the licence texts against their SHA-256, and that nothing else
lies under `Vendor/`. It does not fetch the upstream files.

`Status` is `adapted` when code in WGEX was adapted from the file, which then has
a row under Adaptations below, and `reference only` when none was. The check
compares the two, and it finds the row for every source file whose header says
`Adapted from`.

Rules:

- Code from another project is never copied without its licence and approval.
- Copyleft code is never copied (ADR-001).
- A file that is copied one day needs a row and a check again. Until the checker
  is changed for that, it refuses any source file under `Vendor/`.
- Commits are the full 40-character pins in the origin sections.
- To update a pin, change the commit in Origins and in the links, and record the
  new SHA-256 of each file. Change the commit in the origin's `NOTICE` too, copy
  the licence text again, and add a history row.

## Origins

| Directory | Repository | Full commit | Licence | Scope |
|---|---|---|---|---|
| `Vendor/wireguard-apple/` | https://github.com/WireGuard/wireguard-apple | `2fec12a6e1f6e3460b6ee483aa00ad29cddadab1` | MIT (WireGuard LLC) | value types, wg-quick and UAPI codecs only |
| `Vendor/wombat-vpn/` | https://github.com/ventz/wombat-vpn | `91af7c975719a6b51b2d5c3bb5d00e0d65bc6561` | MIT (Ventz Petkov) | parser, statistics, key type, tests, QR import, on-demand rules |
| `Vendor/firezone/` | https://github.com/firezone/firezone (`swift/apple/` only) | `3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7` | Apache-2.0 (Firezone, Inc.) | NetworkExtension manager seam and its tests |

## Source files (upstream, not copied)

| File | Upstream link | Licence | Destination package | Status | SHA-256 (at the pinned commit) |
|---|---|---|---|---|---|
| `wireguard-apple/Sources/WireGuardKit/Endpoint.swift` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/Sources/WireGuardKit/Endpoint.swift) | MIT | WGEXCore (reference for ADR-007 parser, P2-03) | reference only | `be390401630e0c7a16c854860d049a7653b1c699f325bc2dff55e53f041b2b63` |
| `wireguard-apple/Sources/WireGuardKit/IPAddressRange.swift` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/Sources/WireGuardKit/IPAddressRange.swift) | MIT | WGEXCore (P2-02, P2-03) | reference only | `aa4e91cf6a0835876cf219b2dff94dca8fceeb2c564dcd8090caa82c7d99c0c8` |
| `wireguard-apple/Sources/WireGuardKit/DNSServer.swift` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/Sources/WireGuardKit/DNSServer.swift) | MIT | WGEXCore (P2-02, P2-03) | reference only | `2888ce2b67d5e75d9d6e6d24c24ea87a138c8fcb2c8de2551c04c95dafb84b68` |
| `wireguard-apple/Sources/WireGuardKit/IPAddress+AddrInfo.swift` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/Sources/WireGuardKit/IPAddress+AddrInfo.swift) | MIT | WGEXCore (P2-02) | reference only | `7b653341e42bba28d5be0ce8c75217624d239c1c57c59c20d09a128792fa2fa2` |
| `wireguard-apple/Sources/WireGuardKit/TunnelConfiguration.swift` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/Sources/WireGuardKit/TunnelConfiguration.swift) | MIT | WGEXCore (reference for TunnelProfile, P2-02) | reference only | `addabfa70af57430428157729c47b0f967dcae7ebfc7f3b655461d993141c1e4` |
| `wireguard-apple/Sources/WireGuardKit/InterfaceConfiguration.swift` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/Sources/WireGuardKit/InterfaceConfiguration.swift) | MIT | WGEXCore (reference for TunnelProfile, P2-02) | reference only | `a8d729360b9e34ca773dd949f7686e073818efe68960ac61d0a1e2a28e4ed11b` |
| `wireguard-apple/Sources/WireGuardKit/PeerConfiguration.swift` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/Sources/WireGuardKit/PeerConfiguration.swift) | MIT | WGEXCore (reference for TunnelProfile, P2-02) | reference only | `27c8b53b6c216adde1cd90663799ca1bdc5380630a3c95a0c62ee1cc351111b0` |
| `wireguard-apple/Sources/WireGuardKit/PrivateKey.swift` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/Sources/WireGuardKit/PrivateKey.swift) | MIT | reference only; ADR-005 uses CryptoKit, C x25519 code is not vendored | reference only | `64c5b742964949a4f78c3c0a86735badf62d18bd3d7da213888bf4c2884e7b4a` |
| `wireguard-apple/Sources/Shared/Model/TunnelConfiguration+WgQuickConfig.swift` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/Sources/Shared/Model/TunnelConfiguration+WgQuickConfig.swift) | MIT | WGEXCore (reference for parseWgQuick, P2-03) | adapted | `4868b4f3a4a6adcf3f644f54330a992612e62d14bfc814f3bb5d9229be8e97ff` |
| `wireguard-apple/Sources/Shared/Model/String+ArrayConversion.swift` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/Sources/Shared/Model/String+ArrayConversion.swift) | MIT | WGEXCore (P2-03) | reference only | `c9c30bf1524bed1360efc1cab375fd040a41621a2ba4e161114dd71baae89770` |
| `wireguard-apple/Sources/WireGuardApp/Tunnel/TunnelConfiguration+UapiConfig.swift` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/Sources/WireGuardApp/Tunnel/TunnelConfiguration+UapiConfig.swift) | MIT | WGEXCore (reference for UAPI codec, P2-05) | adapted | `cade59936971e7cd6155c09298676033135980d74fbf18c89b4bc1535e68a231` |
| `wombat-vpn/Packages/TunnelCore/Sources/TunnelCore/WgQuick.swift` | [upstream](https://github.com/ventz/wombat-vpn/blob/91af7c975719a6b51b2d5c3bb5d00e0d65bc6561/Packages/TunnelCore/Sources/TunnelCore/WgQuick.swift) | MIT | WGEXCore (adapted into parseWgQuick, P2-03) | adapted | `e4e5e99f832b2f6c25a8b1100c8d6720e9cc76fdf66d799fc36976d720b8f45d` |
| `wombat-vpn/Packages/TunnelCore/Sources/TunnelCore/RuntimeStats.swift` | [upstream](https://github.com/ventz/wombat-vpn/blob/91af7c975719a6b51b2d5c3bb5d00e0d65bc6561/Packages/TunnelCore/Sources/TunnelCore/RuntimeStats.swift) | MIT | WGEXCore (adapted into UAPIStatsDecoder, P2-05, P2-15) | adapted | `d3e7e23dfd65056f00a58d02b8449d236d01799e7e3c5e01a85ce7af1850a242` |
| `wombat-vpn/Packages/TunnelCore/Sources/TunnelCore/WireGuardKey.swift` | [upstream](https://github.com/ventz/wombat-vpn/blob/91af7c975719a6b51b2d5c3bb5d00e0d65bc6561/Packages/TunnelCore/Sources/TunnelCore/WireGuardKey.swift) | MIT | WGEXCore (key handling, P2-06) | reference only | `ffe35cfc411c36b14ab3876109552f40f551a60be29079691daf9d2ade40a53c` |
| `wombat-vpn/Packages/TunnelCore/Tests/TunnelCoreTests/WgQuickTests.swift` | [upstream](https://github.com/ventz/wombat-vpn/blob/91af7c975719a6b51b2d5c3bb5d00e0d65bc6561/Packages/TunnelCore/Tests/TunnelCoreTests/WgQuickTests.swift) | MIT | WGEXCore tests (adapted vectors, P2-03) | adapted | `b8134eb2ef136ec8b40771fda9d4a2a46bc64d9430b5d7a48ae82c7a75579496` |
| `wombat-vpn/Packages/TunnelCore/Tests/TunnelCoreTests/ReviewAndStatsTests.swift` | [upstream](https://github.com/ventz/wombat-vpn/blob/91af7c975719a6b51b2d5c3bb5d00e0d65bc6561/Packages/TunnelCore/Tests/TunnelCoreTests/ReviewAndStatsTests.swift) | MIT | WGEXCore tests (adapted vectors, P2-03, P2-15) | adapted | `efdf6519b5abcfbf002f39a1660814af1c9fde6b68dd1d00541494619ff15aed` |
| `wombat-vpn/App/Model/QRImport.swift` | [upstream](https://github.com/ventz/wombat-vpn/blob/91af7c975719a6b51b2d5c3bb5d00e0d65bc6561/App/Model/QRImport.swift) | MIT | WGEXProfileStore (bounded Vision QR decoding, P2-10) | reference only | `da0238cab8a32445a6ae6c1033211cd735477584272994427df5b05a6e03168c` |
| `wombat-vpn/App/Model/NERules.swift` | [upstream](https://github.com/ventz/wombat-vpn/blob/91af7c975719a6b51b2d5c3bb5d00e0d65bc6561/App/Model/NERules.swift) | MIT | WGEXPolicy (on-demand compiler reference, P2-11) | reference only | `e52b0b9f58cfe0c6c4626fcc5bb2aaa73f63deb86213022d9a9e933562153ad7` |
| `firezone/FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift` | [upstream](https://github.com/firezone/firezone/blob/3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7/swift/apple/FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift) | Apache-2.0 | WGEXBackendNE / WGEXNEClient (NEManagerClient seam, P1) | adapted | `87ef2b79ca8d6a9d71ee50f5cf0d840622b25229359f70f9649fd209bbb1f808` |
| `firezone/FirezoneKit/Tests/FirezoneKitTests/VPNConfigurationManagerTests.swift` | [upstream](https://github.com/firezone/firezone/blob/3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7/swift/apple/FirezoneKit/Tests/FirezoneKitTests/VPNConfigurationManagerTests.swift) | Apache-2.0 | WGEXBackendNE tests (P1) | adapted | `45b4419f711fa8d971d1d22e9c9c5c914cccca0f9f5aec71bca5277d67eca873` |

## Licence texts (copied)

| File | Upstream link | Licence | SHA-256 |
|---|---|---|---|
| `wireguard-apple/COPYING` | [upstream](https://github.com/WireGuard/wireguard-apple/blob/2fec12a6e1f6e3460b6ee483aa00ad29cddadab1/COPYING) | MIT | `7c8284cbf3bead1d4f9065dfd3474755364b061c4b7d1c21fb490f9c4bd1d955` |
| `wombat-vpn/LICENSE` | [upstream](https://github.com/ventz/wombat-vpn/blob/91af7c975719a6b51b2d5c3bb5d00e0d65bc6561/LICENSE) | MIT | `ed7078c356edb5175f794ea3f2264a4a656e16527544be769f21463bf44366bd` |
| `firezone/LICENSE` | [upstream](https://github.com/firezone/firezone/blob/3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7/swift/apple/LICENSE) | Apache-2.0 | `81651d7d700a9c13ea22d5a417d49b03699f364a5bf0c0d574e08ac0ce258358` |

## Go modules

Go dependencies live in `Engine/go/vendor/` (P0-05) and are covered by
`go-licenses report` in `Tools/lint/notices.py`, not by the tables above.
The notices also reproduce each distributed module's licence text and the Go
standard library's. Remote Swift packages (today only Sparkle, linked into the
Mac app) are not Vendor/ files: `notices.py` reads `Config/Package.resolved`,
fails for any pin with no entry in its `SWIFT_PACKAGES` table, and embeds the
licence copied unchanged into `Config/Licences/`. The
`golang.zx2c4.com/wireguard` pin (ADR-005) is recorded in `Engine/go/go.mod`;
pin bumps add a line to the history below after the pin-bump checklist in
`Engine/README.md`.

The licence file of `golang.zx2c4.com/wireguard` has no copyright notice, but the
headers of its source files do. The notices therefore give that line above the
licence text, which stays unchanged. It is separate from the `wireguard-apple`
notice, which covers other files and years. `GO_COPYRIGHTS` in `notices.py` holds
the line, and regenerating the notices fails unless it is the only copyright notice
in the module's files that the macOS, iOS and tvOS engine archives compile.

The Go modules below are reached only through test builds, or only on
Windows, and are not in the go-licenses report of the shipped engine.
`THIRD_PARTY_NOTICES.md` reproduces each licence text in full; the version and
licence here must agree with it.

| Go module | Version | Licence | Reach |
|---|---|---|---|
| `github.com/google/btree` | `v1.1.3` | Apache-2.0 | engine tests, and test support built with `-tags wgextest` |
| `golang.org/x/exp` | `v0.0.0-20261221221335-b60be12c2001` | BSD-3-Clause | engine tests, and test support built with `-tags wgextest` |
| `golang.org/x/time` | `v0.16.0` | BSD-3-Clause | engine tests, and test support built with `-tags wgextest` |
| `gvisor.dev/gvisor` | `v0.0.0-20261207201845-820ace4e285a` | Apache-2.0 (the licence file also carries an MIT grant and, for some files, a BSD-3-Clause one, both reproduced with it) | engine tests, and test support built with `-tags wgextest` |
| `golang.zx2c4.com/wintun` | `v0.0.0-20230126152724-0fa3db229ce2` | MIT | Windows builds only, never built by WGEX |

## Explicitly excluded (never vendor)

| Path or project | Reason |
|---|---|
| Wombat `Vendor/WireGuardKit` | carries the RNG-in-assert C code; optional engine and vendor files carry copyleft or OpenSSL terms |
| Firezone `elixir/` and anything outside `swift/apple/` | source-available Elastic-2.0 grant on elixir/; root Apache does not extend to it; server, telemetry and Rust engine out of scope |
| wireguard-apple MiniZip, C key code, Go bridge | separate provenance, RNG hazard, ADR-005 (bridge is WGEX-owned) |
| Passepartout, Partout, sing-box, UpVPN app, wg-quick, IVPN, NetBird, Mullvad | copyleft licences (ADR-001); reference only, reimplement |

## History

| Date | Change |
|---|---|
| 2026-10-25 | Initial vendoring (P0-06): 20 source files and 3 licence texts, no modifications. |
| 2026-12-23 | Ledger compared with the code: 8 source files are adapted, 12 are kept for reference only. A comparison of the 12 with every Swift file in `Apps/`, `Daemon/`, `Extensions/` and `Packages/` found no copied passage. Three files split out of `NEManagerClient.swift` got their own rows. |
| 2026-12-23 | Go module `golang.org/x/sys` moved to `v0.51.0` in `Engine/go` (with its vendored copy) and `Tools/testpeer`. The `golang.zx2c4.com/wireguard` pin is unchanged. |
| 2026-12-23 | Go module `golang.org/x/net` moved to `v0.65.0` in `Engine/go` (with its vendored copy) and `Tools/testpeer`; it raises `golang.org/x/crypto` to `v0.61.0`. The `golang.zx2c4.com/wireguard` pin is unchanged. |
| 2026-12-26 | Go modules in `Engine/go` (with its vendored copy) and `Tools/testpeer`: `golang.org/x/crypto` to `v0.62.0`, `golang.org/x/time` to `v0.16.0` and `gvisor.dev/gvisor` to `v0.0.0-20261207201845-820ace4e285a` on its `go` branch. Later gvisor commits move `tcpip.Address` to `net/netip`, which the `golang.zx2c4.com/wireguard` netstack does not compile against, so the pin stops before that change. That gvisor needs `go 1.27.4` and adds `golang.org/x/exp` (BSD-3-Clause, test builds only). Its licence file gained a BSD-3-Clause section. The `golang.zx2c4.com/wireguard` pin is unchanged. |
| 2026-12-26 | `wombat-vpn` moved to release `v1.4.15` and `firezone` to release `gui-client-1.5.23`. Changed upstream: `NERules.swift`, `ReviewAndStatsTests.swift`, `VPNConfigurationManager.swift` and its tests, copied verbatim. Nothing was ported: the changes belong to wombat's local-discovery setting and preshared-key review note, and to Firezone's managed-profile (MDM) repair, none of which WGEX adapts. |
| 2026-12-26 | The 20 source files left the repository. The licence texts and the pins stay, and each file is now linked at its pinned commit. Nothing in WGEX changed. |
| 2026-12-29 | The headers of `golang.zx2c4.com/wireguard` at the pinned commit were compared with its notice. In each Apple build (`GOOS=darwin` and `GOOS=ios`), 40 of the 44 module files carry `Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.`; the other 4 carry no notice. The generated notices now give that line. The pin is unchanged. |

## Adaptations

An upstream file is named as in the table of source files, which links to it and
gives its SHA-256. WGEX destination files are paths in this repository.

| Upstream file | Commit | WGEX destination file | Changes |
|---|---|---|---|
| `wombat-vpn/Packages/TunnelCore/Sources/TunnelCore/WgQuick.swift` | `91af7c975719` | `Packages/WGEXCore/Sources/WGEXCore/Configuration/WgQuickParser.swift` | Section/key parsing, comments, BOM, CRLF, DNS search domains and diagnostics adapted to bounded UTF-8 byte views; direct secret-buffer decoding; rejection of duplicate scalar fields, duplicate peers and AmneziaWG keys, while repeated `Address`, `DNS` and `AllowedIPs` lines accumulate; hook lines imported with a warning, never run by the import; an MTU the tunnel cannot apply adjusted with a warning; canonical caps and validation. UTF-8 scanning is new WGEX code in `ConfigurationUTF8.swift`. |
| `wireguard-apple/Sources/Shared/Model/TunnelConfiguration+WgQuickConfig.swift` | `2fec12a6e1f6` | `Packages/WGEXCore/Sources/WGEXCore/Configuration/WgQuickParser.swift` | Section vocabulary, attribute collation and duplicate-peer checks adapted to throwing value constructors and named diagnostics; no string storage of secret fields. |
| `wombat-vpn/Packages/TunnelCore/Sources/TunnelCore/WgQuick.swift` | `91af7c975719` | `Packages/WGEXCore/Sources/WGEXCore/Configuration/WgQuickSerialiser.swift` | Normalised field ordering and list formatting; public placeholders and secret-byte restoration replace string key interpolation; lossless original export verifies the retained original hash. |
| `wireguard-apple/Sources/Shared/Model/TunnelConfiguration+WgQuickConfig.swift` | `2fec12a6e1f6` | `Packages/WGEXCore/Sources/WGEXCore/Configuration/WgQuickSerialiser.swift` | Standard wg-quick field spelling and normalised section output adapted to public profiles and separately owned secrets. |
| `wireguard-apple/Sources/WireGuardApp/Tunnel/TunnelConfiguration+UapiConfig.swift` | `2fec12a6e1f6` | `Packages/WGEXCore/Sources/WGEXCore/UAPI/UAPIEncoder.swift` | UAPI attribute vocabulary and hex key representation adapted from the reference decoder into full-replace and endpoint-only encoders; private fields write directly into wiped buffers; literal endpoints required. |
| `wombat-vpn/Packages/TunnelCore/Sources/TunnelCore/RuntimeStats.swift` | `91af7c975719` | `Packages/WGEXCore/Sources/WGEXCore/UAPI/UAPIStatsDecoder.swift` | Public counter, endpoint, handshake and keepalive mapping adapted to bounded engine JSON; rejects secret member names before decoding, including nested/escaped/overwritten members; accepts bridge RFC 3339 and plan Unix timestamps. |
| `wombat-vpn/Packages/TunnelCore/Sources/TunnelCore/RuntimeStats.swift` | `91af7c975719` | `Packages/WGEXCore/Sources/WGEXCore/Status/RateSampler.swift` (removed in 9f18703) | Latest-handshake and counter aggregation adapted into monotonic per-peer deltas, independent counter resets, generation isolation and bounded 30-second history; wall clock supplied explicitly. |
| `wombat-vpn/Packages/TunnelCore/Tests/TunnelCoreTests/WgQuickTests.swift` | `91af7c975719` | `Packages/WGEXCore/Tests/WGEXCoreTests/WgQuickParserTests.swift`, `WgQuickSerialiserTests.swift` | Parser/round-trip/hidden-secret/line-number/control/endpoint/CIDR/MTU/keepalive cases ported to WGEX Swift Testing and repository fixture keys. In current imports a repeated scalar field (a key, port, MTU, endpoint or keepalive) is an error, while repeated `Address`, `DNS` and `AllowedIPs` lines accumulate. A hook line is imported with a warning; its text is kept unless it is empty or holds key material, and running it is a separate consent, on the Mac only. With an IPv6 address, a positive MTU below 1280 becomes 1280 with a warning; only an MTU that is not a plain number is an error. History: ADR-007 (2026-10-25) decided to reject hooks, which no public version did; an MTU outside 1280 to 1500 was an error until 2026-12-22. Key/value-type tests already covered by the first core run are not duplicated. |
| `wombat-vpn/Packages/TunnelCore/Tests/TunnelCoreTests/ReviewAndStatsTests.swift` | `91af7c975719` | `Packages/WGEXCore/Tests/WGEXCoreTests/WgQuickParserTests.swift`, `UAPICodecTests.swift`, `RateSamplerTests.swift` (removed in 9f18703) | BOM, duplicate-peer, bidi/C1 controls, DNS cap, stats counters/zero-handshake/keepalive and handshake-age vectors adapted to WGEX diagnostics and JSON; raw UAPI secret skipping becomes JSON secret rejection. Review/UI/name/control-protocol tests outside these tickets are not ported. |
| `firezone/FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift` | `3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7` | `Packages/WGEXBackendNE/Sources/WGEXNEClient/VPNManagerSystem.swift` | Protocol/factory seam adapted to Sendable immutable manager records; NE objects confined to the real MainActor adapter. |
| `firezone/FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift` | `3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7` | `Packages/WGEXBackendNE/Sources/WGEXNEClient/NEManagerClient.swift` | Provider-identity filtering, load/save/reload and equivalent-write skipping adapted to a FIFO actor gate, one reload/retry and a failed-write latch; no MDM identity repair. |
| `firezone/FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift` | `3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7` | `Packages/WGEXBackendNE/Sources/WGEXNEClient/StatusHub.swift` | Split out of `NEManagerClient.swift`: ordered status snapshots for each subscriber. |
| `firezone/FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift` | `3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7` | `Packages/WGEXBackendNE/Sources/WGEXNEClient/NEManagerClient+Values.swift` | Split out of `NEManagerClient.swift`: system status mapping, the choice of the running manager and the comparison that skips equivalent writes. |
| `firezone/FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift` | `3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7` | `Packages/WGEXBackendNE/Sources/WGEXNEClient/NEManagerClient+Statistics.swift` | Split out of `NEManagerClient.swift`: statistics requests to the provider and their subscription. |
| `firezone/FirezoneKit/Sources/FirezoneKit/Managers/VPNConfigurationManager.swift` | `3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7` | `Packages/WGEXBackendNE/Sources/WGEXNEClient/NetworkExtensionManagerSystem.swift` | Real preference/session operations isolated behind VPNManagerSystem; explicit protocol flags and ordered on-demand rule mapping; discarded manager objects on reload. |
| `firezone/FirezoneKit/Tests/FirezoneKitTests/VPNConfigurationManagerTests.swift` | `3b2e7a6225277f50fa3dc5e6572c9041f7c26bb7` | `Packages/WGEXBackendNE/Tests/WGEXNEClientTests/ManagerTests.swift` | Foreign-provider fake/factory pattern adapted to an in-memory actor; faulted saves, latch, serialisation, supersession, ordered status, manual-stop on-demand and backend mapping tests. |
