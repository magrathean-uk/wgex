# Architecture

This document describes the structure of WGEX. Names are binding. Changes to this contract go through an ADR, never as a silent edit by an implementer. It began as the design contract of 25 October 2026 and has been corrected to match `main`.

## Status of this document

What `main` ships today:

- **macOS**: app plus a root launch daemon (`WGEXDaemon`) that embeds the Go engine and owns the utun, routes, DNS and a `pf` kill switch. The kill switch is per tunnel and off by default.
- **iPhone and iPad**: app plus a NetworkExtension packet tunnel provider (`PacketTunnelProvider`).
- **Linux**: paused. `Engine/go/wgexd` holds the service contract and Linux helpers and `Engine/go/cmd/wgexctl` is the client, but no `package main` composes a daemon.
- **Apple TV**: parked. The extension target exists and shares the provider source, but a release build of the app uses an unwired backend.

Sections below that describe designs which do not ship are marked **Not shipped**: transports other than UDP (§8), the Apple TV pairing sender (§11), the Live Activity (§13) and the Sparkle update flow (§15, prepared but unreleased). Where a section and the code differ, the code and [protection semantics](protection-semantics.md) are right. Decision records in `docs/adr/` are historical; see their [index](adr/README.md).

## 1. Component map

```
                       ┌──────────────────────────────────────────────────────┐
                       │  Packages (platform-agnostic unless noted)           │
                       │  WGEXCore  WGEXProfileStore  WGEXPolicy  WGEXPairing │
                       │  WGEXEngineInterface (protocols, no binary)          │
                       │  WGEXEngine (Swift over libwgex.a; daemon/providers) │
                       │  WGEXBackendMac: DaemonProtocol · DaemonClient · DaemonCore │
                       │  WGEXBackendNE:  NEClient · NEProvider               │
                       │  WGEXUI  WGEXDiagnostics  WGEXTesting  WGEXUITesting │
                       └──────────────────────────────────────────────────────┘
      macOS                          iOS / iPadOS                       tvOS
┌────────────────────┐        ┌────────────────────────┐        ┌────────────────────┐
│ WGEX.app (user)    │        │ WGEX.app               │        │ WGEX.app           │
│  SwiftUI           │        │  SwiftUI               │        │  SwiftUI, focus UI │
│  MenuBarExtra      │        │  QR camera, pairing tx │        │  pairing rx, paste │
│  Helpers/wgex CLI  │        └──────────┬─────────────┘        └──────────┬─────────┘
└─────────┬──────────┘                   │ NETunnelProviderManager          │
          │ NSXPC (.privileged), mutual  │ sendProviderMessage              │
          │ code-signing requirements    ▼                                  ▼
          ▼                     ┌────────────────────────┐        ┌────────────────────┐
┌────────────────────┐          │ WGEXTunnel.appex       │        │ WGEXTunnel.appex   │
│ WGEXDaemon (root)  │          │  ProviderController    │        │  ProviderController│
│  TunnelController  │          │  EngineActor(libwgex)  │        │  EngineActor       │
│  RouteTable/DNS/pf │          │  NE settings, memory   │        │  NE settings       │
│  Journal, secrets  │          │  governor              │        │                    │
└────────────────────┘          └────────────────────────┘        └────────────────────┘
   utun + routes + pf anchor      utun descriptor from NE             utun descriptor
```

Networking ownership is always in the privileged or extension process. UI processes hold no tunnel sockets, never poll on timers while invisible, and can be killed at any time without affecting the tunnel. Three waits are allowed: once, for the moment the last status expires; every two seconds for the registration while the background service is not allowed yet; and at most once a minute for a service that went away, while an armed on-demand rule needs the Wi-Fi name. The Go engine (`libwgex.a`) is linked only into `WGEXDaemon`, `WGEXTunnel-iOS` and `WGEXTunnel-tvOS`; `just check` asserts with `nm` that no app or CLI binary contains `_wgex_` or `_cgo_` symbols.

## 2. Packages, products and dependency rules

| Package → product | Depends on | Platforms | Isolation default | Contents |
|---|---|---|---|---|
| `WGEXCore` | Foundation, CryptoKit, Network (value types only), Synchronization, Security (preshared keys only), Darwin (access-control entries of a key file, macOS only) | all | nonisolated | Models, validation, `.conf` codec, UAPI codec, keys, `SecretBytes`, stats DTO, policy types, error taxonomy, `TunnelBackend` protocol, `BuildIdentifiers` (generated) |
| `WGEXProfileStore` | WGEXCore | all | nonisolated | Profile documents, Keychain and daemon secret stores behind `SecretStore`, migrations, import pipeline, bounded file and ZIP readers, the ZIP writer that exports every tunnel |
| `WGEXAppComposition` | WGEXCore, WGEXProfileStore | all | nonisolated | Shared profile/secret commit, rollback, editor key reload, retirement and copying; iOS persistent references and tvOS SecretID identities |
| `WGEXPolicy` | WGEXCore | all | nonisolated | Health evaluator, failover engine, on-demand compiler, captive-window model; pure |
| `WGEXEngineInterface` | WGEXCore | all | nonisolated | `EngineControlling` protocol, `EngineConfiguration`, `EngineEvent`, `TunnelStatistics` decoding; no binary |
| `WGEXEngine` | WGEXCore, WGEXEngineInterface, binary target `WGEXEngineBinary` (`WGEXEngine.xcframework` in the package's `Binary` directory) | macOS, iOS, tvOS, device and simulator slices (ADR-006 amendment) | nonisolated, strict memory safety | `EngineActor: EngineControlling`, C trampolines, memory governor |
| `WGEXBackendMac` → `WGEXDaemonProtocol` | WGEXCore | macOS | nonisolated | Envelope, `Request`/`Reply`/`Event`, secrets wire layout, requirement strings, authorisation table |
| `WGEXBackendMac` → `WGEXDaemonClient` | WGEXCore, WGEXDaemonProtocol, WGEXProfileStore | macOS | nonisolated | `DaemonClient: TunnelBackend`, `ServiceController: ServiceControlling` |
| `WGEXBackendMac` → `WGEXDaemonCore` | WGEXDaemonProtocol, WGEXEngineInterface, WGEXProfileStore, WGEXPolicy, WGEXCore, SystemConfiguration, `CWGEXSysShim` | macOS | nonisolated | `TunnelController`, `UTunDevice`, `RouteTable`, `DNSConfigurator`, `PacketFilter`, `UnderlayMonitor`, `UnderlayResolver` bridge, `Journal`, `DaemonSecretStore`, `ProfileRegistry`, `PowerMonitor`, `LoginSessionMonitor`, `LabGuard`, `ProtectionVerifier` |
| `WGEXBackendMac` → `WGEXDaemonDiagnostics` | WGEXDaemonCore, WGEXDaemonProtocol, WGEXCore, WGEXDiagnostics | macOS | nonisolated, strict memory safety | `DaemonDiagnosticsAdapter`: the daemon's log rings and the diagnostics archive built from them |
| `WGEXBackendNE` → `WGEXNEClient` | WGEXCore, WGEXPolicy, NetworkExtension | iOS, tvOS | nonisolated | `NEManagerClient: TunnelBackend`, `ProtocolConfigurationBuilder`, manager/session/factory protocols |
| `WGEXBackendNE` → `WGEXNEProvider` | WGEXCore, WGEXProfileStore, WGEXEngineInterface, NetworkExtension | iOS, tvOS | nonisolated | `ProviderController`, `NESettingsGenerator`, `PhysicalEndpointResolver` (`ProviderEndpointResolving`), path monitor, provider message handling |
| `WGEXPairing` | WGEXCore, Network, CryptoKit | all | nonisolated | Pairing v2: X-Wing HPKE, compact QR codec, framing, commitments, SAS, state machines, Bonjour advertiser/browser |
| `WGEXUI` | WGEXCore, SwiftUI | all | MainActor | Tokens, components, view models; builds for macOS, iOS and tvOS in `just check` (`#if !os(tvOS)` around reorder support) |
| `WGEXDiagnostics` | WGEXCore | all | nonisolated | Log categories, ring buffer, redactor, bundle builder (stored-zip writer) |
| `WGEXTesting` | WGEXCore, WGEXEngineInterface | all | nonisolated | `FakeTunnelBackend`, `FakeEngine: EngineControlling`, `FakeServiceController`, `FaultInjector`, `FakeClock`, fixtures, secret scanner |
| `WGEXUITesting` | WGEXCore, WGEXUI, WGEXTesting | all | MainActor | Preview fakes, screenshot harness helpers |

`WGEXCore` limits the Security import to `Packages/WGEXCore/Sources/WGEXCore/Secrets/PresharedKey.swift`, where `SecRandomCopyBytes` fills the key buffer, and the Darwin import to `Packages/WGEXCore/Sources/WGEXCore/Secrets/FileAccessControl.swift`. Strict memory safety is on only where the table says so and for the daemon executable (ADR-002). Nothing in a `Backend` package imports SwiftUI. Apps and the CLI link client products only; providers and the daemon link `WGEXEngine`. Provider-linked packages set `APPLICATION_EXTENSION_API_ONLY = YES`. Apps link `WGEXTesting` in Debug only (`#if DEBUG`, config-scoped dependency) for launch-argument fakes. Every package has a Swift Testing target. `Tools/lint/check-package-deps.sh` enforces this table.

`CWGEXSysShim` is a tiny C target (MIT, our own) exporting plain functions for the function-like ioctl macros Swift cannot import: `wgex_sioc_aifaddr`, `wgex_sioc_aifaddr_in6`, `wgex_sioc_sifmtu`. The utun descriptor scan on iOS/tvOS is done in Go (`wgex_find_utun_fd`) because `<sys/kern_control.h>` is absent from the iOS and tvOS SDKs.

## 3. Data model (`WGEXCore`)

The source files hold the declarations; this section says what they are for.

- **[`TunnelProfile`](../Packages/WGEXCore/Sources/WGEXCore/Values/TunnelProfile.swift)** is the stored document of one tunnel: name, interface, peers, secret references, transport, protection, on-demand policy, Mac start options, exclusions, hook lines and the retained import text. It never holds a key. Optional settings added later decode to a default when an older document lacks them.
- **[`InterfaceConfiguration` and `PeerConfiguration`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/InterfaceConfiguration.swift)** hold the `[Interface]` and `[Peer]` settings. The public key is derived at import, so showing it needs no secret. `installsNoRoutes` is wg-quick's `Table = off`. [`TunnelMTU`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/TunnelMTU.swift) sets the MTU bounds; the effective MTU is computed per backend (§7.2, §9).
- **[`SecretReferences`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/SecretReferences.swift)** says where the private key, the preshared keys and the carrier credentials live: a Keychain reference or an id in the daemon's store.
- **[`TransportPolicy`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/TransportPolicy.swift)** lists the transport candidates; only `.udp` exists until phase 6.
- **[`ProtectionPolicy`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/ProtectionPolicy.swift)** holds the protection options of one tunnel:
  - `killSwitch` blocks traffic outside the tunnel, the local network included, while the tunnel is connecting, up or failed. Apple TV cannot enforce it. It is off for a new tunnel. A document stored before the field existed decodes with it on for the Mac and off elsewhere.
  - `alwaysOnLockdown` is off by default and implies the kill switch. On the Mac the tunnel's first completed handshake arms the daemon's global Lockdown, so a failed start does not arm it. From then on, across reboots, nothing leaves the Mac unless a WGEX tunnel is up, until the person turns the global Lockdown switch off; turning this option off does not release it. On iPhone and iPad it forces all traffic through the tunnel and connects it on every interface. Apple TV does not have it. [Protection semantics](protection-semantics.md) says how each platform applies both options.
  - `dnsPolicy` and `ipv6Policy` say what happens to DNS and to IPv6 outside the tunnel. `effectiveIPv6Policy` blocks IPv6 for an IPv4-only full tunnel unless the person allows it.
  - `ios` and `tv` hold the platform flags. `effectiveIOS` is what the iPhone and iPad provider applies once the kill switch and lockdown are counted in.
- **[`OnDemandPolicy`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/ProtectionPolicy.swift)** is in the same file. Each platform's rules come from `OnDemandCompiler` (§5.1, §9):
  - `off`.
  - `always` and `wifiOnly`, each with a list of excepted SSIDs, and `cellularOnly` (iOS only). Apple TV ignores the SSIDs and connects on any interface.
  - `interfaces` (macOS only): Ethernet, Wi-Fi or both. The Mac editor writes only this case or `off`.
  - `iosInterfaces` (iOS only): Cellular, Wi-Fi or both. The iPhone and iPad editor writes only this case or `off`.
  - Where the last two include Wi-Fi, they match any SSID, only the listed ones or all except the listed ones.
- **[`MacGlobalSettings`](../Packages/WGEXCore/Sources/WGEXCore/Values/MacGlobalSettings.swift)** are the daemon's settings for the whole Mac, not for one tunnel (XPC `setGlobalSettings`): the global Lockdown (ADR-009) and the length of the sign-in window. `allowLAN` is no longer read by the packet filter and `notifications` is not read at all (ADR-021); both stay so that stored settings still decode.
- **[`OriginalText`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/OriginalText.swift)** is the imported text with each key replaced by `$WGEX_SECRET:<ref-id>$`. Its digests exist only in memory and are never stored.

Value types `IPAddressRange`, `Endpoint`, `DNSServer`, `PublicKey` follow the official MIT models with validation moved into throwing initialisers (no clamping, no `fatalError`). `PrivateKey` and `PresharedKey` wrap `SecretBytes`.

**OriginalText redaction (fix 1, 25 October 2026, from fuzz reproducer s7-i904).** Besides replacing parsed secret values with `$WGEX_SECRET:<ref-id>$`, the parser scans the retained bytes and replaces every unparsed key-shaped token (44-character padded base64, 43-character base64url, 64-hex) in comments, unknown keys and rejected lines with `$WGEX_REDACTED$`; values the tunnel holds as settings (public keys, host names, search domains, exclusions and kept hook lines) stay intact. A public field or a hook line is refused as key material only when it holds 64 hexadecimal digits, a padded key, or a whole token of 43 characters in mixed case that decodes to 32 bytes; long host names, file names and paths are ordinary text. A hook line that holds the marker, as in a kept original read again by Edit as Text, counts as refused too, so it never becomes a command. `OriginalText.wasRedacted` marks the altered case, and lossless export is byte-identical only when it is false.

### `SecretBytes` (binding contract)

`public struct SecretBytes: ~Copyable, Sendable` backed by a page-aligned `mmap` region with `mlock`, wiped with `memset_s` in `deinit`. Ratified 25 October 2026: `mlock` is best effort; allocation succeeds when locking fails and `isLocked` reports it, because sandboxed extensions can hit the locked-memory limit and refusing to hold a key at all would be worse than holding it unlocked. It conforms to neither `Codable` nor `CustomStringConvertible`. Explicit `encode(into: inout SecretBytes)` / `init(parsing: borrowing SecretBytes)` functions move key material between containers. Secrets never become `String`; the parser works on UTF-8 byte views and overwrites mutable input buffers after parsing. Copies made by Foundation, XPC and the Go heap are transient and are not zeroised; the contract is "minimise and bound", not "guarantee". The daemon calls `setrlimit(RLIMIT_CORE, 0)` at startup.

### Validation and diagnostics

- **[`parseWgQuick`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/WgQuickParser.swift)** reads a `.conf` file within [`ParseLimits`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/ConfigDiagnostic.swift) and returns the profile, its keys, the diagnostics and the redacted original, or throws `ConfigParseError`. Prefer the `inout` overloads, which wipe the caller's bytes; the borrowing ones leave that to the caller. Both take an optional tunnel name.
- **[`ConfigDiagnostic`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/ConfigDiagnostic.swift)** is one finding: a severity, a code, a line and a message. An error stops the import, a warning does not.
  - `ignoredHook` is a warning for each hook line. Import never runs a hook; the diagnostic also says whether the line was kept and which WGEX setting could replace it. §7.11 covers hooks that a person later agrees to run.
  - `ipv6BlockedIPv4Only` is reported for every tunnel that blocks IPv6 by routing its default into the tunnel. `ipv6PolicyRequired` is kept for stored documents and no longer raised.
  - A numeric MTU never stops an import: `unusualMTU` and `adjustedMTU` are warnings. Text that is neither empty nor a whole number is the error `invalidMTU`.
- **[`serialiseWgQuick`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/WgQuickSerialiser.swift)** writes normalised text and has two overloads. With the profile alone it returns a `String` that holds placeholders instead of keys. With the profile and its `ParsedSecrets` it returns a `SecretText` with the keys put back, and throws, without partial output, when a key is missing.
- **[`planWgQuickExport` and `restoreWgQuickPlan`](../Packages/WGEXCore/Sources/WGEXCore/Configuration/WgQuickOriginalExport.swift)** serve the export sheet and Edit as Text. They keep the imported text, with later edits applied in place, and fall back to the normalised text when that is not possible.

### Public statistics DTO

```swift
public struct TunnelStatistics: Codable, Sendable, Hashable {
    public var generation: UInt64
    public var sampledAt: Date
    public var interfaceName: String?
    public var listenPort: UInt16?
    public var peers: [PeerStatistics]
}
public struct PeerStatistics: Codable, Sendable, Hashable {
    public var publicKey: PublicKey
    public var endpoint: Endpoint?                // engine-observed (roaming) endpoint
    public var lastHandshake: Date?               // wall clock from the engine
    public var rxBytes: UInt64, txBytes: UInt64
    public var persistentKeepalive: UInt16?
}
```

The engine's `wgex_public_stats_json` filters secrets; the Swift decoder rejects any `private_key`/`preshared_key` key as a second guard.

### Seam protocols (defined in phase 0)

```swift
public protocol TunnelBackend: Sendable {
    var capabilities: BackendCapabilities { get }
    func install(_ profile: TunnelProfile) async throws(TunnelError)
    func remove(_ id: UUID, purgeSecrets: Bool) async throws(TunnelError)
    func start(_ id: UUID, transport: TransportID?) async throws(TunnelError)
    func stop(_ id: UUID) async throws(TunnelError)
    func statusUpdates() -> AsyncStream<TunnelStatus>
    func statistics() async throws(TunnelError) -> TunnelStatistics
}
public protocol EngineControlling: Actor { /* mirrors EngineActor's API in §6.4 */ }
public protocol ServiceControlling: Sendable { var state: AsyncStream<ServiceState> { get }; func register() async throws; func unregister() async throws; func openApproval() }
public protocol RouteProgramming, DNSConfigurating, UnderlayResolving { /* daemon ports with fakes in WGEXTesting */ }
```

## 4. Status and state machines

### 4.1 Tunnel lifecycle (shared vocabulary)

```swift
public enum TunnelPhase: Codable, Sendable, Hashable {
    case idle
    case preparing(Generation)                  // resolving endpoints, choosing underlay
    case configuring(Generation)                // interface up, routes/DNS/settings being applied
    case active(Generation)                     // settings verified; engine running
    case reasserting(Generation, reason: ReassertReason)   // path change, wake, transport switch
    case captiveWindow(Generation, expires: Date)          // Mac only; routes and DNS withdrawn, pf pass-out
    case stopping(Generation, reason: StopReason)
    case failed(TunnelError, blockedByPolicy: Bool, needsSecrets: Bool)
}
public struct TunnelHealth: Codable, Sendable, Hashable {
    public enum Level { case healthy, idle, degraded(reason: String), unresponsive, offline }
    public var level: Level; public var lastHandshake: Date?; public var rxRate: Double; public var txRate: Double
}
public struct TunnelStatus: Codable, Sendable, Hashable {
    public var phase: TunnelPhase
    public var protection: ProtectionState      // ADR-009
    public var transport: TransportID?
    public var health: TunnelHealth
    public var recentEvents: [TunnelEvent]      // bounded to 32 on every platform
}
```

Health is driven by **engine events**, not by UI sampling: the engine reports `txWithoutRx(peer:since:)` when data or a handshake initiation was sent and nothing came back within `KeepaliveTimeout + RekeyTimeout` (15 s), `handshakeCompleted`, `rx`. Level rules (`WGEXPolicy.HealthEvaluator`): `idle` = no tx for 60 s and no failure; `degraded` = one 15-s window of tx without rx; `unresponsive` = two consecutive windows; `offline` = path unsatisfied. Before an idle tunnel can be judged unresponsive the silent peer is probed with `forceHandshake(with:)` and given 2 × RekeyTimeout. Each peer has its own failure episode, which only its own handshake ends, so a healthy server is never asked again because of a silent one; a silent peer lowers the tunnel's level only while no other peer answers. Beside a silent peer an answer counts for 180 s, the life of its session, or while something is still received; the 5 s tick applies that too, and the next report of the silent peer asks the other one again. "Connected, idle" is a display state, never an error. A Mac tunnel that is set up but whose server has not answered yet reports `degraded` with the reason `awaitingFirstHandshake`; the app and `wgex` then say that they wait for the server, not **Active**.

### 4.2 Mac `TunnelController` (daemon actor)

States: `Idle → Preparing → Configuring → Active ⇄ Reasserting → Stopping → Idle`, plus `CaptiveWindow` (from Active/Reasserting/Error while intent is up), `Error` and the global `Lockdown` flag. A tunnel state does not block all traffic by itself: its rules end in `block all` only while a kill switch is in force, which below means the tunnel's own kill switch, its always-on option or the global Lockdown (§7.4; the guarantees are in [protection semantics](protection-semantics.md)). The controller serialises all mutations. **Generations are allocated by the daemon**, returned in the `start` reply; a newer generation cancels in-flight work through `Task` cancellation and the journal's generation check. Exactly one profile may be intended-up in v1 (`TunnelError.anotherTunnelActive`).

**Start contract** for `start(profileID, secrets)`:
1. Validate the registered profile again (defence in depth) and store the secrets in the daemon secret store (ADR-008: intended-up secrets persist until explicit disconnect or removal, so a crashed daemon can recover without the app). The stored bundle carries a digest of the registration's public key and secret references; one stored for replaced keys counts as missing, so the app is asked for the current ones.
2. pf → `connecting(resolvers: underlay resolvers, endpoints: [])`: allow loopback, DHCP/NDP and **root DNS to the underlay's resolvers only**; block other DNS, the tunnel's ranges and, where the tunnel's IPv6 policy says so, IPv6. With a kill switch in force the rules end in `block all`, which blocks the local network too; without one all other traffic passes.
3. Resolve endpoints with the `UnderlayResolver` (§7.5): root sockets bound with `IP_BOUND_IF`/`IPV6_BOUND_IF` to the underlay, resolvers from `State:/Network/Service/<primary>/DNS`; last-known-good addresses from the journal are tried first, whatever their family, and used as fallback, also when the lookup failed for one family only. The other candidates are ordered per RFC 8305 (IPv6 first only when the underlay has an IPv6 primary).
4. pf → `connecting(resolvers, endpoints: all candidates)`.
5. `EngineActor` create (`tun_kind = 2`, bind interfaces = underlay v4/v6 indexes), `setConfiguration` (first candidate per peer), `up`.
6. Addresses and MTU (`CWGEXSysShim` ioctls), routes (`/1` pairs or AllowedIPs; tagged `RTF_PROTO2`), DNS key (§7.3).
7. Verify: routes present (`RTM_GET`), DNS key present and resolver order as expected, pf anchor loaded and evaluation canary hit, engine alive. Only now `Active`; pf → `connected(tun, endpoints)`; interface-scoped state kill on the underlay (§7.4).
8. Journal `commit(generation)`. Ask each server that nothing was sent to yet for a handshake, so that a quiet tunnel learns whether its server answers. The first handshake arms the tunnel's always-on lockdown, if it has that option.

Endpoint candidate rotation judges each peer by itself: a peer that was asked for a handshake (by the daemon, or by its own traffic) and has not completed one within 2 × RekeyTimeout advances to its next candidate via `updateEndpoints` (partial UAPI, no session loss); a peer with no candidate left backs off and is re-resolved. The tunnel stays connected, with the connected rules, while at least one server answers, and the other servers keep their endpoints and sessions; it goes to reasserting only when none does. The back-off runs from 5 s to 60 s while the tunnel is down, and up to 10 minutes for a silent server beside one that answers. A peer that sent nothing while another one answers is quiet, not lost. Re-resolution happens on path change, on all-candidates failure and on user action, never on a timer while every server answers. An endpoint in use that a new answer still contains, in whatever order, keeps its session. The pf endpoint set always contains all current candidates and is updated atomically before any switch.

On failure between 2 and 7: load `error` if intent is still up (else `lockdown` under Lockdown), then undo in reverse order only what this generation installed. The report is `failed(error, blockedByPolicy, needsSecrets: false)`, and `blockedByPolicy` is measured: it is true, with protection `blocked`, only when the loaded rules end in `block all`. Without a kill switch it is false and protection is `unprotected`, although the DNS, tunnel-range and IPv6 blocks stay while the daemon tries again. Rules that cannot be verified, or an undo that fails, give `unknown`. **Missing credentials** (step 1) give `failed(secretsUnavailable, blockedByPolicy, needsSecrets: true)`, and the tunnel waits until the person activates it again: a kill switch goes on blocking; without one the daemon loads `disconnecting`, which blocks no traffic, and reports `unprotected`.

**Stop contract** for `stop(profileID, reason)` (journalled per step; each step is a crash-matrix point):
1. If lockdown or intent remains (system-initiated stop), pf → `lockdown` or `error`, both **without** the tun pass; otherwise pf → `disconnecting` for the duration of teardown. `disconnecting` blocks all traffic with the tunnel's kill switch on and none with it off; `error` keeps its DNS, tunnel-range and IPv6 blocks either way.
2. Remove the DNS key.
3. Remove the `/1` and AllowedIPs routes this generation owns.
4. Engine down and destroy (the utun disappears with it).
5. pf → `disconnected` or `lockdown`; release the pf enable token if nothing else needs pf (journal records the token).
6. Interface-scoped state kill on the underlay.
7. Delete the daemon-store secrets if the stop was an explicit user disconnect; keep them if intent remains.

**Reconciliation at daemon start**: first action is to replace any persisted `connected` policy with `error` (no tun pass; a utun name may have been reused by another product); then inspect reality (routes with `RTF_PROTO2` and journalled identity, DNS key, pf references via `pfctl -s References`, utun existence by journalled `if_index` plus creation identity), remove only what is ours, close an expired captive window, then apply lockdown and intended-up/start-before-login intents (secrets from the daemon store; if absent, the missing-credentials state above; the app does not send them by itself, but hands them over when the person activates the tunnel again). **Temporary fail-safe:** until the daemon has read the tunnel's settings, `error` renders as if the kill switch were on, so a restart with something to protect blocks all traffic at first, also for a tunnel whose kill switch is off. The packet filter loads the same block-all rules while it takes its enable reference and as a fallback after some failed loads. They last until the next policy loads and are reported as `blocked` once verified; a tunnel without a kill switch gives no such guarantee.

**Status publication.** The controller publishes `TunnelStatus` on every phase or protection edge. Every status carries a daemon-side monotonic `sequence` and `measuredAt`, and the `activeProfileID` when there is one. A timer in the dispatcher, independent of operations and of secure install, reports the current status every 5 s to subscribed clients (the controller's own 5 s check adds a message only when something changed). The client applies two limits, and past either one it shows protection as unknown. **A measurement counts for 15 s** (`measuredAt`): when reports stop, the client says that the service is not reporting and since when. **Packet filter evidence counts for 20 s** (`verifiedAt`): a settled `protected`, `blocked` or sign-in window claim that rests on pf also needs a verification younger than that, and a fresh report does not renew it; the client then says that protection cannot be verified. Expiry changes only the claim, never the loaded rules.

**Startup failure.** The daemon starts its listener before it reconciles. While startup is under way or has failed, it answers with `recovering` to requests it cannot serve yet, loads the `error` rules if there is something to protect (block-all until the tunnel's settings are read, see above), and tries again after 5, 15 and then every 60 s, or at once when the underlay changes. The plist's `ThrottleInterval` is 10 s (launchd's default), so a crash is back within about ten seconds (`KeepAlive.SuccessfulExit=false`). A refusal on purpose (build floor, unusable state directory, unexpected arguments) cannot be cured by a restart: the daemon logs one line, waits 60 s and then exits with an error status, so it respawns about once a minute and does not flood the log. A daemon refused for its build answers every request with `downgradeDetected` during that wait; the other refusals answer nothing. A daemon that refuses restores neither a tunnel nor Lockdown. A damaged journal is not a refusal (section 7.8). A pf enable reference is journalled as *attempted* before `pfctl -E` runs, so a crash before its token is stored can be reconciled from `-s References`.

### 4.3 NE `ProviderController` (extension actor)

`startTunnel(options)`: load the profile by ID from the app-group store; fetch secrets from Keychain; resolve endpoints with `Network.framework` parameters that **require the physical interface** (`requiredInterfaceType` / `prohibitedInterfaceTypes: [.other]`) before `setTunnelNetworkSettings`; generate settings (§9); apply with a 10 s deadline (timeout = failure); obtain the utun descriptor via `wgex_find_utun_fd` (Go); `EngineActor` create (`tun_kind = 0`, mtu 0), configuration, up; on iOS/tvOS call the engine's `DisableSomeRoamingForBrokenMobileSemantics` after every apply; start the path monitor; phase `active`. `stopTunnel(reason)`: engine down, `setTunnelNetworkSettings(nil)` under `withTaskCancellationShield`, record the stop reason by its SDK name (raw 17 is `internalError`; corrected 25 October 2026). `sleep()` records `mach_continuous_time` and stops the lookup timer only (never `down`); `wake()` bumps sockets and forces a handshake when the wall-clock handshake age exceeds 110 s or the sleep delta exceeds 5 s, with `reasserting` until the next handshake. Path change: re-resolve every endpoint at the same time, `updateEndpoints`, bump sockets, force a handshake, `reasserting` until it completes; a newer path cancels the lookup for the older one, and only the newest lookup may change anything, also when the tunnel has come back to a network it left. When a lookup fails, the sockets still move; while any endpoint is missing, the lookup is repeated after 2 s, then at doubling intervals up to 300 s, and at once on wake or `txWithoutRx`, and only what was missing is applied: the sockets stay as they are and only the peers just found are asked for a handshake. Unsatisfied: the sockets are bound to no interface. A rebind that fails without a network, or on an interface the tunnel has left since, does not end the tunnel; one that fails on the current network does. If the descriptor scan finds nothing, the start fails with its own log line; there is no fallback. Stats: produced only on request from the app, once a second while the tunnel's page is on screen; the provider runs no sampling timer.

## 5. Mac XPC protocol (`WGEXDaemonProtocol`)

Transport: `NSXPCConnection` to Mach service `BuildIdentifiers.daemonService` (= `<WGEX_BUNDLE_ID_BASE>.daemon`), opened by the client with `options: .privileged` (system domain). Reply blocks are one-shot, so events flow over a **client-exported interface**:

```swift
@objc public protocol WGEXDaemonXPC {
    func send(_ envelope: Data, reply: @escaping (Data) -> Void)
    func start(_ envelope: Data, secrets: Data, reply: @escaping (Data) -> Void)              // secrets in the wire layout below, never inside the envelope
    func setStartBeforeLogin(_ envelope: Data, secrets: Data, reply: @escaping (Data) -> Void)
    func subscribe(_ envelope: Data, reply: @escaping (Data) -> Void)                        // replies once with an ack; events arrive on the client's exported object
    func armOnDemand(_ envelope: Data, secrets: Data, reply: @escaping (Data) -> Void)
}
@objc public protocol WGEXClientEventsXPC {
    func event(_ data: Data)                                                                 // daemon → client via remoteObjectProxyWithErrorHandler; after 32 undelivered events the subscriber gets `subscriptionLost`
    func provideSecrets(_ request: Data, reply: @escaping (Data) -> Void)                    // daemon → app: used only when the CLI asks to start a profile whose secrets are not in the daemon store
}
```

Envelope encoding: `PropertyListEncoder` (binary), never JSON. The version is exact-match: an envelope of another version is refused. The messages are defined in code, and the code is the reference:

- `Packages/WGEXBackendMac/Sources/WGEXDaemonProtocol/Messages/Envelope.swift`: the envelope, the current protocol version and what each version added.
- `Packages/WGEXBackendMac/Sources/WGEXDaemonProtocol/Messages/Request.swift`: every request, with its meaning and limits. Besides starting, stopping and reading, this includes compare-and-swap profile installs, the cutover trial, on-demand arming, hook consent and the quiesce that precedes an unregister.
- `Packages/WGEXBackendMac/Sources/WGEXDaemonProtocol/Messages/Reply.swift` and `Packages/WGEXBackendMac/Sources/WGEXDaemonProtocol/Messages/Event.swift`: replies and pushed events.

**Secrets wire layout** (`Data` argument): `u8 version=1 | 32 B private key | u16 count | count × (32 B peer public key | 32 B PSK) | u16 carrierCount | carrierCount × (16 B transport id | u16 len | bytes)`. The client writes it into an `UnsafeMutableRawBufferPointer`, wipes it with `memset_s` after the call returns; the daemon parses into `SecretBytes` and wipes its copy. The envelope carries only `hasSecrets`.

**Authentication.** The daemon calls `listener.setConnectionCodeSigningRequirement(R)` once before `resume()` (connections failing it are rejected before the delegate runs) **and** `newConnection.setCodeSigningRequirement(R)` in `shouldAcceptNewConnection` so every message is checked. The client sets the daemon requirement on its connection before `resume()` and sends secrets only after a successful `hello`. Requirement strings are compile-time constants generated from `BuildIdentifiers`:

- Release (client → daemon and daemon → client, identifiers swapped): `anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "<team id>" and (identifier "<base>.daemon") and !(entitlement["com.apple.security.get-task-allow"] exists)` (daemon side accepts `identifier "<base>" or identifier "<base>.cli"`).
- Debug: `anchor apple generic and certificate leaf[subject.OU] = "<team id>" and (identifier …)` with the `.dev` base; Debug and Release use different Mach service names (`.dev.daemon` versus `.daemon`) so they can never talk to each other.
- A unit test creates every string with `SecRequirementCreateWithString` (a malformed string is an uncatchable exception at runtime) and asserts the Debug constants contain `.dev` and the Release ones do not. The macOS 26 Swift XPC overlay was evaluated and rejected: `XPCReceivedMessage` exposes no peer uid or audit session.

**Authorisation table** (daemon-side; uid and audit session from the connection, never from the body). The table is data in `Packages/WGEXBackendMac/Sources/WGEXDaemonProtocol/Authorisation/AuthorisationTable.swift`, one rule per kind of request, and a request without a rule is denied. The rules are described in `AuthorisationRule.swift` beside it. Review these with the most care:

- **Hook consent** (`setHooksConsent` with a hash) lets hook text run as root. It needs the profile's owner and the admin right. The owner alone can withdraw it.
- **Loosening the global settings** (Lockdown off, allow LAN on, another sign-in window length), **`performSecureInstall`**, **`prepareForUpdate`** and **`uninstall`** need the admin right; `prepareForUpdate` also needs a client build newer than the daemon's. Tightening needs the owner at the console.
- **Starting a tunnel**, a cutover trial, on-demand arming, start before login and extending the sign-in window need the owner at the console, or root.
- **Opening the sign-in window** needs the owner at the console and comes from the app only (its signing identifier): the command line and root are refused. Under Lockdown the window can be neither opened nor extended.
- A profile and its status, logs and diagnostics are open to their owner only; there is no cross-uid right.

The admin right is `com.magrathean.WGEXApp.manage-protection` (class `rule` delegating to `authenticate-admin-nonshared`: admin, not shared, 30 s). The client obtains it with `AuthorizationCopyRights`, and the daemon verifies it from the external form.

Limits: envelope ≤ 256 KiB, one in-flight `start`/`stop` per profile, 16 subscriptions per uid, 64 requests per second per connection, 32 queued events per subscriber (an overflow delivers a `subscriptionLost` event, and the client subscribes again and reads the status; when another client has taken the place meanwhile, it asks again after 1 s, then at growing intervals up to 30 s, for as long as the connection lasts). Install revisions belong to the daemon: `installProfileCAS` names the revision the client expects, and the reply carries the accepted revision or a conflict with the current one.

**Anti-rollback.** The daemon keeps `/Library/Application Support/WGEX/min-build` (root-owned) with the highest build it has run; a daemon whose build is lower refuses to serve, answers `downgradeDetected` and exits (section 4.2). The app then shows "Downgrade detected" and `wgex doctor` prints `downgradeDetected`. `hello` from a client with `clientBuild < minClientBuild` (compiled into the daemon) is rejected. No command lowers the floor, and an uninstall that keeps the tunnels and settings keeps it too: to recover, install a build at least as new as the highest one that has run.

### 5.1 On-demand (ADR-030, protocol 8)

On macOS the daemon evaluates on-demand rules (ADR-030 section 1); nothing in the system does it for a launch daemon (ADR-003), and the app never connects or disconnects for a rule. `OnDemandCompiler` (WGEXPolicy) compiles a profile's policy to ordered rules, a pure `OnDemandEvaluator` maps rules plus network context to connect, disconnect or hold, and `OnDemandCoordinator` (WGEXDaemonCore) runs it on path changes and drives `TunnelController`. The SSID cannot be read by a launch daemon, so the app, which can hold Location authorisation, relays it: the daemon asks with `Event.wifiNetworkRequested` and the app answers with `Request.reportWiFiNetwork` (new policy `consoleUserApp`). Without SSID access an exclude list skips its disconnect rule, so the tunnel connects, and an include list holds the current state (ADR-030 section 4). Protocol 8 added `armOnDemand`, `disarmOnDemand` and `reportWiFiNetwork`; the implementation uses the admission fences, epoch and durable selection described in the ADR-030 structural addendum.

Protocol 9 added `runSelfTest` (first-connect self-test, docs/design/migration.md section 4): the daemon probes the armed cutover trial's tunnel, bound to the trial id and the started generation, and a failed test ends only that trial through the normal rollback. Version 10 added hook consent and version 11 the `appTooOld` error; `Envelope.swift` has the current list. The app and the daemon must always speak the same version.

## 6. Go engine and bridge (`Engine/go`)

### 6.1 Package layout

```
Engine/go/
  go.mod                      module github.com/magrathean-uk/wgex/engine; go 1.27.4; toolchain go1.27.5; vendored deps committed
  bridge/                     package main (required by -buildmode=c-archive); //export wgex_*; wgex.h (module CWGEXEngine)
  engine/                     package engine: Engine (device, tun, SwitchBind, stats, events), memgov
  engine/stats.go             public stats from device.IpcGet, filtered → JSON
  tun/utunfd_darwin.go        tun_kind 0: tun.CreateTUNFromFile on an NE utun descriptor (mtu 0); Apple platforms only
  tun/packetfd_unix.go        tun_kind 1: SOCK_DGRAM socketpair end, one raw IP packet per datagram, no AF header (tests only); darwin and Linux
  tun/create_darwin.go        tun_kind 2: root-only utun creation
  tun/create_portable.go      tun_kind 2 on Linux (/dev/net/tun, CAP_NET_ADMIN) and Windows (Wintun, administrator) via tun.CreateTUN
  tun/findfd_ios.go           wgex_find_utun_fd: descriptor scan with unix.IoctlCtlInfo (GOOS=ios); -1 elsewhere
  internal/sockbind/          per-OS interface binding: IP_BOUND_IF/IPV6_BOUND_IF (darwin, ios), SO_BINDTODEVICE (Linux), IP_UNICAST_IF/IPV6_UNICAST_IF (Windows)
  resolver/                   UnderlayResolver: DNS client over sockets bound to the underlay with internal/sockbind (A/AAAA, TCP fallback, DoH fallback to a pinned IP optional)
  transport/switchbind.go     SwitchBind: the only conn.Bind ever given to device.NewDevice (§8.2)
  transport/udp/              inner transport: one unconnected socket per family, bound to the underlay interface via a Control hook (copy of StdNetBind + Control)
  transport/vless/            inner transport: stream carrier adapter with VLESS framing
  carrier/wstls/              coder/websocket + utls (ALPN forced to http/1.1)
  testsupport/                //go:build wgextest: netstack pairs, wgex_test_* exports; built only into WGEXEngineTest.xcframework (macOS slice) for Swift tests
  cmd/wgex-engine-test/       Go-side integration binary
```

Portability (observed once, on 2 December 2026): every package except `Engine/go/bridge`, `Engine/go/cabi` and `Engine/go/testsupport` (the C ABI, which needs cgo) builds and passes `go test` on darwin, Linux and Windows with no C compiler; on Linux with a C compiler the C ABI packages build and pass too. The hosted checks repeat the Linux part on every pull request (`.github/workflows/checks.yml`), and `just lint` vets the Linux code from a Mac; nothing repeats the Windows part. The rootless end-to-end proof is `Engine/go/engine/e2e_test.go`: two engines on gVisor netstack TUNs over real loopback UDP, handshake plus ICMP and UDP echo both ways.

Build flags in `build-xcframework.sh`: `GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOPROXY=off`, `-trimpath`, `-ldflags "-w -X main.appVersion=… -X main.build=… -X main.scriptSHA=…"` plus `-macos=26.0 -macsdk=27.0` on the macOS slice (ADR-002 amendment); `verify-slices.sh` checks every archive member including `go.o`. Production archives must contain no `_wgex_test_` symbols and no `gvisor.dev` module (`go version -m`).

### 6.2 C ABI (`Engine/go/bridge/wgex.h`)

```c
#pragma once
#include <stdint.h>
#include <stddef.h>

typedef int64_t wgex_handle;                 // > 0 valid; < 0 error code
typedef enum { WGEX_OK = 0, WGEX_EINVAL = -1, WGEX_ENOMEM = -2, WGEX_EHANDLE = -3, WGEX_ETUN = -4,
               WGEX_EBIND = -5, WGEX_ECONFIG = -6, WGEX_EUP = -7, WGEX_ESTATE = -8, WGEX_EINTERNAL = -99 } wgex_error_t;
typedef void (*wgex_log_fn)(void *ctx, int32_t level, const char *msg, size_t len);     // msg not NUL-terminated; copy immediately
typedef void (*wgex_event_fn)(void *ctx, int32_t kind, const char *json, size_t len);  // engine/health/transport events

typedef struct {
    int32_t     tun_kind;          // 0 = NE utun fd (mtu must be 0), 1 = packet fd (socketpair), 2 = create utun (root)
    int32_t     tun_fd;            // for kinds 0 and 1
    const char *tun_name;          // kind 2: "utun" (auto-assign); NULL otherwise
    int32_t     mtu;               // kinds 1 and 2
    int32_t     bind_ifindex_v4;   // 0 = unbound
    int32_t     bind_ifindex_v6;   // 0 = unbound
    const char *transport_json;    // TransportSpec; {"kind":"udp"} default
    int32_t     mobile_quirks;     // 1 on iOS/tvOS: DisableSomeRoamingForBrokenMobileSemantics after each apply
    wgex_log_fn log;   void *log_ctx;
    wgex_event_fn event; void *event_ctx;
} wgex_create_params;

/* Process-wide settings; applied by the first wgex_create in the process, later calls with different values return WGEX_ESTATE.
   queue_profile is ignored on macOS (wireguard-go queue sizes are consts there). */
typedef struct { int64_t memory_limit_bytes; int32_t gc_percent; int32_t queue_profile; } wgex_process_params;
int32_t      wgex_configure_process(const wgex_process_params *p);

wgex_handle  wgex_create(const wgex_create_params *p);
int32_t      wgex_set_config(wgex_handle h, const uint8_t *uapi, size_t len);        // full replace (replace_peers=true); parsed from bytes, never converted to a Go string; previous config restored on error
int32_t      wgex_update_endpoints(wgex_handle h, const uint8_t *uapi, size_t len);  // only public_key / update_only=true / endpoint lines; no session loss
int32_t      wgex_up(wgex_handle h);
int32_t      wgex_down(wgex_handle h);
int32_t      wgex_destroy(wgex_handle h);                                             // drains callbacks; returns only after no callback is in flight
int32_t      wgex_bump_sockets(wgex_handle h, int32_t ifindex_v4, int32_t ifindex_v6); // rebind UDP inner transport; replaces a previous attempt, which then reports nothing
int32_t      wgex_set_transport(wgex_handle h, const char *transport_json, size_t len); // swaps SwitchBind's inner transport; never blocks on network
int32_t      wgex_force_handshake(wgex_handle h);                                     // per peer: ExpireCurrentKeypairs + SendHandshakeInitiation; no peer replacement
int32_t      wgex_force_handshake_peer(wgex_handle h, const uint8_t *public_key, size_t len); // the same for one peer; the others keep their sessions
int32_t      wgex_find_utun_fd(void);                                                 // iOS/tvOS: descriptor scan; -1 if none
char        *wgex_public_stats_json(wgex_handle h);                                   // caller frees with wgex_free
const char  *wgex_tun_name(wgex_handle h);
int32_t      wgex_free_os_memory(void);
void         wgex_free(void *p);
const char  *wgex_build_info(void);                                                   // static JSON {app_version, build, engine_commit, go, script_sha}
```

Rules: no function blocks on the network; callbacks run on Go threads (unknown executor); `wgex_destroy` waits for callback drain with a `WaitGroup`; registry under `sync.Mutex`; no package-global logger; no signal handlers; `wgex_set_config` keeps the last good document and re-applies it when `IpcSet` fails.

### 6.3 Memory governor

Constrained profile (extensions): `device.QueueOutboundSize = 256`, `QueueInboundSize = 256`, `QueueHandshakeSize = 256`, `QueueStagedSize = 32`, `PreallocatedBuffersPerPool = 1024` (vars under the `ios` tag; the packets that wait for silent peers must never use up the pool, because the engine then blocks for every peer), `debug.SetMemoryLimit(24 MiB)`, `debug.SetGCPercent(50)`, `FreeOSMemory` on the Swift memory-pressure source. Numbers are tuned by measurement.

### 6.4 Swift `EngineActor`

```swift
public actor EngineActor: EngineControlling {
    public init(configuration: EngineConfiguration) throws(EngineError)   // calls wgex_create; wgex_configure_process first if needed
    public func setConfiguration(_ uapi: borrowing UAPIDocument) throws(EngineError)
    public func updateEndpoints(_ updates: [PublicKey: Endpoint]) throws(EngineError)
    public func up() throws(EngineError); public func down() throws(EngineError)
    public func bumpSockets(v4: UInt32?, v6: UInt32?) throws(EngineError)
    public func setTransport(_ spec: TransportSpec) throws(EngineError)
    public func forceHandshake() throws(EngineError)
    public func forceHandshake(with peer: PublicKey) throws(EngineError)
    public func statistics() throws(EngineError) -> TunnelStatistics
    public var logs: AsyncStream<EngineLogLine> { get }
    public var events: AsyncStream<EngineEvent> { get }                  // includes health events (txWithoutRx, handshakeCompleted, rx) and transport events
    public func shutdown() async                                            // wgex_destroy; idempotent
}
```

`UAPIDocument` (owned by `WGEXCore`) is a `~Copyable` byte buffer produced by `UAPIEncoder` (`replace_peers=true` for full documents, hex keys, literal endpoints) and wiped after the call. The daemon and providers link `WGEXEngine`; everything else talks to `EngineControlling` so `FakeEngine` can stand in.

## 7. macOS network ownership (`WGEXDaemonCore`)

### 7.1 `UTunDevice`
Created by the engine (`tun_kind = 2`); the daemon reads the name back and the index via `if_nametoindex`, and records the creation identity (index plus `ifi_lastchange`) in the journal. Addresses via `CWGEXSysShim` (`SIOCAIFADDR`, `SIOCAIFADDR_IN6`), MTU via `SIOCSIFMTU`.

### 7.2 `RouteTable` and `UnderlayMonitor`
`PF_ROUTE` socket, `RTM_ADD/RTM_DELETE/RTM_GET/RTM_CHANGE` with sequence numbers and reply parsing. Every WGEX route carries `RTF_PROTO2` as an ownership mark in addition to the journal; deletion requires a journal entry, `RTF_PROTO2` present, and the journalled interface identity. Full tunnel uses the `/1` pairs (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`); split tunnels use AllowedIPs routes. IPv6 tunnel addresses are assigned as `/128`, so that macOS adds no route of its own for their prefix and AllowedIPs alone decide the routes. A tunnel route whose exact destination and prefix the Mac's own local network already holds (an unmarked on-link entry on a physical interface, the primary one or another) is left out, the rest is installed and `TunnelStatus.localNetworkOverlaps` names it; it comes back when the Mac leaves that network. Any other route in the way is another VPN's and refuses the start. **There are no endpoint escape routes.** Under the tunnel's own routes a socket bound to the physical interface finds a route only when one is scoped to that interface, so a tunnel whose routes cover its own server also gets scoped `/1` pairs through the physical router, for IPv4 and for IPv6 (the IPv6 pair has not been tried against a real router yet; if macOS refuses it, the tunnel starts without it). Loop prevention is `IP_BOUND_IF`/`IPV6_BOUND_IF` on every engine, carrier and resolver socket (Tailscale's model); a lab test proves WireGuard UDP never appears on the utun and that sends fail cleanly when the underlay is down. The underlay is read from `State:/Network/Global/IPv4` and `/IPv6` → `PrimaryInterface` (per family, with notifications), with `NWPathMonitor(prohibitedInterfaceTypes: [.other, .loopback])` as a secondary signal. The route monitor consumes `RTM_IFINFO/NEWADDR/DELADDR/ADD/DELETE` (filtered to non-self pid), debounced 300 ms, and re-adds missing `/1` routes, re-selects the underlay and rebinds (`bumpSockets(v4:v6:)`). MTU is recomputed on every underlay change: `min(profile override, underlay MTU − 80, 1420 when a carrier is active, 1500)` and applied live.

### 7.3 `DNSConfigurator`
Daemon-owned `SCDynamicStore` session for the daemon's lifetime. Full tunnel: a single key `State:/Network/Service/<WGEX-UUID>/DNS` = `{ServerAddresses, SearchDomains, SupplementalMatchDomains: [""], SearchOrder: <value fixed by P4-04>}` created with `SCDynamicStoreAddTemporaryValue` (an empty supplemental match domain makes the entry a default resolver; this is Tailscale's shipping pattern). Split DNS: `SupplementalMatchDomains: [domains]`. No IPv4 entity, no `OverridePrimary`, no non-schema keys. Updates are `SCDynamicStoreRemoveValue` followed by `AddTemporaryValue` on the same session under the controller actor. Verification parses the resolver list obtained with the read-only external `/usr/sbin/scutil --dns` (besides `pfctl` and its enable gate in §7.4, the only other external process is `/bin/sh` for hooks with recorded consent, §7.11): the WGEX servers must appear first for the empty domain. The regular 5 s check reads the owned key and the store keys that list is built from natively each time, and starts `scutil` only when those have changed or a minute has passed; a start, a network change, a wake and every retry always read the list. Fallback mode if P4-04 fails: journalled `Setup:/Network/Service/<id>/DNS` writes with conditional restoration (Mullvad's model). Non-tunnel DNS is additionally blocked by pf while protected.

### 7.4 `PacketFilter`
Typed rule model → anchor text → `/sbin/pfctl` (`Process` with fixed path, argv array, cleared environment, 10 s deadline, both pipes drained). Binding rules:

- The renderer never emits `set` lines (options are ignored inside anchors). Every rule is `quick`. The last rule is `block drop quick all` only while a kill switch is in force: the tunnel's own, its always-on option, the global Lockdown, or the fail-safe load (§4.2), which assumes one. Without it, `connecting`, `connected` and `error` keep every other rule, so the DNS, tunnel-range and IPv6 blocks hold and all other traffic passes; `disconnecting` keeps only the canary and loopback. Under Lockdown each of these phases ends in the block. See [protection semantics](protection-semantics.md).
- Enable with a reference token (`pfctl -E`, token parsed from stderr and **journalled** before any rule load); release with `-X <token>` on `disconnected` without lockdown; reconciliation reads `pfctl -s References` and adopts or releases only journalled tokens; at most one WGEX token at a time.
- Load with `pfctl -o none -a com.apple/wgex -f -` (rules on stdin; `-o none` because the default optimiser drops rules it considers subsets and reorders `quick` rules, so the read-back never matched); verify with `pfctl -a com.apple/wgex -sr` parsed against the model; dry-run with `-n` first.
- pfctl output drifts between OS releases (RISK-27): macOS 26 prints `Token : N` for `-E` where 15 printed `Token: N`, and `-s References` is a table (PID, process, TOKEN, TIMESTAMP). Parsers accept both forms and keep a golden transcript per release.
- Lab builds only (`WGEX_LAB_BUILD`): two stateful `pass` rules for TCP/22 from the vmnet host keep the lab's SSH alive through blocking phases (`PFContext.labEscapeHatch`). A blocking ruleset otherwise strands the guest. Production never sets it; every lab leak verdict records the exception.
- **No state outlives the rule that allowed it.** Every stateful pass on the physical interface is `keep state (if-bound)`; when rules get stricter the interface is flushed and, because an older service's rules left floating states, every state sourced from the interface's own addresses is killed on any interface (`pfctl -k <address>`), retried, a failure failing the apply. See [protection semantics](protection-semantics.md).
- **States are never flushed globally.** On entering `connecting`, `connected` or `lockdown`: `pfctl -i <underlay> -F states` (a VM check verifies that `-i` restricts the flush; fallback is `-k`-based host kills). Never on captive or disconnect. A state outlives the rule that made it, and an interface flush ends only states bound to that interface, so the passes that apps use on the underlay (the split IPv4 pass, "allow IPv6 outside", the sign-in window, `ListenPort`) are `keep state (if-bound)`. A load that withdraws the split IPv4 pass, or withdraws or narrows the IPv6 pass, flushes its interface before the policy counts as verified; the states of a withdrawn resolver are killed by destination.
- Stock anchor check: the main ruleset must contain `anchor "com.apple/*"`; otherwise protection is `unknown` and no kill switch is claimed. A `pass` rule, a quick rule, a `nat`/`rdr`/`binat pass` rule, or an anchor called ahead of it that holds one (bounded walk: depth 3, 16 anchors; `com.apple*` anchors exempt) also makes protection `unknown` (`pfEarlierPass`, 308, its own reason, sticky until a clean main-rule-set check). It only changes the claim: stop, deactivate, release and recovery never fail on it. Evaluation order and sibling anchors are recorded per macOS release (`pfctl -a com.apple -s Anchors -v`).
- Evaluation canary: a counting rule for root UDP to `192.0.2.1:9` on the underlay; the liveness monitor reads the counter, sends one datagram and reads the counter again with `pfctl -a com.apple/wgex -vsr`; it must have risen between the two reads, because ordinary packets raise it as well. It does so at daemon start, after every macOS build change, on configd/route notifications, and every 5 s while any blocking policy is active. No increment, pf disabled (`pfctl -d` by someone), or a changed anchor → `unknown`, re-enable and reload.

Rule order (connected policy; a kill switch renders no LAN pass, only the link-local discovery passes listed in [protection semantics](protection-semantics.md); `<ulay>` = underlay interface, `<tun>` = utun; endpoints and resolvers from the controller):

```
pass quick on lo0 all
pass out quick on <tun> all
pass in quick on <tun> all
pass out quick on <ulay> proto udp from any to <endpoint-ip> port <endpoint-port> user root keep state (if-bound)      # per endpoint candidate
pass out quick on <ulay> proto tcp from any to <carrier-ip> port <carrier-port> user root keep state (if-bound)        # per carrier bootstrap address (phase 6)
pass out quick on <ulay> proto {udp tcp} from any to <underlay-resolver-ip> port 53 user root keep state (if-bound)    # UnderlayResolver only
pass out quick on <tun> proto {udp tcp} to <tunnel-dns-ip> port 53                                          # explicit; a tunnel DNS server on the LAN or outside AllowedIPs gets a pass on <ulay> here, nowhere else
block drop out quick proto {tcp udp} from any to any port {53 853}                                          # DNS block precedes the DHCP and discovery passes (golden-test asserts the index)
pass out quick on <ulay> proto udp from any port 68 to {255.255.255.255, <lan-subnet>} port 67
pass in  quick on <ulay> proto udp from any port 67 to 255.255.255.255 port 68                              # inbound DHCP: broadcast or the interface's own address only
pass in  quick on <ulay> proto udp from any port 67 to (<ulay>) port 68
pass out quick on <ulay> inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547
pass in  quick on <ulay> inet6 proto udp from fe80::/10 port 547 to fe80::/10 port 546
pass quick on <ulay> inet6 proto icmp6 from {fe80::/10, ::} to {fe80::/10, ff02::/16} icmp6-type {133,134,135,136}   # no redirect (137)
pass in quick on <ulay> inet6 proto icmp6 from <endpoint-ip6> icmp6-type 2                                 # packet too big, endpoint flow only
pass in quick on <ulay> inet proto icmp from <endpoint-ip4> icmp-type unreach code needfrag
block drop out quick on <ulay> to <wgex_tunnel_ranges>                                                      # table: AllowedIPs minus 0/0 and ::/0, tunnel DNS, interface addresses; prevents tunnel-bound traffic reaching the LAN while the tunnel is down
block drop quick all                                                                                        # only while a kill switch is in force
```

`connecting` = the same without the `<tun>` passes; `error` = `connecting` without endpoint passes; `lockdown` = `error`; `disconnecting` = `error` with a kill switch in force, otherwise only the canary and loopback; `disconnected` = anchor emptied (unless lockdown). Connected profiles without a DNS server, with System DNS or with Split DNS also pass the system resolvers on ports 53 and 853. A `ListenPort` is passed inbound (UDP, to `(<ulay>)`, `user root`) while connecting and connected. Captive window (§7.7) leaves out the tunnel-range block and adds `pass out quick on <ulay> proto tcp from any to any port {80 443} user <console uid>` and `pass out quick on <ulay> proto {udp tcp} to <dhcp-resolvers> port 53` and withdraws routes and DNS. `route-to` for Apple services bypassing routing is a version-gated addition, not decided yet. Every policy has a golden file and a lab verdict.

### 7.5 `UnderlayResolver`
Go package `resolver` exposed through the bridge (`wgex_resolve(host, ifindex_v4, ifindex_v6, resolvers_json) → json`), used by the daemon for endpoint and carrier bootstrap resolution under blocking policies and for all re-resolution. Queries go from root sockets bound to the underlay to the resolvers configd lists for the primary service; TCP fallback; results cached with TTL and persisted (last-known-good) in the journal. An unanswered datagram is sent once more within its 2 s. An answer that lacks a family the network can use, because that lookup failed, is not cached and is filled up with last-known-good addresses. mDNSResponder is never relied upon while blocking.

### 7.6 `PowerMonitor` and `LoginSessionMonitor`
IOKit sleep/wake per §4.3 wake rule plus route/DNS/pf re-verification; `SCDynamicStoreCopyConsoleUser` notifications implement ADR-026 (stop non-start-before-login tunnels at logout, remember intent, resume on the owner's next `start`).

### 7.7 Captive window
A journalled sub-state (`captiveWindow{expiresAtContinuous, expiresAtWall}`): removes the DNS key, withdraws the `/1`/AllowedIPs routes (engine stays up), loads the narrowed pass rules, starts a `mach_continuous_time` timer. One extension is allowed (`extendCaptiveWindow` never opens a window): the record keeps `wasExtended`, and the status carries it as the optional `captiveWindowExtended` (additive; no protocol version change). Close or expiry loads the `error` rules first, then routes, DNS key and `connected`. Reconciliation (daemon restart, wake) closes an expired or undetermined window immediately. Known gap: the pass rules persist in the kernel while the daemon is dead.

### 7.8 `Journal`
`/Library/Application Support/WGEX/journal.json`, atomic replace, schema-versioned. As built (`DaemonJournal.swift`): a write-ahead log of `(generation, DaemonStep, willApply | didApply | undo | didUndo)` entries (steps from `validateSecrets` through `commit`, the stop steps, and the reconciliation steps), plus per-generation `GenerationResources` (attempted steps, `TunnelIdentity{name, if_index, creationID}`, addresses, route flags, routes, DNS configuration and key), the pf token and policy, the captive window record (wall and continuous deadlines) and the persisted intents. The document is version 2, and version 3 while a resource holds an IPv6 router for the scoped `/1` pair, so that an older build refuses it instead of leaving those two routes behind. Every commit trims the entries to the current and previous generation and removes repeats. Most changes are appended to `journal.log` beside it; a new generation, a cutover change, an uninstall change, a clean shutdown or a log over 64 KiB writes a new `journal.json` checkpoint. Reconciliation rules are in §4.2.

The journal also remembers, per server name, the addresses that last answered. Names that no registered tunnel uses any more are dropped when a tunnel is removed or installed again.

**Damaged files.** When `journal.json` does not decode or a record of `journal.log` fails its checksum, the daemon copies both files to `*.damaged` (removed by an uninstall that also removes tunnels and settings) and starts again from the last checkpoint that can be read, or from an empty journal. What the lost records said about Lockdown is unknown, so **Lockdown is turned on**: traffic stays blocked unless a tunnel is up, and turning it off needs the administrator right as always. Only during a cutover trial is it known to be off, because a trial is armed only then and every change of it writes a checkpoint: Lockdown stays off and the trial is undone. The service says so in its log, which the app's Log page shows. A journal of a newer version, a file with the wrong owner or mode and a failed read are not treated as damage; there the daemon still refuses.

### 7.9 Secure install and bundle integrity (ADR-025)
After approval the daemon verifies the bundle's designated requirement, then performs the **secure install**: `chown -R root:wheel` and `chmod -R go-w` on `/Applications/WGEX.app`; it refuses privileged operations while any file in the bundle is writable by a non-root user, and the app shows "Secure install needed" with a one-click action: in the service step of setup, whose Continue waits for it, on the Background Service page, and as a notice in the window and the menu that leads there. The check walks the whole bundle: before every start, sign-in window, settings change and network change, on every 5 s tick while there is something to protect, and once a minute while there is not. If the wrapping key is gone from the System keychain, secure install removes the files sealed with it (nobody can open them), creates a new key, and the app supplies the tunnel keys again. A key that is locked or unreadable is never replaced. A daemon outside `/Applications/WGEX.app` reports `notInApplications`. Sparkle is configured for root-owned installs (authorised installer). Bundle self-validation is an integrity check for accidents, not a security boundary; what remains open is in the [threat model](threat-model.md), section 7.

### 7.10 macOS 26 fallbacks

The deployment floor is macOS 26.0 (ADR-002 amendment); iOS and tvOS remain 27.0. Xcode 27.3, Swift 6.4 in Swift 6 mode, warnings as errors and the installed 27 SDK remain required. The engine macOS slice targets `arm64-apple-macos26.0`; the other four slices keep their 27.0 targets.

| API | Where | macOS 26 behaviour | Protection impact |
| --- | --- | --- | --- |
| None identified by compilation | App, daemon, CLI and package targets | Existing API paths; no availability fallback introduced | No protection control weakened; runtime acceptance on 27 is pending (RISK-25) |

The legacy `SecKeychainOpen` call remains isolated in the key-provider method under its deprecation annotation. It is not a 27-only API. macOS 26 runtime testing, including the pf and DNS matrix, runs in the Tahoe guest; the 27 matrix must be rerun before the owner cutover.

### 7.11 Hooks

`HookService` runs `PreUp`, `PostUp`, `PreDown` and `PostDown` text through `/bin/sh -c` as root, only for a profile whose consent record is intact and matches the profile's current hook text. The daemon keeps its own copy of the consented text. `HookPathSafety` refuses a command when a full path written in it, or a folder above it, is not owned by root or can be written by others; paths that the shell builds are not seen. `PreDown` and `PostDown` run once for each tunnel that was up, whichever operation takes it down: a stop, a stop that replaces it, a start in place or the rollback of a trial. A replaced stop does not kill a down hook; the operation that takes over waits for it. See the [threat model](threat-model.md) for the limits.

## 8. Transport layer (phase 6, **not shipped**)

Only plain UDP exists (`TransportSpec.udp`). The relay carriers below are a design with no code or setting behind it. Settings files of earlier versions hold a `relayTransports` switch; it is ignored, and written as off so that those versions still open the file.

### 8.1 Profile schema

```swift
public struct TransportPolicy: Codable, Sendable, Hashable {
    public var candidates: [TransportCandidate]       // ordered; `.udp` first by default
    public var selection: TransportSelection          // .manual(TransportID) | .automatic(FailoverPolicy)
}
public struct TransportCandidate: Codable, Sendable, Hashable, Identifiable { public var id: TransportID; public var name: String; public var spec: TransportSpec }
public enum TransportSpec: Codable, Sendable, Hashable {
    case udp
    case vlessReality(VLESSRealitySpec)
    case vlessWebSocketTLS(VLESSWebSocketSpec)
}
public struct VLESSRealitySpec: Codable, Sendable, Hashable {
    public var server: BootstrapAddress        // numeric IP(s) + port, optional hostname for refresh through UnderlayResolver
    public var uuidRef: SecretRef
    public var serverName: String              // SNI
    public var publicKey: Data                 // 32 bytes
    public var shortID: Data                   // ≤8 bytes
    public var fingerprint: TLSFingerprint     // .chrome (default), .safari26, .firefox148, .random (among MLKEM-capable presets only)
    public var target: WireGuardTarget         // address as reachable from the relay (domain allowed); defaults to the peer endpoint; sent in the VLESS header, never resolved client-side
}
public struct VLESSWebSocketSpec: Codable, Sendable, Hashable {
    public var server: BootstrapAddress; public var uuidRef: SecretRef
    public var host: String; public var path: String /* treated as a secret for redaction */; public var serverName: String
    public var fingerprint: TLSFingerprint; public var earlyData: Int /* 0 = off */; public var target: WireGuardTarget
}
public struct FailoverPolicy: Codable, Sendable, Hashable {
    public var unhealthyWindows: Int           // 2 × 15 s windows of tx-without-rx
    public var recoveryWindow: Duration        // 30 s without failures → healthy
    public var failedEpisodeBackoff: Duration  // 600 s: suppresses automatic *switching*; the current candidate keeps retrying with its own backoff
    public var order: [TransportID]
    public var automaticFailback: Bool         // false
}
```

Carrier transports are restricted to single-peer profiles in v1 (`carrierRequiresSinglePeer`). With a carrier active the effective MTU is 1420 and the effective `PersistentKeepalive` is clamped to ≤ 25 s (`keepaliveClampedByCarrier` shown in the UI).

### 8.2 `SwitchBind` and inner transports
`SwitchBind` is the only `conn.Bind` passed to `device.NewDevice`. `ParseEndpoint` returns a neutral `wgexEndpoint{netip.AddrPort}` valid for every inner transport. `Open` returns immediately with `ReceiveFunc`s that read from internal channels fed by whichever inner transport is active; they block across reconnects and return `net.ErrClosed` only after `Close` (so wireguard-go's receive routines never die from carrier errors). `Send` routes to the active inner transport; while a carrier is reconnecting it drops, counts and returns nil. `BatchSize` is a constant for the device's lifetime (1 on extensions, ≤ 32 on the Mac). Writes to a stream carrier are serialised by a per-stream mutex and carry a 5 s deadline (timeout → close and reconnect). Carrier dialling runs in an owned goroutine started on activation, never inside `Open`. `wgex_set_transport` swaps the inner transport under `SwitchBind`'s own mutex; `BindUpdate` is called only for UDP rebinds. The `udp` inner transport is one unconnected socket per family bound to the underlay interface (no connected sockets in v1).

VLESS framing: request header (`0x00`, 16-byte UUID, addons `0x00`, command `0x02`, port BE, address type `0x01`/`0x02`/`0x03` and address of the target), response header `0x00 0x00` tolerated late, datagrams as 2-byte big-endian length plus payload (drop > 8190 bytes; reject > 65535). Reconnect: jittered exponential backoff 1 s → 60 s, generation-tagged, cancelled by `Close`; bounded queues (256 each way); events `carrierConnected`, `carrierDisconnected(reason)`, `authFailed`, `certificateMismatch`.


### 8.3 Bootstrap and health
Before catch-all routes exist the controller resolves (UnderlayResolver) and verifies the carrier's bootstrap address (handshake success is the proof) through bound sockets; pf `connecting`/`connected` include passes for **every candidate's** bootstrap endpoints from connect time and are recomputed atomically before a switch. Health signals come from engine events (§4.1) plus `carrierConnected`. The optional in-tunnel HTTP probe is off by default and disabled whenever iOS `includeAllNetworks` is on (the provider cannot bind in-tunnel sockets then). Switching is a whole-path commit through the state machine (`reasserting(.transportSwitch)`); NE settings and routes do not change; only the inner transport changes.

## 9. NE provider specifics

- **`ProtocolConfigurationBuilder`** (app side, `WGEXNEClient`) builds the `NETunnelProviderProtocol`: `providerBundleIdentifier = BuildIdentifiers.tunnelExtension`, `passwordReference`, and on **`NEVPNProtocol`** the flags that the 27 SDK exposes only there: iOS `includeAllNetworks`, `excludeLocalNetworks`, `excludeCellularServices`, `excludeAPNs`, `excludeDeviceCommunication` (all set explicitly from `IOSProtection`, never left to defaults), tvOS `enforceRoutes = true`; then `saveToPreferences` and a tunnel restart when a flag changed (Mullvad pattern).
- **`NESettingsGenerator`** (provider side) emits only `NEIPv4Settings`/`NEIPv6Settings` (addresses, included routes from AllowedIPs, no `/120` clamp), `NEDNSSettings` (`allowFailover = false`, `matchDomains` per policy), MTU (1280 default; 1420 cap with a carrier) and `tunnelRemoteAddress = "127.0.0.1"` (constant; the observed endpoint is shown from statistics, and endpoint changes never re-apply settings). v4-only profiles with `.blockOutside` get `NEIPv6Settings(addresses: ["fdf0:7765:7800::1"], networkPrefixLengths: [128])` with included route `::/0` so IPv6 is swallowed by the tunnel. tvOS `allowLAN` adds `excludedRoutes` for `10/8, 172.16/12, 192.168/16, 169.254/16, 224/4, fe80::/10, fc00::/7, ff00::/8` (hardware verification against `enforceRoutes` in P4-14a; if excluded routes lose, `enforceRoutes` defaults to off with on-demand only and the UI says so).
- `NEManagerClient`: Firezone-pattern protocols; load before first save; actor-serialised; skip equivalent writes; after a failed save, reload and retry once with the same change on what the system holds then (a configuration deleted meanwhile stays deleted, one that someone else changed is a conflict); never trust a mutated manager after failure. Conforms to `TunnelBackend`.
- On-demand compiler (`WGEXPolicy`): exceptions before fallback, sorted SSIDs, `.any` on tvOS, disconnect rules for excluded SSIDs, `.cellular` only on iOS; on-demand is disarmed before a manual stop and re-armed on the next user start.
- App ↔ provider: `ProviderMessage` (`status`, `statistics`, `reload(profileID)`, `setTransport`, `logs(since)`) and `ProviderReply`, ≤ 256 KiB.

## 10. Profile store and journal (`WGEXProfileStore`)

Files: `<container>/profiles/<uuid>.json`, `<container>/settings.json` and the journal of unfinished saves and deletions (`mobile-profile-transactions.json` on iPhone and iPad, `mac-profile-transactions.json` on the Mac); the app group container on iPhone, iPad and Apple TV, `~/Library/Application Support/WGEX` for the Mac app; `/Library/Application Support/WGEX/profiles/` for the daemon registry (`ProfileRegistry`: owner uid, revision idempotence, `purgeSecrets`). Keychain items: service `BuildIdentifiers.base`, account `<profileID>/<secret-kind>/<id>`. `KeychainSecretStore` is exercised only in hosted, signed test bundles; `swift test` uses `InMemorySecretStore`. Operations are journalled (`stage secret → write profile → install into backend → verify → retire old secret`); startup reconciliation consults the journal first; migrations keep the previous document until read-back succeeds, and keep it for good when the rewrite would be over the size a load accepts. A profile document that cannot be read stays on disk; iPhone and iPad list it apart, never start it and delete it only when asked. There, a `settings.json` or `ios-shell.json` that was read but does not decode is renamed to `<name>.unreadable` and replaced by the defaults, so it cannot hide the tunnels.

Import pipeline: `ImportSource` (`.file(URL, securityScoped)`, `.documentOpen(URL)` for the registered `.conf` document type and Open-In, `.text`, `.zip(URL)` through the bounded reader, `.qrImage(CGImage)`, `.camera(String)`, `.pairing(ProfilePayload)`) → guards → `parseWgQuick` → `ImportReview` (diagnostics, duplicates, `keyInUseElsewhere` warning when the public key matches an installed profile) → user confirms → `importProfile` → optional `installIntoBackend`. QR text that is not a configuration is reported and never opened.

ZIP import permits at most 1,024 entries including ignored files and directories, 256 KiB per configuration entry, and 256 MiB each for compressed input and total advertised expanded data (`Packages/WGEXProfileStore/Sources/WGEXProfileStore/ZipArchiveReader.swift:10`, `Packages/WGEXCore/Sources/WGEXCore/Configuration/ConfigDiagnostic.swift:33`). Stored and deflate entries are supported (`Packages/WGEXProfileStore/Sources/WGEXProfileStore/ZipArchiveReader.swift:18`). On Mac, Export All Tunnels is available in the main window and File menu; it warns about keys before the save panel and writes flat `.conf` entries in a ZIP (`Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacStatusViews.swift:296`, `Apps/WGEXMac/WGEXMacApp.swift:37`, `Apps/WGEXMac/WGEXMacApp.swift:268`, `Apps/WGEXMac/MacAppModel+ExportAll.swift:17`, `Packages/WGEXProfileStore/Sources/WGEXProfileStore/TunnelArchive.swift:12`, `Packages/WGEXUI/Sources/WGEXUI/Presentation/MacStrings+Export.swift:29`). The menu-bar Import Tunnels command opens the main window's importer (`Packages/WGEXUI/Sources/WGEXUI/Screens/Mac/MacStatusViews.swift:112`, `Apps/WGEXMac/WGEXMacApp.swift:183`, `Apps/WGEXMac/MacAppModel+Import.swift:17`).

## 11. Pairing (`WGEXPairing`, **not shipped to users**)

The library and its tests exist. Apple TV is parked: a release build of the TV app switches pairing off and never opens the receiver. Only development builds reach it.

Protocol version 2 is the only LAN version (ADR-022). Hybrid post-quantum HPKE, suite `XWingMLKEM768X25519_SHA256_AES_GCM_256`, base mode. **QR mode**: the scanned code pins the TV's key by digest. **Manual mode** (no camera, or chosen on both devices): commit-then-reveal of the TV's key. Both modes compare the same six digits on both screens before anything secret is sent.

```
TV                                                        Sender
 invitation {sid, ephemeral X-Wing key pk_TV (1,216 B)}; lifetime 120 s, 3 attempts
 advertise _wgex-pair._tcp TXT{v=2}             (no sid)
 QR: wgex-pair://v2/<sid>/<b64url SHA-256(record("wgex-pair-qr v2", 2, sid, pk_TV))>   (95 bytes)
                                                           QR: scan; manual: pick the TV from the Bonjour list
                                                           connect (TCP), Hello{mode, sid (QR) or empty, nonce_C}
 manual: KeyCommit{sid, H(binding ‖ transcript ‖ pk_TV ‖ challenge)} → sender; sender → KeyCommitAck
 Reveal{sid, pk_TV, challenge}                  → QR: digest must match the scan; manual: commitment must open
                                                           Encapsulation{enc (1,120 B)}, info = binding ‖ suite ‖ roles ‖ H(transcript through Reveal)
 TV spends the invitation; commits to nonce_TV  → SASCommit
                                                           SASCommit, SASReveal{nonce_S}
 TV checks the commitment, counts the attempt   → SASReveal{nonce_TV}
 both: SAS = unbiased 6 digits from exportSecret("wgex-pair-sas v2", binding ‖ transcript)
 TV user accepts                                → Confirm(TV)
                                                           verify; sender user accepts → Confirm(sender)
                                                           SealedProfile{seal(wg-quick, aad = binding ‖ transcript)}  ≤ 65,514 B plaintext
 open; standard parser; overwrite review; store → Receipt(transcript through SealedProfile)
                                                           verified receipt = completed; otherwise outcome unknown
```

Every message is `version 2 | kind | UInt32 length-prefixed fields` of exact sizes inside the 4-byte frame (64 KiB ceiling); the decoder rejects any other version first and depends only on the bytes, and each actor names the one kind it accepts next. The transcript is SHA-256 over a mode-specific v2 domain prefix and every framed message. The binding (version, mode, session ID) and separate exporter labels give distinct SAS, confirmation and receipt keys. Code: `Packages/WGEXPairing/Sources/WGEXPairing/PairingProtocol.swift` (wire format), `Packages/WGEXPairing/Sources/WGEXPairing/PairingCrypto.swift` (transcript and derivations), `Packages/WGEXPairing/Sources/WGEXPairing/PairingSession.swift` (TV) and `Packages/WGEXPairing/Sources/WGEXPairing/PairingSender.swift` (sender).

Each invitation serves one HPKE context: an accepted encapsulation spends it and drops its private key, and any later failure rotates to a fresh session ID, key and QR under the same lifetime and attempt budget, so the old QR stops working. One connection runs at a time; a connection without an encapsulation within 15 seconds is closed and the pending QR stays valid. Attempts are counted when the TV reveals its SAS nonce (3 per session); stray, malformed, v1 or wrong-mode connections cost nothing and a third device cannot exhaust the budget without reaching the SAS. After the sealed profile leaves, the sender never resends: a lost or invalid receipt is reported as an unknown outcome, resolved by the TV's profile list or its overwrite prompt on the next attempt. No system URL scheme is registered; `wgex-pair://` text is accepted only from the in-app scanner. Version 1 has no code path; recorded v1 sessions (`Tests/Fixtures/pairing/v1/`) are rejection fixtures for the tests and the fuzz campaign.

No shipping app offers a sender yet (the Mac action is removed; the iPhone sender follows the Apple TV backend work); the TV receiver adapter runs QR mode. The TV's fallback when pairing is impossible (client isolation, LAN blocked by the sender's kill switch, an older WGEX on either side) is **paste import** via the Continuity Keyboard or a confirmed configuration export through the standard import review; the sender checks LAN reachability first and explains blockers ("Allow LAN is off", "Force all traffic is blocking your local network"). Pairing carries each peer's preshared key, or its absence, byte for byte; per-link PSK provisioning is described in ADR-022.

## 12. CLI (`wgex`)

Embedded at `WGEX.app/Contents/Helpers/wgex` (identifier `<base>.cli`, embedded Info.plist via `CREATE_INFOPLIST_SECTION_IN_BINARY`). Commands (`WGEXCLICore`): `status`, `doctor`, `list`, `up <tunnel>`, `down [tunnel]`, `on-demand <tunnel> on|off`, `boot-intent <tunnel> on|off`, `killswitch <tunnel> on|off`, `export`, `import`, `signin status|extend|end`, `cutover start|confirm|abort|status` and `uninstall [--purge] [--yes]`; `--json` for machine output. [The command line page](command-line.md) has the full syntax, the output and the exit codes. A `<tunnel>` is an exact name or a UUID; names are resolved from the saved tunnels' public documents, read-only (`CLITunnelCatalog`). A UUID is taken as given, unless it is also the name of another saved tunnel: then it is refused with `tunnelAmbiguous` (exit 22), with the tunnels it could mean listed. `up`, `down`, `on-demand`, `boot-intent` and `cutover start` pass on a UUID that no readable saved tunnel has, because the daemon may know a tunnel the store does not show; `killswitch` and `export` need the saved tunnel and end with `tunnelNotFound` (exit 21) without it. The CLI never reads the Keychain: `up` succeeds when the daemon holds the profile's secrets (intended-up or start-before-login); otherwise the daemon asks the console user's running app over `provideSecrets`, and if no app is running `up` exits 3 with `secretsUnavailable: open WGEX to connect`.

The CLI has no keychain-access-groups or app-group entitlement, so it cannot reach the app's Keychain items, and every tunnel save needs those items (copy-on-write keys). `import` and `killswitch` therefore go to the running app, which does them with `MacProfileRepository` and its own store. `import` first reviews the file with `ImportRules` (the rules the review sheet uses) and opens it in the app's review. `export` without keys is written by the CLI itself from its read-only catalogue (the same text as the app's "share without keys"; new file, exclusive create). Keys never leave through a request: `export --with-keys` and `export --all` ask the app to open its own export sheet or Export All flow, and the person finishes there with the normal save panel and keys confirmation. `killswitch` and those open-export requests travel as small public requests (an action, a tunnel identifier or "all", a switch value; no key, no path, no free text) in the user-private spool folder `~/Library/Application Support/WGEX/cli-requests` (`CLIAppSpool`). Any program of the same user can write there, so `MacCLIRequestServer` trusts nothing in a request: requests are ordered and aged by the file system's change time, at most four wait, one prompt shows at a time (others are answered busy), a refusal starts a ten-minute quiet period, kill switch `on` is applied directly and `off` asks in words that do not name a sender, the tunnel is read again after the prompt and only its kill-switch flag is changed, and the CLI checks the saved state after a "done". From the moment an uninstall removes the tunnels and settings, the server neither watches nor creates the folder, so the removed data does not come back while the app is open. That lasts until WGEX is set up again or relaunched; a relaunch after an unfinished uninstall creates the folder again, and finishing the uninstall removes it. Nothing about this changes the XPC protocol. See [the command line page](command-line.md).

## 13. Live Activity (iOS, **not shipped**)

The app has no Live Activity and no widget extension; [ADR-021](adr/ADR-021-platform-extras.md) keeps the design. Two rules hold for whoever builds it: the profile name is hidden on the Lock Screen by default, and an activity without an update for 60 seconds shows "Status unknown, open WGEX" with no protection colour.

## 14. Diagnostics (`WGEXDiagnostics`)

Categories: `app`, `daemon`, `provider`, `engine`, `routes`, `dns`, `pf`, `xpc`, `store`, `pairing`, `transport`, `policy`. Ring buffer per process (4096 lines × 512 bytes; long lines are split with a continuation marker so the redactor sees them whole). An engine line that repeats within ten seconds is counted instead of stored, and the count is written with the next one or when the tunnel ends. A log read redacts only the lines it returns. The diagnostics bundle format `wgex-diagnostics-<date>.zip` uses stored entries written by `WGEXDiagnostics` without external tools, with redacted ring buffers, system info, profile summaries without keys, pf anchor dump (Mac), route excerpt and DNS configuration read through SCDynamicStore. The Mac app offers it as Export Diagnostics… on the Log page. Redaction is exact-match first (every secret, UUID, SSID, profile name, endpoint host, WS path and SNI loaded from the store, including 12-character partial matches) and pattern second (base64 and base64url 42–44 chars with or without padding, 64-hex, UUIDs, IPv4/IPv6 literals and CIDR shorthand unless "include endpoints" is ticked). Daemon diagnostics and log subscriptions are filtered per uid (§5).

## 15. Update flow (macOS, **prepared, not released**)

Sparkle is linked in the Mac app and the install policy exists ([docs/updates.md](updates.md)), but no release is signed or published and no feed or key is configured, so no update is checked. After secure install the bundle belongs to root, so a downloaded update is offered in the menu and installed from Sparkle's window with an administrator's approval; Sparkle's silent flow does not run for such a bundle. Without secure install it installs only while no tunnel is active, connecting or in a trial, or when the user approves. The steps below then follow, with step 3 as the user's explicit "Update service" action.

1. Sparkle downloads and verifies (EdDSA + Developer ID), replaces `WGEX.app` atomically (root-owned after secure install: its installer then needs an administrator), relaunches.
2. New app `hello`. A daemon of the same protocol version answers with its older build. A daemon of another version refuses the envelope, since each daemon reads only its own version; the app then says `hello` in each older version down to `ProtocolCompatibility.oldestHandoverProtocolVersion` (7). Either way an older daemon is offered as an update. The encoding of `hello`, `prepareForUpdate`, `HelloReply`, `ok` and the envelope's own fields is therefore fixed for good. A daemon older than version 7, or newer than the app, cannot be asked to step aside: the app reports a version mismatch, and Register Again is the way out.
3. App sends `prepareForUpdate` (admin right; client build newer) in the version the daemon answered; daemon exits cleanly, pf rules and token stay in the kernel.
4. App unregisters (bounded, 10 s), waits until the status shows the registration gone (10 s), then registers with up to three tries. When macOS wants the service allowed again, the hand-over ends there with "Needs approval again" and the deep link; the app sees the approval within two seconds and connects. Register Again uses the same steps. If the hand-over fails while the old service is still registered, the app connects once, so that launchd starts it again and it restores the tunnel.
5. Launchd starts the new daemon on the next connection: reconciliation (§4.2) applies the blocking policy first, restarts the engine from the daemon store (intended-up secrets persist), re-verifies routes/DNS/pf. Target: under 3 s of blocked time and zero leaked markers.
