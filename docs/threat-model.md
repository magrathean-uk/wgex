# Security and threat model

Status today: macOS (root daemon with `pf`) and iPhone/iPad (NetworkExtension) ship. Apple TV is parked, Linux is paused, and only plain UDP transport exists. Parts of this model that mention carriers (REALITY, WebSocket, VLESS) and pairing describe designs that do not ship; they are kept as the threat analysis for when they do. Sparkle updates are prepared for a signed Mac release, which does not exist yet, and are off in Debug and Lab builds ([updates](updates.md)).

## 1. Assets

| Asset | Where it lives | Impact if lost |
|---|---|---|
| WireGuard private keys, preshared keys, carrier UUIDs, WS paths | Keychain (apps); daemon root store while intended-up, enabled for on-demand or start-before-login | Impersonation of the user's peer; relay abuse |
| Traffic confidentiality and routing integrity | Kernel routes, pf anchor, NE settings | Clear-text leak; DNS leak; MITM via wrong path |
| Root privilege on the Mac | Daemon, bundle | Full machine compromise |
| Device networking integrity | NE settings, pf | Device without connectivity |
| Truth of the status display | UI, menu bar, command line | User believes they are protected when not |

## 2. Trust boundaries and adversaries

1. **Hostile configuration input** (QR, `.conf`, ZIP, pairing payload, pasted text, Open-In): bounded parse. Nothing in it runs by default. Hook lines (`PreUp`, `PostUp`, `PreDown`, `PostDown`) are commands: on the Mac they can run as root, but only across the consent boundary in item 9; on iPhone and iPad they never run.
2. **Other processes of the same user on the Mac**: can talk to the daemon's Mach service only if they pass the code-signing requirement; **until secure install has completed, such a process can modify the user-owned bundle and obtain root** (ADR-025); App Management TCC is the only interim control. After secure install the bundle is root-owned and the daemon refuses privileged operations while any bundle file is non-root-writable. That protects what is inside the bundle, not its name in the folder: `/Applications` is writable by the admin group, so a process of an administrator's account can still rename the whole bundle and put another in its place (section 7).
3. **Other local users**: cannot read a user's Keychain items; cannot drive another user's profiles; cannot change global protection settings without the admin right; cannot start a tunnel unless they are the console user (authorisation table in `architecture.md` §5).
4. **Network adversary**: drop, inject, redirect; mitigated by WireGuard, bound sockets, REALITY/TLS authentication of carriers with named-certificate validation even for numeric addresses, and the kill switch during reconnects.
5. **Malicious app on iOS/tvOS**: sandbox; the provider trusts only its containing app.
6. **Supply chain**: pinned commits, vendored Go deps, offline builds (`GOTOOLCHAIN=local`, `-mod=vendor`, `GOPROXY=off`), committed `Package.resolved` verified against `Toolchain.lock`, licence scan, Sparkle key handling with written steps for backup, loss and theft ([release](release.md#the-update-key)), which have not been rehearsed yet. The builds do not check the contents of the vendored Go modules; `just vendor-check` compares them with a fresh download, at every pin bump and before a release. A software bill of materials is planned, not built.
7. **Apple platform changes**: pf outside API; NE API churn; mitigated by the per-release matrix, the liveness monitor and the designed sysext fallback.
8. **The owner's own session**: agents and tests must never break the host Mac's connectivity (ADR-017, hard rules 1, 11 and 12).
9. **Hook text to root (Mac)**: text from an imported file can become a root command. It crosses only when the tunnel's owner, with the `manage-protection` admin right, consents to the exact text shown (section 3.1). A process that can change a program the hook runs can still gain root (section 7).

## 3. Controls by component

### 3.1 Mac daemon
- Launched by launchd from `BundleProgram`; refuses every tunnel outside `/Applications` and says so; performs secure install after approval (root ownership, non-writable); launch constraints if enforced; refuses privileged operations while the bundle is writable by non-root.
- XPC: listener-level and per-connection code-signing requirements with Developer ID OIDs and `get-task-allow` exclusion; `.privileged` lookups on the client; secrets only after a successful `hello`; authorisation by uid, console session and the `manage-protection` admin right; no cross-uid access; anti-rollback floor and `minClientBuild`.
- Closed message schema (binary plist Codable enums); limits; daemon-allocated generations; no file paths, routes or resolvers from the client outside the validated profile.
- External processes: `/sbin/pfctl` (mutating, arguments built by the daemon) and `/usr/sbin/scutil --dns` (read-only, for verification and diagnostics). `pfctl -E` starts through a fixed `/bin/sh` line that waits until the attempt is in the journal; it holds no text from a client or a configuration. Routes, addresses and the DNS key are native calls.
- Hooks: `/bin/sh -c` runs hook text as root, and only for a tunnel with recorded consent. A grant needs the profile's owner and the admin right. It carries only a hash, and the daemon records its own installed copy of the text when that copy has the same hash. A changed text no longer matches and does not run. Hooks get a minimal environment, no inherited descriptors and at most 30 s each, after which their process group is killed. What they print can hold anything, so it is shown on the Log page and left out of the diagnostics export.
- Hook paths: at consent and again just before each command, the daemon refuses a hook when a full path written in its text, or a folder above it, is not owned by root, can be written by group or others, or has an access control entry that lets anyone change it. Paths that the shell builds (`~`, variables, command substitution, wildcards) are not seen, and the check does not hold the file until it is used.
- State directory 0700 root; files 0600; dirfd-relative opens with `O_NOFOLLOW`; ownership and mode verified; secrets wrapped with a key in the System keychain or Secure Enclave; Time Machine exclusion applied and tested; `RLIMIT_CORE = 0`.
- pf: all-`quick` anchor, no `set` lines, DNS block before LAN, LAN scoped to the underlay's subnet, tunnel ranges blocked on the underlay, DHCP in and out (while the underlay has no IPv4 address, an inbound answer to any destination), NDP without redirects, PMTU messages from endpoints only, journalled enable token, per-interface state kills, evaluation canary and liveness monitor in every enforcing state, stock-anchor check.
- Resolution under blocking: root-only `UnderlayResolver` sockets bound to the underlay with a matching pf pass; mDNSResponder never relied upon while blocking.
- Crash safety: journal with reconciliation that downgrades a persisted `connected` policy before anything else; pf rules and token persist in the kernel; intended-up secrets persist in the root store so recovery needs no app.
- Updates: version handshake, `prepareForUpdate` needs the admin right and a newer client, atomic bundle replacement, authorised installer for the root-owned bundle.
- CLI never reads the Keychain; no symlink creation under `/usr/local`.

### 3.2 NE provider
- Only the containing app can message the provider; messages validated and bounded.
- Secrets fetched by persistent reference at start; never written by the provider.
- Settings verified before `active`; `allowFailover = false`.
- Traffic to an excluded route (`excludedRoutes`) leaves outside the tunnel. These routes have two separate sources:
  - **The tunnel's own exclusions** (iPhone, iPad and Apple TV, [Tunnel exclusions](protection-semantics.md#tunnel-exclusions)): the listed addresses and ranges, and up to 8 addresses for each listed host name. A range that covers every address, the tunnel's own address, its DNS servers or a server written as an IP address is refused. For a server given by host name only that same name is refused: a range that holds the server's address is accepted. Names are looked up on the physical network, so a hostile network can choose which addresses go direct; an answer that is an address of the tunnel or its DNS servers is left out. On iPhone and iPad, Force all traffic, which the kill switch and Lockdown turn on, stops all of these: no name is looked up and no route is excluded. Port exclusions are not supported: they add no route, and the status says so.
  - **Allow LAN** (Apple TV only): the fixed local network ranges, whether or not the tunnel has exclusions.
- Memory governor.
- Descriptor scan in Go.
- Planned, not built: `MemoryExceptionDiagnostic` on iOS 27, and a packet-descriptor bridge as fallback for the scan.

### 3.3 Apps
- Keychain with `ThisDeviceOnly`, no sync; Mac app carries the restricted entitlements with embedded profiles.
- Import pipeline: size and type guards, bounded ZIP reader, parser diagnostics, review screen, no auto-follow of QR URLs, no execution; Open-In routes to review.
- Pairing (protocol v2 only, ADR-022): hybrid post-quantum HPKE (X-Wing: ML-KEM-768 with X25519) so a recorded pairing exchange stays confidential against a future quantum attacker; QR pins the TV key by digest, manual mode uses commit-then-reveal; in both modes the same six digits are compared and accepted on both devices before sealing; nonce commitments stop SAS steering; role-bound confirmations and a transcript-bound receipt; the version is pinned by the scan or the local manual choice, with no negotiation or fallback and v1 rejected; no session ID in Bonjour TXT; attempts counted after the SAS stage; one invitation per HPKE context; 15 s pre-authentication window; no system URL scheme; ≤ 64 KiB; 120 s lifetime. A lost receipt is an unknown outcome, never a resend.
- Preshared keys: a new link gets a freshly generated 256-bit PSK by default and the guidance to set it on the server's peer; existing links, imports and paired copies keep their exact PSK state. A PSK adds protection for recorded WireGuard traffic only while it stays secret, so exports, configuration QR codes and paired copies carry the same custody as the private key.
- Mac app validates the daemon's identity before sending secrets; shows explicit states for unapproved, missing, mismatched, downgraded and insecure-install.
- No analytics, no crash SDK; network use is limited to the tunnel itself and two other things (pairing is not reachable while Apple TV is parked). One is the update check of a signed Mac release with a feed: it reads the list of releases from the update server and downloads from GitHub, is on by default, can be turned off in General, sends no system profile (`SUEnableSystemProfiling` is false) and refuses an appcast without a valid EdDSA signature ([updates](updates.md)). The other is the self-test at the first connection of a tunnel brought in through the setup guide: a DNS query for `captive.apple.com` to the tunnel's DNS server and, for a full tunnel (on the Mac, any tunnel that routes the host), an HTTPS HEAD request to that host through the tunnel, with failed steps retried every 5 s for up to two minutes. For a full tunnel with no DNS server reachable through it, the Mac daemon looks the name up with its own resolver, outside the tunnel; on iPhone and iPad the system resolves it.
- Pasteboard copies local-only with expiry; `SecretField` reveal-once (iPhone, iPad and TV).
- Mac Edit sheet: the private and preshared key rows show fixed-length dots and reveal on click; a second click or Space hides the key again. A revealed key is read from the editor model, never copied into a field of its own; Paste, or the Paste Key button beside a key, replaces it only with a valid key, and the button leaves a hidden key hidden. It hides on focus loss, when its window resigns key or is minimised, on sheet close, on app deactivation and when the key changes elsewhere, and it is never placed in an accessibility label or value while hidden. Edit as Text holds the configuration with its keys only while that view is open and drops it on return to the form, close, window resign and app deactivation; text dropped unparsed is announced. The sheet's own question about lost changes does not count as a window resign, so the text stays until it is answered.

### 3.4 Engine and transports
- Only plain UDP ships; the carrier bullets below are design.
- wireguard-go pinned and vendored; `govulncheck` in `just lint`; pin-bump checklist ([Engine](../Engine/README.md#moving-the-wireguard-go-pin)).
- Carriers: utls pinned; fingerprints restricted to MLKEM-capable presets; REALITY failure surfaced once with backoff (no probing pattern); WebSocket/TLS validates the named certificate against system roots; no `insecure` option exists.
- Framing validated; oversize frames dropped and counted; write deadlines; bounded queues.

## 4. Protection semantics (what the UI may claim)

The table of claims per platform is in [protection semantics](protection-semantics.md), which is the single source.

The Mac Protection page shows three limits: traffic during a sign-in window, IPv4 that goes direct (split routes and exclusions), and the time before the disk is unlocked at start-up. The other gaps are not shown there; [protection semantics](protection-semantics.md) lists them. In particular, the app does not say that a logout without Lockdown leaves traffic unprotected.

Known gaps: macOS early-boot window until the daemon's first enforcing status; pf pass rules persist while the daemon is dead (captive window); logout without Lockdown leaves traffic unprotected; Apple services that bypass routing on some macOS builds; a connection from before the start that macOS keeps on its user-space fast path, which the packet filter does not see (macOS normally moves such connections within about a second; one QUIC connection of a system service that stayed was seen once in the lab); iOS `includeAllNetworks` update lockout and real-IP leak during updates; CarPlay/Personal Hotspot with local sharing on, local DNS/mDNS with it off; tvOS no kill switch; trusted Wi-Fi names can be imitated; LAN allowance; on the Mac, name lookups of a tunnel without a DNS server, with System DNS or Split DNS, or with a DNS server outside AllowedIPs leave outside the tunnel, also with the kill switch or Lockdown on; admin-to-root exposure, which secure install narrows but does not end (section 7).

## 5. Logging and redaction rules

Private by default; public only phase names, error codes, interface names, generations, counts, durations. Never logged: private keys, PSKs, VLESS UUIDs, REALITY keys, WS paths, raw UAPI, raw configuration text, pairing payloads, Keychain references. `.private`: endpoints, hostnames, IPs, SSIDs, SNIs, profile names. Redactor: exact-match from the store (12-character partial matches included), then patterns (base64/base64url 42–44 chars, 64-hex, UUIDs, IP literals and CIDR shorthand, `PrivateKey`/`PresharedKey` lines, `path=`/`"path":`/`sni`/`host` values); corpus of ≥ 150 seeded leaks including split lines must be fully caught.

## 6. Security tests (minimum)

- Forged client suite: unsigned, ad hoc, wrong team, right team wrong identifier, `get-task-allow` build, old protocol, old `clientBuild`, a genuinely signed old `WGEXDaemon` registered as a user LaunchAgent on the same Mach name (client must refuse it: `.privileged` lookup) → all rejected before decoding.
- Cross-user suite (VM, two users): user B cannot see, start, stop or remove A's profiles, cannot change lockdown/LAN/captive state, cannot start a tunnel while A is the console user, cannot stop the daemon, and B's logs and diagnostics contain none of A's identifiers.
- Hostile IPC fuzz; filesystem races; symlinked `/usr/local` is irrelevant (no symlink creation).
- Secret scan of logs, journal, diagnostics bundle, envelope bytes (raw, base64, hex), `ps -E`, environment during a full connect/disconnect/update cycle → zero hits.
- Parser, ZIP and VLESS-framing fuzzing → no crash, no hang > 50 ms.
- Leak harness verdicts (the rows and their expected results are in `Tools/lab/rows.json`) for every protection state transition, including DNS to the LAN gateway with Allow LAN on, UDP from source port 68 to an external host while blocked, tunnel-range traffic while the tunnel is down, pre-existing connections at connect time, captive window during and after, update handoff, daemon crash with the app quit.
- Pairing MITM harness on v2 (substituted keys in both modes, a relay with both HPKE contexts over the whole attempt budget, late SAS nonce substitution, a one-byte change to every frame); recorded v1 sessions rejected at both actors; attempt exhaustion by a third device; Safari-launched `wgex-pair://` is ignored; pairing and QR fuzzing with v1, version and size negative controls.
- `govulncheck`, licence scan, public-prose denylist per release. An SBOM diff is planned; nothing generates a bill of materials yet.

## 7. Residual risks (accepted, documented here)

The user-facing gaps are also in [protection semantics](protection-semantics.md).

1. Admin-to-root exposure (ADR-025). Before secure install, any process of the user can change the service. After it, two ways remain:
   - Software running as an administrator can replace the whole bundle, because macOS lets the admin group rename entries in `/Applications`. A replaced service runs none of the checks above, and the launch constraint is part of the same bundle. App Management consent and what macOS itself checks when a background item changes are the remaining controls; neither has been tested for this case. An account without administrator rights cannot do it.
   - A process that opened a bundle file for writing before secure install keeps that access, because secure install changes the owner and mode of the existing files and does not replace them. "Verified" describes the files at the time of the check. A running service refuses privileged requests once a file has changed, but the next start would load it. To rule this out, install a fresh copy and secure it before running anything you do not trust.
2. macOS early-boot leak window: accepted; Lockdown enforces once the daemon, after launch, reports its first enforcing status (ADR-009); captive pass rules persisting while the daemon is dead.
3. pf and route-table use outside Apple's supported API surface (ADR-003).
4. tvOS has no kill switch.
5. iOS `includeAllNetworks` update lockout and update-time leak (Apple bugs).
6. Daemon store secrets rely on FileVault at rest.
7. Logout without Lockdown is unprotected.
8. Pairing authenticity rests on the user comparing six digits (a relay wins with probability 10^-6 per attempt, three attempts per session) or on the physical QR scan; CryptoKit's X-Wing implementation is trusted for the hybrid key exchange, and Swift cannot guarantee that every transient copy of key material is wiped.
9. Hooks run as root after consent. Consent pins the text, not the programs it runs: a path that the shell builds is not checked, a checked file can change before it is used, and a hook that leaves its process group outlives the time limit.
