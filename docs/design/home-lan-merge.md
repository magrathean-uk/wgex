# Home LAN merge (v1.1)

Status: design spike, no product code. Branch `c4-homelan`. Binding owner decisions (20 Dec 2026): one tunnel at a time in v1; standard WireGuard `.conf` only; Mac root daemon with pf kill switch; iOS uses NetworkExtension (one active VPN configuration); English only, native controls, no telemetry.

Evidence: **Verified** = read in this repository today. **Unmeasured** = inference a lab or device run must confirm.

## 1. User story

I connect "Work" (full tunnel). My NAS and printer sit on my home LAN behind a second WireGuard server. I want both at once: internet through Work, `192.168.1.0/24` through "Home", with no second toggle and no loop. I keep both `.conf` files exactly as the servers issued them.

"One tunnel at a time" is read as one *connection* in the UI and one daemon intent: the user connects "Work" and Work carries an attached Home leg. Connecting Home alone stays the ordinary single tunnel. The legs share one start, one stop, one kill switch.

## 2. One interface or two? The key problem

A WireGuard interface has one private key, and each server knows its client by that key's public half. Two unrelated `.conf` files carry two different keys, so they cannot be one interface with two peers. The "two peers in one interface" shape works only when both configs share a key (`TunnelProfile.peers` already allows 1...1024 peers, **Verified**, and `TunnelController.routes` / `NESettingsGenerator.generate` already union all peers' AllowedIPs, **Verified**). That is rare; detect it (equal public key) and use it as the trivial path, but it cannot be the plan.

Decision for v1: **two engine instances, one session, on both platforms.**

- **Mac**: two utun devices, both created and owned by the daemon under one intent. Main leg is today's path unchanged. The Home leg is a second `wgex_create` + engine configuration, routes only its non-default AllowedIPs on its own utun. This is the natural fit: the kernel routing table does destination dispatch (longest prefix wins).
- **iOS/tvOS**: one `NEPacketTunnelProvider` (`PacketTunnelProvider`, one `NEPacketTunnelNetworkSettings`), so there is one utun and one `packetFlow`. The provider hosts two engines and a small in-process demux: each engine gets a virtual packet pipe; packets from the flow go to the leg whose AllowedIPs match the destination (longest prefix, Main on ties), and engine output is written back to the flow. Settings carry both legs' addresses and the union of includedRoutes. The engine currently takes the system's utun descriptor (`EngineLinkage.findUTunDescriptor`), so it needs a pipe-backed variant. **Unmeasured**: NE extension memory (about 50 MB class limit) with two engines; the spike in step 1 of the plan measures this first. If it does not fit, iOS ships the shared-key fast path only and tells the user plainly that a second key cannot be merged on this device.

Rejected for v1: two NE configurations (iOS allows one active VPN), and a second root daemon tunnel as a separate "intent" (violates one tunnel at a time, and `PFContext.tunnel` / `TunnelController.intended` are singular today, **Verified**).

Storage: neither `.conf` is modified or re-exported differently. The merge is a relation on the Main profile (`homeLeg: UUID?`, schema bump) plus a derived, never-persisted `MergePlan` computed at start. Export of either profile stays standard `.conf`.

## 3. AllowedIPs conflicts and loop avoidance

All of this is one pure function, `MergePlanner.plan(main:, home:, underlay:) -> MergePlan | [MergeIssue]`, so Mac and iOS apply identical rules.

| Situation | Rule |
|---|---|
| Home AllowedIPs contains a default route (`0.0.0.0/0`, `::/0`) | Strip it from the Home leg and say so. Main owns the default route. A Home config that has only a default route is refused ("nothing to add"). |
| Overlap, different prefix length | Longest prefix wins (kernel on Mac, demux on iOS). `192.168.1.0/24` on Home beats Main's `0.0.0.0/0`, which is the point. Shown, not warned. |
| Identical prefix on both | Main wins; warn naming the prefix. |
| Home route overlaps the underlay's own subnet (café LAN is also `192.168.1.0/24`) | Refuse that route, keep the rest, show it. A tie with the on-link route is ambiguous, and the kill switch already blocks the local network (`allowLAN` is not rendered, **Verified**). |
| Interface `Address` of the two legs overlap | Refuse the merge. |
| Home `Table = off` | Refuse: a leg that routes nothing is meaningless. |
| Endpoint of leg A is inside leg B's AllowedIPs | Carve the endpoint host route out of B (Mac: the existing `TunnelExclusions.carve` plus scoped halves and the uid 0 endpoint pass on the underlay; iOS: `excludedRoutes`). The existing `needsScopedHalves` already does this for a tunnel's own endpoint; the new part is applying it across legs. |
| Endpoint of leg A is inside leg B's *tunnel subnet* (reachable only through B), and B is also routing A's traffic | Refuse: A would carry its own handshake through B, which carries A. Loop by construction. |
| Endpoint is a host name | Resolve on the physical resolver at start (as exclusions do today). If a name of either leg does not resolve, the leg does not start. Never guess a route. |

Rule of thumb enforced by a test: for every endpoint IP of every leg, the plan's route lookup on the *tunnel* tables must not select a tunnel interface.

## 4. DNS precedence

- Main's DNS is the session default (`dnsPolicy` of Main). Home's DNS servers are used only for Home's search domains / match domains (`NESettings.DNS.matchDomains`, **Verified** as the existing split mechanism). A Home config with a `DNS =` line and no domain is kept out of the system resolver and the editor offers a native text field for the home domain (`home.lan`). No domain, no Home DNS: names for the home LAN do not resolve, and the UI says so.
- Home's DNS server address must be inside Home's routes, else it is dropped with a message.
- Mac pf: today DNS (53/853) is blocked except resolvers and `tunnelDNS` on the tunnel (`dns(phase:)`). Merged: Main's DNS passes on the Main utun, Home's on the Home utun only. Neither leg's DNS may pass on the other's utun.

## 5. Kill-switch interplay (Mac pf)

Changes to `PacketFilterRenderer`/`PFContext`: `tunnel: PFInterface?` becomes `tunnels: [PFInterface]` (Main first); `endpoints` already is a list.

- `transport`: one `pass out/in on <utun>` per leg when connected; one endpoint pass (uid 0, underlay) per endpoint of every leg while connecting and connected.
- `tunnelRanges`: union of both legs. The existing `block out on <underlay> to <wgex table>` then keeps Home's ranges off the physical interface even when the Home leg is down: fail closed, not leaked to a local network with the same range.
- Kill switch setting, IPv6 policy, exclusions, Apple services, ports: Main's only. Home's `PostUp`/hooks and Home-side policy options are ignored (hooks run as root after admin consent; a second config must not add them silently).
- Partial states: **Home leg down, Main up**: session stays connected, Home ranges blackholed by the block above, status says "Home LAN unreachable". **Main down**: whole session is reasserting; the ruleset is the existing no-leak phase. A Home failure never lowers protection; a Main failure never promotes Home to the exit.
- iOS has no pf: the NE `includedRoutes` / `excludedRoutes` and `enforceRoutes` behaviour of Main apply; Home ranges are included routes of the same settings, so they cannot leak outside the provider either.

## 6. What the UI shows

- Import: when a config is imported while a profile exists, one native choice: "Add as a separate tunnel" or "Use as home LAN for «Work»". The review shows the `MergePlan` result before saving.
- Editor/tunnel page: `RouteSummary` gains a per-leg form. Today it returns one line per profile and says "All traffic" only for default routes (**Verified**). Merged it returns `Work: all traffic` and `Home: 192.168.1.0/24, 10.8.0.0/24`; "All traffic" can only ever appear on the Main line. Stripped default route, carved endpoint, refused overlap and tie-won-by-Main each get one plain line under it.
- Status: per-leg state (connected, handshake age) in the existing status snapshot; one headline state for the session.
- Native controls only: a menu/picker for the Home config, one text field for the home domain.

## 7. Failure modes

| Failure | Behaviour |
|---|---|
| Home endpoint unresolved / unreachable | Main connects; Home leg shows "Home LAN unreachable"; retry with the existing endpoint rotation. |
| Home handshake never completes | Same as above, no effect on Main or the kill switch. |
| Main fails to start | Nothing starts; Home alone is not brought up as a side effect. |
| Merge now invalid (a config edited, underlay subnet changed to collide) | Re-plan on network change; the colliding route is withdrawn and shown; the session stays up. |
| Roaming | Both legs re-evaluate endpoints; ruleset reloads once with the union. |
| Second leg's hooks present | Ignored with a visible note. |
| iOS memory pressure with two engines | Home leg stops first; Main keeps running. |
| Daemon crash/restart | Intent record carries the home relation; recovery restarts both legs or neither (existing recovery rules, kill switch persists). |

## 8. Implementation plan

1. **Spike, measure** (no UI): iOS two engines in one extension (memory, CPU, battery) and a pipe-backed engine descriptor; Mac second `wgex_create` under one intent. Decide the iOS fallback from the result.
2. `MergePlanner` + `MergeIssue` in `WGEXCore`, pure, with all section 3 rules. Shared-key detection.
3. `TunnelProfile.homeLeg` + schema migration; store and import relation; refusal rules at save.
4. `PFContext.tunnels` and renderer changes; golden rulesets for single (must be byte-identical to today) and merged.
5. Controller: second leg create/configure/route/teardown under the one intent; leg-scoped failure; status per leg.
6. NE: settings generator union plus match-domain DNS; demux; pipe-backed engine.
7. UI: import choice, editor row, per-leg `RouteSummary`, status.
8. Lab: leak and loop verdicts on the VM harness, then an iOS device soak.

## 9. Test strategy

- **Table-driven `MergePlanner` tests**: each row of section 3, including the endpoint-not-routed-via-a-tunnel invariant over randomised but synthetic ranges. This is the safety rule, so it is the main test.
- **Renderer goldens**: existing single-tunnel output unchanged; merged output with both utun passes, both endpoint passes, Home ranges in the block table with Home down (guards fail-closed).
- **NE settings golden** for merged routes, excluded endpoint, match-domain DNS.
- **Controller fake-port tests**: Home failure leaves Main and pf intact; Main failure never promotes Home; stop tears down both legs, in order.
- **Demux unit test** with in-memory packet pipes: longest-prefix dispatch and Main on ties.
- **Lab (not run in the sandbox)**: no packet to either endpoint leaves a tunnel interface; Home-down leaks nothing to a local network with the same subnet.
- Not tested: UI wording, trivial getters.

## 10. Open for the owner

1. Accept two engines (section 2), with iOS fallback to shared-key only if memory does not fit?
2. Home DNS only for an explicit home domain: acceptable for v1?
3. Home `PostUp`/hooks ignored in a merge: acceptable?
