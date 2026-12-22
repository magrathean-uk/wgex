# Protection semantics (what the UI may claim)

Status today: macOS (root daemon, `pf`) and iPhone/iPad (NetworkExtension) ship. The kill switch is per tunnel and **off by default** on a new tunnel. The tvOS column is design only: Apple TV is parked and its app has no wired backend. Linux is paused and has no protection claims.

| Claim | macOS | iOS/iPadOS | tvOS |
|---|---|---|---|
| Protected | Routes, DNS key, pf connected policy verified, canary hit, engine up | NE settings applied; on-demand armed | NE settings applied; on-demand armed |
| Blocked | pf connecting/error/lockdown verified, canary hit, and the loaded rules end in `block all` (a kill-switch-off failure state is Unprotected) | Only lifecycle states measured as blocking by P4-13a with `includeAllNetworks` on | never claimed |
| Unprotected | Disconnected, no lockdown; manual stop | Disconnected or manual stop | Disconnected |
| Captive window | Routes and DNS withdrawn, narrowed pass-out, countdown | not available | not available |
| Unknown | Verification failed, canary not hit, pf disabled, stock anchor missing, secure install pending | Settings pending | Settings pending |

Known gaps: macOS early-boot window until the daemon's first enforcing status; pf pass rules persist while the daemon is dead (captive window); logout without Lockdown leaves traffic unprotected; Apple services that bypass routing on some macOS builds; iOS `includeAllNetworks` update lockout and real-IP leak during updates; CarPlay/Personal Hotspot with local sharing on, local DNS/mDNS with it off; tvOS no kill switch; trusted Wi-Fi names can be imitated; LAN allowance; tunnel exclusions (below); interim admin-to-root exposure before secure install.
On macOS, a connected split profile sends IPv4 traffic outside its tunnel routes directly over the physical network and keeps DNS in the tunnel.

## Kill switch, local network, IPv6 and lockdown (owner decisions of 20 Dec 2026, revised after security review)

- **Kill switch** is a per-tunnel option. **A new tunnel (import, create) has it off.** A profile saved before the option existed keeps today's behaviour: on the Mac it decodes with the kill switch **on** (the Mac always blocked), on iPhone, iPad and Apple TV with it off (they never blocked, and a migration must not switch Force all traffic on). The kill switch is always written to the profile document, so an explicit off survives a round trip. Off: while the tunnel is connecting, reasserting (wake, roam, endpoint change) or failed and the user still wants it connected, macOS renders the full ruleset minus the final `block all`, so the DNS blocks, the tunnel-range block and the IPv6 block still hold and nothing else is blocked; the status says unprotected, never blocked. Once the user has left the tunnel only the liveness canary and loopback remain. On: traffic outside the tunnel is blocked while the tunnel is connecting, up or failed.
- **Lockdown always blocks.** The global Lockdown forces every blocking state to end in `block all` whatever the configured tunnel's own kill switch says (the daemon passes the Lockdown to the packet filter with every policy). No IPv6 pass is rendered in Lockdown either, whatever a former profile allowed.
- **A kill switch blocks the local network too.** macOS: the packet filter has no LAN pass and the global "Allow local network" setting is no longer read (the renderer ignores it). The underlay keeps only DHCP and DHCPv6; neighbour and multicast-listener discovery (ICMPv6 130-136 and 143, from any source to `fe80::/10` and `ff02::/16`, plus 135 and 136 between the underlay's own IPv6 subnets, so a solicitation with a global source gets its advertisement); the tunnel endpoint and path-MTU messages; and the profile's own LAN DNS server, with state so its reply is admitted. iPhone and iPad: `includeAllNetworks` on with `excludeLocalNetworks` off (also for the older Force all traffic flag); the tunnel page, the status, the exclusion handling and the validation warning all use these effective flags, and the Local network toggle is disabled while they are in force. Apple TV: unchanged (no kill switch; Allow LAN keeps its excluded routes). Where the switch is turned on WGEX warns: "Printers, NAS and other local devices will be unreachable while this tunnel is active."
- **IPv6 on a full IPv4-only tunnel** is blocked outside the tunnel while connected, with the kill switch on or off. "IPv4-only" is decided by AllowedIPs alone: all IPv4 routed and the IPv6 default (`::/0`) not covered, whatever addresses the interface has (an IPv6 address with only `0.0.0.0/0` routed is still IPv4-only). macOS: `::/0` is routed into the tunnel (the engine has no IPv6 peer, so it is dropped) and `block out inet6` on the underlay follows the link-local passes. iPhone, iPad and Apple TV: `::/0` is routed into the tunnel, through a placeholder address when there is no IPv6 address, next to the real address when there is one. Only an explicit "allow IPv6 outside" choice keeps IPv6 flowing. A split IPv4 tunnel is unchanged. Import still asks a profile with no IPv6 address to choose a policy.
- **Sign-in window** (macOS): two minutes by default (1, 2, 5 or 10 minutes in Protection); a request above the daemon's own limit is clamped to it. While it is open the banner says "Your traffic is not protected until the window ends. Use it only to sign in." With the kill switch on, the console user may also reach the underlay's LAN subnets (gateway and portal) on any TCP port, for portals on ports such as 1003 or 8880; that pass exists only while the window is open. With the kill switch off the window renders no blocking rules beyond the DNS and IPv6 protections, but routes and DNS are still withdrawn. Lockdown keeps blocking inside the window.
- **Always-on lockdown** is an advanced per-tunnel option, off by default. macOS: once the tunnel is verified and committed it arms the daemon's persisted Lockdown (ADR-009), never during a failed start and never while a cutover trial is armed. The daemon reports Lockdown in its status (`lockdownActive`), and the app's settings cache follows it, so a later change of another global setting does not send a stale "off" and disarm it. Lockdown loads from daemon launch and survives a stop, logout, reboot and daemon restart; the Lockdown switch in Protection is the way off (turning the option off on the tunnel does not release it). iPhone and iPad: `includeAllNetworks` on, local network blocked, and one connect-on-any-interface on-demand rule whatever the on-demand option says; a manual stop still disarms on-demand (ADR-009). Apple TV: not available.
- **The status word follows the rules.** `blocked` is claimed only when the loaded packet filter really ends in `block all` (or is the fail-safe block-all load); a kill-switch-off failure state is `unprotected`, and "blocked by policy" (which decides Disconnect versus Reconnect and whether a profile can be deleted) comes from the same source.
- **Known open points:** the ICMPv6 and MLD passes and their pfctl read-back names (including type 143) are checked in the test suite only, not on hardware; IPv6 blocks still use `block drop`, so apps without fast fallback wait for a timeout; with the kill switch off, app DNS in the connecting and failed states is blocked by the DNS block (only the daemon's own resolver passes), by design.

## When "Protected" stops (dead peer detection)

"Protected" means the tunnel is up and the peer has been answering. The engine counts a send as outbound intent whether or not the operating system accepted it, so a firewall, pf rule or dead interface that makes sends fail is noticed as well as a peer that stops replying. Failing sends never shorten the wait: a wake, a roam, a pf reload or a few seconds of "host unreachable" must not flip the status. When no reply has come for 15 s the daemon forces a handshake, and if none completes within 7 s (the handshake retry interval of 5 s plus 2 s) the tunnel stops being "Protected". The check runs at that moment, not on the next 5 s tick.

- **With traffic or failing sends:** the window opens 15 s after the last reply and the peer is declared lost 7 s later unless a handshake completes: about 22 to 23 s in all (the engine samples once a second).
- **Idle with PersistentKeepalive k:** about k + 22 s (the first keepalive is the first send).
- **Idle without keepalive:** at the next traffic; nothing is sent, so nothing can be noticed.

What changed for idle tunnels: a send that fails now counts like one that succeeds, so a failed keepalive, or a failed handshake attempt after a wake or socket change, starts the same 15 s window a successful one starts; before, it was invisible. An idle tunnel whose peer is briefly unreachable is therefore declared lost no earlier than a tunnel with traffic: the window must still run 15 s, and a forced handshake that completes during the following 7 s keeps it "Protected". A lasting outage is now detected at about k + 22 s, where before failed sends were never seen. The count of consecutive failed sends is kept for diagnostics (engine log) only.

A live peer that only answers keepalives late, and a wake from sleep, never change the status: a forced handshake that completes keeps it "Protected". With the kill switch off, traffic keeps leaving through the tunnel's routes during those seconds; the status is the signal, not a block.

## Tunnel exclusions

A tunnel can list addresses, CIDR ranges (IPv4 and IPv6) and host names whose traffic leaves on the physical network instead of the tunnel while the tunnel is up. Excluded traffic also bypasses the kill switch, and the Protection page says so.

- **macOS:** the excluded ranges are cut out of the tunnel's routes, so excluded traffic follows the Mac's own default route; no route names the router, so a router change needs no route change. The packet filter passes traffic sent to an excluded range, and traffic received from one, on the physical interface in every blocking state of that tunnel, except DNS (ports 53 and 853), which stays blocked there. An excluded range that contains the Mac's own address does not open anything else: traffic from that address to a destination outside the exclusions stays blocked.
- **iPhone, iPad and Apple TV:** the ranges become the tunnel's excluded routes.
- **Force all traffic (iPhone and iPad):** iOS ignores excluded routes while Force all traffic is on, so exclusions are not applied then: all traffic stays in the tunnel. WGEX keeps the Force all traffic setting as it is and still starts the tunnel; checking the tunnel gives a warning, and the tunnel's status says "Exclusions are not applied while Force all traffic is on." Turn Force all traffic off for the exclusions to apply.
- **Host names** are looked up on the physical network when the tunnel starts, and again on reconnect and network change (macOS). A name that cannot be looked up is shown as a warning; its traffic stays in the tunnel and the tunnel still starts.
- **DNS:** apps still look excluded names up through the tunnel's DNS, so no name leaks to the local network. A service that answers differently by location can give apps an address that WGEX did not exclude; that traffic then stays in the tunnel. Exclude the address range instead when this matters.
- **Limits:** up to 64 entries; no entry may cover every address, the tunnel's own address, its DNS servers or its server.

### Local ports (macOS)

A tunnel can also list local ports, for an app such as a torrent client listening on port 1911. Entries are a port (`1911`, TCP and UDP), a port with a protocol (`1911/tcp`, `6881/udp`) or an inclusive range (`6881-6889/udp`). A local port is the Mac's own end of the connection: traffic sent from that port and traffic arriving for it.

- **Any app, bound or not (IPv4).** While the tunnel is connected, IPv4 traffic from a listed port leaves on the physical network with the Mac's own address, whether or not the app is bound to the physical interface. The packet filter sends it to the router of the physical network and translates its source address; replies come back the same way. If that translation is missing, the traffic is blocked; it never leaves with the tunnel address.
- **What stays in the tunnel:** destinations that exist only inside the tunnel (its own network and its DNS servers) and DNS (ports 53 and 853), even from a listed port.
- **IPv6 stays in the tunnel for now.** IPv6 port exclusion is not supported yet: IPv6 traffic from a listed port goes through the tunnel like any other traffic, so it is neither excluded nor leaked; only an app that binds itself to the physical interface uses it outside the tunnel, as below. The tunnel's status names the ports held back this way; their IPv4 traffic is still excluded.
- **Custom packet filter configuration.** The translation needs the stock `nat-anchor "com.apple/*"` line in `/etc/pf.conf`. Without it only apps bound to the physical interface use the listed ports outside the tunnel, and the tunnel's status names the ports.
- **Routes (IPv4 only).** An app bound to the physical interface has no route of its own while a tunnel holds the default route. So while a tunnel with listed ports is up, the daemon adds two IPv4 routes (`0.0.0.0/1` and `128.0.0.0/1`) on the physical interface through its router, and removes them when the tunnel goes down or the ports are removed. That lets a bound app reach the network under a full tunnel.
- **IPv6 has no such route yet.** On an IPv6 full tunnel, a bound app on a listed port cannot reach IPv6 destinations.
- **What passes:** while the kill switch is on, the packet filter passes the listed ports and protocols on the physical interface, outbound from that interface's own addresses and inbound to them, IPv4 and IPv6, in every blocking state of that tunnel. Nothing sent from the tunnel address passes there untranslated, DNS (ports 53 and 853) stays blocked, and removing a port or switching tunnel withdraws the passes at once.
- **Limits:** up to 16 port entries, ports 1 to 49151 (49152 to 65535 is the range apps use for ordinary connections and is refused), at most 1024 ports per range, and never the tunnel's own listen port.
- **iPhone, iPad and Apple TV:** port exclusions are not supported. Port entries are kept in the tunnel but ignored, and the tunnel's status says they are not supported on this device.

### In configuration files

Exclusions travel in a WireGuard configuration as a whole-line comment in `[Interface]`, which the official WireGuard apps ignore:

```
[Interface]
PrivateKey = ...
Address = 10.64.0.2/32
# WGEX-Exclude = 192.0.2.0/24, 2001:db8::/32, 198.51.100.7, example.com, 1911, 6881-6889/udp
```

The key is not case sensitive, the line may repeat, and entries are separated by commas. WGEX writes it back on export, addresses first, then host names, then ports. A profile saved before ports existed has none.
