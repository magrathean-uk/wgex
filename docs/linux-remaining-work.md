# Linux: what exists and what remains

Status: findings only (issue #20). Linux is frozen until the Apple release ships. Nothing here changes product code. Written 21 Dec 2026 on branch `c2-linux-scope`.

Owner decisions that bind this work (20 Dec 2026): standard WireGuard `.conf` only, English only, native platform controls only, no telemetry. macOS keeps its root launch daemon and pf kill switch.

## 1. Current state

`go test` over every package in `Engine/go` (darwin host, Go 1.27 per `go.mod`): every package with tests passes. Packages without tests report `no test files` (`internal/abicheck`, `internal/sockbind`, `internal/testnet`, `wgexd/ports`, `wgexd/linux/tunnel` on darwin).

Important limit: all `wgexd/linux/*` packages and `Engine/go/cmd/wgexctl/dial_linux.go` carry `//go:build linux`, so that run did **not execute them**. What I verified for them on this host: `GOOS=linux go vet` over every package is clean (they compile and type-check). Their tests have not been run in this task. Some of them skip unless root or `WGEX_TEST_TUN=1` (see section 4).

## 2. What exists

| Area | Location | What it does |
| --- | --- | --- |
| WireGuard engine | `Engine/go/engine`, `transport`, `tun`, `resolver` | Engine over wireguard-go. `tun.CreateKernelTUN` opens `/dev/net/tun` on Linux (`Engine/go/tun/create_linux.go`, needs `CAP_NET_ADMIN`). `internal/sockbind` has `SO_BINDTODEVICE` for Linux. Rootless e2e proof on netstack TUNs is `Engine/go/engine/e2e_test.go`. |
| Portable daemon core | `wgexd/contract`, `ports`, `registry`, `journal`, `profile`, `policy`, `diagnostics`, `rpc` | Request/reply/event contract, effect ports, profile registry (owner-scoped, CAS revisions), journal compatible with the Swift checkpoint (shared fixtures in `journal/testdata`), `.conf` parser/validator, policy, framed RPC with secret grants and the event hub. |
| Controller | `wgexd/controller` | Generation-fenced `Loop`, `Lifecycle` (journalled start/stop/recover over the four ports), `Boot`, `Cutover`, `Captive`, `Maintenance` (underlay rebind), `OnDemand`, `StatusCoordinator`. |
| Engine adapter | `wgexd/engineport` | Implements `ports.Engine` on the Go engine; takes a platform `DeviceFactory`. |
| Linux adapters | `wgexd/linux/*` | `tunnel` (TUN create/observe/remove, netlink address+MTU), `routes` (rtnetlink, dedicated table plus rule, endpoint pins, durable `Ledger` interface), `resolver` (`resolved` per-link adapter over an abstract `ResolvedPeer`; `resolvconf` managed-file fallback for whole-tunnel DNS), `filter` (nftables table, output and forward kill switch, via `nft` command), `state` (fd-relative, no-symlink private state dir, owner-bound secrets), `ipc` (Unix socket, `SO_PEERCRED` admission, logind seat for console eligibility, group fallback), `service` (systemd `Type=notify` lifecycle, `Run`/`RunUntilSignal`). |
| Client | `cmd/wgexctl` | `status`, `connect PROFILE_ID`, `disconnect`; one request per call over `ipc.Dial`. Defaults `/run/wgex`, `daemon.sock`, group `wgex`. Not Linux-only in source but `dial_other.go` returns unsupported elsewhere. |
| Packaging stub | `Daemon/Linux/wgexd.service`, `Daemon/Linux/README.md` | Hardened unit (ambient `CAP_NET_ADMIN`/`CAP_NET_RAW`, `StateDirectory`, `RuntimeDirectory`, `NoNewPrivileges`, strict filesystem). README states the executable is delivered by "the later Linux composition task". |

## 3. What is missing for a working Linux daemon

Verified by search: there is no `main` for wgexd, no D-Bus client (nothing vendored), no implementation of `registry.Repository`, `routes.Ledger`, `resolver.ResolvConfLedger`, `Ownership`, or `controller.LifecycleJournal` backed by Linux state, and no code that turns an admitted `contract.Request` into a controller call. `Engine/go/cmd` holds only `wgexctl` and the test-tagged `wgex-engine-test`.

1. **Entry point**: a new `main` package for wgexd under the `cmd` directory of `Engine/go` (Linux build tag; thin). Composition root: open `state`, build `journal`, registry repository, ledgers; construct the four ports plus `Lifecycle`/`Loop`/`Boot`; start `ipc.Listen`; run under `service.RunUntilSignal` with a stop timeout under the unit's 30 s. Flags only for paths (state dir, runtime dir, group); no environment-driven behaviour that weakens policy.
2. **Request dispatcher** (portable, in `wgexd`, not Linux-only). Maps each `contract.Operation` to registry/controller calls, with admission (`rpc`), owner from `ports.Principal`, replies and `Hub` events. Mac's Swift daemon has its own today; this is the piece that will let one Go daemon serve every platform. `Hello`, `Status`, `StartIntent`, `Stop`, `InstallProfile*`, `RemoveProfile`, `SubscribeEvents` are enough for wgexctl; the rest can return `HostUnsupportedPlatform` until needed.
3. **Persistence glue**: registry repository, routes ledger (table and priority reservation that survives crashes), resolv.conf ledger, resolver ownership check, and the lifecycle journal, all over `linux/state`. Secrets: the owner-bound secret store exists; decide with the owner how at-rest protection works (the `state` doc says bytes must arrive already encrypted where required; no key source is defined on Linux). Open question, not decided here.
4. **Netlink and routes integration**: the adapters exist; missing is wiring plus the **bypass for the engine's own UDP socket**. `sockbind` offers `SO_BINDTODEVICE`; routes uses a dedicated table and rule. A full-tunnel default route must not capture the endpoint, so endpoint pins (supported in `RouteIntent`) must be derived from resolved endpoints, and the policy-rule design (fwmark vs pins) must be settled and tested. Also needed: link/address/route change monitoring (netlink multicast) to feed `Maintenance` and `OnDemand` the way SystemConfiguration does on macOS. Nothing watches the network on Linux yet.
5. **DNS**: `resolved` adapter needs a real D-Bus transport for `ResolvedPeer` (`org.freedesktop.resolve1`). No D-Bus library is vendored; adding one is a dependency and supply-chain decision for the lead (vendoring policy, `THIRD_PARTY_NOTICES.md`). `ResolveUnderlay` is explicitly not provided by either adapter: endpoint hostname resolution must use a path that does not go through the tunnel, otherwise start can deadlock or leak. Needs its own adapter (scoped resolver bound to the underlay interface via `sockbind`). Split DNS only on resolved; the file fallback is whole-tunnel only by design.
6. **Kill switch**: `filter` renders an nftables table with output/forward rules. Missing: boot-time install before the daemon connects anything (the block must survive daemon crash, and `Stop` must keep it when teardown is uncertain, per `service` doc), readback verification feeding `Protected`, and a decision on using `nft` binary versus netlink-native nftables (the binary is a runtime dependency and PATH/trust concern under a strict unit; the unit currently has no `ExecPaths`/binary allowance work done). Also ordering relative to Docker/firewalld/ufw tables (priority and hook choices) and the loopback/DHCP/LAN allowances in `AllowLAN`.
7. **systemd unit**: exists. Needs review once the binary exists: `RestrictAddressFamilies` already allows `AF_NETLINK` (enough for rtnetlink and `nft`), but the `nft` binary also needs to be executable and findable under `ProtectSystem=strict`; `ReadWritePaths=-/etc/wgex` vs the resolv.conf fallback, `After=network.target` vs `network-online.target`/`systemd-resolved.service`, `Restart=on-failure` interacting with a held kill switch, a `wgex` group created by the package, and `/dev/net/tun` access (`PrivateDevices=no` set).
8. **Packaging**: nothing yet. Needs a decision between `.deb`/`.rpm`/tarball plus install script, user/group creation (`sysusers.d`), `tmpfiles.d` if required, reproducible static build (`CGO_ENABLED=0`; the Linux daemon does not need cgo, only the C ABI packages do), signing and update path (ADR-020 covers Apple only), uninstall that removes the nft table and state on request. No telemetry or update pings.
9. **Diagnostics and logs**: `diagnostics` redactor/ring exist; journald output and the `Logs`/`Statistics` operations need wiring. English only.
10. **CLI polish**: `wgexctl` cannot import a profile or send secrets ("this command does not send secrets"). A usable Linux product needs `import PATH.conf`, `list`, `remove`, using the secret-frame path in `rpc`. No GUI is planned in the findings; if wanted, native controls only (decision pending, out of scope).

## 4. Ordered steps, rough size, rootless testing

Size: S ≈ 1-3 days, M ≈ 1 week, L ≈ 2+ weeks, one engineer. Rootless method: run `go test` inside `unshare --user --map-root-user --net --mount` (user + net namespaces; the owner's Hostman box supports rootless TUN there). Inside it "root" has `CAP_NET_ADMIN` over a private network namespace only, so TUN, rtnetlink, nftables and routes act on the namespace, not the host. Prefer `unshare -Urn` plus `ip link set lo up`; use a veth pair to a second namespace to simulate an underlay and a peer. Nothing mutates host networking. Not tested rootless: real `systemd-resolved` and logind sockets, `SO_PEERCRED` across distinct real UIDs (needs `newuidmap` subordinate IDs or a container), and the systemd unit itself.

| # | Step | Size | Rootless test in a user netns |
| --- | --- | --- | --- |
| 0 | Run the existing Linux-tagged tests in the netns (baseline). Remove `t.Skip` reliance on `WGEX_TEST_TUN` by detecting `CAP_NET_ADMIN` instead. | S | `go test` of the `wgexd/linux`, `tun` and `internal` package trees under `unshare -Urn`, on the Hostman box. Expect `ipc` ownership tests to skip or need adaptation (they use real chown). |
| 1 | Persistence glue (registry repository, routes ledger, resolv.conf ledger, lifecycle journal) over `linux/state`, with crash-safe reservation tests. | M | Pure filesystem under `t.TempDir()`, no namespace needed; add crash-injection (kill between save and effect) tests. |
| 2 | Portable request dispatcher with admission and events, for the operations wgexctl needs; the rest refuse typed. | M | Unit tests with fake ports (as controller tests do). Reuse `contract` fixtures; Swift and Go share them so behaviour stays identical. |
| 3 | `cmd/wgexd` composition and `service` wiring; `wgexctl import/list/remove`. | M | In the netns: start daemon with state and runtime dirs in a temp dir, drive through `wgexctl`; policy uid is the mapped uid. Check start/stop with partial startup. |
| 4 | Routes plus endpoint bypass and netlink change monitor. | L | Netns with a veth "underlay" and a second netns acting as peer: full-tunnel on, assert the engine's UDP still leaves via the underlay (no loop), assert route/rule cleanup and crash reconciliation. Monitor tested by adding/removing addresses in the netns. |
| 5 | Underlay resolver adapter and D-Bus `resolved` transport (dependency decision first). | M-L | Underlay resolver: a UDP DNS responder in the second netns. Resolved: needs real `systemd-resolved`, not available in a user netns; test against a fake D-Bus peer (session-bus-style private `dbus-daemon` in the namespace, if available) and keep `ResolvedPeer` fakes for logic; real resolved verified on the lab VM later (needs the lead's approval, no VMs started by this task). |
| 6 | Boot-time kill switch, verification to `Protected`, `nft` vs netlink decision, coexistence with other tables. | M-L | nftables in a user netns works with `CAP_NET_ADMIN` over the netns (kernel must have unprivileged userns plus nf_tables, confirm on Hostman). Leak test à la ADR-017: a marker UDP listener in the second netns must receive nothing while blocked, including after daemon SIGKILL; verify rules persist and Stop under uncertainty retains the block. |
| 7 | End-to-end: two daemons (or daemon plus wireguard-go peer) across netns, handshake, ICMP/UDP, DNS via fake resolver, kill switch leak test. | M | All inside `unshare`; the netstack e2e in `Engine/go/engine/e2e_test.go` remains the userspace oracle. |
| 8 | Unit file review, packaging, install/uninstall, signing. | M | Unit: `systemd-analyze verify` (no root) and `systemd-analyze security`. Package contents checked by listing; actual install only in a disposable lab VM, with approval. |
| 9 | Diagnostics/log wiring, docs, user-facing README. | S | Redaction tests with synthetic data. |

Critical path: 1, 2, 3, then 4 and 6 (both safety-critical; do not ship a connect path before 6 lands). A first usable milestone is steps 0-4 and 6 together.

## 5. What the Linux work should lay down for one Go daemon

Long-term target: one `wgexd` for Linux, macOS, Windows and the iOS core. The Go core is already platform-neutral (`contract`, `ports`, `controller`, `registry`, `journal`, `rpc`, with Swift-shared fixtures). Linux should be the first platform that exercises the whole stack in Go, so it should:

- Keep the dispatcher (step 2) and persistence glue in portable packages behind `ports`, not under `wgexd/linux`. Only syscalls and OS APIs belong in `linux/*`.
- Put the composition root behind a small platform struct that supplies the `ports` set; `cmd/wgexd` becomes per-OS files plus one shared `run`. Windows later adds named pipe IPC, WFP, Wintun without touching the core.
- Keep contract and journal formats frozen to the Swift fixtures; any change goes through both fixture sets.
- Do not pull macOS behaviour into this: macOS keeps its root launch daemon and pf kill switch (ADR-003, ADR-010). Replacing the Swift daemon core with the Go one is a separate, later decision and must not be started by Linux work.
- Not iOS: iOS runs the engine in a NetworkExtension through the C ABI (`bridge`, `cabi`); it will share the controller/engine, not the daemon process. Keep `engine` free of Linux-only imports (currently true).
- Keep the ABI/netstack test paths working on all platforms; Linux CI should run the netns suite plus `GOOS=windows`/`darwin` builds of portable packages.

## 6. Risks and open questions for the lead

- Secret-at-rest key source on Linux (no keychain equivalent) is undecided.
- A D-Bus dependency needs a vendoring decision.
- `nft` binary vs native netlink for the kill switch.
- Whether unprivileged user namespaces and `nf_tables` in them are enabled on the Hostman box needs a one-line check by the owner; I did not probe it (no system changes or VMs).
- Issue #20 itself could not be read: `gh issue view 20` failed in this sandbox (it cannot open the gh config file), so this document follows the task text only. Cross-check against the issue.
