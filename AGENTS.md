# WGEX

WGEX is a free WireGuard client: a Mac app whose tunnel and optional kill switch run in a root launch daemon, and an iPhone and iPad app with a packet tunnel extension. Both use the upstream WireGuard Go engine, linked in as a static library. Linux is paused and Apple TV is parked until those apps ship: there, only correct code that is plainly wrong.

This file is the short version for anyone, person or agent, who changes the code. `CONTRIBUTING.md` holds the details of the toolchain and the gates, and `docs/README.md` lists the documents.

## Layout

| Path | What it holds |
| --- | --- |
| `Apps/` | `WGEXMac`, `WGEXiOS`, `WGEXTV`, each with its entitlements, the `wgex` command (`WGEXCLI`) and the hosted tests |
| `Daemon/` | The executable of the Mac service; its logic is in `Packages/WGEXBackendMac` |
| `Extensions/` | Packet tunnel extensions, with their entitlements |
| `Packages/` | Swift packages: `WGEXCore` (parser, values), `WGEXPolicy`, `WGEXProfileStore`, `WGEXBackendMac` (daemon, XPC, pf), `WGEXBackendNE` (iPhone tunnel), `WGEXEngine`, `WGEXDiagnostics`, `WGEXUI` and others |
| `Engine/` | The Go engine, its C bridge, the paused Linux core (`go/wgexd`) and build scripts |
| `Config/` | Build settings, the launch constraint of the Mac service, scripts and their tests |
| `Tools/` | Linters, lab, store, fuzz and device tools |
| `Tests/` | Shared fixtures, UI tests and integration tests |
| `Vendor/` | Licence texts and notices of the projects WGEX adapted code from; `Vendor/PATCHES.md` links the upstream files at their pinned commits |
| `docs/` | Public documents, with decision records in `docs/adr/` |

Do not edit upstream code (`Engine/go/vendor/`, `Vendor/`) or generated files. To change the Xcode project, edit `project.yml` and run `just gen`, which writes `WGEX.xcodeproj` and the `*.generated.swift` files. A new source file in `Apps/`, `Daemon/` or `Extensions/` needs `just gen` as well.

## Commands

| Task | Command |
| --- | --- |
| Check the tools | `just doctor` |
| First checkout: tools, engine, project | `just bootstrap` |
| Build | `just build mac`, `just build ios`, or `just engine` for the engine alone; `just engine-test` builds the engine variant that the `WGEXEngine` tests link |
| Test one package | `just test <Package>`, with the name of a folder in `Packages/`; the core is `just test WGEXCore` |
| Test the iPhone app | `just test ios`, and `just smoke ios` for its screens; both run in a simulator |
| Test the engine | `just test engine` and `just test go-race` |
| Lint the whole tree | `just lint-new`; unlike `just lint` it also reads files that Git does not track yet |
| Documents | `just docs-check` |
| Test the build scripts | `just tooling-selftest`, or one class such as `just tooling-selftest JobsCapTests` |
| Offline lab tests | `just lab-scripts-test` |
| Whole gate: lint, builds, unit and race tests | `just check` |

These recipes sign nothing with a real identity and start neither the Mac app nor its service. `just test mac` only builds the Mac app's hosted tests; no recipe runs them yet.

Run the smallest check that proves the change while you work, then `just lint-new` and `just check` before you open the pull request. The gate passed only if its last line is `check: passed (N gate steps, all exit=0)` and it exits with 0.

## What must stay true

- **The status never claims more than was measured.** People decide what to send by it. A failed or outdated measurement never reads as protected.
- **With the kill switch or Lockdown on, traffic stays blocked when in doubt.** No change of tunnel, network or process may open a gap. A new tunnel starts with the kill switch off, because it can cut a person off.
- **Hooks do not run by default.** A hook in a configuration is text from a stranger that would run as root. It runs only on the Mac, through `/bin/sh`, after the person and an administrator agree to that exact text. Never on iPhone or iPad.
- **Keys stay where they belong.** They live in the Keychain and the daemon's sealed store. They never reach a log, an error text, the command line or a diagnostics export, and leave the app only when the person exports tunnels and confirms that the file holds keys.
- **No telemetry, no accounts.** Besides the tunnel and the name lookups it needs, the app makes two requests of its own: the first-connection self-test, which looks up and contacts `captive.apple.com`, and the update check, only in a signed Mac release built with an update address. Name any new one in `docs/privacy.md`.
- **Standard WireGuard `.conf` files only.** What the stock client accepts must import, and an export must work there again. The import review shows everything that will take effect.
- **The daemon trusts nobody by default.** It admits callers by code signature and checks the right for each request, because it runs as root.
- **The engine is linked only into the daemon and the tunnel extensions**, and packages depend on each other only as `Tools/lint/check-package-deps.sh` allows, so that the apps stay free of privileged code.
- **Stored profiles and journals keep opening.** A new stored field needs a new document version and a migration, so that an older build refuses the document instead of losing the field. This needs approval, see below.
- **Provenance and licences stay with the code.** No copyleft code. Code taken or adapted from another project is entered in `THIRD_PARTY_NOTICES.md` or `Vendor/PATCHES.md`, and needs approval, see below.

## Never on the machine you work on

The app and its service change routes, DNS and the packet filter, so a mistake cuts the machine off or opens it. Do not start the Mac app, the daemon or `wgex`, load or flush `pf` rules, or install or remove the service there. Behaviour that needs a live tunnel is tested in the lab guests, which a maintainer starts. If a change can only be seen on screen, say in the pull request that you did not see it run.

Test data is synthetic: made-up keys, and names and addresses from the documentation ranges. This repository is public, so keep local paths, machine names, personal configuration and raw logs out of every file and commit message.

## Needs the maintainer's approval first

- Everything that signs with a real identity, uploads, publishes, installs an app or drives a guest, a device or a test peer: `just release mac`, `just build-own-mac`, `just build ios-store release <TEAM_ID>`, `just build ios-device`, `just install-ios-device`, `just device`, `just lab` and `just testpeer`. Setting `WGEX_RELEASE_SEND_TO_APPLE` or `WGEX_RELEASE_PUBLISH` is the maintainer's own step, never yours.
- Entitlements, signing requirements and bundle identifiers.
- The XPC protocol, the journal and the stored document format.
- New dependencies, code from other projects, `LICENSE` and the App Store text.
- A change, in either direction, to what is on by default: kill switch, Lockdown, hooks, IPv6 or DNS.

Ask in an issue or in the pull request and wait for the answer there.

## Where decisions live

`docs/overview.md` has the product rules, `docs/architecture.md` the design, `docs/protection-semantics.md` the meaning of each status word and `docs/threat-model.md` the limits. Decision records in `docs/adr/` are history: where they differ from the current pages in `docs/`, the pages win, and where a page differs from the code, one of the two is a fault to report. Mark an old record as superseded instead of rewriting it. Open work is in the GitHub issues.

## Done means

- The change does one thing on a branch from the current `main`, reaches it by pull request, and its diff holds nothing private or unrelated.
- A test fails without the fix, for every fault that a test can show.
- The documents say what the code now does.
- The pull request names the commands that ran, their results and what was not tested, such as a device or a lab run.
