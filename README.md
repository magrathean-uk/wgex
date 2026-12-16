<p align="center">
  <img src=".github/icon.png" width="96" height="96" alt="">
</p>

<h1 align="center">WGEX</h1>

<p align="center">An open-source VPN tunnel client for macOS, iOS, iPadOS and tvOS.</p>

<p align="center">
  <a href="https://magrathean.uk/solutions/wgex/">Website</a> ·
  <a href="https://github.com/magrathean-uk/wgex/tree/main/docs">Documentation</a> ·
  <a href="https://github.com/magrathean-uk/wgex/blob/main/CHANGELOG.md">Changelog</a>
</p>

- A **WireGuard** client with native SwiftUI apps for macOS 26, iOS 27, iPadOS 27 and tvOS 27.
- A userspace WireGuard engine built from the upstream Go implementation and linked as a static library.
- On macOS the tunnel runs in a privileged helper daemon with a firewall kill switch. On iOS and tvOS it runs in a Network Extension packet tunnel provider.
- No accounts, no provided servers, no telemetry, analytics or crash reports, and no update check.

> [!WARNING]
> Pre-alpha. There is no public notarised macOS release; the app, daemon and kill switch have connected end to end only inside the project's macOS 26 lab VM with ad hoc signing. On iOS a packet tunnel path exists and runs on devices. On tvOS the Network Extension is not wired yet and the app runs against fakes only.

## Documentation

- [WGEX on the Mac](docs/mac-app.md): the screens and their words
- [Architecture](docs/architecture.md) and [architecture decision records](docs/adr/README.md)
- [Threat model](docs/threat-model.md) and [protection semantics](docs/protection-semantics.md): what the kill switch covers and what it does not
- [CONTRIBUTING.md](CONTRIBUTING.md): toolchain, checks and hooks
- [CHANGELOG.md](CHANGELOG.md)

### Building

Toolchain minimum versions are in [`Toolchain.lock`](Toolchain.lock); newer is fine. After installing the tools listed in [CONTRIBUTING.md](CONTRIBUTING.md):

```sh
just doctor   # compare the local toolchain with the minimum versions
just --list   # every recipe
just check    # fast gate: lint, macOS matrix, debug build, unit and race tests
```

## Features

- Import tunnels from a `.conf` file or the clipboard, review them before saving, and edit them as a form or as text.
- Kill switch, lockdown after a restart and a timed sign-in window for Wi-Fi captive pages.
- Connect on demand and connect automatically at login or start-up.
- A background service that keeps the tunnel running after the window closes.
- Event log and diagnostics export that never include private keys.
- Private keys are shown as dots in the editor until you click them.

## Security

Report vulnerabilities privately through GitHub security advisories; see [SECURITY.md](SECURITY.md).

## Licence

MIT; see [LICENSE](LICENSE). "WireGuard" is a registered trademark of Jason A. Donenfeld. WGEX is not affiliated with or endorsed by the WireGuard project.

## Credits

Built on the upstream WireGuard Go implementation. Third-party licences and notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
