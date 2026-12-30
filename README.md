<p align="center">
  <img src=".github/icon.png" width="96" height="96" alt="">
</p>

<h1 align="center">WGEX</h1>

<p align="center">An open-source VPN tunnel client for macOS, iOS and iPadOS.</p>

<p align="center">
  <a href="https://magrathean.uk/solutions/wgex/">Website</a> ·
  <a href="https://github.com/magrathean-uk/wgex/tree/main/docs">Documentation</a> ·
  <a href="https://github.com/magrathean-uk/wgex/blob/main/CHANGELOG.md">Changelog</a>
</p>

- A free, open-source **WireGuard** client with native SwiftUI apps for macOS 26 and for iPhone and iPad (iOS 27). Its userspace WireGuard engine is built from the upstream Go implementation and linked as a static library.
- **Mac**: the tunnel runs in a root launch daemon, with an optional `pf` firewall kill switch (off by default).
- **iPhone and iPad**: the tunnel runs in a NetworkExtension packet tunnel provider.
- **Linux** is paused and **Apple TV** is parked; see the [support matrix](docs/support-matrix.md).
- Standard WireGuard `.conf` files only. Hooks (`PreUp`, `PostUp` and the like) are never run by default. No accounts, no provided servers and no telemetry. A future signed Mac release will check for updates, and you can turn that off. Builds you make yourself have no update check unless you set up a feed of your own, and the iPhone and iPad app has none. English only.

> [!WARNING]
> Pre-alpha. There is no public notarised release; you build it yourself with your own Apple account. The Mac daemon and kill switch have connected end to end only inside the project's macOS 26 lab VM with ad hoc signing.

## Documentation

- [User guide](docs/guide.md): install, add a tunnel, move from the official WireGuard app, protection, updates and troubleshooting
- [Command line](docs/command-line.md): the `wgex` tool for the Mac: list, start, stop, sign-in window, review an import, export without keys and every exit code
- [Overview](docs/overview.md): product rules and what ships
- [Support matrix](docs/support-matrix.md)
- [Build guide](docs/build.md)
- [Architecture](docs/architecture.md) and [architecture decision records](docs/adr/README.md) (a historical record)
- [Protection semantics](docs/protection-semantics.md) and [threat model](docs/threat-model.md): what the kill switch covers and what it does not
- [WGEX on the Mac](docs/mac-app.md): the screens and their words
- [Privacy policy](docs/privacy.md) and the [App Store submission pack](docs/store/ios-submission.md)
- [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md)

### Building

Toolchain minimum versions are in [`Toolchain.lock`](Toolchain.lock); newer is fine. After installing the tools listed in [CONTRIBUTING.md](CONTRIBUTING.md):

```sh
just doctor      # compare the local toolchain with the minimum versions
just bootstrap   # first checkout: engine and project
just build mac   # or ios
just check       # fast gate: lint, macOS matrix, debug build, unit and race tests
```

## Features

- Import tunnels from a `.conf` file, a ZIP of them, a folder of them (Mac) or the clipboard (iPhone and iPad also scan a QR code), review them before saving, and edit them as a form or as text. On the Mac, a file that still lacks an address or a server is added as a tunnel to finish; iPhone and iPad refuse it.
- Guided migration from the official WireGuard app on the Mac: bring your tunnels over, turn the official app off (WGEX checks), then make the first connection.
- Per-tunnel kill switch (off by default) and, as an advanced option, lockdown. On the Mac, lockdown holds after a restart and a timed sign-in window reaches Wi-Fi captive pages.
- Connect on demand, and on the Mac connect automatically at login or start-up.
- Exclusions: keep chosen addresses, host names and ports outside the tunnel.
- Export a tunnel as a `.conf` file or a QR code, or share it without keys; Export All writes a ZIP that WGEX can import again.
- A `wgex` command line tool on the Mac for status, start and stop, the sign-in window, import review and export without keys.
- On the Mac, WGEX is a menu bar app with no Dock icon by default, and a background service keeps the tunnel running after the window closes.
- Event log and diagnostics export that never include private keys.
- Private keys are shown as dots in the editor until you click them.

## Support

Questions and bugs go to [GitHub issues](https://github.com/magrathean-uk/wgex/issues).

## Security

Report vulnerabilities privately through GitHub security advisories or by email; see [SECURITY.md](SECURITY.md).

## Licence

MIT; see [LICENSE](LICENSE). "WireGuard" is a registered trademark of Jason A. Donenfeld. WGEX is not affiliated with or endorsed by the WireGuard project.

## Credits

Built on the upstream WireGuard Go implementation. Third-party licences and notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
