# Build guide

WGEX is built from a public checkout with your own Apple Developer account. There is no prebuilt release. Minimum tool versions are in [`Toolchain.lock`](../Toolchain.lock); newer is fine. The full contributor workflow is in [CONTRIBUTING.md](../CONTRIBUTING.md).

## Requirements

- macOS 26 or 27 on Apple silicon, and full Xcode (Toolchain.lock names the minimum).
- The Homebrew and Go tools listed in CONTRIBUTING.md.
- A writable scratch directory outside the checkout, exported as `TMPDIR`.

## Steps

```sh
just doctor      # compare local tools with the minimum versions
just bootstrap   # doctor, engine, engine-test, gen (first checkout)
just build mac   # also: ios, ios-device, tv, all; add release for a release build
just test mac    # also: ios, tv, all, or a package name
just check       # fast gate: lint, macOS matrix, debug build, unit and race tests
```

`just build mac` signs ad hoc. `just build ios-store release <TEAM_ID>` archives the iPhone and iPad app for the App Store or TestFlight with your team and the full entitlements (a plain Xcode archive of Release is ad hoc and carries none of them); it refuses without a team, or with a team other than the `WGEX_TEAM` in your local settings file (below), and never exports or uploads. `ios` and `tv` build for the simulators. `ios-store`, `ios-device` and `build-own-mac` need your own signing identity: copy `Config/Local.xcconfig.example` to the same name without `.example` (git-ignored) and set your team, certificate and provisioning profile. Nothing personal is committed.

## What the build gives you

- **Mac**: `WGEX.app`, the root launch daemon `WGEXDaemon` and the `wgex` command-line tool inside the app. The daemon is registered from the app and needs your approval in System Settings.
- **iPhone and iPad**: `WGEX.app` with the `WGEXTunnel` packet tunnel extension and a Live Activity extension.
- **Apple TV**: builds for the simulator only. The app is not wired to a tunnel.
- `just engine` builds the Go engine into `WGEXEngine.xcframework`, in the git-ignored `Binary` folder of `Packages/WGEXEngine`. It is linked only into the daemon and the tunnel extensions.

Mac releases go through `just release mac`: see [release.md](release.md). There are no `sbom` or `bump` recipes yet; those names in the `justfile` stop with "not implemented".
