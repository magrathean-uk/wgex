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
just build mac   # also: ios, tv, all; add release for a release build
just test mac    # also: ios, tv, all, or a package name
just check       # fast gate: lint, macOS matrix, debug build, unit and race tests
```

`just build mac` signs ad hoc. `just build ios-store release <TEAM_ID>` archives the iPhone and iPad app for the App Store or TestFlight with your team and the full entitlements (a plain Xcode archive of Release is ad hoc and carries none of them); it refuses without a team, or with a team other than the `WGEX_TEAM` in your local settings file (below), and never exports or uploads. `ios` and `tv` build for the simulators. `ios-store`, `ios-device` and `build-own-mac` need your own signing identity: copy `Config/Local.xcconfig.example` to the same name without `.example` (git-ignored) and set your team, certificate and provisioning profile. Nothing personal is committed.

### iPhone and iPad builds

| For | Command | Configuration |
| --- | --- | --- |
| Simulator | `just build ios` | Debug, or Release with `just build ios release` |
| Your own device, development-signed | `just build ios-device` | Debug only |
| App Store or TestFlight archive | `just build ios-store release <TEAM_ID>` | Release only |

The device build also needs `CLEAN_DEV_BUILDS`, the absolute path of a folder for build output outside the checkout. The other two builds do not. Export it in the shell you build from:

```sh
export CLEAN_DEV_BUILDS="$HOME/wgex-builds"
just build ios-device
```

The app is then in `<base>/<checkout name>-<12 hex digits>/derived-data/Build/Products/Debug-iphoneos`, where `<base>` is `WGEX_BUILD_ROOT` if you set it, else `CLEAN_DEV_BUILDS`. Keep both variables as they were for the build when you run `just install-ios-device` or `just device`, which look for the app there.

`just build ios-device` stops before it generates or compiles anything when:

- **you add `release`**: `ios-device builds Debug only`. Use `ios-store` for a Release archive.
- **`CLEAN_DEV_BUILDS` is not set, or is a relative path**: `ios-device needs an absolute CLEAN_DEV_BUILDS`. There is no fallback to `TMPDIR`, as there is for the other builds.
- **`WGEX_BUILD_ROOT` points to another place**: `is not under CLEAN_DEV_BUILDS`. This variable outranks `CLEAN_DEV_BUILDS` for every build, so unset it or point it to a folder under `CLEAN_DEV_BUILDS`.
- **`<base>` is inside the checkout or is the folder that directly holds it, or `WGEX_BUILD_ROOT` is relative**: `must be absolute, outside the repository and not the folder it is in`. For a checkout at `~/src/wgex`, `~/src` is refused and `~/src/builds` is not.

## What the build gives you

- **Mac**: `WGEX.app`, the root launch daemon `WGEXDaemon` and the `wgex` command-line tool inside the app. The daemon is registered from the app and needs your approval in System Settings.
- **iPhone and iPad**: `WGEX.app` with the `WGEXTunnel` packet tunnel extension.
- **Apple TV**: builds for the simulator only. The app is not wired to a tunnel.
- `just engine` builds the Go engine into `WGEXEngine.xcframework`, in the git-ignored `Binary` folder of `Packages/WGEXEngine`. It is linked only into the daemon and the tunnel extensions.

Mac releases go through `just release mac`: see [release.md](release.md).
