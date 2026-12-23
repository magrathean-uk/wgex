#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# `just device <check|build|list|install|record>`: the per-device acceptance procedure for iPhone and iPad
# (docs/acceptance/iphone-ipad.md). Only the owner runs these, with a device in hand; no gate does. Every subcommand takes
# --dry-run, which prints the exact commands and runs nothing.
set -euo pipefail
# shellcheck source=Config/Scripts/lib.sh
source "$(dirname "$0")/../../Config/Scripts/lib.sh"
cd "$WGEX_ROOT"

usage() {
  cat >&2 <<'USAGE'
usage: just device <subcommand> [--dry-run]
  check                                  application group, entitlements, identifiers and team agree (no device needed)
  build [--allow-dirty]                  development-signed build for a generic iOS device from this revision
  list                                   attached devices (xcrun devicectl list devices)
  install <device>                       install that build on a device (identifier from `just device list`)
  record --device iphone|ipad --out DIR  create or resume the acceptance record (see record.py --help)
USAGE
  exit 2
}
die() {
  echo "device: $*" >&2
  exit 1
}

dry=0
args=()
for argument in "$@"; do
  if [[ "$argument" == --dry-run ]]; then dry=1; else args+=("$argument"); fi
done
set -- ${args[@]+"${args[@]}"}
(($#)) || usage
sub="$1"
shift

run() { # run <command...>: print it, and run it unless --dry-run
  printf '+ %s\n' "$*"
  ((dry)) || "$@"
}
xcconfig() { # xcconfig <NAME>: a plain setting, Local.xcconfig before Base.xcconfig
  local file value
  for file in Config/Local.xcconfig Config/Base.xcconfig; do
    [[ -f "$file" ]] || continue
    value="$(sed -nE "s/^$1[[:space:]]*=[[:space:]]*(.*[^[:space:]])[[:space:]]*$/\\1/p" "$file" | tail -n 1)"
    [[ -z "$value" ]] || {
      printf '%s' "$value"
      return
    }
  done
}

# The device build and, beside it, the build file that says what it was made from (stamp.py).
built_app() { printf '%s' "$(derived_data)/Build/Products/Debug-iphoneos/WGEX.app"; }

case "$sub" in
  check)
    (($# == 0)) || usage
    run python3 -I Tools/device/check.py
    ;;
  build)
    allow_dirty=0
    for argument in "$@"; do
      if [[ "$argument" == --allow-dirty ]]; then allow_dirty=1; else usage; fi
    done
    revision="$(git rev-parse HEAD)"
    dirty="$(git status --porcelain)"
    if [[ -n "$dirty" ]] && ((! allow_dirty)); then
      die "the working tree has uncommitted changes; the build must come from the public revision (commit or stash them, or pass --allow-dirty and the record will say so)"
    fi
    echo "device: revision $revision$([[ -n "$dirty" ]] && echo ' (dirty tree)')"
    echo "device: stamps version $(xcconfig MARKETING_VERSION), build number $(xcconfig CURRENT_PROJECT_VERSION) (Config/Base.xcconfig); Settings > About shows both"
    run python3 -I Tools/device/check.py
    # build.sh runs: xcodebuild build -scheme WGEX-iOS -configuration Debug -destination generic/platform=iOS
    #   -allowProvisioningUpdates CODE_SIGN_STYLE=Automatic DEVELOPMENT_TEAM=<WGEX_TEAM> "CODE_SIGN_IDENTITY=Apple Development"
    #   WGEX_RESTRICTED_ENTITLEMENTS=YES, into $CLEAN_DEV_BUILDS. Signing talks to Apple only as Xcode's development signing does.
    app="$(built_app)"
    run rm -f "$app.device-build.json"
    run bash Config/Scripts/build.sh ios-device debug
    if ((! dry)); then
      # A tree or revision that changed while the build ran no longer says what went into it.
      if [[ "$(git rev-parse HEAD)" != "$revision" ]]; then die "another revision was checked out while the build ran; build again"; fi
      [[ -z "$(git status --porcelain)" ]] || dirty=changed
    fi
    run python3 -I Tools/device/stamp.py write --app "$app" --revision "$revision" --tree "$([[ -z "$dirty" ]] && echo clean || echo dirty)"
    if ((! dry)); then
      echo "device: built $app"
      echo "device: app reports version $(plutil -extract CFBundleShortVersionString raw -o - "$app/Info.plist"), build $(plutil -extract CFBundleVersion raw -o - "$app/Info.plist")"
    fi
    ;;
  list)
    (($# == 0)) || usage
    run xcrun devicectl list devices
    ;;
  install)
    (($# == 1)) || usage
    [[ "$1" =~ ^[A-Fa-f0-9-]{24,40}$ ]] || die "'$1' is not a device identifier or UDID (see 'just device list')"
    # The app must still be the one that `just device build` made, or the acceptance record would name the wrong revision.
    run python3 -I Tools/device/stamp.py verify --app "$(built_app)"
    # install-ios-device.sh refuses an unsigned or non-development build and an unpaired device, then runs:
    #   xcrun devicectl device install app --device <device> <derived data>/WGEX.app
    run bash Config/Scripts/install-ios-device.sh "$1"
    ;;
  record)
    run python3 -I Tools/device/record.py --app "$(built_app)" "$@"
    ;;
  *) usage ;;
esac
