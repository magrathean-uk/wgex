#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Reused-guest build floor (L12). The daemon refuses to start under a bundle older than the highest build it has ever
# admitted (FloorError downgradeDetected, state file min-build). `cause` says whether that is why the daemon is not up;
# `reset` is lab only: it clears the floor on this guest and starts the daemon again; `clear` only removes the floor file.
# Run with guard.sh in front (stdin).
set -euo pipefail
guest_guard
app=/Applications/WGEX.app
floor_file='/Library/Application Support/WGEX/min-build'
label="$(basename "$app"/Contents/Library/LaunchDaemons/*.plist .plist)"
[[ "$label" =~ ^com\.magrathean\.[a-zA-Z0-9.-]+$ ]] || {
  echo 'floor: installed bundle has no single daemon plist' >&2
  exit 1
}
floor="$(sudo -n cat "$floor_file" 2>/dev/null || echo 0)"
build="$(plutil -extract CFBundleVersion raw -o - "$app/Contents/Info.plist")"
case "${1:?action required}" in
  cause)
    # Two independent signs: the recorded floor above the bundle's build, or the daemon's own refusal in its log.
    refused="$(/usr/bin/log show --last 5m --info --style compact --predicate 'process == "WGEXDaemon"' 2>/dev/null | grep -ciE 'downgradeDetected|FloorError' || true)"
    if [[ "$floor" =~ ^[0-9]+$ && "$build" =~ ^[0-9]+$ ]] && ((floor > build)) || ((refused > 0)); then
      printf 'floor: daemon build floor %s is above this bundle (build %s): FloorError downgradeDetected\n' "$floor" "$build"
    else
      printf 'floor: not the cause (floor %s, bundle build %s)\n' "$floor" "$build"
      exit 1
    fi
    ;;
  reset)
    sudo -n launchctl bootout "system/$label" 2>/dev/null || true
    sudo -n rm -f "$floor_file"
    sudo -n launchctl bootstrap system "$app"/Contents/Library/LaunchDaemons/*.plist
    printf 'floor: reset from %s; daemon started (lab guest only)\n' "$floor"
    ;;
  clear)
    # Only the floor file goes. For a daemon that launchctl cannot bootstrap again (a booted-out background item, error 5),
    # the caller then restarts the guest, and the boot-time load starts the installed build.
    sudo -n rm -f "$floor_file"
    printf 'floor: file removed (was %s); the daemon is not touched (lab guest only)\n' "$floor"
    ;;
  *) exit 2 ;;
esac
