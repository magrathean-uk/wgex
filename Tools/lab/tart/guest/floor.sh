#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Reused-guest build floor (L12). The daemon refuses to start under a bundle older than the highest build it has ever
# admitted (FloorError downgradeDetected, state file min-build). `cause` compares the recorded floor with the installed
# bundle now: exit 0 only when that comparison shows the floor above the bundle, exit 1 for any other answer;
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
# No floor file means no floor (0), as the daemon reads it. A file that cannot be read is not a floor of 0.
if ! floor="$(sudo -n cat "$floor_file" 2>/dev/null)"; then
  if sudo -n test ! -e "$floor_file"; then floor=0; else floor=unreadable; fi
fi
build="$(plutil -extract CFBundleVersion raw -o - "$app/Contents/Info.plist")"
case "${1:?action required}" in
  cause)
    # Only the current numbers decide. The log reaches back past a reset, an install or a reboot, so a refusal in it may be
    # settled by now: it is reported as history, next to the daemon's latest failure.
    # The patterns are the three forms in which a Lab daemon logs a failure (logLabFailure in Daemon/WGEXDaemon/main.swift).
    failures="$(/usr/bin/log show --last 5m --info --style compact --predicate 'process == "WGEXDaemon"' 2>/dev/null | grep -E ' failed, type: |Lab system adapter failure, code: |Lab host guard refused an adapter' || true)"
    above=1
    numbers=1
    if [[ ! "$floor" =~ ^[0-9]+$ || ! "$build" =~ ^[0-9]+$ ]]; then
      numbers=0
      echo 'floor: unknown: the recorded floor or the bundle build cannot be read as a number'
    elif ((floor > build)); then
      above=0
      printf 'floor: daemon build floor %s is above this bundle (build %s): FloorError downgradeDetected\n' "$floor" "$build"
    else
      printf 'floor: not the cause (floor %s, bundle build %s)\n' "$floor" "$build"
    fi
    if ((above != 0)) && [[ "$failures" == *'type: FloorError case: downgradeDetected'* ]]; then
      if [[ "$numbers" == 1 ]]; then
        echo 'floor: the daemon log of the last 5 minutes holds an earlier build floor refusal; it says nothing about the floor now'
      else
        echo 'floor: the daemon log of the last 5 minutes holds a build floor refusal; without the numbers it may be current or settled'
      fi
    fi
    [[ -z "$failures" ]] || printf 'floor: latest daemon failure in the log: %s\n' "$(tail -n 1 <<<"$failures")"
    exit "$above"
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
