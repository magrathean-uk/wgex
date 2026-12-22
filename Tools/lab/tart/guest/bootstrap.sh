#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Daemon bootstrap, guest side: observe and act, never judge (Tools/lab/bootstrap-verdict.py judges). Run with guard.sh in
# front (stdin). The label is the one daemon plist name of the installed bundle.
#   facts LABEL    key=value lines about the loaded daemon, the installed bundle and a real request (guard.sh)
#   load LABEL     load the bundle's daemon plist into the system domain unless launchd already knows it
#   restart LABEL  kickstart -k the daemon, so the process that answers is the installed binary
set -euo pipefail
guest_guard
app=/Applications/WGEX.app
label="${2:?label}"
[[ "$label" =~ ^com\.magrathean\.[a-zA-Z0-9.-]+$ ]] || exit 1
plist="$app/Contents/Library/LaunchDaemons/$label.plist"
[[ -f "$plist" ]] || {
  echo 'bootstrap: installed bundle has no plist for this label' >&2
  exit 1
}
case "${1:?action required}" in
  facts) guest_daemon_facts "$label" ;;
  load)
    sudo -n launchctl print "system/$label" >/dev/null 2>&1 || sudo -n launchctl bootstrap system "$plist"
    ;;
  restart)
    # launchd delays a restart that follows a start by less than the plist's throttle; wait that out first.
    guest_wait_past_throttle
    sudo -n launchctl kickstart -k "system/$label"
    ;;
  *) exit 2 ;;
esac
