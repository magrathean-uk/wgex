#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Daemon bootstrap, guest side: observe and act, never judge (Tools/lab/bootstrap-verdict.py judges). Run with guard.sh in
# front (stdin). The label is the one daemon plist name of the installed bundle.
#   facts LABEL    key=value lines about the loaded daemon and the installed bundle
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
  facts)
    daemon="$app/$(plutil -extract BundleProgram raw -o - "$plist")"
    printf 'installed_exe=%s\n' "$daemon"
    printf 'installed_at=%s\n' "$(stat -f %c "$daemon")"
    printf 'build=%s\n' "$(plutil -extract CFBundleVersion raw -o - "$app/Contents/Info.plist")"
    if info="$(sudo -n launchctl print "system/$label" 2>/dev/null)"; then
      echo loaded=1
      pid=
      while IFS= read -r line; do
        # launchctl prints `pid = N` only while a process exists.
        if [[ "$line" =~ ^[[:space:]]*pid\ =\ ([0-9]+)$ ]]; then pid="${BASH_REMATCH[1]}"; fi
      done <<<"$info"
      printf 'pid=%s\n' "$pid"
      if [[ -n "$pid" ]]; then
        printf 'exe=%s\n' "$(ps -p "$pid" -o comm= 2>/dev/null || true)"
        # etime is [[dd-]hh:]mm:ss; the start time is now minus that.
        age="$(ps -p "$pid" -o etime= 2>/dev/null | awk -F'[:-]' 'NF { n = NF; s = $n + 60 * $(n - 1); if (n > 2) s += 3600 * $(n - 2); if (n > 3) s += 86400 * $(n - 3); print s + 0 }' || true)"
        if [[ "$age" =~ ^[0-9]+$ ]]; then printf 'started=%s\n' "$(($(date +%s) - age))"; else echo started=; fi
      fi
    else
      echo loaded=0
    fi
    ;;
  load)
    sudo -n launchctl print "system/$label" >/dev/null 2>&1 || sudo -n launchctl bootstrap system "$plist"
    ;;
  restart)
    sudo -n launchctl kickstart -k "system/$label"
    ;;
  *) exit 2 ;;
esac
