#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# One daemon-restart trial: restart the daemon, then bring the tunnel up through the CLI or the app's Connect button, and
# print what happened with guest-clock stamps. measure.py turns the lines into the delay. Run with guard.sh in front (stdin).
#   trial cli|app PROFILE-NAME TIMEOUT-SECONDS
# Lines: restart T | attempt T rc=N message | up T (request accepted / the tunnel left idle) | active T | FAIL reason
set -euo pipefail
guest_guard
[[ "${1:-}" == trial ]] || exit 2
surface="${2:?surface}" name="${3:?profile name}" timeout="${4:?timeout}"
[[ "$surface" =~ ^(cli|app)$ && "$name" =~ ^wgex-lab-[a-z0-9-]+$ && "$timeout" =~ ^[1-9][0-9]*$ ]] || exit 1
cli=/Applications/WGEX.app/Contents/Helpers/wgex
gui="$HOME/lab/gui"
label="$(basename /Applications/WGEX.app/Contents/Library/LaunchDaemons/*.plist .plist)"
first_line() {
  local text="${1%%$'\n'*}"
  printf '%s' "${text:0:120}"
}
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
phase() { "$cli" status --json 2>/dev/null | plutil -extract phase raw -o - - 2>/dev/null; }
id=
for file in "$HOME/Library/Application Support/WGEX/profiles"/*.json; do
  [[ -f "$file" && "$(plutil -extract profile.name raw -o - "$file" 2>/dev/null)" == "$name" ]] && id="$(plutil -extract profile.id raw -o - "$file")" && break
done
[[ "$id" =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]] || {
  echo "FAIL no saved profile named $name"
  exit 0
}
# Start from a stopped tunnel, so "up" below is caused by this trial.
"$cli" down >/dev/null 2>&1 || true
for ((i = 0; i < 30; i++)); do
  if [[ "$(phase || true)" == idle ]]; then break; fi
  sleep 1
done
[[ "$(phase || true)" == idle ]] || {
  echo 'FAIL the tunnel did not stop before the trial'
  exit 0
}
before="$(pgrep -o -x WGEXDaemon || true)"
start="$(now)"
printf 'restart %s\n' "$start"
sudo -n /bin/launchctl kickstart -k "system/$label"
deadline="$(perl -e 'printf "%.3f", $ARGV[0] + $ARGV[1]' "$start" "$timeout")"
up=0
while awk -v n="$(now)" -v d="$deadline" 'BEGIN { exit !(n < d) }'; do
  pid="$(pgrep -o -x WGEXDaemon || true)"
  if [[ -z "$pid" || "$pid" == "$before" ]]; then # the old daemon is still the one answering; not a restart yet
    sleep 0.5
    continue
  fi
  current="$(phase || true)"
  if ((up == 0)); then
    if [[ "$surface" == cli ]]; then
      out="$("$cli" up "$id" 2>&1)" && rc=0 || rc=$?
      printf 'attempt %s rc=%s %s\n' "$(now)" "$rc" "$(first_line "$out")"
      ((rc != 0)) || {
        printf 'up %s\n' "$(now)"
        up=1
      }
    elif [[ -z "$current" ]]; then
      printf 'attempt %s rc=1 status not answering yet\n' "$(now)"
    elif [[ "$current" != idle ]]; then
      printf 'up %s\n' "$(now)"
      up=1
    else
      # Press only while the tunnel is idle: a second press on a connecting tunnel would disconnect it.
      out="$(bash "$gui/asu.sh" osascript "$gui/ax-action.applescript" WGEX 1 wgex.main.connectionCommand press-only AXButton 2>&1)" && rc=0 || rc=$?
      printf 'attempt %s rc=%s %s\n' "$(now)" "$rc" "$(first_line "$out")"
    fi
  elif [[ "$current" == active ]]; then
    printf 'active %s\n' "$(now)"
    exit 0
  fi
  sleep 0.5
done
if ((up == 0)); then echo "FAIL not up within ${timeout}s of the restart"; else echo "FAIL up but not active within ${timeout}s"; fi
