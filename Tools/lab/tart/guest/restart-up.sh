#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# One daemon-restart trial: restart the daemon, then bring the tunnel up through the CLI or the app's Connect button, and
# print what happened with guest-clock stamps. measure.py turns the lines into the delay. Run with guard.sh in front (stdin).
#   trial cli|app PROFILE-NAME TIMEOUT-SECONDS
# Lines: selected NAME | restart T | attempt T rc=N message | up T (request accepted / the tunnel left idle) | active T | FAIL reason
# On the app surface `up` also needs a press that the helper reported as delivered (rc=0 path=element): a tunnel that leaves
# idle before one was not started by the button, so the trial fails and names the last press report.
# The app surface selects the tunnel under test itself (sidebar row by arrow keys, then the window title is read back):
# the Connect button acts on whichever tunnel is selected, so a wrong selection would measure another tunnel.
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
# The button helper's report on one line: it prints `pressedAt=T` before `path=element`, so the first line alone would lose the path.
one_line() {
  local text="${1//$'\n'/ }"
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
dash=$'\xe2\x80\x93' # the main window titles itself "NAME $dash status" while the tunnel has one
window_title() {
  local out line
  out="$(bash "$gui/asu.sh" osascript "$gui/ax-dump.applescript" WGEX 1 wgex.main.action 2>/dev/null)" || return 1
  line="${out%%$'\n'*}"
  [[ "$line" == 'AXWindow | name='* ]] || return 1
  line="${line#AXWindow | name=}"
  printf '%s' "${line%% | value=*}"
}
title_is_requested() {
  local title
  title="$(window_title)" || return 1
  [[ "$title" == "$name" || "$title" == "$name $dash "?* ]]
}
# The sidebar rows are wgex.main.tunnel.<UUID> elements; their on-screen order (top to bottom) is the arrow-key order.
sidebar_rows() {
  bash "$gui/asu.sh" osascript "$gui/ax-dump.applescript" WGEX 1 2>/dev/null |
    awk 'match($0, /id=wgex\.main\.tunnel\.[0-9A-Fa-f-]+ /) && match($0, /pos=-?[0-9]+,-?[0-9]+/) {
      row = $0; sub(/.*id=wgex\.main\.tunnel\./, "", row); sub(/ .*/, "", row)
      pos = substr($0, RSTART + 4, RLENGTH - 4); split(pos, xy, ","); print xy[2], xy[1], toupper(row) }' |
    sort -n -k1,1 -k2,2 | awk '!seen[$3]++ { print $3 }'
}
select_tunnel() {
  local rows=() row index=-1 count=0 title i want
  title_is_requested && return 0
  want="$(printf '%s' "$id" | tr '[:lower:]' '[:upper:]')"
  while IFS= read -r row; do rows+=("$row"); done < <(sidebar_rows)
  count=${#rows[@]}
  for ((i = 0; i < count; i++)); do
    if [[ "${rows[i]}" == "$want" ]]; then index=$i; fi
  done
  ((index >= 0 && count <= 64)) || {
    echo "FAIL the sidebar has no row for $name ($count rows read); the tunnel under test cannot be selected"
    return 1
  }
  # Up once per row always reaches the first row, then down to the wanted one (the lab driver's own sequence).
  bash "$gui/asu.sh" osascript "$gui/arrow-keys.applescript" WGEX 1 wgex.main.profiles up "$count" fallback >/dev/null 2>&1 || true
  if ((index > 0)); then bash "$gui/asu.sh" osascript "$gui/arrow-keys.applescript" WGEX 1 wgex.main.profiles down "$index" fallback >/dev/null 2>&1 || true; fi
  for ((i = 0; i < 20; i++)); do
    if title_is_requested; then return 0; fi
    sleep 0.5
  done
  title="$(window_title || echo 'unreadable')"
  echo "FAIL the selected tunnel is \"${title:0:80}\", not $name; no trial was run"
  return 1
}
if [[ "$surface" == app ]]; then
  select_tunnel || exit 0
  echo "selected $name"
fi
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
# The daemon's launchd plist sets ThrottleInterval 60: launchd does not start the daemon again within 60 s of its previous
# start. A trial that restarts a younger daemon would wait out that throttle and report it (about 50 s) as the product's
# recovery time, so each trial first waits (up to 80 s) until the running daemon is older than 62 s.
for ((i = 0; i < 80; i++)); do
  age="$(ps -o etime= -p "$(pgrep -o -x WGEXDaemon)" 2>/dev/null | awk -F'[:-]' '{n=NF; s=$n+60*$(n-1); if (n>2) s+=3600*$(n-2); print s+0}')"
  [[ "${age:-0}" =~ ^[0-9]+$ ]] && ((age > 62)) && break
  sleep 1
done
before="$(pgrep -o -x WGEXDaemon || true)"
start="$(now)"
printf 'restart %s\n' "$start"
sudo -n /bin/launchctl kickstart -k "system/$label"
deadline="$(perl -e 'printf "%.3f", $ARGV[0] + $ARGV[1]' "$start" "$timeout")"
up=0 pressed=0 report=none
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
      ((pressed == 1)) || {
        echo "FAIL the tunnel left idle ($current) before a delivered Connect press; last press report: $report"
        exit 0
      }
      printf 'up %s\n' "$(now)"
      up=1
    else
      # Press only while the tunnel is idle: a second press on a connecting tunnel would disconnect it.
      out="$(bash "$gui/asu.sh" osascript "$gui/ax-action.applescript" WGEX 1 wgex.main.action press-only AXButton 2>&1)" && rc=0 || rc=$?
      report="rc=$rc $(one_line "$out")"
      printf 'attempt %s %s\n' "$(now)" "$report"
      if [[ "$rc" == 0 && " $report " == *' path=element '* ]]; then pressed=1; fi
    fi
  elif [[ "$current" == active ]]; then
    printf 'active %s\n' "$(now)"
    exit 0
  fi
  sleep 0.5
done
if ((up == 0)); then echo "FAIL not up within ${timeout}s of the restart"; else echo "FAIL up but not active within ${timeout}s"; fi
