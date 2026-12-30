#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Launch smoke for the Mac app, run inside the guest, never on the host: launch /Applications/WGEX.app N times; each time wait
# for the main window and the menu bar status item, walk the sidebar once, quit; at the end fail if a new WGEX crash report
# appeared in ~/Library/Logs/DiagnosticReports. Stdout is one summary line, everything else goes to stderr:
#   smoke-launch: PASS|FAIL launches=<run>/<wanted> ok=<n> failed=<n> crashes=<n>
# Exit status: 0 PASS, 1 FAIL, 2 usage.
# Run as the console user, beside its helpers (guard.sh, ax-dump.applescript, arrow-keys.applescript). The supported way is the
# clean-guest route (no SSH), which stages this script and the helpers, runs it and judges its output:
#   just lab clean smoke --out DIR [--launches N] [--timeout SECONDS]
# By hand over SSH: the guest must accept it (on the clean guest `just lab clean ssh` sets it up, once per restored snapshot
# that lacks it), and `just lab gui run` stages only the helpers in the guest's lab/gui directory. Copy this script there first,
# from the repository root, and again after a restore, a reboot or a change to it. One SSH command ends after 600 s, about 40
# launches: ask for fewer, or set WGEX_LAB_SSH_DEADLINE (at most 900).
#   just lab ssh 'mkdir -p ~/lab/gui && cat >~/lab/gui/smoke-launch.sh' <Tools/lab/tart/guest/smoke-launch.sh
#   just lab gui run bash /Users/<lab user>/lab/gui/smoke-launch.sh [LAUNCHES] [--timeout SECONDS]
# Waits are element waits: the targeted AX walk of ax-dump.applescript is polled against a deadline, with no fixed sleeps.
# Test seam: WGEX_SMOKE_DRIVER=<program> replaces every action that touches the app or the desktop (launch, running,
# wait-window, wait-status-item, walk-sidebar, quit, stop, crash-reports) and skips the guest guard, so the loop and the summary
# are tested without a guest. A nonzero status from the driver is a failed step; its first stdout line is the reason.
# `running` prints what was observed: running, absent or unreadable. Only an explicit absent counts as "not running", at the
# start and after each quit; a read that failed is never taken for an app that quit. After a failed quit `stop` ends the app;
# when it cannot confirm that the app is gone, the run stops there, so that no launch reuses a running app.
set -euo pipefail
usage='usage: smoke-launch.sh [LAUNCHES (1..1000, default 40)] [--timeout SECONDS (1..600, default 30)]'
launches=40
timeout=30
positional=0
while (($#)); do
  case "$1" in
    -h | --help)
      echo "$usage"
      exit 0
      ;;
    --timeout)
      if ! [[ "${2-}" =~ ^[0-9]{1,3}$ ]] || ((10#$2 < 1 || 10#$2 > 600)); then
        echo "smoke-launch: --timeout needs 1..600 seconds" >&2
        echo "$usage" >&2
        exit 2
      fi
      timeout=$((10#$2))
      shift 2
      ;;
    -*)
      echo "smoke-launch: unknown option $1" >&2
      echo "$usage" >&2
      exit 2
      ;;
    *)
      if ! [[ "$1" =~ ^[0-9]{1,4}$ ]] || ((positional == 1 || 10#$1 < 1 || 10#$1 > 1000)); then
        echo "smoke-launch: LAUNCHES must be one number from 1 to 1000" >&2
        echo "$usage" >&2
        exit 2
      fi
      launches=$((10#$1))
      positional=1
      shift
      ;;
  esac
done

stage="$(dirname "$0")"
app=/Applications/WGEX.app
reports="$HOME/Library/Logs/DiagnosticReports"
sidebar_id=wgex.main.profiles
# The main window is recognised by wgex.main.surface. The accessibility catalogue also lists wgex.main.profiles as present at
# launch, but SwiftUI never exposes that element, so waiting for it could never succeed; it stays the sidebar element the
# arrow keys are sent to (arrow-keys.applescript falls back to the window's list when it is missing).
window_id=wgex.main.surface
sidebar_steps=8
driver="${WGEX_SMOKE_DRIVER:-}"
if [[ -z "$driver" ]]; then
  # shellcheck source=Tools/lab/tart/guest/guard.sh
  source "$stage/guard.sh"
  guest_guard
  lab_user="$(guest_lab_user)"
  [[ "$(id -un)" == "$lab_user" && "$(stat -f %Su /dev/console)" == "$lab_user" ]] || {
    echo "smoke-launch: run as the console user (just lab gui run)" >&2
    exit 1
  }
fi

# Polls a command until it succeeds or the deadline passes; the command itself is the throttle.
wait_until() { # wait_until <seconds> <command...>
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do ((SECONDS < deadline)) || return 1; done
}
ax_has() { [[ "$(osascript "$stage/ax-dump.applescript" WGEX 1 "$1" 2>/dev/null)" == *"target=found"* ]]; }
has_status_item() { [[ "$(osascript -e 'tell application "System Events" to tell process "WGEX" to return exists menu bar 2' 2>/dev/null)" == true ]]; }
process_state=unreadable
observe_process() { # sets process_state to running, absent or unreadable
  local answer
  process_state=unreadable
  answer="$(osascript -e 'tell application "System Events" to return exists process "WGEX"' 2>/dev/null)" || return 0
  case "$answer" in
    true) process_state=running ;;
    false) process_state=absent ;;
  esac
}
process_running() { observe_process && [[ "$process_state" == running ]]; }
process_absent() { observe_process && [[ "$process_state" == absent ]]; }
process_readable() { observe_process && [[ "$process_state" != unreadable ]]; }

real_running() {
  wait_until "$timeout" process_readable || true
  echo "$process_state"
}
real_launch() {
  open "$app" || {
    echo "did not start"
    return 1
  }
  wait_until "$timeout" process_running || {
    if [[ "$process_state" == unreadable ]]; then
      echo "could not read whether WGEX started in ${timeout}s"
    else
      echo "did not start"
    fi
    return 1
  }
}
real_wait_window() { wait_until "$timeout" ax_has "$window_id" || {
  echo "no main window ($window_id) in ${timeout}s"
  return 1
}; }
real_wait_status_item() { wait_until "$timeout" has_status_item || {
  echo "no status item in ${timeout}s"
  return 1
}; }
real_walk_sidebar() {
  # SwiftUI sidebar rows follow arrow keys: down through every page, checking after each step that WGEX still runs and
  # still shows its window; then back up so the next launch starts on the same page.
  local step
  for ((step = 1; step <= sidebar_steps; step++)); do
    osascript "$stage/arrow-keys.applescript" WGEX 1 "$sidebar_id" down 1 fallback >/dev/null 2>&1 || {
      echo "sidebar step $step failed"
      return 1
    }
    wait_until "$timeout" process_readable || {
      echo "could not read whether WGEX runs at sidebar step $step"
      return 1
    }
    if ! { [[ "$process_state" == running ]] && ax_has "$window_id"; }; then
      echo "WGEX gone or window lost at sidebar step $step"
      return 1
    fi
  done
  osascript "$stage/arrow-keys.applescript" WGEX 1 "$sidebar_id" up "$sidebar_steps" fallback >/dev/null 2>&1 || true
}
real_quit() {
  osascript -e "tell application \"$app\" to quit" >/dev/null 2>&1 || true
  wait_until "$timeout" process_absent || {
    if [[ "$process_state" == unreadable ]]; then
      echo "could not read whether WGEX quit in ${timeout}s"
    else
      echo "did not quit in ${timeout}s"
    fi
    return 1
  }
}
real_stop() {
  pkill -x WGEX || true
  wait_until "$timeout" process_absent || {
    echo "WGEX is $process_state ${timeout}s after it was told to end"
    return 1
  }
}
real_crash_reports() {
  { find "$reports" -maxdepth 1 -type f -name 'WGEX*' \( -name '*.ips' -o -name '*.crash' \) -exec basename {} \; 2>/dev/null || true; } | sort
}
act() { # act <action> [args]: the driver when one is set, else the guest action
  if [[ -n "$driver" ]]; then "$driver" "$@"; else
    local name="$1"
    shift
    "real_${name//-/_}" "$@"
  fi
}

initial="$(act running)" || initial=unreadable
case "$initial" in
  absent) ;;
  running)
    echo "smoke-launch: WGEX is already running; quit it first" >&2
    exit 1
    ;;
  *)
    echo "smoke-launch: could not read whether WGEX is running; nothing was launched" >&2
    exit 1
    ;;
esac
before="$(act crash-reports)"
run=0 ok=0 failed=0 consecutive=0
for ((i = 1; i <= launches; i++)); do
  run=$i
  reason=""
  act launch >&2 || reason="launch"
  if [[ -z "$reason" ]]; then
    act wait-window >&2 || reason="window"
    act wait-status-item >&2 || reason="${reason:+$reason,}status-item"
    [[ -n "$reason" ]] || act walk-sidebar >&2 || reason="sidebar"
  fi
  stopped=1
  if ! detail="$(act quit)"; then
    # The first line says why, so that a quit nobody could observe reads differently from an app that stayed open.
    detail="${detail%%$'\n'*}"
    reason="${reason:+$reason,}quit${detail:+ ($detail)}"
    act stop >&2 || stopped=0
  fi
  if [[ -z "$reason" ]]; then
    ok=$((ok + 1))
    consecutive=0
  else
    failed=$((failed + 1))
    consecutive=$((consecutive + 1))
    echo "smoke-launch: launch $i failed: $reason" >&2
    ((stopped)) || {
      echo "smoke-launch: stopped after launch $i: WGEX was not confirmed gone, and another launch could reuse it" >&2
      break
    }
    # A launch that never works would otherwise repeat its full timeouts for every remaining round.
    ((consecutive < 3)) || break
  fi
done
after="$(act crash-reports)"
new="$(comm -13 <(printf '%s\n' "$before") <(printf '%s\n' "$after") | sed '/^$/d')"
crashes=0
if [[ -n "$new" ]]; then
  crashes="$(printf '%s\n' "$new" | wc -l | tr -d ' ')"
  while IFS= read -r name; do printf 'smoke-launch: new crash report: %s\n' "$name" >&2; done <<<"$new"
fi
verdict=PASS
((failed == 0 && crashes == 0 && run == launches)) || verdict=FAIL
printf 'smoke-launch: %s launches=%d/%d ok=%d failed=%d crashes=%d\n' "$verdict" "$run" "$launches" "$ok" "$failed" "$crashes"
[[ "$verdict" == PASS ]]
