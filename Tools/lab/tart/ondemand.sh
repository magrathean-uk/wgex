#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# just lab ondemand list | pending | plan ROW | run ROW --out DIR [--profile split|full] [--loss S] [--window S]
# The on-demand rows no earlier row covered (issue 10): slow stop then start, duplicate and coalesced network events, boot with
# the network absent, interface loss inside the sign-in window, manual stop under an armed rule then an en0 cycle and a wake.
# Everything runs through the tart-exec route (the agent keeps answering with en0 down or absent), so no SSH step is needed.
# Precondition, once per guest: the profile holds an Ethernet rule saved through the app (`just lab verdict ONDEMAND-ETH`
# does that). `run` arms the profile through the CLI, drives the scenario in the guest, then judges the guest's record with
# Tools/lab/ondemand/scenarios.py: one `name: ok` or `name: FAIL detail` line per check, non-zero when any check fails.
set -euo pipefail
# shellcheck source=Tools/lab/tart/measure-lib.sh
source "$(dirname "$0")/measure-lib.sh"
usage='usage: just lab [--dry-run] ondemand list | pending | plan ROW | run ROW --out DIR [--profile split|full] [--loss SECONDS] [--window SECONDS]'
[[ "${1:-}" != --dry-run ]] || {
  MEASURE_DRY=(--dry-run)
  shift
}
scenarios="$LAB_ROOT/Tools/lab/ondemand/scenarios.py"
action="${1:-}"
shift || measure_die "$usage"
case "$action" in
  list)
    (($# == 0)) || measure_die "$usage"
    exec python3 -I -B "$scenarios" list
    ;;
  pending)
    (($# == 0)) || measure_die "$usage"
    exec python3 -I -B "$LAB_ROOT/Tools/lab/pending-rows.py"
    ;;
  plan)
    (($# == 1)) || measure_die "$usage"
    exec python3 -I -B "$scenarios" plan "$1"
    ;;
  run) ;;
  *) measure_die "$usage" ;;
esac
row="${1:-}"
shift || measure_die "$usage"
profile=full loss=20 window=120 out="${WGEX_LAB_EVIDENCE_DIR:-}"
while (($#)); do
  case "$1" in
    --profile) profile="${2:?$usage}" ;;
    --loss) loss="${2:?$usage}" ;;
    --window) window="${2:?$usage}" ;;
    --out) out="${2:?$usage}" ;;
    *) measure_die "$usage" ;;
  esac
  shift 2 || measure_die "$usage"
done
[[ "$profile" =~ ^(split|full)$ && "$loss" =~ ^[1-9][0-9]?$ && "$window" =~ ^[1-9][0-9]{0,2}$ && -n "$out" ]] || measure_die "$usage"
if [[ "$row" == OD-SIGNIN-EXTEND || "$row" == OD-WIFI-* || "$row" == OD-REAL-* || "$row" == OD-AIRDROP-* || "$row" == OD-ENDPOINT-* ]]; then
  # A pending row: never runs, never passes. The reason is the generated pending list's own text.
  python3 -I -B "$LAB_ROOT/Tools/lab/pending-rows.py" --row "$row" || true
  printf '%s: FAIL cannot be made: pending, see above\n' "$row"
  exit 1
fi
python3 -I -B "$scenarios" plan "$row" >/dev/null || measure_die "unknown row $row; try: just lab ondemand list"
# Sets LAB_WAIT_READY for the offline boot below. guest_run's own copy is in another process, so it never arrives here.
lab_bounds
name=wgex-lab-default
[[ "$profile" == split ]] || name=wgex-lab-full4
label="$(printf '%s' "$row" | tr '[:upper:]' '[:lower:]')"
if ((${#MEASURE_DRY[@]})); then
  printf 'dry-run: ondemand %s on profile %s (loss %ss, sign-in window %ss): baseline, then the guest scenario, then the checks; evidence in %s\n' "$row" "$name" "$loss" "$window" "$out"
  exit
fi
file="$out/$row.txt"
record="$out/$row.record"
log() { printf '%s\n' "$*" | tee -a "$file"; }
# Written into the record when the guest starts it: a record left by an earlier run never counts for this one.
run_id="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
run() { guest_run ondemand.sh "$run_id" "$@"; }
evidence_begin "$file" ondemand/scenarios.py tart/ondemand.sh tart/guest/ondemand.sh
run baseline "$name" 120 >>"$file" 2>&1 || {
  log 'baseline: FAIL the armed profile is not active and activated by on-demand; see the lines above'
  exit 1
}
log 'baseline: ok'
# What to undo on any exit: the network service of the offline boot, the host relay of the sign-in row.
cleanup_kind=none
cleanup() {
  case "$cleanup_kind" in
    network) run offline-restore >>"$file" 2>&1 || true ;;
    relay) bash "$MEASURE_DIR/lab.sh" relay start >>"$file" 2>&1 || true ;;
  esac
}
trap cleanup EXIT
# A guest call can fail after the guest wrote its record (the exec call dropped): read the record back before giving up.
collect() {
  log 'note the guest action failed or its call dropped; reading its record back'
  run collect "$label" >"$record" 2>>"$file" || true
}
case "$row" in
  OD-MANUAL-STOP-CYCLE)
    run manual-stop-cycle "$name" "$loss" 5 "$label" >"$record" 2>>"$file" || collect
    ;;
  OD-DUP-EVENTS)
    run dup-events "$name" "$label" >"$record" 2>>"$file" || collect
    ;;
  OD-SLOW-STOP-START)
    run slow-stop-start "$name" "$label" >"$record" 2>>"$file" || collect
    ;;
  OD-OFFLINE-BOOT)
    cleanup_kind=network
    run offline-prepare "$name" >>"$file" 2>&1 || {
      log 'offlinePrepare: FAIL the guest refused to prepare the offline boot'
      exit 1
    }
    # The agent answers for a moment after the reboot was requested; offline-observe refuses until the boot time changed.
    deadline=$((SECONDS + LAB_WAIT_READY))
    sleep 20
    until run offline-observe "$label" 60 >"$record" 2>>"$file"; do
      ((SECONDS < deadline)) || {
        log 'bootedOffline: FAIL cannot be made: the guest did not come back from the offline boot'
        exit 1
      }
      sleep 5
    done
    ;;
  OD-SIGNIN-LINKLOSS)
    stage_gui_helpers ax-action.applescript
    cleanup_kind=relay
    bash "$MEASURE_DIR/lab.sh" relay stop >>"$file" 2>&1 || {
      log 'relayStopped: FAIL the lab relay did not stop'
      exit 1
    }
    run await-blocked 90 >>"$file" 2>&1 || {
      log 'blocked: FAIL the tunnel did not report blocked with the relay stopped'
      exit 1
    }
    run signin-run "$name" "$loss" "$window" "$label" >>"$file" 2>&1 || {
      log 'signinRun: FAIL the sign-in window steps did not complete; see the lines above'
      collect
      python3 -I -B "$scenarios" check "$row" "$record" "$run_id" | tee -a "$file" || true
      exit 1
    }
    bash "$MEASURE_DIR/lab.sh" relay start >>"$file" 2>&1
    cleanup_kind=none
    run signin-finish "$label" >"$record" 2>>"$file" || collect
    ;;
esac
log '== result'
if python3 -I -B "$scenarios" check "$row" "$record" "$run_id" | tee -a "$file"; then
  log "ok: evidence in $file"
else
  log "FAIL $row"
  exit 1
fi
