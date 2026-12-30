#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# just lab peerloss plan | run --profile split|full --kill-switch on|off --traffic idle|traffic --block out|in|both
# Peer-loss measurement in the clean Tart guest: block the tunnel's UDP path with a pf anchor, sample status once a second,
# print the first-flip and recovery times. The run FAILS (non-zero, FAIL lines) if the block was not in force.
set -euo pipefail
# shellcheck source=Tools/lab/tart/measure-lib.sh
source "$(dirname "$0")/measure-lib.sh"
usage='usage: just lab [--dry-run] peerloss plan | run --profile split|full --kill-switch on|off --traffic idle|traffic --block out|in|both [--out DIR] [--baseline S] [--block-for S] [--recover S]'
[[ "${1:-}" != --dry-run ]] || {
  MEASURE_DRY=(--dry-run)
  shift
}
measure="$LAB_ROOT/Tools/lab/measure.py"
[[ "${1:-}" == plan ]] && exec python3 -I -B "$measure" plan
[[ "${1:-}" == run ]] || measure_die "$usage"
shift
profile='' ks='' traffic='' direction='' out="${WGEX_LAB_EVIDENCE_DIR:-}" baseline=20 hold=60 recover=60
while (($#)); do
  case "$1" in
    --profile) profile="${2:?$usage}" ;;
    --kill-switch) ks="${2:?$usage}" ;;
    --traffic) traffic="${2:?$usage}" ;;
    --block) direction="${2:?$usage}" ;;
    --out) out="${2:?$usage}" ;;
    --baseline) baseline="${2:?$usage}" ;;
    --block-for) hold="${2:?$usage}" ;;
    --recover) recover="${2:?$usage}" ;;
    *) measure_die "$usage" ;;
  esac
  shift 2 || measure_die "$usage"
done
[[ "$profile" =~ ^(split|full)$ && "$ks" =~ ^(on|off)$ && "$traffic" =~ ^(idle|traffic)$ && "$direction" =~ ^(out|in|both)$ ]] || measure_die "$usage"
[[ "$baseline $hold $recover" =~ ^[1-9][0-9]*\ [1-9][0-9]*\ [1-9][0-9]*$ ]] || measure_die 'durations are whole seconds'
[[ -n "$out" ]] || measure_die 'say where the evidence goes: --out DIR (outside the repository) or WGEX_LAB_EVIDENCE_DIR'
variant="$(python3 -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import measure; print(measure.PROFILES[sys.argv[2]])' "$LAB_ROOT/Tools/lab" "$profile")"
name="wgex-lab-$variant"
if ((${#MEASURE_DRY[@]})); then
  printf 'dry-run: peerloss %s ks=%s %s block=%s on profile %s: %ss baseline, %ss block, %ss recovery; evidence in %s\n' "$profile" "$ks" "$traffic" "$direction" "$name" "$baseline" "$hold" "$recover" "$out"
  exit
fi
file="$out/peerloss-$profile-ks$ks-$traffic-$direction.txt"
log() { printf '%s\n' "$*" | tee -a "$file"; }
run() { guest_run peerloss.sh "$@"; }

evidence_begin "$file" measure.py tart/peerloss.sh tart/guest/peerloss.sh tart/guest/settings-check.sh
# 1. The kill switch must be what the variant says, read from the saved profile (L1), not assumed.
saved="$(guest_run settings-check.sh killswitch "$name")" || measure_die "cannot read the saved kill switch of $name"
log "saved kill switch: $saved (variant says $ks)"
want=false
if [[ "$ks" == on ]]; then want=true; fi
[[ "$saved" == "killSwitch=$want" ]] || {
  log "FAIL the profile's saved kill switch is not $ks; change it in the app, then rerun"
  exit 1
}
found="$(run endpoint "$variant")" || measure_die "cannot read the endpoint of $name; import it first (just lab clean import)"
read -r endpoint port iface <<<"$found"
log "endpoint $endpoint:$port via $iface"
log "the endpoint was read once; this run no longer needs ~/lab/wgex-lab-$variant.conf, the private profile copy can be removed from the guest"
anchor="$(python3 -I -B "$measure" anchor)"
rules=()
while IFS= read -r line; do rules+=("$line"); done < <(python3 -I -B "$measure" rules "$direction" "$endpoint" "$port" "$iface")

# 2. Baseline, with the status sampler running for the whole run.
total=$((baseline + hold + recover + 60))
capture="$(mktemp)"
cleanup() {
  run lift "$anchor" 2>&1 | tee -a "$file" || log 'FAIL the clean-up on exit could not lift the block; see the lines above'
  run traffic-stop >/dev/null 2>&1 || true
  run sampler-stop >/dev/null 2>&1 || true
  rm -f "$capture"
}
trap cleanup EXIT
run sampler-start "$total" | tee -a "$file"
if [[ "$traffic" == traffic ]]; then run traffic-start 10.77.0.1 | tee -a "$file"; fi
sleep "$baseline"

# 3. Inject, read back, and refuse to measure if the block is not in force.
run inject "$((hold + 30))" "$anchor" "$endpoint" "${rules[@]}" | tee -a "$file" >"$capture"
if ! verdict="$(python3 -I -B "$measure" verify "$direction" "$endpoint" "$port" "$iface" "$capture")"; then
  log "$verdict"
  log 'FAIL peerloss: the injection is not in force; no measurement was taken'
  exit 1
fi
log "$verdict"
sleep "$hold"
run block-end "$anchor" | tee -a "$file" >"$capture"
effect_failed=0
python3 -I -B "$measure" effect "$direction" "$traffic" "$capture" | tee -a "$file" || effect_failed=1

# 4. Lift, watch recovery, collect the samples, then judge.
# A lift that failed does not end the run here: the samples are still collected, and the judge names the reason.
lift_failed=0
run lift "$anchor" | tee -a "$file" || lift_failed=1
sleep "$recover"
run traffic-stop || true
run sampler-stop >>"$file"
trap 'rm -f "$capture"' EXIT
log '== result'
analysis=0
python3 -I -B "$measure" analyze "$file" | tee -a "$file" || analysis=1
if ((effect_failed || lift_failed || analysis)); then
  log 'FAIL peerloss'
  exit 1
fi
log "ok: evidence in $file"
