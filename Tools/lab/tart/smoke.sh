#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# just lab clean smoke --out DIR [--launches N] [--timeout SECONDS]
# The Mac launch smoke on the clean-guest route (no SSH): the helpers go to ~/lab/gui over the agent, guest/smoke-launch.sh
# runs as the console user, and Tools/lab/smoke-verdict.py judges what it printed. One line per check, also in
# DIR/smoke.txt behind the evidence header; non-zero when a check failed. The app must be installed and bootstrapped.
set -euo pipefail
# shellcheck source=Tools/lab/tart/measure-lib.sh
source "$(dirname "$0")/measure-lib.sh"
usage='usage: just lab [--dry-run] clean smoke --out DIR [--launches N (1..1000, default 5)] [--timeout SECONDS (1..600, default 30)]'
[[ "${1:-}" != --dry-run ]] || {
  MEASURE_DRY=(--dry-run)
  shift
}
out='' launches=5 timeout=30
while (($#)); do
  case "$1" in
    --out) out="${2:?$usage}" ;;
    --launches) launches="${2:?$usage}" ;;
    --timeout) timeout="${2:?$usage}" ;;
    *) measure_die "$usage" ;;
  esac
  shift 2 || measure_die "$usage"
done
[[ -n "$out" && "$launches" =~ ^[1-9][0-9]{0,3}$ && "$timeout" =~ ^[1-9][0-9]{0,2}$ ]] || measure_die "$usage"
((launches <= 1000 && timeout <= 600)) || measure_die "$usage"
file="$out/smoke.txt"
if ((${#MEASURE_DRY[@]})); then
  printf 'dry-run: smoke: %s launches of /Applications/WGEX.app as the console user, window and status item awaited %ss each, then a crash-report check; evidence in %s\n' "$launches" "$timeout" "$file"
  exit
fi
evidence_begin "$file" smoke-verdict.py tart/smoke.sh tart/guest/smoke-launch.sh
stage_gui_helpers ax-dump.applescript arrow-keys.applescript smoke-launch.sh
raw="$(mktemp)"
trap 'rm -f "$raw"' EXIT
status=0
# stdout (the one summary line) first, then stderr (the reasons), into one file for the judge. A launch takes about 15 s when
# it works and up to three timeouts when it does not, so the agent call gets the longest deadline lab_init allows (900 s);
# for more launches than that fits, run the command again.
WGEX_LAB_SSH_DEADLINE="${WGEX_LAB_SSH_DEADLINE:-900}" bash "$MEASURE_DIR/clean-guest.sh" exec bash "$GUEST_GUI/asu.sh" bash "$GUEST_GUI/smoke-launch.sh" "$launches" --timeout "$timeout" >"$raw" 2>"$raw.err" || status=$?
cat "$raw.err" >>"$raw"
rm -f "$raw.err"
judged=0
python3 -I -B "$LAB_ROOT/Tools/lab/smoke-verdict.py" "$launches" "$status" "$raw" | tee -a "$file" || judged=$?
if ((judged)); then
  echo 'smoke: FAIL at least one check failed' | tee -a "$file"
  exit 1
fi
echo "evidence: $file"
