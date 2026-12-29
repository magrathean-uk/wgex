#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# just lab restart-up [--trials N] [--surface cli|app|both] [--profile split|full] [--timeout S] --out DIR
# Restart the root daemon N times and record, per trial and per surface, how long until the tunnel can be brought up
# (CLI `wgex up` accepted; or the tunnel leaves idle after a press of the app's Connect button that was reported as delivered,
# without which an app trial fails) and until it is active. rc and message of every attempt are kept. The daemon is
# restarted with launchctl kickstart: the product has no restart control of its own.
set -euo pipefail
# shellcheck source=Tools/lab/tart/measure-lib.sh
source "$(dirname "$0")/measure-lib.sh"
usage='usage: just lab [--dry-run] restart-up --out DIR [--trials N] [--surface cli|app|both] [--profile split|full] [--timeout S]'
[[ "${1:-}" != --dry-run ]] || {
  MEASURE_DRY=(--dry-run)
  shift
}
trials=3 surface=both profile=split timeout=60 out="${WGEX_LAB_EVIDENCE_DIR:-}"
while (($#)); do
  case "$1" in
    --trials) trials="${2:?$usage}" ;;
    --surface) surface="${2:?$usage}" ;;
    --profile) profile="${2:?$usage}" ;;
    --timeout) timeout="${2:?$usage}" ;;
    --out) out="${2:?$usage}" ;;
    *) measure_die "$usage" ;;
  esac
  shift 2 || measure_die "$usage"
done
[[ "$trials" =~ ^[1-9][0-9]?$ && "$timeout" =~ ^[1-9][0-9]*$ && "$surface" =~ ^(cli|app|both)$ && "$profile" =~ ^(split|full)$ && -n "$out" ]] || measure_die "$usage"
name=wgex-lab-default
[[ "$profile" == split ]] || name=wgex-lab-full4
surfaces=("$surface")
[[ "$surface" != both ]] || surfaces=(cli app)
if ((${#MEASURE_DRY[@]})); then
  printf 'dry-run: restart-up %s trials x %s on %s, timeout %ss; evidence in %s\n' "$trials" "${surfaces[*]}" "$name" "$timeout" "$out"
  exit
fi
measure="$LAB_ROOT/Tools/lab/measure.py"
file="$out/restart-up.txt"
evidence_begin "$file" measure.py tart/restart-up.sh tart/guest/restart-up.sh
[[ "$surface" == cli ]] || stage_gui_helpers ax-action.applescript ax-dump.applescript arrow-keys.applescript
failed=0
for ((n = 1; n <= trials; n++)); do
  for s in "${surfaces[@]}"; do
    raw="$(mktemp)"
    # A trial that cannot run is a FAIL line, never an empty one (L9).
    guest_run restart-up.sh trial "$s" "$name" "$timeout" >"$raw" 2>&1 || echo 'FAIL the guest script did not complete' >>"$raw"
    {
      echo "## trial $n $s"
      cat "$raw"
    } >>"$file"
    python3 -I -B "$measure" restart "$s" "$n" "$raw" | tee -a "$file" || failed=1
    rm -f "$raw"
  done
done
if ((failed)); then
  echo 'FAIL restart-up: at least one trial failed' | tee -a "$file"
  exit 1
fi
echo "ok: evidence in $file"
