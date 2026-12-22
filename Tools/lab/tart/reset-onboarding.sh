#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# just lab clean reset-onboarding --out DIR [--wipe-tunnels]
# Lab guests only (the marker guard runs in the guest first): quits the Mac app and removes only its first-run state, so the
# first-run screen and its migration steps can be exercised again. Tunnels and keys stay unless --wipe-tunnels is given.
# One line per check in DIR/reset-onboarding.txt (with the evidence header) and on the terminal; non-zero when a check failed.
set -euo pipefail
# shellcheck source=Tools/lab/tart/measure-lib.sh
source "$(dirname "$0")/measure-lib.sh"
usage='usage: just lab [--dry-run] clean reset-onboarding --out DIR [--wipe-tunnels]'
[[ "${1:-}" != --dry-run ]] || {
  MEASURE_DRY=(--dry-run)
  shift
}
out='' mode=keep
while (($#)); do
  case "$1" in
    --out)
      out="${2:?$usage}"
      shift
      ;;
    --wipe-tunnels) mode=wipe ;;
    *) measure_die "$usage" ;;
  esac
  shift
done
[[ -n "$out" ]] || measure_die "$usage"
file="$out/reset-onboarding.txt"
if ((${#MEASURE_DRY[@]})); then
  printf 'dry-run: reset-onboarding (%s): quit WGEX, set onboardingComplete=false and drop the migration record in mac-preferences.json%s; evidence in %s\n' \
    "$mode" "$([[ "$mode" == wipe ]] && echo ', then remove the tunnel documents, lab key files and journal' || echo '; tunnels and keys stay')" "$file"
  exit
fi
evidence_begin "$file" tart/reset-onboarding.sh tart/guest/reset-onboarding.sh
# shellcheck disable=SC2119 # only asu.sh and guard.sh are needed; no extra helper names
stage_gui_helpers
# The same checks run in the guest behind guard.sh; its lines are the evidence.
status=0
guest_run reset-onboarding.sh "$mode" "$GUEST_GUI" 2>&1 | tee -a "$file" || status=$?
if ((status)); then
  echo 'reset-onboarding: FAIL at least one check failed' | tee -a "$file"
  exit 1
fi
echo "next: open the app in the guest to see first-run setup: just lab clean exec bash $GUEST_GUI/asu.sh open -a WGEX" | tee -a "$file"
echo "evidence: $file"
