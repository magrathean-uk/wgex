#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# just lab check killswitch --profile split|full --expect on|off --out DIR   saved kill switch against the expectation, evidence file
# just lab check exclusions --out DIR      pf rules and routes read right before and right after the UI dump (L10)
set -euo pipefail
# shellcheck source=Tools/lab/tart/measure-lib.sh
source "$(dirname "$0")/measure-lib.sh"
usage='usage: just lab [--dry-run] check killswitch --profile split|full --expect on|off --out DIR | check exclusions --out DIR'
[[ "${1:-}" != --dry-run ]] || {
  MEASURE_DRY=(--dry-run)
  shift
}
action="${1:-}"
shift || measure_die "$usage"
profile='' expect='' out=''
while (($#)); do
  case "$1" in
    --profile) profile="${2:?$usage}" ;;
    --expect) expect="${2:?$usage}" ;;
    --out) out="${2:?$usage}" ;;
    *) measure_die "$usage" ;;
  esac
  shift 2 || measure_die "$usage"
done
case "$action" in
  killswitch)
    [[ "$profile" =~ ^(split|full)$ && "$expect" =~ ^(on|off)$ && -n "$out" ]] || measure_die "$usage"
    name=wgex-lab-default
    [[ "$profile" == split ]] || name=wgex-lab-full4
    want=false
    if [[ "$expect" == on ]]; then want=true; fi
    file="$out/killswitch-$profile-$expect.txt"
    # A dry run plans only; the offline tests (WGEX_LAB_TEST_BIN) go on, with a fake guest.
    if ((${#MEASURE_DRY[@]})) && [[ -z "${WGEX_LAB_TEST_BIN:-}" ]]; then
      printf 'dry-run: check killswitch %s expecting killSwitch=%s on %s; evidence in %s\n' "$profile" "$want" "$name" "$file"
      exit
    fi
    evidence_begin "$file" tart/check.sh tart/guest/settings-check.sh
    # The saved value comes from the profile document in the guest; the check passes only if it equals the expectation.
    # Only stdout is the value: the macOS 27 notices and the reason of a failed read stay on stderr.
    if ! saved="$(guest_run settings-check.sh killswitch "$name")"; then
      echo "killswitch: FAIL cannot read the saved kill switch of $name; the reason is on stderr" | tee -a "$file"
      exit 1
    fi
    echo "saved $saved, expected killSwitch=$want" >>"$file"
    if [[ "$saved" == "killSwitch=$want" ]]; then echo 'killswitch: ok' | tee -a "$file"; else
      echo "killswitch: FAIL the saved kill switch is $saved, expected killSwitch=$want" | tee -a "$file"
      exit 1
    fi
    echo "evidence: $file"
    ;;
  exclusions)
    [[ -n "$out" ]] || measure_die "$usage"
    file="$out/exclusions.txt"
    if ((${#MEASURE_DRY[@]})) && [[ -z "${WGEX_LAB_TEST_BIN:-}" ]]; then
      printf 'dry-run: check exclusions: pf rules and routes before and after the UI dump; evidence in %s\n' "$file"
      exit
    fi
    evidence_begin "$file" tart/check.sh tart/guest/settings-check.sh
    stage_gui_helpers ax-dump.applescript
    {
      echo '## before the dump'
      guest_run settings-check.sh pf-routes
      echo '## UI dump'
      bash "$MEASURE_DIR/clean-guest.sh" ${MEASURE_DRY[@]+"${MEASURE_DRY[@]}"} exec bash "$GUEST_GUI/asu.sh" osascript "$GUEST_GUI/ax-dump.applescript" WGEX 1 || echo 'FAIL the UI dump did not run'
      echo '## after the dump'
      guest_run settings-check.sh pf-routes
    } >>"$file"
    # Same moment: the rule and route blocks must be identical before and after (the judge ignores the stamps and the
    # neighbour rows' live Expire countdown, and fails when either read is missing).
    python3 -I -B "$LAB_ROOT/Tools/lab/exclusions-compare.py" "$file" | tee -a "$file"
    echo "evidence: $file"
    ;;
  *) measure_die "$usage" ;;
esac
