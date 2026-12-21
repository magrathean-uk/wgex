#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# just lab check killswitch --profile split|full --expect on|off
# just lab check exclusions --out DIR      pf rules and routes read right before and right after the UI dump (L10)
set -euo pipefail
# shellcheck source=Tools/lab/tart/measure-lib.sh
source "$(dirname "$0")/measure-lib.sh"
usage='usage: just lab [--dry-run] check killswitch --profile split|full --expect on|off | check exclusions --out DIR'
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
    [[ "$profile" =~ ^(split|full)$ && "$expect" =~ ^(on|off)$ ]] || measure_die "$usage"
    name=wgex-lab-default
    [[ "$profile" == split ]] || name=wgex-lab-full4
    # The saved value comes from the profile document in the guest; the row passes only if it equals the expectation.
    saved="$(guest_run settings-check.sh killswitch "$name")" || measure_die "FAIL cannot read the saved kill switch of $name"
    want=false
    if [[ "$expect" == on ]]; then want=true; fi
    printf 'saved %s, expected killSwitch=%s\n' "$saved" "$want"
    [[ "$saved" == "killSwitch=$want" ]] || measure_die 'FAIL the saved kill switch differs from the expectation'
    echo ok
    ;;
  exclusions)
    [[ -n "$out" ]] || measure_die "$usage"
    file="$out/exclusions.txt"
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
    # Same moment: the rule and route blocks (minus their timestamps) must be identical before and after.
    before="$(awk '/^## before/{f=1;next} /^## UI/{f=0} f && !/^at /' "$file")"
    after="$(awk '/^## after/{f=1;next} f && !/^at /' "$file")"
    if [[ "$before" == "$after" ]]; then echo 'pf rules and routes unchanged across the dump' | tee -a "$file"; else
      echo 'FAIL pf rules or routes changed while the UI was dumped; repeat the capture' | tee -a "$file"
      exit 1
    fi
    echo "evidence: $file"
    ;;
  *) measure_die "$usage" ;;
esac
