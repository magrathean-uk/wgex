#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# M08-T18 guarded guest-only reads and one flush for the product's own pf anchor com.apple/wgex (EXCL-PORT-ANY). The
# daemon owns that anchor; this script reads it and the daemon's Lab render of it and, for check h only, flushes its
# translation (nat) ruleset. Run by px-row.py through `just lab ssh`.
set -euo pipefail
refuse() {
  printf 'px-row: %s\n' "$*" >&2
  exit 1
}
# shellcheck source=Tools/lab/tart/guest/guard.sh
source "$(dirname "$0")/guard.sh"
guest_guard
anchor=com.apple/wgex
action="${1:?action required}"
case "$action" in
  show)
    # The daemon anchor's translation and filter rules as pfctl prints them back, between markers. A failed read is
    # never an empty ruleset: it prints `# error <section>` and the script exits 1. Only an anchor that the com.apple
    # listing does not name (pf removes an emptied child anchor) may fail its reads and still count as empty.
    [[ "$#" == 1 ]] || refuse "show: no arguments"
    status=0
    if ! listing="$(sudo -n pfctl -a com.apple -s Anchors 2>/dev/null)"; then
      printf '# error anchors\n# end\n'
      exit 1
    fi
    present=0
    if grep -Eq '^[[:space:]]*(com\.apple/)?wgex[[:space:]]*$' <<<"$listing"; then present=1; fi
    printf '# anchor %s\n' "$present"
    printf '# nat\n'
    if ! sudo -n pfctl -a "$anchor" -sn 2>/dev/null && [[ "$present" == 1 ]]; then
      status=1
      printf '# error nat\n'
    fi
    printf '# rules\n'
    if ! sudo -n pfctl -a "$anchor" -sr 2>/dev/null && [[ "$present" == 1 ]]; then
      status=1
      printf '# error rules\n'
    fi
    printf '# end\n'
    exit "$status"
    ;;
  render)
    # The text the daemon's Lab build wrote at its last verified anchor load (its own render), between markers; a failed
    # read prints `# error render`.
    [[ "$#" == 1 ]] || refuse "render: no arguments"
    printf '# render\n'
    if ! sudo -n cat /private/tmp/wgex-lab-pf-loaded.txt; then
      printf '# error render\n'
    fi
    printf '\n# end\n'
    ;;
  flush-nat)
    # Check h: drop only the translation ruleset of the daemon anchor (the filter rules stay).
    [[ "$#" == 1 ]] || refuse "flush-nat: no arguments"
    sudo -n pfctl -a "$anchor" -F nat 2>&1
    ;;
  *) refuse "unknown action" ;;
esac
