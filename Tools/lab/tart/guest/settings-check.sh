#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Settings row checks that read the product's saved state, never a literal. Run with guard.sh in front (stdin).
#   killswitch NAME      killSwitch=true|false as saved in the profile document (L1); FAIL if it cannot be read
#   pf-routes            the product's pf rules and the routing table, stamped (L10); the host takes the UI dump in between
set -euo pipefail
guest_guard
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
case "${1:?action required}" in
  killswitch)
    name="${2:?profile name}"
    [[ "$name" =~ ^wgex-lab-[a-z0-9-]+$ ]] || exit 1
    for file in "$HOME/Library/Application Support/WGEX/profiles"/*.json; do
      [[ -f "$file" && ! -L "$file" ]] || continue
      [[ "$(plutil -extract profile.name raw -o - "$file" 2>/dev/null)" == "$name" ]] || continue
      # The value the app saved. A missing key is a FAIL, not a default: older documents fall back to a legacy value.
      value="$(plutil -extract profile.protection.killSwitch raw -o - "$file" 2>/dev/null)" || {
        echo "FAIL $name has no saved killSwitch key" >&2
        exit 1
      }
      [[ "$value" == true || "$value" == false ]] || {
        echo "FAIL $name has a saved killSwitch that is neither true nor false" >&2
        exit 1
      }
      echo "killSwitch=$value"
      exit 0
    done
    echo "FAIL no saved profile named $name" >&2
    exit 1
    ;;
  pf-routes)
    # One stamped read of the product's pf rules and the routes; the host takes the UI dump around it.
    printf 'at %s\n' "$(now)"
    echo '== pf anchor'
    sudo -n pfctl -a com.apple/wgex -sr 2>&1 || echo 'FAIL pfctl anchor read'
    echo '== routes'
    netstat -rn 2>&1 || echo 'FAIL netstat'
    ;;
  *) exit 2 ;;
esac
