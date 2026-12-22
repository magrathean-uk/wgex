#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# just lab lifecycle midsave create|edit|draft | removal PHASE [VARIANT] | upgrade SCENARIO   (each: --out DIR, --dry-run)
# The three guest procedures of the lifecycle lab: the app killed in the middle of a save, removal and reinstall from Settings,
# and the upgrade matrix over two bundles. Each prints one line per check (`name: ok` or `name: FAIL detail`), writes its
# evidence with the header under --out, and exits non-zero when a check fails (3: a step only the owner can do).
set -euo pipefail
usage='usage: just lab [--dry-run] lifecycle midsave create|edit|draft | removal PHASE [VARIANT] | upgrade SCENARIO [--out DIR] [--dry-run]'
root="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
dry=()
if [[ "${1:-}" == --dry-run ]]; then
  dry=(--dry-run)
  shift
fi
kind="${1:-}"
shift || {
  echo "$usage" >&2
  exit 1
}
case "$kind" in
  midsave) script=Tools/lab/lifecycle/midsave.py ;;
  removal) script=Tools/lab/uninstall/removal.py ;;
  upgrade) script=Tools/lab/update/matrix.py ;;
  *)
    echo "$usage" >&2
    exit 1
    ;;
esac
exec python3 -I -B "$root/$script" ${dry[@]+"${dry[@]}"} "$@"
