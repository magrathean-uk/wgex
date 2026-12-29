#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Read-mostly capture: one reference, immediately released; guest only. With a folder of rendered rule sets (*.pf) it then
# loads each into the empty WGEX anchor while pf is disabled, records what pfctl prints back, and empties the anchor again.
# shellcheck disable=SC2024 # Output is intentionally owned by the unprivileged capturing user.
set -euo pipefail
# shellcheck source=Tools/lab/tart/guest/guard.sh
source "$(dirname "$0")/guard.sh"
guest_guard
out="${1:?usage: pfctl-capture.sh NEW-OUTPUT-DIRECTORY [RENDERED-RULES-DIRECTORY]}"
rules="${2:-}"
[[ "$#" -le 2 && ! -e "$out" ]] || exit 1
[[ -z "$rules" || -d "$rules" ]] || exit 1
umask 077
mkdir -p "$out"
sw_vers >"$out/sw_vers.txt"
sudo -n pfctl -s info >"$out/info.txt" 2>&1
sudo -n pfctl -s References >"$out/references-before.txt" 2>&1
sudo -n pfctl -sr >"$out/rules.txt" 2>&1
sudo -n pfctl -vsr >"$out/rules-verbose.txt" 2>&1
sudo -n pfctl -a com.apple -s Anchors -v >"$out/anchors.txt" 2>&1
sudo -n pfctl -a com.apple/wgex -sr >"$out/anchor-wgex.txt" 2>&1
token=
release() {
  if [[ -n "$token" ]]; then sudo -n pfctl -X "$token" >"$out/release.txt" 2>&1; fi
}
loaded=
# empty_anchor and cleanup are called by the exit trap only.
# shellcheck disable=SC2329
empty_anchor() {
  if [[ -n "$loaded" ]]; then sudo -n pfctl -o none -a com.apple/wgex -f /dev/null >/dev/null 2>&1; fi
}
# Both steps are tried whatever the other did. A failed one turns a success into a failure; an earlier failure keeps its status.
# shellcheck disable=SC2329
cleanup() {
  local status=$? failed=0
  empty_anchor || {
    echo "the WGEX anchor could not be emptied" >&2
    failed=1
  }
  release || {
    echo "the pf reference could not be released" >&2
    failed=1
  }
  if [[ "$status" == 0 && "$failed" == 1 ]]; then exit 1; fi
}
trap cleanup EXIT
sudo -n pfctl -E >"$out/enable.txt" 2>&1
token="$(awk '$1 == "Token" && $2 == ":" && $3 ~ /^[0-9]+$/ {print $3}' "$out/enable.txt")"
[[ "$token" =~ ^[0-9]+$ ]] || exit 1
sudo -n pfctl -s References >"$out/references-with-token.txt" 2>&1
release
token=
sudo -n pfctl -s References >"$out/references-after.txt" 2>&1
sudo -n pfctl -s info >"$out/info-after.txt" 2>&1
[[ -n "$rules" ]] || exit 0
# Never while pf evaluates the anchor (the rules end in a final block) or while the daemon's rules are in it.
if ! grep -q '^Status: Disabled' "$out/info-after.txt"; then
  echo "pf is enabled; no rule set was loaded" >&2
  exit 1
fi
current="$(sudo -n pfctl -a com.apple/wgex -sr 2>/dev/null)"
if [[ -n "$current" ]]; then
  echo "the WGEX anchor is not empty; no rule set was loaded" >&2
  exit 1
fi
loaded=1
refused=0
for file in "$rules"/*.pf; do
  [[ -s "$file" ]] || continue
  name="loaded-$(basename "$file" .pf)"
  if ! sudo -n pfctl -o none -a com.apple/wgex -f "$file" >"$out/$name-load.txt" 2>&1; then
    echo "pfctl refused $file; see $out/$name-load.txt" >&2
    refused=1
    continue
  fi
  sudo -n pfctl -a com.apple/wgex -sr >"$out/$name-sr.txt" 2>&1
  sudo -n pfctl -a com.apple/wgex -vsr >"$out/$name-vsr.txt" 2>&1
  sudo -n pfctl -a com.apple/wgex -sn >"$out/$name-sn.txt" 2>&1
done
exit "$refused"
