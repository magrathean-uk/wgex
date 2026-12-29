#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# just lab traffic plan | run --profile split|full|nodns|nodns-split|failstart --out DIR
# Traffic and DNS proof in the clean Tart guest (issue 9), with observers outside the app: the peer's own `wg show` counters and
# tcpdump on wg0, tcpdump on en0 and the tunnel interface in the guest, a TCP echo on the peer. For one imported profile it
# records handshake and counters, a two-way payload, the egress address the far end saw, where DNS queries leave, a negative
# control (the same probes with the tunnel down; a destination outside the split routes), a resolver change while connected,
# and the routes and resolvers before connect and after disconnect. Tools/lab/traffic.py judges; the run FAILS (non-zero)
# when any check fails or cannot be made. The profile must already be imported through the app as wgex-lab-<variant>
# (just lab peer client-conf --variant V, just lab clean import V FILE, then Add Tunnel in the app) and the peer must be up.
set -euo pipefail
# shellcheck source=Tools/lab/tart/measure-lib.sh
source "$(dirname "$0")/measure-lib.sh"
usage='usage: just lab [--dry-run] traffic plan | run --profile split|full|nodns|nodns-split|failstart --out DIR [--echo-port N]'
[[ "${1:-}" != --dry-run ]] || {
  MEASURE_DRY=(--dry-run)
  shift
}
judge="$LAB_ROOT/Tools/lab/traffic.py"
[[ "${1:-}" == plan ]] && exec python3 -I -B "$judge" plan
[[ "${1:-}" == run ]] || measure_die "$usage"
shift
profile='' out="${WGEX_LAB_EVIDENCE_DIR:-}" port=7777
while (($#)); do
  case "$1" in
    --profile) profile="${2:?$usage}" ;;
    --out) out="${2:?$usage}" ;;
    --echo-port) port="${2:?$usage}" ;;
    *) measure_die "$usage" ;;
  esac
  shift 2 || measure_die "$usage"
done
[[ "$profile" =~ ^(split|full|nodns|nodns-split|failstart)$ && "$port" =~ ^[1-9][0-9]{3,4}$ && "$port" -le 65535 ]] || measure_die "$usage"
[[ -n "$out" ]] || measure_die 'say where the evidence goes: --out DIR (outside the repository) or WGEX_LAB_EVIDENCE_DIR'
variant="$(python3 -I -B "$judge" variant "$profile")"
name="wgex-lab-$variant"
if ((${#MEASURE_DRY[@]})); then
  printf 'dry-run: traffic %s on profile %s: facts, snapshot, tunnel-down probes, connect, counters, payload, egress, DNS, negative control, resolver change, disconnect, snapshot, compare; evidence in %s\n' "$profile" "$name" "$out"
  exit
fi
peer_run() { "$LAB_ROOT/Tools/lab/lima/vm-lima" shell wg-peer -- sudo -n bash -s -- "$@" <"$LAB_ROOT/Tools/lab/lima/peer-traffic.sh"; }
guest() { guest_run traffic.sh "$@"; }
file="$out/traffic-$profile.txt"
raw="$out/traffic-$profile.raw.txt"
evidence_begin "$file" traffic.py tart/traffic.sh tart/guest/traffic.sh lima/peer-traffic.sh
[[ ! -e "$raw" ]] || measure_die "the raw record already exists: $raw"
(umask 077 && : >"$raw")
log() { printf '%s\n' "$*" | tee -a "$file"; }
# One step of the raw record: a marker, then the output of each command. A command that fails leaves a FAIL line, never nothing.
step() {
  printf '@@ %s\n' "$1" >>"$raw"
}
record() {
  "$@" >>"$raw" 2>&1 || printf 'FAIL command failed: %s\n' "${1##*/}" >>"$raw"
}
cleaned=yes
cleanup() {
  guest resolver-change restore >/dev/null 2>&1 || true
  guest disconnect >/dev/null 2>&1 || true
  step cleanup
  # The guest's clean-up restores the resolver as well; when it fails, the guest may keep the lab's test resolver.
  guest cleanup >>"$raw" 2>&1 || {
    cleaned=no
    log 'FAIL the guest clean-up failed: the guest may keep the test resolver; see the end of the raw record'
  }
  peer_run cleanup >/dev/null 2>&1 || true
}
trap cleanup EXIT
nonce="$(date +%s)$RANDOM"
guest_window() { # LABEL TOKEN QUERY IFACE [PROBE]: both ends capture, the guest sends the traffic, both captures are read back
  local label="$1" token="$2" query="$3" iface="$4" probe="${5:-yes}"
  record peer_run capture-start "$label"
  if [[ "$iface" == en0 ]]; then record guest capture-start "$label" en0; else record guest capture-start "$label" en0 "$iface"; fi
  [[ "$token" == none ]] || record guest payload 10.77.0.1 "$port" "$token"
  [[ "$probe" != yes ]] || record guest udp-probe 203.0.113.9 9 3
  [[ "$query" == none ]] || record guest dns-query "$query"
  sleep 3
  record guest capture-stop "$label"
  record peer_run capture-stop "$label"
  record peer_run echo-log
}
iface_of() { sed -n 's/^connect result=[a-z-]* iface=\(.*\)$/\1/p' "$raw" | tail -n 1; }

if [[ "$profile" == failstart ]]; then
  step facts
  record guest facts "$variant"
  step before
  record guest snapshot
  step connect
  record guest connect "$name" 45
  guest disconnect >>"$raw" 2>&1 || true
  step after
  record guest snapshot
else
  step facts
  record guest facts "$variant"
  step killswitch
  record guest killswitch "$name"
  record peer_run echo-start "$port"
  guest disconnect >>"$raw" 2>&1 || true
  step before
  record guest snapshot
  step down
  guest_window down "tok-down-$nonce" none en0
  step connect
  record guest connect "$name" 90
  iface="$(iface_of)"
  step status-up
  record guest status
  step counters-0
  record peer_run wg-counters
  [[ -z "$iface" || "$iface" == none ]] || record guest counters "$iface"
  step up
  guest_window up "tok-up-$nonce" "a-$nonce.wgex-lab.test" "${iface:-utun0}"
  step counters-1
  record peer_run wg-counters
  [[ -z "$iface" || "$iface" == none ]] || record guest counters "$iface"
  step status-resolver
  record guest resolver-change set
  record guest status
  step resolver
  guest_window resolver none "b-$nonce.wgex-lab.test" "${iface:-utun0}" no
  record guest resolver-change restore
  record guest disconnect
  step after
  record guest snapshot
fi
trap - EXIT
cleanup
log "profile $profile ($name); kill switch saved: $(sed -n 's/^killswitch value=//p' "$raw" | awk 'NR == 1')"
log "raw record (lab addresses, keep local, never attach): $raw"
log '== result'
if python3 -I -B "$judge" judge "$profile" "$raw" | tee -a "$file" && [[ "$cleaned" == yes ]]; then
  log "ok: evidence in $file"
else
  log 'FAIL traffic'
  exit 1
fi
