#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Peer-loss measurement, guest side. It observes and injects; measure.py judges. Run with guard.sh in front (stdin).
# The injection is a pf anchor whose rules are `block drop quick`. The product's own anchor (com.apple/wgex) may pass
# endpoint traffic, so the lab anchor is named to sort before it and `quick` makes its match final: a later pass rule
# cannot reopen the path. measure.py checks that order from the ruleset listing printed here, not from this script's say-so.
set -euo pipefail
guest_guard
stage="$HOME/lab/peerloss"
cli=/Applications/WGEX.app/Contents/Helpers/wgex
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
block() { printf '== %s\n' "$1"; }
show_anchors() { sudo -n pfctl -a com.apple -s Anchors 2>/dev/null || true; }
# inject, lift and the timer of inject change pf one at a time: the lock is on descriptor 9 and ends with the process that
# opened it. Ten seconds are far more than any of them needs.
lock='use Fcntl ":flock"; alarm 10; open(F, ">&=9") or die; flock(F, LOCK_EX) or die'
umask 077
mkdir -p "$stage"
case "${1:?action required}" in
  endpoint)
    # The Endpoint line of the imported profile only; nothing else of the private file is read out. The host script asks
    # once, at the start of a run: nothing later in the run needs the profile file in the guest.
    ep="$(awk -F'[ =:]+' '$1 == "Endpoint" {print $2, $3}' "$HOME/lab/wgex-lab-${2:?variant}.conf")"
    [[ "$ep" =~ ^([0-9]+\.){3}[0-9]+\ [0-9]+$ ]] || {
      echo 'FAIL the profile endpoint is not an IPv4 address and port' >&2
      exit 1
    }
    iface="$(route -n get "${ep% *}" | awk '$1 == "interface:" {print $2}')"
    [[ "$iface" =~ ^[a-z]+[0-9]+$ ]] || exit 1
    printf '%s %s\n' "$ep" "$iface"
    ;;
  sampler-start)
    # Time-bounded, not count-bounded (L7): one status per second, each line stamped, failures written as FAIL (L5).
    rm -f "$stage/stop" "$stage/samples"
    cat >"$stage/sampler.sh" <<'SAMPLER'
end=$(($(date +%s) + $1)) cli=$2 stage=$3
while (($(date +%s) < end)) && [[ ! -e "$stage/stop" ]]; do
  t="$(perl -MTime::HiRes=time -e 'printf q(%.3f), time')"
  if json="$(perl -e 'alarm 5; exec @ARGV' "$cli" status --json 2>&1)" && phase="$(plutil -extract phase raw -o - - <<<"$json" 2>&1)" &&
    prot="$(plutil -extract protection raw -o - - <<<"$json" 2>&1)"; then
    printf 'S %s ok phase=%s protection=%s\n' "$t" "$phase" "$prot"
  else
    line="${json:-no output}"
    line="${line%%$'\n'*}"
    printf 'S %s FAIL %s\n' "$t" "${line:0:120}"
  fi
  perl -MTime::HiRes=time,sleep -e '$t = time; sleep(1 - ($t - int $t))'
done
SAMPLER
    nohup bash "$stage/sampler.sh" "${2:?seconds}" "$cli" "$stage" >"$stage/samples" 2>&1 </dev/null &
    disown
    echo "sampler started for ${2}s"
    ;;
  sampler-stop)
    touch "$stage/stop"
    sleep 2
    cat "$stage/samples"
    ;;
  traffic-start)
    sudo -n nohup ping -q -i 0.2 -c 100000 "${2:?peer address}" >/dev/null 2>&1 </dev/null &
    echo $! >"$stage/ping.pid"
    echo "traffic started to $2"
    ;;
  traffic-stop)
    if [[ -f "$stage/ping.pid" ]]; then
      sudo -n kill "$(<"$stage/ping.pid")" 2>/dev/null || true
      rm -f "$stage/ping.pid"
    fi
    ;;
  inject)
    # inject MAXSECONDS ANCHOR ENDPOINT RULE... : load the rules, then print everything needed to judge them.
    max="${2:?}" anchor="${3:?}" ep="${4:?endpoint address}"
    shift 4
    [[ "$anchor" =~ ^com\.apple/[0-9a-z.-]+$ && "$max" =~ ^[0-9]+$ && "$ep" =~ ^([0-9]+\.){3}[0-9]+$ ]] || exit 1
    # Dead-man switch: the block lifts by itself even if the host loses the guest, so a run never strands the guest.
    # Every run uses the same anchor and token file, so the timer acts only while the file `watchdog` still names its own
    # block: a lift that worked removes the name and the next block replaces it. The name is written after the timer is
    # started and before the rules load, so no block is ever without a timer. Under the lock an older timer is either done
    # before this block loads or finds the new name. A released token is removed, so that no later lift releases it again.
    exec 9>"$stage/lock"
    perl -e "$lock" || {
      echo 'FAIL another lab step still holds the pf lock'
      exit 1
    }
    generation="$$-$(now)"
    nohup bash -c 'sleep "$1"; exec 9>"$6"; perl -e "$7"; [ "$(cat "$4")" = "$5" ] || exit 0; sudo -n pfctl -a "$2" -F all; [ ! -s "$3" ] || { sudo -n pfctl -X "$(cat "$3")" && rm -f "$3"; }' _ "$max" "$anchor" "$stage/pf-token" "$stage/watchdog" "$generation" "$stage/lock" "$lock" >/dev/null 2>&1 </dev/null 9>&- &
    printf '%s\n' "$generation" >"$stage/watchdog"
    block info
    sudo -n pfctl -s info 2>/dev/null || true
    info="$(sudo -n pfctl -s info 2>/dev/null || true)"
    if [[ "$info" != *'Status: Enabled'* ]]; then
      # pf is off (kill switch off, no product reference): take our own reference, released at lift.
      sudo -n pfctl -E 2>&1 | awk '$1 == "Token" && $2 == ":" {print $3}' >"$stage/pf-token" || true
      block info-after-enable
      sudo -n pfctl -s info 2>/dev/null || true
    fi
    block main-rules
    sudo -n pfctl -sr 2>/dev/null || true
    block anchors-before
    show_anchors
    block load
    printf '%s\n' "$@" | sudo -n pfctl -o none -a "$anchor" -f - 2>&1 || echo 'FAIL pfctl could not load the lab rules'
    printf 'E inject %s\n' "$(now)"
    # The product's own anchor passes endpoint traffic with `keep state`, and an established state bypasses a new block
    # rule: the drop counter would stay 0 and the run could not measure anything. So the states of the blocked endpoint
    # are killed, in both directions, right after the rules load. A failure here is printed, not hidden: the counter
    # check in measure.py then decides whether the block took effect.
    block states-killed
    sudo -n pfctl -k 0.0.0.0/0 -k "$ep" 2>&1 || echo 'FAIL pfctl could not kill the states towards the endpoint'
    sudo -n pfctl -k "$ep" -k 0.0.0.0/0 2>&1 || echo 'FAIL pfctl could not kill the states from the endpoint'
    block anchors-after
    show_anchors
    block lab-rules
    sudo -n pfctl -a "$anchor" -sr 2>/dev/null || true
    ;;
  block-end)
    block lab-rules-end
    sudo -n pfctl -a "${2:?anchor}" -vsr 2>/dev/null || true
    ;;
  lift)
    # The mark says that the block is gone, so a failed flush writes none. The token file goes only after the release worked:
    # another lift can then try again. measure.py knows both FAIL lines (LIFT_FAILURES), and the exit status says the same.
    failed=0
    # A lift goes on without the lock: a block that stays is worse than two clean-ups at once.
    exec 9>"$stage/lock"
    perl -e "$lock" || true
    if sudo -n pfctl -a "${2:?anchor}" -F all >/dev/null 2>&1; then
      printf 'E lift %s\n' "$(now)"
    else
      echo 'FAIL the lab anchor could not be flushed'
      failed=1
    fi
    if [[ -s "$stage/pf-token" ]]; then
      if sudo -n pfctl -X "$(<"$stage/pf-token")" >/dev/null 2>&1; then
        rm -f "$stage/pf-token"
      else
        echo 'FAIL the pf reference could not be released'
        failed=1
      fi
    fi
    # Cancels the timer of this block. After a failed lift it stays valid and tries again, with the token kept above.
    ((failed)) || rm -f "$stage/watchdog"
    block lab-rules-after-lift
    sudo -n pfctl -a "$2" -sr 2>/dev/null || true
    exit "$failed"
    ;;
  *) exit 2 ;;
esac
