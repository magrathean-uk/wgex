#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# M04-T43 guarded guest-only operations for the routed-endpoint repro (routed-endpoint.py stages this beside guard.sh).
# Reads only, except the repro's own profile file (~/lab/wgex-lab-routed.conf, 0600, never printed) and its packet
# capture in the stage directory. No route, pf, interface or DNS change.
set -euo pipefail
refuse() {
  printf 'routed-endpoint-guest: %s\n' "$*" >&2
  exit 1
}
# shellcheck source=Tools/lab/tart/guest/guard.sh
source "$(dirname "$0")/guard.sh"
guest_guard
stage="$(dirname "$0")"
cli=/Applications/WGEX.app/Contents/Helpers/wgex
action="${1:?action required}"
ipv4() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }
case "$action" in
  make-conf)
    # make-conf HOST:PORT: the full4 fixture with its Endpoint line replaced; the file carries fixture secrets, so it
    # is copied without printing.
    endpoint="${2:?endpoint required}"
    [[ "$#" == 2 && "$endpoint" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{1,5}$ ]] || refuse 'make-conf: endpoint refused'
    source_conf="$HOME/lab/wgex-lab-full4.conf"
    target="$HOME/lab/wgex-lab-routed.conf"
    [[ -f "$source_conf" && ! -L "$source_conf" && ! -L "$target" ]] || refuse 'make-conf: full4 profile missing or a link'
    umask 077
    WGEX_ENDPOINT="$endpoint" perl -ne 'if (/^Endpoint\s*=/) { print "Endpoint = $ENV{WGEX_ENDPOINT}\n"; $n++ } else { print } END { $? = $n == 1 ? 0 : 1 }' \
      "$source_conf" >"$target.next" || refuse 'make-conf: no single Endpoint line in the full4 profile'
    chmod 0600 "$target.next"
    mv -f "$target.next" "$target"
    printf 'conf endpoint=%s\n' "$endpoint"
    ;;
  conf-endpoint)
    # The public Endpoint of the full4 fixture (no key material is read out).
    sed -n '/^Endpoint[[:space:]]*=/{s/^Endpoint[[:space:]]*=[[:space:]]*//p;q;}' "$HOME/lab/wgex-lab-full4.conf"
    ;;
  capture-start)
    # capture-start ENDPOINT_IP: every UDP packet to or from the endpoint on every interface (pktap), with the
    # interface and process of each packet, until capture-stop.
    ip="${2:?endpoint ip required}"
    ipv4 "$ip" || refuse 'capture-start: address refused'
    [[ ! -e "$stage/repro-capture.pid" ]] || refuse 'capture-start: a capture is already running'
    : >"$stage/repro-capture.txt"
    # pktap on every interface, plus any packet to the endpoint inside a tunnel (utun is raw IP, so the same filter
    # matches an engine send that the routes hand back to the tunnel).
    nohup sudo -n /usr/sbin/tcpdump -i pktap,all -k INP -n -tt -l "udp and host $ip" >"$stage/repro-capture.txt" 2>"$stage/repro-capture.err" </dev/null &
    printf '%s\n' "$!" >"$stage/repro-capture.pid"
    sleep 1
    kill -0 "$(cat "$stage/repro-capture.pid")" 2>/dev/null || refuse 'capture-start: tcpdump did not start'
    printf 'capture pid=%s\n' "$(cat "$stage/repro-capture.pid")"
    ;;
  capture-stop)
    if [[ -f "$stage/repro-capture.pid" ]]; then
      read -r pid <"$stage/repro-capture.pid"
      [[ "$pid" =~ ^[0-9]+$ ]] || refuse 'capture-stop: bad pid file'
      # Only the sudo this script started (its parent is gone, so match the command line too).
      process="$(ps -o command= -p "$pid" 2>/dev/null || true)"
      if [[ "$process" == 'sudo -n /usr/sbin/tcpdump -i pktap'* ]]; then
        sudo -n kill -INT "$pid" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
          kill -0 "$pid" 2>/dev/null || break
          sleep 0.3
        done
      fi
      rm -f "$stage/repro-capture.pid"
    fi
    printf 'capture stopped\n'
    ;;
  capture-read)
    cat "$stage/repro-capture.txt" 2>/dev/null || true
    sed -n '1,5p' "$stage/repro-capture.err" 2>/dev/null | sed 's/^/stderr: /' || true
    ;;
  sample)
    # sample ENDPOINT_IP: route, sockets, interface counters, pf states and status in one read.
    ip="${2:?endpoint ip required}"
    ipv4 "$ip" || refuse 'sample: address refused'
    printf '## clock %s\n' "$(perl -MTime::HiRes=time -e 'printf "%.3f", time')"
    printf '## route -n get %s\n' "$ip"
    route -n get "$ip" 2>&1 | grep -E 'route to|gateway|interface|flags' || true
    utun="$(route -n get 1.1.1.1 2>/dev/null | sed -n 's/.*interface: \(utun[0-9]*\).*/\1/p')"
    printf '## tunnel interface %s\n' "${utun:-none}"
    daemon="$(pgrep -x WGEXDaemon | awk 'NR == 1' || true)"
    printf '## daemon pid %s\n' "${daemon:-none}"
    if [[ -n "$daemon" ]]; then
      printf '## netstat -anv udp (daemon)\n'
      netstat -anv -p udp 2>/dev/null | awk -v p="$daemon" 'NR==2 || $0 ~ ("[^0-9]" p "[^0-9]")' | sed -n '1,6p' || true
    fi
    printf '## netstat -I en0 -b\n'
    netstat -I en0 -b 2>/dev/null | awk 'NR==1 || /<Link/'
    if [[ -n "$utun" ]]; then
      printf '## netstat -I %s -b\n' "$utun"
      netstat -I "$utun" -b 2>/dev/null | awk 'NR==1 || /<Link/'
    fi
    printf '## netstat -s ip/udp (drops)\n'
    netstat -s -p ip 2>/dev/null | grep -Ei 'route|drop|filter|unreach|output' | sed -n '1,12p' || true
    netstat -s -p udp 2>/dev/null | grep -Ei 'drop|error|output|sent|fail' | sed -n '1,8p' || true
    # One sudo per sample: with the tunnel up, every sudo waits on a resolver the lab peer does not provide.
    sudo -n /bin/bash -c '
      WGEX_IP="$1"; WGEX_DAEMON="$2"
      printf "## lsof udp (daemon)\n"; [ "$WGEX_DAEMON" = 0 ] || lsof -nP -a -p "$WGEX_DAEMON" -iUDP 2>/dev/null | sed 1d
      printf "## pf states for %s\n" "$WGEX_IP"; pfctl -ss 2>/dev/null | grep -F "$WGEX_IP" || printf "none\n"
      printf "## pf rule counters (endpoint pass, tunnel-range block, final block)\n"
      pfctl -a com.apple/wgex -vsr 2>/dev/null | awk -v ip="$WGEX_IP" "/^(pass|block)/ {r=\$0; keep=(index(r, ip) || r ~ /<wgex_/ || r ~ /^block drop quick all/)} /Evaluations/ && keep {print r; print}"
    ' routed-endpoint-sample "$ip" "${daemon:-0}" 2>&1 || true
    printf '## status\n'
    status_json="$("$cli" status --json 2>/dev/null)"
    status_json="${status_json//$'\n'/}"
    printf '%s' "${status_json:0:4000}"
    printf '\n'
    ;;
  rules)
    printf '## pf rules (wgex anchors)\n'
    sudo -n pfctl -a com.apple/wgex -sn 2>/dev/null || true
    sudo -n pfctl -a com.apple/wgex -sr 2>/dev/null || true
    printf '## netstat -rn -f inet\n'
    netstat -rn -f inet 2>/dev/null | sed -n '1,40p'
    ;;
  daemon-log)
    # The daemon's own log lines (engine messages included) for the last N minutes, filtered to send, bind and error
    # lines; keys never reach this log.
    minutes="${2:?minutes required}"
    [[ "$minutes" =~ ^[0-9]{1,2}$ ]] || refuse 'daemon-log: minutes refused'
    /usr/bin/log show --last "${minutes}m" --info --debug --style compact --predicate 'process == "WGEXDaemon"' 2>/dev/null |
      tail -n 120 || true
    ;;
  send-trace)
    # send-trace SECONDS: the daemon's send syscalls and the kernel's ip_output results for that long (dtrace; the lab
    # guest runs with SIP off). Counts only, no payload.
    seconds="${2:?seconds required}"
    [[ "$seconds" =~ ^[0-9]{1,2}$ ]] || refuse 'send-trace: seconds refused'
    csr="$(csrutil status 2>/dev/null || true)"
    printf '%s\n' "${csr%%$'\n'*}"
    sudo -n /usr/sbin/dtrace -Z -q -n '
      syscall::sendto*:return, syscall::sendmsg*:return, syscall::write*:return /execname == "WGEXDaemon"/ { @sys[probefunc, errno, arg1 < 0 ? -1 : 1] = count(); }
      fbt::ip_output:return, fbt::ip_output_list:return /execname == "WGEXDaemon"/ { @ip[probefunc, arg1] = count(); }
      fbt::udp_output:return /execname == "WGEXDaemon"/ { @udp[probefunc, arg1] = count(); }
      tick-'"$seconds"'s { printa("sys %s errno=%d sign=%d count=%@d\n", @sys); printa("kern %s ret=%d count=%@d\n", @ip); printa("kern %s ret=%d count=%@d\n", @udp); exit(0); }' 2>&1 | awk 'NR <= 40' || true
    ;;
  route-add | route-delete)
    # route-add host|scoped ENDPOINT_IP: the hypothesis probes (guest only), a host route for the endpoint via en0's
    # router, unscoped or scoped to en0. Never part of the repro itself: a route more specific than 0/1 hides the bug.
    kind="${2:?kind required}" ip="${3:?endpoint ip required}"
    ipv4 "$ip" && [[ "$kind" == host || "$kind" == scoped ]] || refuse 'route: arguments refused'
    router="$(ipconfig getoption en0 router 2>/dev/null)"
    ipv4 "$router" || refuse 'route: en0 router unreadable'
    scope=()
    [[ "$kind" == host ]] || scope=(-ifscope en0)
    verb=add
    [[ "$action" == route-add ]] || verb=delete
    sudo -n /sbin/route -n "$verb" -host "$ip" "$router" ${scope[@]+"${scope[@]}"} 2>&1 | tail -n 1
    route -n get ${scope[@]+-ifscope en0} "$ip" 2>&1 | grep -E 'gateway|interface' | tr '\n' ' '
    printf '\n'
    ;;
  ipstats)
    netstat -s -p ip 2>/dev/null | sed -n '1,80p'
    ;;
  ping)
    ip="${2:?address required}"
    ipv4 "$ip" || refuse 'ping: address refused'
    ping -n -c 3 -t 5 "$ip" 2>&1 | tail -n 3 || true
    ;;
  *) refuse 'unknown action' ;;
esac
