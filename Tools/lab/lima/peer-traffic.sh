#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Far-end observer for `just lab traffic`, run as root in the dedicated Linux peer; the host sends this file over stdin
# (`vm-lima shell wg-peer -- sudo -n bash -s -- ACTION ...`). It never prints a key.
#   echo-start PORT      TCP echo on the tunnel address: replies `ack <sha256 of the line>` and logs the client address it saw
#   echo-stop
#   echo-log             the lines the echo server logged
#   wg-counters          `peer handshake=EPOCH rx=N tx=N now=EPOCH` of the one peer of wg0 (from `wg show wg0 dump`; key fields dropped)
#   capture-start LABEL  tcpdump on wg0 into a file of its own
#   capture-stop LABEL   stop it and print the packets as `== wg0 LABEL` and tcpdump -nn -tt lines
#   cleanup              stop everything this script started and delete its files
set -euo pipefail
[[ "$(uname -s)" == Linux && "$EUID" == 0 && "$(hostname)" =~ ^(lima-)?wg-peer$ ]] || {
  echo 'peer: requires root on dedicated Linux wg-peer' >&2
  exit 1
}
dir=/var/tmp/wgex-traffic
tunnel_address=10.77.0.1
action="${1:?action required}"
label="${2:-}"
[[ "$action" != capture-* || "$label" =~ ^[a-z0-9][a-z0-9-]*$ ]] || {
  echo 'peer: capture label must be lowercase letters, digits and dashes' >&2
  exit 1
}
umask 077
mkdir -p "$dir"
stop_pid() {
  local file="$dir/$1.pid"
  if [[ -f "$file" ]]; then
    kill "$(<"$file")" 2>/dev/null || true
    rm -f "$file"
  fi
}
case "$action" in
  echo-start)
    port="${2:?port}"
    [[ "$port" =~ ^[1-9][0-9]{1,4}$ ]] || {
      echo 'peer: port must be a number' >&2
      exit 1
    }
    ip link show wg0 >/dev/null 2>&1 || {
      echo 'peer: wg0 missing; run just lab peer up' >&2
      exit 1
    }
    stop_pid echo
    : >"$dir/echo.log"
    nohup python3 -I -c '
import hashlib, socket, sys, time
port, log = int(sys.argv[1]), open(sys.argv[2], "a", buffering=1)
server = socket.socket(); server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((sys.argv[3], port)); server.listen(8)
while True:
    conn, peer = server.accept(); conn.settimeout(3)
    try:
        line = conn.makefile("rb").readline(256).strip()
        conn.sendall(b"ack " + hashlib.sha256(line).hexdigest().encode() + b"\n")
        log.write("%.3f from=%s token=%s\n" % (time.time(), peer[0], line.decode("ascii", "replace")))
    except OSError:
        pass
    conn.close()
' "$port" "$dir/echo.log" "$tunnel_address" >"$dir/echo.out" 2>&1 </dev/null &
    echo $! >"$dir/echo.pid"
    disown
    sleep 1
    kill -0 "$(<"$dir/echo.pid")" 2>/dev/null || {
      echo 'peer: the echo server did not start' >&2
      cat "$dir/echo.out" >&2
      exit 1
    }
    echo "echo server on $tunnel_address:$port"
    ;;
  echo-stop) stop_pid echo ;;
  echo-log) cat "$dir/echo.log" 2>/dev/null || echo 'FAIL the echo log could not be read' ;;
  wg-counters)
    # dump: interface line first; then per peer: public-key preshared endpoint allowed-ips latest-handshake rx tx keepalive.
    wg show wg0 dump | awk -F'\t' -v now="$(date +%s)" 'NR == 2 {printf "peer handshake=%s rx=%s tx=%s now=%s\n", $5, $6, $7, now; found = 1} END {exit !found}' ||
      echo 'FAIL wg0 has no peer'
    ;;
  capture-start)
    stop_pid "cap-$label"
    nohup tcpdump -l -nn -tt -i wg0 -w "$dir/$label.pcap" >"$dir/$label.out" 2>&1 </dev/null &
    echo $! >"$dir/cap-$label.pid"
    disown
    sleep 1
    kill -0 "$(<"$dir/cap-$label.pid")" 2>/dev/null || {
      echo 'peer: tcpdump on wg0 did not start' >&2
      exit 1
    }
    echo "capture $label started on wg0"
    ;;
  capture-stop)
    stop_pid "cap-$label"
    sleep 1
    printf '== wg0 %s\n' "$label"
    # With the tunnel down any packet counts; in the other windows only DNS and the outside probe do.
    filter='port 53 or port 853 or host 203.0.113.9'
    [[ "$label" != down ]] || filter=''
    tcpdump -nn -tt -r "$dir/$label.pcap" ${filter:+"$filter"} 2>&1 |
      awk 'NR <= 2000 {print} END {if (NR > 2000) print "FAIL the capture was cut after 2000 lines"}' || echo 'FAIL the peer capture could not be read'
    ;;
  cleanup)
    for pidfile in "$dir"/*.pid; do
      [[ -e "$pidfile" ]] || continue
      kill "$(<"$pidfile")" 2>/dev/null || true
    done
    rm -rf "$dir"
    echo 'peer traffic observer removed'
    ;;
  *)
    echo 'peer: unknown action' >&2
    exit 2
    ;;
esac
