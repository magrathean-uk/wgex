#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Far-end observer, run in the dedicated Linux peer by `just lab peer observe`. A TCP and a UDP listener on the tunnel
# address and tcpdump on wg0 show what the macOS guest's traffic looks like when it arrives through the tunnel.
#   start [PORT] | stop | show
set -euo pipefail
# shellcheck source=Tools/lab/lima/peer-state.sh
source "$(dirname "$0")/peer-state.sh"
peer_guard "$@"
[[ "${1:-}" != --dry-run ]] || shift
dir=/var/tmp/wgex-observe
case "${1:-}" in
  start)
    port="${2:-7777}"
    [[ "$port" =~ ^[1-9][0-9]{1,4}$ ]] || peer_die 'port must be a number'
    peer_exec ip link show wg0 >/dev/null 2>&1 || peer_die 'wg0 missing; run just lab peer up'
    bash "$0" stop >/dev/null 2>&1 || true
    umask 077
    mkdir -p "$dir"
    : >"$dir/dump.log"
    : >"$dir/listen.log"
    # One line per packet seen on wg0 (the decrypted side of the tunnel), then one per connection or datagram.
    nohup tcpdump -l -nn -i wg0 >"$dir/dump.log" 2>&1 </dev/null &
    echo $! >"$dir/tcpdump.pid"
    nohup python3 -c '
import selectors, socket, sys, time
port = int(sys.argv[1])
sel = selectors.DefaultSelector()
tcp = socket.socket(); tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); tcp.bind(("10.77.0.1", port)); tcp.listen(8)
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("10.77.0.1", port))
sel.register(tcp, selectors.EVENT_READ, "tcp"); sel.register(udp, selectors.EVENT_READ, "udp")
log = open(sys.argv[2], "a", buffering=1)
while True:
    for key, _ in sel.select():
        if key.data == "tcp":
            conn, peer = tcp.accept(); conn.settimeout(1)
            try: size = len(conn.recv(4096))
            except OSError: size = 0
            conn.close(); log.write("%.3f tcp %s:%d bytes=%d\n" % (time.time(), peer[0], peer[1], size))
        else:
            data, peer = udp.recvfrom(4096); log.write("%.3f udp %s:%d bytes=%d\n" % (time.time(), peer[0], peer[1], len(data)))
' "$port" "$dir/listen.log" >"$dir/listener.out" 2>&1 </dev/null &
    echo $! >"$dir/listener.pid"
    printf 'observer: tcp and udp listeners on 10.77.0.1:%s, tcpdump on wg0\n' "$port"
    ;;
  stop)
    for name in tcpdump listener; do
      if [[ -f "$dir/$name.pid" ]]; then
        kill "$(<"$dir/$name.pid")" 2>/dev/null || true
        rm -f "$dir/$name.pid"
      fi
    done
    echo 'observer: stopped'
    ;;
  show)
    [[ -d "$dir" ]] || peer_die 'observer not started; run just lab peer observe start'
    echo '== arrived at the listeners'
    tail -n 20 "$dir/listen.log"
    echo '== wg0 packets (last 20)'
    tail -n 20 "$dir/dump.log"
    printf '== counts: %s connections or datagrams, %s wg0 lines\n' "$(wc -l <"$dir/listen.log" | tr -d ' ')" "$(wc -l <"$dir/dump.log" | tr -d ' ')"
    ;;
  *) peer_die 'usage: start [PORT] | stop | show' ;;
esac
