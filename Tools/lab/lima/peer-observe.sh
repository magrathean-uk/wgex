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
[[ -z "$peer_test_bin" ]] || dir="$WGEX_LAB_PEER_TEST_ROOT/observe"
# Returns once both processes are gone (after at most 2 s), so that a new listener finds the port free.
stop_observer() {
  local name pid pids=()
  for name in tcpdump listener; do
    [[ -f "$dir/$name.pid" ]] || continue
    pid="$(<"$dir/$name.pid")"
    rm -f "$dir/$name.pid"
    if kill "$pid" 2>/dev/null; then pids+=("$pid"); fi
  done
  for _ in {1..20}; do
    # With several process ids, kill succeeds while any of them is left.
    ((${#pids[@]})) && kill -0 "${pids[@]}" 2>/dev/null || return 0
    sleep 0.1
  done
}
case "${1:-}" in
  start)
    port="${2:-7777}"
    [[ "$port" =~ ^[1-9][0-9]{1,4}$ ]] || peer_die 'port must be a number'
    # Checked before anything is stopped or cleared: a refused port leaves the running observer and its logs alone.
    ((port <= 65535)) || peer_die 'port must be at most 65535'
    peer_exec ip link show wg0 >/dev/null 2>&1 || peer_die 'wg0 missing; run just lab peer up'
    stop_observer
    umask 077
    mkdir -p "$dir"
    : >"$dir/dump.log"
    : >"$dir/listen.log"
    rm -f "$dir/listener.ready"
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
open(sys.argv[3], "x").close()  # both sockets are bound: the parent may report success
while True:
    for key, _ in sel.select():
        if key.data == "tcp":
            conn, peer = tcp.accept(); conn.settimeout(1)
            try: size = len(conn.recv(4096))
            except OSError: size = 0
            conn.close(); log.write("%.3f tcp %s:%d bytes=%d\n" % (time.time(), peer[0], peer[1], size))
        else:
            data, peer = udp.recvfrom(4096); log.write("%.3f udp %s:%d bytes=%d\n" % (time.time(), peer[0], peer[1], len(data)))
' "$port" "$dir/listen.log" "$dir/listener.ready" >"$dir/listener.out" 2>&1 </dev/null &
    listener=$!
    echo "$listener" >"$dir/listener.pid"
    # At most 10 s, and less when the listener has already ended.
    for _ in {1..100}; do
      [[ ! -f "$dir/listener.ready" ]] || break
      kill -0 "$listener" 2>/dev/null || break
      sleep 0.1
    done
    if [[ ! -f "$dir/listener.ready" ]] || ! kill -0 "$listener" 2>/dev/null; then
      stop_observer
      cat "$dir/listener.out" >&2
      # Without the folder `show` says that no observer was started, instead of printing empty logs as evidence.
      rm -rf "$dir"
      peer_die "the listeners on 10.77.0.1:$port did not start"
    fi
    printf 'observer: tcp and udp listeners on 10.77.0.1:%s, tcpdump on wg0\n' "$port"
    ;;
  stop)
    stop_observer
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
