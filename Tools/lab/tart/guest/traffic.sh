#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Traffic and DNS observer, guest side (issue 9). It observes, probes and prints; Tools/lab/traffic.py judges. Run with
# guard.sh in front (stdin). Probes go to TEST-NET destinations with IP TTL 1, so nothing travels past the vmnet gateway.
#   facts VARIANT              the imported profile's address, DNS line (or none) and AllowedIPs; no key is read
#   killswitch NAME            see settings-check.sh
#   snapshot                   `== routes` and `== resolvers`
#   connect NAME [SECONDS]     wgex up, wait for protected; `connect result=protected|not-protected|refused iface=utunN`
#   disconnect                 wgex down, wait for idle
#   status                     `status phase= protection= systemDNSRoute=`
#   counters IFACE             `guest iface= ibytes= obytes=`
#   capture-start LABEL IFACE...   tcpdump per interface, files stay in the guest
#   capture-stop LABEL         `== capture LABEL IFACE` blocks of tcpdump -nn -tt text: DNS and the outside probe only
#   payload HOST PORT TOKEN    one TCP round trip: `payload local= sent= reply=`
#   udp-probe DST PORT COUNT   TTL-1 datagrams
#   dns-query NAME             one lookup through the system resolver (dscacheutil), bounded
#   resolver-change set|restore   point the primary service's DNS at a TEST-NET address, or put the old setting back
#   cleanup                    stop captures, restore the resolver, delete the state (kept when the restore fails)
set -euo pipefail
guest_guard
stage="$HOME/lab/traffic"
cli=/Applications/WGEX.app/Contents/Helpers/wgex
changed_resolver=192.0.2.53
umask 077
mkdir -p "$stage"
block() { printf '== %s\n' "$1"; }
# The saved tunnel's UUID by exact name, from the product's own list (`wgex list --json`).
profile_id() { guest_tunnel_field "$1" id; }
status_field() { plutil -extract "$2" raw -o - - <<<"$1" 2>/dev/null || echo none; }
tunnel_iface() {
  local iface
  iface="$(route -n get 10.77.0.1 2>/dev/null | awk '$1 == "interface:" {print $2}')"
  [[ "$iface" =~ ^utun[0-9]+$ ]] && printf '%s\n' "$iface"
}
service_name() {
  networksetup -listallhardwareports | awk '/^Hardware Port:/ {port = substr($0, 16)} $1 == "Device:" && $2 == "en0" {print port; exit}'
}
# Stops at the first failure and keeps the saved setting, so a later restore can still use it. A caller that tests the result
# turns `set -e` off in here, so each step returns by itself.
restore_resolver() {
  local state="$stage/resolver-original" service
  [[ -f "$state" ]] || return 0
  service="$(sed -n 1p "$state")"
  if [[ "$(sed -n 2p "$state")" == none ]]; then
    sudo -n networksetup -setdnsservers "$service" empty || return 1
  else
    # shellcheck disable=SC2046 # the saved line is a list of addresses
    sudo -n networksetup -setdnsservers "$service" $(sed -n 2p "$state") || return 1
  fi
  rm -f "$state"
  echo 'resolver restored'
}
stop_captures() {
  local pidfile
  for pidfile in "$stage"/cap-*.pid; do
    [[ -e "$pidfile" ]] || continue
    sudo -n kill "$(<"$pidfile")" 2>/dev/null || true
    rm -f "$pidfile"
  done
}
case "${1:?action required}" in
  facts)
    variant="${2:?variant}"
    [[ "$variant" =~ ^[a-z0-9][a-z0-9-]*$ ]] || exit 1
    # Only these four settings are read out of the private file; the key lines are never selected.
    awk -F'[ =]+' '
      $1 == "Address" {a = $2; sub(/\/.*/, "", a)}
      $1 == "DNS" {d = $2}
      $1 == "AllowedIPs" {l = $0; sub(/^[^=]*= */, "", l); gsub(/ /, "", l)}
      END {printf "facts address=%s dns=%s allowed=%s\n", a, (d == "" ? "none" : d), l}' "$HOME/lab/wgex-lab-$variant.conf"
    ;;
  killswitch)
    [[ "${2:?name}" =~ ^wgex-lab-[a-z0-9-]+$ ]] || exit 1
    # The saved value as `wgex list --json` reports it (true or false); anything else is unreadable.
    value="$(guest_tunnel_field "$2" killSwitch 2>/dev/null)" || value=unreadable
    case "$value" in true | false) ;; *) value=unreadable ;; esac
    echo "killswitch value=$value"
    ;;
  snapshot)
    block routes
    netstat -rn -f inet 2>&1 || echo 'FAIL netstat'
    block routes6
    netstat -rn -f inet6 2>&1 || echo 'FAIL netstat inet6'
    block resolvers
    scutil --dns 2>&1 || echo 'FAIL scutil'
    ;;
  connect)
    name="${2:?profile name}" seconds="${3:-60}"
    [[ "$name" =~ ^wgex-lab-[a-z0-9-]+$ && "$seconds" =~ ^[1-9][0-9]*$ ]] || exit 1
    id="$(profile_id "$name")" || {
      echo "FAIL no saved profile named $name; import it through the app first"
      exit 0
    }
    if ! out="$("$cli" up "$id" 2>&1)"; then
      printf 'connect result=refused iface=none\n'
      printf 'detail %s\n' "$(printf '%s' "${out%%$'\n'*}" | cut -c1-100)"
      exit 0
    fi
    for ((i = 0; i < seconds; i++)); do
      json="$("$cli" status --json 2>/dev/null || true)"
      if [[ "$(status_field "$json" protection)" == protected ]]; then
        printf 'connect result=protected iface=%s\n' "$(tunnel_iface || echo none)"
        exit 0
      fi
      sleep 1
    done
    if [[ "$(status_field "$json" protection)" == none ]]; then echo 'FAIL the status could not be read after up'; fi
    printf 'connect result=not-protected iface=none\n'
    ;;
  disconnect)
    "$cli" down >/dev/null 2>&1 || true
    for ((i = 0; i < 60; i++)); do
      [[ "$(status_field "$("$cli" status --json 2>/dev/null || true)" phase)" == idle ]] && {
        echo 'disconnect result=idle'
        exit 0
      }
      sleep 1
    done
    echo 'FAIL the tunnel did not reach idle within 60 s of down'
    ;;
  status)
    json="$("$cli" status --json 2>/dev/null || true)"
    printf 'status phase=%s protection=%s systemDNSRoute=%s\n' "$(status_field "$json" phase)" "$(status_field "$json" protection)" "$(status_field "$json" systemDNSRoute)"
    ;;
  counters)
    iface="${2:?interface}"
    [[ "$iface" =~ ^(en0|utun[0-9]+)$ ]] || exit 1
    netstat -ib -I "$iface" | awk -v i="$iface" 'NR == 2 {printf "guest iface=%s ibytes=%s obytes=%s\n", i, $(NF - 4), $(NF - 1)}'
    ;;
  capture-start)
    label="${2:?label}"
    shift 2
    [[ "$label" =~ ^[a-z0-9][a-z0-9-]*$ ]] || exit 1
    for iface in "$@"; do
      [[ "$iface" =~ ^(en0|utun[0-9]+)$ ]] || exit 1
      sudo -n rm -f "$stage/$label-$iface.pcap"
      # shellcheck disable=SC2024 # the log is this user's own file; only tcpdump needs root
      sudo -n nohup /usr/sbin/tcpdump -n -U -s 256 -i "$iface" -w "$stage/$label-$iface.pcap" >"$stage/$label-$iface.out" 2>&1 </dev/null &
      echo $! >"$stage/cap-$label-$iface.pid"
      disown
    done
    sleep 1
    for iface in "$@"; do
      sudo -n kill -0 "$(<"$stage/cap-$label-$iface.pid")" 2>/dev/null || {
        echo "FAIL tcpdump on $iface did not start"
        exit 0
      }
    done
    echo "capture $label started on $*"
    ;;
  capture-stop)
    label="${2:?label}"
    [[ "$label" =~ ^[a-z0-9][a-z0-9-]*$ ]] || exit 1
    sleep 1
    stop_captures
    sleep 1
    for file in "$stage/$label"-*.pcap; do
      [[ -e "$file" ]] || continue
      iface="${file##*/}"
      iface="${iface#"$label"-}"
      iface="${iface%.pcap}"
      block "capture $label $iface"
      # Only the packets the judge looks for: en0 also carries the lab's own SSH and the encrypted tunnel.
      sudo -n /usr/sbin/tcpdump -nn -tt -r "$file" 'port 53 or port 853 or host 203.0.113.9' 2>&1 |
        awk 'NR <= 2000 {print} END {if (NR > 2000) print "FAIL the capture was cut after 2000 lines"}' || echo 'FAIL the capture could not be read'
    done
    ;;
  payload)
    host="${2:?host}" port="${3:?port}" token="${4:?token}"
    [[ "$host" =~ ^[0-9.]+$ && "$port" =~ ^[0-9]+$ && "$token" =~ ^[a-z0-9-]+$ ]] || exit 1
    perl -MIO::Socket::INET -e '
      my ($host, $port, $token) = @ARGV;
      my $s = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port, Proto => "tcp", Timeout => 5);
      unless ($s) { print "payload local=none sent=$token reply=\n"; exit 0 }
      my $local = $s->sockhost;
      print $s "$token\n"; $s->flush;
      my $reply = eval { local $SIG{ALRM} = sub { die "timeout\n" }; alarm 8; my $l = <$s>; alarm 0; $l } // "";
      chomp $reply; $reply =~ s/ /:/g;
      print "payload local=$local sent=$token reply=$reply\n";' "$host" "$port" "$token"
    ;;
  udp-probe)
    dst="${2:?destination}" port="${3:?port}" count="${4:?count}"
    [[ "$dst" =~ ^(203\.0\.113|198\.51\.100|192\.0\.2)\.[0-9]+$ && "$port" =~ ^[0-9]+$ && "$count" =~ ^[1-9][0-9]?$ ]] || exit 1
    perl -MSocket -e '
      my ($dst, $port, $count) = @ARGV;
      socket(my $s, PF_INET, SOCK_DGRAM, 0) or die "socket\n";
      setsockopt($s, 0, 4, pack("i", 1)) or die "ttl\n";   # IPPROTO_IP 0, IP_TTL 4 (Darwin)
      my $to = sockaddr_in($port, inet_aton($dst));
      my $sent = 0;
      for (1 .. $count) { $sent++ if send($s, "wgex-lab-traffic", 0, $to); select(undef, undef, undef, 0.2) }
      print "udp-probe dst=$dst port=$port sent=$sent\n";' "$dst" "$port" "$count"
    ;;
  dns-query)
    name="${2:?name}"
    [[ "$name" =~ ^[a-z0-9-]+\.wgex-lab\.test$ ]] || exit 1
    perl -e 'alarm 10; exec @ARGV' dscacheutil -q host -a name "$name" >/dev/null 2>&1 || true
    printf 'dns-query name=%s\n' "$name"
    ;;
  resolver-change)
    service="$(service_name)"
    [[ -n "$service" ]] || {
      echo 'FAIL no network service for en0'
      exit 0
    }
    case "${2:?set or restore}" in
      set)
        [[ ! -f "$stage/resolver-original" ]] || {
          echo 'FAIL a resolver change is already recorded; restore it first'
          exit 0
        }
        current="$(networksetup -getdnsservers "$service" | tr '\n' ' ')"
        [[ "$current" != *"any DNS Servers"* ]] || current=none
        printf '%s\n%s\n' "$service" "${current% }" >"$stage/resolver-original"
        sudo -n networksetup -setdnsservers "$service" "$changed_resolver"
        sleep 2
        echo "resolver set to the lab's changed resolver"
        ;;
      restore) restore_resolver ;;
      *) exit 2 ;;
    esac
    ;;
  cleanup)
    stop_captures
    restore_resolver || {
      echo 'FAIL the resolver could not be restored; the saved setting is kept in the guest'
      exit 1
    }
    sudo -n rm -rf "$stage"
    echo 'guest traffic state removed'
    ;;
  *) exit 2 ;;
esac
