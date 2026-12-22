#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Run only by vm-lima in the dedicated Linux peer. No key material is echoed.
set +x
set -euo pipefail
# shellcheck source=Tools/lab/lima/peer-state.sh
source "$(dirname "$0")/peer-state.sh"
peer_guard "$@"
[[ "${1:-}" != --dry-run ]] || shift
action="${1:-up}"
case "$action" in
  up)
    mirror="${2:-https://deb.debian.org/debian}"
    shift
    if (($#)); then shift; fi
    adopt=0
    generate=0
    variant=default
    while (($#)); do
      case "$1" in
        --adopt) adopt=1 ;;
        --generate-keys) generate=1 ;;
        --variant)
          [[ $# -ge 2 ]] || peer_die '--variant needs a profile name'
          variant="$2"
          shift
          ;;
        *) peer_die 'usage: up MIRROR [--adopt] [--generate-keys] [--variant default|full4|dual|dns|nodns|nodns-split|second|psk|lockdown|wrong-key]' ;;
      esac
      shift
    done
    peer_variant "$variant"
    [[ "$mirror" =~ ^https?://[a-zA-Z0-9./:_-]+$ ]] || exit 1
    export DEBIAN_FRONTEND=noninteractive
    if ! command -v wg >/dev/null || ! command -v iperf3 >/dev/null || ! command -v python3 >/dev/null || ! command -v tcpdump >/dev/null; then
      # An isolated source list: never rewrites the guest's apt configuration.
      sources="$(mktemp /var/tmp/wgex-apt.XXXXXX)"
      trap 'rm -f "$sources"' EXIT
      printf 'deb %s trixie main\n' "$mirror" >"$sources"
      options=(-o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o Dpkg::Lock::Timeout=30
        -o "Dir::Etc::sourcelist=$sources" -o Dir::Etc::sourceparts=-)
      peer_exec timeout 180 apt-get "${options[@]}" update >/dev/null 2>&1
      peer_exec timeout 180 apt-get "${options[@]}" install -y --no-install-recommends wireguard-tools iperf3 python3 iproute2 tcpdump >/dev/null 2>&1
    fi
    if ((generate)); then
      # Fresh keys for this run, made here and never printed or copied off this machine except into the client profile.
      umask 077
      # An older key file keeps its old mode when it is overwritten in place, so each one is removed first.
      # client1 is the lab client; client2 is never authorised (wrong-key); client3 is the second client (variant second, its own
      # address); client4 is the client whose peer entry carries the preshared key (variant psk).
      for key in server client1 client2 client3 client4; do
        rm -f "$state/$key.key"
        peer_exec wg genkey >"$state/$key.key"
      done
      rm -f "$state/psk.key"
      peer_exec wg genpsk >"$state/psk.key"
      for key in client1 client3 client4; do
        peer_exec wg pubkey <"$state/$key.key" >"$state/$key.pub"
      done
    fi
    [[ -f "$state/server.key" && -f "$state/client1.pub" ]] || exit 1
    boot_dir="$(dirname "$boot_conf")"
    [[ -d "$boot_dir" && ! -L "$boot_dir" && ! -L "$boot_conf" ]] || peer_die 'wg-quick configuration directory missing or unsafe'
    # Adoption is explicit and restricted to an existing WireGuard interface on wg-peer.
    if peer_exec ip link show wg0 >/dev/null 2>&1; then
      peer_exec wg show wg0 >/dev/null 2>&1 || peer_die 'wg0 is not a WireGuard interface; adoption refused'
      [[ -f "$state/owned" || "$adopt" == 1 ]] || peer_die 'wg0 ownership marker missing; verify dedicated ownership, then run just lab peer up --adopt'
    else
      peer_exec ip link add wg0 type wireguard
    fi
    umask 077
    touch "$state/owned"
    {
      printf '[Interface]\nPrivateKey = '
      cat "$state/server.key"
      printf '\nListenPort = 51820\n[Peer]\nPublicKey = '
      cat "$state/client1.pub"
      printf '\nAllowedIPs = 10.77.0.2/32'
      if [[ "$variant" == dual ]]; then printf ', fd77::2/128'; fi
      printf '\n'
      # A second authorised client with its own key and address, and one whose entry holds the preshared key. Both are skipped
      # on a peer whose state predates them (adopted keys); their profile variants then say to run `peer up` again.
      if [[ -f "$state/client3.pub" ]]; then
        printf '[Peer]\nPublicKey = '
        cat "$state/client3.pub"
        printf '\nAllowedIPs = 10.77.0.3/32\n'
      fi
      if [[ -f "$state/client4.pub" && -f "$state/psk.key" ]]; then
        printf '[Peer]\nPublicKey = '
        cat "$state/client4.pub"
        printf '\nPresharedKey = '
        cat "$state/psk.key"
        printf '\nAllowedIPs = 10.77.0.4/32\n'
      fi
    } >"$state/wg0.conf"
    peer_exec wg syncconf wg0 "$state/wg0.conf" >/dev/null 2>&1
    peer_exec ip address replace 10.77.0.1/24 dev wg0
    if [[ "$variant" == dual ]]; then
      peer_exec ip -6 address replace fd77::1/64 dev wg0
    fi
    peer_exec ip link set wg0 up
    touch "$state/owned"
    # Persist the same keys for wg-quick@wg0, or the next peer boot restores the old wg0.conf (L10).
    if [[ -f "$boot_conf" && ! -e "$state/wg0.conf.pre-wgex-lab" ]]; then
      cp "$boot_conf" "$state/wg0.conf.pre-wgex-lab"
      chmod 0600 "$state/wg0.conf.pre-wgex-lab"
    fi
    addresses=10.77.0.1/24
    if [[ "$variant" == dual ]]; then addresses+=', fd77::1/64'; fi
    boot_next="$(mktemp "$boot_dir/.wg0.conf.XXXXXX")" || peer_die 'wg-quick boot configuration temporary file creation failed'
    if ! { printf '[Interface]\nAddress = %s\n' "$addresses" && sed '1d' "$state/wg0.conf"; } >"$boot_next" ||
      ! chmod 0600 "$boot_next" || ! mv -f "$boot_next" "$boot_conf"; then
      rm -f "$boot_next"
      peer_die 'wg-quick boot configuration write failed'
    fi
    printf 'peer: wg0 ready; dedicated fixture keys; 10.77.0.1/24; variant %s; wg-quick@wg0 boot configuration persisted\n' "$variant"
    ;;
  profile)
    variant="${2:-default}"
    peer_variant "$variant"
    # stdout is a private pipe directly into the guest's mode-0600 import file.
    case "$variant" in
      wrong-key) key=client2 address=10.77.0.2/24 ;;
      second) key=client3 address=10.77.0.3/24 ;;
      psk) key=client4 address=10.77.0.4/24 ;;
      dual) key=client1 address='10.77.0.2/24, fd77::2/64' ;;
      *) key=client1 address=10.77.0.2/24 ;;
    esac
    [[ -f "$state/$key.key" ]] || peer_die "this peer has no $key key (it predates the variant); run just lab peer up"
    [[ "$variant" != psk || -f "$state/psk.key" ]] || peer_die 'this peer has no preshared key (it predates the variant); run just lab peer up'
    printf '[Interface]\nPrivateKey = '
    cat "$state/$key.key"
    printf '\nAddress = %s\n' "$address"
    # Every variant but the two DNS-less ones carries the tunnel resolver. nodns (full routes) and nodns-split have no DNS line:
    # the system resolvers stay in use and `wgex status` names where they are routed (systemDNSRoute).
    case "$variant" in nodns | nodns-split) ;; *) printf 'DNS = 10.77.0.1\n' ;; esac
    printf '\n[Peer]\nPublicKey = '
    peer_exec wg pubkey <"$state/server.key"
    # The preshared key is on both sides: this line and the peer's entry for client4.
    if [[ "$variant" == psk ]]; then
      printf 'PresharedKey = '
      cat "$state/psk.key"
    fi
    if [[ "$variant" == full4-name ]]; then
      printf 'Endpoint = 192-168-64-1.sslip.io:51820\n'
    else
      printf 'Endpoint = 192.168.64.1:51820\n'
    fi
    printf 'AllowedIPs = '
    case "$variant" in
      default | dns | nodns-split | psk) printf '10.77.0.0/24\n' ;;
      dual) printf '0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1\n' ;;
      full4 | full4-name | nodns | second | lockdown | wrong-key) printf '0.0.0.0/1, 128.0.0.0/1\n' ;;
    esac
    printf 'PersistentKeepalive = 25\n'
    ;;
  *) exit 1 ;;
esac
