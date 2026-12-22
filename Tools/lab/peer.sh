#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The Linux test peer, made and driven with limactl directly (no wrapper directory):
#   peer up [--adopt] [--variant NAME] [--client-conf FILE]   create and start the Lima VM "wg-peer", install WireGuard,
#                                                             make fresh keys, bring up wg0, write the macOS guest's .conf
#   peer client-conf [--variant NAME] [--client-conf FILE]    write the client .conf again (e.g. another variant)
#   peer observe start [PORT] | stop | show                   far-end listeners and tcpdump on wg0
#   peer down                                                 stop the VM
set -euo pipefail
# shellcheck source=Tools/lab/tart/lib.sh
source "$(dirname "$0")/tart/lib.sh"
usage='usage: just lab peer up [--adopt] [--variant NAME] [--client-conf FILE] [--dry-run] | client-conf [--variant NAME] [--client-conf FILE] | observe start [PORT]|stop|show | down'
dry=0
if [[ "${1:-}" == --dry-run ]]; then
  dry=1
  shift
fi
action="${1:-}"
[[ "$action" =~ ^(up|client-conf|observe|down)$ ]] || lab_die "$usage"
shift
adopt=() variant=default conf='' observe_action='' port=''
if [[ "$action" == observe ]]; then
  observe_action="${1:-}"
  [[ "$observe_action" =~ ^(start|stop|show)$ ]] || lab_die "$usage"
  shift
fi
while (($#)); do
  case "$1" in
    --dry-run) dry=1 ;;
    --adopt) adopt=(--adopt) ;;
    --variant)
      [[ $# -ge 2 ]] || lab_die '--variant needs a profile name'
      variant="$2"
      shift
      ;;
    --client-conf)
      [[ $# -ge 2 ]] || lab_die '--client-conf needs a file'
      conf="$2"
      shift
      ;;
    *)
      [[ "$action" == observe && "$1" =~ ^[0-9]+$ ]] || lab_die 'unexpected peer argument'
      port="$1"
      ;;
  esac
  shift
done
case "$conf" in "$LAB_ROOT"/*) lab_die 'the client profile never goes into the repository' ;; esac
case "$variant" in default | full4 | full4-name | dual | dns | nodns | nodns-split | second | psk | lockdown | wrong-key) ;; *) lab_die 'invalid peer profile variant' ;; esac
mirror="${WGEX_LAB_APT_MIRROR:-https://deb.debian.org/debian}"
[[ "$mirror" =~ ^https?://[a-zA-Z0-9./:_-]+$ ]] || lab_die 'invalid apt mirror'
if [[ "$dry" == 1 ]]; then
  printf 'dry-run: limactl create/start wg-peer from the pinned image (peer-image.pin); fresh keys generated in the peer; provision dedicated wg0; persist wg-quick@wg0 boot configuration (0600, atomic); client .conf written 0600 outside the repository; mirror %s; apt deadlines 180s; adopt=%s; variant=%s; action=%s\n' "$mirror" "${adopt[*]:-no}" "$variant" "$action"
  exit
fi
lima="$LAB_ROOT/Tools/lab/lima"
instance=wg-peer
peer_run() { perl -e 'alarm shift; exec @ARGV or die "exec failed\n"' 420 "$lima/vm-lima" shell "$instance" -- "$@"; }
command -v limactl >/dev/null || lab_die 'limactl not found (brew install lima)'

# The pin file names the one image the peer may be built from; an empty pin refuses before anything is created.
create_vm() {
  local pin="${WGEX_LAB_PEER_PIN:-$lima/peer-image.pin}" location digest yaml
  location="$(sed -n 's/^location=//p' "$pin")"
  digest="$(sed -n 's/^digest=//p' "$pin")"
  [[ "$location" =~ ^(https://[A-Za-z0-9./_-]+|/[A-Za-z0-9./_-]+)$ && "$digest" =~ ^(sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$ ]] ||
    lab_die "no pinned peer image in $pin: set location= and digest=sha256:<hex> or sha512:<hex> (the approved Debian 13 arm64 genericcloud image), then rerun"
  yaml="$(mktemp "${TMPDIR:-/tmp}/wg-peer.XXXXXX")"
  trap 'rm -f "$yaml"' RETURN
  sed -e "s|@IMAGE@|$location|" -e "s|@DIGEST@|$digest|" "$lima/wg-peer.yaml" >"$yaml"
  limactl create --name "$instance" --tty=false "$yaml"
}
# Writes the macOS guest's profile straight from the peer into a 0600 file; the content is never printed.
write_client_conf() {
  local target="${conf:-$(python3 -I -B "$LAB_ROOT/Tools/lab/state.py" path)/peer/client-$variant.conf}" previous
  case "$target" in "$LAB_ROOT"/*) lab_die 'the client profile never goes into the repository' ;; esac
  previous="$(umask)"
  umask 077
  mkdir -p "$(dirname "$target")"
  rm -f "$target"
  peer_run sudo -n bash /etc/wireguard/wgex-lab/provision.sh profile "$variant" >"$target" || {
    rm -f "$target"
    lab_die 'the peer could not produce the client profile'
  }
  umask "$previous"
  chmod 0600 "$target"
  printf 'client profile written (0600, not shown): %s\nnext: just lab clean import %s %s\n' "$target" "$variant" "$target"
}

stage_scripts() {
  peer_run bash -c 'set -eu; test "$(uname -s)" = Linux; case "$(hostname)" in wg-peer | lima-wg-peer) ;; *) exit 1 ;; esac; sudo -n install -d -m 0700 /etc/wireguard/wgex-lab'
  peer_run sudo -n tee /etc/wireguard/wgex-lab/provision.sh <"$lima/peer-provision.sh" >/dev/null
  peer_run sudo -n tee /etc/wireguard/wgex-lab/peer-state.sh <"$lima/peer-state.sh" >/dev/null
  peer_run sudo -n tee /etc/wireguard/wgex-lab/peer-observe.sh <"$lima/peer-observe.sh" >/dev/null
  peer_run sudo -n chmod -R go-rwx /etc/wireguard/wgex-lab
}

case "$action" in
  down) limactl stop "$instance" ;;
  client-conf) write_client_conf ;;
  observe)
    stage_scripts
    peer_run sudo -n bash /etc/wireguard/wgex-lab/peer-observe.sh "$observe_action" ${port:+"$port"}
    ;;
  up)
    status="$(limactl list --format '{{.Status}}' "$instance" 2>/dev/null || true)"
    [[ -n "$status" ]] || {
      create_vm
      status=Stopped
    }
    [[ "$status" == Running ]] || limactl start --tty=false --timeout 10m "$instance"
    stage_scripts
    # Fresh keys every run: generated in the peer, never in the repository or in evidence.
    peer_run sudo -n bash /etc/wireguard/wgex-lab/provision.sh up "$mirror" --generate-keys --variant "$variant" ${adopt[@]+"${adopt[@]}"}
    # The peer's vmnet address, for information: on this Mac the host cannot send to it (UDP: "No route to host"; ping: 100% loss;
    # the peer sees nothing), so the relay does not target it. Lima forwards the peer's UDP 51820 to the host's loopback.
    address="$(peer_run ip -4 -o addr show | awk '{split($4, a, "/"); if (a[1] ~ /^192\.168\.64\./) {print a[1]; exit}}')"
    [[ -z "$address" || "$address" =~ ^192\.168\.64\.[0-9]+$ ]] || lab_die 'the peer reports an unexpected address; check the Lima network (vzNAT)'
    # Only a 12-hex digest of the peer's server key is kept (the live checks compare the running peer with it); never the key.
    digest="$(peer_run bash -c 'set -eu; key="$(sudo -n wg show wg0 public-key)"; printf %s "$key" | sha256sum | cut -c1-12')"
    printf '%s\n' "$digest" | python3 -I -B "$LAB_ROOT/Tools/lab/peer-key.py" record >/dev/null || lab_die 'the peer key digest could not be read or recorded; the live checks would have nothing to compare with'
    write_client_conf
    printf 'peer ready; keys are new, so import the client profile again.\n'
    printf 'next: WGEX_LAB_PEER_ADDRESS=127.0.0.1 just lab relay start   (guest endpoint 192.168.64.1:51820)\n'
    printf 'note: 127.0.0.1 is Lima'"'"'s own forward of the peer'"'"'s UDP 51820 to this host. The host may not reach the peer'"'"'s vmnet address (%s); use it only if a UDP test from this host to it works.\n' "${address:-none found}"
    ;;
esac
