#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Issue 13 guest-side checks for M07-EXPORT-RESTORE. Reads and counts; prints no configuration text and no key.
#   archive-check FILE      `archive entries=N confs=M keys=K`: the zip's file count, the .conf files in it, and how many of those
#                           hold a PrivateKey line (an export with keys must hold one per tunnel)
#   archive-names FILE      one entry name per line (names only)
#   log-scan SECONDS FILE   `log-secret-hits N lines M`: how often a private key of the archive appears in the M lines that the app
#                           and the daemon logged over the last SECONDS, info and debug included (the keys are read inside the
#                           guest, never printed); a log that cannot be read, or that holds no line of the two, is refused
#   remove FILE             delete the archive (temporary state)
#   restart-service         wait until the daemon is older than the plist's throttle, then launchctl kickstart -k
set -euo pipefail
# shellcheck source=Tools/lab/tart/guest/guard.sh
source "$(dirname "$0")/guard.sh"
guest_guard
refuse() {
  printf 'export-restore: %s\n' "$*" >&2
  exit 1
}
action="${1:?action required}"
file="${3:-${2:-}}"
if [[ "$action" != restart-service ]]; then
  [[ "$file" =~ ^/Users/[a-z_][a-z0-9_-]*/lab/m07/[A-Za-z0-9._-]+\.zip$ && ! -L "$file" ]] || refuse 'the archive must be a lab/m07 zip of the lab user'
fi
case "$action" in
  restart-service)
    # launchd delays a restart that follows a start by less than the plist's throttle (60 s today, 10 s after a product change in
    # flight; read from the installed plist): wait until the daemon is older, then kickstart. The caller makes a real status request.
    guest_wait_past_throttle || exit 1
    sudo -n /bin/launchctl kickstart -k "system/$(basename "$(guest_daemon_plist)" .plist)"
    echo 'service restarted'
    ;;
  archive-check)
    [[ -f "$file" ]] || refuse 'no such archive'
    entries="$(unzip -Z1 "$file" | awk 'END {print NR}')"
    confs="$(unzip -Z1 "$file" | awk '/\.conf$/ {n++} END {print n + 0}')"
    keys="$(unzip -p "$file" '*.conf' | awk '/^PrivateKey[ ]*=/ {n++} END {print n + 0}')"
    printf 'archive entries=%s confs=%s keys=%s\n' "$entries" "$confs" "$keys"
    ;;
  archive-names)
    [[ -f "$file" ]] || refuse 'no such archive'
    unzip -Z1 "$file" | awk '/\.conf$/ {sub(/.*\//, ""); print}'
    ;;
  log-scan)
    seconds="${2:?seconds}"
    [[ "$seconds" =~ ^[1-9][0-9]{1,5}$ ]] || refuse 'seconds must be a number'
    keys="$(mktemp)"
    logged="$(mktemp)"
    trap 'rm -f "$keys" "$logged"' EXIT
    unzip -p "$file" '*.conf' | awk -F' *= *' '$1 == "PrivateKey" {print $2}' >"$keys"
    [[ -s "$keys" ]] || refuse 'the archive holds no key to look for'
    # shellcheck disable=SC2024 # the file is this user's own; only log show needs root
    sudo -n /usr/bin/log show --last "${seconds}s" --info --debug --style compact --predicate 'process == "WGEX" OR process == "WGEXDaemon"' >"$logged" ||
      refuse 'the log could not be read'
    lines="$(grep -c -E ' WGEX(Daemon)?\[' "$logged" || true)"
    ((lines > 0)) || refuse 'the log holds no line of the app or the daemon'
    # grep exits 1 for no match and above 1 when it could not search.
    hits="$(grep -c -F -f "$keys" "$logged")" || (($? == 1)) || refuse 'the log could not be searched'
    printf 'log-secret-hits %s lines %s\n' "$hits" "$lines"
    ;;
  remove)
    rm -f "$file"
    echo 'archive removed'
    ;;
  *) refuse 'unknown action' ;;
esac
