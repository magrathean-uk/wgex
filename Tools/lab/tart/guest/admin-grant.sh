#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Lab admin grant fixture (ADR-017), guest side. `grant` creates the root:wheel 0644 fixture that makes a Lab build take
# its administrator step from the fixture instead of the macOS dialog; `restore` removes it. Guarded like clean-marker.sh:
# a macOS 26 or 27 VM, the exec user, and a root-owned 0644 regular lab marker, or nothing changes. Idempotent.
# Both Lab app and Lab daemon check the fixture themselves; a shipped build contains neither check nor fixture path.
set -euo pipefail
set +x
lab_user="${1:?usage: admin-grant.sh LAB-USER grant|restore [keep|void]}"
mode="${2:?usage: admin-grant.sh LAB-USER grant|restore [keep|void]}"
void="${3:-keep}"
issued="/Users/$lab_user/lab/evidence-header-issued"
fixture=/var/db/wgex-lab-admin-grant
note="/Users/$lab_user/lab/admin-authorisation-lab-fixture"
[[ "$mode" == grant || "$mode" == restore ]] || {
  echo 'guest: mode must be grant or restore' >&2
  exit 1
}
[[ "$(sw_vers -productVersion)" == 2[67].* && "$(sysctl -n kern.hv_vmm_present)" == 1 ]] || {
  echo 'guest: macOS 26 or 27 VM required' >&2
  exit 1
}
[[ "$lab_user" =~ ^[a-z_][a-z0-9_-]{0,31}$ && "$(id -un)" == "$lab_user" ]] || {
  echo 'guest: the exec user is not the expected lab user' >&2
  exit 1
}
marker=/var/db/wgex-lab-host
[[ -f "$marker" && ! -L "$marker" && "$(stat -f '%u:%Lp' "$marker")" == 0:644 ]] || {
  echo 'guest: root-owned 0644 lab marker required' >&2
  exit 1
}
sudo -n true || {
  echo 'guest: passwordless sudo required for the lab user' >&2
  exit 1
}
[[ ! -d "$fixture" && ! -L "$fixture" ]] || {
  echo 'guest: the fixture path is a directory or a link; refusing' >&2
  exit 1
}
if [[ "$mode" == grant ]]; then
  # A header written before a grant would say "system dialog" for steps that skip it: refuse unless the operator voids them.
  if [[ -e "$issued" && "$void" != void ]]; then
    echo 'guest: an evidence header was already issued in this guest session; rerun with --void-earlier-headers (those files are then void) or reset the guest' >&2
    exit 1
  fi
  printf 'wgex lab admin grant: created by just lab admin-grant\n' | sudo -n tee "$fixture" >/dev/null
  sudo -n chown root:wheel "$fixture"
  sudo -n chmod 0644 "$fixture"
  # Evidence taken after --restore must still say a fixture was used in this guest; only a guest reset clears this note.
  umask 077
  mkdir -p "/Users/$lab_user/lab"
  printf 'admin authorisation: lab fixture\n' >"$note"
  if [[ -e "$issued" ]]; then printf 'earlier evidence headers voided by --void-earlier-headers at %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$note"; fi
  stat -f 'admin grant fixture owner=%u:%g mode=%Lp type=%HT' "$fixture"
else
  sudo -n rm -f "$fixture"
  [[ ! -e "$fixture" ]] || {
    echo 'guest: the fixture is still present' >&2
    exit 1
  }
  echo 'admin grant fixture removed (the evidence note stays until the guest is reset)'
fi
