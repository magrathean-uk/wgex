#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Clean-guest bootstrap (prebuilt Tart image, `tart exec` transport): verify VM and OS, then create the root-owned lab
# marker and the lab directories. Runs as the image's administrator, which has passwordless sudo; no account, password,
# sshd or sudoers change is made here (provision.sh keeps that for the legacy SSH route). Idempotent.
set -euo pipefail
set +x
lab_user="${1:?usage: clean-marker.sh LAB-USER}"
[[ "$(sw_vers -productVersion)" == 2[67].* && "$(sysctl -n kern.hv_vmm_present)" == 1 ]] || {
  echo 'guest: macOS 26 or 27 VM required' >&2
  exit 1
}
[[ "$lab_user" =~ ^[a-z_][a-z0-9_-]{0,31}$ && "$(id -un)" == "$lab_user" ]] || {
  echo 'guest: the exec user is not the expected lab user' >&2
  exit 1
}
sudo -n true || {
  echo 'guest: passwordless sudo required for the lab user' >&2
  exit 1
}
[[ ! -L /var/db/wgex-lab-host ]] || exit 1
if [[ "$lab_user" == labuser ]]; then marker='{}'; else marker="{\"user\":\"$lab_user\"}"; fi
printf '%s\n' "$marker" | sudo -n tee /var/db/wgex-lab-host >/dev/null
sudo -n chown root:wheel /var/db/wgex-lab-host
sudo -n chmod 0644 /var/db/wgex-lab-host
umask 077
mkdir -p "/Users/$lab_user/lab"
sw_vers
stat -f 'marker owner=%u mode=%Lp type=%HT' /var/db/wgex-lab-host
