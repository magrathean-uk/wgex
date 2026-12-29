#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Key-only SSH for the clean guest (guest side of `just lab clean ssh`). `apply` turns Remote Login on for the lab user with
# password and keyboard-interactive authentication off (an sshd drop-in), authorises ONE lab-only public key and reads the
# effective sshd settings back; `remove` undoes all of it. Guarded like admin-grant.sh: a macOS 26 or 27 VM, the exec user,
# a root-owned 0644 regular lab marker and passwordless sudo, or nothing changes. Idempotent. No password is typed or stored;
# only the PUBLIC half of the lab key is received (as an argument).
# Remote Login is switched with launchctl, not systemsetup: systemsetup refuses without Full Disk Access for the caller,
# which the guest agent does not have.
set -euo pipefail
set +x
lab_user="${1:?usage: clean-ssh.sh LAB-USER apply PUBLIC-KEY | remove}"
mode="${2:?usage: clean-ssh.sh LAB-USER apply PUBLIC-KEY | remove}"
public_key="${3:-}"
dropin=/etc/ssh/sshd_config.d/050-wgex-lab.conf
tag=wgex-lab-ssh
home="/Users/$lab_user"
authorized="$home/.ssh/authorized_keys"
[[ "$mode" == apply || "$mode" == remove ]] || {
  echo 'guest: mode must be apply or remove' >&2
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
if [[ "$mode" == apply ]]; then
  [[ "$public_key" =~ ^ssh-ed25519\ AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$ ]] || {
    echo 'guest: one ssh-ed25519 public key (no comment) is required' >&2
    exit 1
  }
else
  [[ -z "$public_key" ]] || {
    echo 'guest: remove takes no key' >&2
    exit 1
  }
fi
[[ ! -L "$home/.ssh" && ! -L "$authorized" && ! -L "$dropin" ]] || {
  echo 'guest: refusing a link at an SSH path' >&2
  exit 1
}

# The lab key's line is the only one this script ever writes or removes: this key shape and exactly this comment, nothing
# before or after. Any other line stays, whatever its comment holds.
lab_entry="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43} $tag"
next=""
trap '[[ -z "$next" ]] || rm -f -- "$next"' EXIT

# Prints authorized_keys without the lab key's line, and fails when it could not be read or filtered. cat does the reading
# because grep can take a read error for the end of the file; grep's own status 1 only says that no other line is left.
other_lines() {
  [[ -e "$authorized" ]] || return 0
  local status=(0 0)
  cat -- "$authorized" | LC_ALL=C grep -a -v -x -E -- "$lab_entry" || status=("${PIPESTATUS[@]}")
  ((status[0] == 0 && status[1] <= 1))
}

# Swaps in the other lines plus the given lab line, if any. The file is replaced only once the new one is complete.
replace_lab_line() {
  next="$(mktemp "$home/.ssh/.wgex-lab.XXXXXX")"
  other_lines >"$next" || {
    echo 'guest: cannot read or filter authorized_keys; it is unchanged' >&2
    exit 1
  }
  if (($#)); then printf '%s\n' "$1" >>"$next"; fi
  if [[ -s "$next" ]]; then
    mv -f -- "$next" "$authorized"
  else
    rm -f -- "$authorized"
  fi
}

if [[ "$mode" == apply ]]; then
  umask 077
  mkdir -p "$home/.ssh"
  chmod 0700 "$home/.ssh"
  replace_lab_line "$public_key $tag"
  # sshd uses the first value it reads and macOS's own 100-macos.conf comes after a name that sorts before it.
  sudo -n mkdir -p /etc/ssh/sshd_config.d
  {
    echo '# WGEX lab: key-only SSH for the lab user (just lab clean ssh); removed by just lab clean ssh --remove'
    echo 'PasswordAuthentication no'
    echo 'KbdInteractiveAuthentication no'
    echo 'PubkeyAuthentication yes'
    echo 'AuthenticationMethods publickey'
    echo "AllowUsers $lab_user"
  } | sudo -n tee "$dropin" >/dev/null
  sudo -n chown root:wheel "$dropin"
  sudo -n chmod 0644 "$dropin"
  if ! sudo -n /usr/sbin/sshd -t; then
    sudo -n rm -f -- "$dropin"
    echo 'guest: sshd rejects the drop-in; it was removed again' >&2
    exit 1
  fi
  sudo -n launchctl enable system/com.openssh.sshd
  sudo -n launchctl bootstrap system /System/Library/LaunchDaemons/ssh.plist 2>/dev/null || true
  # Read back, never assume: the effective sshd settings for this user, and the listener.
  effective="$(sudo -n /usr/sbin/sshd -T -C "user=$lab_user,host=localhost,addr=127.0.0.1")"
  for want in 'passwordauthentication no' 'kbdinteractiveauthentication no' 'pubkeyauthentication yes' 'authenticationmethods publickey'; do
    grep -qx -- "$want" <<<"$effective" || {
      echo "guest: effective sshd setting missing: $want" >&2
      exit 1
    }
  done
  /usr/bin/nc -z -w 5 127.0.0.1 22 || {
    echo 'guest: nothing listens on port 22 after enabling Remote Login' >&2
    exit 1
  }
  echo 'ssh: remote login on, key-only, one lab key authorised'
else
  sudo -n rm -f -- "$dropin"
  sudo -n launchctl bootout system/com.openssh.sshd 2>/dev/null || true
  sudo -n launchctl disable system/com.openssh.sshd
  # Only after Remote Login is off, so that an error here cannot leave it on. A directory that cannot be searched may hide
  # the file: then this fails too.
  if [[ -e "$authorized" || (-d "$home/.ssh" && ! -x "$home/.ssh") ]]; then replace_lab_line; fi
  if /usr/bin/nc -z -w 3 127.0.0.1 22 2>/dev/null; then
    echo 'guest: port 22 still answers after turning Remote Login off' >&2
    exit 1
  fi
  [[ ! -e "$dropin" ]] || {
    echo 'guest: the sshd drop-in is still there' >&2
    exit 1
  }
  [[ ! -e "$authorized" ]] || other_lines | cmp -s - "$authorized" || {
    echo 'guest: cannot confirm that the lab key is no longer authorised' >&2
    exit 1
  }
  echo 'ssh: remote login off, drop-in and lab key removed'
fi
