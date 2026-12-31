#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
# Every guest script that can change state runs guest_guard first: the guest VM check (macOS 26 or 27 and the
# hypervisor sysctl), then the marker check. guest_lab_user repeats both before it trusts the marker's user.
guest_vm_check() {
  local version
  version="$(sw_vers -productVersion)"
  [[ ("$version" == 26.* || "$version" == 27.*) && "$(sysctl -n kern.hv_vmm_present)" == 1 ]] || {
    echo 'guest: macOS 26 or 27 VM required' >&2
    exit 1
  }
}
# The marker must be a regular file (lstat, never a symlink), owned by root, mode 0644 or stricter (no group or other
# write, no execute).
guest_marker_check() {
  local marker=/var/db/wgex-lab-host info owner mode
  info="$(stat -f '%HT:%u:%Lp' "$marker" 2>/dev/null)" || {
    echo 'guest: lab marker missing' >&2
    exit 1
  }
  mode="${info##*:}"
  owner="${info%:*}"
  owner="${owner##*:}"
  [[ "${info%%:*}" == 'Regular File' ]] || {
    echo 'guest: lab marker is not a regular file' >&2
    exit 1
  }
  [[ "$owner" == 0 ]] || {
    echo 'guest: lab marker is not owned by root' >&2
    exit 1
  }
  if [[ ! "$mode" =~ ^[0-7]{1,3}$ ]] || ((8#$mode & ~8#644)); then
    echo 'guest: lab marker mode must be 0644 or stricter' >&2
    exit 1
  fi
}
guest_guard() {
  guest_vm_check
  if [[ "$(sw_vers -productVersion)" == 27.* ]]; then
    echo 'guest: macOS 27 accepted; macOS 26 acceptance remains required' >&2
  fi
  guest_marker_check
}
# The guest's one lab user (M03-T11): the marker's "user" on the macOS 27 guest ({"user":"admin"}), labuser where the
# marker is {} (the macOS 26 guests). Only a caller that passes --console (asu.sh, seed-tcc.sh) lets
# WGEX_LAB_CONSOLE_USER, when set, name the user instead; every other caller gets the marker's user. The name must match
# the account pattern and name an existing account.
# shellcheck disable=SC2120 # the argument is optional; callers without --console are the default
guest_lab_user() {
  local marker=/var/db/wgex-lab-host user console=0
  case "$#:${1:-}" in
    0:) ;;
    1:--console) console=1 ;;
    *)
      echo 'guest: usage: guest_lab_user [--console]' >&2
      exit 1
      ;;
  esac
  guest_vm_check
  guest_marker_check
  # Fail closed: a marker the caller cannot read is read with the guest's passwordless sudo, and an empty or
  # whitespace-only marker or any read, parse or extraction error refuses. Only a parsed dictionary with no "user" key
  # (the macOS 26 marker {}) keeps labuser.
  local content json kind
  content="$(cat -- "$marker" 2>/dev/null)" || content="$(sudo -n cat -- "$marker" 2>/dev/null)" || {
    echo 'guest: lab marker unreadable' >&2
    exit 1
  }
  # plutil converts an empty or whitespace-only input to {}; such a marker refuses before conversion.
  [[ "$content" == *[![:space:]]* ]] || {
    echo 'guest: lab marker is empty' >&2
    exit 1
  }
  json="$(printf '%s' "$content" | plutil -convert json -o - - 2>/dev/null)" || {
    echo 'guest: lab marker does not parse' >&2
    exit 1
  }
  [[ "$json" == '{'* ]] || {
    echo 'guest: lab marker is not a dictionary' >&2
    exit 1
  }
  if kind="$(printf '%s' "$json" | plutil -type user - 2>&1)"; then
    [[ "$kind" == string ]] || {
      echo 'guest: lab marker user is not a string' >&2
      exit 1
    }
    user="$(printf '%s' "$json" | plutil -extract user raw -o - - 2>/dev/null)" || {
      echo 'guest: lab marker user cannot be extracted' >&2
      exit 1
    }
  elif [[ "$kind" == *'No value at that key path'* ]]; then
    user=labuser
  else
    echo 'guest: lab marker user cannot be read' >&2
    exit 1
  fi
  if ((console)); then user="${WGEX_LAB_CONSOLE_USER:-$user}"; fi
  [[ "$user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || {
    echo 'guest: marker user is not an account name' >&2
    exit 1
  }
  id -u "$user" >/dev/null 2>&1 || {
    echo 'guest: marker user has no account' >&2
    exit 1
  }
  printf '%s\n' "$user"
}

# The PATH of every lab guest script. The guest agent's PATH has no /sbin (pfctl, ping, ifconfig and route live there) and a
# script that runs over SSH gets whatever sshd gives it, so a script that is preceded by or sources this file adds what is missing
# (after what is already there, so a tool earlier in the PATH still wins).
for _dir in /bin /usr/bin /usr/sbin /sbin /usr/local/bin /opt/homebrew/bin; do
  case ":${PATH:-/bin}:" in *":$_dir:"*) ;; *) PATH="${PATH:-/bin}:$_dir" ;; esac
done
export PATH
unset _dir

# The installed bundle's one daemon plist; prints its path.
guest_daemon_plist() {
  local plists=(/Applications/WGEX.app/Contents/Library/LaunchDaemons/*.plist)
  [[ "${#plists[@]}" == 1 && -f "${plists[0]}" ]] || return 1
  printf '%s\n' "${plists[0]}"
}
# Seconds since process $1 started (ps prints etime as [[dd-]hh:]mm:ss); prints nothing when there is no such process.
guest_process_age() {
  ps -p "$1" -o etime= 2>/dev/null | awk -F'[:-]' 'NF { n = NF; s = $n + 60 * $(n - 1); if (n > 2) s += 3600 * $(n - 2); if (n > 3) s += 86400 * $(n - 3); print s + 0 }'
}
# The absolute, symlink-resolved path of the executable of process $1, asked of the kernel (what proc_pidpath returns; no
# privilege needed). `ps -o comm=` is not that: it shows argv[0], relative for a daemon launchd starts through BundleProgram.
# Prints nothing and fails when the kernel gives no path (no such process, or its file has been deleted).
guest_process_path() {
  # proc_info (syscall 336): PROC_INFO_CALL_PIDINFO (2), PROC_PIDPATHINFO (11).
  /usr/bin/perl -e '
    my $buffer = "\0" x 4096;
    exit 1 if syscall(336, 2, $ARGV[0] + 0, 11, 0, $buffer, 4096) == -1;
    my $path = unpack("Z*", $buffer);
    exit 1 unless length $path;
    print "$path\n";
  ' "$1" 2>/dev/null
}
# launchd's throttle for the daemon, read from the installed plist (60 s today, 10 s after a product change in flight; launchd's
# own default, 10, when the key is absent). Never a number assumed here.
guest_throttle_interval() {
  local plist value
  plist="$(guest_daemon_plist)" || return 1
  plutil -lint "$plist" >/dev/null 2>&1 || return 1
  value="$(plutil -extract ThrottleInterval raw -o - "$plist" 2>/dev/null)" || value=10
  [[ "$value" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$value"
}
# Waits until the running daemon is older than the throttle (plus two seconds), so a restart that follows measures the product
# and not launchd's delay. No daemon process: nothing to wait for. Prints `throttle: N s, waited S s`; fails when the plist is unreadable.
guest_wait_past_throttle() {
  local throttle pid age waited=0
  throttle="$(guest_throttle_interval)" || {
    echo 'FAIL the throttle interval of the installed daemon plist is unreadable'
    return 1
  }
  while :; do
    pid="$(pgrep -o -x WGEXDaemon || true)"
    [[ -n "$pid" ]] || break
    age="$(guest_process_age "$pid")"
    [[ "$age" =~ ^[0-9]+$ ]] || break
    ((age > throttle + 1)) && break
    sleep 1
    waited=$((waited + 1))
    ((waited <= throttle + 5)) || break
  done
  echo "throttle: $throttle s, waited $waited s"
}
# One real request to the daemon (loaded and running prove nothing: a daemon that refuses to start on purpose stays alive for
# 60 s). Prints `answer=ok` when `wgex status --json` returns a status with a phase, else `answer=none`.
guest_daemon_answer() {
  local out
  if out="$(perl -e 'alarm shift; exec @ARGV or die' 15 /Applications/WGEX.app/Contents/Helpers/wgex status --json 2>/dev/null)" &&
    [[ "$(plutil -extract phase raw -o - - <<<"$out" 2>/dev/null)" =~ ^[A-Za-z]+$ ]]; then
    echo 'answer=ok'
  else
    echo 'answer=none'
  fi
}
# key=value facts for Tools/lab/bootstrap-verdict.py: the installed daemon binary and when it arrived, the loaded job and its
# process, and a real request. exe= is the path the kernel gives; only when it gives none (an install deleted the old bundle
# under a running daemon) is it the `ps -o comm=` text, which may be relative and is never joined to the installed bundle.
# $1 is the daemon label.
guest_daemon_facts() {
  local label="$1" app=/Applications/WGEX.app plist daemon info pid line age
  plist="$app/Contents/Library/LaunchDaemons/$label.plist"
  daemon="$app/$(plutil -extract BundleProgram raw -o - "$plist")"
  printf 'installed_exe=%s\n' "$daemon"
  printf 'installed_at=%s\n' "$(stat -f %c "$daemon")"
  printf 'build=%s\n' "$(plutil -extract CFBundleVersion raw -o - "$app/Contents/Info.plist")"
  if info="$(sudo -n launchctl print "system/$label" 2>/dev/null)"; then
    echo loaded=1
    pid=
    while IFS= read -r line; do
      # launchctl prints `pid = N` only while a process exists.
      if [[ "$line" =~ ^[[:space:]]*pid\ =\ ([0-9]+)$ ]]; then pid="${BASH_REMATCH[1]}"; fi
    done <<<"$info"
    printf 'pid=%s\n' "$pid"
    if [[ -n "$pid" ]]; then
      printf 'exe=%s\n' "$(guest_process_path "$pid" || ps -p "$pid" -o comm= 2>/dev/null || true)"
      age="$(guest_process_age "$pid")"
      if [[ "$age" =~ ^[0-9]+$ ]]; then printf 'started=%s\n' "$(($(date +%s) - age))"; else echo started=; fi
    fi
  else
    echo loaded=0
  fi
  guest_daemon_answer
}
# The saved tunnel with this exact name, read through the product's own `wgex list --json` (a name is what the app and the CLI
# resolve). As in the CLI, a name counts only in a complete list: with an unreadable saved tunnel, that one could share it.
# $1 is the name, $2 the field: id, killSwitch or state. Prints the value; otherwise prints nothing and returns 2 when two
# tunnels have the name, 1 when the list or the field cannot be read, the list is not complete or no tunnel has the name.
guest_tunnel_field() {
  local json
  json="$(perl -e 'alarm shift; exec @ARGV or die' 20 /Applications/WGEX.app/Contents/Helpers/wgex list --json 2>/dev/null)" || return 1
  perl -MJSON::PP -e '
    my ($name, $field) = @ARGV;
    local $/;
    my $list = eval { decode_json(<STDIN>) };
    exit 1 unless ref $list eq "HASH" && ref $list->{tunnels} eq "ARRAY";
    my $unreadable = $list->{unreadable};
    exit 1 unless defined $unreadable && !ref $unreadable && $unreadable eq "0";
    my @found;
    for my $tunnel (@{$list->{tunnels}}) {
      exit 1 unless ref $tunnel eq "HASH" && defined $tunnel->{name} && !ref $tunnel->{name};
      my $bytes = $tunnel->{name};
      utf8::encode($bytes);
      push @found, $tunnel if $bytes eq $name;
    }
    exit 2 if @found > 1;
    exit 1 unless @found;
    my $value = $found[0]{$field};
    $value = $value ? "true" : "false" if JSON::PP::is_bool($value);
    exit 1 if !defined $value || ref $value;
    utf8::encode($value);
    print "$value\n";
  ' "$1" "$2" <<<"$json"
}
