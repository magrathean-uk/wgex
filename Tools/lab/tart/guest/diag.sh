#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Diagnostics scenarios, guest side (just lab diag). It prepares, observes and cleans; diag.py judges. Run with guard.sh in
# front (stdin). Every output line is `key: value` (the record) or FAIL text; no key material is ever printed.
#   preflight NAME             profile saved, tunnel idle, daemon answering, lab keys present (a count)
#   failconnect NAME SECONDS   up the profile until it fails, then down; an error unless the failure and the stop were both seen
#   restart                    wait past the plist's throttle, launchctl kickstart -k, wait for a new daemon that answers a status request
#   churn NAME TARGET SECONDS  up/down cycles until TARGET daemon status lines were logged since the start
#   oversize on|off            a firewall ruleset over 1 MiB in the product's anchor (tunnel idle only) | flush it
#   dest prepare normal|low-space|readonly|denied | dest release     destination folders and small disk images
#   state DIR OLDNAME TARGET   what the destination holds now
#   fetch PATH                 the file's bytes (under the lab directory only)
#   scan PATH                  compare a zip or a text file with the lab profiles' keys; counts and labels only
#   textcheck PATH             the saved log is UTF-8 text; count of lines that mention a failure
#   now                        guest clock
set -euo pipefail
guest_guard
cli=/Applications/WGEX.app/Contents/Helpers/wgex
lab="$HOME/lab/diag"
anchor=com.apple/wgex
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
phase() { "$cli" status --json 2>/dev/null | plutil -extract phase raw -o - - 2>/dev/null; }
fail() {
  echo "FAIL $*"
  exit 1
}
# The saved tunnel's UUID by exact name, from the product's own list (`wgex list --json`).
profile_id() { guest_tunnel_field "$1" id; }
wait_idle() {
  local i
  for ((i = 0; i < 30; i++)); do
    if [[ "$(phase || true)" == idle ]]; then return 0; fi
    sleep 1
  done
  return 1
}
# Only paths inside the lab directory are read or removed.
inside() {
  case "$1" in *..*) return 1 ;; "$lab"/*) return 0 ;; *) return 1 ;; esac
}
umask 077
mkdir -p "$lab"
case "${1:?action required}" in
  now) now ;;
  preflight)
    name="${2:?profile name}"
    [[ "$name" =~ ^wgex-lab-[a-z0-9-]+$ ]] || exit 1
    id="$(profile_id "$name")" && [[ "$id" =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]] || fail "no saved profile named $name"
    [[ "$(phase || true)" == idle ]] || fail 'the tunnel is not idle; stop it first'
    [[ -d /Applications/WGEX.app ]] || fail 'WGEX.app is not installed'
    keys="$(cat "$HOME"/lab/wgex-lab-*.conf 2>/dev/null | grep -c -E '^[[:space:]]*(PrivateKey|PresharedKey)[[:space:]]*=' || true)"
    [[ "$keys" -ge 1 ]] || fail 'no lab profile with a key is imported (just lab clean import)'
    echo "preflight: ok lab-keys=$keys"
    ;;
  failconnect)
    name="${2:?profile name}" limit="${3:?seconds}"
    [[ "$name" =~ ^wgex-lab-[a-z0-9-]+$ && "$limit" =~ ^[1-9][0-9]*$ ]] || exit 1
    id="$(profile_id "$name")" || fail "no saved profile named $name"
    "$cli" down >/dev/null 2>&1 || true
    wait_idle || fail 'the tunnel did not stop before the connect'
    "$cli" up "$id" >/dev/null 2>&1 || true
    result="timeout phase=$(phase || echo unknown)"
    for ((i = 0; i < limit; i++)); do
      if [[ "$(phase || true)" == failed ]]; then
        result=failed
        break
      fi
      sleep 1
    done
    "$cli" down >/dev/null 2>&1 || true
    stopped=1
    wait_idle || stopped=0
    echo "connect-result: $result"
    # The record keeps one result, so a later step would hide this one: a failed setup ends the case here.
    ((stopped)) || fail 'the tunnel did not stop after the connect'
    [[ "$result" == failed ]] || fail "the connect was not seen to fail within $limit s"
    ;;
  restart)
    label="$(basename /Applications/WGEX.app/Contents/Library/LaunchDaemons/*.plist .plist)"
    # launchd delays a restart that follows a start by less than the plist's throttle: wait until the daemon is older than it.
    guest_wait_past_throttle || exit 1
    before="$(pgrep -o -x WGEXDaemon || true)"
    start="$(now)"
    sudo -n /bin/launchctl kickstart -k "system/$label"
    for ((i = 0; i < 180; i++)); do
      pid="$(pgrep -o -x WGEXDaemon || true)"
      if [[ -n "$pid" && "$pid" != "$before" && -n "$(phase || true)" ]]; then
        echo "restart-epoch: $start"
        echo 'daemon: restarted'
        exit 0
      fi
      sleep 0.5
    done
    fail 'the daemon did not come back answering a status request within 90 s'
    ;;
  churn)
    name="${2:?profile name}" target="${3:?lines}" limit="${4:?seconds}"
    [[ "$name" =~ ^wgex-lab-[a-z0-9-]+$ && "$target" =~ ^[1-9][0-9]*$ && "$limit" =~ ^[1-9][0-9]*$ ]] || exit 1
    id="$(profile_id "$name")" || fail "no saved profile named $name"
    since="$(date '+%Y-%m-%d %H:%M:%S')"
    # The Lab daemon logs one fixed-vocabulary line per status it records in its ring; only the count is read.
    count() {
      sudo -n /usr/bin/log show --start "$since" --style compact --predicate 'process == "WGEXDaemon" AND eventMessage BEGINSWITH "status: phase="' 2>/dev/null | grep -c 'status: phase=' || true
    }
    end=$((SECONDS + limit))
    cycles=0 seen=0
    while ((SECONDS < end && seen < target)); do
      "$cli" up "$id" >/dev/null 2>&1 || true
      sleep 1
      "$cli" down >/dev/null 2>&1 || true
      wait_idle || fail 'the tunnel did not stop during the churn'
      cycles=$((cycles + 1))
      if ((cycles % 20 == 0)); then seen="$(count)"; fi
    done
    seen="$(count)"
    echo "churn-cycles: $cycles"
    echo "ring-status-lines: $seen"
    ;;
  oversize)
    case "${2:-}" in
      on)
        [[ "$(phase || true)" == idle ]] || fail 'the tunnel is not idle; the product anchor must not be in use'
        [[ -z "$(sudo -n pfctl -a "$anchor" -sr 2>/dev/null)" ]] || fail 'the product anchor already holds rules; refusing to replace them'
        # A dead-man flush, as the peer-loss block has: the anchor never stays loaded if the host loses the guest.
        nohup bash -c 'sleep 900; sudo -n pfctl -a "$1" -F all' _ "$anchor" >/dev/null 2>&1 </dev/null &
        # Distinct rules with a label each: 9000 lines of about 140 bytes read back as more than 1 MiB.
        perl -e 'for $p (1000 .. 9999) { printf "block drop quick proto udp from 192.0.2.1 to 198.51.100.1 port = %d label \"wgex-lab-diag-oversize-filler-%05d-xxxxxxxxxxxxxxxxxxxx\"\n", $p, $p }' |
          sudo -n pfctl -o none -a "$anchor" -f - >/dev/null 2>&1 || fail 'pfctl could not load the oversize ruleset'
        echo "pf-section-bytes: $(sudo -n pfctl -a "$anchor" -sr 2>/dev/null | wc -c | tr -d ' ')"
        ;;
      off)
        sudo -n pfctl -a "$anchor" -F all >/dev/null 2>&1 || echo 'FAIL the oversize ruleset could not be flushed'
        [[ -z "$(sudo -n pfctl -a "$anchor" -sr 2>/dev/null)" ]] && echo 'oversize: flushed' || echo 'FAIL the product anchor still holds rules'
        ;;
      *) exit 2 ;;
    esac
    ;;
  dest)
    kind="${3:-}"
    case "${2:-}" in
      release)
        for mount in "$lab"/mnt-*; do
          [[ -d "$mount" ]] || continue
          hdiutil detach -force "$mount" >/dev/null 2>&1 || true
        done
        chmod -R u+w "$lab"/dest-* 2>/dev/null || true
        rm -rf "$lab"/dest-* "$lab"/mnt-* "$lab"/*.dmg "$lab"/old-sha-* 2>/dev/null || true
        echo 'dest: released'
        ;;
      prepare)
        [[ "$kind" =~ ^(normal|low-space|readonly|denied)$ ]] || exit 2
        for mount in "$lab"/mnt-*; do [[ ! -d "$mount" ]] || fail 'a destination is still prepared; release it first'; done
        dir="$lab/dest-$kind"
        old=wgex-diagnostics-old.zip
        image() {
          hdiutil create -quiet -size 4m -fs 'HFS+' -volname WGEXDIAG "$lab/$kind.dmg" >/dev/null || fail 'cannot create the disk image'
          mkdir -p "$lab/mnt-$kind"
          hdiutil attach -quiet -nobrowse -mountpoint "$lab/mnt-$kind" "$lab/$kind.dmg" >/dev/null || fail 'cannot attach the disk image'
        }
        seed() {
          printf 'WGEX-LAB-OLD-EXPORT-%s\n' "$kind" >"$1/$old"
          shasum -a 256 "$1/$old" | cut -d' ' -f1 >"$lab/old-sha-$kind"
        }
        case "$kind" in
          normal | denied)
            mkdir -p "$dir"
            seed "$dir"
            ;;
          low-space)
            image
            dir="$lab/mnt-$kind"
            seed "$dir"
            # Fill to the last block: dd stops with "No space left on device", which is the intended end.
            dd if=/dev/zero of="$dir/filler" bs=4096 >/dev/null 2>&1 || true
            sync
            ;;
          readonly)
            image
            seed "$lab/mnt-$kind"
            hdiutil detach -quiet "$lab/mnt-$kind" >/dev/null || fail 'cannot detach the image to remount it read-only'
            hdiutil attach -quiet -nobrowse -readonly -mountpoint "$lab/mnt-$kind" "$lab/$kind.dmg" >/dev/null || fail 'cannot attach the image read-only'
            dir="$lab/mnt-$kind"
            ;;
        esac
        [[ "$kind" != denied ]] || chmod 0555 "$dir"
        if (: >"$dir/.wgex-lab-probe") 2>/dev/null; then
          rm -f "$dir/.wgex-lab-probe"
          echo 'dest-writable: yes'
        else echo 'dest-writable: no'; fi
        echo "dest-path: $dir"
        echo "dest-free-kib: $(df -k "$dir" | awk 'NR == 2 {print $4}')"
        ;;
      *) exit 2 ;;
    esac
    ;;
  state)
    dir="${2:?dir}" old="${3:?old name}" target="${4:?target name}"
    inside "$dir" || fail 'the destination is outside the lab directory'
    kind="$(basename "$dir")"
    kind="${kind#dest-}"
    kind="${kind#mnt-}"
    if [[ -f "$dir/$target" ]]; then
      echo 'target: present'
      echo "target-bytes: $(wc -c <"$dir/$target" | tr -d ' ')"
    else
      echo 'target: absent'
      echo 'target-bytes: 0'
    fi
    if [[ -f "$dir/$old" && "$(shasum -a 256 "$dir/$old" | cut -d' ' -f1)" == "$(cat "$lab/old-sha-$kind" 2>/dev/null)" ]]; then echo 'old-export: intact'; elif [[ -f "$dir/$old" ]]; then echo 'old-export: changed'; else echo 'old-export: missing'; fi
    temp=0
    for entry in "$dir"/.[!.]* "$dir"/*; do
      [[ -e "$entry" ]] || continue
      case "$(basename "$entry")" in .wgex-* | *.sb-* | *.tmp | .*.tmp*)
        temp=$((temp + 1))
        echo "temp-name: $(basename "$entry")"
        ;;
      esac
    done
    echo "temp-files: $temp"
    ;;
  fetch)
    inside "${2:?path}" && [[ -f "$2" && ! -L "$2" ]] || fail 'not a regular file inside the lab directory'
    cat "$2"
    ;;
  scan)
    file="${2:?path}"
    inside "$file" && [[ -f "$file" && ! -L "$file" ]] || fail 'not a regular file inside the lab directory'
    work="$(mktemp -d "$lab/scan.XXXXXX")"
    trap 'rm -rf "$work"' EXIT
    case "$file" in
      *.zip) ditto -x -k "$file" "$work" || fail 'the archive does not unpack' ;;
      *) cp "$file" "$work/saved" ;;
    esac
    # The keys are read from the guest copies of the lab profiles inside perl, never put in argv or printed: a hit names the
    # file and the profile and key label only. Each key is looked for as written, as hex, and in the URL-safe alphabet.
    perl -MMIME::Base64 -e '
      my ($work, @conf) = @ARGV; my (%needle, $keys, $files, $hits);
      for my $c (@conf) {
        open my $h, "<", $c or next; (my $p = $c) =~ s{.*/wgex-lab-}{}; $p =~ s{\.conf$}{};
        while (<$h>) {
          next unless /^\s*(PrivateKey|PresharedKey)\s*=\s*(\S+)/; my ($label, $v) = ($1, $2); $keys++;
          (my $url = $v) =~ tr{+/}{-_}; $url =~ s/=+$//; (my $bare = $v) =~ s/=+$//;
          my $hex = unpack("H*", decode_base64($v));
          $needle{$_} = "$label of $p" for grep { length >= 20 } ($v, $bare, $url, $hex, uc $hex);
        }
      }
      sub walk { my $d = shift; opendir my $dh, $d or return; for my $e (sort grep { !/^\.\.?$/ } readdir $dh) {
        my $f = "$d/$e"; if (-d $f && !-l $f) { walk($f); next } next unless -f $f; $files++;
        open my $fh, "<:raw", $f or next; local $/; my $text = <$fh>; my %seen;
        for my $n (keys %needle) { next unless index($text, $n) >= 0; next if $seen{$needle{$n}}++; $hits++; (my $r = $f) =~ s{^\Q$work\E/}{}; print "scan-hit: $r $needle{$n}\n" } } }
      walk($work); printf "scan-files: %d\nscan-keys: %d\nscan-hits: %d\n", $files, $keys, $hits || 0;
    ' "$work" "$HOME"/lab/wgex-lab-*.conf
    ;;
  textcheck)
    file="${2:?path}"
    inside "$file" && [[ -f "$file" && ! -L "$file" ]] || fail 'not a regular file inside the lab directory'
    if iconv -f UTF-8 -t UTF-8 "$file" >/dev/null 2>&1 && [[ -s "$file" ]]; then echo 'log-text: utf8'; else echo 'log-text: not-utf8-or-empty'; fi
    echo "log-failed-lines: $(grep -c -i 'failed' "$file" || true)"
    ;;
  *) exit 2 ;;
esac
