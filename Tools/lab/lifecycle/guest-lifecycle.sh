#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Lifecycle lab (issues 2, 6, 7), guest side. Staged into the verdict stage beside guard.sh, asu.sh, gap-status.pl and
# wrapping-key.sh; never run on the host. Output is NAME=VALUE lines of fixed words, counts, process ids and 12-hex digests:
# never a key, a token, a document or a journal value. A read that failed prints no value (the host reads that as "cannot
# be made"), never a zero. Administrator steps use only sudo's passwordless rule of the lab guest; no password is typed.
set -euo pipefail
# shellcheck source=Tools/lab/tart/guest/guard.sh
source "$(dirname "$0")/guard.sh"
guest_guard
stage="$(CDPATH='' cd -- "$(dirname "$0")" && pwd)"
lab_user="$(guest_lab_user)"
[[ "$(id -un)" == "$lab_user" ]] || {
  echo 'guest: not the lab user' >&2
  exit 1
}
home="/Users/$lab_user"
support="$home/Library/Application Support"
container="$support/WGEX"
beside="$support/WGEX.lab-sentinel"
work="$home/lab/lifecycle"
app=/Applications/WGEX.app
cli="$app/Contents/Helpers/wgex"
journal="$container/mac-profile-transactions.json"
floor_file='/Library/Application Support/WGEX/min-build'
sentinel_service=com.example.wgex-lab-sentinel
sentinel_account=wgex-lab-sentinel
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
umask 077
mkdir -p "$work"

label() {
  local plists value
  plists=("$app"/Contents/Library/LaunchDaemons/*.plist)
  [[ "${#plists[@]}" == 1 && -f "${plists[0]}" ]] || exit 1
  value="$(/usr/libexec/PlistBuddy -c 'Print :Label' "${plists[0]}")"
  # Lab builds only: the dev daemon's label.
  [[ "$value" == com.magrathean.WGEXApp.dev.daemon ]] || exit 1
  printf '%s' "$value"
}
upper() { printf '%s' "$1" | tr '[:lower:]' '[:upper:]'; }
digest12() { shasum -a 256 | cut -c1-12; }
is_uuid() { [[ "$1" =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]]; }

# The names in directory $1, one per line. Fails when it is no directory or cannot be listed or entered: a failed read is
# never an empty directory.
entries() { [[ -d "$1" && -x "$1" ]] && ls -A "$1" 2>/dev/null; }

# The profile store: per tunnel the document digest, the key references and their presence, the MTU and peer count that mark
# a revision; then the journal counts and whether any key value appears in the journal. The container, its documents and its
# key folder count as absent only when a listing of their parent does not name them; any read that fails ends the action with
# an error (`|| return 1`, because pending-wait calls this where errexit does not apply).
store() {
  local file id uuid refs path count keydir b64 hex matches=0 mtu peers missing referenced lines names present=false
  names="$(entries "$support")" || return 1
  if grep -qxF -- "${container##*/}" <<<"$names"; then present=true; fi
  names=
  # A file in place of the container is a survivor that holds nothing.
  if [[ -d "$container" ]]; then names="$(entries "$container")" || return 1; fi
  if grep -qx profiles <<<"$names"; then entries "$container/profiles" >/dev/null || return 1; fi
  printf 'containerPresent=%s\n' "$present"
  for file in "$container/profiles"/*.json; do
    [[ -f "$file" && ! -L "$file" ]] || continue
    if ! id="$(plutil -extract profile.id raw -o - "$file" 2>/dev/null)" || ! is_uuid "$id"; then
      echo 'unreadableDocument=1'
      continue
    fi
    id="$(upper "$id")"
    printf 'profile.%s=%s\n' "$id" "$(digest12 <"$file")"
    mtu="$(plutil -extract profile.interface.mtu raw -o - "$file" 2>/dev/null)" || mtu=none
    peers="$(plutil -extract profile.peers raw -o - "$file" 2>/dev/null)" || peers=0
    [[ "$mtu" =~ ^[0-9]{1,5}$ ]] || mtu=none
    [[ "$peers" =~ ^[0-9]{1,5}$ ]] || peers=0
    printf 'docMtu.%s=%s\ndocPeers.%s=%s\n' "$id" "$mtu" "$id" "$peers"
    # Every identifier inside the document's secret references; each names one key file <profile>/<kind>/<id>.key.
    refs="$(plutil -extract profile.secrets json -o - "$file" 2>/dev/null | perl -ne 'while (/([0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})/g) { print uc($1), "\n" }' | sort -u)" || refs=
    referenced=0
    missing=0
    lines=
    keydir="$container/lab-secrets/$id"
    for uuid in $refs; do
      referenced=$((referenced + 1))
      path="$(find "$keydir" -type f -name "$uuid.key" 2>/dev/null)"
      path="${path%%$'\n'*}"
      if [[ -n "$path" ]]; then
        lines="$lines$(printf '%s %s' "${path#"$keydir"/}" "$(shasum -a 256 <"$path" | cut -d' ' -f1)")"$'\n'
      else
        missing=$((missing + 1))
      fi
    done
    printf 'keysReferenced.%s=%s\nkeysMissing.%s=%s\n' "$id" "$referenced" "$id" "$missing"
    printf 'keyRefs.%s=%s\n' "$id" "$(printf '%s' "$lines" | digest12)"
  done
  count=0
  if grep -qx lab-secrets <<<"$names"; then
    count="$(find "$container/lab-secrets" -type f -name '*.key' 2>/dev/null | wc -l | tr -d ' ')" || return 1
  fi
  printf 'labSecretFiles=%s\n' "$count"
  if [[ ! -e "$journal" ]]; then
    echo 'journal=absent'
  elif counts="$(perl -MJSON::PP -e 'local $/; my $j = eval { decode_json(<STDIN>) }; exit 1 unless ref $j eq "HASH";
      for my $k (qw(pendingSaves retiring deleting failedDeletions unregistering)) {
        my $v = $j->{$k}; printf "%s=%d\n", $k, ref $v eq "ARRAY" ? scalar @$v : 0 }' <"$journal" 2>/dev/null)"; then
    echo 'journal=present'
    printf '%s\n' "$counts"
  else
    echo 'journal=unreadable'
  fi
  # Key material in a recovery record: every key file's value, as base64 and as hex, searched for in the journal.
  if [[ -f "$journal" ]]; then
    while IFS= read -r path; do
      b64="$(base64 <"$path" | tr -d '\n')"
      hex="$(xxd -p <"$path" | tr -d '\n')"
      if [[ -n "$b64" ]] && grep -qF -- "$b64" "$journal"; then matches=$((matches + 1)); elif [[ -n "$hex" ]] && grep -qF -- "$hex" "$journal"; then matches=$((matches + 1)); fi
    done < <(find "$container/lab-secrets" -type f -name '*.key' 2>/dev/null)
  fi
  printf 'journalKeyMatches=%s\n' "$matches"
}

# launchd's answer about the daemon's job: 113 is its own "no such service"; any other failure (sudo, launchd) is unknown.
job_state() {
  local rc=0
  sudo -n launchctl print "system/$1" >/dev/null 2>&1 || rc=$?
  case "$rc" in 0) echo present ;; 113) echo absent ;; *) echo unknown ;; esac
}

# launchd, the daemon, the pf reference count (the same reduction the update row uses: gap-status.pl) and the background
# item lines, trimmed to what the host's parser needs. A failed read prints no value.
services() {
  local name job pid pid_rc refs dump
  name="$(label)"
  printf 'label=%s\n' "$name"
  job="$(job_state "$name")"
  set +e
  pid="$(pgrep -o -x WGEXDaemon)"
  pid_rc=$?
  set -e
  [[ "$job" == unknown ]] || printf 'launchdJob=%s\n' "$job"
  case "$pid_rc" in 0) printf 'daemonPid=%s\n' "$pid" ;; 1) echo 'daemonPid=none' ;; esac
  if refs="$(sudo -n pfctl -s References 2>/dev/null)"; then
    printf '{}' | perl "$stage/gap-status.pl" "$(now)" 0 "$refs" '' | perl -MJSON::PP -e 'local $/; printf "pfReferences=%d\n", decode_json(<STDIN>)->{referenceCount}'
  fi
  if dump="$(sudo -n sfltool dumpbtm 2>/dev/null)" && [[ -n "$dump" ]]; then
    echo 'btmRead=ok'
    grep -E '^ *(UUID|Type|Identifier|Disposition): ' <<<"$dump" | sed -e 's/^ *//' -e 's/^/btm=/' || true
  else
    echo 'btmRead=failed'
  fi
}

# The one answer of the interrupt watcher, published whole. killed=1 only when launchd said the job is absent, the SIGKILL was
# sent and no WGEX process was left; killed=0 names the reason: job-present or job-unreadable (the last read when the time ran
# out), kill-failed, app-running or app-unreadable (the last read after the signal). A later interrupt-arm takes over: this
# watcher then ends with status 1, kills nothing and publishes nothing.
interrupt_watch() {
  local name="$1" deadline=$((SECONDS + $2)) run="$3" job=unknown rc attempt
  while ((SECONDS < deadline)); do
    job="$(job_state "$name")"
    [[ "$(cat "$work/interrupt.run")" == "$run" ]] || return 1
    [[ "$job" != absent ]] || break
    sleep 0.05
  done
  case "$job" in
    present) printf 'killed=0\nreason=job-present\n' ;;
    unknown) printf 'killed=0\nreason=job-unreadable\n' ;;
    absent)
      if ! pkill -KILL -x WGEX; then
        printf 'killed=0\nreason=kill-failed\n'
        return 0
      fi
      for ((attempt = 0; attempt < 50; attempt++)); do
        rc=0
        pgrep -x WGEX >/dev/null || rc=$?
        if ((rc == 1)); then
          # Read after the exit: from here on the app can no longer remove its container.
          printf 'killed=1\ncontainerPresent=%s\n' "$([[ -d "$container" ]] && echo true || echo false)"
          return 0
        fi
        sleep 0.1
      done
      if ((rc == 0)); then printf 'killed=0\nreason=app-running\n'; else printf 'killed=0\nreason=app-unreadable\n'; fi
      ;;
  esac
}

case "${1:?action required}" in
  store) store ;;
  services) services ;;
  snapshot)
    # snapshot save|show NAME: the store reduction kept in the guest, so separate phases compare against the same moment.
    name="${3:?name required}"
    [[ "$name" =~ ^[a-z0-9-]{1,40}$ ]] || exit 2
    case "${2:?save or show}" in
      save)
        store >"$work/snap-$name.next"
        mv "$work/snap-$name.next" "$work/snap-$name.fields"
        echo 'saved=1'
        ;;
      show) cat "$work/snap-$name.fields" ;;
      *) exit 2 ;;
    esac
    ;;
  make-conf)
    # A synthetic tunnel with a preshared key (random keys from the guest's urandom, TEST-NET endpoint, a private address);
    # never printed. make-conf NAME BLOCK [MTU]: BLOCK numbers the address block so names never share one.
    name="${2:?name}"
    block="${3:?block}"
    mtu="${4:-}"
    [[ "$name" =~ ^wgex-lab-[a-z0-9-]+$ && "$block" =~ ^[0-9]{1,2}$ && "$mtu" =~ ^[0-9]{0,4}$ ]] || exit 2
    target="$work/$name.conf"
    key="$(head -c 32 /dev/urandom | base64)"
    peer="$(head -c 32 /dev/urandom | base64)"
    psk="$(head -c 32 /dev/urandom | base64)"
    {
      printf '[Interface]\nPrivateKey = %s\nAddress = 10.%s.%s.2/32\n' "$key" "$((200 + block % 50))" "$((block / 50))"
      [[ -z "$mtu" ]] || printf 'MTU = %s\n' "$mtu"
      printf '\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.%s.%s.0/24\nEndpoint = 192.0.2.%s:51820\n' \
        "$peer" "$psk" "$((200 + block % 50))" "$((block / 50))" "$((1 + block % 250))"
    } >"$target.next"
    mv "$target.next" "$target"
    printf 'conf=%s\n' "$target"
    ;;
  signal-daemon)
    # Stop (SIGSTOP) or continue (SIGCONT) the daemon process: a save that installs the profile then blocks in the app. The
    # answer reads the process state back (T = stopped); it is never assumed.
    sig="${2:?stop or cont}"
    pid="$(pgrep -o -x WGEXDaemon || true)"
    [[ "$pid" =~ ^[0-9]+$ ]] || {
      echo 'daemonPid=none'
      exit 1
    }
    case "$sig" in stop) sudo -n kill -STOP "$pid" ;; cont) sudo -n kill -CONT "$pid" ;; *) exit 2 ;; esac
    sleep 0.3
    state="$(ps -o state= -p "$pid" | tr -d ' ')"
    printf 'daemonPid=%s\ndaemonState=%s\n' "$pid" "${state:0:1}"
    ;;
  app-kill)
    # SIGKILL the app: no quit handler, no flush. Reads back that no WGEX process is left.
    pkill -KILL -x WGEX || true
    sleep 0.5
    if pgrep -x WGEX >/dev/null; then echo 'app=running'; else echo 'app=killed'; fi
    ;;
  app-state)
    if pgrep -x WGEX >/dev/null; then echo 'app=running'; else echo 'app=exited'; fi
    ;;
  pending-wait)
    # Waits (guest side, so the poll is fast) until the save journal names a pending save AND the document store changed from
    # the snapshot: the save has written its intent, its keys and the document and is blocked in the daemon call.
    name="${2:?snapshot name}"
    limit="${3:?seconds}"
    [[ "$name" =~ ^[a-z0-9-]{1,40}$ && "$limit" =~ ^[0-9]{1,4}$ ]] || exit 2
    deadline=$((SECONDS + limit))
    while ((SECONDS < deadline)); do
      current="$(store 2>/dev/null || true)"
      pending="$(sed -n 's/^pendingSaves=//p' <<<"$current")"
      docs="$({ grep -E '^profile\.' <<<"$current" || true; } | sort | digest12)"
      was="$({ grep -E '^profile\.' "$work/snap-$name.fields" || true; } | sort | digest12)"
      if [[ "$pending" =~ ^[1-9][0-9]*$ && "$docs" != "$was" ]]; then
        echo 'blocked=1'
        exit 0
      fi
      sleep 0.2
    done
    echo 'blocked=0'
    ;;
  interrupt-arm)
    # A watcher in the guest that SIGKILLs the app the moment launchd has no job (the service step is done); the host presses
    # the button after arming it. It outlives this SSH session. interrupt-arm launchd-absent SECONDS
    kind="${2:?kind}"
    limit="${3:?seconds}"
    [[ "$kind" == launchd-absent && "$limit" =~ ^[0-9]{1,4}$ ]] || exit 2
    name="$(label)"
    run="$$-$RANDOM"
    printf '%s\n' "$run" >"$work/interrupt.run"
    rm -f "$work/interrupt.out"
    (
      trap '' HUP
      if interrupt_watch "$name" "$limit" "$run" >"$work/interrupt.$run"; then
        mv "$work/interrupt.$run" "$work/interrupt.out"
      else
        rm -f "$work/interrupt.$run"
      fi
    ) >/dev/null 2>&1 </dev/null &
    echo 'armed=1'
    ;;
  interrupt-result)
    if [[ -f "$work/interrupt.out" ]]; then cat "$work/interrupt.out"; else echo 'killed=pending'; fi
    ;;
  sentinel)
    # Data of other owners that no removal may touch: a file beside the app container and a keychain item of another
    # service (existence only; the secret is never read). plant | check | remove
    case "${2:?plant, check or remove}" in
      plant)
        mkdir -p "$beside"
        head -c 16 /dev/urandom | base64 >"$beside/sentinel.txt"
        digest12 <"$beside/sentinel.txt" >"$work/sentinel.digest"
        # In the console session, where the login keychain is reachable. The value is random and never printed.
        if bash "$stage/asu.sh" /usr/bin/security add-generic-password -U -s "$sentinel_service" -a "$sentinel_account" -w "$(head -c 16 /dev/urandom | base64)" >/dev/null 2>&1; then
          echo 'keychainPlanted=1'
        else
          echo 'keychainPlanted=0'
        fi
        echo 'filePlanted=1'
        ;;
      check)
        if [[ -f "$beside/sentinel.txt" && "$(digest12 <"$beside/sentinel.txt")" == "$(cat "$work/sentinel.digest" 2>/dev/null)" ]]; then echo 'sentinelFile=intact'; else echo 'sentinelFile=changed'; fi
        if bash "$stage/asu.sh" /usr/bin/security find-generic-password -s "$sentinel_service" -a "$sentinel_account" >/dev/null 2>&1; then echo 'sentinelKeychain=present'; else echo 'sentinelKeychain=absent'; fi
        ;;
      remove)
        rm -rf "$beside" "$work/sentinel.digest"
        bash "$stage/asu.sh" /usr/bin/security delete-generic-password -s "$sentinel_service" -a "$sentinel_account" >/dev/null 2>&1 || true
        echo 'sentinelRemoved=1'
        ;;
      *) exit 2 ;;
    esac
    ;;
  grant-state)
    if [[ -e /var/db/wgex-lab-admin-grant ]]; then echo 'grant=present'; else echo 'grant=absent'; fi
    ;;
  boot-id)
    printf 'boot=%s\n' "$(sysctl -n kern.boottime | sed -n 's/.*sec = \([0-9]*\),.*/\1/p')"
    ;;
  connect)
    # connect PROFILE-ID SECONDS: wgex up, then wait for phase active; ping the peer's tunnel address while it is up.
    ident="${2:?profile id}"
    limit="${3:?seconds}"
    is_uuid "$ident" && [[ "$limit" =~ ^[0-9]{1,4}$ ]] || exit 2
    if out="$("$cli" up "$ident" 2>&1)"; then echo 'up=accepted'; else
      printf 'up=refused\nupMessage=%s\n' "$(printf '%s' "${out%%$'\n'*}" | tr -c 'A-Za-z0-9 .,:-' '_' | cut -c1-100)"
      exit 0
    fi
    deadline=$((SECONDS + limit))
    phase=
    while ((SECONDS < deadline)); do
      phase="$("$cli" status --json 2>/dev/null | plutil -extract phase raw -o - - 2>/dev/null || true)"
      [[ "$phase" == active ]] && break
      sleep 1
    done
    printf 'phase=%s\n' "${phase:-unknown}"
    if [[ "$phase" == active ]]; then
      if ping -c 3 -t 6 10.77.0.1 >/dev/null 2>&1; then echo 'ping=ok'; else echo 'ping=failed'; fi
    fi
    ;;
  disconnect)
    "$cli" down >/dev/null 2>&1 || true
    ;;
  bundle)
    # Version and code-directory hashes of the installed bundle, and the build floor the daemon recorded.
    printf 'build=%s\n' "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$app/Contents/Info.plist")"
    printf 'floor=%s\n' "$(sudo -n cat "$floor_file" 2>/dev/null || echo 0)"
    pid="$(pgrep -o -x WGEXDaemon || true)"
    if [[ "$pid" =~ ^[0-9]+$ ]]; then
      printf 'daemonPid=%s\n' "$pid"
      printf 'runningDaemonCdhash=%s\n' "$(sudo -n codesign -d --verbose=4 "$pid" 2>&1 | perl -ne 'if (!$seen && /^CDHash=([0-9a-f]{40})$/) { print $1; $seen = 1 }')"
    else
      echo 'daemonPid=none'
    fi
    ;;
  floor-state)
    # For the downgrade row: the build floor, the bundle's build, the daemon's own refusal lines in its log since SINCE (epoch
    # seconds, as `restart-daemon` printed it) and a real status request. A refusing daemon stays alive for 60 s before it exits
    # with status 78, so the process list says nothing: the log line and the unanswered request do.
    since="${2:-}"
    [[ "$since" =~ ^[0-9]{9,11}$ ]] || exit 2
    printf 'build=%s\nfloor=%s\n' "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$app/Contents/Info.plist")" "$(sudo -n cat "$floor_file" 2>/dev/null || echo 0)"
    pid="$(pgrep -o -x WGEXDaemon || true)"
    if [[ "$pid" =~ ^[0-9]+$ ]]; then printf 'daemonPid=%s\n' "$pid"; else echo 'daemonPid=none'; fi
    printf 'refusedLines=%s\n' "$(/usr/bin/log show --start "$(date -r "$since" '+%Y-%m-%d %H:%M:%S')" --info --style compact --predicate 'process == "WGEXDaemon"' 2>/dev/null | grep -ciE 'downgradeDetected|FloorError' || true)"
    guest_daemon_answer
    ;;
  answer) guest_daemon_answer ;;
  cli-import)
    # `wgex import FILE`: the product's own way to hand a file to the running app (its review still asks the person). The
    # dry run first proves the file parses; the exit codes are the CLI's (3: the app is not running, 24: nothing to add).
    file="${2:?file}"
    [[ "$file" =~ ^/Users/[a-z_][a-z0-9_-]*/lab/lifecycle/wgex-lab-[a-z0-9-]+\.conf$ && ! -L "$file" ]] || exit 2
    dry=0
    "$cli" import "$file" --dry-run --json >/dev/null 2>&1 || dry=$?
    printf 'importDryRunExit=%s\n' "$dry"
    ((dry == 0)) || exit 0
    sent=0
    "$cli" import "$file" --json >/dev/null 2>&1 || sent=$?
    printf 'importExit=%s\n' "$sent"
    ;;
  daemon-facts)
    # The facts tools/lab/bootstrap-verdict.py judges: is the process that answers the installed build.
    guest_daemon_facts "$(label)"
    ;;
  stage-bundle)
    # stage-bundle NAME: unpack the zip the host sent to $work/NAME.zip into $work/NAME/WGEX.app and check its signature.
    name="${2:?name}"
    [[ "$name" =~ ^(base|next)$ && -f "$work/$name.zip" && ! -L "$work/$name.zip" ]] || exit 2
    rm -rf "${work:?}/$name"
    mkdir "$work/$name"
    ditto -x -k "$work/$name.zip" "$work/$name"
    rm -f "$work/$name.zip"
    codesign --verify --deep --strict "$work/$name/WGEX.app"
    printf 'staged=%s\nbuild=%s\n' "$name" "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$work/$name/WGEX.app/Contents/Info.plist")"
    ;;
  swap-bundle)
    # swap-bundle NAME: /Applications/WGEX.app becomes the staged bundle, in either direction (the downgrade row needs the
    # older one). The running daemon keeps its own binary; nothing is restarted here.
    name="${2:?name}"
    [[ "$name" =~ ^(base|next)$ && -d "$work/$name/WGEX.app" ]] || exit 2
    sudo -n rm -rf "$app"
    sudo -n ditto "$work/$name/WGEX.app" "$app"
    sudo -n chown -R root:wheel "$app"
    codesign --verify --deep --strict "$app"
    printf 'installed=%s\nbuild=%s\n' "$name" "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$app/Contents/Info.plist")"
    ;;
  retrust)
    # Lab-only stand-in for the Release designated-requirement ACL (DEC-007), as guest-update.sh does.
    WGEX_WRAPPING_KEY_FALLBACK=1 bash "$stage/wrapping-key.sh" "$(label)" >/dev/null
    echo 'retrusted=1'
    ;;
  restart-daemon)
    # The daemon of the installed bundle starts anew (lab only: the floor may be cleared with `reset-floor`). Kickstart, never
    # bootout and bootstrap: launchctl cannot load a booted-out background-item daemon again (error 5). launchd delays a restart
    # that follows a start by less than the plist's throttle, so wait until the running daemon is older than it first.
    name="$(label)"
    sudo -n launchctl print "system/$name" >/dev/null 2>&1 || {
      echo 'FAIL the daemon job is not loaded; a booted-out daemon needs a guest restart, not launchctl'
      exit 1
    }
    guest_wait_past_throttle || exit 1
    printf 'restartedAt=%s\n' "$(date +%s)"
    sudo -n launchctl kickstart -k "system/$name"
    echo 'restarted=1'
    ;;
  reset-floor)
    sudo -n rm -f "$floor_file"
    echo 'floorReset=1'
    ;;
  cleanup)
    rm -rf "${work:?}"
    ;;
  *) exit 64 ;;
esac
