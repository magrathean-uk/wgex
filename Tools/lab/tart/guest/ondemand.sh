#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Issue 10 on-demand rows, guest side. Run with guard.sh in front (stdin), through the tart-exec route: `just lab ondemand`.
# The tart agent keeps answering while en0 is down or absent, so nothing here needs SSH. Every action writes a record
# (Tools/lab/ondemand/scenarios.py documents the format: meta, mark and 0.25 s sample lines) to ~/lab/ondemand/record-LABEL
# and prints it. The sampler is its own process with its own end time, so a lost exec call leaves nothing running for long.
# The first argument is the host's identifier of the run; the action and its arguments follow. Only offline-restore, which
# writes no record, also runs without the identifier: it is the recovery by hand after a killed run (rows.json).
#   baseline NAME TIMEOUT                  the profile holds an Ethernet rule, is armed and activated by on-demand
#   manual-stop-cycle NAME LOSS SLEEP LABEL
#   dup-events NAME LABEL                  one coalesced burst (8 x 100 ms) and one spaced burst (4 x 900 ms)
#   slow-stop-start NAME LABEL             stop, then start 0, 100 and 300 ms later
#   offline-prepare NAME | offline-observe LABEL OFFLINE-SECONDS | offline-restore
#   await-blocked TIMEOUT | signin-run NAME LOSS WINDOW LABEL | signin-finish LABEL
#   mark LABEL NAME [DETAIL] | collect LABEL
set -euo pipefail
guest_guard
cli=/Applications/WGEX.app/Contents/Helpers/wgex
dir="$HOME/lab/ondemand"
gui="$HOME/lab/gui"
umask 077
mkdir -p "$dir"
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
# The host's identifier of this run comes first; the judge refuses a record that names another run.
if [[ $# -eq 1 && "$1" == offline-restore ]]; then
  action="$1"
  shift
else
  run_id="${1:?run identifier required}"
  [[ "$run_id" =~ ^[a-f0-9]{16}$ ]] || {
    echo 'FAIL bad run identifier'
    exit 1
  }
  action="${2:?action required}"
  shift 2
fi
valid_label() { [[ "${1:-}" =~ ^[a-z0-9-]{1,32}$ ]]; }
valid_name() { [[ "${1:-}" =~ ^wgex-lab-[a-z0-9-]+$ ]]; }
valid_seconds() { [[ "${1:-}" =~ ^[1-9][0-9]{0,2}$ ]]; }
# The sampler's lifetime is the sum of the scenario's durations and its slack, so it may be longer than one argument may be.
# The longest is signin-run's: 999 s of loss, a window of 999 s and 400 s.
valid_lifetime() { [[ "${1:-}" =~ ^[1-9][0-9]{0,3}$ ]] && (($1 <= 2398)); }
fail() {
  printf 'FAIL %s\n' "$1"
  exit 1
}
record() { printf '%s/record-%s' "$dir" "$1"; }
mark_at() { printf 'mark %s %s%s\n' "$2" "$3" "${4:+ $4}" >>"$(record "$1")"; } # mark_at LABEL NAME EPOCH [DETAIL]
mark() { mark_at "$1" "$2" "$(now)" "${3:-}"; }
meta() { printf 'meta %s=%s\n' "$2" "$3" >>"$(record "$1")"; }
# The saved tunnel's UUID by exact name, from the product's own list (`wgex list --json`).
profile_id() { guest_tunnel_field "$1" id; }
# One reduced status read: phase, protection and the on-demand fields; never an SSID or a profile name.
reduced_status() {
  "$cli" status --json 2>/dev/null | perl -MJSON::PP -e 'local $/; my $r = eval { decode_json(<STDIN>) } || {}; my $o = ref $r->{onDemand} eq "HASH" ? $r->{onDemand} : {}; my $d = ref $o->{decision} eq "HASH" ? $o->{decision} : undef; print encode_json({phase => $r->{phase}, protection => $r->{protection}, onDemand => {armedProfileID => $o->{armedProfileID}, activated => $o->{activated}, network => $o->{network}, decision => $d, evaluatedAtContinuous => $o->{evaluatedAtContinuous}}})' 2>/dev/null || printf '{}'
}
phase_now() { "$cli" status --json 2>/dev/null | plutil -extract phase raw -o - - 2>/dev/null || true; }
protection_now() { "$cli" status --json 2>/dev/null | plutil -extract protection raw -o - - 2>/dev/null || true; }
# is_activated ID: this profile, and no other, is armed, activated by on-demand and protected. Everything comes from one status
# response: values of different moments could make up a state that never was.
is_activated() {
  local status armed
  status="$("$cli" status --json 2>/dev/null)" || return 1
  armed="$(status_field "$status" onDemand.armedProfileID | tr '[:lower:]' '[:upper:]')"
  [[ -n "$armed" && "$armed" == "$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')" && "$(status_field "$status" onDemand.activated)" == true &&
    "$(status_field "$status" phase)" == active && "$(status_field "$status" protection)" == protected ]]
}
status_field() { printf '%s' "$1" | plutil -extract "$2" raw -o - - 2>/dev/null || true; }
is_idle() { [[ "$(phase_now)" == idle ]]; }
is_active_protected() {
  local status
  status="$("$cli" status --json 2>/dev/null)" || return 1
  [[ "$(status_field "$status" phase)" == active && "$(status_field "$status" protection)" == protected ]]
}
is_blocked() { [[ "$(protection_now)" == blocked ]]; }
is_captive() { [[ "$(protection_now)" == captiveWindow ]]; }
not_captive() { [[ "$(protection_now)" != captiveWindow ]]; }
wait_for() { # wait_for SECONDS COMMAND...: true as soon as the command succeeds
  local end=$((SECONDS + $1))
  shift
  while ((SECONDS < end)); do
    if "$@"; then return 0; fi
    sleep 0.5
  done
  return 1
}
# The sampler, as a file so it outlives the exec call that starts it. It ends at its own deadline or when its stop file appears.
install_sampler() {
  cat >"$dir/sampler.sh" <<'SAMPLER'
#!/usr/bin/env bash
set -u
rec="$1" seconds="$2" cli=/Applications/WGEX.app/Contents/Helpers/wgex
stop="$rec.stop"
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
end=$((SECONDS + seconds))
while ((SECONDS < end)) && [[ ! -e "$stop" ]]; do
  stamp="$(now)"
  status="$("$cli" status --json 2>/dev/null | perl -MJSON::PP -e 'local $/; my $r = eval { decode_json(<STDIN>) } || {}; my $o = ref $r->{onDemand} eq "HASH" ? $r->{onDemand} : {}; my $d = ref $o->{decision} eq "HASH" ? $o->{decision} : undef; print encode_json({phase => $r->{phase}, protection => $r->{protection}, onDemand => {armedProfileID => $o->{armedProfileID}, activated => $o->{activated}, network => $o->{network}, decision => $d, evaluatedAtContinuous => $o->{evaluatedAtContinuous}}})' 2>/dev/null)" || status='{}'
  [[ "$status" == '{'* ]] || status='{}'
  pid="$(pgrep -o -x WGEXDaemon || true)"
  [[ "$pid" =~ ^[0-9]+$ ]] || pid=0
  refs="$(sudo -n pfctl -s References 2>/dev/null | awk '$1 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $5 == "days" {n++} END {print n + 0}')"
  printf '%s pid=%s refs=%s %s\n' "$stamp" "$pid" "${refs:-0}" "$status" >>"$rec"
  sleep 0.25
done
SAMPLER
}
begin() { # begin LABEL SECONDS [PROFILE-ID]: a fresh record that names the run and the profile under test, and a detached sampler
  local rec
  { valid_label "$1" && valid_lifetime "$2"; } || fail 'bad label or seconds'
  rec="$(record "$1")"
  : >"$rec"
  meta "$1" run-id "$run_id"
  [[ -z "${3:-}" ]] || meta "$1" profile-id "$3"
  rm -f "$rec.stop"
  install_sampler
  nohup bash "$dir/sampler.sh" "$rec" "$2" >/dev/null 2>&1 </dev/null &
}
finish() { # finish LABEL: stop the sampler, print the record
  touch "$(record "$1").stop"
  sleep 1
  cat "$(record "$1")"
}
link_down() { sudo -n /sbin/ifconfig en0 down; }
link_up() { sudo -n /sbin/ifconfig en0 up; }
restorer() { # a watchdog that brings en0 up whatever happens to this script
  sudo -n nohup bash -c "sleep $1; /sbin/ifconfig en0 up" >/dev/null 2>&1 </dev/null &
}
ms() { perl -e 'select(undef, undef, undef, $ARGV[0] / 1000)' "$1"; }

case "$action" in
  baseline)
    name="${1:-}"
    timeout="${2:-}"
    { valid_name "$name" && valid_seconds "$timeout"; } || fail 'usage: baseline NAME TIMEOUT'
    id="$(profile_id "$name")" || fail "no saved profile named $name"
    policy="$(plutil -extract profile.onDemand json -o - "$HOME/Library/Application Support/WGEX/profiles/$id.json" 2>/dev/null || true)"
    [[ "$policy" == *ethernetOnly* ]] || fail "$name holds no Ethernet rule; save it once through the app (just lab verdict ONDEMAND-ETH does)"
    if ! is_activated "$id"; then
      "$cli" on-demand "$id" on >/dev/null 2>&1 || fail 'wgex on-demand on was refused'
      wait_for "$timeout" is_activated "$id" || fail "$name was not armed, active, protected and activated by on-demand within ${timeout}s"
    fi
    printf 'baseline ok %s\n' "$id"
    ;;
  manual-stop-cycle)
    name="${1:-}" loss="${2:-}" hold="${3:-}" label="${4:-}"
    { valid_name "$name" && valid_seconds "$loss" && valid_seconds "$hold" && valid_label "$label"; } || fail 'usage: manual-stop-cycle NAME LOSS SLEEP LABEL'
    id="$(profile_id "$name")" || fail "no saved profile named $name"
    is_activated "$id" || fail 'the baseline does not hold: run baseline first'
    daemon=/Applications/WGEX.app/Contents/MacOS/WGEXDaemon
    pid="$(pgrep -o -x WGEXDaemon || true)"
    [[ "$pid" =~ ^[1-9][0-9]{0,9}$ && "$(pgrep -x WGEXDaemon | wc -l | tr -d ' ')" == 1 ]] || fail 'exactly one daemon is needed'
    grep -aqF 'lab power inject sleep' "$daemon" || fail 'the installed daemon is not a Lab build with the power injection'
    begin "$label" "$((loss + hold + 150))" "$id"
    meta "$label" loss-seconds "$loss"
    meta "$label" sleep-seconds "$hold"
    sleep 3
    mark "$label" stop-issued
    "$cli" down "$id" >/dev/null 2>&1 || mark "$label" stop-refused
    wait_for 30 is_idle || true
    mark "$label" stopped
    sleep 10
    restorer "$((loss + 60))"
    mark "$label" link-down
    link_down
    sleep "$loss"
    link_up
    mark "$label" link-up
    sleep 15
    [[ "$(pgrep -x WGEXDaemon | tr '\n' ' ')" == "$pid " ]] || fail 'the daemon changed before the wake'
    mark "$label" sleep
    sudo -n kill -s USR1 "$pid"
    sleep "$hold"
    sudo -n kill -s USR2 "$pid"
    mark "$label" wake
    sleep 35
    mark "$label" end
    finish "$label"
    ;;
  dup-events)
    name="${1:-}" label="${2:-}"
    { valid_name "$name" && valid_label "$label"; } || fail 'usage: dup-events NAME LABEL'
    id="$(profile_id "$name")" || fail "no saved profile named $name"
    is_activated "$id" || fail 'the baseline does not hold: run baseline first'
    begin "$label" 240 "$id"
    restorer 200
    sleep 3
    # burst PHASE COUNT GAP-MS: COUNT down/up pairs, GAP-MS between each change, then wait for the armed tunnel to settle.
    burst() {
      local phase="$1" count="$2" gap="$3" i
      meta "$label" "$phase-count" "$count"
      mark "$label" "burst-start-$phase"
      for ((i = 1; i <= count; i++)); do
        mark "$label" "link-down-$phase-$i"
        link_down
        ms "$gap"
        link_up
        mark "$label" "link-up-$phase-$i"
        ms "$gap"
      done
      mark "$label" "burst-end-$phase"
      if wait_for 60 is_activated "$id"; then mark "$label" "settled-$phase"; else mark "$label" "unsettled-$phase"; fi
      sleep 5
    }
    burst coalesced 8 100
    burst spaced 4 900
    mark "$label" end
    finish "$label"
    ;;
  slow-stop-start)
    name="${1:-}" label="${2:-}"
    { valid_name "$name" && valid_label "$label"; } || fail 'usage: slow-stop-start NAME LABEL'
    id="$(profile_id "$name")" || fail "no saved profile named $name"
    is_activated "$id" || fail 'the baseline does not hold: run baseline first'
    begin "$label" 400 "$id"
    sleep 3
    attempt=0
    for gap in 0 100 300; do
      attempt=$((attempt + 1))
      meta "$label" "gap-$attempt" "$gap"
      rm -f "$dir/down-returned-$label" # a job that never opens its file must not leave the earlier attempt's result to read
      mark "$label" "stop-issued-$attempt"
      # The background job takes the time itself, as soon as the stop returns. Taken here after the join, it would always be
      # later than the start, and the judge would see an overlap that never was.
      (
        "$cli" down "$id" >/dev/null 2>&1 && down_rc=0 || down_rc=$?
        printf '%s %s\n' "$(now)" "$down_rc"
      ) >"$dir/down-returned-$label" &
      down_job=$!
      ms "$gap"
      mark "$label" "start-issued-$attempt" "gap=$gap"
      up_out="$("$cli" up "$id" 2>&1)" && up_rc=0 || up_rc=$?
      mark "$label" "up-returned-$attempt" "rc=$up_rc ${up_out:0:80}"
      wait "$down_job" || true
      # A job that left no result gets no mark, and the judge then says that the attempt cannot be judged.
      if read -r down_at down_rc <"$dir/down-returned-$label"; then
        mark_at "$label" "down-returned-$attempt" "$down_at" "rc=$down_rc"
      fi
      if wait_for 90 is_active_protected; then
        mark "$label" "settled-$attempt"
      else
        mark "$label" "unsettled-$attempt"
      fi
      sleep 5
    done
    mark "$label" end
    finish "$label"
    ;;
  offline-prepare)
    name="${1:-}"
    { valid_name "$name"; } || fail 'usage: offline-prepare NAME'
    id="$(profile_id "$name")" || fail "no saved profile named $name"
    is_activated "$id" || fail 'the baseline does not hold: run baseline first'
    # The en0 service by its UUID, as gap-actions.sh does, then by name for networksetup.
    service="$(printf 'show State:/Network/Global/IPv4\n' | scutil | awk '/PrimaryService :/ {print $3}')"
    [[ "$service" =~ ^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$ ]] || fail 'no primary network service'
    [[ "$(printf 'show Setup:/Network/Service/%s/Interface\n' "$service" | scutil)" == *'DeviceName : en0'* ]] || fail 'the primary service is not en0'
    service_name="$(printf 'show Setup:/Network/Service/%s\n' "$service" | scutil | sed -n 's/^  UserDefinedName : //p')"
    [[ -n "$service_name" && "$service_name" != *$'\n'* && "$service_name" =~ ^[A-Za-z0-9\ ._-]{1,60}$ ]] || fail 'the service name is unusable'
    printf '%s\n' "$id" >"$dir/offline-profile"
    printf '%s\n' "$service_name" >"$dir/offline-service"
    sysctl -n kern.boottime | sed -n 's/.*sec = \([0-9]*\),.*/\1/p' >"$dir/offline-prev-boot"
    # Reboot with the service off: the guest comes back with no primary network. The restore action undoes this and is also
    # what the host runs if the row stops half way.
    sudo -n /usr/sbin/networksetup -setnetworkserviceenabled "$service_name" off
    printf 'offline-prepared\n'
    (
      sleep 2
      sudo -n /sbin/shutdown -r now >/dev/null 2>&1
    ) >/dev/null 2>&1 </dev/null &
    ;;
  offline-observe)
    label="${1:-}" offline="${2:-}"
    { valid_label "$label" && valid_seconds "$offline"; } || fail 'usage: offline-observe LABEL OFFLINE-SECONDS'
    [[ -f "$dir/offline-service" && -f "$dir/offline-prev-boot" && -s "$dir/offline-profile" ]] || fail 'no offline-prepare record'
    previous="$(<"$dir/offline-prev-boot")"
    booted="$(sysctl -n kern.boottime | sed -n 's/.*sec = \([0-9]*\),.*/\1/p')"
    [[ "$booted" =~ ^[0-9]+$ && "$previous" =~ ^[0-9]+$ && "$booted" != "$previous" ]] || fail 'the guest has not rebooted since offline-prepare'
    id="$(<"$dir/offline-profile")"
    begin "$label" "$((offline + 240))" "$id"
    meta "$label" boot-epoch "$booted"
    mark "$label" agent-up
    sleep "$offline"
    sudo -n /usr/sbin/networksetup -setnetworkserviceenabled "$(<"$dir/offline-service")" on
    mark "$label" network-restored
    if wait_for 150 is_activated "$id"; then mark "$label" settled; fi
    sleep 5
    finish "$label"
    ;;
  offline-restore)
    [[ -f "$dir/offline-service" ]] || {
      printf 'nothing to restore\n'
      exit 0
    }
    sudo -n /usr/sbin/networksetup -setnetworkserviceenabled "$(<"$dir/offline-service")" on
    printf 'network service on again\n'
    ;;
  await-blocked)
    { valid_seconds "${1:-}"; } || fail 'usage: await-blocked TIMEOUT'
    wait_for "$1" is_blocked || fail 'the tunnel did not report blocked'
    printf 'blocked ok\n'
    ;;
  signin-run)
    name="${1:-}" loss="${2:-}" window="${3:-}" label="${4:-}"
    { valid_name "$name" && valid_seconds "$loss" && valid_seconds "$window" && valid_label "$label"; } || fail 'usage: signin-run NAME LOSS WINDOW LABEL'
    [[ "$(protection_now)" == blocked ]] || fail 'the tunnel must be blocked first (relay stopped, intent kept): run await-blocked'
    [[ -d "$gui" ]] || fail 'the GUI helpers are not staged (the host stages them)'
    begin "$label" "$((window + loss + 400))"
    meta "$label" loss-seconds "$loss"
    meta "$label" window-seconds "$window"
    press() { bash "$gui/asu.sh" osascript "$gui/ax-action.applescript" WGEX 1 "$1" press-only AXButton; }
    mark "$label" open-pressed
    press wgex.main.openCaptiveWindow >/dev/null 2>&1 || fail 'the Open Sign-In Window button was not pressed'
    press wgex.protection.confirmCaptiveWindow >/dev/null 2>&1 || fail 'the confirm button was not pressed'
    wait_for 20 is_captive || fail 'the window did not open'
    mark "$label" window-opened
    sleep 5
    restorer "$((loss + 60))"
    mark "$label" link-down
    link_down
    sleep "$loss"
    link_up
    mark "$label" link-up
    sleep 5
    mark "$label" end-pressed
    if [[ "$(protection_now)" == captiveWindow ]]; then
      press wgex.protection.endCaptiveWindow >/dev/null 2>&1 || press wgex.protection.endCaptiveBanner >/dev/null 2>&1 || fail 'the End button was not pressed'
    else
      mark "$label" end-skipped "windowAlreadyClosed"
    fi
    wait_for 30 not_captive || fail 'the window did not close'
    mark "$label" window-closed
    # A failed read, or one without any rule while the tunnel is held, is not a filter without passes.
    if rules="$(sudo -n pfctl -a com.apple/wgex -sr 2>/dev/null)" && grep -qE '^(pass|block)' <<<"$rules"; then
      p80="$(grep -cE '^pass.*proto tcp.*port (= )?(80|http|www)( |$)' <<<"$rules" || true)"
      p443="$(grep -cE '^pass.*proto tcp.*port (= )?(443|https)( |$)' <<<"$rules" || true)"
    else
      p80=unreadable p443=unreadable
    fi
    mark "$label" passes-after-close "port80=$p80 port443=$p443"
    printf 'signin-run done %s\n' "$label"
    ;;
  signin-finish)
    label="${1:-}"
    { valid_label "$label"; } || fail 'usage: signin-finish LABEL'
    [[ -f "$(record "$label")" ]] || fail 'no signin-run record'
    mark "$label" relay-restored
    wait_for 150 is_active_protected || true
    mark "$label" recovered
    sleep 5
    finish "$label"
    ;;
  mark)
    { valid_label "${1:-}" && [[ "${2:-}" =~ ^[a-z0-9-]{1,48}$ ]]; } || fail 'usage: mark LABEL NAME [DETAIL]'
    mark "$1" "$2" "${3:-}"
    ;;
  collect)
    { valid_label "${1:-}" && [[ -f "$(record "$1")" ]]; } || fail 'no such record'
    cat "$(record "$1")"
    ;;
  *) exit 2 ;;
esac
