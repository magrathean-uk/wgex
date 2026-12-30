#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Offline regression harness. Fake tools never execute their recorded payloads.
set -euo pipefail
# Hermetic: no inherited WGEX_*, STUB_* or FAKE_* variable changes a result (WGEX_LAB_VM, WGEX_LAB_TEST_BIN, the deadline
# knobs, the fake tools' FAKE_* channels, ...); a test that needs one sets it itself. Names only, never values.
# WGEX_BUILD_ROOT is kept: it routes build output (Config/Scripts/build_root.py) and selects no behaviour, so an operator's
# choice of where lab-scripts-test builds must keep working.
removed=()
for name in $(compgen -e); do
  case "$name" in
    WGEX_BUILD_ROOT) ;;
    WGEX_* | STUB_* | FAKE_*)
      removed+=("$name")
      unset "$name"
      ;;
  esac
done
if ((${#removed[@]})); then
  list="$(printf '%s, ' "${removed[@]}")"
  printf 'lab tests: removed inherited variables: %s\n' "${list%, }" >&2
fi
base="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d "${TMPDIR:-${CLEAN_DEV_BUILDS:?CLEAN_DEV_BUILDS is required}}/wgex-lab-tests.XXXXXX")"
trap 'rm -rf "$work"' EXIT
# A stock macOS TMPDIR is a symlinked path with a trailing slash; the scripts under test print resolved paths.
physical_dir() { (cd "$1" && pwd -P); }
work="$(physical_dir "$work")"
# This suite also runs without Tools/lab/tests/run.sh and its prerequisite check. macOS does not ship these two, and without
# rg every match below reads as a wrong reason and every absence as a pass: stop before the first case instead.
for tool in rg python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    printf 'lab tests: %s not found on PATH; no case was run; see "Prerequisites and order" in CONTRIBUTING.md\n' "$tool" >&2
    exit 3
  }
done
mkdir -p "$work/bin" "$work/missing" "$work/WGEX.app/Contents/MacOS" "$work/builds"
touch "$work/bin/fixture-only" "$work/missing/fixture-only" "$work/local.ipsw" "$work/WGEX.app.lab-build.sha256"
cat >"$work/bin/fake" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
name="${0##*/}"
printf '%s' "$name" >>"$FAKE_LOG"
printf ' %q' "$@" >>"$FAKE_LOG"
printf '\n' >>"$FAKE_LOG"
case "$name" in
  sw_vers) printf '%s\n' "${FAKE_HOST_VERSION:-27.0.1}" ;;
  vm-tart)
    case "$1" in
      ip)
        if [[ -n "${FAKE_IP_DELAY_FILE:-}" ]]; then
          count=0
          if [[ -f "$FAKE_IP_DELAY_FILE" ]]; then read -r count <"$FAKE_IP_DELAY_FILE"; fi
          printf '%s\n' "$((count + 1))" >"$FAKE_IP_DELAY_FILE"
          ((count >= 3)) || exit 1
        fi
        if [[ "${3:-}" == arp && "${FAKE_ARP:-1}" == 0 ]]; then exit 1; fi
        printf '192.0.2.1\n'
        ;;
      get)
        [[ "${FAKE_SNAPSHOT:-1}" == 1 || "$2" != *-approved ]] || exit 1
        if [[ "$2" == *-approved && "${FAKE_RUNNING_SNAPSHOT:-0}" == 1 ]]; then printf 'running\n'; exit; fi
        # One clone by its full name, so that a case can tell two `approved` snapshots apart.
        [[ "$2" != "${FAKE_MISSING_CLONE:-}" ]] || exit 1
        if [[ "$2" == "${FAKE_RUNNING_CLONE:-}" ]]; then printf 'running\n'; exit; fi
        if [[ "$2" == macos2[67]-wgex && -f "$FAKE_STATE" ]]; then cat "$FAKE_STATE"; else printf 'stopped\n'; fi
        ;;
      list) printf 'Source Name State\nlocal macos26-wgex-approved stopped\nlocal macos27-wgex stopped\nlocal macos27-base stopped\n' ;;
      run) printf 'running\n' >"$FAKE_STATE" ;;
      exec)
        shift
        if [[ "$1" == -i ]]; then
          shift
          cat >>"${FAKE_STDIN:?}"
        fi
        shift
        # lab_exec runs every guest command as `env PATH=... COMMAND` (the guest agent's PATH has no /sbin): a command
        # without the prefix is a failure here, so the prefix cannot be dropped unnoticed. The cases see the bare command.
        [[ "$1" == env && "$2" == PATH=/bin:/usr/bin:/usr/sbin:/sbin:* ]] || {
          echo 'fake: guest command without the lab PATH prefix' >&2
          exit 97
        }
        shift 2
        command="$*"
        case "$command" in
          'sw_vers -productVersion') printf '%s\n' "${FAKE_GUEST_VERSION:-26.6.2}" ;;
          'sw_vers -buildVersion') printf '25G100\n' ;;
          *kern.hv_vmm_present*)
            [[ "${FAKE_HV:-1}" == 1 ]] || exit 1
            if [[ "$command" == *wgex-lab-host* ]]; then [[ "${FAKE_MARKER:-1}" == 1 ]] || exit 1; fi
            ;;
          *evidence-header-issued*)
            [[ "${FAKE_ADMIN_FAIL:-0}" != 1 ]] || exit 1
            printf '%s\n' "${FAKE_ADMIN:-system-dialog}"
            ;;
          # The guest's daemon (a guest script's name travels on stdin, so its first argument is what the command line shows): facts come from the files 1, 2, ... of FAKE_FACTS_DIR (one per call, the last file repeats),
          # the build floor from FAKE_FLOOR (1: above the bundle until floor.sh reset or clear removes it, stuck: always above) and
          # FAKE_RESET_FAIL (1: floor.sh reset removes the floor, then fails to load the daemon).
          *' bash facts '*)
            n=0
            if [[ -f "$FAKE_FACTS_DIR/n" ]]; then read -r n <"$FAKE_FACTS_DIR/n"; fi
            n=$((n + 1))
            printf '%s\n' "$n" >"$FAKE_FACTS_DIR/n"
            if [[ -f "$FAKE_FACTS_DIR/$n" ]]; then cat "$FAKE_FACTS_DIR/$n"; else cat "$FAKE_FACTS_DIR/last"; fi
            ;;
          # settings-check.sh: the saved kill switch (FAKE_KILLSWITCH true|false, FAKE_KILLSWITCH_FAIL=1 unreadable,
          # FAKE_KILLSWITCH_FAIL=late: fails after the value; FAKE_KILLSWITCH_NOTICE and _EXTRA: a line on stderr or stdout) and the pf and
          # route read, whose neighbour row carries an Expire countdown that differs on every call (FAKE_RULES_CHANGE=1: the
          # rules differ from the second read on).
          *' bash killswitch '*)
            [[ -z "${FAKE_KILLSWITCH_NOTICE:-}" ]] || printf '%s\n' "$FAKE_KILLSWITCH_NOTICE" >&2
            [[ "${FAKE_KILLSWITCH_FAIL:-0}" != 1 ]] || exit 1
            printf 'killSwitch=%s\n' "${FAKE_KILLSWITCH:-true}"
            [[ -z "${FAKE_KILLSWITCH_EXTRA:-}" ]] || printf '%s\n' "$FAKE_KILLSWITCH_EXTRA"
            [[ "${FAKE_KILLSWITCH_FAIL:-0}" != late ]] || exit 1
            ;;
          *' bash pf-routes'*)
            n=0
            if [[ -f "$FAKE_FACTS_DIR/reads" ]]; then read -r n <"$FAKE_FACTS_DIR/reads"; fi
            n=$((n + 1))
            printf '%s\n' "$n" >"$FAKE_FACTS_DIR/reads"
            rule='block drop quick on en0 proto udp to 192.0.2.10 port = 51820'
            if [[ "${FAKE_RULES_CHANGE:-0}" == 1 && "$n" -gt 1 ]]; then rule='pass quick all'; fi
            printf 'at %s.5\n== pf anchor\n%s\n== routes\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            192.168.64.1       UGScg                 en0\n192.168.64.1       0:1c:42:11:22:33   UHLWIir               en0   %s\n' "$n" "$rule" "$((1200 - n * 31))"
            ;;
          *' bash cause'*)
            if [[ "${FAKE_FLOOR:-0}" == 0 || ("$FAKE_FLOOR" == 1 && -f "$FAKE_FACTS_DIR/floor-removed") ]]; then
              printf 'floor: not the cause (floor 0, bundle build 1)\nfloor: latest daemon failure in the log: startup failed, type: StateError case: synthetic code: 7\n'
              exit 1
            fi
            printf 'floor: daemon build floor 3 is above this bundle (build 1): FloorError downgradeDetected\n'
            ;;
          *' bash reset'*)
            : >"$FAKE_FACTS_DIR/floor-removed"
            [[ "${FAKE_RESET_FAIL:-0}" != 1 ]] || exit 1
            ;;
          *' bash clear'*) : >"$FAKE_FACTS_DIR/floor-removed" ;;
          *LaunchDaemons*plist*'basename'*) printf '%s\n' "${FAKE_LABEL:-com.magrathean.WGEXApp.dev.daemon}" ;;
          *'launchctl print'*) printf '\tstate = running\n' ;;
        esac
        ;;
      delete) [[ "$2" == macos2[67]-wgex ]] || exit 1; printf 'stopped\n' >"$FAKE_STATE" ;;
      stop) printf 'stopped\n' >"$FAKE_STATE" ;;
    esac
    ;;
  ssh)
    command="${!#}"
    case "$command" in
      true)
        if [[ -n "${FAKE_SSH_DELAY_FILE:-}" ]]; then
          count=0
          if [[ -f "$FAKE_SSH_DELAY_FILE" ]]; then read -r count <"$FAKE_SSH_DELAY_FILE"; fi
          printf '%s\n' "$((count + 1))" >"$FAKE_SSH_DELAY_FILE"
          ((count >= 2)) || exit 1
        fi
        [[ "${FAKE_SSH:-1}" == 1 ]]
        ;;
      'sw_vers -productVersion') printf '%s\n' "${FAKE_GUEST_VERSION:-26.6.2}" ;;
      *kern.hv_vmm_present*)
        if [[ "$command" == *pfctl* && "${FAKE_SMOKE:-1}" == 0 ]]; then echo 'simulated smoke failure' >&2; exit 88; fi
        [[ "${FAKE_HV:-1}" == 1 ]] || exit 1
        if [[ "$command" == *wgex-lab-host* ]]; then [[ "${FAKE_MARKER:-1}" == 1 ]] || exit 1; fi
        ;;
      *stop-capture.sh*) [[ "${FAKE_CAPTURE_ENDED:-0}" != 1 ]] || { echo 'capture had already ended before it was stopped: en0' >&2; exit 1; } ;;
      *shutdown*) printf 'stopped\n' >"$FAKE_STATE" ;;
      *ax-dump.applescript* | *ax-action.applescript*)
        [[ "${FAKE_AX_FAIL:-0}" == 0 ]] || exit 1
        if [[ -n "${FAKE_AX_PATH:-}" ]]; then printf '%s\n' "$FAKE_AX_PATH"; fi
        ;;
    esac
    ;;
  sysctl) printf '0\n' ;;
  ssh-keyscan) [[ "${FAKE_KEYSCAN:-1}" == 1 ]] && printf '%s ssh-ed25519 %s\n' "${!#}" "${FAKE_HOSTKEY:-AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTheLabTrustTestOnly0000000000000}" ;;
  codesign) [[ "${FAKE_SIGNED:-1}" == 1 ]] ;;
  shasum)
    # `-c` checks the build receipt; without it the caller wants a digest (the scripts saved beside an evidence file).
    if [[ " $* " == *' -c '* ]]; then [[ "${FAKE_RECEIPT:-1}" == 1 ]]; else printf '%064d  -\n' 0; fi
    ;;
  scp | ditto) : ;;
  *) printf 'unexpected fake %s\n' "$name" >&2; exit 1 ;;
esac
FAKE
chmod +x "$work/bin/fake"
for tool in vm-tart ssh ssh-keyscan scp sw_vers codesign shasum ditto sysctl; do ln -s fake "$work/bin/$tool"; done
export WGEX_LAB_TEST_BIN="$work/bin" FAKE_LOG="$work/argv.log" FAKE_STATE="$work/state" FAKE_STDIN="$work/guest-stdin"
export PATH="$work/bin:$PATH"
pass=0
fail=0
ok() {
  printf 'ok %02d - %s\n' "$((pass + fail + 1))" "$1"
  pass=$((pass + 1))
}
bad() {
  printf 'FAIL - %s\n' "$1"
  fail=$((fail + 1))
}
run_ok() {
  local title="$1"
  shift
  : >"$FAKE_LOG"
  if "$@" >"$work/output" 2>&1; then ok "$title"; else
    bad "$title"
    cat "$work/output"
  fi
}
run_refuse() {
  local title="$1" reason="$2"
  shift 2
  : >"$FAKE_LOG"
  if "$@" >"$work/output" 2>&1; then bad "$title"; elif rg -q -- "$reason" "$work/output"; then ok "$title"; else
    bad "$title (wrong reason)"
    cat "$work/output"
  fi
}
contains() { if rg -Fq -- "$2" "$FAKE_LOG"; then ok "$1"; else
  bad "$1"
  cat "$FAKE_LOG"
fi; }
absent() { if rg -q -- "$2" "$FAKE_LOG"; then bad "$1"; else ok "$1"; fi; }
output_has() { if rg -q -- "$2" "$work/output"; then ok "$1"; else
  bad "$1"
  cat "$work/output"
fi; }
output_lacks() { if rg -q -- "$2" "$work/output"; then bad "$1"; else ok "$1"; fi; }
lifecycle_sequence() {
  local actual
  actual="$(rg '^vm-tart (create|set|delete|clone|run) ' "$FAKE_LOG" || true)"
  if [[ "$actual" == "$2" ]]; then ok "$1"; else
    bad "$1"
    printf '%s\n' "$actual"
  fi
}
# Prerequisites: a missing tool or scratch root stops either entry point early, with the reason and no case result.
mkdir -p "$work/no-rg"
for tool in dirname mktemp rm; do ln -s "$(type -P "$tool")" "$work/no-rg/$tool"; done
run_refuse 'this suite alone stops on a missing ripgrep' 'rg not found on PATH; no case was run' env PATH="$work/no-rg" "$BASH" "$base/tests/run.sh"
output_lacks 'a missing ripgrep reports no case result' '^(ok [0-9]|FAIL - |tests: )'
run_refuse 'the lab wrapper names an absent scratch root and the fix' 'TMPDIR=.*/absent is not a writable directory; fix: ' env TMPDIR="$work/absent" bash "$base/../tests/run.sh"
output_has 'the lab wrapper runs nothing without its scratch root' 'nothing was run'
ln -s "$work/builds" "$work/builds-link"
if [[ "$(physical_dir "$work/builds-link//")" == "$work/builds" ]]; then ok 'a symlinked scratch path with a trailing slash is made physical'; else bad 'a symlinked scratch path with a trailing slash is made physical'; fi
# Invalid build arguments must fail locally, before any VM or build command.
run_refuse 'live build dispatch handles empty dry array without VM access' 'usage: build.sh' env -u WGEX_LAB_TEST_BIN bash "$base/lab.sh" build unexpected
run_refuse 'missing lab wrapper' 'lab wrapper missing' env WGEX_LAB_TEST_BIN="$work/missing" bash "$base/create.sh" --dry-run
run_refuse 'test seam refuses live mode' 'test tools require' bash "$base/create.sh"
run_refuse 'host 25 rejected' 'host must run macOS 26.x or 27.x' env FAKE_HOST_VERSION=25.6 bash "$base/create.sh" --dry-run --yes-download
absent 'host refusal precedes create' 'vm-tart create'
run_ok 'host 26 accepted' env FAKE_HOST_VERSION=26.6.2 bash "$base/create.sh" --dry-run
run_ok 'create without approval only plans' bash "$base/create.sh" --dry-run
absent 'no implicit download or VM mutation' 'vm-tart (create|set|run)'
# Provisioning reads only the lab's own known-hosts file, so the printed steps must fill it first.
# Each command stands alone on its line: a pasted trailing comment reaches `trust` as arguments in zsh, and it refuses them.
if [[ "$(rg -o '^  (just lab trust|bash Tools/lab/tart/provision\.sh)$' "$work/output")" == $'  just lab trust\n  bash Tools/lab/tart/provision.sh' ]]; then
  ok 'the printed steps pin the host key before provisioning'
else bad 'the printed steps pin the host key before provisioning'; fi
run_ok 'approved creation argv' bash "$base/create.sh" --dry-run --yes-download
lifecycle_sequence 'create then resource settings in order' $'vm-tart create --from-ipsw=latest macos26-wgex\nvm-tart set macos26-wgex --cpu 4 --memory 8192 --disk-size 64'
contains 'latest IPSW creation' 'vm-tart create --from-ipsw=latest macos26-wgex'
contains 'CPU RAM disk argv' 'vm-tart set macos26-wgex --cpu 4 --memory 8192 --disk-size 64'
run_ok 'local IPSW argv' bash "$base/create.sh" --dry-run --yes-download --ipsw "$work/local.ipsw"
contains 'local IPSW selected' "--from-ipsw=$work/local.ipsw"
run_refuse 'invalid VM cannot target other lab guests' 'VM must be' env WGEX_LAB_VM=macos26-agent bash "$base/provision.sh" --dry-run
run_refuse 'guest 25 rejected before provisioning' 'guest must run macOS 26.x or 27.x' env FAKE_GUEST_VERSION=25.6 bash "$base/provision.sh" --dry-run
absent 'guest version refusal precedes mutation' 'scp|mkdir|sudo.*shutdown'
run_ok 'Tahoe guest accepted before provisioning' env FAKE_GUEST_VERSION=26.6.2 bash "$base/provision.sh" --dry-run
run_ok '27 guest accepted with note' env FAKE_GUEST_VERSION=27.0.1 bash "$base/provision.sh" --dry-run
if rg -q 'macOS 27 guest accepted' "$work/output"; then ok '27 note emitted'; else bad '27 note missing'; fi
run_refuse 'no answering SSH probe' 'no guest address' env FAKE_SSH=0 bash "$base/provision.sh" --dry-run
run_ok 'delayed Tart address and SSH publication recover offline' env FAKE_IP_DELAY_FILE="$work/ip-attempts" FAKE_SSH_DELAY_FILE="$work/ssh-attempts" bash "$base/provision.sh" --dry-run
if [[ "$(cat "$work/ip-attempts")" -ge 4 && "$(cat "$work/ssh-attempts")" -ge 3 ]]; then ok 'both discovery and SSH are retried'; else bad 'discovery retry missing'; fi
run_ok 'DHCP fallback after ARP failure' env FAKE_ARP=0 bash "$base/provision.sh" --dry-run
contains 'ARP resolver first' 'vm-tart ip --resolver arp macos26-wgex'
contains 'DHCP resolver fallback' 'vm-tart ip --resolver dhcp macos26-wgex'
contains 'SSH bypasses config and agent' 'ssh -F /dev/null -o IdentityAgent=none -i'
contains 'SSH pins the lab host key file' '-o UserKnownHostsFile='
contains 'SSH key authentication only' '-o IdentitiesOnly=yes -o BatchMode=yes'
contains 'provisioning report fetched' 'provisioning-report.txt'
run_refuse 'missing marker blocks tests' 'marker check failed' env FAKE_MARKER=0 bash "$base/run-tests.sh" --dry-run smoke
absent 'no reset after guard refusal' 'vm-tart (delete|clone|run)'
run_refuse 'hypervisor absent blocks tests' 'marker check failed' env FAKE_HV=0 bash "$base/run-tests.sh" --dry-run smoke
run_refuse 'unsigned bundle refused' 'bundle must be signed' env FAKE_SIGNED=0 bash "$base/install-app.sh" --dry-run "$work/WGEX.app"
absent 'unsigned app never copied' 'scp'
run_refuse 'mismatched Lab receipt refused' 'receipt does not match' env FAKE_RECEIPT=0 bash "$base/install-app.sh" --dry-run "$work/WGEX.app"
absent 'receipt refusal precedes SSH' 'ssh|scp'
run_ok 'signed Lab bundle install' bash "$base/install-app.sh" --dry-run "$work/WGEX.app"
contains 'bundle archive copied over scp' 'scp -F /dev/null'
contains 'guest ditto preserves signed bundle' 'ditto'
run_ok 'clean snapshot' bash "$base/snapshot.sh" --dry-run clean
lifecycle_sequence 'snapshot clones then restarts in order' $'vm-tart clone macos26-wgex macos26-wgex-clean\nvm-tart run --vnc-experimental --no-graphics macos26-wgex'
contains 'snapshot uses local clone' 'vm-tart clone macos26-wgex macos26-wgex-clean'
contains 'snapshot restarts working guest headless with the VNC console' 'vm-tart run --vnc-experimental --no-graphics macos26-wgex'
run_ok 'ready snapshot dry run' bash "$base/snapshot.sh" --dry-run ready9
if rg -q 'ready snapshot only after onboarding has completed \(7 x Continue, then Open WGEX\)' "$work/output"; then ok 'ready snapshot names the onboarding prerequisite'; else bad 'ready snapshot names the onboarding prerequisite'; fi
run_ok 'restore approved' bash "$base/snapshot.sh" --dry-run restore approved
lifecycle_sequence 'restore delete clone restart in order' $'vm-tart delete macos26-wgex\nvm-tart clone macos26-wgex-approved macos26-wgex\nvm-tart run --vnc-experimental --no-graphics macos26-wgex'
contains 'restore deletes working guest only' 'vm-tart delete macos26-wgex'
contains 'restore clones approved locally' 'vm-tart clone macos26-wgex-approved macos26-wgex'
# Headless with Tart's VNC console by default (DEC-112): never a host window, never the host's Screen Sharing app.
output_has 'restore without a VNC file starts headless, VNC output discarded' 'dry-run: env CI=1 \S*vm-tart run --vnc-experimental --no-graphics macos26-wgex .>/dev/null$'
absent 'restore never opens a Tart window' '(^| )--graphics( |$)|^vm-tart run macos26-wgex$'
# Self-driven console (M03-T07 phase B, DEC-034): the VNC address and one-time password to a private file on request.
run_ok 'restore with a VNC file starts the VNC server' env WGEX_LAB_VNC_FILE="$work/vnc.txt" bash "$base/snapshot.sh" --dry-run restore approved
output_has 'VNC start is headless and prints instead of opening Screen Sharing' "dry-run: env CI=1 \\S*vm-tart run --vnc-experimental --no-graphics macos26-wgex .>$work/vnc.txt"
absent 'VNC start never opens a Tart window' '(^| )--graphics( |$)|^vm-tart run macos26-wgex$'
run_refuse 'relative VNC file refused' 'must be an absolute path' env WGEX_LAB_VNC_FILE=vnc.txt bash "$base/snapshot.sh" --dry-run restore approved
absent 'relative VNC file starts nothing' 'vm-tart run'
run_refuse 'missing reset source preserves working VM' 'snapshot missing or running' env FAKE_SNAPSHOT=0 bash "$base/snapshot.sh" --dry-run restore approved
absent 'no delete without reset source' 'vm-tart delete'
run_refuse 'running snapshot refused before delete' 'snapshot missing or running' env FAKE_RUNNING_SNAPSHOT=1 bash "$base/snapshot.sh" --dry-run restore approved
absent 'running snapshot preserves working VM' 'vm-tart delete'
run_refuse 'snapshot traversal refused' 'invalid snapshot name' bash "$base/snapshot.sh" --dry-run ../foreign
run_ok 'snapshot list' bash "$base/snapshot.sh" --dry-run list
run_ok 'smoke with automatic approved reset' bash "$base/run-tests.sh" --dry-run smoke
contains 'smoke reads pf only' 'pfctl\ -s\ info'
contains 'smoke resets approved snapshot' 'vm-tart clone macos26-wgex-approved macos26-wgex'
run_refuse 'suite error propagates after reset' 'simulated smoke failure' env FAKE_SMOKE=0 bash "$base/run-tests.sh" --dry-run smoke
contains 'failed suite still restores approved' 'vm-tart clone macos26-wgex-approved macos26-wgex'
run_ok 'keep suppresses reset' bash "$base/run-tests.sh" --dry-run smoke --keep
absent 'keep has no lifecycle mutations' 'vm-tart (delete|clone|run)'
# The suite name is optional, with and without --keep.
run_ok 'no suite name runs smoke' bash "$base/run-tests.sh" --dry-run
contains 'the default suite is smoke' 'pfctl\ -s\ info'
contains 'the default suite resets approved snapshot' 'vm-tart clone macos26-wgex-approved macos26-wgex'
run_ok 'a lone keep runs smoke' bash "$base/lab.sh" --dry-run test --keep
contains 'a lone keep still selects smoke' 'pfctl\ -s\ info'
absent 'a lone keep has no lifecycle mutations' 'vm-tart (delete|clone|run)'
run_ok 'keep needs no reset source' env FAKE_SNAPSHOT=0 bash "$base/run-tests.sh" --dry-run smoke --keep
contains 'smoke without a reset source still runs under keep' 'pfctl\ -s\ info'
for state in FAKE_SNAPSHOT=0 FAKE_RUNNING_SNAPSHOT=1; do
  run_refuse "smoke refuses its reset source under $state" 'approved snapshot missing or running' env "$state" bash "$base/run-tests.sh" --dry-run smoke
  absent "smoke does not start under $state" 'pfctl|vm-tart (delete|clone|run)'
done
run_refuse 'unknown suites refused' 'unknown suite' bash "$base/run-tests.sh" --dry-run invented
run_refuse 'an unknown suite with keep is refused' 'unknown suite' bash "$base/run-tests.sh" --dry-run invented --keep
run_refuse 'a repeated keep is refused' 'usage: run-tests.sh' bash "$base/run-tests.sh" --dry-run --keep --keep
run_refuse 'a repeated keep after the suite is refused' 'usage: run-tests.sh' bash "$base/run-tests.sh" --dry-run smoke --keep --keep
run_refuse 'a suite after keep is refused' 'usage: run-tests.sh' bash "$base/run-tests.sh" --dry-run --keep smoke
run_refuse 'a second suite is refused' 'usage: run-tests.sh' bash "$base/run-tests.sh" --dry-run smoke smoke
absent 'a refused command line never reaches the guest' 'vm-tart|ssh|scp'
run_refuse 'reset needs explicit consent' 'explicit reset-btm' bash "$base/lab.sh" --dry-run reset-btm
run_ok 'explicit remote reset wrapper' bash "$base/lab.sh" --dry-run reset-btm --yes-reset
contains 'reset is invoked over SSH' 'reset-btm.sh'
# Exercise the fallback path even when the caller set the higher-priority build root.
run_refuse 'pcaps cannot land in repository' 'outside.*repository' env -u WGEX_BUILD_ROOT CLEAN_DEV_BUILDS="$base" bash "$base/fetch-pcaps.sh" --dry-run
# Safe output for this test is a simulated external path; no directory is made.
run_ok 'pcap fetch is guest scp only' env -u WGEX_BUILD_ROOT CLEAN_DEV_BUILDS=/tmp bash "$base/fetch-pcaps.sh" --dry-run
contains 'pcap fetch uses scp' 'scp -F /dev/null'
contains 'capture stops inside guest before fetch' 'capture/stop-capture.sh'
run_refuse 'an ended capture fails the fetch' 'already ended before it was stopped: en0' env -u WGEX_BUILD_ROOT CLEAN_DEV_BUILDS=/tmp FAKE_CAPTURE_ENDED=1 bash "$base/fetch-pcaps.sh" --dry-run
contains 'what an ended capture holds is fetched all the same' 'scp -F /dev/null'
run_ok 'pcap override uses checkout-scoped manual captures' env WGEX_BUILD_ROOT="$work/builds" bash "$base/fetch-pcaps.sh" --dry-run
tree="$(basename "$(python3 -I -B "$base/../../../Config/Scripts/build_root.py")")"
contains 'manual captures use the canonical build root' "$work/builds/$tree/lab-captures/manual"
# M03-T11: the macOS 27 guest is the same scripts with parameters; the macOS 26 defaults above are unchanged.
g27=(env WGEX_LAB_VM=macos27-wgex WGEX_LAB_USER=admin FAKE_GUEST_VERSION=27.2)
run_ok 'macOS 27 guest provisioning dry run' "${g27[@]}" bash "$base/provision.sh" --dry-run
contains 'macOS 27 VM resolves its own address' 'vm-tart ip --resolver arp macos27-wgex'
contains 'macOS 27 SSH uses the guest user' 'admin@192.0.2.1'
contains 'provisioning checks the parameter user' '=\ admin\;\ sudo\ -n\ true'
contains 'guest provisioning is told the user' "\\'/Users/admin/lab/provision-stage\\'\\ \\'admin\\'"
output_lacks 'a macos27 VM running 27 needs no macOS 26 note' 'macOS 26 acceptance remains required'
run_ok 'default provisioning is for the clean guest: admin and the lab-only key' bash "$base/provision.sh" --dry-run
contains 'default SSH user is the clean guest admin' 'admin@192.0.2.1'
contains 'default SSH key is the lab-only key, not the owner key' 'lab-ssh/id_ed25519'
absent 'the default never offers the personal ~/.ssh key' '/\.ssh/id_ed25519'
run_ok 'the legacy switch keeps the older guests labuser and Mac key' env WGEX_LAB_GUEST=legacy bash "$base/provision.sh" --dry-run
contains 'legacy SSH user unchanged' 'labuser@192.0.2.1'
contains 'legacy SSH key unchanged' "$HOME/.ssh/id_ed25519"
contains 'legacy provisioning user check unchanged' '=\ labuser\;\ sudo\ -n\ true'
run_refuse 'an unknown guest switch is refused' 'WGEX_LAB_GUEST must be clean or legacy' env WGEX_LAB_GUEST=old bash "$base/provision.sh" --dry-run
run_refuse 'macos27 VM refuses a macOS 26 guest' 'macos27-wgex must run macOS 27.x' env WGEX_LAB_VM=macos27-wgex WGEX_LAB_USER=admin FAKE_GUEST_VERSION=26.6.2 bash "$base/provision.sh" --dry-run
absent 'OS family refusal precedes mutation' 'scp|mkdir|sudo.*shutdown'
run_refuse 'guest user with shell syntax refused' 'guest user must be a short account name' env WGEX_LAB_USER="admin';x" bash "$base/provision.sh" --dry-run
absent 'refused guest user never reaches the guest' 'vm-tart|ssh|scp'
run_refuse 'empty-looking guest user refused' 'guest user must be a short account name' env WGEX_LAB_USER=Admin bash "$base/provision.sh" --dry-run
run_refuse 'other VM families still refused' 'VM must be' env WGEX_LAB_VM=macos27-agent bash "$base/provision.sh" --dry-run
run_ok 'macOS 27 restore from macos27-base' "${g27[@]}" WGEX_LAB_SNAPSHOT_PREFIX=macos27- bash "$base/snapshot.sh" --dry-run restore base
lifecycle_sequence 'macOS 27 restore deletes, clones macos27-base, restarts' $'vm-tart delete macos27-wgex\nvm-tart clone macos27-base macos27-wgex\nvm-tart run --vnc-experimental --no-graphics macos27-wgex'
run_ok 'macOS 27 snapshot names macos27-base' "${g27[@]}" WGEX_LAB_SNAPSHOT_PREFIX=macos27- bash "$base/snapshot.sh" --dry-run base
lifecycle_sequence 'macOS 27 snapshot clones then restarts' $'vm-tart clone macos27-wgex macos27-base\nvm-tart run --vnc-experimental --no-graphics macos27-wgex'
run_ok 'default snapshot prefix is the VM name' "${g27[@]}" bash "$base/snapshot.sh" --dry-run clean
contains 'macos27-wgex default prefix' 'vm-tart clone macos27-wgex macos27-wgex-clean'
run_refuse 'restore never names the working VM' 'snapshot name is the working VM' "${g27[@]}" WGEX_LAB_SNAPSHOT_PREFIX=macos27- bash "$base/snapshot.sh" --dry-run restore wgex
absent 'working-VM restore deletes nothing' 'vm-tart (delete|clone|run)'
run_refuse 'snapshot never names the working VM' 'snapshot name is the working VM' "${g27[@]}" WGEX_LAB_SNAPSHOT_PREFIX=macos27- bash "$base/snapshot.sh" --dry-run wgex
absent 'working-VM snapshot clones nothing' 'vm-tart (delete|clone|run)'
run_refuse 'snapshot prefix of another family refused' 'snapshot prefix must start macos27-' "${g27[@]}" WGEX_LAB_SNAPSHOT_PREFIX=macos26-wgex- bash "$base/snapshot.sh" --dry-run restore approved
absent 'foreign prefix deletes nothing' 'vm-tart (delete|clone|run)'
run_refuse 'snapshot prefix must end with a dash' 'snapshot prefix must start macos27-' "${g27[@]}" WGEX_LAB_SNAPSHOT_PREFIX=macos27-base bash "$base/snapshot.sh" --dry-run restore x
# Smoke checks the very snapshot its reset restores, also when the prefix is not the VM name.
smoke27=("${g27[@]}" WGEX_LAB_SNAPSHOT_PREFIX=macos27-)
run_ok 'macOS 27 smoke ignores a missing macos27-wgex-approved' "${smoke27[@]}" FAKE_MISSING_CLONE=macos27-wgex-approved bash "$base/run-tests.sh" --dry-run smoke
contains 'macOS 27 smoke ran' 'pfctl\ -s\ info'
lifecycle_sequence 'macOS 27 smoke restores macos27-approved' $'vm-tart delete macos27-wgex\nvm-tart clone macos27-approved macos27-wgex\nvm-tart run --vnc-experimental --no-graphics macos27-wgex'
absent 'macOS 27 smoke never reads macos27-wgex-approved' 'macos27-wgex-approved'
for state in FAKE_MISSING_CLONE FAKE_RUNNING_CLONE; do
  run_refuse "macOS 27 smoke refuses macos27-approved under $state" 'approved snapshot missing or running' "${smoke27[@]}" "$state=macos27-approved" bash "$base/run-tests.sh" --dry-run smoke
  absent "macOS 27 smoke does not start under $state" 'pfctl|vm-tart (delete|clone|run)'
done
run_ok 'macOS 27 snapshot list' "${g27[@]}" WGEX_LAB_SNAPSHOT_PREFIX=macos27- bash "$base/snapshot.sh" --dry-run list
output_has 'macOS 27 list shows macos27-base' 'macos27-base'
output_lacks 'macOS 27 list hides the working VM' 'macos27-wgex stopped'
run_ok 'default snapshot list' bash "$base/snapshot.sh" --dry-run list
output_lacks 'default list shows no macOS 27 clones' 'macos27'
# lab trust replaces only the trusted guest family's line and keeps the other guest's (M03-T11 phase B).
k26=AAAAC3NzaC1lZDI1NTE5AAAAIMacOS26LabGuestHostKeyForTrustTest000000000
k27=AAAAC3NzaC1lZDI1NTE5AAAAIMacOS27LabGuestHostKeyForTrustTest000000000
k27b=AAAAC3NzaC1lZDI1NTE5AAAAIMacOS27LabGuestRekeyedHostKeyForTrustTest00
kh="$work/known_hosts"
trust_lines() { if [[ "$(<"$kh")" == "$2" ]]; then ok "$1"; else
  bad "$1"
  cat "$kh"
fi; }
printf '192.0.2.* ssh-ed25519 %s\n192.0.2.* ssh-ed25519 %s\n' "$k26" "$k27" >"$kh"
run_ok 'trust macOS 27 over the untagged pair' "${g27[@]}" WGEX_LAB_KNOWN_HOSTS="$kh" FAKE_HOSTKEY="$k27" bash "$base/lab.sh" --dry-run trust
trust_lines 'trust keeps the macOS 26 line and tags the macOS 27 line' "192.0.2.* ssh-ed25519 $k26"$'\n'"192.0.2.* ssh-ed25519 $k27 wgex-lab-guest=macos27"
output_has 'trust reports the kept line' 'for macos27 .* \(kept 1 other line'
run_ok 'trust macOS 26 tags its own line' env WGEX_LAB_KNOWN_HOSTS="$kh" FAKE_HOSTKEY="$k26" bash "$base/lab.sh" --dry-run trust
trust_lines 'trust macOS 26 keeps the macOS 27 line' "192.0.2.* ssh-ed25519 $k27 wgex-lab-guest=macos27"$'\n'"192.0.2.* ssh-ed25519 $k26 wgex-lab-guest=macos26"
run_ok 'trust a re-keyed macOS 27 guest' "${g27[@]}" WGEX_LAB_KNOWN_HOSTS="$kh" FAKE_HOSTKEY="$k27b" bash "$base/lab.sh" --dry-run trust
trust_lines 'a re-key replaces only the tagged macOS 27 line' "192.0.2.* ssh-ed25519 $k26 wgex-lab-guest=macos26"$'\n'"192.0.2.* ssh-ed25519 $k27b wgex-lab-guest=macos27"
run_ok 'trust is idempotent' "${g27[@]}" WGEX_LAB_KNOWN_HOSTS="$kh" FAKE_HOSTKEY="$k27b" bash "$base/lab.sh" --dry-run trust
trust_lines 'repeat trust leaves one line per guest' "192.0.2.* ssh-ed25519 $k26 wgex-lab-guest=macos26"$'\n'"192.0.2.* ssh-ed25519 $k27b wgex-lab-guest=macos27"
if [[ "$(stat -f %Lp "$kh")" == 644 ]]; then ok 'trusted file stays 0644'; else bad 'trusted file mode changed'; fi
cp "$kh" "$work/known_hosts.before"
run_refuse 'no host key leaves the file untouched' 'no ed25519 host key' "${g27[@]}" WGEX_LAB_KNOWN_HOSTS="$kh" FAKE_KEYSCAN=0 bash "$base/lab.sh" --dry-run trust
if cmp -s "$kh" "$work/known_hosts.before"; then ok 'refused trust keeps both lines'; else bad 'refused trust changed the file'; fi
rm -f "$kh"
run_ok 'trust creates a missing file' "${g27[@]}" WGEX_LAB_KNOWN_HOSTS="$kh" FAKE_HOSTKEY="$k27" bash "$base/lab.sh" --dry-run trust
trust_lines 'a new file holds the one tagged line' "192.0.2.* ssh-ed25519 $k27 wgex-lab-guest=macos27"
# Without fixture tools a dry run only plans. The recording stubs stay on PATH, so a lookup would show in the log.
mkdir "$work/trust-plan"
kh="$work/trust-plan/known_hosts"
trust_plan=(env -u WGEX_LAB_TEST_BIN WGEX_LAB_VM_ROOT="$work/bin" WGEX_LAB_KNOWN_HOSTS="$kh" bash "$base/lab.sh" --dry-run trust)
run_ok 'ordinary dry-run trust succeeds without a known-hosts file' "${trust_plan[@]}"
output_has 'ordinary dry-run trust prints the lookup it would make' '^dry-run: ssh-keyscan -t ed25519 '
output_has 'ordinary dry-run trust says the pin is only planned' '^ssh-host-key-pinned: plan '
absent 'ordinary dry-run trust looks nothing up' '^(vm-tart|ssh|ssh-keyscan)( |$)'
if [[ -z "$(ls -A "$work/trust-plan")" ]]; then ok 'ordinary dry-run trust writes no file'; else bad 'ordinary dry-run trust wrote a file'; fi
printf '192.0.2.* ssh-ed25519 %s wgex-lab-guest=macos26\n' "$k26" >"$kh"
run_ok 'ordinary dry-run trust succeeds over a pinned key' "${trust_plan[@]}"
absent 'ordinary dry-run trust over a pinned key looks nothing up' '^(vm-tart|ssh|ssh-keyscan)( |$)'
trust_lines 'ordinary dry-run trust leaves the pinned key alone' "192.0.2.* ssh-ed25519 $k26 wgex-lab-guest=macos26"
if [[ "$(ls -A "$work/trust-plan")" == known_hosts ]]; then ok 'ordinary dry-run trust leaves no temporary file'; else bad 'ordinary dry-run trust left another file'; fi
# Guest scripts read the lab user from the marker (guard.sh guest_lab_user); {} keeps labuser.
mkdir -p "$work/marker-bin"
# The marker's bytes: none with FAKE_MARKER_EMPTY=1, else FAKE_MARKER_CONTENT, else {"user":FAKE_MARKER_USER}, else {}
# (the macOS 26 marker).
cat >"$work/marker-content" <<'CONTENT'
if [[ "${FAKE_MARKER_EMPTY:-0}" == 1 ]]; then :
elif [[ -n "${FAKE_MARKER_CONTENT:-}" ]]; then printf '%s\n' "$FAKE_MARKER_CONTENT"
elif [[ -n "${FAKE_MARKER_USER:-}" ]]; then printf '{"user":"%s"}\n' "$FAKE_MARKER_USER"
else printf '{}\n'; fi
CONTENT
# cat reads the marker as the caller: refused when the mode (FAKE_MARKER_STAT) gives others no read or
# FAKE_MARKER_UNREADABLE=1; every other path is the real cat.
cat >"$work/marker-bin/cat" <<CAT
#!/usr/bin/env bash
[[ "\$*" == '-- /var/db/wgex-lab-host' ]] || exec /bin/cat "\$@"
mode="\${FAKE_MARKER_STAT:-Regular File:0:644}"
mode="\${mode##*:}"
if [[ "\${FAKE_MARKER_UNREADABLE:-0}" == 1 ]] || ! ((8#\$mode & 8#004)); then echo 'cat: Permission denied' >&2; exit 1; fi
bash '$work/marker-content'
CAT
# The real plutil parses the marker; FAKE_PLUTIL_FAIL=type|extract injects a failure into that step.
cat >"$work/marker-bin/plutil" <<'PLUTIL'
#!/usr/bin/env bash
if [[ "${FAKE_PLUTIL_FAIL:-}" == type && "$1" == -type ]]; then echo '<stdin>: simulated type failure' >&2; exit 1; fi
if [[ "${FAKE_PLUTIL_FAIL:-}" == extract && "$1" == -extract ]]; then echo '<stdin>: simulated extract failure' >&2; exit 1; fi
exec /usr/bin/plutil "$@"
PLUTIL
cat >"$work/marker-bin/id" <<'ID'
#!/usr/bin/env bash
[[ "$1" == -u && "$2" != "${FAKE_NO_ACCOUNT:-}" ]] && printf '501\n'
ID
# lstat of the marker: type, owner and mode (FAKE_MARKER_STAT overrides the valid root-owned 0644 regular file). The
# console owner is FAKE_CONSOLE_OWNER (default admin).
cat >"$work/marker-bin/stat" <<'STAT'
#!/usr/bin/env bash
if [[ "$*" == '-f %Su /dev/console' ]]; then printf '%s\n' "${FAKE_CONSOLE_OWNER:-admin}"; exit; fi
[[ "$*" == '-f %HT:%u:%Lp /var/db/wgex-lab-host' && "${FAKE_MARKER_STAT-x}" != '' ]] || exit 1
printf '%s\n' "${FAKE_MARKER_STAT:-Regular File:0:644}"
STAT
# The guest VM check: FAKE_HV is the hypervisor sysctl (default 1), FAKE_GUEST_VERSION the guest OS (default 27.0.1).
cat >"$work/marker-bin/sysctl" <<'SYSCTL'
#!/usr/bin/env bash
printf '%s\n' "${FAKE_HV:-1}"
SYSCTL
cat >"$work/marker-bin/sw_vers" <<'SWVERS'
#!/usr/bin/env bash
printf '%s\n' "${FAKE_GUEST_VERSION:-27.0.1}"
SWVERS
cat >"$work/marker-bin/csrutil" <<'CSRUTIL'
#!/usr/bin/env bash
printf 'System Integrity Protection status: disabled.\n'
CSRUTIL
# sudo logs and never runs its payload; the one exception is the privileged marker read, logged as marker-read so
# '^sudo' still means a mutation, which serves the marker unless FAKE_SUDO_READ_FAIL=1.
cat >"$work/marker-bin/sudo" <<SUDO
#!/usr/bin/env bash
if [[ "\$*" == '-n cat -- /var/db/wgex-lab-host' ]]; then
  printf 'marker-read sudo %s\\n' "\$*" >>"\$FAKE_LOG"
  [[ "\${FAKE_SUDO_READ_FAIL:-0}" == 0 ]] || exit 1
  bash '$work/marker-content'
  exit
fi
printf 'sudo' >>"\$FAKE_LOG"
printf ' %s' "\$@" >>"\$FAKE_LOG"
printf '\\n' >>"\$FAKE_LOG"
SUDO
chmod +x "$work/marker-bin/plutil" "$work/marker-bin/cat" "$work/marker-bin/id" "$work/marker-bin/sudo" "$work/marker-bin/stat" "$work/marker-bin/sysctl" "$work/marker-bin/sw_vers" "$work/marker-bin/csrutil"
# shellcheck disable=SC2016 # script argument expanded by child bash
run_ok 'marker user names the lab user' env PATH="$work/marker-bin:$PATH" FAKE_MARKER_USER=admin bash "$base/tests/guard-call.sh" 'test "$(guest_lab_user)" = admin'
# shellcheck disable=SC2016 # script argument expanded by child bash
run_ok 'a marker without a user keeps labuser' env PATH="$work/marker-bin:$PATH" bash "$base/tests/guard-call.sh" 'test "$(guest_lab_user)" = labuser'
# shellcheck disable=SC2016 # script argument expanded by child bash
run_refuse 'a marker user that is no account name is refused' 'marker user is not an account name' env PATH="$work/marker-bin:$PATH" FAKE_MARKER_USER='a b' bash "$base/tests/guard-call.sh" 'guest_lab_user'
run_ok 'console helper follows the marker user' env PATH="$work/marker-bin:$PATH" FAKE_MARKER_USER=admin bash "$base/guest/asu.sh" true
contains 'console helper runs as the marker user' 'sudo -n launchctl asuser 501 sudo -n -u admin true'
run_ok 'console helper default stays labuser' env PATH="$work/marker-bin:$PATH" bash "$base/guest/asu.sh" true
contains 'console helper default user' 'sudo -n launchctl asuser 501 sudo -n -u labuser true'
run_ok 'explicit console user wins over the marker' env PATH="$work/marker-bin:$PATH" FAKE_MARKER_USER=admin WGEX_LAB_CONSOLE_USER=other bash "$base/guest/asu.sh" true
contains 'explicit console user' 'sudo -n -u other true'
# The marker is trusted only as a root-owned regular file, mode 0644 or stricter, naming an existing account (review A2).
mb=(env PATH="$work/marker-bin:$PATH")
run_ok 'a 0600 root marker is accepted' "${mb[@]}" FAKE_MARKER_USER=admin FAKE_MARKER_STAT='Regular File:0:600' bash "$base/guest/asu.sh" true
contains 'a 0600 marker is read with sudo' 'marker-read sudo -n cat -- /var/db/wgex-lab-host'
contains 'stricter marker keeps the marker user' 'sudo -n launchctl asuser 501 sudo -n -u admin true'
run_ok 'a readable marker needs no sudo read' "${mb[@]}" FAKE_MARKER_USER=admin bash "$base/guest/asu.sh" true
absent 'a readable marker is read as the caller' '^marker-read'
run_ok 'a dictionary without a user keeps labuser' "${mb[@]}" FAKE_MARKER_CONTENT='{"other":"x"}' bash "$base/guest/asu.sh" true
contains 'a marker without a user key runs as labuser' 'sudo -n -u labuser true'
# Review A3: a marker read, parse or extraction error refuses; it never falls back to labuser. Settings are ;-separated.
for case in 'marker unreadable even with sudo|FAKE_MARKER_STAT=Regular File:0:600;FAKE_SUDO_READ_FAIL=1|lab marker unreadable' \
  'readable-mode marker that cannot be read|FAKE_MARKER_UNREADABLE=1;FAKE_SUDO_READ_FAIL=1|lab marker unreadable' \
  'marker that does not parse|FAKE_MARKER_CONTENT={"user":|lab marker does not parse' \
  'marker that is no plist|FAKE_MARKER_CONTENT=garbage|lab marker does not parse' \
  'zero-byte marker|FAKE_MARKER_EMPTY=1|lab marker is empty' \
  'whitespace-only marker|FAKE_MARKER_CONTENT=   |lab marker is empty' \
  'tab-only marker|FAKE_MARKER_CONTENT='$'\t \t''|lab marker is empty' \
  'marker that is no dictionary|FAKE_MARKER_CONTENT=["admin"]|lab marker is not a dictionary' \
  'marker user that is no string|FAKE_MARKER_CONTENT={"user":["admin"]}|lab marker user is not a string' \
  'marker user type failure|FAKE_PLUTIL_FAIL=type|lab marker user cannot be read' \
  'marker user extraction failure|FAKE_PLUTIL_FAIL=extract|lab marker user cannot be extracted'; do
  IFS='|' read -r label settings reason <<<"$case"
  IFS=';' read -r -a vars <<<"$settings"
  run_refuse "console helper refuses a $label" "$reason" "${mb[@]}" FAKE_MARKER_USER=admin "${vars[@]}" bash "$base/guest/asu.sh" true
  absent "console helper runs nothing on a $label" '^sudo'
  run_refuse "TCC seeding refuses a $label" "$reason" "${mb[@]}" FAKE_MARKER_USER=admin "${vars[@]}" bash "$base/guest/seed-tcc.sh" /bin/sh
  absent "TCC seeding mutates nothing on a $label" '^sudo'
  # shellcheck disable=SC2016 # script argument expanded by child bash
  run_refuse "guest_lab_user refuses a $label" "$reason" "${mb[@]}" FAKE_MARKER_USER=admin "${vars[@]}" bash "$base/tests/guard-call.sh" 'guest_lab_user'
done
for case in 'symlink|Symbolic Link:0:644|not a regular file' 'wrong owner|Regular File:501:644|not owned by root' \
  'group-writable mode|Regular File:0:664|0644 or stricter' 'other-writable mode|Regular File:0:646|0644 or stricter' \
  'executable mode|Regular File:0:755|0644 or stricter' 'missing marker||lab marker missing'; do
  IFS='|' read -r label marker_stat reason <<<"$case"
  run_refuse "console helper refuses a $label" "$reason" "${mb[@]}" FAKE_MARKER_USER=admin FAKE_MARKER_STAT="$marker_stat" bash "$base/guest/asu.sh" true
  absent "console helper runs nothing on a $label" '^sudo'
  run_refuse "TCC seeding refuses a $label" "$reason" "${mb[@]}" FAKE_MARKER_USER=admin FAKE_MARKER_STAT="$marker_stat" bash "$base/guest/seed-tcc.sh" /bin/sh
  absent "TCC seeding mutates nothing on a $label" '^sudo'
done
for case in 'bad name|a b|not an account name' 'upper-case name|Admin|not an account name' \
  'path name|../root|not an account name' 'unknown account|ghost|has no account'; do
  IFS='|' read -r label marker_user reason <<<"$case"
  run_refuse "console helper refuses a $label" "$reason" "${mb[@]}" FAKE_MARKER_USER="$marker_user" FAKE_NO_ACCOUNT=ghost bash "$base/guest/asu.sh" true
  absent "console helper runs nothing for a $label" '^sudo'
  run_refuse "TCC seeding refuses a $label" "$reason" "${mb[@]}" FAKE_MARKER_USER="$marker_user" FAKE_NO_ACCOUNT=ghost bash "$base/guest/seed-tcc.sh" /bin/sh
  absent "TCC seeding mutates nothing for a $label" '^sudo'
done
run_refuse 'an explicit console user is validated too' 'not an account name' "${mb[@]}" WGEX_LAB_CONSOLE_USER='x;y' bash "$base/guest/asu.sh" true
run_ok 'TCC seeding with the default marker' "${mb[@]}" bash "$base/guest/seed-tcc.sh" /bin/sh
contains 'TCC seeding restarts the labuser tccd' 'sudo -n launchctl kickstart -k gui/501/com.apple.tccd'
run_ok 'TCC seeding with the configured marker user' "${mb[@]}" FAKE_MARKER_USER=admin FAKE_NO_ACCOUNT=labuser bash "$base/guest/seed-tcc.sh" /bin/sh
contains 'TCC seeding restarts the admin tccd' 'sudo -n launchctl kickstart -k gui/501/com.apple.tccd'
# Review A4: the console helper runs the guest VM check before launchctl or any other command.
for case in 'host without the hypervisor|FAKE_HV=0' 'macOS 25 guest|FAKE_GUEST_VERSION=25.6'; do
  IFS='|' read -r label setting <<<"$case"
  run_refuse "console helper refuses a $label" 'macOS 26 or 27 VM required' "${mb[@]}" FAKE_MARKER_USER=admin "$setting" bash "$base/guest/asu.sh" true
  absent "console helper runs nothing on a $label" '^sudo|launchctl'
done
# Review A4 audit: every guest and capture script that can change state runs the guest VM check first, and the marker
# check before it uses the lab user. The capture scripts run beside guard.sh, as provisioning copies them.
stage="$work/guest-stage"
mkdir -p "$stage"
cp "$base"/guest/*.sh "$base"/guest/*.pl "$base"/capture/*.sh "$stage/"
for case in 'asu.sh|true' 'seed-tcc.sh|/bin/sh' 'gap-actions.sh|none' 'verdict-actions.sh|none' 'wrapping-key.sh|' \
  "pfctl-capture.sh|$work/pfctl-out" 'smoke-launch.sh|1' 'provision.sh|' 'start-capture.sh|en0 audit' 'stop-capture.sh|'; do
  IFS='|' read -r script args <<<"$case"
  read -r -a argv <<<"$args"
  for setting in FAKE_HV=0 FAKE_GUEST_VERSION=25.6; do
    run_refuse "$script refuses a failed guest VM check ($setting)" 'macOS 26 or 27 VM required' "${mb[@]}" "$setting" bash "$stage/$script" ${argv[@]+"${argv[@]}"}
    absent "$script changes nothing on a failed guest VM check ($setting)" '^sudo'
  done
done
# guest_lab_user repeats the VM check, so the order is also pinned: guest_guard runs before the first sudo, launchctl,
# signal or lab-user read in each guarded script.
for script in asu.sh seed-tcc.sh gap-actions.sh verdict-actions.sh wrapping-key.sh pfctl-capture.sh start-capture.sh stop-capture.sh traffic.sh; do
  order="$(awk '/^guest_guard$/ && !g { g = NR } /sudo -n|launchctl|guest_lab_user( --console)?\)|kill |rm -/ && !/^ *#/ && !a { a = NR } END { print (g && g < a) ? "ok" : "bad" }' "$stage/$script")"
  if [[ "$order" == ok ]]; then ok "$script runs guest_guard before acting"; else bad "$script runs guest_guard before acting"; fi
done
if [[ -e "$work/pfctl-out" ]]; then bad 'pfctl capture made no output directory before its guard'; else ok 'pfctl capture made no output directory before its guard'; fi
# The rule capture reports a failed cleanup. The fake sudo answers for pfctl and runs nothing; FAKE_PF_FAIL holds ;-separated
# status:pattern pairs, and a pfctl call whose arguments match a pattern fails with that status. "held " precedes the arguments
# once the reference was acquired.
mkdir -p "$work/pf-bin" "$work/pf-rules"
printf 'block drop all\n' >"$work/pf-rules/one.pf"
cat >"$work/pf-bin/sudo" <<'SUDO'
#!/usr/bin/env bash
call="$*"
if grep -q 'pfctl -E$' "$FAKE_LOG"; then call="held $call"; fi
printf 'sudo %s\n' "$*" >>"$FAKE_LOG"
IFS=';' read -r -a failures <<<"${FAKE_PF_FAIL:-}"
for failure in ${failures[@]+"${failures[@]}"}; do
  # shellcheck disable=SC2053 # the right side is a pattern on purpose
  if [[ "$call" == ${failure#*:} ]]; then exit "${failure%%:*}"; fi
done
case "$*" in
  '-n pfctl -E') printf 'Token : 7\n' ;;
  '-n pfctl -s info') printf 'Status: Disabled\n' ;;
esac
SUDO
chmod +x "$work/pf-bin/sudo"
capture_run=0
# pf_capture TITLE STATUS FAILURES [RULES]: one capture into a new folder that must end with exactly this status.
pf_capture() {
  local title="$1" want="$2" failures="$3" got=0
  shift 3
  capture_run=$((capture_run + 1))
  : >"$FAKE_LOG"
  env PATH="$work/pf-bin:$work/marker-bin:$PATH" FAKE_PF_FAIL="$failures" bash "$stage/pfctl-capture.sh" "$work/pf-capture-$capture_run" "$@" >"$work/output" 2>&1 || got=$?
  if [[ "$got" == "$want" ]]; then ok "$title"; else
    bad "$title (status $got, expected $want)"
    cat "$work/output"
  fi
}
empties='sudo -n pfctl -o none -a com.apple/wgex -f /dev/null'
releases='sudo -n pfctl -X 7'
pf_capture 'rule capture without rule sets succeeds' 0 ''
absent 'rule capture without rule sets leaves the anchor alone' '-a com.apple/wgex -f'
pf_capture 'rule capture and its cleanup succeed' 0 '' "$work/pf-rules"
contains 'rule capture empties the anchor' "$empties"
contains 'rule capture releases its reference' "$releases"
output_lacks 'a clean rule capture reports no cleanup failure' 'could not be'
pf_capture 'rule capture fails when the anchor cannot be emptied' 1 '4:*-f /dev/null' "$work/pf-rules"
output_has 'rule capture says the anchor could not be emptied' 'the WGEX anchor could not be emptied'
pf_capture 'a refused rule set stays a failure after a good cleanup' 1 '3:*/one.pf' "$work/pf-rules"
contains 'a refused rule set still empties the anchor' "$empties"
pf_capture 'a failed cleanup keeps the status of an earlier capture failure' 3 '3:*wgex -vsr;4:*-f /dev/null' "$work/pf-rules"
output_has 'an earlier capture failure does not hide the failed cleanup' 'the WGEX anchor could not be emptied'
pf_capture 'a capture failure with the reference held keeps its status' 5 '5:held *-s References' "$work/pf-rules"
contains 'a capture failure with the reference held still releases it' "$releases"
pf_capture 'a failed release keeps the status of an earlier capture failure' 5 '5:held *-s References;4:*pfctl -X 7' "$work/pf-rules"
output_has 'an earlier capture failure does not hide the failed release' 'the pf reference could not be released'
pf_capture 'a failed release is a failure' 4 '4:*pfctl -X 7' "$work/pf-rules"
output_has 'rule capture says the reference could not be released' 'the pf reference could not be released'
absent 'no rule set is loaded after a failed release' '-a com.apple/wgex -f'
for script in gap-actions.sh start-capture.sh stop-capture.sh; do
  case "$script" in gap-actions.sh) argv=(none) ;; start-capture.sh) argv=(en0 audit) ;; *) argv=() ;; esac
  run_refuse "$script refuses a whitespace-only marker before acting" 'lab marker is empty' "${mb[@]}" FAKE_MARKER_CONTENT='  ' bash "$stage/$script" ${argv[@]+"${argv[@]}"}
  absent "$script changes nothing on a whitespace-only marker" '^sudo'
done
for script in "$base/guest/gap-actions.sh" "$base/../corpus/guest-corpus.sh" "$base/capture/start-capture.sh" "$base/capture/stop-capture.sh"; do
  if rg -q 'guest_lab_user' "$script" && ! rg -q 'user=labuser' "$script"; then ok "${script##*/} takes the marker user"; else bad "${script##*/} takes the marker user"; fi
done
# Review A5: WGEX_LAB_CONSOLE_USER applies only where a caller opts in with --console (asu.sh, seed-tcc.sh). Every other
# caller keeps the marker's user with the override set: an override naming no account would refuse there.
# shellcheck disable=SC2016 # script argument expanded by child bash
run_ok 'guest_lab_user ignores the console override by default' "${mb[@]}" FAKE_MARKER_USER=admin WGEX_LAB_CONSOLE_USER=other bash "$base/tests/guard-call.sh" 'test "$(guest_lab_user)" = admin'
# shellcheck disable=SC2016 # script argument expanded by child bash
run_ok 'guest_lab_user --console takes the console override' "${mb[@]}" FAKE_MARKER_USER=admin WGEX_LAB_CONSOLE_USER=other bash "$base/tests/guard-call.sh" 'test "$(guest_lab_user --console)" = other'
# shellcheck disable=SC2016 # script argument expanded by child bash
run_ok 'guest_lab_user --console keeps the marker user without an override' "${mb[@]}" FAKE_MARKER_USER=admin bash "$base/tests/guard-call.sh" 'test "$(guest_lab_user --console)" = admin'
# shellcheck disable=SC2016 # script argument expanded by child bash
run_refuse 'guest_lab_user refuses an unknown option' 'usage: guest_lab_user' "${mb[@]}" FAKE_MARKER_USER=admin bash "$base/tests/guard-call.sh" 'guest_lab_user --other'
cp "$base/../corpus/guest-corpus.sh" "$stage/"
ov=(FAKE_MARKER_USER=admin WGEX_LAB_CONSOLE_USER=ghost FAKE_NO_ACCOUNT=ghost)
run_ok 'gap fixtures ignore the console override' "${mb[@]}" "${ov[@]}" bash "$stage/gap-actions.sh" console-user
output_has 'gap fixtures match the console against the marker user' '^lab$'
run_ok 'gap fixtures ignore a valid console override' "${mb[@]}" FAKE_MARKER_USER=admin WGEX_LAB_CONSOLE_USER=other bash "$stage/gap-actions.sh" console-user
output_has 'gap fixtures keep the marker user over a valid override' '^lab$'
run_ok 'identity corpus ignores the console override' "${mb[@]}" "${ov[@]}" bash "$stage/guest-corpus.sh" cleanup
contains 'identity corpus acts for the marker user' 'sudo -n launchctl bootout gui/501/lab.wgex.corpus-impostor'
for case in 'start-capture.sh|en0 audit' 'stop-capture.sh|'; do
  IFS='|' read -r script args <<<"$case"
  read -r -a argv <<<"$args"
  run_ok "$script ignores the console override" "${mb[@]}" "${ov[@]}" bash "$stage/$script" ${argv[@]+"${argv[@]}"}
  contains "$script re-executes as root with the marker user" "sudo -n bash $stage/$script"
done
for script in gap-actions.sh guest-corpus.sh start-capture.sh stop-capture.sh; do
  if rg -q 'guest_lab_user --console' "$stage/$script"; then bad "$script never opts in to the console override"; else ok "$script never opts in to the console override"; fi
done
for script in asu.sh seed-tcc.sh; do
  if rg -q 'guest_lab_user --console\)' "$stage/$script"; then ok "$script opts in to the console override"; else bad "$script opts in to the console override"; fi
done
run_ok 'dispatcher restores approved on up' bash "$base/lab.sh" --dry-run up
contains 'up restores approved' 'vm-tart clone macos26-wgex-approved macos26-wgex'
run_ok 'dispatcher snapshot forwards name' bash "$base/lab.sh" --dry-run snapshot clean
contains 'dispatcher clone name' 'vm-tart clone macos26-wgex macos26-wgex-clean'
# shellcheck disable=SC2016 # script argument expanded by child bash
run_refuse 'guest guard refuses absent hypervisor' 'macOS 26 or 27 VM required' bash -c 'source "$1"; guest_guard' _ "$base/guest/guard.sh"
run_refuse 'BTM guest script refuses absent hypervisor' 'reset requires macOS 26 or 27 guest' bash "$base/reset-btm.sh" --yes-reset
run_ok 'help works with no Tart wrapper or VM lookup' env WGEX_LAB_TEST_BIN="$work/missing" bash "$base/lab.sh" help
absent 'help never inspects VM' 'vm-tart|ssh|scp'
run_ok 'peer up dry recipe never contacts Lima' bash "$base/lab.sh" peer up --dry-run
absent 'peer dry has no VM commands' 'vm-tart|ssh|scp'
run_ok 'peer adoption dry recipe never contacts Lima' bash "$base/lab.sh" peer up --adopt --dry-run
absent 'peer adoption dry has no VM commands' 'vm-tart|ssh|scp'
run_ok 'dual peer topology dry recipe never contacts Lima' bash "$base/lab.sh" peer up --variant dual --dry-run
if rg -q 'variant=dual' "$work/output"; then ok 'peer variant is explicit'; else bad 'peer variant is explicit'; fi
run_refuse 'peer variant traversal refused before Lima' 'profile variant' bash "$base/lab.sh" peer up --variant ../private --dry-run
run_ok 'relay start dry recipe has no socket or PID mutation' bash "$base/lab.sh" relay start --dry-run
run_ok 'relay stop dry recipe has no signals' bash "$base/lab.sh" --dry-run relay stop
run_ok 'relay status dry recipe is offline' bash "$base/lab.sh" relay status --dry-run
run_ok 'default profile dry recipe never reads keys' bash "$base/lab.sh" profile default --dry-run
run_ok 'full4 profile dry recipe is offline' bash "$base/lab.sh" profile full4 --dry-run
run_ok 'dual profile dry recipe is offline' bash "$base/lab.sh" profile dual --dry-run
run_ok 'DNS profile dry recipe is offline' bash "$base/lab.sh" profile dns --dry-run
run_ok 'lockdown profile dry recipe is offline' bash "$base/lab.sh" profile lockdown --dry-run
run_refuse 'profile traversal rejected before SSH' 'profile variant' bash "$base/lab.sh" profile ../private --dry-run
run_ok 'verdict row replay bypasses all VM discovery' bash "$base/lab.sh" verdict M5.1-01 --dry-run --report-root "$work/reports"
absent 'verdict replay has no VM commands' 'vm-tart|ssh|scp'
run_ok 'verdict prefix dry syntax works' bash "$base/lab.sh" --dry-run verdict M5.1-01 --report-root "$work/reports"
run_ok 'snapshot build assertion is accepted offline' bash "$base/lab.sh" verdict M5.1-01 --no-install --dry-run --report-root "$work/reports"
run_ok 'GUI activate treats quote-bearing app names as argv' bash "$base/gui.sh" --dry-run activate 'WGEX"; do shell script "false'
contains 'activation uses a static AppleScript file' 'activate.applescript'
absent 'no interpolated tell application' 'tell.*application'
contains 'SSH connect and keepalive use the scaled harness bounds (M1-10i)' '-o ConnectTimeout=20 -o ServerAliveInterval=5 -o ServerAliveCountMax=12'
run_ok 'GUI activate with harness scale 2' env WGEX_LAB_HARNESS_SCALE=2 bash "$base/gui.sh" --dry-run activate WGEX
contains 'harness scale 2 halves the default bounds' '-o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=6'
run_refuse 'invalid harness scale refused before SSH' 'WGEX_LAB_HARNESS_SCALE must be an integer 1..8' env WGEX_LAB_HARNESS_SCALE=9 bash "$base/gui.sh" --dry-run activate WGEX
absent 'refused harness scale never reaches the guest' 'ssh|scp'
run_ok 'GUI keys pass identifier and count as argv to a static AppleScript' bash "$base/gui.sh" --dry-run keys WGEX 1 wgex.main.profiles up 4
contains 'arrow keys use a static AppleScript file' 'arrow-keys.applescript'
contains 'arrow keys carry identifier and count as data' 'wgex.main.profiles\ up\ 4'
absent 'arrow keys never interpolate AppleScript' 'tell.*application|key code'
run_refuse 'GUI keys refuse an unknown direction' 'direction must be up or down' bash "$base/gui.sh" --dry-run keys WGEX 1 wgex.main.profiles left 1
run_refuse 'GUI keys refuse an unbounded count' 'count must be 0..64' bash "$base/gui.sh" --dry-run keys WGEX 1 wgex.main.profiles down 65
run_refuse 'GUI keys refuse a non-wgex identifier' 'wgex accessibility identifier' bash "$base/gui.sh" --dry-run keys WGEX 1 'x"; do shell script "false' up 1
run_refuse 'GUI keys refuse an unknown sixth argument' 'sixth argument must be fallback' bash "$base/gui.sh" --dry-run keys WGEX 1 wgex.main.profiles up 1 'x"; do shell script "false'
absent 'refused keys never reach the guest' 'ssh|scp'
run_ok 'GUI keys accept the window fallback as data' bash "$base/gui.sh" --dry-run keys WGEX 1 wgex.main.profiles down 2 fallback
contains 'window fallback is passed to the static AppleScript' 'wgex.main.profiles\ down\ 2\ fallback'
absent 'window fallback never interpolates AppleScript' 'tell.*application|key code'
# M1-10j: element actions pass identifier, mode, fallback point, role and child label as argv to a static AppleScript.
run_ok 'GUI press passes identifier, fallback point and role as argv' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press 327 542 AXCheckBox
contains 'element press uses a static AppleScript file' 'ax-action.applescript'
contains 'element press carries identifier, mode, point and role as data' 'wgex.protection.lockdown\ press\ 327\ 542\ AXCheckBox'
absent 'element press never interpolates AppleScript' 'tell.*application|perform action'
run_ok 'GUI press passes a child label as data' bash "$base/gui.sh" --dry-run press WGEX 2 wgex.main.startupOption press 420 250 - 'Connect at boot before login'
contains 'child label reaches the static AppleScript as one argument' 'press\ 420\ 250\ -\ Connect\\\ at'
run_ok 'GUI press-only passes no point (verify F1)' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press-only AXCheckBox
contains 'press-only carries identifier, mode and role only' 'wgex.protection.lockdown\ press-only\ AXCheckBox'
run_ok 'GUI press-only passes a child label' bash "$base/gui.sh" --dry-run press WGEX 2 wgex.main.startupOption press-only AXRadioGroup 'Connect at boot before login'
contains 'press-only child label is one argument' 'press-only\ AXRadioGroup\ Connect\\\ at'
run_ok 'GUI scroll passes the identifier as data' bash "$base/gui.sh" --dry-run scroll WGEX 1 wgex.protection.lockdown
contains 'scroll uses the element helper in scroll mode' 'wgex.protection.lockdown\ scroll'
run_refuse 'GUI press refuses an unknown action' 'action must be press, confirm or press-only' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown click 1 2 AXButton
run_refuse 'GUI press refuses a non-wgex identifier' 'wgex accessibility identifier' bash "$base/gui.sh" --dry-run press WGEX 1 'x"; do shell script "false' press 1 2 -
run_refuse 'GUI press refuses non-integer coordinates' 'coordinates are integers' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press 1 -2 -
run_refuse 'GUI press refuses a quote-bearing label' 'label must be' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press 1 2 - 'x"; do shell script "false'
run_refuse 'GUI press refuses a quote-bearing role' 'role must be an AX role name' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press 1 2 'AX"; do shell script "false'
run_refuse 'GUI press refuses the old form without a role' 'confirm X Y ROLE' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press 1 2
run_refuse 'GUI press-only refuses a point' 'press-only takes' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press-only AXCheckBox 1 2
run_refuse 'GUI press-only refuses a bad role' 'role must be an AX role name' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press-only 327
run_refuse 'GUI scroll refuses a bad window index' 'window index must be 1..99' bash "$base/gui.sh" --dry-run scroll WGEX 0 wgex.protection.lockdown
absent 'refused element actions never reach the guest' 'ssh|scp'
# M1-10k fix pass 1 (F1): an osascript or SSH failure is a fixed marker line, never an empty dump or a silent press.
run_ok 'GUI dump of a readable window prints no failure marker' bash "$base/gui.sh" --dry-run dump WGEX 1
output_lacks 'readable dump carries no marker' 'ax-dump=failed'
run_ok 'GUI dump keeps exit 0 when osascript fails' env FAKE_AX_FAIL=1 bash "$base/gui.sh" --dry-run dump WGEX 2
output_has 'failed dump ends with the fixed marker line' '^ax-dump=failed exit=1$'
run_refuse 'GUI press reports an osascript failure and keeps its exit' '^ax-action=failed exit=1$' env FAKE_AX_FAIL=1 bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press-only AXCheckBox
# F3: frame=X,Y,WxH in the label slot reaches the helper as one argument; anything else in that form is refused.
run_ok 'GUI press-only passes a remembered frame' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press-only AXCheckBox frame=286,834,82x16
contains 'press-only frame is one argument after the role' 'press-only\ AXCheckBox\ frame=286\\\,834\\\,82x16'
run_ok 'GUI press passes a negative-origin frame' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press 327 842 AXCheckBox frame=286,-40,82x16
contains 'press frame follows the role' 'AXCheckBox\ frame=286\\\,-40\\\,82x16'
run_refuse 'GUI press refuses a malformed frame' 'frame must be frame=X,Y,WxH integers' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press-only AXCheckBox 'frame=1,2,3'
run_refuse 'GUI press refuses a quote-bearing frame' 'frame must be frame=X,Y,WxH integers' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press-only AXCheckBox 'frame=1,2,3x4"; do shell script "false'
absent 'refused frames never reach the guest' 'ssh|scp'
# M1-10m: identifier - presses a container's child by its title (a Settings toolbar tab); it needs a role and a label.
run_ok 'GUI press by title passes identifier -, the container role and the title' bash "$base/gui.sh" --dry-run press WGEX 2 - press 476 56 AXToolbar Service
contains 'title press reaches the static AppleScript as data' 'WGEX\ 2\ -\ press\ 476\ 56\ AXToolbar\ Service'
run_refuse 'GUI press refuses identifier - with role -' 'identifier - needs an AX role' bash "$base/gui.sh" --dry-run press WGEX 2 - press 1 2 - Service
run_refuse 'GUI press refuses identifier - without a label' 'identifier - needs a label or a frame' bash "$base/gui.sh" --dry-run press WGEX 2 - press-only AXToolbar
# M1-10r: identifier - with an exact frame presses the element of that role and frame (a startup radio button by position).
run_ok 'GUI press by role and frame passes identifier -, the role and the frame' bash "$base/gui.sh" --dry-run press WGEX 2 - press 686 752 AXRadioButton frame=659,744,195x16
run_ok 'GUI press-only by role and frame passes identifier -, the role and the frame' bash "$base/gui.sh" --dry-run press WGEX 2 - press-only AXRadioButton frame=659,744,195x16
contains 'role-and-frame press-only reaches the static AppleScript as data' 'WGEX\ 2\ -\ press-only\ AXRadioButton\ frame=659\\\,744\\\,195x16'
run_refuse 'GUI press refuses identifier - with a malformed frame' 'frame must be' bash "$base/gui.sh" --dry-run press WGEX 2 - press-only AXRadioButton frame=1,2,3
# M1-10t (M1-10r VERIFY-B N7): identifier - with a frame is for AXRadioButton only; a label form keeps any role.
run_refuse 'GUI press refuses identifier - with a frame on AXButton' 'identifier - with a frame needs the role AXRadioButton' bash "$base/gui.sh" --dry-run press WGEX 2 - press 686 752 AXButton frame=659,744,195x16
run_refuse 'GUI press-only refuses identifier - with a frame on AXCheckBox' 'identifier - with a frame needs the role AXRadioButton' bash "$base/gui.sh" --dry-run press WGEX 2 - press-only AXCheckBox frame=659,744,195x16
absent 'a refused role never reaches the guest' 'ssh|scp'
run_ok 'GUI press-only by title still takes any role with identifier -' bash "$base/gui.sh" --dry-run press WGEX 2 - press-only AXToolbar Service
run_refuse 'GUI scroll still refuses identifier -' 'wgex accessibility identifier' bash "$base/gui.sh" --dry-run scroll WGEX 2 -
# M1-10m: press-only's lookup miss and AXPress error reports pass the fixed filter; anything else is dropped.
run_ok 'GUI press-only passes a lookup miss' env FAKE_AX_PATH=path=miss bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press-only AXCheckBox
output_has 'lookup miss is the fixed report' '^path=miss$'
run_ok 'GUI press-only passes an AXPress error with its number' env 'FAKE_AX_PATH=path=error number=-25200' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press-only AXCheckBox
output_has 'AXPress error is the fixed report' '^path=error number=-25200$'
run_ok 'GUI press-only drops an unknown report' env 'FAKE_AX_PATH=path=error number=-1; x' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.lockdown press-only AXCheckBox
output_lacks 'an unknown report never leaves gui.sh' 'path='
# M1-10o fix pass 2 (F1): the helper's delivery stamp passes before the path; a malformed stamp is dropped.
run_ok 'GUI press passes the delivery stamp and the path' env $'FAKE_AX_PATH=pressedAt=1793373879.512\npath=element' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.endCaptiveWindow press 330 310 AXButton
output_has 'delivery stamp is the fixed line' '^pressedAt=1793373879\.512$'
output_has 'path follows as the fixed line' '^path=element$'
run_ok 'GUI press drops a malformed stamp' env $'FAKE_AX_PATH=pressedAt=1793373879.512; x\npath=element' bash "$base/gui.sh" --dry-run press WGEX 1 wgex.protection.endCaptiveWindow press 330 310 AXButton
output_lacks 'a malformed stamp never leaves gui.sh' 'pressedAt'
output_has 'the path still leaves gui.sh' '^path=element$'
# M1-10o fix pass 2 (F7): the targeted dump passes the identifier as data; anything else never reaches the guest.
run_ok 'GUI targeted dump passes the identifier as argv' bash "$base/gui.sh" --dry-run dump WGEX 1 wgex.protection.lockdown
contains 'targeted dump uses the static dump AppleScript' 'ax-dump.applescript'
contains 'targeted dump carries app, window and identifier as data' 'ax-dump.applescript\ WGEX\ 1\ wgex.protection.lockdown'
run_refuse 'GUI targeted dump refuses a non-wgex identifier' 'wgex accessibility identifier' bash "$base/gui.sh" --dry-run dump WGEX 1 'x"; do shell script "false'
absent 'a refused identifier never reaches the guest' 'ssh|scp'
run_refuse 'GUI targeted dump refuses a bad window index' 'window index must be 1..99' bash "$base/gui.sh" --dry-run dump WGEX 0 wgex.protection.lockdown
absent 'a refused window never reaches the guest' 'ssh|scp'
run_refuse 'GUI targeted dump refuses a fourth argument' 'dump takes APP' bash "$base/gui.sh" --dry-run dump WGEX 1 wgex.protection.lockdown extra
absent 'a refused extra argument never reaches the guest' 'ssh|scp'
run_ok 'iperf3 fetch dry recipe is offline' bash "$base/lab.sh" iperf3 fetch --dry-run
absent 'iperf3 dry fetch has no VM commands' 'vm-tart|ssh|scp'
if rg -q 'releases/download/3\.22\.2/iperf3-arm64-osx-15 sha256 [0-9a-f]{64}' "$work/output"; then ok 'iperf3 dry run names the pinned release and digest'; else bad 'iperf3 dry run names the pinned release and digest'; fi
run_ok 'iperf3 prefix dry syntax works' bash "$base/lab.sh" --dry-run iperf3 fetch
# The wrapping key flows through the interactive security stdin parser, never -X argv.
if rg -q 'security add-generic-password.*-X' "$base/guest/wrapping-key.sh"; then bad 'wrapping key on argv'; else ok 'wrapping key absent from security argv'; fi
run_ok 'row MTU filter dry command is offline' bash "$base/lab.sh" --dry-run relay mtu on
run_ok 'row MTU teardown dry command is offline' bash "$base/lab.sh" --dry-run relay mtu off
run_ok 'final-hop clock dry command uses guarded SSH discovery' bash "$base/lab.sh" --dry-run ssh --clock "/Users/admin/lab/verdict-lab-fixture/leakprobe"
run_ok 'a command over SSH carries the guest PATH with /sbin (the shell sshd gives has its own)' bash "$base/lab.sh" --dry-run ssh -- sudo pfctl -s info
output_has 'the SSH command sets PATH itself, before the command' 'export.{1,2}PATH=/bin:/usr/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin.{1,4}sudo.{1,2}pfctl.{1,2}-s.{1,2}info'
run_ok 'interactive SSH dry command has no overall deadline' bash "$base/lab.sh" --dry-run ssh
contains 'interactive shell requests a TTY' 'ssh -t'
# M1-10g: grep -q (or an awk/head that stops early) exits on its first match; a producer
# still writing then takes SIGPIPE and pipefail reports 141 although the match succeeded.
# The producer writes far more than a pipe buffer after the matching first line. The old
# forms must fail (141, or 2 from awk's EPIPE if a parent ignores SIGPIPE); the new pass.
sigpipe_producer() { awk 'BEGIN { print "  domain   : m1-10.wgex.test"; for (i = 0; i < 200000; i++) print "  filler   : resolver line", i }'; }
pipefail_status() {
  local status=0
  (
    set -euo pipefail
    "$@"
  ) >/dev/null 2>&1 || status=$?
  printf '%s' "$status"
}
# shellcheck disable=SC2337 # This negative control must reproduce the pipefail race.
old_grep() { sigpipe_producer | grep -q 'domain.*m1-10.wgex.test'; }
new_grep() {
  local dns
  dns="$(sigpipe_producer)" || return
  grep -q 'domain.*m1-10.wgex.test' <<<"$dns"
}
new_grep_absent() {
  local dns
  dns="$(sigpipe_producer)" || return
  grep -q 'domain.*m1-11.wgex.test' <<<"$dns"
}
old_awk() { sigpipe_producer | awk '$1 == "domain" {print $3; exit}'; }
new_awk() {
  local domain
  domain="$(sigpipe_producer | awk '!found && $1 == "domain" {print $3; found = 1}')" || return
  [[ "$domain" == m1-10.wgex.test ]]
}
new_case() {
  local dns
  dns="$(sigpipe_producer)" || return
  case "$dns" in *m1-10.wgex.test*) return 0 ;; esac
  return 1
}
status="$(pipefail_status old_grep)"
if [[ "$status" != 0 ]]; then ok "old grep -q pipeline fails under pipefail (status $status)"; else bad 'old grep -q pipeline passed under pipefail; the producer did not outlive the match'; fi
status="$(pipefail_status old_awk)"
if [[ "$status" != 0 ]]; then ok "old early-exit awk pipeline fails under pipefail (status $status)"; else bad 'old early-exit awk pipeline passed under pipefail; the producer did not outlive the match'; fi
status="$(pipefail_status new_grep)"
if [[ "$status" == 0 ]]; then ok 'captured grep -q passes under pipefail'; else bad "captured grep -q returned $status"; fi
status="$(pipefail_status new_grep_absent)"
if [[ "$status" == 1 ]]; then ok 'captured grep -q still fails on a missing match'; else bad "captured grep -q on a missing match returned $status, expected 1"; fi
status="$(pipefail_status new_awk)"
if [[ "$status" == 0 ]]; then ok 'first-match awk without exit passes under pipefail'; else bad "first-match awk returned $status"; fi
status="$(pipefail_status new_case)"
if [[ "$status" == 0 ]]; then ok 'captured case match passes under pipefail'; else bad "captured case match returned $status"; fi
# No lab shell script may pipe into grep -q or head again (this harness holds the old form above).
# rg exits 1 for no match; 0 (a match) or 2 (a scan error) both fail the check.
scan_status=0
early_exit="$(rg -n --glob '*.sh' --glob '!**/tart/tests/run.sh' -e '\|[[:space:]]*grep[[:space:]]+(-[[:alpha:]]*q|--quiet|--silent)' -e '\|[[:space:]]*head([[:space:]]|$)' "$base/.." 2>&1)" || scan_status=$?
if ((scan_status == 1)); then ok 'no lab script pipes into grep -q or head'; else
  bad "lab script pipes into grep -q or head (rg status $scan_status)"
  printf '%s\n' "$early_exit"
fi
# Traffic and DNS observer (issue 9): arguments and plans are checked here, the verdict rules in Tools/lab/tests/test_traffic.py.
traffic="$base/traffic.sh"
run_ok 'traffic plan lists every profile run' bash "$traffic" plan
for profile in split full nodns nodns-split failstart; do
  output_has "traffic plan names $profile" "traffic run --profile $profile "
done
run_ok 'traffic dry run names the profile variant it needs imported' bash "$traffic" --dry-run run --profile nodns --out "$work/traffic-out"
output_has 'the DNS-free variant is wgex-lab-nodns' 'profile wgex-lab-nodns'
absent 'a traffic dry run touches neither guest nor peer' 'vm-tart exec'
if [[ ! -e "$work/traffic-out" ]]; then ok 'a traffic dry run writes nothing'; else bad 'a traffic dry run wrote evidence'; fi
run_refuse 'traffic refuses an unknown profile' 'usage: just lab' bash "$traffic" --dry-run run --profile everything --out "$work/traffic-out"
run_refuse 'traffic refuses a run without an evidence folder' 'say where the evidence goes' bash "$traffic" --dry-run run --profile split
run_refuse 'traffic refuses an echo port that is not a port' 'usage: just lab' bash "$traffic" --dry-run run --profile split --out "$work/traffic-out" --echo-port 22x
run_ok 'traffic accepts the highest TCP port as the echo port' bash "$traffic" --dry-run run --profile split --out "$work/traffic-out" --echo-port 65535
for port in 65536 99999; do
  run_refuse "traffic refuses echo port $port in a dry run" 'usage: just lab' bash "$traffic" --dry-run run --profile split --out "$work/traffic-out" --echo-port "$port"
  # Without --out a live run can start nothing even if this check is lost; the usage error shows that the port is checked first.
  run_refuse "traffic refuses echo port $port in a live run before it prepares evidence" 'usage: just lab' bash "$traffic" run --profile split --echo-port "$port"
  absent "traffic with echo port $port touches neither guest nor peer" 'vm-tart|limactl'
done
if [[ ! -e "$work/traffic-out" ]]; then ok 'a refused echo port writes no evidence'; else bad 'a refused echo port wrote evidence'; fi
# The guest stubs (mb) honour both settings; the host's fake sysctl always answers 0. The marker is missing, so that a VM check
# that let a case through still ends in a refusal (for the wrong reason, a failure) and never in the observer on this host.
for case in '26.6.2 0' '25.6 1'; do
  read -r version hv <<<"$case"
  run_refuse "the traffic guest script refuses a failed guest VM check (macOS $version, hypervisor $hv)" 'macOS 26 or 27 VM required' bash -c 'stage="$1"; shift; cat "$stage/guard.sh" "$stage/traffic.sh" | "$@" bash -s -- snapshot' _ "$stage" "${mb[@]}" FAKE_GUEST_VERSION="$version" FAKE_HV="$hv" FAKE_MARKER_STAT=
done
mkdir -p "$work/m07-stage"
cp "$base/guest/guard.sh" "$base/../m07/guest/export-restore.sh" "$work/m07-stage/"
for setting in FAKE_HV=0 FAKE_GUEST_VERSION=25.6; do
  run_refuse "the export-restore guest helper refuses a failed guest VM check ($setting)" 'macOS 26 or 27 VM required' "${mb[@]}" "$setting" bash "$work/m07-stage/export-restore.sh" remove /Users/admin/lab/m07/a.zip
done
run_refuse 'the peer script refuses to run anywhere but the dedicated peer' 'requires root on dedicated Linux wg-peer' bash "$base/../lima/peer-traffic.sh" wg-counters
run_ok 'the DNS-free profile variants are accepted by profile.sh' bash "$base/../profile.sh" --dry-run nodns-split
run_refuse 'profile.sh still refuses a made-up variant' 'profile variant:' bash "$base/../profile.sh" --dry-run nodns-full
# Clean-guest route (prebuilt image, `tart exec`): no SSH, and nothing leaves the host before its checks.
clean="$base/clean-guest.sh"
# Every guest command lab_exec sends starts with this (the guest agent's PATH has no /sbin: pfctl, ping, ifconfig).
gp='env PATH=/bin:/usr/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin'
run_ok 'clean create without approval only plans' bash "$clean" --dry-run create
absent 'clean create pulls nothing without --yes-pull' 'vm-tart (clone|set|run)'
run_ok 'clean create from the prebuilt image' bash "$clean" --dry-run create --yes-pull
lifecycle_sequence 'clean create clones, sizes, then starts' $'vm-tart clone ghcr.io/cirruslabs/macos-tahoe-base:latest macos26-wgex\nvm-tart set macos26-wgex --cpu 4 --memory 8192\nvm-tart run --vnc-experimental --no-graphics macos26-wgex'
contains 'clean create clones the cirruslabs Tahoe image' 'vm-tart clone ghcr.io/cirruslabs/macos-tahoe-base:latest macos26-wgex'
run_refuse 'clean create refuses an image outside cirruslabs' 'image must be' bash "$clean" --dry-run create --yes-pull --image ghcr.io/example/macos-tahoe-base:latest
run_ok 'clean marker pipes the bootstrap script to the guest and re-checks it' bash "$clean" --dry-run marker
contains 'marker runs as admin through exec' "vm-tart exec -i macos26-wgex $gp bash -s -- admin"
absent 'clean route never uses SSH' '^(ssh|scp|ssh-keyscan) '
run_refuse 'clean marker refuses a guest that fails the hypervisor check' 'marker check failed' env FAKE_HV=0 bash "$clean" --dry-run marker
run_refuse 'clean install refuses a mismatched receipt before any guest call' 'receipt does not match' env FAKE_RECEIPT=0 bash "$clean" --dry-run install "$work/WGEX.app"
absent 'receipt refusal precedes exec' 'vm-tart exec'
run_ok 'clean install' bash "$clean" --dry-run install "$work/WGEX.app"
contains 'bundle goes over the agent stdin' "vm-tart exec -i macos26-wgex $gp bash -c cat"
# A profile is secret: its bytes reach the guest on stdin and appear in no argv, log or output.
printf '[Interface]\nPrivateKey = SYNTHETIC-NOT-A-KEY-0000000000000000000000000=\n' >"$work/profile.conf"
: >"$FAKE_STDIN"
run_ok 'clean import pipes a host file into a private guest file' bash "$clean" --dry-run import default "$work/profile.conf"
contains 'import writes the guest file 0600 under the lab directory' '/Users/admin/lab/wgex-lab-default.conf'
if [[ "$(cat "$FAKE_STDIN")" == "$(cat "$work/profile.conf")" ]]; then ok 'profile bytes arrive on guest stdin'; else bad 'profile bytes did not arrive on guest stdin'; fi
absent 'profile content never appears in argv' 'SYNTHETIC-NOT-A-KEY'
output_lacks 'profile content never appears in output' 'SYNTHETIC-NOT-A-KEY'
ln -s "$work/profile.conf" "$work/profile-link.conf"
run_refuse 'clean import refuses a symlinked source' 'regular file' bash "$clean" --dry-run import default "$work/profile-link.conf"
# Lab admin grant fixture: guest-guarded on both ends, and the grant is the only thing the script creates.
run_ok 'admin-grant pipes the guarded guest script with grant' bash "$base/lab.sh" --dry-run admin-grant
contains 'admin-grant runs as the lab user through exec' "vm-tart exec -i macos26-wgex $gp bash -s -- admin grant"
run_ok 'admin-grant --restore asks the guest to remove the fixture' bash "$base/lab.sh" --dry-run admin-grant --restore
contains 'restore is passed to the guest script' "vm-tart exec -i macos26-wgex $gp bash -s -- admin restore"
run_refuse 'admin-grant refuses an unknown argument' 'usage: clean-guest.sh' bash "$base/lab.sh" --dry-run admin-grant --force
run_refuse 'admin-grant refuses a guest that fails the hypervisor or marker check before the script goes over' 'marker check failed' env FAKE_HV=0 bash "$base/lab.sh" --dry-run admin-grant
absent 'no guest script ran after the refused check' "vm-tart exec -i macos26-wgex $gp bash -s"
run_refuse 'admin-grant refuses a host that is not a VM, before sudo' 'VM required' bash "$base/guest/admin-grant.sh" admin grant
run_refuse 'admin-grant guest script refuses a mode other than grant or restore' 'mode must be' bash "$base/guest/admin-grant.sh" admin create
run_ok 'admin-grant --void-earlier-headers is passed to the guest script' bash "$base/lab.sh" --dry-run admin-grant --void-earlier-headers
contains 'the void choice reaches the guest' "vm-tart exec -i macos26-wgex $gp bash -s -- admin grant void"
run_refuse 'admin-grant --restore cannot void headers' 'usage: clean-guest.sh' bash "$base/lab.sh" --dry-run admin-grant --restore --void-earlier-headers
# `clean ssh`: key-only SSH for the rows that drive the guest over SSH. Plan only here; nothing is generated or sent.
run_ok 'clean ssh plans key generation, the guest script and the host-key pin' env WGEX_LAB_KEY="$work/lab-key/id_ed25519" bash "$clean" --dry-run ssh
output_has 'the plan generates an ed25519 key without a passphrase' 'ssh-keygen -q -t ed25519 -N'
contains 'the guest script gets the lab user and one public key' "vm-tart exec -i macos26-wgex $gp bash -s -- admin apply ssh-ed25519"
output_has 'the plan pins the host key and checks that a password is refused' 'ssh-host-key-pinned: plan'
output_lacks 'no private key text in the plan' 'PRIVATE KEY'
run_ok 'clean ssh --remove asks the guest to undo it' bash "$clean" --dry-run ssh --remove
contains 'remove reaches the guest script' "vm-tart exec -i macos26-wgex $gp bash -s -- admin remove"
run_refuse 'clean ssh refuses the owner personal key path' 'must not live in ~/.ssh' env WGEX_LAB_KEY="$HOME/.ssh/id_ed25519" bash "$clean" --dry-run ssh
absent 'the refusal precedes any guest call' 'vm-tart exec'
run_refuse 'clean ssh refuses the legacy guest switch' 'unset WGEX_LAB_GUEST=legacy' env WGEX_LAB_GUEST=legacy bash "$clean" --dry-run ssh
run_refuse 'clean ssh refuses an unknown argument' 'usage: clean-guest.sh' bash "$clean" --dry-run ssh --force
run_refuse 'clean ssh keeps the guest marker check before anything changes' 'marker check failed' env FAKE_HV=0 bash "$clean" --dry-run ssh
absent 'no guest script ran after the refused check' "vm-tart exec -i macos26-wgex $gp bash -s"
run_refuse 'the guest script refuses a host that is not a VM, before sudo' 'VM required' bash "$base/guest/clean-ssh.sh" admin apply 'ssh-ed25519 AAAA'
run_refuse 'the guest script refuses a mode other than apply or remove' 'mode must be' bash "$base/guest/clean-ssh.sh" admin enable
# The whole guest script on inert text: a copy whose absolute paths lead into the work directory, with fakes for every system
# tool it calls. The fake sudo runs nothing.
cs="$work/clean-ssh"
cs_file="$cs/Users/admin/.ssh/authorized_keys"
mkdir -p "$cs/bin" "$cs/read-fail" "$cs/filter-fail" "$cs/temp-fail" "$cs/Users/admin/.ssh"
: >"$cs/marker"
sed -e "s|/Users/|$cs/Users/|g" -e "s|/var/db/wgex-lab-host|$cs/marker|g" -e "s|/etc/ssh/|$cs/etc-ssh/|g" -e "s|/usr/bin/nc |nc |g" "$base/guest/clean-ssh.sh" >"$cs/clean-ssh.sh"
cat >"$cs/bin/fake" <<'FAKE'
#!/usr/bin/env bash
case "${0##*/} $*" in
  'sw_vers -productVersion') echo 26.6.2 ;;
  'sysctl -n kern.hv_vmm_present') echo 1 ;;
  'id -un') echo admin ;;
  stat*) echo 0:644 ;;
  'sudo -n tee '*) cat >/dev/null ;;
  'sudo -n /usr/sbin/sshd -T '*) printf '%s\n' 'passwordauthentication no' 'kbdinteractiveauthentication no' 'pubkeyauthentication yes' 'authenticationmethods publickey' ;;
  'sudo -n launchctl enable '*) : >"$FAKE_SSHD" ;;
  'sudo -n launchctl disable '*) rm -f "$FAKE_SSHD" ;;
  sudo*) ;;
  nc*) [[ -e "$FAKE_SSHD" ]] ;;
  *) exit 97 ;;
esac
FAKE
chmod +x "$cs/bin/fake"
for tool in sw_vers sysctl id stat sudo nc; do ln -s fake "$cs/bin/$tool"; done
# A read that breaks off after the first line, and a filter that fails.
cat >"$cs/read-fail/cat" <<'FAKE'
#!/bin/sh
head -n 1 "$2"
exit 1
FAKE
printf '#!/bin/sh\nexit 2\n' >"$cs/filter-fail/grep"
printf '#!/bin/sh\nexit 1\n' >"$cs/temp-fail/mktemp"
chmod +x "$cs/read-fail/cat" "$cs/filter-fail/grep" "$cs/temp-fail/mktemp"
cs_run=(env PATH="$cs/bin:$PATH" FAKE_SSHD="$cs/sshd-on" bash "$cs/clean-ssh.sh" admin)
same_file() { if cmp -s "$2" "$3"; then ok "$1"; else
  bad "$1"
  diff "$2" "$3" || true
fi; }
cs_body="AAAAC3NzaC1lZDI1NTE5AAAAI$(printf 'A%.0s' {1..43})"
cs_key="ssh-ed25519 $cs_body"
{
  printf '# lab notes: wgex-lab-ssh\n\n'
  printf '%s wgex-lab-ssh-backup\n' "$cs_key"
  printf '%s wgex-lab-ssh old\n' "$cs_key"
  printf '%s my wgex-lab-ssh\n' "$cs_key"
  printf '%s  wgex-lab-ssh\n' "$cs_key"
  printf '%s wgex-lab-ssh \n' "$cs_key"
  printf 'restrict %s wgex-lab-ssh\n' "$cs_key"
  printf '#%s wgex-lab-ssh\n' "$cs_key"
  printf 'ssh-ed25519 AAAA wgex-lab-ssh\n'
  printf 'ssh-rsa AAAAB3Nza wgex-lab-ssh\n'
  printf '%s someone@example.com\n\n\n' "$cs_key"
} >"$cs/others"
{
  cat "$cs/others"
  printf '%s wgex-lab-ssh\n' "$cs_key"
} >"$cs/applied"
cp "$cs/others" "$cs_file"
for turn in first second; do
  run_ok "clean ssh apply succeeds on text fixtures ($turn)" "${cs_run[@]}" apply "$cs_key"
  same_file "apply keeps every other line and holds one lab entry ($turn)" "$cs/applied" "$cs_file"
done
run_ok 'clean ssh apply replaces an earlier lab key' "${cs_run[@]}" apply "ssh-ed25519 ${cs_body%A}B"
if [[ "$(rg -c '^ssh-ed25519 \S{68} wgex-lab-ssh$' "$cs_file")" == 1 ]]; then ok 'a new lab key leaves one lab entry'; else bad 'a new lab key leaves one lab entry'; fi
for turn in first second; do
  run_ok "clean ssh remove succeeds on text fixtures ($turn)" "${cs_run[@]}" remove
  same_file "remove keeps every other line and no lab entry ($turn)" "$cs/others" "$cs_file"
done
printf '%s someone@example.com' "$cs_key" >"$cs_file"
run_ok 'clean ssh apply accepts a last line without a newline' "${cs_run[@]}" apply "$cs_key"
printf '%s someone@example.com\n%s wgex-lab-ssh\n' "$cs_key" "$cs_key" >"$cs/joined"
same_file 'the lab entry does not join a last line without a newline' "$cs/joined" "$cs_file"
for fault in read filter; do
  for mode in apply remove; do
    args=("$mode")
    if [[ "$mode" == apply ]]; then args+=("$cs_key"); fi
    cp "$cs/applied" "$cs_file"
    : >"$cs/sshd-on"
    run_refuse "clean ssh $mode stops on a $fault error" 'cannot read or filter authorized_keys' env PATH="$cs/$fault-fail:$cs/bin:$PATH" FAKE_SSHD="$cs/sshd-on" bash "$cs/clean-ssh.sh" admin "${args[@]}"
    same_file "a $fault error in $mode leaves the file as it was" "$cs/applied" "$cs_file"
  done
  if [[ ! -e "$cs/sshd-on" ]]; then ok "a $fault error in remove still turns Remote Login off"; else bad "a $fault error in remove still turns Remote Login off"; fi
done
printf '%s wgex-lab-ssh\n' "$cs_key" >"$cs_file"
run_ok 'clean ssh remove succeeds when only the lab entry is there' "${cs_run[@]}" remove
if [[ -z "$(ls -A "$cs/Users/admin/.ssh")" ]]; then ok 'no empty or temporary file is left behind'; else bad 'no empty or temporary file is left behind'; fi
run_ok 'clean ssh remove needs no temporary file without authorized_keys' env PATH="$cs/temp-fail:$cs/bin:$PATH" FAKE_SSHD="$cs/sshd-on" bash "$cs/clean-ssh.sh" admin remove
# `ondemand`: the on-demand rows of issue 10. Plans and refusals only here; the scenarios run in a VM.
od="$base/ondemand.sh"
run_ok 'ondemand list names the five runnable rows' bash "$od" --dry-run list
output_has 'list shows the manual-stop row' 'OD-MANUAL-STOP-CYCLE'
run_ok 'ondemand run plans the baseline and the scenario without touching the guest' bash "$od" --dry-run run OD-DUP-EVENTS --out "$work/od-out"
output_has 'the plan names the profile, bounds and evidence directory' 'ondemand OD-DUP-EVENTS on profile wgex-lab-full4 .*evidence in .*od-out'
absent 'a dry run sends nothing to the guest' 'vm-tart exec'
run_ok 'the split profile selects the default fixture' bash "$od" --dry-run run OD-SLOW-STOP-START --out "$work/od-out" --profile split
output_has 'split means wgex-lab-default' 'profile wgex-lab-default'
run_refuse 'run needs an evidence directory' 'usage: just lab' env -u WGEX_LAB_EVIDENCE_DIR bash "$od" --dry-run run OD-DUP-EVENTS
run_refuse 'an unknown row is refused before the guest' 'unknown row' bash "$od" --dry-run run OD-NOPE --out "$work/od-out"
run_refuse 'a loss that is not whole seconds is refused' 'usage: just lab' bash "$od" --dry-run run OD-DUP-EVENTS --out "$work/od-out" --loss 0
run_refuse 'a pending row never runs and never passes' 'OD-SIGNIN-EXTEND: FAIL cannot be made' bash "$od" --dry-run run OD-SIGNIN-EXTEND --out "$work/od-out"
output_has 'the pending reason is printed with the failure' 'No lab driver yet'
run_refuse 'a hardware row never runs and never passes' 'OD-WIFI-ROAM: FAIL cannot be made' bash "$od" --dry-run run OD-WIFI-ROAM --out "$work/od-out"
run_ok 'the pending list is generated from the catalogue' bash "$od" pending
output_has 'pending lists a gap row from rows.json' 'M5.4-06 \| gap'
output_has 'pending lists the owner-at-the-console rows' 'M5.3-09 \| owner'
output_has 'pending lists the hardware on-demand rows' 'OD-WIFI-LOCATION-ABSENT \| Wi-Fi hardware'
# The header's admin line: the guest answers exactly lab-fixture or system-dialog; anything else or a failed call stops it (no fail-open).
run_refuse 'header dies on a guest answer that is neither word' 'unexpected admin authorisation answer' env FAKE_ADMIN=maybe bash "$clean" --dry-run header
run_refuse 'header dies when the guest call fails, never defaulting to system dialog' 'cannot tell how admin steps were authorised' env FAKE_ADMIN_FAIL=1 bash "$clean" --dry-run header
contains 'the guest decision also consults the daemon record since boot' 'admin authorisation: lab fixture'
# Bootstrap must leave the INSTALLED build running, and prove it. The guest's answers are recorded facts (installed at 1000):
# a daemon started at 500 is the previous build, one started at 1010 is the installed one.
facts_dir="$work/facts"
set_facts() { # set_facts START... : one facts file per call; the last repeats
  local n=0 started
  rm -rf "$facts_dir"
  mkdir -p "$facts_dir"
  for started in "$@"; do
    n=$((n + 1))
    printf 'installed_exe=/Applications/WGEX.app/Contents/MacOS/WGEXDaemon\ninstalled_at=1000\nbuild=7\nloaded=1\npid=321\nexe=/Applications/WGEX.app/Contents/MacOS/WGEXDaemon\nstarted=%s\nanswer=ok\n' "$started" >"$facts_dir/$n"
  done
  cp "$facts_dir/$n" "$facts_dir/last"
}
set_facts 1010
run_ok 'bootstrap passes when the running daemon is the installed build' env FAKE_FACTS_DIR="$facts_dir" bash "$clean" --dry-run bootstrap
output_has 'bootstrap says which process it proved' 'daemon: ok pid 321 started 10 s after the install, build 7'
absent 'a current daemon is not restarted' ' bash restart '
set_facts 500 1010
run_ok 'bootstrap restarts a daemon that is older than the install' env FAKE_FACTS_DIR="$facts_dir" bash "$clean" --dry-run bootstrap
contains 'the stale daemon is kickstarted' ' bash restart com.magrathean.WGEXApp.dev.daemon'
output_has 'bootstrap names the old build before it restarts' 'FAIL older-than-install'
output_has 'bootstrap ends on the proof' 'daemon: ok'
set_facts 500
run_refuse 'bootstrap fails when the restart does not give the installed build, and says why' 'older-than-install' env FAKE_FACTS_DIR="$facts_dir" bash "$clean" --dry-run bootstrap
absent 'a failed plain route does not reboot without --reboot' 'vm-tart (stop|run)'
run_refuse 'a floor refusal names --reset-floor' 'refused this older bundle .build floor.. Rerun bootstrap with --reset-floor' env FAKE_FACTS_DIR="$facts_dir" FAKE_FLOOR=1 bash "$clean" --dry-run bootstrap
absent 'a floor refusal changes nothing without --reset-floor' ' bash (reset|clear)|vm-tart (stop|run)'
run_refuse 'a floor refusal with --reboot alone still needs --reset-floor' '--reset-floor' env FAKE_FACTS_DIR="$facts_dir" FAKE_FLOOR=1 bash "$clean" --dry-run bootstrap --reboot
absent 'the floor is never cleared by --reboot alone' ' bash (reset|clear)|vm-tart stop'
run_refuse 'a failed floor reset names --reboot' 'cannot load a booted-out background-item daemon again .error 5.. Rerun bootstrap with --reset-floor --reboot' env FAKE_FACTS_DIR="$facts_dir" FAKE_FLOOR=1 FAKE_RESET_FAIL=1 bash "$clean" --dry-run bootstrap --reset-floor
absent 'no reboot without --reboot' 'vm-tart (stop|run)'
set_facts 500 500 500 1010
run_ok 'reset-floor with --reboot: floor file removed, guest stopped and started, then the installed daemon is proved' env FAKE_FACTS_DIR="$facts_dir" FAKE_FLOOR=1 FAKE_RESET_FAIL=1 bash "$clean" --dry-run bootstrap --reset-floor --reboot
lifecycle_actions="$(rg -o ' bash (reset|clear)$|^vm-tart (stop|run) ' "$FAKE_LOG" | tr '\n' ',' || true)"
if [[ "$lifecycle_actions" == ' bash reset, bash clear,vm-tart stop ,vm-tart run ,' ]]; then ok 'reset, clear the floor file, stop, start, in that order'; else bad "reboot route order (got $lifecycle_actions)"; fi
output_has 'the reboot route ends on the proof' 'daemon: ok'
set_facts 500 500 1010
run_ok 'a plain failure that is not the floor reboots when --reboot was given' env FAKE_FACTS_DIR="$facts_dir" bash "$clean" --dry-run bootstrap --reboot
contains 'the guest is stopped through the wrapper' 'vm-tart stop macos26-wgex'
absent 'the floor file is left alone when the floor is not the cause' ' bash (reset|clear)'
set_facts 500
run_refuse 'a daemon that is still old after the reboot fails with the reason' 'older-than-install' env FAKE_FACTS_DIR="$facts_dir" bash "$clean" --dry-run bootstrap --reboot
# The floor was the first cause and is gone; the restarted daemon fails for another reason. The verdict comes from a fresh read.
set_facts 500
run_refuse 'a different failure after the floor was removed is not called a floor refusal' 'not running after the restart and the build floor was not found above the bundle' env FAKE_FACTS_DIR="$facts_dir" FAKE_FLOOR=1 FAKE_RESET_FAIL=1 bash "$clean" --dry-run bootstrap --reset-floor --reboot
if [[ "$(rg -o ' bash (cause|reset|clear)$|^vm-tart (stop|run) ' "$FAKE_LOG" | tr '\n' ',' || true)" == ' bash cause, bash reset, bash clear,vm-tart stop ,vm-tart run , bash cause,' ]]; then ok 'the floor is read again after the restart'; else bad 'no fresh floor read after the restart'; fi
output_has 'the fresh reading and the latest daemon failure are shown' 'latest daemon failure in the log: startup failed, type: StateError'
output_lacks 'no second reset is advised' 'Rerun bootstrap with --reset-floor'
set_facts 500
run_refuse 'a floor that is above the bundle after the restart is named, with the reset' 'the build floor is above the bundle. Rerun bootstrap with --reset-floor --reboot' env FAKE_FACTS_DIR="$facts_dir" FAKE_FLOOR=stuck FAKE_RESET_FAIL=1 bash "$clean" --dry-run bootstrap --reset-floor --reboot
# floor.sh itself, against a fake bundle, state file and log: only the current numbers name the floor.
floor_root="$work/floor"
mkdir -p "$floor_root/bin" "$floor_root/WGEX.app/Contents/Library/LaunchDaemons"
: >"$floor_root/WGEX.app/Contents/Library/LaunchDaemons/com.magrathean.WGEXApp.dev.daemon.plist"
cat >"$floor_root/bin/sudo" <<'SUDO'
#!/usr/bin/env bash
[[ "$1" != -n ]] || shift
[[ "${FAKE_SUDO_FAIL:-0}" != 1 ]] || exit 1
exec "$@"
SUDO
printf '#!/usr/bin/env bash\necho 7\n' >"$floor_root/bin/plutil"
printf '#!/usr/bin/env bash\ncat "%s/log.txt"\n' "$floor_root" >"$floor_root/bin/log"
chmod +x "$floor_root/bin/"*
{
  echo 'guest_guard() { :; }'
  sed -e "s|^app=.*|app='$floor_root/WGEX.app'|" -e "s|^floor_file=.*|floor_file='$floor_root/min-build'|" -e "s|/usr/bin/log show|'$floor_root/bin/log' show|" "$base/guest/floor.sh"
} >"$floor_root/floor.sh"
floor_cause=(env PATH="$floor_root/bin:$PATH" bash "$floor_root/floor.sh" cause)
refusal='startup failed, type: FloorError case: downgradeDetected code: 1'
printf '%s\nLab adapter failure; detailed data withheld\nstartup failed, type: StateError case: synthetic code: 7\nLab adapter failure; detailed data withheld\n' "$refusal" >"$floor_root/log.txt"
echo 3 >"$floor_root/min-build"
run_refuse 'an old refusal in the log does not make a lower floor the cause' 'floor: not the cause .floor 3, bundle build 7.' "${floor_cause[@]}"
output_has 'the old refusal is reported as an earlier one' 'holds an earlier build floor refusal'
output_has 'the latest daemon failure is shown' 'latest daemon failure in the log: startup failed, type: StateError case: synthetic code: 7$'
output_lacks 'the numbers are not contradicted' 'is above this bundle'
for failure in 'Lab system adapter failure, code: 13' 'Lab host guard refused an adapter'; do
  printf '%s\nLab adapter failure; detailed data withheld\n%s\n' "$refusal" "$failure" >"$floor_root/log.txt"
  run_refuse "an old refusal is not the cause before: $failure" 'floor: not the cause' "${floor_cause[@]}"
  output_has "the latest failure is: $failure" "latest daemon failure in the log: $failure\$"
done
rm "$floor_root/min-build"
run_refuse 'a removed floor file is a floor of 0' 'floor: not the cause .floor 0, bundle build 7.' "${floor_cause[@]}"
run_refuse 'a floor that cannot be read is unknown, whatever the log holds' 'floor: unknown' env FAKE_SUDO_FAIL=1 "${floor_cause[@]}"
output_lacks 'an unread floor gives no numbers' 'above this bundle|not the cause'
output_has 'a refusal beside an unread floor may be current' 'holds a build floor refusal; without the numbers it may be current or settled'
output_lacks 'a refusal beside an unread floor is not called earlier' 'earlier'
echo 9 >"$floor_root/min-build"
run_ok 'a floor above the bundle is the cause' "${floor_cause[@]}"
output_has 'the two numbers are named' 'build floor 9 is above this bundle .build 7.'
: >"$floor_root/log.txt"
run_ok 'a floor above the bundle is the cause with an empty log too' "${floor_cause[@]}"
output_lacks 'an empty log gives no failure line' 'latest daemon failure'
# A daemon that was started after the install, at the installed path, and shows as running, but answers no status request (a
# daemon that refuses to start on purpose stays alive for 60 s): not a success, and not the "previous build" either.
set_facts 1010
printf 'answer=none\n' >>"$facts_dir/1"
cp "$facts_dir/1" "$facts_dir/last"
run_refuse 'bootstrap does not accept a running daemon that answers no request' 'not-answering' env FAKE_FACTS_DIR="$facts_dir" bash "$clean" --dry-run bootstrap
absent 'a daemon that is new but silent is not restarted as if it were old' ' bash restart '
run_refuse 'bootstrap refuses an unknown argument' 'usage: clean-guest.sh' bash "$clean" --dry-run bootstrap --force
# Without the test tools a dry run has no guest to ask: it prints the plan and runs nothing. The wrapper here only logs.
mkdir -p "$work/plan-vm"
# shellcheck disable=SC2016 # expanded by the logging wrapper
printf '#!/usr/bin/env bash\necho vm-tart >>"$FAKE_LOG"\nexit 1\n' >"$work/plan-vm/vm-tart"
chmod +x "$work/plan-vm/vm-tart"
for flags in '' '--reset-floor' '--reboot' '--reset-floor --reboot'; do
  # shellcheck disable=SC2086 # the flags are separate words
  run_ok "clean bootstrap dry run prints its plan ($flags)" env -u WGEX_LAB_TEST_BIN WGEX_LAB_VM_ROOT="$work/plan-vm" bash "$base/lab.sh" --dry-run clean bootstrap $flags
  output_has 'the plan is printed' '^Plan: load the daemon'
  absent 'the plan runs no guest command' 'vm-tart'
done
run_refuse 'bootstrap refuses a guest whose daemon label is not the product one' 'no single daemon plist' env FAKE_LABEL=com.example.daemon bash "$clean" --dry-run bootstrap
absent 'no daemon is loaded under a refused label' ' bash load '
# Header: WGEX_LAB_ALLOW_DIRTY=1 reaches the evidence header as --allow-dirty (the measurement commands cannot pass a flag);
# what the header then says about a dirty tree is tested in test_evidence_header.py.
mkdir -p "$work/py-bin"
cat >"$work/py-bin/python3" <<PY
#!/usr/bin/env bash
case "\$*" in *evidence-header.py*) printf 'python3 %s\\n' "\$*" >>"\$FAKE_LOG"; echo 'header: fake' ;; *) exec '$(command -v python3)' "\$@" ;; esac
PY
chmod +x "$work/py-bin/python3"
run_ok 'a header without WGEX_LAB_ALLOW_DIRTY does not allow a dirty tree' env PATH="$work/py-bin:$PATH" WGEX_LAB_APP="$work/WGEX.app" bash "$clean" --dry-run header
absent 'no dirty allowance by default' 'allow-dirty'
run_ok 'WGEX_LAB_ALLOW_DIRTY=1 allows a dirty tree in the header' env PATH="$work/py-bin:$PATH" WGEX_LAB_APP="$work/WGEX.app" WGEX_LAB_ALLOW_DIRTY=1 bash "$clean" --dry-run header
contains 'the allowance reaches the header tool' '--allow-dirty'
run_ok 'any other value of WGEX_LAB_ALLOW_DIRTY is not an allowance' env PATH="$work/py-bin:$PATH" WGEX_LAB_APP="$work/WGEX.app" WGEX_LAB_ALLOW_DIRTY=yes bash "$clean" --dry-run header
absent 'only the value 1 allows' 'allow-dirty'
# lab build installs the reviewed Package.resolved after generating the project and before anything resolves packages.
run_ok 'lab build dry run lists its steps' env -u WGEX_LAB_TEST_BIN bash "$base/lab.sh" --dry-run build
output_has 'Package.resolved is installed, as gen.sh does' 'dry-run: python3 -I Config/Scripts/verify-package-resolved.py --install'
if [[ "$(rg -o 'xcodegen generate|verify-package-resolved.py --install|xcodebuild build' "$work/output" | tr '\n' ',')" == 'xcodegen generate,verify-package-resolved.py --install,xcodebuild build,' ]]; then ok 'generate, then install Package.resolved, then build'; else bad 'build step order'; fi
# The new measurement steps plan with --dry-run and refuse bad arguments before any guest call.
ev="$work/evidence"
run_ok 'clean smoke plans without touching the guest' bash "$base/lab.sh" --dry-run clean smoke --out "$ev" --launches 3 --timeout 20
output_has 'the smoke plan names launches, timeout and evidence file' 'dry-run: smoke: 3 launches .* 20s each.* evidence in .*/evidence/smoke.txt'
absent 'a smoke plan runs nothing' 'vm-tart'
run_refuse 'clean smoke needs an evidence directory' 'usage: just lab .--dry-run. clean smoke' bash "$base/lab.sh" --dry-run clean smoke --launches 3
run_refuse 'clean smoke refuses zero launches' 'usage: just lab' bash "$base/lab.sh" --dry-run clean smoke --out "$ev" --launches 0
run_refuse 'clean smoke refuses more than 1000 launches' 'usage: just lab' bash "$base/lab.sh" --dry-run clean smoke --out "$ev" --launches 1001
run_refuse 'clean smoke refuses a timeout above 600 s' 'usage: just lab' bash "$base/lab.sh" --dry-run clean smoke --out "$ev" --timeout 601
run_refuse 'clean smoke refuses an unknown option' 'usage: just lab' bash "$base/lab.sh" --dry-run clean smoke --out "$ev" --launches 3 --force
run_ok 'reset-onboarding plans to keep tunnels and keys' bash "$base/lab.sh" --dry-run clean reset-onboarding --out "$ev"
output_has 'the default plan keeps tunnels and keys' 'tunnels and keys stay'
run_ok 'reset-onboarding --wipe-tunnels plans the removal' bash "$base/lab.sh" --dry-run clean reset-onboarding --out "$ev" --wipe-tunnels
output_has 'the wipe plan names what goes' 'remove the tunnel documents, lab key files and journal'
absent 'a reset-onboarding plan runs nothing' 'vm-tart'
run_refuse 'reset-onboarding needs an evidence directory' 'usage: just lab .--dry-run. clean reset-onboarding' bash "$base/lab.sh" --dry-run clean reset-onboarding
run_refuse 'reset-onboarding refuses an unknown option' 'usage: just lab' bash "$base/lab.sh" --dry-run clean reset-onboarding --out "$ev" --everything
run_refuse 'check killswitch now needs --out for its evidence file' 'usage: just lab' bash "$base/lab.sh" --dry-run check killswitch --profile split --expect on
run_ok 'check killswitch plans' env -u WGEX_LAB_TEST_BIN bash "$base/lab.sh" --dry-run check killswitch --profile split --expect on --out "$ev"
output_has 'the killswitch plan names the evidence file' 'evidence in .*/evidence/killswitch-split-on.txt'
# check killswitch and check exclusions with a fake guest: the evidence file carries the header and one line per check.
mkdir -p "$facts_dir"
rm -f "$facts_dir/reads"
rm -rf "$ev"
run_ok 'check killswitch passes when the saved value is the expected one' env PATH="$work/py-bin:$PATH" WGEX_LAB_APP="$work/WGEX.app" FAKE_FACTS_DIR="$facts_dir" FAKE_KILLSWITCH=true bash "$base/lab.sh" --dry-run check killswitch --profile split --expect on --out "$ev"
output_has 'killswitch prints its one check line' '^killswitch: ok$'
if [[ "$(head -n 1 "$ev/killswitch-split-on.txt")" == 'header: fake' ]] && rg -q '^killswitch: ok$' "$ev/killswitch-split-on.txt"; then ok 'the killswitch evidence file has the header and the check line'; else bad 'killswitch evidence file'; fi
rm -rf "$ev"
run_refuse 'check killswitch fails when the saved value differs' 'killswitch: FAIL the saved kill switch is killSwitch=false, expected killSwitch=true' env PATH="$work/py-bin:$PATH" WGEX_LAB_APP="$work/WGEX.app" FAKE_FACTS_DIR="$facts_dir" FAKE_KILLSWITCH=false bash "$base/lab.sh" --dry-run check killswitch --profile split --expect on --out "$ev"
if rg -q '^killswitch: FAIL ' "$ev/killswitch-split-on.txt"; then ok 'the failing check is in the evidence file too'; else bad 'failing killswitch evidence'; fi
rm -rf "$ev"
run_refuse 'check killswitch fails, and says so, when the value cannot be read' 'killswitch: FAIL cannot read the saved kill switch of wgex-lab-default' env PATH="$work/py-bin:$PATH" WGEX_LAB_APP="$work/WGEX.app" FAKE_FACTS_DIR="$facts_dir" FAKE_KILLSWITCH_FAIL=1 bash "$base/lab.sh" --dry-run check killswitch --profile split --expect on --out "$ev"
rm -rf "$ev"
# A notice on stderr is not part of the saved value: on macOS 27 the host's readiness check (a macos26 VM) and the guest's guard
# each print one. The value alone is compared, exactly; the notice stays visible.
host_notice='lab: macOS 27 guest accepted; macOS 26 acceptance remains required'
guest_notice='guest: macOS 27 accepted; macOS 26 acceptance remains required'
ks_env=(env PATH="$work/py-bin:$PATH" WGEX_LAB_APP="$work/WGEX.app" FAKE_FACTS_DIR="$facts_dir" FAKE_GUEST_VERSION=27.2)
ks27=("${ks_env[@]}" WGEX_LAB_VM=macos27-wgex FAKE_KILLSWITCH_NOTICE="$guest_notice")
ks_check=(bash "$base/lab.sh" --dry-run check killswitch --profile split --out "$ev" --expect)
for setting in on:true off:false; do
  expect="${setting%:*}" value="${setting#*:}"
  run_ok "check killswitch $expect passes on the default VM running macOS 27" "${ks_env[@]}" FAKE_KILLSWITCH="$value" "${ks_check[@]}" "$expect"
  output_has "the host's macOS 27 notice stays visible ($expect)" "^$host_notice\$"
  if rg -qx "saved killSwitch=$value, expected killSwitch=$value" "$ev/killswitch-split-$expect.txt"; then ok "the evidence holds the value without the host's notice ($expect)"; else bad "killswitch evidence with a host notice ($expect)"; fi
  rm -rf "$ev"
  run_ok "check killswitch $expect passes on a macos27 VM whose guard prints a notice" "${ks27[@]}" FAKE_KILLSWITCH="$value" "${ks_check[@]}" "$expect"
  output_has "the guest's macOS 27 notice stays visible ($expect)" "^$guest_notice\$"
  if rg -qx "saved killSwitch=$value, expected killSwitch=$value" "$ev/killswitch-split-$expect.txt"; then ok "the evidence holds the value without the guest's notice ($expect)"; else bad "killswitch evidence with a guest notice ($expect)"; fi
  rm -rf "$ev"
done
run_refuse 'a notice does not hide a saved value that differs' 'killswitch: FAIL the saved kill switch is killSwitch=false, expected killSwitch=true' "${ks27[@]}" FAKE_KILLSWITCH=false "${ks_check[@]}" on
rm -rf "$ev"
run_refuse 'an extra line on stdout fails the check' 'killswitch: FAIL the saved kill switch is killSwitch=true' "${ks27[@]}" FAKE_KILLSWITCH_EXTRA=unexpected "${ks_check[@]}" on
rm -rf "$ev"
run_refuse 'a read that fails after printing the expected value fails the check' 'killswitch: FAIL cannot read the saved kill switch of wgex-lab-default' "${ks27[@]}" FAKE_KILLSWITCH_FAIL=late "${ks_check[@]}" on
output_has 'the reason of a failed read stays visible' "^$guest_notice\$"
rm -rf "$ev" "$facts_dir/reads"
# The guest script itself, with a fake plutil: only true or false is a saved value, and anything else says why it is refused.
ks_home="$work/ks-home"
mkdir -p "$ks_home/Library/Application Support/WGEX/profiles" "$work/ks-bin"
touch "$ks_home/Library/Application Support/WGEX/profiles/one.json"
cat >"$work/ks-bin/plutil" <<'PLUTIL'
#!/usr/bin/env bash
case "$2" in profile.name) echo wgex-lab-default ;; profile.protection.killSwitch) echo "$FAKE_SAVED" ;; *) exit 1 ;; esac
PLUTIL
chmod +x "$work/ks-bin/plutil"
# As in the guest, the guard stands in front of the script: here a stub that allows everything.
{
  echo 'guest_guard() { :; }'
  cat "$base/guest/settings-check.sh"
} >"$work/ks-settings-check.sh"
ks_read=(env PATH="$work/ks-bin:$PATH" HOME="$ks_home" bash "$work/ks-settings-check.sh" killswitch wgex-lab-default)
run_ok 'the guest reads a saved kill switch' env FAKE_SAVED=true "${ks_read[@]}"
output_has 'the guest prints the saved value' '^killSwitch=true$'
run_refuse 'the guest says why an invalid saved kill switch is refused' '^FAIL wgex-lab-default has a saved killSwitch that is neither true nor false$' env FAKE_SAVED=invalid "${ks_read[@]}"
run_ok 'check exclusions passes when only the Expire countdown moved' env PATH="$work/py-bin:$PATH" WGEX_LAB_APP="$work/WGEX.app" FAKE_FACTS_DIR="$facts_dir" bash "$base/lab.sh" --dry-run check exclusions --out "$ev"
output_has 'exclusions prints its check line' '^exclusions: ok pf rules and routes unchanged across the dump$'
rm -rf "$ev" "$facts_dir/reads"
run_refuse 'check exclusions fails when a rule changed between the reads' 'exclusions: FAIL pf rules or routes changed while the UI was dumped' env PATH="$work/py-bin:$PATH" WGEX_LAB_APP="$work/WGEX.app" FAKE_FACTS_DIR="$facts_dir" FAKE_RULES_CHANGE=1 bash "$base/lab.sh" --dry-run check exclusions --out "$ev"
rm -rf "$ev"
# Diagnostics scenarios (just lab diag): the dry-run plan touches no guest; unknown, unavailable and malformed requests stop locally.
run_ok 'diag dry-run prints the plan of a case and the evidence directory' bash "$base/lab.sh" --dry-run diag run --case low-space --out "$work/diag-out"
output_has 'the plan names the destination and the export through the app' 'nearly full|low-space.*old export seeded'
output_has 'the plan says where the evidence goes' "evidence in $work/diag-out"
absent 'a dry-run diag never reaches the guest' 'vm-tart'
run_refuse 'diag refuses a case that does not exist' 'unknown or unavailable case' bash "$base/lab.sh" --dry-run diag run --case nope --out "$work/diag-out"
run_refuse 'a check the tooling cannot make fails and says why, it does not pass' 'cannot be made' bash "$base/lab.sh" --dry-run diag run --case redaction-setup --out "$work/diag-out"
run_refuse 'diag needs an absolute evidence directory' 'say where the evidence goes' bash "$base/lab.sh" --dry-run diag run --case complete --out relative
run_refuse 'a ring-wrap target at or below the ring capacity is refused' 'more than the ring capacity' bash "$base/lab.sh" --dry-run diag run --case ring-wrap --out "$work/diag-out" --wrap-lines 4096
run_refuse 'diag refuses an unknown option' 'usage: just lab' bash "$base/lab.sh" --dry-run diag run --case complete --out "$work/diag-out" --force yes
run_refuse 'the guest diag script refuses outside a guarded guest, before it prepares anything' 'VM required' bash -c 'cat "$1/guest/guard.sh" "$1/guest/diag.sh" | bash -s -- now' _ "$base"
# The key scan: a lab key found in a saved file (as written or as hex) fails it with a label only; the key never reaches the output.
home="$work/diag-home"
mkdir -p "$home/lab/diag"
key="$(openssl rand -base64 32 | tr '+/' 'ab')"
hex="$(printf '%s' "$key" | base64 -d | xxd -p -c 64)"
printf '[Interface]\nPrivateKey = %s\nAddress = 192.0.2.2/32\n' "$key" >"$home/lab/wgex-lab-default.conf"
printf 'Tunnel status changed: failed, reason timed out\n' >"$home/lab/diag/clean.txt"
printf 'leak %s\n' "$key" >"$home/lab/diag/leak.txt"
printf 'leak %s\n' "$hex" >"$home/lab/diag/leak-hex.txt"
diag_scan() { HOME="$home" bash -c 'printf "%s\n" "guest_guard() { :; }"; cat "$1/guest/diag.sh"' _ "$base" | HOME="$home" bash -s -- scan "$home/lab/diag/$1"; }
run_ok 'scan of a clean file reports one key and no hit' bash -c "$(declare -f diag_scan); base='$base' home='$home'; diag_scan clean.txt"
output_has 'the clean scan counts the lab key it compared against' 'scan-keys: 1'
output_has 'the clean scan has no hit' 'scan-hits: 0'
run_ok 'scan of a file holding the key reports the hit' bash -c "$(declare -f diag_scan); base='$base' home='$home'; diag_scan leak.txt"
output_has 'a hit names the file and the profile label only' 'scan-hit: saved PrivateKey of default'
output_lacks 'the key never appears in the scan output' "$key"
run_ok 'scan finds the key written as hex' bash -c "$(declare -f diag_scan); base='$base' home='$home'; diag_scan leak-hex.txt"
output_has 'a hex hit is reported too' 'scan-hits: 1'
printf 'tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))
