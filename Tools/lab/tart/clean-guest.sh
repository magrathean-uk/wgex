#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Default clean-guest route: a prebuilt Tart image (cirruslabs macos-tahoe-base: user admin, guest agent, no Setup
# Assistant) driven with `tart exec`. These steps need no SSH; `ssh` (below) is the one step that adds key-only SSH, so the
# rows that drive a guest over SSH run on this guest too. Legacy SSH scripts stay as they were.
set -euo pipefail
# The image's administrator is `admin`; the lab user is admin unless the caller says otherwise.
export WGEX_LAB_USER="${WGEX_LAB_USER:-admin}"
# shellcheck source=Tools/lab/tart/lib.sh
source "$(dirname "$0")/lib.sh"
# shellcheck source=Config/Scripts/lib.sh
source "$LAB_ROOT/Config/Scripts/lib.sh"
usage='usage: clean-guest.sh [--dry-run] create --yes-pull [--image REF] | wait | marker | install [WGEX.app] | bootstrap [--reset-floor] [--reboot] | admin-grant [--restore] | ssh [--remove] | exec [-i] CMD... | script NAME.sh [ARG...] | import VARIANT FILE|- | header [--out FILE] [--require-published]'
lab_init "${1:-}"
[[ "${1:-}" != --dry-run ]] || shift
action="${1:?$usage}"
shift
base_image="${WGEX_LAB_BASE_IMAGE:-ghcr.io/cirruslabs/macos-tahoe-base:latest}"
stage="/Users/$LAB_USER/lab/install-stage"

# Runs a command in the guest through the Tart guest agent. -i forwards this process's stdin (file or pipe only).
lab_exec() {
  local flag=()
  if [[ "${1:-}" == -i ]]; then
    flag=(-i)
    shift
  fi
  if [[ "$LAB_DRY" == 1 && -z "${WGEX_LAB_TEST_BIN:-}" ]]; then
    lab_print "$LAB_WRAPPER" exec ${flag[@]+"${flag[@]}"} "$LAB_VM" "$@"
    case "${1:-} ${2:-}" in
      'sw_vers -productVersion') lab_dry_version ;;
      'sw_vers -buildVersion') printf '25A000\n' ;;
    esac
    [[ -z "${flag[*]:-}" ]] || cat >/dev/null
  else
    (CDPATH='' cd -- "$(dirname "$LAB_WRAPPER")" && lab_deadline "$LAB_WRAPPER" exec ${flag[@]+"${flag[@]}"} "$LAB_VM" env "PATH=$GUEST_PATH" "$@")
  fi
}
# The same checks guest_is_lab makes over SSH: hypervisor, then a root-owned 0644 regular marker.
exec_is_lab() {
  # shellcheck disable=SC2016 # expanded by the guest shell
  lab_exec bash -c 'set -eu; test "$(sysctl -n kern.hv_vmm_present)" = 1; m=/var/db/wgex-lab-host; test -f "$m"; test ! -L "$m"; test "$(stat -f "%u:%Lp" "$m")" = 0:644' </dev/null ||
    lab_die 'guest hypervisor or root-owned 0644 marker check failed'
}
exec_wait() {
  local n deadline=$((SECONDS + LAB_WAIT_READY)) version
  for ((n = 0; n < LAB_WAIT_READY / 5 && SECONDS < deadline; n++)); do
    if version="$(lab_exec sw_vers -productVersion </dev/null 2>/dev/null)" && [[ -n "$version" ]]; then
      case "$version" in
        26.*) [[ "$LAB_GUEST_MAJOR" == 26 ]] || lab_die "VM $LAB_VM must run macOS 27.x" ;;
        27.*) [[ "$LAB_GUEST_MAJOR" == 27 ]] || printf 'lab: macOS 27 guest accepted; macOS 26 acceptance remains required\n' >&2 ;;
        *) lab_die 'guest must run macOS 26.x or 27.x' ;;
      esac
      return
    fi
    [[ "$LAB_DRY" == 1 ]] || sleep 5
  done
  lab_die 'guest agent not answering; is the VM running? (tart exec needs the guest agent)'
}
# Runs a guest script with guard.sh in front, sent over the agent's stdin and read to the end before it runs, so a command
# inside it can never consume the rest of the script. Every guest script then calls guest_guard first.
guest_script() {
  local script="$1"
  shift
  # shellcheck disable=SC2016 # expanded by the guest shell
  cat "$LAB_DIR/guest/guard.sh" "$LAB_DIR/guest/$script" | lab_exec -i bash -c 'src="$(cat)"; exec bash -c "$src" bash "$@"' bash "$@"
}
guest_label() {
  # shellcheck disable=SC2016 # expanded by the guest shell
  lab_exec bash -c 'set -eu; p=(/Applications/WGEX.app/Contents/Library/LaunchDaemons/*.plist); test "${#p[@]}" = 1; basename "${p[0]}" .plist' </dev/null
}

# The daemon-state judge: the guest prints facts, Tools/lab/bootstrap-verdict.py says whether the running daemon is the
# installed build. Prints the verdict line; returns 0 only for `daemon: ok`.
daemon_verdict() {
  local facts
  facts="$(guest_script bootstrap.sh facts "$1" </dev/null)" || {
    echo 'daemon: FAIL facts-unreadable: the guest could not report'
    return 1
  }
  python3 -I -B "$LAB_DIR/../bootstrap-verdict.py" <<<"$facts"
}
# Polls the verdict for up to $2 seconds; stops at the first ok or at a verdict that waiting cannot change.
daemon_settle() {
  local deadline=$((SECONDS + $2)) verdict=
  while :; do
    verdict="$(daemon_verdict "$1")" && break
    case "$verdict" in *'not-running'* | *'not-loaded'* | *'not-answering'*) ;; *) break ;; esac
    ((SECONDS < deadline)) || break
    sleep 3
  done
  printf '%s\n' "$verdict"
  [[ "$verdict" == 'daemon: ok'* ]]
}
# One pass of the plain route: load the daemon if launchd does not know it, judge it, and kickstart a daemon that is older
# than the install (a reused guest keeps running the previous build until something restarts it). The ThrottleInterval of
# the daemon plist is 60 s: launchd delays a respawn that follows a start by under a minute, hence the long wait.
bootstrap_plain() {
  local label="$1" verdict
  guest_script bootstrap.sh load "$label" </dev/null || {
    echo 'bootstrap: launchctl could not load the daemon' >&2
    return 1
  }
  if verdict="$(daemon_settle "$label" 15)"; then
    printf '%s\n' "$verdict"
    return 0
  fi
  printf '%s\n' "$verdict" >&2
  [[ "$verdict" == *'older-than-install'* ]] || return 1
  echo 'bootstrap: the running daemon is the previous build; restarting it' >&2
  guest_script bootstrap.sh restart "$label" </dev/null || echo 'bootstrap: launchctl kickstart refused the restart' >&2
  if verdict="$(daemon_settle "$label" 90)"; then
    printf '%s\n' "$verdict"
    return 0
  fi
  printf '%s\n' "$verdict" >&2
  return 1
}
# Stops and starts the VM through the wrapper (a launchd daemon that was booted out cannot be loaded again in place; the
# boot-time load starts it), then waits for the guest agent and the lab marker.
exec_reboot() {
  echo 'bootstrap: restarting the guest (stop and start through the wrapper)' >&2
  lab_tart stop "$LAB_VM"
  lab_wait_stopped
  lab_start
  exec_wait
  exec_is_lab
}

case "$action" in
  create)
    ref="$base_image"
    approved=0
    while (($#)); do
      case "$1" in
        --yes-pull) approved=1 ;;
        --image)
          shift
          ref="${1:?--image needs a reference}"
          ;;
        *) lab_die "$usage" ;;
      esac
      shift
    done
    [[ "$ref" =~ ^ghcr\.io/cirruslabs/macos-[a-z]+-base(:[A-Za-z0-9._-]+)?$ ]] || lab_die 'image must be a ghcr.io/cirruslabs macos-*-base image'
    printf 'Plan: clone %s as %s (about 25 GB on first pull); 4 CPUs, 8192 MiB RAM; start headless.\n' "$ref" "$LAB_VM"
    if [[ "$approved" != 1 ]]; then
      printf 'Nothing was pulled. Re-run with --yes-pull to create the guest.\n'
      exit
    fi
    if lab_inventory get "$LAB_VM" >/dev/null 2>&1 && [[ "$LAB_DRY" != 1 ]]; then lab_die 'working guest already exists'; fi
    lab_tart clone "$ref" "$LAB_VM"
    lab_tart set "$LAB_VM" --cpu 4 --memory 8192
    lab_start
    printf 'Next: bash Tools/lab/tart/clean-guest.sh wait && bash Tools/lab/tart/clean-guest.sh marker\n'
    ;;
  wait)
    (($# == 0)) || lab_die "$usage"
    exec_wait
    ;;
  marker)
    (($# == 0)) || lab_die "$usage"
    exec_wait
    lab_exec -i bash -s -- "$LAB_USER" <"$LAB_DIR/guest/clean-marker.sh"
    exec_is_lab
    ;;
  install)
    app="${1:-$(build_root)/derived-data/Build/Products/Lab/WGEX.app}"
    (($# <= 1)) || lab_die "$usage"
    [[ -d "$app" && "${app##*/}" == WGEX.app ]] || lab_die 'WGEX.app bundle required'
    app="$(cd "$(dirname "$app")" && pwd)/${app##*/}"
    lab_local codesign --verify --deep --strict "$app" || lab_die 'bundle must be signed and signature valid'
    [[ -f "$app.lab-build.sha256" ]] || lab_die 'Lab build receipt missing; use lab build'
    (cd "$app" && lab_local shasum -a 256 -c "$app.lab-build.sha256") || lab_die 'Lab build receipt does not match bundle'
    if [[ "$LAB_DRY" != 1 ]]; then
      python3 -I -B "$LAB_ROOT/Tools/lab/check-verdicts.py" --inspect-build "$app" >/dev/null || lab_die 'Lab provenance receipt does not match checkout or bundle'
    fi
    fallback="${WGEX_WRAPPING_KEY_FALLBACK:-1}"
    [[ "$fallback" == 0 || "$fallback" == 1 ]] || lab_die 'WGEX_WRAPPING_KEY_FALLBACK must be 0 or 1'
    exec_wait
    exec_is_lab
    mkdir -p "$(build_root)"
    archive_dir="$(mktemp -d "$(build_root)/lab-install.XXXXXX")"
    trap 'rm -rf "$archive_dir"' EXIT
    lab_mutate ditto -c -k --sequesterRsrc --keepParent "$app" "$archive_dir/WGEX.zip"
    if [[ "$LAB_DRY" == 1 ]]; then : >"$archive_dir/WGEX.zip"; fi
    lab_exec bash -c "umask 077; mkdir -p '$stage'" </dev/null
    # The zip goes over the agent's stdin, so no SSH, scp or shared folder is involved.
    lab_exec -i bash -c "cat > '$stage/WGEX.zip'" <"$archive_dir/WGEX.zip"
    lab_exec bash -c "set -eu; rm -rf '$stage/WGEX.app'; ditto -x -k '$stage/WGEX.zip' '$stage'; codesign --verify --deep --strict '$stage/WGEX.app'; sudo -n rm -rf /Applications/WGEX.app; sudo -n ditto '$stage/WGEX.app' /Applications/WGEX.app; sudo -n chown -R root:wheel /Applications/WGEX.app; codesign --verify --deep --strict /Applications/WGEX.app; rm -rf '$stage/WGEX.app' '$stage/WGEX.zip'" </dev/null
    # The wrapping-key script sources guard.sh from its own directory: stage both.
    lab_exec -i bash -c "cat > '$stage/guard.sh'" <"$LAB_DIR/guest/guard.sh"
    lab_exec -i bash -c "cat > '$stage/wrapping-key.sh'" <"$LAB_DIR/guest/wrapping-key.sh"
    # shellcheck disable=SC2016 # the label is read on the guest from the installed plist name
    lab_exec bash -c "set -eu; label=\$(basename /Applications/WGEX.app/Contents/Library/LaunchDaemons/*.plist .plist); WGEX_WRAPPING_KEY_FALLBACK='$fallback' bash '$stage/wrapping-key.sh' \"\$label\"; rm -f '$stage/wrapping-key.sh' '$stage/guard.sh'" </dev/null
    printf 'Next: bash Tools/lab/tart/clean-guest.sh bootstrap\n'
    ;;
  exec)
    # Guarded pass-through for the lab commands (peerloss, restart-up, ...): wait, marker check, then the command.
    exec_wait
    exec_is_lab
    lab_exec "$@"
    ;;
  script)
    # A guest script from guest/, run behind guard.sh; the lab commands (peerloss, restart-up, ...) use this.
    name="${1:?$usage}"
    shift
    [[ "$name" =~ ^[a-z0-9-]+\.sh$ && -f "$LAB_DIR/guest/$name" ]] || lab_die 'unknown guest script'
    exec_wait
    exec_is_lab
    guest_script "$name" "$@"
    ;;
  bootstrap)
    reset=0
    reboot=0
    while (($#)); do
      case "$1" in
        --reset-floor) reset=1 ;;
        --reboot) reboot=1 ;;
        *) lab_die "$usage" ;;
      esac
      shift
    done
    exec_wait
    exec_is_lab
    # A dry run only plans (the offline tests set WGEX_LAB_TEST_BIN, whose fake guest answers, and walk the whole flow).
    # It comes before the label, which no guest is there to report.
    if [[ "$LAB_DRY" == 1 && -z "${WGEX_LAB_TEST_BIN:-}" ]]; then
      printf 'Plan: load the daemon if launchd does not know it; read the running daemon (executable, start time) and the install time of the bundle; restart a daemon that is older than the install; fail with the reason when the installed build is not the running one.\n'
      printf 'Floor refusal: %s. Plain route failing: %s.\n' "$([[ "$reset" == 1 ]] && echo 'reset the build floor (--reset-floor)' || echo 'name --reset-floor and stop')" "$([[ "$reboot" == 1 ]] && echo 'stop and start the guest through the wrapper (--reboot), then verify' || echo 'stop and name --reboot')"
      exit
    fi
    label="$(guest_label)"
    [[ "$label" =~ ^com\.magrathean\.[a-zA-Z0-9.-]+$ ]] || lab_die 'installed bundle has no single daemon plist'
    # The plain route: load, judge, restart a stale daemon, judge again.
    if bootstrap_plain "$label"; then exit; fi
    # A reused guest keeps the highest build the daemon ever admitted: say that, never a generic "not loaded".
    if guest_script floor.sh cause </dev/null >&2; then
      [[ "$reset" == 1 ]] || lab_die 'the new build cannot start: the daemon refused this older bundle (build floor). Rerun bootstrap with --reset-floor (lab guests only), or install a newer Lab build'
      # floor.sh reset boots the daemon out and in again; a background-item daemon cannot be bootstrapped again that way.
      if guest_script floor.sh reset </dev/null && bootstrap_plain "$label"; then exit; fi
      [[ "$reboot" == 1 ]] || lab_die 'the floor was reset but the installed daemon is not running: launchctl cannot load a booted-out background-item daemon again (error 5). Rerun bootstrap with --reset-floor --reboot'
      guest_script floor.sh clear </dev/null
    else
      [[ "$reboot" == 1 ]] || lab_die "the installed build is not the running daemon and the build floor was not found above it; see the daemon log in the guest (/usr/bin/log show --last 5m --predicate 'process == \"WGEXDaemon\"'), approve it in the app (Login Items) as in README 'First registration and approval', or rerun bootstrap with --reboot"
    fi
    exec_reboot
    if bootstrap_plain "$label"; then exit; fi
    # Judge again: what stopped the daemon before the restart (a floor that is cleared by now) is no evidence about this start.
    if guest_script floor.sh cause </dev/null >&2; then lab_die 'the installed daemon is not running after the restart; the build floor is above the bundle. Rerun bootstrap with --reset-floor --reboot'; fi
    lab_die "the installed daemon is not running after the restart and the build floor was not found above the bundle; see the daemon log in the guest (/usr/bin/log show --last 5m --predicate 'process == \"WGEXDaemon\"')"
    ;;
  admin-grant)
    # Lab-only stand-in for the administrator dialog: creates (or with --restore removes) the root-owned fixture that a Lab
    # app and a Lab daemon each check. Guest-guarded; the header records that a fixture was used in this guest.
    mode=grant
    void=keep
    while (($#)); do
      case "$1" in
        --restore) mode=restore ;;
        --void-earlier-headers) void=void ;;
        *) lab_die "$usage" ;;
      esac
      shift
    done
    [[ "$mode" == grant || "$void" == keep ]] || lab_die "$usage"
    exec_wait
    exec_is_lab
    lab_exec -i bash -s -- "$LAB_USER" "$mode" "$void" <"$LAB_DIR/guest/admin-grant.sh"
    ;;
  ssh)
    # Key-only SSH for the rows that drive the guest over SSH: Remote Login on for the lab user with password and
    # keyboard-interactive off, ONE lab-only key authorised, the guest's host key pinned as `lab trust` does. --remove undoes
    # the guest side (the key pair stays on this Mac for the next run). The lab key lives under the lab's own directory, mode
    # 0600, and is never printed or passed in argv; only its public half reaches the guest.
    remove=0
    if [[ "${1:-}" == --remove ]]; then
      remove=1
      shift
    fi
    (($# == 0)) || lab_die "$usage"
    [[ "$LAB_GUEST_KIND" == clean ]] || lab_die 'clean ssh authorises the lab key; unset WGEX_LAB_GUEST=legacy'
    case "$LAB_KEY" in "$HOME/.ssh" | "$HOME/.ssh/"*) lab_die 'the lab key must not live in ~/.ssh; it is never the owner'"'"'s personal key' ;; esac
    exec_wait
    exec_is_lab
    if [[ "$remove" == 1 ]]; then
      lab_exec -i bash -s -- "$LAB_USER" remove <"$LAB_DIR/guest/clean-ssh.sh"
      printf 'ssh: removed in the guest; the lab key pair stays in %s\n' "$(dirname "$LAB_KEY")"
      exit
    fi
    if [[ ! -f "$LAB_KEY" || ! -f "$LAB_KEY.pub" ]]; then
      [[ ! -e "$LAB_KEY" && ! -e "$LAB_KEY.pub" ]] || lab_die 'lab key pair is incomplete; remove both files and rerun'
      if [[ "$LAB_DRY" == 1 ]]; then
        lab_print ssh-keygen -q -t ed25519 -N '' -C wgex-lab-ssh -f "$LAB_KEY"
      else
        (umask 077 && mkdir -p "$(dirname "$LAB_KEY")" && chmod 0700 "$(dirname "$LAB_KEY")")
        (umask 077 && lab_local ssh-keygen -q -t ed25519 -N '' -C wgex-lab-ssh -f "$LAB_KEY")
      fi
    fi
    if [[ -f "$LAB_KEY.pub" ]]; then
      read -r key_type key_body _ <"$LAB_KEY.pub"
      [[ "$LAB_DRY" == 1 || "$(stat -f %Lp "$LAB_KEY")" == 600 ]] || lab_die 'lab key must be mode 0600'
    else
      # A dry run before the first real one has no key yet: a well-formed placeholder (all A) shows the plan.
      key_type=ssh-ed25519
      key_body="AAAAC3NzaC1lZDI1NTE5AAAAI$(printf 'A%.0s' {1..43})"
    fi
    lab_exec -i bash -s -- "$LAB_USER" apply "$key_type $key_body" <"$LAB_DIR/guest/clean-ssh.sh"
    if [[ "$LAB_DRY" == 1 ]]; then
      lab_print ssh-keyscan -t ed25519 "<guest address>" '(then pin it in' "$LAB_KNOWN_HOSTS)"
      lab_print ssh "<password-only attempt>" "$LAB_USER@<guest address>"
      printf 'ssh-host-key-pinned: plan\nssh-key-only: plan\n'
      exit
    fi
    lab_trust
    printf 'ssh-host-key-pinned: ok\n'
    # Read back from this side: the lab key gets in, and a password-only attempt is refused with `publickey` as the only offer.
    lab_connect
    guest_is_lab
    refusal="$(lab_deadline ssh "${LAB_SSH[@]}" -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive "$LAB_USER@$LAB_ADDRESS" true </dev/null 2>&1 >/dev/null || true)"
    if [[ "$refusal" == *'Permission denied (publickey)'* ]]; then
      printf 'ssh-key-only: ok\n'
    else
      printf 'ssh-key-only: FAIL the guest did not refuse a password attempt with publickey as the only method\n'
      exit 1
    fi
    ;;
  import)
    variant="${1:?$usage}"
    source_file="${2:?$usage}"
    (($# == 2)) || lab_die "$usage"
    [[ "$variant" =~ ^[a-z0-9][a-z0-9-]*$ ]] || lab_die 'invalid profile variant'
    # The profile is piped from a host file (or stdin) straight into a 0600 guest file; its content is never printed or logged.
    if [[ "$source_file" != - ]]; then
      [[ -f "$source_file" && ! -L "$source_file" ]] || lab_die 'profile source must be a regular file, not a link'
      exec <"$source_file"
    fi
    exec_wait
    exec_is_lab
    target="/Users/$LAB_USER/lab/wgex-lab-$variant.conf"
    # set -e in the guest shell: a link in the way or a failed write must not end in a successful chmod.
    lab_exec -i bash -c "set -e; umask 077; mkdir -p /Users/$LAB_USER/lab; test ! -L '$target'; cat > '$target'; chmod 0600 '$target'" >/dev/null
    printf 'profile copied privately: %s\n' "$variant"
    ;;
  header)
    out=
    extra=()
    while (($#)); do
      case "$1" in
        --out)
          out="${2:?--out needs a file}"
          shift
          ;;
        --require-published) extra+=(--require-published) ;;
        --allow-dirty) extra+=(--allow-dirty) ;;
        *) lab_die "$usage" ;;
      esac
      shift
    done
    # The measurement commands (peerloss, restart-up, check, smoke) write their evidence header through evidence_begin, which
    # cannot pass a flag; WGEX_LAB_ALLOW_DIRTY=1 in the environment is how a branch under development is measured. The header
    # then says `git-tree: dirty`.
    if [[ "${WGEX_LAB_ALLOW_DIRTY:-}" == 1 ]]; then extra+=(--allow-dirty); fi
    exec_wait
    exec_is_lab
    app="${WGEX_LAB_APP:-$(build_root)/derived-data/Build/Products/Lab/WGEX.app}"
    # One decision feeds both header lines. The guest prints exactly `lab-fixture` or `system-dialog`; anything else, or a failed
    # call, stops here (no fail-open). Lab fixture when the fixture or the note `admin-grant` leaves exists, or when the daemon's own
    # record since boot ("admin authorisation: lab fixture", a fixed public line) is in the unified log. Otherwise the guest also
    # leaves a note that a header was issued, which `admin-grant` refuses to follow unless --void-earlier-headers is given.
    # shellcheck disable=SC2016 # expanded by the guest shell
    admin="$(lab_exec bash -c 'set -eu; u="$1"; d="/Users/$u/lab"
      if test -e /var/db/wgex-lab-admin-grant || test -e "$d/admin-authorisation-lab-fixture"; then echo lab-fixture; exit 0; fi
      recorded="$(sudo -n /usr/bin/log show --last boot --style compact --predicate "process == \"WGEXDaemon\" AND eventMessage CONTAINS \"admin authorisation: lab fixture\"")"
      case "$recorded" in *"admin authorisation: lab fixture"*) echo lab-fixture; exit 0 ;; esac
      umask 077; mkdir -p "$d"; : >"$d/evidence-header-issued"; echo system-dialog' _ "$LAB_USER" </dev/null)" || lab_die 'cannot tell how admin steps were authorised; no header written'
    if [[ "$LAB_DRY" == 1 && -z "${WGEX_LAB_TEST_BIN:-}" ]]; then admin=system-dialog; fi
    [[ "$admin" == lab-fixture || "$admin" == system-dialog ]] || lab_die 'guest gave an unexpected admin authorisation answer; no header written'
    [[ "$admin" != lab-fixture ]] || extra+=(--fixture lab-admin-grant)
    version="$(lab_exec sw_vers -productVersion </dev/null)"
    build="$(lab_exec sw_vers -buildVersion </dev/null)"
    text="$(python3 -I -B "$LAB_DIR/../evidence-header.py" --app "$app" --vm "$LAB_VM" --guest-version "$version" --guest-build "$build" --admin-authorisation "$admin" ${extra[@]+"${extra[@]}"})" || lab_die 'evidence header refused'
    if [[ -n "$out" ]]; then printf '%s\n' "$text" >"$out"; else printf '%s\n' "$text"; fi
    ;;
  *) lab_die "$usage" ;;
esac
