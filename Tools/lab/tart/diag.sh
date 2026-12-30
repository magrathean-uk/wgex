#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# just lab diag cases | plan --case C | run --case C --out DIR [--failing-profile NAME] [--wrap-lines N] [--max-seconds S]
# Diagnostics export and Save Log through the real app in the clean Tart guest (issue 14). The app's own sheet and save panel are
# driven through the accessibility helpers; the guest prepares the destination, unpacks and scans for the lab keys; diag.py judges
# the record and the archive. Exits non-zero when a check fails; a check that cannot be made is a FAIL line, never a pass.
set -euo pipefail
# shellcheck source=Tools/lab/tart/measure-lib.sh
source "$(dirname "$0")/measure-lib.sh"
usage='usage: just lab [--dry-run] diag cases | plan --case C | run --case C --out DIR [--failing-profile NAME] [--wrap-lines N] [--max-seconds S]'
[[ "${1:-}" != --dry-run ]] || {
  MEASURE_DRY=(--dry-run)
  shift
}
judge="$LAB_ROOT/Tools/lab/diag.py"
action="${1:-}"
shift || measure_die "$usage"
case_name='' out="${WGEX_LAB_EVIDENCE_DIR:-}" failing=wgex-lab-wrong-key wrap=4200 max_seconds=3600
while (($#)); do
  case "$1" in
    --case) case_name="${2:?$usage}" ;;
    --out) out="${2:?$usage}" ;;
    --failing-profile) failing="${2:?$usage}" ;;
    --wrap-lines) wrap="${2:?$usage}" ;;
    --max-seconds) max_seconds="${2:?$usage}" ;;
    *) measure_die "$usage" ;;
  esac
  shift 2 || measure_die "$usage"
done
case "$action" in
  cases)
    [[ -z "$case_name" ]] || measure_die "$usage"
    exec python3 -I -B "$judge" cases
    ;;
  plan)
    [[ -n "$case_name" ]] || measure_die "$usage"
    exec python3 -I -B "$judge" plan --case "$case_name" --out "${out:-DIR}"
    ;;
  run) ;;
  *) measure_die "$usage" ;;
esac
[[ "$case_name" =~ ^[a-z][a-z-]*$ && "$failing" =~ ^wgex-lab-[a-z0-9-]+$ && "$wrap $max_seconds" =~ ^[1-9][0-9]*\ [1-9][0-9]*$ ]] || measure_die "$usage"
((wrap > 4096)) || measure_die '--wrap-lines must be more than the ring capacity (4096)'
[[ -n "$out" && "$out" == /* ]] || measure_die 'say where the evidence goes: --out DIR (absolute, outside the repository) or WGEX_LAB_EVIDENCE_DIR'
# A case the tooling cannot make says so and fails; an unknown name is a usage error. Both come from the judge.
if ! python3 -I -B "$judge" plan --case "$case_name" --out "$out" >/dev/null 2>&1; then
  python3 -I -B "$judge" judge --case "$case_name" --record /dev/null || true
  measure_die "unknown or unavailable case: $case_name"
fi
if ((${#MEASURE_DRY[@]})); then
  printf 'dry-run: diag %s\n' "$case_name"
  python3 -I -B "$judge" plan --case "$case_name" --out "$out"
  exit
fi

file="$out/diag-$case_name.txt"
dir="$out/diag-$case_name"
record="$dir/record.txt"
steps='' dest_kind='' archive_kind='-' log_kind='-'
while IFS='=' read -r key value; do
  case "$key" in
    steps) steps="$value" ;;
    dest) dest_kind="$value" ;;
    archive) archive_kind="$value" ;;
    log) log_kind="$value" ;;
  esac
done < <(python3 -I -B "$judge" spec --case "$case_name")
has() { [[ " $steps " == *" $1 "* ]]; }
do_archive=0 do_log=0 cancel=0
[[ "$archive_kind" == - ]] || do_archive=1
[[ "$log_kind" == - ]] || do_log=1
[[ "$case_name" != cancelled ]] || cancel=1

g() { guest_run diag.sh "$@"; }
# One line per observation, appended to the record the judge reads. A guest step that cannot run leaves a FAIL line here.
rec() { printf '%s\n' "$*" >>"$record"; }
log() { printf '%s\n' "$*" | tee -a "$file"; }
asu() { bash "$MEASURE_DIR/clean-guest.sh" exec bash "$GUEST_GUI/asu.sh" "$@"; }
press() { asu osascript "$GUEST_GUI/ax-action.applescript" WGEX 1 "$1" press-only AXButton 2>&1 | tail -n 1; }
panel() { asu osascript "$GUEST_GUI/save-panel.applescript" WGEX "$@" 2>&1 | tail -n 1; }
step() {
  local text
  text="$("$@")" || {
    log "FAIL $* did not complete: ${text:0:200}"
    return 1
  }
  printf '%s\n' "$text" >>"$record"
}
# What this run has asked the guest for, noted before each request: an answer that got lost does not mean that nothing was done.
# The guest puts the token on what it sets up and removes only what carries it, so a request that was refused leaves alone what
# was there before, and a second clean-up what came after.
token="$(python3 -I -c 'import secrets; print(secrets.token_hex(8))')"
opened=0 rules_asked=0 dest_asked=0
release() {
  local text
  text="$(g "$@" "$token" 2>&1)" || {
    log "FAIL clean-up: $* did not complete: ${text:0:200}"
    return 1
  }
}
cleanup() {
  local failed=0
  if ((opened)); then press wgex.settings.closeDiagnosticsSheet >/dev/null 2>&1 || true; fi
  if ((rules_asked)); then release oversize off || failed=1; fi
  if ((dest_asked)); then release dest release || failed=1; fi
  opened=0 rules_asked=0 dest_asked=0
  return "$failed"
}
finish() {
  local code=$?
  cleanup || code=1
  exit "$code"
}

mkdir -p "$dir"
evidence_begin "$file" diag.py tart/diag.sh tart/guest/diag.sh tart/guest/save-panel.applescript tart/guest/menu-item.applescript
: >"$record"
trap finish EXIT
stage_gui_helpers ax-action.applescript ax-dump.applescript save-panel.applescript menu-item.applescript
name=wgex-lab-default
step g preflight "$name" || exit 1
rec "case: $case_name"
rec "case-start-epoch: $(g now)"
opened=1
asu open -a /Applications/WGEX.app >/dev/null 2>&1 || log 'FAIL the app could not be opened'
sleep 5

# First, because it can be refused: a churn before it takes up to an hour.
dest_asked=1
step g dest prepare "$dest_kind" "$token" || exit 1
# Setup that shapes the logs or the system sections.
for s in $steps; do
  case "$s" in
    failconnect) step g failconnect "$failing" 90 || exit 1 ;;
    restart) step g restart || exit 1 ;;
    churn) step g churn "$name" "$wrap" "$max_seconds" || exit 1 ;;
    oversize)
      rules_asked=1
      step g oversize on "$token" || exit 1
      ;;
  esac
done
rec "export-setup-done-epoch: $(g now)"

dest="$(awk -F': ' '$1 == "dest-path" {print $2}' "$record" | tail -n 1)"
[[ "$dest" == /Users/*/lab/diag/* ]] || {
  log 'FAIL the guest did not report a destination'
  exit 1
}
old=wgex-diagnostics-old.zip

# Reads the main window into `dump`. It succeeds only when the helper ran and walked the whole window (and, for an identifier,
# did not find it): a failed, empty or cut-short read cannot show that a message is absent.
read_window() {
  dump="$(asu osascript "$GUEST_GUI/ax-dump.applescript" WGEX 1 "$@" 2>&1)" || return 1
  grep -Eq '^ax-walk: elements=[1-9][0-9]* truncated=0 errors=0( target=missing)?[[:space:]]*$' <<<"$dump"
}
# Reads the sheet state: saved (the Reveal button exists), error (with the message), idle, or unreadable. A message can come
# late, so idle needs a complete round after the first five; three more rounds are for reads that failed.
sheet_state() {
  local n complete dump
  for ((n = 1; n <= 9; n++)); do
    complete=1
    read_window wgex.settings.revealDiagnostics || complete=0
    if [[ "$dump" == *'target=found'* ]]; then
      echo saved
      return
    fi
    read_window wgex.settings.diagnosticsError || complete=0
    if [[ "$dump" == *'target=found'* ]]; then
      echo "error: $(printf '%s\n' "$dump" | awk -F' [|] ' 'NR == 2 {sub(/^name=/, "", $2); print $2}')"
      return
    fi
    if ((n > 5 && complete)); then
      echo idle
      return
    fi
    sleep 2
  done
  echo unreadable
}
# The same for the Log page: error, idle, or unreadable after three reads that were not complete.
log_state() {
  local n complete dump
  for ((n = 1; n <= 3; n++)); do
    sleep 2
    complete=1
    read_window || complete=0
    if [[ "$dump" == *'The log could not be saved.'* ]]; then
      echo error
      return
    fi
    if ((complete)); then
      echo idle
      return
    fi
  done
  echo unreadable
}
wait_panel() {
  local deadline=$((SECONDS + 40))
  while ((SECONDS < deadline)); do
    [[ "$(panel state)" == panel=open ]] && return 0
    sleep 1
  done
  return 1
}
# Presses Save with the target path, or Cancel; a panel that stays open is refused (and is then cancelled).
panel_result() {
  local prefix="$1" target="$2" result
  if ((cancel)); then
    result="$(panel cancel)"
  else
    result="$(panel save "$target")"
  fi
  case "$result" in
    panel=saved) rec "$prefix-panel: saved" ;;
    panel=cancelled) rec "$prefix-panel: cancelled" ;;
    panel=still-open)
      rec "$prefix-panel: refused"
      panel cancel >/dev/null || true
      ;;
    *) rec "$prefix-panel: $result" ;;
  esac
}
state_of() {
  local prefix="$1" target="$2" text
  text="$(g state "$dest" "$old" "$target")" || {
    log "FAIL the destination could not be read back: ${text:0:200}"
    return 1
  }
  # target/target-bytes belong to the attempt; old-export and temp-files too, so two attempts never overwrite each other.
  printf '%s\n' "$text" | sed "s/^/$prefix-/" >>"$record"
}

if ((do_archive)); then
  target="wgex-diagnostics-lab-$case_name.zip"
  menu="$(asu osascript "$GUEST_GUI/menu-item.applescript" WGEX Help 'Export Diagnostics…' 2>&1 | tail -n 1)"
  [[ "$menu" == menu=clicked ]] || log "FAIL Help > Export Diagnostics... was not reachable ($menu)"
  sleep 2
  press wgex.settings.exportDiagnostics >/dev/null
  if wait_panel; then
    panel_result archive "$dest/$target"
  else
    rec 'archive-panel: none'
  fi
  ui="$(sheet_state)"
  rec "archive-ui: ${ui%%:*}"
  [[ "$ui" != error:* ]] || rec "archive-message: ${ui#error: }"
  rec "export-epoch: $(g now)"
  press wgex.settings.closeDiagnosticsSheet >/dev/null || true
  state_of archive "$target" || exit 1
fi
if ((do_log)); then
  target="wgex-log-lab-$case_name.txt"
  if ! ((do_archive)); then
    # The export sheet opens the window on the Log page; closing it leaves the Log page with its Save Log button.
    asu osascript "$GUEST_GUI/menu-item.applescript" WGEX Help 'Export Diagnostics…' >/dev/null 2>&1 || true
    sleep 2
    press wgex.settings.closeDiagnosticsSheet >/dev/null || true
    sleep 1
  fi
  press wgex.events.saveLog >/dev/null
  if wait_panel; then
    panel_result log "$dest/$target"
  else
    rec 'log-panel: none'
  fi
  ui="$(log_state)"
  rec "log-ui: $ui"
  [[ "$ui" != error ]] || rec 'log-message: The log could not be saved.'
  state_of log "$target" || exit 1
fi

# What was written: fetched for the host judge (archives), scanned and read in the guest (keys never leave it).
archive_arg=()
if ((do_archive)) && grep -q '^archive-target: present' "$record"; then
  g fetch "$dest/wgex-diagnostics-lab-$case_name.zip" >"$dir/archive.zip" || log 'FAIL the archive could not be fetched'
  archive_arg=(--archive "$dir/archive.zip")
  step g scan "$dest/wgex-diagnostics-lab-$case_name.zip" || true
fi
if ((do_log)) && grep -q '^log-target: present' "$record"; then
  step g textcheck "$dest/wgex-log-lab-$case_name.txt" || true
  step g scan "$dest/wgex-log-lab-$case_name.txt" || true
fi
cp "$record" "$file.record"
log "== $case_name"
status=0
python3 -I -B "$judge" judge --case "$case_name" --record "$record" ${archive_arg[@]+"${archive_arg[@]}"} | tee -a "$file" || status=1
cleanup || status=1
if ((status)); then
  log "FAIL diag $case_name"
  exit 1
fi
log "ok: evidence in $file"
