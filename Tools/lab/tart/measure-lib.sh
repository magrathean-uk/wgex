#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# shellcheck shell=bash
# Shared by the lab measurement commands (peerloss, restart-up, check): guest scripts through the
# tart-exec route and evidence files that carry their own header. Source it; it runs nothing.
MEASURE_DIR="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MEASURE_DRY=()
# shellcheck source=Tools/lab/tart/lib.sh
source "$MEASURE_DIR/lib.sh"

measure_die() {
  printf 'lab: %s\n' "$*" >&2
  exit 1
}
# Runs guest/NAME behind guard.sh in the guest; the arguments after it go to the script.
guest_run() {
  bash "$MEASURE_DIR/clean-guest.sh" ${MEASURE_DRY[@]+"${MEASURE_DRY[@]}"} script "$@"
}
# Ends a run whose evidence file exists already: the reason stays in the file, so that a part of one never reads as a whole one.
evidence_die() {
  printf 'FAIL %s\n' "$2" >>"$1"
  measure_die "$2"
}
# Starts an evidence file: the header is computed now, from this checkout, the receipt and the guest (revision, tree state,
# receipt hash, guest OS build, fixtures in force, UTC time), never copied from an earlier file. The exact scripts used are
# saved beside it, each under its path in Tools/lab/ (a host script and its guest script can share a name), and the hash is
# read from the saved copy (L4), so the file says which version of the tooling produced it.
# usage: evidence_begin FILE SCRIPT...   (paths relative to Tools/lab/, e.g. tart/peerloss.sh)
evidence_begin() {
  local file="$1" script copy digest
  shift
  [[ "$file" == /* && ! -e "$file" ]] || measure_die 'evidence file must be a new absolute path'
  case "$file" in "$LAB_ROOT"/*) measure_die 'evidence never goes into the repository' ;; esac
  mkdir -p "$(dirname "$file")"
  bash "$MEASURE_DIR/clean-guest.sh" ${MEASURE_DRY[@]+"${MEASURE_DRY[@]}"} header --out "$file" || measure_die "evidence header failed; no file written: $file"
  copy="$file.scripts"
  mkdir -p "$copy"
  for script in "$@"; do
    { mkdir -p "$copy/$(dirname "$script")" && cp "$LAB_ROOT/Tools/lab/$script" "$copy/$script"; } || evidence_die "$file" "cannot save $script in $copy"
    digest="$(shasum -a 256 <"$copy/$script" | cut -d' ' -f1)" || digest=''
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || evidence_die "$file" "cannot hash $copy/$script"
    printf 'script: %s sha256 %s\n' "$script" "$digest" >>"$file"
  done
  printf '\n' >>"$file"
}
# Sends the in-guest accessibility helpers (asu.sh runs a command in the console session) to ~/lab/gui over the agent's stdin.
# usage: stage_gui_helpers NAME...   (files of tart/guest/); sets GUEST_GUI to the directory in the guest.
stage_gui_helpers() {
  local name
  GUEST_GUI="/Users/${WGEX_LAB_USER:-admin}/lab/gui"
  for name in asu.sh guard.sh "$@"; do
    bash "$MEASURE_DIR/clean-guest.sh" ${MEASURE_DRY[@]+"${MEASURE_DRY[@]}"} exec -i bash -c "umask 077; mkdir -p '$GUEST_GUI'; cat > '$GUEST_GUI/$name'; chmod 700 '$GUEST_GUI/$name'" <"$MEASURE_DIR/guest/$name"
  done
}
