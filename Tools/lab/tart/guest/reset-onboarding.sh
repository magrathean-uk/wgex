#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Guest side of `just lab clean reset-onboarding`: quit the Mac app and remove only its first-run state, so the first-run
# screen (and its migration steps) can be shown again. Run with guard.sh in front (stdin), as the lab user.
#   reset-onboarding.sh keep|wipe GUI-DIR
# Where the state is (Apps/WGEXMac/MacPersistence.swift, Packages/WGEXUI/.../MacPreferences.swift): the container
# ~/Library/Application Support/WGEX holds mac-preferences.json, whose `onboardingComplete` key decides whether first-run
# setup opens and whose `migration` record holds an open or finished migration run. Both go back to their defaults; every other
# key (settings, flags, the Dock choice) stays. Tunnel documents (profiles/), their lab key files (lab-secrets/) and the
# repository journal stay too, unless `wipe`: then those go as well. Daemon-side installed copies of tunnels are not touched.
# Output: one line per check, `name: ok ...` or `name: FAIL ...`; exit 1 when any check failed.
set -euo pipefail
guest_guard
user="$(guest_lab_user)"
[[ "$(id -un)" == "$user" ]] || {
  echo "reset-onboarding: FAIL must run as the lab user $user"
  exit 1
}
mode="${1:?keep or wipe}"
gui="${2:?helper directory}"
[[ "$mode" == keep || "$mode" == wipe ]] || exit 2
container="$HOME/Library/Application Support/WGEX"
preferences="$container/mac-preferences.json"
failed=0
check() { # check NAME ok|FAIL DETAIL
  printf '%s: %s %s\n' "$1" "$2" "$3"
  [[ "$2" == ok ]] || failed=1
}
app_running() { pgrep -x WGEX >/dev/null 2>&1; }
wait_gone() { # wait_gone SECONDS
  local i
  for ((i = 0; i < $1 * 2; i++)); do
    app_running || return 0
    sleep 0.5
  done
  ! app_running
}

# 1. The app must be gone before its files change: a running app writes its preferences back.
if app_running; then
  bash "$gui/asu.sh" osascript -e 'tell application "WGEX" to quit' >/dev/null 2>&1 || true
  if wait_gone 15; then check quit ok 'WGEX quit'; else
    pkill -x WGEX 2>/dev/null || true
    if wait_gone 10; then check quit ok 'WGEX did not quit by itself in 15 s and was ended'; else check quit FAIL 'WGEX is still running; the files were not changed'; fi
  fi
else
  check quit ok 'WGEX was not running'
fi
if ((failed)); then exit 1; fi

# 2. First-run state: onboardingComplete false, migration record back to its default.
if [[ -L "$container" || -L "$preferences" ]]; then
  check first-run FAIL 'the container or its preferences file is a link; nothing was changed'
elif [[ ! -e "$preferences" ]]; then
  check first-run ok 'no preferences file: the app already starts with first-run setup'
elif [[ ! -f "$preferences" ]]; then
  check first-run FAIL 'the preferences path is not a regular file; nothing was changed'
elif plutil -replace onboardingComplete -bool NO "$preferences" 2>/dev/null &&
  { ! plutil -extract migration raw -o - "$preferences" >/dev/null 2>&1 || plutil -remove migration "$preferences" 2>/dev/null; }; then
  # Read back: a reset that is not visible in the file is not a reset.
  if [[ "$(plutil -extract onboardingComplete raw -o - "$preferences" 2>/dev/null)" == false ]] && ! plutil -extract migration raw -o - "$preferences" >/dev/null 2>&1; then
    check first-run ok 'onboardingComplete=false, migration record removed; other preferences kept'
  else
    check first-run FAIL 'the file still shows the first-run state as finished after the edit'
  fi
else
  check first-run FAIL 'the preferences file could not be edited (not valid JSON?)'
fi

# A failed first-run reset stops here: tunnels are not wiped from under a first-run state that could not be reset.
if ((failed)); then exit 1; fi

# 3. Tunnels and keys: kept, or removed on request.
documents=0
for file in "$container"/profiles/*.json; do
  if [[ -f "$file" ]]; then documents=$((documents + 1)); fi
done
if [[ "$mode" == keep ]]; then
  check tunnels ok "kept $documents tunnel document(s) and their key files"
elif [[ -L "$container" || -L "$container/profiles" || -L "$container/lab-secrets" ]]; then
  check tunnels FAIL 'a container directory is a link; nothing was removed'
else
  rm -rf "$container/profiles" "$container/lab-secrets"
  rm -f "$container/mac-profile-transactions.json"
  if [[ ! -e "$container/profiles" && ! -e "$container/lab-secrets" && ! -e "$container/mac-profile-transactions.json" ]]; then
    check tunnels ok "removed $documents tunnel document(s), the lab key files and the journal (daemon-side copies untouched)"
  else
    check tunnels FAIL 'tunnel files are still there after the removal'
  fi
fi
((! failed))
