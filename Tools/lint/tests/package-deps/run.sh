#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Proves that check-package-deps.sh evaluates the fixture manifests and reports each fault planted in Packages/, and that
# this suite notices when it does not. A non-zero exit with the P0-04 summary is no proof: the check also ends that way
# when no manifest evaluates, and its source scan reports the planted SMAppService line without reading a manifest.
# Usage: run.sh <repository root> <scratch directory>. Needs the Swift version of the manifests (Toolchain.lock).
set -uo pipefail
root="$1"
out="$2/package-deps"
fixture="$root/Tools/lint/tests/package-deps/Packages"
mkdir -p "$out/bin" || exit 1

# One planted fault per line: <case name>|<the whole line that the check must print for it>.
PLANTED=(
  "tvos-missing|check-package-deps: WGEXBackendMac: platforms [('macos', '26.0'), ('ios', '27.0')] differ from macOS 26, iOS 27, tvOS 27"
  "client-engine|check-package-deps: WGEXBackendMac/WGEXDaemonClient: client product depends on ['WGEXEngine']; apps and the CLI link client products only"
  "daemon-swiftui|check-package-deps: WGEXBackendMac/WGEXDaemonCore: imports SwiftUI (Forbidden.swift); only WGEXUI and WGEXUITesting may"
  "unknown-package|check-package-deps: WGEXFixture: unknown package; not in the plan 02 §2 table"
  "policy-isolation|check-package-deps: WGEXPolicy/WGEXPolicy: MainActor default isolation is allowed only in WGEXUI and WGEXUITesting (and required there)"
  "policy-dependency|check-package-deps: WGEXPolicy/WGEXPolicy: dependencies outside the table ['WGEXUI']"
  "service-reference|check-package-deps: Packages/WGEXBackendMac/Sources/WGEXDaemonCore/Forbidden.swift: line 4 references SMAppService outside WGEXDaemonClient/ServiceController.swift"
)

# judge <log> <exit status>: one "missed: <case>" line for each expectation that the run did not meet.
judge() {
  local entry
  (($2 == 1)) || echo "missed: exit-status"
  if grep -qF 'swift package dump-package failed' "$1"; then echo 'missed: manifests-evaluate'; fi
  for entry in "${PLANTED[@]}"; do
    grep -qxF -e "${entry#*|}" "$1" || echo "missed: ${entry%%|*}"
  done
}

fail=0
# expect <name> <wanted verdict> <verdict>
expect() {
  if [[ "$3" == "$2" ]]; then
    printf 'ok    %s\n' "$1"
  else
    printf 'FAIL  %s: got [%s], wanted [%s]\n' "$1" "${3//$'\n'/, }" "${2//$'\n'/, }"
    fail=1
  fi
}

bash "$root/Tools/lint/check-package-deps.sh" "$fixture" >"$out/real.log" 2>&1
rc=$?
expect package-deps-fixture '' "$(judge "$out/real.log" "$rc")"

# A swift that evaluates nothing: every case that needs a manifest is missed, by name.
printf '#!/bin/sh\nexit 42\n' >"$out/bin/swift"
chmod +x "$out/bin/swift"
PATH="$out/bin:$PATH" bash "$root/Tools/lint/check-package-deps.sh" "$fixture" >"$out/stub.log" 2>&1
rc=$?
want='missed: manifests-evaluate'
for entry in "${PLANTED[@]}"; do
  [[ "${entry%%|*}" == service-reference ]] || want+=$'\n'"missed: ${entry%%|*}"
done
expect package-deps-stubbed-swift "$want" "$(judge "$out/stub.log" "$rc")"

# The judge itself, on a complete log: each missing line fails its own case and no other, and so do one manifest that
# does not evaluate and a check that reports everything but exits 0.
for entry in "${PLANTED[@]}"; do printf '%s\n' "${entry#*|}"; done >"$out/complete.log"
expect package-deps-complete '' "$(judge "$out/complete.log" 1)"
for entry in "${PLANTED[@]}"; do
  grep -vxF -e "${entry#*|}" "$out/complete.log" >"$out/without.log"
  expect "package-deps-without-${entry%%|*}" "missed: ${entry%%|*}" "$(judge "$out/without.log" 1)"
done
{ cat "$out/complete.log" && echo 'check-package-deps: WGEXFixture: swift package dump-package failed (manifest does not evaluate)'; } >"$out/one-failed.log"
expect package-deps-one-manifest-failed 'missed: manifests-evaluate' "$(judge "$out/one-failed.log" 1)"
expect package-deps-exit-zero 'missed: exit-status' "$(judge "$out/complete.log" 0)"
exit "$fail"
