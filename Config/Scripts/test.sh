#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# `just test <package|mac|ios|tv|all>` (plan 03 §7, ticket P0-21).
#   <package>  `swift test` in Packages/<package>
#   all        every package; hosted app tests remain explicit targets
#   mac        builds the Mac test bundles only: they are hosted by WGEX.app,
#              which is never launched on the host; no recipe runs them yet
#   ios        hosted unit tests in an iOS simulator
#   smoke      iOS UI smoke and flow tests (launch, onboarding, import, pages, relaunch, flows) in the WGEX simulator
#   screenshots iOS screenshots of the main screens (demo tunnels, fake backend) into the build output
#   tv         tvOS UI tests need a tvOS simulator runtime (P0-11); without one
#              the bundles are built only
set -euo pipefail
# shellcheck source=Config/Scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "$WGEX_ROOT"
what="${1:?usage: test.sh <package|mac|ios|tv|all>}"
case "$what" in
  mac | ios | smoke | screenshots | tv) require_current_engine ;;
  tsan) require_current_engine --test-support ;;
esac
configure_caches
# Caller leak-test knobs must not weaken package tests; tsan sets its own cycle count below.
unset WGEX_ENGINE_CYCLES WGEX_ENGINE_PROCESS_LIMITS WGEX_ENGINE_LEAK_READY

package_test() { # package_test <name>
  case "$1" in
    WGEXEngine) require_current_engine --test-support || return ;;
    WGEXBackendMac) require_current_engine || return ;;
  esac
  echo "test: swift test $1"
  local scratch
  scratch="$(build_root)/spm/shared"
  local flags=()
  local test_support=0
  if [[ "$1" == WGEXEngine ]]; then
    test_support=1
    scratch="$(build_root)/spm/engine-integration"
    flags+=(-Xswiftc -enable-actor-data-race-checks)
  fi
  if [[ "${WGEX_LAB_BUILD:-0}" == 1 ]]; then
    scratch="$(build_root)/spm/lab"
    flags+=(-Xswiftc -DWGEX_LAB_BUILD)
  fi
  WGEX_ENGINE_TEST_SUPPORT="$test_support" swift test -j "$WGEX_JOBS" ${WGEX_SWIFTPM_SANDBOX_FLAGS[@]+"${WGEX_SWIFTPM_SANDBOX_FLAGS[@]}"} --package-path "Packages/$1" --scratch-path "$scratch" \
    --cache-path "$(dependency_cache)/swiftpm" ${flags[@]+"${flags[@]}"}
}

# ensure_project: the project is current and holds the reviewed package pins before Xcode reads it. The project stamp does not
# cover the pins, so a kept project whose pins are missing or moved gets the committed Config/Package.resolved back.
ensure_project() {
  ensure_project_generated
  if ! python3 -I -B Config/Scripts/verify-package-resolved.py --generated >/dev/null 2>&1; then
    echo "test: the package pins of WGEX.xcodeproj are missing or differ; installing Config/Package.resolved"
    python3 -I -B Config/Scripts/verify-package-resolved.py --install
  fi
  bash Config/Scripts/generate-build-identifiers.sh --configuration Debug
}

xcode() { # xcode <action> <scheme> <destination> [extra...]
  local action="$1" scheme="$2" destination="$3" codes label workers=()
  shift 3
  label="$scheme-$action"
  # Output is filtered (no environment dumps, M1-23); the status is xcodebuild's own, never the filter's.
  set +e
  [[ "$action" != test* ]] || workers=(-parallel-testing-worker-count "$WGEX_JOBS")
  xcodebuild "$action" -jobs "$WGEX_JOBS" ${WGEX_XCODEBUILD_SANDBOX_FLAGS[@]+"${WGEX_XCODEBUILD_SANDBOX_FLAGS[@]}"} ${workers[@]+"${workers[@]}"} -project WGEX.xcodeproj -scheme "$scheme" -configuration Debug \
    -destination "$destination" -derivedDataPath "$(derived_data)" \
    -onlyUsePackageVersionsFromResolvedFile -skipPackageUpdates "$@" 2>&1 | xcodebuild_filter "$label"
  codes=("${PIPESTATUS[@]}")
  set -e
  xcodebuild_finish "$label" "${codes[0]}" "${codes[1]}" || return
  # As in build.sh: what Xcode resolved must still be the reviewed Package.resolved.
  python3 -I -B Config/Scripts/verify-package-resolved.py --generated
}

# hosted_simulator <iOS|tvOS> <ensure|ensure-if-installed>: sets udid to this build key's WGEX-owned simulator device
# (M1-26), creating it from an installed runtime when needed, and prints its name and UDID. The shared simulators
# are never selected, booted, shut down or erased. Status of simulator_device otherwise (4: no runtime, quietly for
# ensure-if-installed).
hosted_simulator() {
  local device runtime device_type state
  device="$(simulator_device "$1" "$2")" || return
  IFS=$'\t' read -r udid runtime device_type state <<<"$device"
  echo "test: simulator $(simulator_name "$1") $udid ($runtime, $device_type, $state)"
}

# shots_device <label> <device type name>...: prints this build key's WGEX-owned screenshot simulator "udid<TAB>type<TAB>runtime",
# made from the first named device type that the newest installed iOS runtime supports. Reuses the device when it exists.
shots_device() {
  local label="$1" key
  shift
  key="$(simulator_key)" || return
  python3 -I - "WGEX Shots $label $key" "$@" <<'PY'
import json
import subprocess
import sys

name, wanted = sys.argv[1], sys.argv[2:]


def simctl(*args):
    return subprocess.run(["xcrun", "simctl", *args], check=True, capture_output=True, text=True).stdout


def version(runtime):
    return tuple(int(part) for part in runtime["version"].split(".") if part.isdigit())


runtimes = [r for r in json.loads(simctl("list", "runtimes", "-j"))["runtimes"]
            if r["isAvailable"] and r["identifier"].startswith("com.apple.CoreSimulator.SimRuntime.iOS-")]
runtimes.sort(key=version, reverse=True)
for device_type in wanted:
    for runtime in runtimes:
        match = [t for t in runtime.get("supportedDeviceTypes", []) if t["name"] == device_type]
        if not match:
            continue
        identifier = match[0]["identifier"]
        existing = json.loads(simctl("list", "devices", "-j"))["devices"].get(runtime["identifier"], [])
        found = [d for d in existing if d["name"] == name and d.get("isAvailable") and d["deviceTypeIdentifier"] == identifier]
        udid = found[0]["udid"] if found else simctl("create", name, identifier, runtime["identifier"]).strip()
        print(f"{udid}\t{device_type}\t{runtime['name']}")
        sys.exit(0)
print("no installed iOS runtime supports " + " or ".join(wanted), file=sys.stderr)
sys.exit(4)
PY
}

# shots_run <label> <device type name>...: the screenshots test on that device; the PNG files land in $shots/<label>/. Fails when
# there are none.
shots_run() {
  local label="$1" udid type runtime
  IFS=$'\t' read -r udid type runtime < <(shots_device "$@") || return
  echo "screenshots: $label on $type ($runtime) $udid"
  TEST_RUNNER_WGEX_SCREENSHOT_DEVICE="$label" xcode test WGEX-iOS "id=$udid" -only-testing:WGEXiOSUITests/WGEXiOSScreenshotTests || {
    xcrun simctl shutdown "$udid" || true
    return 1
  }
  xcrun simctl shutdown "$udid" || true
  # The test skips when it is told neither the folder nor the device, and a skipped test passes.
  [[ -n "$(find "$shots/$label" -name '*.png' 2>/dev/null)" ]] || {
    echo "screenshots: the test passed without saving a picture for $label" >&2
    return 1
  }
}

case "$what" in
  all)
    failed=()
    for manifest in Packages/*/Package.swift; do
      name="$(basename "$(dirname "$manifest")")"
      package_test "$name" || failed+=("$name")
    done
    if ((${#failed[@]})); then
      echo "test: FAILED packages: ${failed[*]}" >&2
      exit 1
    fi
    echo "test: every package passed"
    ;;
  tsan)
    WGEX_ENGINE_TEST_SUPPORT=1 WGEX_ENGINE_CYCLES=100 swift test -j "$WGEX_JOBS" ${WGEX_SWIFTPM_SANDBOX_FLAGS[@]+"${WGEX_SWIFTPM_SANDBOX_FLAGS[@]}"} --package-path Packages/WGEXEngine \
      --scratch-path "$(build_root)/spm/engine-tsan" --cache-path "$(dependency_cache)/swiftpm" \
      --sanitize thread -Xswiftc -enable-actor-data-race-checks
    ;;
  engine)
    (cd Engine/go && GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOPROXY=off go run -p "$WGEX_JOBS" -tags wgextest ./cmd/wgex-engine-test)
    ;;
  go-race)
    race_flags=(-race)
    [[ "${WGEX_GO_RACE_COUNT:-}" != 1 ]] || race_flags+=(-count=1)
    (cd Engine/go && GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOPROXY=off go test -p "$WGEX_JOBS" "${race_flags[@]}" ./...)
    peer_proxy="${GOPROXY:-https://proxy.golang.org,direct}"
    [[ "${WGEX_OFFLINE:-0}" != 1 ]] || peer_proxy=off
    (cd Tools/testpeer && GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY="$peer_proxy" go test -p "$WGEX_JOBS" "${race_flags[@]}" ./...)
    ;;
  fuzz)
    bash Tools/fuzz/run.sh
    ;;
  tools)
    bash Tools/lab/tests/run.sh
    ;;
  mac)
    ensure_project
    xcode build-for-testing WGEX-Mac 'generic/platform=macOS'
    echo "test: Mac test bundles built, nothing ran: they launch WGEX.app, so they belong in a lab guest, and no recipe runs them there yet"
    ;;
  ios)
    udid=""
    hosted_simulator iOS ensure || {
      echo "test: no WGEX iOS simulator device could be prepared" >&2
      exit 1
    }
    ensure_project
    xcode test WGEX-iOS "id=$udid" -only-testing:WGEXiOSUnitTests
    ;;
  smoke)
    udid=""
    hosted_simulator iOS ensure || {
      echo "test: no WGEX iOS simulator device could be prepared" >&2
      exit 1
    }
    ensure_project
    xcode test WGEX-iOS "id=$udid" -only-testing:WGEXiOSUITests/WGEXiOSSmokeTests -only-testing:WGEXiOSUITests/WGEXiOSFlowTests
    ;;
  screenshots)
    shots="$(build_root)/screenshots"
    rm -rf -- "$shots"
    mkdir -p "$shots"
    ensure_project
    export TEST_RUNNER_WGEX_SCREENSHOT_DIR="$shots"
    shots_run iphone-6.9in "iPhone 17 Pro Max" "iPhone 16 Pro Max"
    shots_run ipad-13in "iPad Pro 13-inch (M5)" "iPad Pro 13-inch (M4)"
    echo "screenshots: saved under $shots"
    find "$shots" -name '*.png' | sort
    ;;
  tv)
    ensure_project
    udid=""
    hosted_simulator tvOS ensure-if-installed && status=0 || status=$?
    if [[ "$status" == 0 ]]; then
      xcode test WGEX-TV "id=$udid"
    elif [[ "$status" == 4 ]]; then
      xcode build-for-testing WGEX-TV 'generic/platform=tvOS Simulator'
      echo "test: tvOS bundles built; no tvOS simulator runtime is installed (P0-11), so nothing ran"
    else
      echo "test: no WGEX tvOS simulator device could be prepared" >&2
      exit 1
    fi
    ;;
  *)
    if [[ -f "Packages/$what/Package.swift" ]]; then
      package_test "$what"
    else
      echo "test: unknown target $what (a package name, mac, ios, tv or all)" >&2
      exit 2
    fi
    ;;
esac
