#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# `just build <mac|ios|ios-device|tv|all> [debug|release]` (plan 03 §7). Writes
# the build identifiers for the configuration first, regenerates the project when
# the project inputs changed (project.yml, or the source file set), and builds into $(build_root)/derived-data.
# iOS and tvOS build for the generic simulator destinations, which need the
# simulator SDK but no installed runtime.
# ios-device (M06-T09) builds WGEX-iOS Debug for generic/platform=iOS with
# Automatic development signing on the WGEX team, the restricted entitlements
# and the Debug bundle base, into $CLEAN_DEV_BUILDS. It only ever runs
# `xcodebuild build`: no archive, no export, no Developer ID or distribution
# identity or profile. `just install-ios-device <udid>` installs the result.
# ios-store archives WGEX-iOS in Release for the App Store or TestFlight: `just build ios-store release <TEAM_ID>`. The owner's
# Apple team is passed on the command line and the build is refused without it (Release.xcconfig signs ad hoc with empty
# entitlements, so a plain Xcode archive would carry no Network Extension, app group or keychain group). Automatic signing, the
# full entitlements and the team are set here, and the archive is checked for them. It only ever runs `xcodebuild archive`:
# no export and no upload; the owner validates and distributes the archive from Xcode's Organizer.
set -euo pipefail
for name in "${!WGEX_OWN_MAC_@}"; do
  echo "build: inherited $name is forbidden in ordinary builds" >&2
  exit 1
done
# shellcheck source=Config/Scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "$WGEX_ROOT"

platform="${1:?usage: build.sh <mac|ios|ios-device|ios-store|tv|all> [debug|release] [team-id for ios-store]}"
configuration="$(configuration_name "${2:-debug}")"
# A Release build never inherits the lab switch (by presence, as build-own-mac.sh does); Debug lab builds are unaffected.
if [[ "$configuration" == Release && -n "${WGEX_LAB_BUILD+x}" ]]; then
  echo "build: inherited WGEX_LAB_BUILD is forbidden in Release builds" >&2
  exit 1
fi

if [[ "$platform" == ios-device ]]; then
  # Refused before anything is generated or built.
  if [[ "$configuration" != Debug ]]; then
    echo "build: ios-device builds Debug only (Development signing); Release and distribution signing are out of scope" >&2
    exit 2
  fi
  if [[ "${CLEAN_DEV_BUILDS:-}" != /* ]]; then
    echo "build: ios-device needs an absolute CLEAN_DEV_BUILDS; signed products go only to routed build output" >&2
    exit 2
  fi
  device_root="$(build_root)"
  if [[ "$device_root" != "${CLEAN_DEV_BUILDS%/}"/* ]]; then
    echo "build: ios-device output $device_root is not under CLEAN_DEV_BUILDS ($CLEAN_DEV_BUILDS); unset WGEX_BUILD_ROOT or route it there" >&2
    exit 2
  fi
  device_team="$(xcconfig_value WGEX_TEAM "$configuration")"
fi

if [[ "$platform" == ios-store ]]; then
  # Refused before anything is generated or built.
  if [[ "$configuration" != Release ]]; then
    echo "build: ios-store archives Release only: just build ios-store release <TEAM_ID>" >&2
    exit 2
  fi
  store_team="${3:-}"
  if [[ ! "$store_team" =~ ^[A-Z0-9]{10}$ ]]; then
    echo "build: ios-store needs the owner's Apple developer team ID (ten letters and digits) as the third argument: just build ios-store release <TEAM_ID>. Nothing was built." >&2
    exit 2
  fi
  # The compiled Keychain group carries WGEX_TEAM: signed for another team, the app could not store a key.
  configured_team="$(xcconfig_value WGEX_TEAM "$configuration")"
  if [[ "$store_team" != "$configured_team" ]]; then
    echo "build: ios-store team $store_team is not the configured WGEX_TEAM; set WGEX_TEAM = $store_team in Config/Local.xcconfig. Nothing was built." >&2
    exit 2
  fi
fi

if [[ "$platform" == all ]]; then
  # Builds nothing itself: each platform's own run prepares, and the first failure stops the rest with its status.
  "$0" mac "$configuration"
  "$0" ios "$configuration"
  "$0" tv "$configuration"
  exit 0
fi

require_current_engine
configure_caches

ensure_project_generated
bash Config/Scripts/generate-build-identifiers.sh --configuration "$configuration"

build_one() { # build_one <scheme> <destination> <products-subdir> [xcodebuild arguments...]
  local scheme="$1" destination="$2" products="$3" codes label
  shift 3
  label="$scheme-build-$configuration"
  echo "build: $scheme ($configuration, $destination)"
  # The status is xcodebuild's own, never the filter's (M1-23).
  set +e
  xcodebuild build -jobs "$WGEX_JOBS" ${WGEX_XCODEBUILD_SANDBOX_FLAGS[@]+"${WGEX_XCODEBUILD_SANDBOX_FLAGS[@]}"} \
    -project WGEX.xcodeproj \
    -scheme "$scheme" \
    -configuration "$configuration" \
    -destination "$destination" \
    -onlyUsePackageVersionsFromResolvedFile -skipPackageUpdates \
    -derivedDataPath "$(derived_data)" ${@+"$@"} 2>&1 |
    xcodebuild_filter "$label"
  codes=("${PIPESTATUS[@]}")
  set -e
  xcodebuild_finish "$label" "${codes[0]}" "${codes[1]}" || return
  # What Xcode resolved must still be the reviewed Package.resolved (Sparkle revision, no other remote package).
  python3 -I -B Config/Scripts/verify-package-resolved.py --generated || return
  echo "build: $scheme -> $(derived_data)/Build/Products/$products"
  # The TV app has no About page, so it carries no WGEXEngineRevision.
  [[ "$scheme" == WGEX-TV ]] || assert_engine_revision "$(derived_data)/Build/Products/$products/WGEX.app"
}

# The store archive: Release, Automatic signing on the owner's team and the full entitlements, set here because the Release
# configuration itself signs ad hoc. Archives only; nothing is exported or uploaded.
archive_store() {
  local archive label="WGEX-iOS-archive-Release" codes
  archive="$(build_root)/ios-store/WGEX.xcarchive"
  rm -rf -- "$archive"
  echo "build: WGEX-iOS (Release archive, team $store_team)"
  set +e
  xcodebuild archive -jobs "$WGEX_JOBS" ${WGEX_XCODEBUILD_SANDBOX_FLAGS[@]+"${WGEX_XCODEBUILD_SANDBOX_FLAGS[@]}"} \
    -project WGEX.xcodeproj \
    -scheme WGEX-iOS \
    -configuration Release \
    -destination 'generic/platform=iOS' \
    -archivePath "$archive" \
    -onlyUsePackageVersionsFromResolvedFile -skipPackageUpdates \
    -derivedDataPath "$(derived_data)" \
    -allowProvisioningUpdates \
    CODE_SIGN_STYLE=Automatic \
    "DEVELOPMENT_TEAM=$store_team" \
    "CODE_SIGN_IDENTITY=Apple Development" \
    PROVISIONING_PROFILE_SPECIFIER= \
    WGEX_RESTRICTED_ENTITLEMENTS=YES 2>&1 |
    xcodebuild_filter "$label"
  codes=("${PIPESTATUS[@]}")
  set -e
  xcodebuild_finish "$label" "${codes[0]}" "${codes[1]}" || return
  python3 -I -B Config/Scripts/verify-package-resolved.py --generated || return
  assert_engine_revision "$archive/Products/Applications/WGEX.app" || return
  verify_store_entitlements "$archive/Products/Applications" || return
  python3 -I -B Tools/store/check.py archive "$archive/Products/Applications/WGEX.app" || return
  echo "build: archive -> $archive"
  echo "build: nothing was exported or uploaded. Validate and distribute the archive from Xcode (Window > Organizer)."
}

# The archived app and its tunnel must carry the restricted entitlements (an ad hoc archive carries none of them), and their
# Keychain and app groups must be the ones compiled in from the generated build identifiers.
verify_store_entitlements() { # verify_store_entitlements <Applications directory>
  local app="$1/WGEX.app" bundle entitlements key base team
  local identifiers=Packages/WGEXCore/Sources/WGEXCore/Generated/BuildIdentifiers.generated.swift
  base="$(sed -nE 's/^ *package static let bundleIDBase = "([^"]+)"$/\1/p' "$identifiers")"
  team="$(sed -nE 's/^ *package static let team = "([^"]+)"$/\1/p' "$identifiers")"
  if [[ -z "$base" || -z "$team" ]]; then
    echo "build: FAIL cannot read the compiled identifiers from $identifiers" >&2
    return 1
  fi
  for bundle in "$app" "$app/PlugIns/WGEXTunnel.appex"; do
    entitlements="$(codesign -d --entitlements - --xml "$bundle" 2>/dev/null || true)"
    for key in com.apple.developer.networking.networkextension com.apple.security.application-groups keychain-access-groups; do
      if [[ "$entitlements" != *"$key"* ]]; then
        echo "build: FAIL ${bundle#"$1"/} is signed without $key; the archive cannot store tunnels" >&2
        return 1
      fi
    done
    if ! python3 -I -c 'import plistlib, sys
entitlements = plistlib.loads(sys.stdin.buffer.read())
sys.exit(not (sys.argv[1] in entitlements["keychain-access-groups"] and
              sys.argv[2] in entitlements["com.apple.security.application-groups"]))' \
      "$team.$base" "group.$base" <<<"$entitlements" 2>/dev/null; then
      echo "build: FAIL ${bundle#"$1"/} is not signed for the compiled Keychain group $team.$base and app group group.$base" >&2
      return 1
    fi
  done
  echo "build: ok   archive carries the Network Extension, app group and keychain entitlements"
}

# The About pages read WGEXEngineRevision from the built app; an empty or unexpanded value fails the build.
assert_engine_revision() { # assert_engine_revision <app bundle>
  local app="$1" plist revision
  for plist in "$app/Contents/Info.plist" "$app/Info.plist"; do
    [[ -f "$plist" ]] || continue
    revision="$(plutil -extract WGEXEngineRevision raw -o - "$plist" 2>/dev/null || true)"
    if [[ ! "$revision" =~ ^[0-9a-f]{12}$ ]]; then
      echo "build: FAIL $plist has WGEXEngineRevision \"$revision\" (expected 12 hex characters from Engine/go/go.mod)" >&2
      return 1
    fi
    echo "build: ok   WGEXEngineRevision $revision"
    return 0
  done
  echo "build: FAIL no Info.plist found in $app to check WGEXEngineRevision" >&2
  return 1
}

case "$platform" in
  mac) build_one WGEX-Mac 'generic/platform=macOS' "$configuration" ;;
  ios) build_one WGEX-iOS 'generic/platform=iOS Simulator' "$configuration-iphonesimulator" ;;
  ios-device)
    # Command-line settings outrank Config/Signing-AdHoc.xcconfig, which Debug includes.
    build_one WGEX-iOS 'generic/platform=iOS' "$configuration-iphoneos" \
      -allowProvisioningUpdates \
      CODE_SIGN_STYLE=Automatic \
      "DEVELOPMENT_TEAM=$device_team" \
      "CODE_SIGN_IDENTITY=Apple Development" \
      PROVISIONING_PROFILE_SPECIFIER= \
      WGEX_RESTRICTED_ENTITLEMENTS=YES
    ;;
  ios-store) archive_store ;;
  tv)
    if ! grep -q 'tvOS' < <(xcrun simctl list runtimes); then
      echo "build: no tvOS simulator runtime installed (P0-11); building for the generic tvOS Simulator destination"
    fi
    build_one WGEX-TV 'generic/platform=tvOS Simulator' "$configuration-appletvsimulator"
    ;;
  *)
    echo "build: unknown platform $platform (expected mac, ios, ios-device, ios-store, tv or all)" >&2
    exit 2
    ;;
esac
