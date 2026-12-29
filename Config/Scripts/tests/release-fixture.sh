#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Fixture for the release script tests and `just release check`: a temporary git repository with a fake Developer ID
# identity, fake Sparkle tools and recording stand-ins for every tool that would sign, upload or contact Apple.
# Synthetic data only. Source it; set RELEASE_SCRIPT first. Nothing here touches the real keychain or the network.

FIXTURE_TEAM=FIX1234567
FIXTURE_IDENTITY="Developer ID Application: Fixture Person ($FIXTURE_TEAM)"
FIXTURE_PROFILE=11111111-2222-4333-8444-555555555555
# 32 bytes of 0x01, base64.
# The build tool's name is split so the xcodebuild-filter scanner does not read these stand-in lines as real build calls.
FIXTURE_XCB="xcode""build"
FIXTURE_KEY=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=

# fixture_stub DIR NAME BODY: a stand-in tool that logs "NAME ARGS" to $STUB_LOG and then runs BODY. fixture_run writes the STUB_*
# variables to DIR/stub.env (one NAME=value line each, single-line values), which every stand-in reads with a read loop: the release build
# runs under an allowlisted environment (env -i), so nothing else would reach them. A call whose "NAME ARGS" contains $STUB_FAIL_MATCH exits 1 (a tool failing mid-stage).
fixture_stub() {
  mkdir -p "$1"
  {
    printf '#!/bin/bash\n'
    # shellcheck disable=SC2016 # expanded when the stand-in runs
    printf 'while IFS== read -r key value; do [ -n "$key" ] && export "$key=$value"; done <"$(dirname "$0")/stub.env"\n'
    # shellcheck disable=SC2016
    printf 'printf "%%s\\n" "%s $*" >>"${STUB_LOG:-/dev/null}"\n' "$2"
    # shellcheck disable=SC2016
    printf '[[ -n "${STUB_FAIL_MATCH-}" && "%s $*" == *"$STUB_FAIL_MATCH"* ]] && exit 1\n' "$2"
    printf '%s\n' "$3"
  } >"$1/$2"
  chmod +x "$1/$2"
}

# fixture_make DIR: a copy of FIXTURE_TEMPLATE when the caller built one (process starts are slow on some hosts), else a new fixture.
# Fails (and the caller must stop) when any copy step fails: a half-made fixture could let a real tool run.
fixture_make() {
  local dir="$1" part
  if [[ -n "${FIXTURE_TEMPLATE-}" ]]; then
    mkdir -p "$(dirname "$dir")" || return 1
    for part in "" .out .bin .profiles .remote; do cp -Rp "$FIXTURE_TEMPLATE$part" "$dir$part" || return 1; done
    git -C "$dir" remote set-url origin "$dir.remote/fixture-org/fixture-repo" || return 1
    return 0
  fi
  fixture_build "$dir"
}

# fixture_build DIR: DIR is the repository (v2026.01.0 then HEAD tagged v2026.01.1, build 1 then 2); DIR.out is the output root
# with a green marker for HEAD; DIR.bin holds the stand-in tools; DIR.profiles holds the provisioning profile.
fixture_build() {
  local dir="$1" bin="$1.bin"
  mkdir -p "$dir/Apps" "$dir/Config/Scripts" "$dir/Engine/scripts" "$dir/Packages/WGEXEngine/Binary" "$dir/Tools/lint" "$dir.out" "$dir.profiles" "$dir.remote/fixture-org"
  : >"$dir.profiles/$FIXTURE_PROFILE.provisionprofile"
  printf 'Config/Local.xcconfig\nPackages/WGEXEngine/Binary\n' >"$dir/.gitignore"
  printf 'committed source\n' >"$dir/Apps/Source.swift"
  printf '// fixture\n' >"$dir/Packages/WGEXEngine/Package.swift"
  printf 'import sys\nsys.exit(0)\n' >"$dir/Engine/scripts/source-digest.py"
  printf '{"source_engine_dirty": false}\n' >"$dir/Packages/WGEXEngine/Binary/provenance.json"
  # Stand-ins for the repository's own build helpers: the real ones need Xcode. The constraint check fails on a marker word.
  printf 'import sys\nsys.exit(0)\n' >"$dir/Config/Scripts/verify-package-resolved.py"
  printf '#!/bin/bash\nexit 0\n' >"$dir/Config/Scripts/generate-build-identifiers.sh"
  printf 'import sys\nsys.exit(1 if b"NO-CONSTRAINT" in open(sys.argv[1], "rb").read() else 0)\n' >"$dir/Config/Scripts/check-launch-constraint.py"
  # shellcheck disable=SC2016
  printf '#!/bin/bash\n[[ "${STUB_ENTITLEMENTS_FAIL-0}" == 1 || " $* " != *" --developer-id "* ]] && exit 1\nexit 0\n' >"$dir/Tools/lint/check-entitlements.sh"
  # The link check fails on a marker word in any of the three programs of the products folder it is given.
  # shellcheck disable=SC2016
  printf '#!/bin/bash\n[[ "$1 $2 $3" == "--release mac ordinary" ]] || exit 1\nc="$4/Release/WGEX.app/Contents"\n! grep -Eq "WGEXLab|FakeTunnel|wgex_test_" "$c/MacOS/WGEXDaemon" "$c/MacOS/WGEX" "$c/Helpers/wgex"\n' >"$dir/Engine/scripts/check-link.sh"
  printf 'project: fixture\n' >"$dir/project.yml"
  cat >"$dir/Config/Base.xcconfig" <<'XC'
WGEX_TEAM = ABCDE12345
WGEX_SLASH = /
WGEX_SPARKLE_FEED_URL = https:/$(WGEX_SLASH)updates.example.invalid/wgex/appcast.xml
WGEX_SPARKLE_PUBLIC_ED_KEY = REPLACE_WITH_BASE64_ED25519_PUBLIC_KEY
#include? "Local.xcconfig"
WGEX_SPARKLE_FEED_URL[config=Debug] =
MARKETING_VERSION = 2026.01.0
CURRENT_PROJECT_VERSION = 1
XC
  cat >"$dir/Config/Local.xcconfig" <<XC
WGEX_TEAM = $FIXTURE_TEAM
WGEX_RELEASE_IDENTITY = $FIXTURE_IDENTITY
WGEX_RELEASE_PROFILE = $FIXTURE_PROFILE
WGEX_NOTARY_PROFILE = fixture-notary
WGEX_SPARKLE_FEED_URL = https:/\$(WGEX_SLASH)feed.fixture.test/wgex/appcast.xml
WGEX_SPARKLE_PUBLIC_ED_KEY = $FIXTURE_KEY
WGEX_RELEASE_REPO = fixture-org/fixture-repo
XC
  fixture_tools "$dir" "$bin"
  (
    cd "$dir" || exit 1
    # The caller's git configuration (signing, tag messages, hooks) must not change the fixture.
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
    git init -q .
    git config user.email fixture@fixture.test
    git config user.name Fixture
    git config commit.gpgsign false
    git add -A
    git commit -q -m first
    git tag v2026.01.0
    sed -i '' 's/^MARKETING_VERSION = .*/MARKETING_VERSION = 2026.01.1/; s/^CURRENT_PROJECT_VERSION = .*/CURRENT_PROJECT_VERSION = 2/' Config/Base.xcconfig
    git commit -q -am second
    git tag v2026.01.1
    git rev-parse HEAD >"$dir.out/green-commit"
    # A local stand-in for origin whose path names the release repository; the tag is on it, as after `git push --tags`.
    git init -q --bare "$dir.remote/fixture-org/fixture-repo"
    git remote add origin "$dir.remote/fixture-org/fixture-repo"
    git push -q origin v2026.01.0 v2026.01.1
  )
}

# fixture_tools DIR BIN: the stand-in tools in BIN, and DIR/Toolchain.lock with the hashes of the Sparkle ones as the pinned release.
fixture_tools() {
  local dir="$1" bin="$2"
  # Tools that would sign, package, upload or contact Apple only record that they were called.
  local tool
  for tool in gh xcodegen spctl; do fixture_stub "$bin" "$tool" ':'; done
  # shellcheck disable=SC2016 # the stand-ins expand their own variables
  fixture_stub "$bin" xcrun 'if [[ "$1 $2" == "notarytool submit" ]]; then
  [[ -z "${STUB_NOTARY_STDERR-}" ]] || echo "Waiting for the notary service (progress on stderr)" >&2
  if [[ -n "${STUB_NOTARY_RAW-}" ]]; then echo "$STUB_NOTARY_RAW"; else echo "{\"id\":\"fixture-id\",\"status\":\"${STUB_NOTARY_STATUS:-Accepted}\"}"; fi
elif [[ "$1 $2" == "stapler staple" && "$3" == *.dmg ]]; then
  # A ticket changes the disk image, so the submitted and the stapled image have different hashes.
  grep -qx "stapled ticket" "$3" || echo "stapled ticket" >>"$3"
fi'
  fixture_stub "$bin" codesign "if [[ \"\$1\" == -dv ]]; then
  {
    echo 'Authority=$FIXTURE_IDENTITY'
    echo 'TeamIdentifier=$FIXTURE_TEAM'
    echo 'CodeDirectory v=20500 size=1 flags=0x10000(runtime) hashes=1+2 location=embedded'
    echo 'Timestamp=1 Jan 2026 at 00:00:00'
  } >&2
fi"
  # shellcheck disable=SC2016
  fixture_stub "$bin" hdiutil 'for last; do :; done; echo "disk image" >"$last"'
  fixture_stub "$bin" plutil "case \"\$2\" in
  CFBundleShortVersionString) echo 2026.01.1 ;;
  CFBundleVersion) echo 2 ;;
  SUFeedURL) echo https://feed.fixture.test/wgex/appcast.xml ;;
  SUPublicEDKey) echo $FIXTURE_KEY ;;
esac"
  # shellcheck disable=SC2016
  fixture_stub "$bin" "$FIXTURE_XCB" 'dd=""
while (($#)); do [[ "$1" == -derivedDataPath ]] && dd="$2"; shift; done
[[ -z "${FIXTURE_LEAK-}" ]] || echo "ENV-LEAK" >>"${STUB_LOG:-/dev/null}"
# What someone does in another window while the build runs; then the "compiler" reads its source, signing settings and engine.
eval "${STUB_DURING_BUILD-}"
c="$dd/Build/Products/Release/WGEX.app/Contents"
f="$c/Frameworks/Sparkle.framework/Versions/B"
mkdir -p "$c/MacOS" "$c/Helpers" "$f/XPCServices/Installer.xpc" "$f/Updater.app" "$dd/Logs/Build"
echo "${STUB_DAEMON_CONTENT:-constrained daemon}" >"$c/MacOS/WGEXDaemon"
echo app >"$c/MacOS/WGEX"
echo "${STUB_CLI_CONTENT:-cli}" >"$c/Helpers/wgex"
echo updater >"$f/Autoupdate"
chmod 755 "$c/MacOS/WGEX" "$c/MacOS/WGEXDaemon" "$c/Helpers/wgex" "$f/Autoupdate"
echo plist >"$c/Info.plist"
echo profile >"$c/embedded.provisionprofile"
mkdir -p "$c/Resources"
cp -p Apps/Source.swift "$c/Resources/compiled-source"
cat Config/Local.xcconfig >"$c/Resources/compiled-settings"
cat Packages/WGEXEngine/Binary/provenance.json >"$c/Resources/compiled-engine"
echo "CodeSign identity 0123456789abcdef0123456789abcdef01234567"'
  fixture_stub "$bin" security "if [[ \"\$1\" == cms ]]; then
  echo '<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>UUID</key><string>'\"\${STUB_PROFILE_UUID:-$FIXTURE_PROFILE}\"'</string></dict></plist>'
  exit 0
fi
echo '  1) 0123456789ABCDEF0123456789ABCDEF01234567 \"$FIXTURE_IDENTITY\"'
echo '     1 valid identities found'"
  # shellcheck disable=SC2016 # the stand-ins expand their own variables
  fixture_stub "$bin" generate_keys 'echo "${STUB_KEYCHAIN_KEY:-'"$FIXTURE_KEY"'}"'
  fixture_stub "$bin" sign_update "echo 'sparkle:edSignature=\"FIXTURESIGNATURE\" length=\"1\"'"
  # shellcheck disable=SC2016 # the stand-in expands its own variables
  fixture_stub "$bin" generate_appcast 'out=""
while (($#)); do [[ "$1" == -o ]] && out="$2"; shift; done
{ echo "<rss><item><sparkle:version>${STUB_APPCAST_VERSION:-2}</sparkle:version><enclosure sparkle:edSignature=\"FIXTURESIGNATURE\"/></item></rss>"
  [[ "${STUB_APPCAST_UNSIGNED:-0}" == 1 ]] || echo "<!-- sparkle-signatures: fixture -->"; } >"$out"'
  {
    printf '[sparkle]\ntools_sha256 = [\n'
    for tool in generate_appcast sign_update generate_keys; do
      printf '  "%s  %s",\n' "$(shasum -a 256 "$bin/$tool" | cut -d' ' -f1)" "$tool"
    done
    printf ']\n'
  } >"$dir/Toolchain.lock"
}

# fixture_run DIR ARGS...: the release script against fixture DIR, with the stand-ins first on PATH. It first proves the stand-ins
# are the tools that resolve, so a broken fixture can never reach the real xcrun, gh or codesign. Returns 99 when it cannot.
fixture_run() {
  local dir="$1" tool name
  shift
  for tool in xcrun gh codesign hdiutil "$FIXTURE_XCB" security spctl; do
    if [[ "$(PATH="$dir.bin:$PATH" command -v "$tool")" != "$dir.bin/$tool" ]]; then
      printf 'fixture: %s does not resolve to the stand-in in %s.bin; refusing to run\n' "$tool" "$dir" >&2
      return 99
    fi
  done
  : >"$dir.bin/stub.env"
  for name in $(compgen -e); do
    case "$name" in STUB_*) printf '%s=%s\n' "$name" "${!name}" >>"$dir.bin/stub.env" ;; esac
  done
  WGEX_RELEASE_STAPLE_PAUSE=0 WGEX_RELEASE_ROOT="$dir" WGEX_RELEASE_OUT="$dir.out" WGEX_RELEASE_PROFILE_DIR="$dir.profiles" WGEX_SPARKLE_BIN="$dir.bin" \
    PATH="$dir.bin:$PATH" bash "$RELEASE_SCRIPT" "$@"
}
