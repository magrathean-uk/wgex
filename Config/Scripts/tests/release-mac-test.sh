#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Tests for Config/Scripts/release-mac.sh: the safety rules (nothing is sent, signed or uploaded by default), stage order,
# placeholder refusal and version maths. All tools that could sign, upload or contact Apple are recording stand-ins.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
RELEASE_SCRIPT="$here/../release-mac.sh"
# Hermetic: no inherited WGEX_* or STUB_* name changes a result (the owner may have the send flag set in this terminal).
for name in $(compgen -e); do
  case "$name" in
    WGEX_BUILD_ROOT) ;;
    WGEX_* | STUB_*) unset "$name" ;;
  esac
done
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
TMPDIR="$(cd "${TMPDIR:-/tmp}" && pwd -P)"
scratch="$(mktemp -d "$TMPDIR/wgex-release-test.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
# shellcheck source=Config/Scripts/tests/release-fixture.sh
source "$here/release-fixture.sh"
# shellcheck source=Config/Scripts/release-mac.sh
source "$here/../release-mac.sh"

# One fixture is built; every case works on a copy.
mkdir -p "$scratch/template"
fixture_build "$scratch/template/repo"
FIXTURE_TEMPLATE="$scratch/template/repo"

passed=0
failed=0
fail_now() {
  printf '    %s\n' "$*"
  return 1
}
assert_eq() { [[ "$1" == "$2" ]] || fail_now "expected [$2], got [$1] ${3-}"; }
assert_has() { grep -Fq -- "$2" <<<"$1" || fail_now "expected to find: $2"$'\n'"in: $1"; }
assert_lacks() { ! grep -Fq -- "$2" <<<"$1" || fail_now "did not expect: $2"$'\n'"in: $1"; }
# fresh: a new fixture, its path in $fx and an empty call log in $STUB_LOG. Callers stop when it fails (`fresh || return 1`).
fresh() {
  local box
  box="$(mktemp -d "$scratch/case.XXXXXX")"
  fx="$box/repo"
  fixture_make "$fx" || fail_now "the fixture could not be made; nothing was run" || return 1
  export STUB_LOG="$box/calls.log"
  : >"$STUB_LOG"
}
calls() { cat "$STUB_LOG"; }
# The tools that sign, package, upload or contact Apple; the read-only keychain lookups are not among them.
acting_calls() { grep -E '^(xcrun|codesign|hdiutil|gh|xcodebuild|xcodegen|spctl|generate_appcast|sign_update) ' "$STUB_LOG" || true; }
test_case() {
  local name="$1"
  if ("$name"); then
    passed=$((passed + 1))
    printf 'ok    %s\n' "$name"
  else
    failed=$((failed + 1))
    printf 'FAIL  %s\n' "$name"
  fi
}

t_version_validity() {
  local v
  for v in 2026.12.0 2026.01.7 2027.03.120; do version_valid "$v" || fail_now "$v should be valid" || return 1; done
  for v in 2026.1.0 2026.13.0 2026.00.0 2026.12 2026.12.01 26.12.0 2026.12.0.1 v2026.12.0 2026.12.x ""; do
    ! version_valid "$v" || fail_now "$v should be invalid" || return 1
  done
}

t_version_order_is_numeric() {
  assert_eq "$(version_cmp 2026.12.10 2026.12.9)" 1 || return 1
  assert_eq "$(version_cmp 2027.01.0 2026.12.99)" 1 || return 1
  assert_eq "$(version_cmp 2026.02.0 2026.11.0)" -1 || return 1
  assert_eq "$(version_cmp 2026.12.3 2026.12.3)" 0 || return 1
}

t_next_version_and_future_months() {
  assert_eq "$(version_next 2026.12.0 2026.12)" 2026.12.1 || return 1
  assert_eq "$(version_next 2026.12.9 2026.12)" 2026.12.10 || return 1
  assert_eq "$(version_next 2026.12.4 2027.01)" 2027.01.0 || return 1
  version_not_after_month 2026.12.3 2026.12 || fail_now "same month is allowed" || return 1
  ! version_not_after_month 2062.12.0 2026.12 || fail_now "a future month must be refused"
}

t_placeholders_are_recognised() {
  local v
  for v in "" ABCDE12345 REPLACE_WITH_BASE64_ED25519_PUBLIC_KEY https://updates.example.invalid/wgex/appcast.xml \
    "Developer ID Application: Example Developer (ABCDE12345)" "Developer ID Application: Your Name (YOURTEAMID)" \
    OWNER/REPO "<notary profile>" YOUR_PROFILE; do
    is_placeholder "$v" || fail_now "[$v] should be a placeholder" || return 1
  done
  for v in FIX1234567 wgex-notary https://feed.wgex.test/appcast.xml "Developer ID Application: Ivan Todorov (K3J4N5P6Q7)"; do
    ! is_placeholder "$v" || fail_now "[$v] is not a placeholder" || return 1
  done
  valid_ed_key "$FIXTURE_KEY" || fail_now "a 32-byte key is valid" || return 1
  ! valid_ed_key "AQEBAQ==" || fail_now "a short key is invalid" || return 1
  ! valid_ed_key "REPLACE_WITH_BASE64_ED25519_PUBLIC_KEY" || fail_now "the placeholder is not a key"
}

t_preflight_passes_on_a_good_fixture() {
  fresh || return 1
  local output
  output="$(fixture_run "$fx" mac preflight 2>&1)" || fail_now "preflight failed: $output" || return 1
  assert_has "$output" "all checks passed for v2026.01.1"
}

# preflight_fails NAME MUTATION EXPECTED: apply MUTATION (a shell snippet run in the fixture repo) and expect a named failure.
preflight_fails() {
  local name="$1" mutate="$2" expected="$3" output
  fresh || return 1
  (cd "$fx" && eval "$mutate") >/dev/null 2>&1
  if output="$(fixture_run "$fx" mac preflight 2>&1)"; then
    fail_now "$name: preflight passed but must fail"
    return 1
  fi
  assert_has "$output" "FAIL  $expected" || return 1
  assert_has "$output" "nothing was built"
}

t_preflight_refuses_each_unsafe_state() {
  local sed_local="sed -i '' -e"
  preflight_fails "dirty tree" "echo x >> Config/Base.xcconfig" clean-tree || return 1
  preflight_fails "untagged commit" "git tag -d v2026.01.1" tag || return 1
  preflight_fails "tag on another commit" "git commit -q --allow-empty -m later" tag || return 1
  preflight_fails "build number not bumped" "$sed_local 's/^CURRENT_PROJECT_VERSION = .*/CURRENT_PROJECT_VERSION = 1/' Config/Base.xcconfig && git commit -qam b && git tag -f v2026.01.1" build-number || return 1
  preflight_fails "version not newer" "git tag v2026.01.2 HEAD~1" version || return 1
  # The first tag of this repository has no leading v: its version and build number are taken all the same.
  preflight_fails "version of a tag without a v" "git tag 2026.01.1 HEAD~1" version || return 1
  preflight_fails "build number of a tag without a v" "git tag -d v2026.01.0 && git tag 2026.01.0 HEAD~1 && $sed_local 's/^CURRENT_PROJECT_VERSION = .*/CURRENT_PROJECT_VERSION = 1/' Config/Base.xcconfig && git commit -qam b && git tag -f v2026.01.1" build-number || return 1
  preflight_fails "calendar format" "$sed_local 's/^MARKETING_VERSION = .*/MARKETING_VERSION = 2026.1.1/' Config/Base.xcconfig && git commit -qam b" version || return 1
  preflight_fails "stale green marker" "git commit -q --allow-empty -m later && git tag -f v2026.01.1" green || return 1
  preflight_fails "engine out of date" "printf 'import sys\nsys.exit(1)\n' > Engine/scripts/source-digest.py && git commit -qam e && git tag -f v2026.01.1" engine-current || return 1
  preflight_fails "engine built from uncommitted sources" "printf '{\"source_engine_dirty\": true}' > Packages/WGEXEngine/Binary/provenance.json" engine-current || return 1
  preflight_fails "placeholder team" "$sed_local 's/^WGEX_TEAM = .*/WGEX_TEAM = ABCDE12345/' Config/Local.xcconfig" team || return 1
  preflight_fails "identity missing from the keychain" "$sed_local 's/Fixture Person/Someone Else/' Config/Local.xcconfig" identity || return 1
  preflight_fails "placeholder identity" "$sed_local 's/Fixture Person/Example Developer/' Config/Local.xcconfig" identity || return 1
  preflight_fails "profile not installed" "rm -f \"\$PWD.profiles\"/*.provisionprofile" profile || return 1
  preflight_fails "no notary profile" "$sed_local '/WGEX_NOTARY_PROFILE/d' Config/Local.xcconfig" notary-profile || return 1
  preflight_fails "placeholder feed" "$sed_local '/WGEX_SPARKLE_FEED_URL/d' Config/Local.xcconfig" sparkle-feed || return 1
  preflight_fails "http feed" "$sed_local 's#https:/#http:/#' Config/Local.xcconfig" sparkle-feed || return 1
  preflight_fails "placeholder public key" "$sed_local '/WGEX_SPARKLE_PUBLIC_ED_KEY/d' Config/Local.xcconfig" sparkle-key || return 1
  preflight_fails "short public key" "$sed_local 's/^WGEX_SPARKLE_PUBLIC_ED_KEY = .*/WGEX_SPARKLE_PUBLIC_ED_KEY = AQEB/' Config/Local.xcconfig" sparkle-key || return 1
  preflight_fails "Sparkle tools of another release" "echo '# other' >>\"\$PWD.bin/sign_update\"" sparkle-tools || return 1
  preflight_fails "no Sparkle tool pins" "echo '[sparkle]' >Toolchain.lock && git commit -qam p && git tag -f v2026.01.1" sparkle-tools || return 1
  preflight_fails "no release repository" "$sed_local '/WGEX_RELEASE_REPO/d' Config/Local.xcconfig" release-repo || return 1
}

t_preflight_refuses_a_keychain_key_that_differs_from_the_public_key() {
  fresh || return 1
  local output
  if output="$(STUB_KEYCHAIN_KEY=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= fixture_run "$fx" mac preflight 2>&1)"; then
    fail_now "a different keychain key must fail"
    return 1
  fi
  assert_has "$output" "FAIL  sparkle-keychain"
}

t_green_refuses_a_run_that_would_skip_the_vulnerability_check() {
  fresh || return 1
  local output marker="$fx.out/green-commit"
  fixture_stub "$fx.bin" just ':'
  rm -f "$marker"
  if output="$(WGEX_OFFLINE=1 fixture_run "$fx" mac green 2>&1)"; then
    fail_now "green must refuse WGEX_OFFLINE"
    return 1
  fi
  assert_has "$output" "vulnerability check" || return 1
  assert_lacks "$(calls)" "just check" || return 1
  [[ ! -e "$marker" ]] || fail_now "an offline run was recorded as green" || return 1
  fixture_run "$fx" mac green >/dev/null 2>&1 || fail_now "a complete run must be recorded" || return 1
  assert_eq "$(cat "$marker")" "$(git -C "$fx" rev-parse HEAD)" || return 1
  assert_eq "$(calls)" "just check
just vendor-check" || return 1
  rm -f "$marker"
  if STUB_FAIL_MATCH="just vendor-check" fixture_run "$fx" mac green >/dev/null 2>&1; then
    fail_now "an edited vendored module must not be recorded as green"
    return 1
  fi
  [[ ! -e "$marker" ]] || fail_now "marker written after a failed check"
}

t_dry_run_of_every_stage_runs_nothing_and_keeps_order() {
  fresh || return 1
  local output headers
  output="$(fixture_run "$fx" mac all --dry-run 2>&1)" || fail_now "dry run failed: $output" || return 1
  headers="$(grep '^== ' <<<"$output" | tr '\n' '|')"
  assert_eq "$headers" "== preflight (dry run)|== build (dry run)|== package (dry run)|== notarise (dry run)|== appcast (dry run)|== publish (dry run)|" || return 1
  assert_eq "$(acting_calls)" "" "a tool ran during a dry run" || return 1
  [[ ! -e "$fx.out/2026.01.1" ]] || fail_now "a dry run created the version directory" || return 1
  assert_has "$output" "dry-run: codesign --verify --deep --strict --verbose=2" || return 1
  assert_has "$output" "check-launch-constraint.py" || return 1
  assert_has "$output" "check-entitlements.sh --configuration Release" || return 1
  assert_has "$output" "spctl --assess --type execute --verbose=4" || return 1
  assert_has "$output" "hdiutil create -volname WGEX" || return 1
  assert_has "$output" "xcrun notarytool submit $fx.out/2026.01.1/WGEX-2026.01.1.dmg --keychain-profile fixture-notary --wait --output-format json" || return 1
  assert_has "$output" "xcrun stapler staple" || return 1
  assert_has "$output" "generate_appcast --account wgex-release" || return 1
  assert_has "$output" "gh release create v2026.01.1" || return 1
  assert_lacks "$output" "--ed-key-file" || return 1
  # The signing settings are copied into the snapshot only where there are any, in a dry run as in a real one.
  assert_has "$output" "dry-run: cp $fx/Config/Local.xcconfig" || return 1
  rm "$fx/Config/Local.xcconfig"
  assert_lacks "$(fixture_run "$fx" mac build --dry-run 2>&1)" "dry-run: cp $fx/Config/Local.xcconfig"
}

V=2026.01.1

t_a_failed_preflight_stops_the_pipeline() {
  fresh || return 1
  (cd "$fx" && sed -i '' '/WGEX_SPARKLE_PUBLIC_ED_KEY/d' Config/Local.xcconfig)
  local output
  if output="$(fixture_run "$fx" mac 2>&1)"; then
    fail_now "must fail"
    return 1
  fi
  assert_has "$output" "== preflight" || return 1
  assert_lacks "$output" "== build" || return 1
  assert_eq "$(acting_calls)" ""
}

# Templates: a fixture taken to a stage once, copied for every case that starts there (process starts are slow on some hosts).
# make_template NAME COMMAND...: a new fixture, COMMAND run on it with the stand-ins (any owner flag in the environment applies).
make_template() {
  local name="$1" saved_log="${STUB_LOG-}"
  shift
  [[ -d "$scratch/$name/repo" ]] && return 0
  mkdir -p "$scratch/$name"
  fixture_make "$scratch/$name/repo" || return 1
  export STUB_LOG=/dev/null
  fixture_run "$scratch/$name/repo" "$@" >/dev/null 2>&1 || {
    fail_now "preparing the $name fixture failed"
    return 1
  }
  export STUB_LOG="$saved_log"
}
# fresh_from NAME: like fresh, from the template NAME.
fresh_from() {
  local saved="$FIXTURE_TEMPLATE" rc
  FIXTURE_TEMPLATE="$scratch/$1/repo"
  fresh
  rc=$?
  FIXTURE_TEMPLATE="$saved"
  return "$rc"
}
preflighted() { make_template preflighted mac preflight && fresh_from preflighted; }
# released: a fixture that went through every stage with the owner's flag (publish only printed its command).
released() { WGEX_RELEASE_SEND_TO_APPLE=$V make_template released mac; }

t_notarise_refuses_without_the_owners_flag_for_this_version() {
  fresh || return 1
  local value output status
  for value in unset 0 true yes "" 1 2026.01.0 2026.01.10; do
    if [[ "$value" == unset ]]; then
      output="$(fixture_run "$fx" mac notarise 2>&1)"
      status=$?
    else
      output="$(WGEX_RELEASE_SEND_TO_APPLE="$value" fixture_run "$fx" mac notarise 2>&1)"
      status=$?
    fi
    assert_eq "$status" 3 "flag [$value]" || return 1
    assert_has "$output" "WGEX_RELEASE_SEND_TO_APPLE=$V" || return 1
    assert_has "$output" "Nothing was sent" || return 1
    if [[ "$value" == 1 ]]; then assert_has "$output" "A bare 1 is not accepted" || return 1; fi
  done
  assert_eq "$(acting_calls)" "" "Apple tooling was called without the flag"
}

t_dry_run_notarise_says_what_a_real_run_needs() {
  fresh || return 1
  local output
  output="$(fixture_run "$fx" mac notarise --dry-run 2>&1)" || fail_now "$output" || return 1
  assert_has "$output" "refused unless the owner sets WGEX_RELEASE_SEND_TO_APPLE=$V"
}

# stage_dir: the version directory with a fake app, dmg and recorded checksums, as the package stage leaves them.
stage_dir() {
  local v="$fx.out/$V"
  mkdir -p "$v/WGEX.app/Contents"
  echo app >"$v/WGEX.app/Contents/marker"
  echo dmg >"$v/WGEX-$V.dmg"
  echo zip >"$v/WGEX-$V.zip"
  (cd "$v" && shasum -a 256 "WGEX-$V.dmg" "WGEX-$V.zip" >SHA256SUMS)
}
mark_notarised() { printf 'dmg %s\nzip %s\n' "$(sha_of "$fx.out/$V/WGEX-$V.dmg")" "$(sha_of "$fx.out/$V/WGEX-$V.zip")" >"$fx.out/$V/NOTARISED"; }

t_notarise_staples_only_after_acceptance() {
  fresh || return 1
  stage_dir
  local output v="$fx.out/$V"
  if output="$(WGEX_RELEASE_SEND_TO_APPLE=$V STUB_NOTARY_STATUS=Invalid fixture_run "$fx" mac notarise 2>&1)"; then
    fail_now "an Invalid result must fail"
    return 1
  fi
  assert_has "$output" "ended as \"Invalid\"" || return 1
  assert_lacks "$(calls)" "stapler" || return 1
  [[ ! -e "$v/NOTARISED" ]] || fail_now "marker written for an invalid submission" || return 1
  : >"$STUB_LOG"
  WGEX_RELEASE_SEND_TO_APPLE=$V fixture_run "$fx" mac notarise >/dev/null 2>&1 || fail_now "an Accepted result must pass" || return 1
  assert_eq "$(calls | awk '{print $1, $2, $3}')" "xcrun notarytool submit
xcrun stapler staple
xcrun stapler validate
xcrun stapler staple
xcrun stapler validate
spctl --assess --type
spctl --assess --type
codesign --verify --deep
xcrun stapler validate
spctl --assess --type" || return 1
  # NOTARISED names the files as they are after stapling: the DMG and the rebuilt, verified zip.
  assert_eq "$(marker_value "$v/NOTARISED" dmg)" "$(sha_of "$v/WGEX-$V.dmg")" || return 1
  assert_eq "$(marker_value "$v/NOTARISED" zip)" "$(sha_of "$v/WGEX-$V.zip")" || return 1
  (cd "$v" && shasum -a 256 -c SHA256SUMS >/dev/null 2>&1) || fail_now "SHA256SUMS does not describe the stapled files"
}

t_a_failed_staple_resumes_without_another_upload() {
  fresh || return 1
  stage_dir
  local output match v="$fx.out/$V"
  # The first staple is the disk image's, the second the app's, and the zip check comes last: a run can stop at each of them.
  for match in "stapler staple $v/stapled" "stapler staple $v/WGEX.app" "stapler validate $v/zip-check"; do
    if output="$(WGEX_RELEASE_SEND_TO_APPLE=$V STUB_FAIL_MATCH="$match" fixture_run "$fx" mac notarise 2>&1)"; then
      fail_now "[$match] a failed step must fail the stage"
      return 1
    fi
    [[ ! -e "$v/NOTARISED" ]] || fail_now "[$match] marker written after a failure" || return 1
  done
  assert_eq "$(calls | grep -c "stapler staple $v/stapled")" 7 "five tries, then one in each later run" || return 1
  output="$(WGEX_RELEASE_SEND_TO_APPLE=$V fixture_run "$fx" mac notarise 2>&1)" || fail_now "the resumed run must pass: $output" || return 1
  assert_has "$output" "submission fixture-id" || return 1
  assert_eq "$(calls | grep -c "notarytool submit")" 1 "the disk image was uploaded again" || return 1
  assert_eq "$(marker_value "$v/NOTARISED" dmg)" "$(sha_of "$v/WGEX-$V.dmg")" || return 1
  (cd "$v" && shasum -a 256 -c SHA256SUMS >/dev/null 2>&1) || fail_now "SHA256SUMS does not describe the stapled files" || return 1
  # A run that stopped just before NOTARISED left the stapled image in place; it is known as well.
  [[ "$(marker_value "$v/NOTARY-ACCEPTED" dmg)" != "$(marker_value "$v/NOTARY-ACCEPTED" stapled)" ]] ||
    fail_now "the fixture's stapled image is the submitted one" || return 1
  rm -f "$v/NOTARISED"
  WGEX_RELEASE_SEND_TO_APPLE=$V fixture_run "$fx" mac notarise >/dev/null 2>&1 || fail_now "the stapled image must be recognised" || return 1
  assert_eq "$(calls | grep -c "notarytool submit")" 1 || return 1
  echo tampered >>"$v/WGEX-$V.dmg"
  if output="$(WGEX_RELEASE_SEND_TO_APPLE=$V fixture_run "$fx" mac notarise 2>&1)"; then
    fail_now "another disk image must not pass as the accepted one"
    return 1
  fi
  assert_has "$output" "changed after Apple accepted it" || return 1
  assert_eq "$(calls | grep -c "notarytool submit")" 1
}

t_notarise_reads_only_stdout_and_never_resubmits_after_an_unreadable_result() {
  fresh || return 1
  stage_dir
  local output
  WGEX_RELEASE_SEND_TO_APPLE=$V STUB_NOTARY_STDERR=1 fixture_run "$fx" mac notarise >/dev/null 2>&1 || fail_now "a progress line on stderr must not break the result" || return 1
  : >"$STUB_LOG"
  rm -f "$fx.out/$V/NOTARISED" "$fx.out/$V/NOTARY-ACCEPTED"
  if output="$(WGEX_RELEASE_SEND_TO_APPLE=$V STUB_NOTARY_RAW='Error: surprise' fixture_run "$fx" mac notarise 2>&1)"; then
    fail_now "an unreadable result must fail"
    return 1
  fi
  assert_has "$output" "Error: surprise" || return 1
  assert_has "$output" "do NOT submit again" || return 1
  assert_has "$output" "notarytool history" || return 1
  assert_lacks "$(calls)" "stapler" || return 1
  [[ ! -e "$fx.out/$V/NOTARISED" ]] || fail_now "marker written for an unreadable result"
}

t_notarise_refuses_files_changed_since_packaging() {
  fresh || return 1
  stage_dir
  echo tampered >>"$fx.out/$V/WGEX-$V.dmg"
  local output
  if output="$(WGEX_RELEASE_SEND_TO_APPLE=$V fixture_run "$fx" mac notarise 2>&1)"; then
    fail_now "must fail"
    return 1
  fi
  assert_has "$output" "changed after the package stage" || return 1
  assert_lacks "$(calls)" "notarytool"
}

t_appcast_needs_the_notarised_files_uses_the_keychain_key_and_refuses_an_unsigned_feed() {
  fresh || return 1
  stage_dir
  local output v="$fx.out/$V"
  if output="$(fixture_run "$fx" mac appcast 2>&1)"; then
    fail_now "appcast before notarisation must fail"
    return 1
  fi
  assert_has "$output" "run the notarise stage first" || return 1
  mark_notarised
  if STUB_APPCAST_UNSIGNED=1 fixture_run "$fx" mac appcast >/dev/null 2>&1; then
    fail_now "an unsigned feed must fail"
    return 1
  fi
  [[ ! -e "$v/APPCAST-OK" ]] || fail_now "marker written for an unsigned feed" || return 1
  fixture_run "$fx" mac appcast >/dev/null 2>&1 || fail_now "a signed appcast must pass" || return 1
  assert_eq "$(marker_value "$v/APPCAST-OK" zip)" "$(sha_of "$v/WGEX-$V.zip")" || return 1
  assert_eq "$(marker_value "$v/APPCAST-OK" appcast)" "$(sha_of "$v/appcast/appcast.xml")" || return 1
  assert_has "$(calls)" "generate_appcast --account wgex-release --download-url-prefix https://github.com/fixture-org/fixture-repo/releases/download/v$V/" || return 1
  assert_lacks "$(calls)" "ed-key-file" || return 1
  assert_has "$(calls)" "sign_update --account wgex-release $v/WGEX-$V.zip" || return 1
  [[ -e "$v/appcast/WGEX-$V.zip" && ! -e "$v/appcast/WGEX-$V.dmg" ]] || fail_now "the feed must offer the zip" || return 1
  WGEX_RELEASE_SERVE_DMG=1 fixture_run "$fx" mac appcast >/dev/null 2>&1 || fail_now "a feed with the disk image must pass" || return 1
  assert_has "$(calls)" "sign_update --account wgex-release $v/WGEX-$V.dmg" || return 1
  [[ -e "$v/appcast/WGEX-$V.dmg" && ! -e "$v/appcast/WGEX-$V.zip" ]] || fail_now "the feed must offer the disk image alone" || return 1
  # A zip rebuilt after notarisation is not the notarised zip: no new appcast is signed for it, and the old one is withdrawn.
  echo rebuilt >>"$v/WGEX-$V.zip"
  if output="$(fixture_run "$fx" mac appcast 2>&1)"; then
    fail_now "a zip that changed since notarisation must be refused"
    return 1
  fi
  assert_has "$output" "changed since NOTARISED was written" || return 1
  [[ ! -e "$v/APPCAST-OK" ]] || fail_now "the old appcast marker survived"
}

t_a_publish_flag_on_another_stage_is_refused() {
  fresh || return 1
  local output
  if output="$(fixture_run "$fx" mac build --publish 2>&1)"; then
    fail_now "--publish on build must be refused"
    return 1
  fi
  assert_has "$output" "--publish applies to the publish stage only" || return 1
  assert_eq "$(acting_calls)" ""
}

t_all_stops_at_notarise_without_the_owners_flag() {
  preflighted || return 1
  local output status=0
  output="$(fixture_run "$fx" mac 2>&1)" || status=$?
  assert_eq "$status" 3 "exit status of a passing preflight, build and package, then notarise without the flag" || return 1
  assert_has "$output" "== package" || return 1
  assert_has "$output" "stopped: stage notarise" || return 1
  assert_lacks "$output" "== appcast" || return 1
  assert_has "$(calls)" "hdiutil create" || return 1
  assert_lacks "$(calls)" "notarytool" || return 1
  assert_lacks "$(calls)" "gh " || return 1
  assert_lacks "$(calls)" "generate_appcast" || return 1
  [[ ! -e "$fx.out/$V/NOTARISED" ]] || fail_now "NOTARISED exists without a notarisation"
}

# stops_at STAGE MATCH LATER: `all` (with the owner flag) while the tool call matching MATCH fails must stop at STAGE: no LATER stage
# header and no NOTARISED marker.
stops_at() {
  local stage="$1" match="$2" later="$3" output status=0
  preflighted || return 1
  output="$(WGEX_RELEASE_SEND_TO_APPLE=$V STUB_FAIL_MATCH="$match" fixture_run "$fx" mac 2>&1)" || status=$?
  ((status != 0)) || fail_now "[$match] failing in $stage must fail the run" || return 1
  assert_has "$output" "stopped: stage $stage" "[$match]" || return 1
  assert_lacks "$output" "== $later" "[$match]" || return 1
  [[ ! -e "$fx.out/$V/NOTARISED" ]] || fail_now "[$match] NOTARISED exists" || return 1
}

t_all_stops_at_the_first_failing_command_of_any_stage() {
  stops_at build "xcodegen" package || return 1
  stops_at build "codesign --force" package || return 1
  stops_at build "codesign --verify" package || return 1
  stops_at package "hdiutil create" notarise || return 1
  stops_at notarise "xcrun stapler staple" appcast || return 1
  [[ ! -e "$fx.out/$V/NOTARISED" ]] || fail_now "NOTARISED written after a failed staple" || return 1
  assert_lacks "$(calls)" "generate_appcast"
}

t_build_refuses_a_forbidden_environment_and_an_unchecked_commit() {
  fresh || return 1
  local name output
  if output="$(fixture_run "$fx" mac build 2>&1)"; then
    fail_now "build without a passed preflight must fail"
    return 1
  fi
  assert_has "$output" "preflight has not passed" || return 1
  for name in WGEX_ENGINE_TEST_SUPPORT WGEX_OWN_MAC_BUILD WGEX_OWN_MAC_SIGNING SWIFTPM_MIRROR_CONFIG XCODE_XCCONFIG_FILE; do
    if output="$(
      export "$name=0"
      fixture_run "$fx" mac build 2>&1
    )"; then
      fail_now "$name must refuse the build"
      return 1
    fi
    assert_has "$output" "$name is set" || return 1
  done
  assert_eq "$(acting_calls)" "" "a tool ran for a refused build" || return 1
  fixture_run "$fx" mac preflight >/dev/null 2>&1 || fail_now "preflight failed" || return 1
  (cd "$fx" && echo x >>Config/Base.xcconfig)
  if output="$(fixture_run "$fx" mac build 2>&1)"; then
    fail_now "a tree edited after preflight must fail"
    return 1
  fi
  assert_has "$output" "tree is not clean" || return 1
  (cd "$fx" && git checkout -q Config/Base.xcconfig && git commit -q --allow-empty -m later)
  if output="$(fixture_run "$fx" mac build 2>&1)"; then
    fail_now "a commit made after preflight must fail"
    return 1
  fi
  assert_has "$output" "preflight checked" || return 1
  assert_eq "$(acting_calls)" ""
}

t_build_binds_to_the_commit_hides_hashes_and_spares_the_environment() {
  preflighted || return 1
  local output v="$fx.out/$V" mode
  output="$(FIXTURE_LEAK=1 fixture_run "$fx" mac build 2>&1)" || fail_now "build failed: $output" || return 1
  assert_eq "$(cat "$v/BUILD-COMMIT")" "$(git -C "$fx" rev-parse HEAD)" || return 1
  assert_lacks "$(calls)" "ENV-LEAK" "the build inherited the caller's environment" || return 1
  assert_lacks "$(calls)" "spctl" "build contacted Gatekeeper before notarisation" || return 1
  assert_has "$(calls)" "-disableAutomaticPackageResolution" || return 1
  assert_has "$(calls)" "codesign --verify --deep --strict" || return 1
  assert_lacks "$output" "0123456789abcdef0123456789abcdef01234567" "a certificate hash was printed" || return 1
  [[ ! -e "$v/derived-data/Logs/Build" ]] || fail_now "build logs were left behind" || return 1
  mode="$(stat -f %Lp "$v/WGEX.app/Contents/Info.plist")"
  assert_eq "$mode" 644 "the shipped bundle must be readable by other accounts" || return 1
  assert_eq "$(stat -f %Lp "$v")" 700 "the release folder stays private"
}

# shellcheck disable=SC2016 # the edits are snippets that the stand-in compiler runs
t_an_edit_in_the_checkout_during_the_build_does_not_reach_the_product() {
  preflighted || return 1
  local output v="$fx.out/$V" built settings engine
  settings="$(cat "$fx/Config/Local.xcconfig")"
  engine="$(cat "$fx/Packages/WGEXEngine/Binary/provenance.json")"
  output="$(STUB_DURING_BUILD="cd '$fx' && echo edited >>Apps/Source.swift && echo edited >>Config/Local.xcconfig && echo edited >>Packages/WGEXEngine/Binary/provenance.json && cd \"\$OLDPWD\"" \
    fixture_run "$fx" mac build 2>&1)" || fail_now "build failed: $output" || return 1
  built="$v/WGEX.app/Contents/Resources"
  assert_has "$(cat "$fx/Apps/Source.swift")" "edited" "the test made no edit" || return 1
  assert_eq "$(cat "$built/compiled-source")" "$(git -C "$fx" show "$(cat "$v/BUILD-COMMIT"):Apps/Source.swift")" || return 1
  assert_eq "$(cat "$built/compiled-settings")" "$settings" || return 1
  assert_eq "$(cat "$built/compiled-engine")" "$engine" || return 1
  assert_eq "$(stat -f %Lp "$built/compiled-source")" 644 "a resource must be readable by other accounts" || return 1
  [[ ! -e "$v/source" ]] || fail_now "the snapshot, with its copy of the signing settings, was left behind"
}

# shellcheck disable=SC2016 # the edits are snippets that the stand-in compiler runs
t_a_snapshot_that_is_not_the_checked_commit_is_not_recorded() {
  local edit output
  for edit in 'echo edited >>Apps/Source.swift' 'echo new >Apps/New.swift' 'git -c user.name=f -c user.email=f@fixture.test commit -q --allow-empty -m later'; do
    preflighted || return 1
    if output="$(STUB_DURING_BUILD="$edit" fixture_run "$fx" mac build 2>&1)"; then
      fail_now "[$edit] a build whose own source changed must fail"
      return 1
    fi
    assert_has "$output" "source snapshot" "[$edit]" || return 1
    [[ ! -e "$fx.out/$V/BUILD-COMMIT" ]] || fail_now "[$edit] build recorded as finished" || return 1
  done
}

t_build_refuses_an_engine_replaced_after_preflight() {
  preflighted || return 1
  local output
  printf '{"source_engine_dirty": true}\n' >"$fx/Packages/WGEXEngine/Binary/provenance.json"
  if output="$(fixture_run "$fx" mac build 2>&1)"; then
    fail_now "an engine built from uncommitted sources must stop the build"
    return 1
  fi
  assert_has "$output" "the engine was built from uncommitted sources" || return 1
  assert_eq "$(acting_calls)" ""
}

t_a_failed_product_check_stops_the_build() {
  local case assign expected output
  for case in "STUB_DAEMON_CONTENT=NO-CONSTRAINT|lost its parent launch constraint" \
    "STUB_DAEMON_CONTENT=WGEXLabHooks|lab or test symbols" \
    "STUB_CLI_CONTENT=wgex_test_ping|lab or test symbols" \
    "STUB_ENTITLEMENTS_FAIL=1|check-entitlements.sh" \
    "STUB_PROFILE_UUID=99999999-8888-4777-8666-555555555555|not WGEX_RELEASE_PROFILE"; do
    assign="${case%%|*}"
    expected="${case#*|}"
    preflighted || return 1
    if output="$(
      export "${assign?}"
      fixture_run "$fx" mac build 2>&1
    )"; then
      fail_now "[$assign] must stop the build"
      return 1
    fi
    assert_has "$output" "$expected" "[$assign]" || return 1
    [[ ! -e "$fx.out/$V/BUILD-COMMIT" ]] || fail_now "[$assign] build recorded as finished" || return 1
  done
}

t_package_refuses_a_bundle_other_accounts_cannot_read() {
  preflighted || return 1
  fixture_run "$fx" mac build >/dev/null 2>&1 || fail_now "build failed" || return 1
  chmod 600 "$fx.out/$V/WGEX.app/Contents/Info.plist"
  local output
  if output="$(fixture_run "$fx" mac package 2>&1)"; then
    fail_now "a private bundle must not be packaged"
    return 1
  fi
  assert_has "$output" "cannot read" || return 1
  assert_lacks "$(calls)" "hdiutil"
}

t_launch_constraint_check_reads_the_signature_slot() {
  local dir="$scratch/macho" tool="$here/../check-launch-constraint.py"
  mkdir -p "$dir"
  python3 -I -c 'import struct, sys
def macho(slot):
    blob = struct.pack(">II", 0xFADE8181, 16) + bytes(8)
    sig = struct.pack(">III", 0xFADE0CC0, 20 + len(blob), 1) + struct.pack(">II", slot, 20) + blob
    head = bytes.fromhex("cffaedfe") + struct.pack("<IIIIII", 0x0100000C, 0, 2, 1, 16, 0) + bytes(4)
    cmd = struct.pack("<IIII", 0x1D, 16, 64, len(sig))
    return head + cmd + bytes(64 - len(head) - len(cmd)) + sig
open(sys.argv[1] + "/with", "wb").write(macho(9))
open(sys.argv[1] + "/other-slot", "wb").write(macho(8))
open(sys.argv[1] + "/text", "wb").write(b"not a Mach-O")' "$dir" || return 1
  python3 -I "$tool" "$dir/with" >/dev/null 2>&1 || fail_now "a daemon with the parent constraint slot must pass" || return 1
  ! python3 -I "$tool" "$dir/other-slot" >/dev/null 2>&1 || fail_now "a signature without the slot must fail" || return 1
  ! python3 -I "$tool" "$dir/text" >/dev/null 2>&1 || fail_now "a file that is not a Mach-O must fail"
}

t_publish_is_owner_only_and_runs_once_with_both_flags() {
  released || return 1
  fresh_from released || return 1
  local output status=0
  output="$(fixture_run "$fx" mac publish 2>&1)" || fail_now "$output" || return 1
  assert_has "$output" "gh release create v$V" || return 1
  assert_has "$output" "--draft" || return 1
  assert_has "$output" "not run. Add --publish" || return 1
  # Installed copies read the feed: it may name this release only once its archive can be downloaded.
  assert_has "$output" "until then keep the previous feed at the feed URL (https://feed.fixture.test/wgex/appcast.xml). Publish the draft, check that the archive downloads, and only then serve the new feed there: the unedited appcast.xml, or after a stolen key its re-signed copy" || return 1
  assert_lacks "$(calls)" "gh " || return 1
  output="$(fixture_run "$fx" mac publish --publish 2>&1)" || status=$?
  assert_eq "$status" 3 "--publish without the owner's variable" || return 1
  assert_has "$output" "WGEX_RELEASE_PUBLISH=$V" || return 1
  output="$(WGEX_RELEASE_PUBLISH=1 fixture_run "$fx" mac publish --publish 2>&1)" && status=0 || status=$?
  assert_eq "$status" 3 "a bare 1" || return 1
  assert_has "$output" "A bare 1 is not accepted" || return 1
  WGEX_RELEASE_PUBLISH=$V fixture_run "$fx" mac publish >/dev/null 2>&1 || fail_now "the variable alone must only print" || return 1
  assert_lacks "$(calls)" "gh " || return 1
  WGEX_RELEASE_PUBLISH=$V fixture_run "$fx" mac publish --publish >/dev/null 2>&1 || fail_now "both flags must publish" || return 1
  assert_eq "$(calls | grep -c "^gh release create v$V")" 1
}

# publish_refused NAME MUTATION EXPECTED: after a complete release, MUTATION (run in the fixture repository) must make publish refuse.
publish_refused() {
  local name="$1" mutate="$2" expected="$3" output v remote
  released || return 1
  fresh_from released || return 1
  v="$fx.out/$V"
  # shellcheck disable=SC2034 # used by the mutation snippets
  remote="$fx.remote/fixture-org/fixture-repo"
  (cd "$fx" && eval "$mutate") >/dev/null 2>&1
  if output="$(WGEX_RELEASE_PUBLISH=$V fixture_run "$fx" mac publish --publish 2>&1)"; then
    fail_now "$name: publish must refuse"
    return 1
  fi
  assert_has "$output" "$expected" "$name" || return 1
  assert_lacks "$(calls)" "gh release" "$name"
}

# shellcheck disable=SC2016 # the mutations are snippets evaluated inside publish_refused
t_publish_refuses_stale_or_mismatched_artefacts() {
  publish_refused "package run again after notarisation" 'fixture_run "$fx" mac package' "not both completed" || return 1
  [[ ! -e "$fx.out/$V/NOTARY-ACCEPTED" ]] || fail_now "a new disk image is still marked as accepted by Apple" || return 1
  publish_refused "build run again after notarisation" 'fixture_run "$fx" mac build' "not both completed" || return 1
  publish_refused "zip changed" 'echo x >>"$v/WGEX-$V.zip"' "changed since NOTARISED" || return 1
  publish_refused "dmg changed" 'echo x >>"$v/WGEX-$V.dmg"' "changed since NOTARISED" || return 1
  publish_refused "appcast edited" 'echo "<!-- edited -->" >>"$v/appcast/appcast.xml"' "changed since APPCAST-OK" || return 1
  publish_refused "origin whose name only starts with the release repository" 'mv "$remote" "$remote-fork" && git remote set-url origin "$remote-fork"' "is not WGEX_RELEASE_REPO" || return 1
  publish_refused "local tag moved" 'git tag -f v$V HEAD~1' "local tag" || return 1
  publish_refused "tag missing on origin" 'git -C "$remote" tag -d v$V' "not on origin" || return 1
  publish_refused "origin tag on another commit" 'git -C "$remote" update-ref refs/tags/v$V "$(git rev-parse HEAD~1)"' "remote tag" || return 1
}

for t in t_version_validity t_version_order_is_numeric t_next_version_and_future_months t_placeholders_are_recognised \
  t_preflight_passes_on_a_good_fixture t_preflight_refuses_each_unsafe_state \
  t_preflight_refuses_a_keychain_key_that_differs_from_the_public_key \
  t_green_refuses_a_run_that_would_skip_the_vulnerability_check t_a_failed_staple_resumes_without_another_upload \
  t_dry_run_of_every_stage_runs_nothing_and_keeps_order \
  t_a_failed_preflight_stops_the_pipeline t_notarise_refuses_without_the_owners_flag_for_this_version \
  t_dry_run_notarise_says_what_a_real_run_needs t_notarise_staples_only_after_acceptance \
  t_notarise_reads_only_stdout_and_never_resubmits_after_an_unreadable_result t_notarise_refuses_files_changed_since_packaging \
  t_appcast_needs_the_notarised_files_uses_the_keychain_key_and_refuses_an_unsigned_feed t_a_publish_flag_on_another_stage_is_refused \
  t_all_stops_at_notarise_without_the_owners_flag t_all_stops_at_the_first_failing_command_of_any_stage \
  t_build_refuses_a_forbidden_environment_and_an_unchecked_commit t_build_binds_to_the_commit_hides_hashes_and_spares_the_environment \
  t_an_edit_in_the_checkout_during_the_build_does_not_reach_the_product \
  t_a_snapshot_that_is_not_the_checked_commit_is_not_recorded t_build_refuses_an_engine_replaced_after_preflight \
  t_a_failed_product_check_stops_the_build t_package_refuses_a_bundle_other_accounts_cannot_read \
  t_launch_constraint_check_reads_the_signature_slot t_publish_is_owner_only_and_runs_once_with_both_flags \
  t_publish_refuses_stale_or_mismatched_artefacts; do
  test_case "$t"
done
printf 'release tests: %d passed, %d failed\n' "$passed" "$failed"
((failed == 0))
