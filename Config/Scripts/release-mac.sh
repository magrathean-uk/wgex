#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Mac release pipeline (docs/release.md, ADR-020, docs/updates.md):
#   release-mac.sh mac [STAGE] [--dry-run] [--publish]   STAGE: preflight build package notarise appcast publish green all
#   release-mac.sh check                                 every stage in dry-run, a fake-identity preflight and the shell tests
#   release-mac.sh next-version [YYYY.MM]                the next calendar version after the one in Config/Base.xcconfig
# Each stage runs alone. --dry-run prints exactly what the stage would run and runs none of it. Nothing is uploaded,
# notarised or sent to Apple unless the owner asks for it in their own terminal: `notarise` refuses unless
# WGEX_RELEASE_SEND_TO_APPLE equals the version being sent, and `publish` only prints its command unless --publish is given
# AND WGEX_RELEASE_PUBLISH equals that version. (build and package do use Apple's timestamp service: docs/release.md.)
# Every stage runs with errexit on, also under `all`; the checks that matter (codesign, stapler, spctl, hashes) also end in
# `|| die`. Written for bash 3.2 (Toolchain.lock [shell]).
# Source it (tests do) to use the functions; it runs main only when executed.

STAGES=(preflight build package notarise appcast publish)
DRY=0
PUBLISH=0

say() { printf 'release: %s\n' "$*"; }
die() {
  printf 'release: %s\n' "$*" >&2
  exit 1
}

# quote CMD...: the command as a shell would need it typed.
quote() {
  local out="" word
  for word in "$@"; do out+="$(printf '%q' "$word") "; done
  printf '%s' "${out% }"
}

# run CMD...: print the command; in a dry run that is all.
run() {
  if ((DRY)); then
    printf 'dry-run: %s\n' "$(quote "$@")"
    return 0
  fi
  printf '+ %s\n' "$(quote "$@")"
  "$@"
}

# run_pub CMD...: like run, under umask 022. The shipped bundle, the DMG and the zip must be readable by every account on the Mac
# that installs them; the release folder and the evidence files stay private (umask 077 for the rest of the script).
run_pub() {
  if ((DRY)); then
    printf 'dry-run: (umask 022; %s)\n' "$(quote "$@")"
    return 0
  fi
  printf '+ (umask 022; %s)\n' "$(quote "$@")"
  (
    umask 022
    "$@"
  )
}

# run_to FILE CMD...: run with stdout and stderr captured in FILE (and shown). Returns the command's status.
run_to() {
  local file="$1" status=0
  shift
  if ((DRY)); then
    printf 'dry-run: %s > %s 2>&1\n' "$(quote "$@")" "$(quote "$file")"
    return 0
  fi
  printf '+ %s > %s\n' "$(quote "$@")" "$(quote "$file")"
  "$@" >"$file" 2>&1 || status=$?
  cat "$file"
  return "$status"
}

# run_split OUT ERR CMD...: stdout to OUT and stderr to ERR (both shown afterwards). Returns the command's status.
run_split() {
  local out_file="$1" err_file="$2" status=0
  shift 2
  if ((DRY)); then
    printf 'dry-run: %s > %s 2> %s\n' "$(quote "$@")" "$(quote "$out_file")" "$(quote "$err_file")"
    return 0
  fi
  printf '+ %s > %s 2> %s\n' "$(quote "$@")" "$(quote "$out_file")" "$(quote "$err_file")"
  "$@" >"$out_file" 2>"$err_file" || status=$?
  cat "$err_file" >&2
  cat "$out_file"
  return "$status"
}

# sha_of FILE: the sha256 of a file (dies when it cannot be read).
sha_of() {
  local sum
  sum="$(shasum -a 256 "$1")" || die "cannot hash $1"
  printf '%s' "${sum%% *}"
}

# plan TEXT: a dry-run line for a check or step that is not one external command.
plan() { printf 'dry-run: %s\n' "$*"; }

# ---- calendar versions: YYYY.MM.N ------------------------------------------------------------------------------------------

# version_valid V: YYYY.MM.N with a two-digit month 01-12 and an N without leading zeros.
version_valid() {
  local re='^20[0-9][0-9]\.(0[1-9]|1[0-2])\.(0|[1-9][0-9]*)$'
  [[ "${1-}" =~ $re ]]
}

# version_cmp A B: prints -1, 0 or 1 comparing year, month and N as numbers (so 2026.12.10 is after 2026.12.9).
version_cmp() {
  local a b i x y
  IFS=. read -r -a a <<<"$1"
  IFS=. read -r -a b <<<"$2"
  for i in 0 1 2; do
    x=$((10#${a[$i]}))
    y=$((10#${b[$i]}))
    if ((x < y)); then
      echo -1
      return 0
    elif ((x > y)); then
      echo 1
      return 0
    fi
  done
  echo 0
}

# version_next CURRENT YYYY.MM: the release after CURRENT made in month YYYY.MM.
version_next() {
  local current="$1" month="$2" n
  if [[ "${current%.*}" == "$month" ]]; then
    n="${current##*.}"
    printf '%s.%d\n' "$month" $((10#$n + 1))
  else
    printf '%s.0\n' "$month"
  fi
}

# version_not_after_month V YYYY.MM: fails for a version whose month is still in the future (a typo such as 2062.12.0).
version_not_after_month() {
  [[ "$(version_cmp "${1%.*}.0" "$2.0")" != 1 ]]
}

# ---- placeholders ----------------------------------------------------------------------------------------------------------

# is_placeholder VALUE: empty, or one of the stand-ins this repository ships (ABCDE12345, REPLACE_WITH_*, *.invalid, OWNER/REPO,
# the example identity, <angle brackets>). Words such as "todo" or "example" inside a real name are not placeholders.
is_placeholder() {
  local value="${1-}"
  [[ -z "$value" ]] && return 0
  case "$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]')" in
    replace_with_* | replace-with-* | your_* | *yourteamid* | *"(abcde12345)" | *.invalid | *.invalid/* | *.invalid:* | abcde12345 | owner/repo | *'<'*'>'*) return 0 ;;
  esac
  return 1
}

# valid_ed_key K: base64 text of exactly 32 bytes (a Sparkle EdDSA public key).
valid_ed_key() {
  local re='^[A-Za-z0-9+/]{43}=$'
  [[ "${1-}" =~ $re ]]
}

# ---- configuration -----------------------------------------------------------------------------------------------------------

# xc_table FILE...: every unconditional `NAME = value` assignment as "NAME<TAB>value", the last one winning (conditional
# [config=...] lines never match). One awk for the whole file set: process starts are the slow part of this script.
xc_table() {
  awk '
    { sub(/\r$/, "") }
    /^[ \t]*\/\// { next }
    match($0, /^[ \t]*[A-Za-z0-9_]+[ \t]*=/) {
      name = substr($0, 1, RLENGTH - 1); gsub(/[ \t]/, "", name)
      v = substr($0, RLENGTH + 1); sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v); val[name] = v
    }
    END { for (name in val) printf "%s\t%s\n", name, val[name] }' "$@"
}

# xc_find TABLE NAME: the value into REPLY (empty when unset).
xc_find() {
  local k v
  REPLY=""
  while IFS=$'\t' read -r k v; do
    if [[ "$k" == "$2" ]]; then
      REPLY="$v"
      return 0
    fi
  done <<<"$1"
}

# xc_get NAME: the value from Config/Base.xcconfig then the git-ignored Config/Local.xcconfig, with $(OTHER) expanded.
xc_get() {
  local value ref needle i=0 re='\$\(([A-Za-z0-9_]+)\)'
  xc_find "$XC_TABLE" "$1"
  value="$REPLY"
  while [[ "$value" =~ $re ]] && ((i < 8)); do
    ref="${BASH_REMATCH[1]}"
    needle="\$($ref)"
    xc_find "$XC_TABLE" "$ref"
    value="${value//"$needle"/$REPLY}"
    i=$((i + 1))
  done
  printf '%s' "$value"
}

load_settings() {
  local files=("$root/Config/Base.xcconfig")
  [[ -f "$root/Config/Local.xcconfig" ]] && files+=("$root/Config/Local.xcconfig")
  XC_TABLE="$(xc_table "${files[@]}")"
  this_month="$(date +%Y.%m)"
  version="$(xc_get MARKETING_VERSION)"
  build="$(xc_get CURRENT_PROJECT_VERSION)"
  team="$(xc_get WGEX_TEAM)"
  identity="$(xc_get WGEX_RELEASE_IDENTITY)"
  profile="$(xc_get WGEX_RELEASE_PROFILE)"
  notary="$(xc_get WGEX_NOTARY_PROFILE)"
  feed="$(xc_get WGEX_SPARKLE_FEED_URL)"
  key="$(xc_get WGEX_SPARKLE_PUBLIC_ED_KEY)"
  account="$(xc_get WGEX_SPARKLE_KEY_ACCOUNT)"
  account="${account:-wgex-release}"
  repo="$(xc_get WGEX_RELEASE_REPO)"
  tag="v$version"
  jobs="${WGEX_JOBS-3}"
  if [[ ! "$jobs" =~ ^[0-9]+$ ]] || ((10#$jobs < 1)); then die "WGEX_JOBS must be an integer of at least 1 (got \"$jobs\")"; fi
  if [[ -n "${WGEX_RELEASE_OUT-}" ]]; then
    out="$WGEX_RELEASE_OUT"
  else
    out="$(python3 -I -B "$root/Config/Scripts/build_root.py" "$root")/release" || die "no build root for the release output (set WGEX_RELEASE_OUT)"
  fi
  [[ "$out" == /* && "$out" != "$root" && "$out" != "$root"/* ]] || die "release output $out must be an absolute path outside the repository"
  vdir="$out/$version"
  snapshot="$vdir/source"
  app="$vdir/WGEX.app"
  dmg="$vdir/WGEX-$version.dmg"
  zip="$vdir/WGEX-$version.zip"
  sums="$vdir/SHA256SUMS"
  profiles_dir="${WGEX_RELEASE_PROFILE_DIR:-$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles}"
}

# shown VALUE LABEL: the value, or a visible UNSET-LABEL stand-in in dry-run output when it is not configured.
shown() { printf '%s' "${1:-UNSET-$2}"; }

# ---- stage 1: preflight ------------------------------------------------------------------------------------------------------

PF_FAILURES=0
pf_ok() { printf 'ok    %s\n' "$1"; }
pf_fail() {
  printf 'FAIL  %s: %s\n' "$1" "$2"
  PF_FAILURES=$((PF_FAILURES + 1))
}

pf_tree() {
  if ((DRY)); then
    plan "check clean tree: git status --porcelain --untracked-files=all (must print nothing)"
    return
  fi
  local changes
  changes="$(git -C "$root" status --porcelain --untracked-files=all 2>&1)" || {
    pf_fail clean-tree "git status failed"
    return
  }
  if [[ -n "$changes" ]]; then
    pf_fail clean-tree "uncommitted or untracked files; commit or remove them"
  else
    pf_ok clean-tree
  fi
}

pf_version() {
  if ((DRY)); then
    plan "check version: MARKETING_VERSION is YYYY.MM.N, not in a future month, newer than every earlier release tag"
    plan "check tag: git tag --points-at HEAD (must include v<MARKETING_VERSION>)"
    plan "check build number: CURRENT_PROJECT_VERSION is greater than at the newest earlier tag (git show <tag>:Config/Base.xcconfig)"
    return
  fi
  local ok=1 t prev="" prev_build pts table
  if ! version_valid "$version"; then
    pf_fail version "MARKETING_VERSION \"$version\" is not calendar YYYY.MM.N (two-digit month, no leading zero in N)"
    return
  fi
  if ! version_not_after_month "$version" "$this_month"; then
    pf_fail version "$version is in a future month"
    ok=0
  fi
  # 2026.12.0, a source-only tag from before the scheme, has no leading v; it counts, because that version and build are taken.
  while IFS= read -r t; do
    version_valid "${t#v}" && [[ "$t" != "$tag" ]] || continue
    if [[ -z "$prev" || "$(version_cmp "${t#v}" "${prev#v}")" == 1 ]]; then prev="$t"; fi
  done <<<"$(git -C "$root" tag --list 'v*' '2*')"
  if [[ -n "$prev" && "$(version_cmp "$version" "${prev#v}")" != 1 ]]; then
    pf_fail version "$version is not newer than the release tag $prev (next: $(version_next "${prev#v}" "$this_month"))"
    ok=0
  fi
  ((ok)) && pf_ok "version $version"
  pts="$(git -C "$root" tag --points-at HEAD 2>/dev/null || true)"
  if [[ $'\n'"$pts"$'\n' == *$'\n'"$tag"$'\n'* ]]; then
    pf_ok "tag $tag on HEAD"
  else
    pf_fail tag "HEAD is not tagged $tag (git tag $tag, after the version bump is committed)"
  fi
  if [[ ! "$build" =~ ^[0-9]+$ ]] || ((10#$build < 1)); then
    pf_fail build-number "CURRENT_PROJECT_VERSION \"$build\" is not a positive integer"
  elif [[ -z "$prev" ]]; then
    pf_ok "build number $build (first release)"
  else
    table="$(git -C "$root" show "$prev:Config/Base.xcconfig" 2>/dev/null | xc_table /dev/stdin)"
    xc_find "$table" CURRENT_PROJECT_VERSION
    prev_build="$REPLY"
    if [[ ! "$prev_build" =~ ^[0-9]+$ ]]; then
      pf_fail build-number "cannot read the build number at $prev"
    elif ((10#$build <= 10#$prev_build)); then
      pf_fail build-number "$build is not greater than $prev_build at $prev (Sparkle orders updates by build number)"
    else
      pf_ok "build number $build (was $prev_build at $prev)"
    fi
  fi
}

# engine_fault TREE: prints what is wrong with the built engine in TREE, nothing when it was built from the committed sources there.
engine_fault() {
  if ! (cd "$1" && python3 -I Engine/scripts/source-digest.py --verify Packages/WGEXEngine/Binary >/dev/null 2>&1); then
    printf 'the built engine does not match its source; run just engine'
  elif ! python3 -I -c 'import json, sys
sys.exit(json.load(open(sys.argv[1]))["source_engine_dirty"] is not False)' "$1/Packages/WGEXEngine/Binary/provenance.json" 2>/dev/null; then
    printf 'the engine was built from uncommitted sources; run just engine --force'
  fi
}

pf_engine() {
  if ((DRY)); then
    plan "check engine: python3 -I Engine/scripts/source-digest.py --verify Packages/WGEXEngine/Binary, and provenance.json there must say source_engine_dirty: false"
    return
  fi
  local fault
  fault="$(engine_fault "$root")"
  if [[ -n "$fault" ]]; then pf_fail engine-current "$fault"; else pf_ok engine-current; fi
}

# The marker is written by `release-mac.sh mac green` after `just check` and `just vendor-check` pass; it names the commit that was checked.
green_marker() { printf '%s/green-commit' "$out"; }

pf_green() {
  if ((DRY)); then
    plan "check green marker: $(green_marker) holds the HEAD commit (git rev-parse HEAD)"
    return
  fi
  local head recorded=""
  head="$(git -C "$root" rev-parse HEAD 2>/dev/null || true)"
  [[ -f "$(green_marker)" ]] && recorded="$(cat "$(green_marker)")"
  if [[ -n "$head" && "$recorded" == "$head" ]]; then
    pf_ok "lint and tests green for HEAD"
  else
    pf_fail green "no passing green run recorded for HEAD; run: just release mac green"
  fi
}

pf_signing() {
  if ((DRY)); then
    plan "check Developer ID identity: security find-identity -v -p codesigning (WGEX_RELEASE_IDENTITY must appear exactly once)"
    plan "check team: WGEX_TEAM is ten letters or digits, not the placeholder, and is the team named in the identity"
    plan "check provisioning profile: WGEX_RELEASE_PROFILE is a UUID and <profiles dir>/<uuid>.provisionprofile exists"
    plan "check notary profile: WGEX_NOTARY_PROFILE is set and not a placeholder (the profile itself is never queried: that would contact Apple)"
    return
  fi
  local ids count line
  if [[ ! "$team" =~ ^[A-Z0-9]{10}$ ]] || is_placeholder "$team"; then
    pf_fail team "WGEX_TEAM is missing or a placeholder (set it in Config/Local.xcconfig)"
  else
    pf_ok "team"
  fi
  if is_placeholder "$identity" || [[ "$identity" != "Developer ID Application: "*"($team)" ]]; then
    pf_fail identity "WGEX_RELEASE_IDENTITY must be \"Developer ID Application: Name (TEAM)\" for WGEX_TEAM, not a placeholder"
  elif ids="$(security find-identity -v -p codesigning 2>/dev/null)"; then
    count=0
    while IFS= read -r line; do [[ "$line" == *"\"$identity\""* ]] && count=$((count + 1)); done <<<"$ids"
    if [[ "$count" == 1 ]]; then
      pf_ok "Developer ID identity in the keychain"
    else
      pf_fail identity "found $count valid keychain identities named exactly that (need 1)"
    fi
  else
    pf_fail identity "security find-identity failed"
  fi
  local uuid_re='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
  if [[ ! "$profile" =~ $uuid_re ]] || [[ "$profile" == 00000000-0000-4000-8000-000000000000 ]]; then
    pf_fail profile "WGEX_RELEASE_PROFILE is missing, a placeholder or not a UUID"
  elif [[ -f "$profiles_dir/$profile.provisionprofile" ]]; then
    pf_ok "Developer ID provisioning profile installed"
  else
    pf_fail profile "no $profile.provisionprofile in $profiles_dir"
  fi
  if is_placeholder "$notary" || [[ ! "$notary" =~ ^[A-Za-z0-9._-]+$ ]]; then
    pf_fail notary-profile "WGEX_NOTARY_PROFILE is missing or a placeholder (see docs/release.md)"
  else
    pf_ok "notary profile name set"
  fi
}

# sparkle_tools_fault BIN: prints what is wrong with the Sparkle tools in BIN, nothing when they are the ones of the pinned release.
sparkle_tools_fault() {
  local bin="$1" tool want
  for tool in generate_appcast sign_update generate_keys; do
    if [[ -z "$bin" || ! -x "$bin/$tool" ]]; then
      printf '%s missing' "$tool"
      return 0
    fi
    want="$(awk -v tool="$tool" '/^\[/ { section = $0 } section == "[sparkle]" { gsub(/[",]/, ""); if (NF == 2 && $2 == tool) print $1 }' "$root/Toolchain.lock")"
    [[ "$want" =~ ^[0-9a-f]{64}$ ]] || return 1
    if [[ "$(sha_of "$bin/$tool")" != "$want" ]]; then
      printf '%s is from another Sparkle release' "$tool"
      return 0
    fi
  done
}

pf_sparkle() {
  if ((DRY)); then
    plan "check Sparkle feed: WGEX_SPARKLE_FEED_URL is https and not a placeholder"
    plan "check Sparkle key: WGEX_SPARKLE_PUBLIC_ED_KEY is 32 base64 bytes and not a placeholder"
    plan "check Sparkle tools: \$WGEX_SPARKLE_BIN holds generate_appcast, sign_update and generate_keys, with the sha256 values in Toolchain.lock [sparkle]"
    plan "check keychain key: \$WGEX_SPARKLE_BIN/generate_keys --account $(shown "$account" account) -p prints WGEX_SPARKLE_PUBLIC_ED_KEY (public half only)"
    plan "check release repository: WGEX_RELEASE_REPO is OWNER/NAME and not a placeholder"
    return
  fi
  local feed_re='^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[^[:space:]]*)?$' repo_re='^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' bin fault keychain_key
  if [[ "$feed" =~ $feed_re ]] && ! is_placeholder "$feed"; then
    pf_ok "Sparkle feed URL"
  else
    pf_fail sparkle-feed "WGEX_SPARKLE_FEED_URL is a placeholder, empty or not https"
  fi
  if valid_ed_key "$key" && ! is_placeholder "$key"; then
    pf_ok "Sparkle public key set"
  else
    pf_fail sparkle-key "WGEX_SPARKLE_PUBLIC_ED_KEY is a placeholder, empty or not 32 base64 bytes"
  fi
  if [[ "$repo" =~ $repo_re ]] && ! is_placeholder "$repo"; then
    pf_ok "release repository"
  else
    pf_fail release-repo "WGEX_RELEASE_REPO is missing or a placeholder"
  fi
  bin="${WGEX_SPARKLE_BIN-}"
  if ! fault="$(sparkle_tools_fault "$bin")" || [[ -n "$fault" ]]; then
    pf_fail sparkle-tools "WGEX_SPARKLE_BIN must name the bin directory of the Sparkle archive pinned in Toolchain.lock (${fault:-the pins cannot be read})"
    return
  fi
  pf_ok "Sparkle tools"
  if keychain_key="$("$bin/generate_keys" --account "$account" -p 2>/dev/null)" && [[ "$keychain_key" == "$key" ]]; then
    pf_ok "EdDSA key in the keychain matches the public key"
  else
    pf_fail sparkle-keychain "the keychain account \"$account\" has no key, or its public key differs from WGEX_SPARKLE_PUBLIC_ED_KEY"
  fi
}

stage_preflight() {
  PF_FAILURES=0
  # A failed preflight must not leave an earlier pass behind: build trusts this file.
  if ((DRY)); then
    plan "remove $(quote "$vdir/PREFLIGHT"); on success write the HEAD commit there (build and publish are bound to it)"
  else
    rm -f "$vdir/PREFLIGHT"
  fi
  pf_tree
  pf_version
  pf_engine
  pf_green
  pf_signing
  pf_sparkle
  if ((DRY)); then return 0; fi
  if ((PF_FAILURES)); then
    say "preflight: $PF_FAILURES check(s) failed; nothing was built"
    return 1
  fi
  mkdir -p "$out" "$vdir"
  chmod 700 "$out" "$vdir"
  git -C "$root" rev-parse HEAD >"$vdir/PREFLIGHT"
  say "preflight: all checks passed for $tag at $(cat "$vdir/PREFLIGHT")"
}

stage_green() {
  cd "$root"
  # just check skips the vulnerability database with WGEX_OFFLINE and still passes; the marker must not stand for such a run.
  if ((! DRY)) && [[ "${WGEX_OFFLINE:-0}" != 0 ]]; then die "WGEX_OFFLINE is set: just check would skip the Go vulnerability check; unset it and run green again"; fi
  run just check
  run just vendor-check
  if ((DRY)); then
    plan "refuse WGEX_OFFLINE (it skips the Go vulnerability check); write the HEAD commit to $(green_marker) (only after both pass)"
    return 0
  fi
  [[ -z "$(git status --porcelain --untracked-files=all)" ]] || die "the tree changed while the checks ran; commit and run it again"
  mkdir -p "$out"
  git rev-parse HEAD >"$(green_marker)"
  say "green: recorded $(cat "$(green_marker)")"
}

# ---- stage 2: build ----------------------------------------------------------------------------------------------------------

# components: the signed code, deepest first, one per line. Sparkle's nested helpers are found in the built framework.
sparkle_nested() {
  local fw="$app/Contents/Frameworks/Sparkle.framework"
  if ((DRY)); then
    printf '%s\n' "$fw/Versions/B/XPCServices/Installer.xpc" "$fw/Versions/B/XPCServices/Downloader.xpc" \
      "$fw/Versions/B/Updater.app" "$fw/Versions/B/Autoupdate" "$fw"
    return 0
  fi
  find "$fw/Versions" -depth \( -name '*.xpc' -o -name '*.app' \) -print
  printf '%s\n' "$fw/Versions/B/Autoupdate" "$fw"
}

require_identity() {
  if ((DRY)); then return 0; fi
  if is_placeholder "$identity"; then die "WGEX_RELEASE_IDENTITY is not set to a real identity (see docs/release.md)"; fi
  [[ "$identity" == "Developer ID Application: "* ]] || die "WGEX_RELEASE_IDENTITY must be a Developer ID Application identity"
  return 0
}

# inspect PATH: one identity, hardened runtime, a secure timestamp and no get-task-allow.
inspect() {
  local path="$1" info entitlements
  if ((DRY)); then
    plan "codesign -dv --verbose=4 $(quote "$path") must show Authority=$(shown "$identity" identity), TeamIdentifier=$(shown "$team" team), runtime and a Timestamp"
    return 0
  fi
  info="$(codesign -dv --verbose=4 "$path" 2>&1)" || die "cannot inspect the signature of $path"
  grep -Fxq "Authority=$identity" <<<"$info" || die "$path is not signed by $identity"
  grep -Fxq "TeamIdentifier=$team" <<<"$info" || die "$path has the wrong team"
  grep -Eq 'flags=.*\(.*runtime' <<<"$info" || die "$path lacks the hardened runtime"
  grep -Eq '^Timestamp=' <<<"$info" || die "$path has no secure timestamp"
  entitlements="$(codesign -d --entitlements - --xml "$path" 2>/dev/null || true)"
  if grep -Fq get-task-allow <<<"$entitlements"; then die "$path carries get-task-allow"; fi
  say "signed correctly: ${path#"$vdir"/}"
}

# ---- binding to the checked commit, and to the artefacts ---------------------------------------------------------------------

# refuse_build_environment: the variables that would change what gets built or signed are refused by presence.
refuse_build_environment() {
  local name
  for name in XCODE_XCCONFIG_FILE WGEX_ENGINE_TEST_SUPPORT WGEX_OWN_MAC_BUILD WGEX_OWN_MAC_SIGNING SWIFTPM_MIRROR_CONFIG; do
    [[ -z "${!name+x}" ]] || die "$name is set and is forbidden in a release build"
  done
  [[ "${WGEX_LAB_BUILD-0}" == 0 ]] || die "WGEX_LAB_BUILD is forbidden in a release"
  return 0
}

# allowlisted_env CMD...: the command with only the variables a build needs (as build-own-mac.sh does), nothing else inherited.
allowlisted_env() {
  local name args=()
  while IFS= read -r name; do
    case "$name" in
      PATH | HOME | TMPDIR | DEVCACHE | DEVELOPER_DIR | LANG | LC_* | CLEAN_DEV_* | CLEAN_DEVELOPMENT_* | WGEX_BUILD_ROOT | WGEX_JOBS)
        args+=("$name=${!name}")
        ;;
    esac
  done < <(compgen -e)
  /usr/bin/env -i "${args[@]}" "$@"
}

# require_checked_commit: preflight passed for this very HEAD, the tree is clean and the tag points at HEAD. Sets $commit.
require_checked_commit() {
  local recorded="" head changes tagged
  if ((DRY)); then
    plan "require $(quote "$vdir/PREFLIGHT") to hold HEAD, a clean tree (git status --porcelain --untracked-files=all) and $tag on HEAD"
    commit=HEAD
    return 0
  fi
  [[ -f "$vdir/PREFLIGHT" ]] || die "preflight has not passed for $version: run the preflight stage first"
  recorded="$(cat "$vdir/PREFLIGHT")"
  head="$(git -C "$root" rev-parse HEAD)" || die "cannot read HEAD"
  [[ "$head" == "$recorded" ]] || die "HEAD is $head but preflight checked $recorded: run preflight again"
  changes="$(git -C "$root" status --porcelain --untracked-files=all)" || die "git status failed"
  [[ -z "$changes" ]] || die "the tree is not clean; commit or remove the changes and run preflight again"
  tagged="$(git -C "$root" rev-parse "$tag^{commit}")" || die "no tag $tag"
  [[ "$tagged" == "$head" ]] || die "tag $tag points at $tagged, not at HEAD"
  commit="$head"
}

# take_snapshot: $snapshot becomes a clone of exactly $commit, and the build runs there, so an edit in this checkout cannot reach a
# product labelled with that commit. Git does not track two inputs: the signing settings (Config/Local.xcconfig) and the built
# engine. They are copied in once and checked, and git still ignores them in the snapshot, so they never count as tracked source.
take_snapshot() {
  local fault
  run rm -rf "$snapshot"
  # umask 022: a resource keeps its file mode in the bundle. No hook of the owner's git configuration runs.
  run_pub git -c core.hooksPath=/dev/null clone --quiet --shared --no-checkout "$root" "$snapshot" || die "cannot clone the source snapshot"
  run_pub git -C "$snapshot" -c core.hooksPath=/dev/null checkout --quiet --detach "$commit" || die "cannot check out $commit in the source snapshot"
  run cp -Rp "$root/Packages/WGEXEngine/Binary" "$snapshot/Packages/WGEXEngine/" || die "cannot copy the built engine"
  if [[ -f "$root/Config/Local.xcconfig" ]]; then
    run cp "$root/Config/Local.xcconfig" "$snapshot/Config/Local.xcconfig" || die "cannot copy the signing settings"
  fi
  if ((DRY)); then
    plan "require the settings in the snapshot to be the ones this stage read, and its engine to match its source (as in preflight)"
    return 0
  fi
  [[ "$(snapshot_settings)" == "$(LC_ALL=C sort <<<"$XC_TABLE")" ]] || die "the build settings changed while this stage started; run it again"
  fault="$(engine_fault "$snapshot")"
  [[ -z "$fault" ]] || die "$fault"
}

# snapshot_settings: the settings table of the snapshot, sorted.
snapshot_settings() {
  local files=("$snapshot/Config/Base.xcconfig")
  [[ -f "$snapshot/Config/Local.xcconfig" ]] && files+=("$snapshot/Config/Local.xcconfig")
  xc_table "${files[@]}" | LC_ALL=C sort
}

# require_snapshot_unchanged: the snapshot is still $commit and nothing else.
require_snapshot_unchanged() {
  local head changes
  if ((DRY)); then
    plan "require the snapshot to be still at the checked commit with a clean tree"
    return 0
  fi
  head="$(git -C "$snapshot" rev-parse HEAD)" || die "cannot read HEAD of the source snapshot"
  [[ "$head" == "$commit" ]] || die "the source snapshot moved to $head during the build"
  changes="$(git -C "$snapshot" status --porcelain --untracked-files=all)" || die "git status failed in the source snapshot"
  [[ -z "$changes" ]] || die "the source snapshot changed during the build: $changes"
}

# invalidate_markers: anything that came after the files about to change is stale (NOTARY-ACCEPTED, NOTARISED, APPCAST-OK, appcast/).
invalidate_markers() {
  run rm -rf "$vdir/NOTARY-ACCEPTED" "$vdir/NOTARISED" "$vdir/APPCAST-OK" "$vdir/appcast"
}

marker_value() { # marker_value FILE KEY: the value on the line "KEY VALUE"
  local line
  while IFS= read -r line; do
    if [[ "$line" == "$2 "* ]]; then
      printf '%s' "${line#"$2 "}"
      return 0
    fi
  done <"$1"
  return 1
}

# require_hash FILE MARKER KEY: the file's current sha256 equals the one the marker recorded.
require_hash() {
  local want
  want="$(marker_value "$2" "$3")" || die "$2 has no $3 hash"
  [[ "$(sha_of "$1")" == "$want" ]] || die "$(basename "$1") changed since $(basename "$2") was written; run the earlier stage again"
}

# ---- product checks on the signed bundle -------------------------------------------------------------------------------------

check_launch_constraint() { # the daemon's parent launch constraint (RISK-30) survived the re-sign
  local daemon="$app/Contents/MacOS/WGEXDaemon"
  if ((DRY)); then
    plan "python3 -I Config/Scripts/check-launch-constraint.py $(quote "$daemon")   (the CSSLOT_LAUNCH_CONSTRAINT_PARENT check of Engine/scripts/check-link.sh)"
    return 0
  fi
  python3 -I "$snapshot/Config/Scripts/check-launch-constraint.py" "$daemon" || die "the signed daemon lost its parent launch constraint"
}

check_no_lab_symbols() { # the ordinary Release link check, on the signed daemon, app and command line tool
  local products="$vdir/link-products"
  if ((DRY)); then
    plan "bash Engine/scripts/check-link.sh --release mac ordinary $(quote "$products")   (Release/WGEX.app there is a link to the signed app; no lab or test symbols and no own-Mac signing marker)"
    return 0
  fi
  rm -rf "$products"
  mkdir -p "$products/Release"
  ln -s "$app" "$products/Release/WGEX.app"
  env -u WGEX_OWN_MAC_LEAF TMPDIR="${TMPDIR:-/tmp}" bash "$snapshot/Engine/scripts/check-link.sh" --release mac ordinary "$products" ||
    die "the signed app fails the Release link check: lab or test symbols, or the own-Mac signing marker (or the scan failed)"
  rm -rf "$products"
}

check_entitlements_and_profile() {
  local plist="$vdir/embedded-profile.plist" products="$vdir/products" uuid
  if ((DRY)); then
    plan "security cms -D -i $(quote "$app/Contents/embedded.provisionprofile") must carry UUID $(shown "$profile" profile)"
    plan "bash Tools/lint/check-entitlements.sh --configuration Release --products $(quote "$products") --require mac --variant full --developer-id --profile <the decoded embedded profile>"
    return 0
  fi
  [[ -f "$app/Contents/embedded.provisionprofile" ]] || die "the app has no embedded provisioning profile"
  security cms -D -i "$app/Contents/embedded.provisionprofile" >"$plist" 2>/dev/null || die "cannot decode the embedded provisioning profile"
  uuid="$(python3 -I -c 'import plistlib, sys
try:
    print(plistlib.loads(open(sys.argv[1], "rb").read())["UUID"].lower())
except (OSError, ValueError, KeyError, AttributeError):
    sys.exit(1)' "$plist")" || die "the embedded provisioning profile has no readable UUID"
  [[ "$uuid" == "$(printf '%s' "$profile" | tr '[:upper:]' '[:lower:]')" ]] || die "the embedded profile is $uuid, not WGEX_RELEASE_PROFILE"
  rm -rf "$products"
  mkdir -p "$products/Release"
  ln -s "$app" "$products/Release/WGEX.app"
  bash "$snapshot/Tools/lint/check-entitlements.sh" --configuration Release --products "$products" --require mac --variant full \
    --developer-id --profile "$plist" || die "the signed app fails Tools/lint/check-entitlements.sh --configuration Release"
  rm -rf "$products" "$plist"
}

# ---- redacted xcodebuild output ----------------------------------------------------------------------------------------------

# xcodebuild_filter: withhold Xcode's shell-phase exports and redact 40-hex values (certificate hashes). Same filter as
# Config/Scripts/build-own-mac.sh.
redact() {
  python3 -I -u -c 'import re, sys
for line in sys.stdin.buffer:
    sys.stdout.buffer.write(re.sub(rb"(?i)[0-9a-f]{40}", b"[redacted]", line))
    sys.stdout.buffer.flush()'
}
xcodebuild_filter() {
  LC_ALL=C awk '
    function open_quote(text) { if (text !~ /^"/) return 0; text=substr(text,2); gsub(/\\./,"",text); return text !~ /"/ }
    function closes(text) { sub(/\r$/, "", text); gsub(/\\./,"",text); return text ~ /"$/ }
    function open_name(text) { sub(/^[ \t]*export "/,"",text); sub(/\r$/,"",text); gsub(/\\./,"",text); return text !~ /"/ }
    function after_name(text) { if (!match(text,/^([^"\\]|\\.)*"\\?=/)) return -1; return RLENGTH }
    function resolve(value) { sub(/\r$/, "", value); if (open_quote(value)) skip=1 }
    skip { if (closes($0)) skip=0; next }
    name { cut=after_name($0); if (cut>=0) { name=0; resolve(substr($0,cut+1)) }; next }
    match($0,/^[ \t]*export ("([^"\\]|\\.)*"|[^ \t=]+)\\?=/) { resolve(substr($0,RLENGTH+1)); next }
    /^[ \t]*export "/ && open_name($0) { name=1; next }
    { print; fflush() }
  ' | redact
}

# run_xcodebuild DERIVED: the release build with an allowlisted environment, a redacted log and no build logs left behind.
run_xcodebuild() {
  local derived="$1" codes previous_umask
  local args=(-project WGEX.xcodeproj -scheme WGEX-Mac -configuration Release
    -destination 'generic/platform=macOS' -derivedDataPath "$derived" -xcconfig Config/DeveloperIDRelease.xcconfig
    -disableAutomaticPackageResolution)
  if ((DRY)); then
    printf 'dry-run: (umask 022; allowlisted_env xcodebuild build -jobs %s %s) 2>&1 | xcodebuild_filter   (build-own-mac.sh filter: export lines withheld, 40-hex values redacted)\n' "${WGEX_JOBS-3}" "$(quote "${args[@]}")"
    plan "rm -rf $(quote "$derived/Logs/Build") $(quote "$derived/Build/Intermediates.noindex/XCBuildData")   (build activity and signing arguments)"
    return 0
  fi
  printf '+ (umask 022; allowlisted_env xcodebuild build -jobs %s %s) 2>&1 | xcodebuild_filter\n' "${WGEX_JOBS-3}" "$(quote "${args[@]}")"
  # The scanner only recognises a call piped straight into the filter, so the umask is switched here, not in a subshell.
  previous_umask="$(umask)"
  umask 022
  set +e
  allowlisted_env xcodebuild build -jobs "${WGEX_JOBS-3}" "${args[@]}" 2>&1 | xcodebuild_filter
  codes=("${PIPESTATUS[@]}")
  set -e
  umask "$previous_umask"
  rm -rf "$derived/Logs/Build" "$derived/Build/Intermediates.noindex/XCBuildData"
  ((codes[0] == 0 && codes[1] == 0)) || die "xcodebuild failed (exit ${codes[0]}, filter ${codes[1]})"
}

stage_build() {
  cd "$root"
  require_identity
  refuse_build_environment
  require_checked_commit
  local sign derived="$vdir/derived-data" item nested
  sign="$(shown "$identity" identity)"
  run mkdir -p -m 700 "$vdir"
  # Everything this stage and the next ones produce is rebuilt: nothing from an earlier run survives.
  invalidate_markers
  run rm -rf "$vdir/BUILD-COMMIT" "$vdir/SHA256SUMS" "$dmg" "$zip" "$derived" "$app"
  take_snapshot
  # From here to the end of the product checks every relative path is one of the snapshot.
  if ((DRY)); then plan "cd $(quote "$snapshot")"; else cd "$snapshot"; fi
  run allowlisted_env xcodegen generate --spec project.yml --quiet
  # P0-23: the committed Package.resolved goes in before Xcode looks, and what Xcode resolved is compared afterwards.
  run allowlisted_env python3 -I Config/Scripts/verify-package-resolved.py --install
  run allowlisted_env bash Config/Scripts/generate-build-identifiers.sh --configuration Release
  run_xcodebuild "$derived"
  run allowlisted_env python3 -I Config/Scripts/verify-package-resolved.py --generated || die "the resolved packages differ from Config/Package.resolved"
  run_pub ditto "$derived/Build/Products/Release/WGEX.app" "$app"
  # One identity for everything, inside out: Sparkle's helpers, then the framework, then the daemon and CLI, then the app.
  if ((DRY)); then plan "find $(quote "$app/Contents/Frameworks/Sparkle.framework/Versions") -depth ( -name '*.xpc' -o -name '*.app' )   (whatever it finds is signed first; the paths below are the expected layout)"; fi
  nested="$(sparkle_nested)"
  while IFS= read -r item; do
    [[ -n "$item" ]] || continue
    run_pub codesign --force --options runtime --timestamp --preserve-metadata=entitlements --sign "$sign" "$item"
  done <<<"$nested"
  for item in "$app/Contents/MacOS/WGEXDaemon" "$app/Contents/Helpers/wgex"; do
    run_pub codesign --force --options runtime --timestamp --preserve-metadata=identifier,entitlements,requirements,flags,runtime,launch-constraints --sign "$sign" "$item"
  done
  run_pub codesign --force --options runtime --timestamp --preserve-metadata=identifier,entitlements,requirements,flags,runtime --sign "$sign" "$app"
  run_to "$vdir/codesign-verify.log" codesign --verify --deep --strict --verbose=2 "$app" || die "codesign --verify failed for the signed app"
  while IFS= read -r item; do
    [[ -n "$item" ]] || continue
    inspect "$item"
  done <<<"$nested"
  for item in "$app/Contents/MacOS/WGEXDaemon" "$app/Contents/Helpers/wgex" "$app"; do inspect "$item"; done
  built_plist_check
  check_launch_constraint
  check_no_lab_symbols
  check_entitlements_and_profile
  require_snapshot_unchanged
  cd "$root"
  run rm -rf "$snapshot"
  if ((DRY)); then
    plan "write the checked commit to $(quote "$vdir/BUILD-COMMIT")"
    return 0
  fi
  printf '%s\n' "$commit" >"$vdir/BUILD-COMMIT"
  say "build: done for $commit"
}

# built_plist_check: the built app carries the intended version, build number, feed and key (never a placeholder).
built_plist_check() {
  local plist="$app/Contents/Info.plist" name want got pair
  for pair in "CFBundleShortVersionString:$version" "CFBundleVersion:$build" "SUFeedURL:$feed" "SUPublicEDKey:$key"; do
    name="${pair%%:*}"
    want="${pair#*:}"
    if ((DRY)); then
      plan "plutil -extract $name raw -o - $(quote "$plist") must equal the configured value"
      continue
    fi
    got="$(plutil -extract "$name" raw -o - "$plist" 2>/dev/null)" || die "built app has no $name"
    [[ "$got" == "$want" ]] || die "built app $name differs from the configuration"
    if is_placeholder "$got"; then die "built app $name is a placeholder"; fi
  done
  return 0
}

# ---- stage 3: package --------------------------------------------------------------------------------------------------------

require_file() { # require_file PATH WHAT
  if ((DRY)) || [[ -e "$1" ]]; then return 0; fi
  die "$2 is missing ($1); run the earlier stage first"
}

record_sums() {
  if ((DRY)); then
    plan "(cd $(quote "$vdir") && shasum -a 256 $(quote "$(basename "$dmg")") $(quote "$(basename "$zip")") > SHA256SUMS)"
    return 0
  fi
  (cd "$vdir" && shasum -a 256 "$(basename "$dmg")" "$(basename "$zip")" >SHA256SUMS) || die "cannot write SHA256SUMS"
  cat "$sums"
}

# require_bundle_readable: every file of the bundle is readable by others and the executables are too (umask 022 at build).
require_bundle_readable() {
  local unreadable item
  if ((DRY)); then
    plan "find $(quote "$app") ! -perm -o+r must print nothing; WGEX, WGEXDaemon and wgex must be executable by others"
    return 0
  fi
  unreadable="$(find "$app" ! -perm -o+r -print 2>&1 | head -5)"
  [[ -z "$unreadable" ]] || die "the bundle has files other accounts cannot read (a private umask during the build?): $unreadable"
  for item in "$app/Contents/MacOS/WGEX" "$app/Contents/MacOS/WGEXDaemon" "$app/Contents/Helpers/wgex"; do
    [[ -n "$(find "$item" -perm -o+x -print 2>/dev/null)" ]] || die "$item is not executable by other accounts"
  done
}

stage_package() {
  cd "$root"
  require_identity
  require_file "$app" "the built app"
  require_file "$vdir/BUILD-COMMIT" "the record of a finished build"
  local sign layout="$vdir/dmg-root"
  sign="$(shown "$identity" identity)"
  invalidate_markers
  require_bundle_readable
  # Plain layout: the app and a link to /Applications, no background or window art.
  run rm -rf "$layout"
  run mkdir -p "$layout"
  run_pub ditto "$app" "$layout/WGEX.app"
  run ln -s /Applications "$layout/Applications"
  run rm -f "$dmg"
  run_pub hdiutil create -volname WGEX -srcfolder "$layout" -fs HFS+ -format UDZO -ov "$dmg"
  run_pub codesign --force --timestamp --sign "$sign" "$dmg"
  run rm -f "$zip"
  run_pub ditto -c -k --sequesterRsrc --keepParent "$app" "$zip"
  record_sums
  run rm -rf "$layout"
}

# ---- stage 4: notarise -------------------------------------------------------------------------------------------------------

# The one stage that sends anything to Apple. It runs only when the owner sets the flag, to this version, in their own terminal.
SEND_FLAG=WGEX_RELEASE_SEND_TO_APPLE
# refuse_unless_owner FLAG WHAT: exit 3 unless the environment variable FLAG equals the version being acted on.
refuse_unless_owner() {
  local flag="$1" what="$2" value="${!1-}"
  if [[ "$value" == "$version" ]]; then return 0; fi
  {
    echo "release: $what REFUSED. This step $3."
    echo "release: It runs only when the owner sets $flag=$version (the exact version) in their own terminal, for example:"
    echo "release:   $flag=$version just release mac $4"
    if [[ "$value" == 1 ]]; then echo "release: A bare 1 is not accepted: the value must be the version being sent, so an old export cannot approve a new release."; fi
    echo "release: Nothing was sent. (--dry-run shows the commands without the flag.)"
  } >&2
  exit 3
}

# parse_notary FILE: prints "STATUS" and "ID" on two lines; fails when FILE is not the JSON object notarytool prints.
parse_notary() {
  python3 -I -c 'import json, sys
try:
    data = json.load(open(sys.argv[1]))
    print(str(data["status"]))
    print(str(data.get("id", "")))
except (OSError, ValueError, KeyError, AttributeError, TypeError):
    sys.exit(1)' "$1"
}

# verify_final_zip: the zip Sparkle serves, extracted, is a valid, stapled, accepted app.
verify_final_zip() {
  local check="$vdir/zip-check"
  run rm -rf "$check"
  run mkdir -p "$check"
  run_pub ditto -x -k "$zip" "$check"
  run codesign --verify --deep --strict --verbose=2 "$check/WGEX.app" || die "the extracted Sparkle zip fails codesign --verify"
  run xcrun stapler validate "$check/WGEX.app" || die "the extracted Sparkle zip has no valid stapled ticket"
  run spctl --assess --type execute --verbose=4 "$check/WGEX.app" || die "Gatekeeper rejects the app in the Sparkle zip"
  run rm -rf "$check"
}

# NOTARY-ACCEPTED: "id" of the submission Apple accepted and "dmg", the hash of the disk image that was sent. The image itself is
# stapled as a copy and replaced last, so a run that fails after acceptance can be repeated without another upload. "stapled" is
# recorded just before the replacement, for a run that stops right after it.
accepted_marker() { printf '%s/NOTARY-ACCEPTED' "$vdir"; }

# already_accepted: Apple has accepted this very disk image. Dies when the marker names another image.
already_accepted() {
  local marker current
  marker="$(accepted_marker)"
  [[ -f "$marker" ]] || return 1
  current="$(sha_of "$dmg")"
  [[ "$current" == "$(marker_value "$marker" dmg)" || "$current" == "$(marker_value "$marker" stapled)" ]] ||
    die "the disk image changed after Apple accepted it; run the package stage again"
}

# staple PATH: staple the ticket, waiting for it to reach Apple's servers.
STAPLE_ATTEMPTS=5
staple() {
  local n=1 pause="${WGEX_RELEASE_STAPLE_PAUSE:-60}"
  if ((DRY)); then
    run xcrun stapler staple "$1"
    return 0
  fi
  [[ "$pause" =~ ^[0-9]+$ ]] || die "WGEX_RELEASE_STAPLE_PAUSE must be a whole number of seconds"
  until run xcrun stapler staple "$1"; do
    if ((n >= STAPLE_ATTEMPTS)); then
      die "stapling $(basename "$1") failed $n times. Apple accepted the submission and that is recorded: run the notarise stage again later, it staples without uploading"
    fi
    say "stapling $(basename "$1") failed; the ticket can take a few minutes to appear. Next try in $pause s"
    sleep "$pause"
    n=$((n + 1))
  done
}

# submit: send the recorded disk image and wait for the answer; anything but Accepted ends the stage.
submit() {
  local profile_arg parsed status id raw sent rc=0
  profile_arg="$(shown "$notary" notary-profile)"
  # What is sent is exactly what the package stage recorded.
  if ((DRY)); then
    plan "(cd $(quote "$vdir") && shasum -a 256 -c SHA256SUMS)"
  else
    (cd "$vdir" && shasum -a 256 -c SHA256SUMS) || die "the packaged files changed after the package stage; run it again"
    if is_placeholder "$notary"; then die "WGEX_NOTARY_PROFILE is not set to a real profile name"; fi
    sent="$(sha_of "$dmg")"
  fi
  run_split "$vdir/notary-submit.json" "$vdir/notary-submit.log" xcrun notarytool submit "$dmg" --keychain-profile "$profile_arg" --wait --output-format json || rc=$?
  if ((DRY)); then
    plan "require \"status\": \"Accepted\" in $(quote "$vdir/notary-submit.json") (stdout only; stderr is in notary-submit.log); any other status stops here and nothing is stapled"
  else
    if ! parsed="$(parse_notary "$vdir/notary-submit.json")"; then
      raw="$(cat "$vdir/notary-submit.json" "$vdir/notary-submit.log" 2>/dev/null)"
      printf 'release: notarytool output that could not be read as a result:\n%s\n' "$raw" >&2
      die "the notarisation result is unreadable (notarytool exit $rc). The DMG may already be at Apple: do NOT submit again. Check: xcrun notarytool history --keychain-profile $notary"
    fi
    status="$(sed -n 1p <<<"$parsed")"
    id="$(sed -n 2p <<<"$parsed")"
    if [[ "$status" != Accepted ]]; then
      die "notarisation ended as \"$status\", nothing was stapled (log: xcrun notarytool log $id --keychain-profile $notary)"
    fi
    ((rc == 0)) || die "notarytool exited $rc although the status is Accepted; check: xcrun notarytool info $id --keychain-profile $notary"
    printf 'id %s\ndmg %s\n' "$id" "$sent" >"$(accepted_marker)"
  fi
}

stage_notarise() {
  cd "$root"
  if ((DRY)); then
    plan "note: a real run is refused unless the owner sets $SEND_FLAG=$(shown "$version" version); it uploads $(basename "$dmg") to Apple, unless $(quote "$(accepted_marker)") says Apple accepted this very file"
  else
    refuse_unless_owner "$SEND_FLAG" notarise "uploads the disk image to Apple's notary service" notarise
  fi
  require_file "$dmg" "the disk image"
  require_file "$sums" "the checksum record"
  require_file "$app" "the built app"
  local stapled_dir="$vdir/stapled" stapled id sent
  stapled="$stapled_dir/$(basename "$dmg")"
  if ((! DRY)) && already_accepted; then
    say "notarise: Apple accepted this disk image as submission $(marker_value "$(accepted_marker)" id); nothing is uploaded again"
  else
    submit
  fi
  run rm -rf "$stapled_dir"
  run mkdir -p "$stapled_dir"
  run_pub cp "$dmg" "$stapled"
  staple "$stapled"
  run xcrun stapler validate "$stapled" || die "the stapled DMG does not validate"
  staple "$app"
  run xcrun stapler validate "$app" || die "the stapled app does not validate"
  run_to "$vdir/spctl-assess-app.log" spctl --assess --type execute --verbose=4 "$app" || die "Gatekeeper rejects the stapled app"
  run_to "$vdir/spctl-assess-dmg.log" spctl --assess --type open --context context:primary-signature --verbose=4 "$stapled" || die "Gatekeeper rejects the stapled DMG"
  # Sparkle serves the zip: rebuild it from the stapled app so a first launch needs no network, check it as extracted, record it.
  run rm -f "$zip"
  run_pub ditto -c -k --sequesterRsrc --keepParent "$app" "$zip"
  verify_final_zip
  if ((DRY)); then
    plan "record the stapled hash in $(quote "$(accepted_marker)")"
  else
    id="$(marker_value "$(accepted_marker)" id)" || die "$(accepted_marker) has no submission id"
    sent="$(marker_value "$(accepted_marker)" dmg)" || die "$(accepted_marker) has no hash"
    printf 'id %s\ndmg %s\nstapled %s\n' "$id" "$sent" "$(sha_of "$stapled")" >"$(accepted_marker)"
  fi
  run mv -f "$stapled" "$dmg"
  run rm -rf "$stapled_dir"
  record_sums
  if ((DRY)); then
    plan "write $(quote "$vdir/NOTARISED") with the sha256 of the stapled DMG and zip"
    return 0
  fi
  printf 'dmg %s\nzip %s\n' "$(sha_of "$dmg")" "$(sha_of "$zip")" >"$vdir/NOTARISED"
}

write_marker() { # write_marker FILE CONTENT
  if ((DRY)); then
    plan "write $(quote "$1")"
    return 0
  fi
  printf '%s\n' "$2" >"$1"
}

# ---- stage 5: appcast --------------------------------------------------------------------------------------------------------

stage_appcast() {
  cd "$root"
  local bin="${WGEX_SPARKLE_BIN-}" dir="$vdir/appcast" prefix fault served="$zip"
  # After the update key was replaced, copies with the old key take only the signed disk image (docs/release.md, "The update key").
  case "${WGEX_RELEASE_SERVE_DMG:-0}" in
    0) ;;
    1) served="$dmg" ;;
    *) die "WGEX_RELEASE_SERVE_DMG must be 1 (the feed offers the disk image) or unset (the zip)" ;;
  esac
  prefix="https://github.com/$(shown "$repo" OWNER/NAME)/releases/download/$tag/"
  if ((DRY)); then
    bin="${bin:-UNSET-WGEX_SPARKLE_BIN}"
    plan "require the zip and DMG to match the hashes in $(quote "$vdir/NOTARISED"); remove an older APPCAST-OK and appcast/"
  else
    fault="$(sparkle_tools_fault "$bin")" || die "cannot read the Sparkle pins in Toolchain.lock"
    [[ -z "$fault" ]] || die "WGEX_SPARKLE_BIN must name the bin directory of the Sparkle archive pinned in Toolchain.lock ($fault)"
    if is_placeholder "$repo"; then die "WGEX_RELEASE_REPO is not set"; fi
    rm -rf "$vdir/APPCAST-OK" "$dir"
    [[ -f "$vdir/NOTARISED" ]] || die "the appcast describes the stapled zip: run the notarise stage first"
    require_hash "$zip" "$vdir/NOTARISED" zip
    require_hash "$dmg" "$vdir/NOTARISED" dmg
  fi
  require_file "$zip" "the zip"
  # The EdDSA key is read from the login keychain by account name. No key file is ever named or read.
  run mkdir -p "$dir"
  run cp "$served" "$dir/"
  run_to "$vdir/sign-update.txt" "$bin/sign_update" --account "$account" "$served" || die "sign_update failed"
  run "$bin/generate_appcast" --account "$account" --download-url-prefix "$prefix" -o "$dir/appcast.xml" "$dir"
  if ((DRY)); then
    plan "check $(quote "$dir/appcast.xml"): contains the edSignature of $(basename "$served") from sign-update.txt, sparkle:version $(shown "$build" build), and the feed signature block"
    plan "write $(quote "$vdir/APPCAST-OK") with the sha256 of the zip and of appcast.xml"
    return 0
  fi
  local sig
  sig="$(sed -n 's/.*sparkle:edSignature="\([^"]*\)".*/\1/p' "$vdir/sign-update.txt" | head -1)"
  [[ -n "$sig" ]] || die "sign_update printed no edSignature"
  grep -Fq "$sig" "$dir/appcast.xml" || die "appcast.xml does not carry the signature sign_update made for $(basename "$served")"
  grep -Fq "<sparkle:version>$build</sparkle:version>" "$dir/appcast.xml" || die "appcast.xml does not list build $build"
  grep -Fq '<!-- sparkle-signatures:' "$dir/appcast.xml" || die "appcast.xml is not signed as a feed (SURequireSignedFeed; docs/updates.md)"
  require_hash "$zip" "$vdir/NOTARISED" zip
  printf 'zip %s\nappcast %s\n' "$(sha_of "$zip")" "$(sha_of "$dir/appcast.xml")" >"$vdir/APPCAST-OK"
}

# ---- stage 6: publish --------------------------------------------------------------------------------------------------------

# require_tag_on_commit COMMIT: the tag points at COMMIT locally and on the remote the release is created in.
require_tag_on_commit() {
  local want="$1" local_commit url slug owner remote_out line sha ref remote_commit=""
  local_commit="$(git -C "$root" rev-parse "$tag^{commit}")" || die "no local tag $tag"
  [[ "$local_commit" == "$want" ]] || die "refusing to publish: local tag $tag points at $local_commit, the build was made from $want"
  url="$(git -C "$root" remote get-url origin)" || die "no git remote named origin"
  # The last two components, for https, ssh and git@host:owner/name URLs alike.
  slug="${url%/}"
  slug="${slug%.git}"
  owner="${slug%/*}"
  [[ "${owner##*[/:]}/${slug##*/}" == "$repo" ]] || die "refusing to publish: origin ($url) is not WGEX_RELEASE_REPO ($repo)"
  remote_out="$(git -C "$root" ls-remote --tags origin "refs/tags/$tag" "refs/tags/$tag^{}")" || die "cannot read the tags of origin"
  while read -r sha ref; do
    # An annotated tag lists the tag object and then its commit as "<tag>^{}": the commit wins.
    if [[ "$ref" == "refs/tags/$tag^{}" ]]; then remote_commit="$sha"; elif [[ -z "$remote_commit" && "$ref" == "refs/tags/$tag" ]]; then remote_commit="$sha"; fi
  done <<<"$remote_out"
  [[ -n "$remote_commit" ]] || die "refusing to publish: $tag is not on origin (push the tag)"
  [[ "$remote_commit" == "$want" ]] || die "refusing to publish: the remote tag $tag points at $remote_commit, the build was made from $want"
}

stage_publish() {
  cd "$root"
  local appcast="$vdir/appcast/appcast.xml" r
  r="$(shown "$repo" OWNER/NAME)"
  local cmd=(gh release create "$tag" "$dmg" "$zip" "$sums" "$appcast" --repo "$r" --title "WGEX $version" --generate-notes --verify-tag --draft)
  say "publish: the release command is"
  printf '  %s\n' "$(quote "${cmd[@]}")"
  say "publish: it creates a DRAFT release; the appcast's download URLs work once the owner publishes the draft."
  say "publish: until then keep the previous feed at the feed URL ($(shown "$feed" feed-url)). Publish the draft, check that the archive downloads, and only then serve the new feed there: the unedited appcast.xml, or after a stolen key its re-signed copy (docs/release.md); the release copy is only an archive."
  if ((DRY)); then
    plan "with --publish and WGEX_RELEASE_PUBLISH=$(shown "$version" version): check NOTARISED and APPCAST-OK against the current DMG, zip and appcast.xml, shasum -a 256 -c SHA256SUMS, the tag on the built commit locally and on origin, then run the command above"
    return 0
  fi
  if ((! PUBLISH)); then
    say "publish: not run. Add --publish (with WGEX_RELEASE_PUBLISH=$version, owner's terminal only) to run it."
    return 0
  fi
  refuse_unless_owner WGEX_RELEASE_PUBLISH publish "creates a draft release and uploads the files to GitHub" "publish --publish"
  [[ -f "$vdir/NOTARISED" && -f "$vdir/APPCAST-OK" ]] || die "refusing to publish: the notarise and appcast stages have not both completed"
  if is_placeholder "$repo"; then die "WGEX_RELEASE_REPO is not set"; fi
  require_hash "$dmg" "$vdir/NOTARISED" dmg
  require_hash "$zip" "$vdir/NOTARISED" zip
  require_hash "$zip" "$vdir/APPCAST-OK" zip
  require_hash "$appcast" "$vdir/APPCAST-OK" appcast
  (cd "$vdir" && shasum -a 256 -c SHA256SUMS) || die "refusing to publish: files differ from the recorded checksums"
  local checked built
  checked="$(cat "$vdir/PREFLIGHT" 2>/dev/null)" || die "refusing to publish: no PREFLIGHT record"
  built="$(cat "$vdir/BUILD-COMMIT" 2>/dev/null)" || die "refusing to publish: no BUILD-COMMIT record"
  [[ -n "$checked" && "$checked" == "$built" ]] || die "refusing to publish: the build was not made from the commit preflight checked"
  require_tag_on_commit "$built"
  run "${cmd[@]}"
}

# ---- driver ------------------------------------------------------------------------------------------------------------------

run_stage() {
  printf '== %s%s\n' "$1" "$( ((DRY)) && printf ' (dry run)')"
  "stage_$1"
}

# run_isolated STAGE: run one stage in a subshell with errexit ON and leave its exit status in STAGE_RC. The subshell is never
# on the left of ||, && or in an if: bash switches errexit off for everything inside such a context (a failing `false` in a
# stage would be ignored). Returns 0 so the caller can read STAGE_RC.
STAGE_RC=0
run_isolated() {
  local had_e=0
  case "$-" in *e*) had_e=1 ;; esac
  set +e
  (
    set -e
    run_stage "$1"
  )
  STAGE_RC=$?
  if ((had_e)); then set -e; fi
  return 0
}

run_all() {
  local s
  for s in "${STAGES[@]}"; do
    run_isolated "$s"
    if ((STAGE_RC != 0)); then
      say "stopped: stage $s failed (exit $STAGE_RC); later stages did not run"
      return "$STAGE_RC"
    fi
  done
}

check_all() {
  local here s tmp status=0
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
  say "check 1/3: every stage in dry-run, on this tree"
  DRY=1
  load_settings
  for s in "${STAGES[@]}"; do
    run_isolated "$s"
    if ((STAGE_RC != 0)); then status=1; fi
  done
  DRY=0
  say "check 2/3: preflight against a fake identity fixture (a temporary repository; nothing real is touched)"
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/wgex-release-check.XXXXXX")"
  # shellcheck source=Config/Scripts/tests/release-fixture.sh
  source "$here/tests/release-fixture.sh"
  RELEASE_SCRIPT="$here/release-mac.sh"
  fixture_make "$tmp/good" || status=1
  if ! fixture_run "$tmp/good" mac preflight; then
    say "check: the fixture preflight should pass and did not"
    status=1
  fi
  rm -rf "$tmp"
  say "check 3/3: shell tests"
  bash "$here/tests/release-mac-test.sh" || status=1
  if ((status == 0)); then say "check: passed"; else say "check: FAILED"; fi
  return "$status"
}

usage() {
  cat >&2 <<'EOF'
usage: release-mac.sh mac [preflight|build|package|notarise|appcast|publish|green|all] [--dry-run] [--publish]
       release-mac.sh check
       release-mac.sh next-version [YYYY.MM]
Without a stage, `mac` runs preflight, build, package, notarise, appcast and publish in order and stops at the first failure (notarise refuses without the owner flag, exit 3).
EOF
  exit 2
}

main() {
  set -euo pipefail
  umask 077
  set +x
  root="${WGEX_RELEASE_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)}"
  local target="${1-}" stage=all arg
  [[ -n "$target" ]] || usage
  shift
  case "$target" in
    mac) ;;
    check)
      [[ $# == 0 ]] || usage
      check_all
      return
      ;;
    next-version)
      load_settings
      version_valid "$version" || die "MARKETING_VERSION \"$version\" is not calendar YYYY.MM.N"
      version_next "$version" "${1:-$(date +%Y.%m)}"
      return
      ;;
    *) usage ;;
  esac
  local seen=0
  for arg in "$@"; do
    case "$arg" in
      --dry-run) DRY=1 ;;
      --publish) PUBLISH=1 ;;
      preflight | build | package | notarise | appcast | publish | green | all)
        ((seen == 0)) || usage
        seen=1
        stage="$arg"
        ;;
      *) usage ;;
    esac
  done
  if ((PUBLISH)) && [[ "$stage" != publish && "$stage" != all ]]; then die "--publish applies to the publish stage only"; fi
  load_settings
  if [[ "$stage" == all ]]; then
    run_all
  else
    run_stage "$stage"
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
