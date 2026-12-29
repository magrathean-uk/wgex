#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Regression tests for `just device` (Tools/device). No device, no Xcode, no network: fixtures are copies of the real
# project files with a synthetic Local.xcconfig, and every device-facing command runs with --dry-run.
# shellcheck disable=SC2016
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wgex-device-test.XXXXXX")"
trap 'rm -rf "${WORK:?}"' EXIT
CHECK=(python3 -I "$ROOT/Tools/device/check.py")
RECORD=(python3 -I "$ROOT/Tools/device/record.py")

fail() {
  echo "FAIL: $*" >&2
  exit 1
}
# expect <label> <status> <text or ""> -- <command...>: status and (when given) output text must match
expect() {
  local label="$1" want="$2" text="$3" rc=0 out
  shift 4
  out="$("$@" 2>&1)" || rc=$?
  [[ "$rc" == "$want" ]] || fail "$label: exit $rc, wanted $want: $out"
  [[ -z "$text" ]] || grep -qF -- "$text" <<<"$out" || fail "$label: missing '$text' in: $out"
  echo "ok: $label"
}

# --- device check: a copy of the real iOS project files with a synthetic team ---------------------------------------------
fixture() { # fixture <dir>: the files `device check` reads, and a Local.xcconfig with a synthetic team
  mkdir -p "$1/Config" "$1/Apps/WGEXiOS" "$1/Extensions/WGEXTunnel-iOS"
  cp "$ROOT/project.yml" "$1/"
  cp "$ROOT/Config/Base.xcconfig" "$1/Config/"
  cp "$ROOT/Apps/WGEXiOS/Info.plist" "$ROOT/Apps/WGEXiOS/WGEXiOS.entitlements" "$1/Apps/WGEXiOS/"
  cp "$ROOT/Extensions/WGEXTunnel-iOS/Info.plist" "$ROOT/Extensions/WGEXTunnel-iOS/WGEXTunnel-iOS.entitlements" "$1/Extensions/WGEXTunnel-iOS/"
  echo 'WGEX_TEAM = QWERTY1234' >"$1/Config/Local.xcconfig"
}
broken() { # broken <name> <file> <sed expression>: a fixture with one edit, which must change the file
  local dir="$WORK/$1"
  fixture "$dir"
  sed "$3" "$dir/$2" >"$dir/edited"
  ! cmp -s "$dir/edited" "$dir/$2" || fail "$1: the edit changed nothing"
  mv "$dir/edited" "$dir/$2"
}

fixture "$WORK/good"
expect "check passes on the repository's own files" 0 "all checks passed" -- "${CHECK[@]}" --root "$WORK/good"

fixture "$WORK/nolocal"
rm "$WORK/nolocal/Config/Local.xcconfig"
expect "check refuses a missing Local.xcconfig" 1 "Config/Local.xcconfig is missing" -- "${CHECK[@]}" --root "$WORK/nolocal"
fixture "$WORK/noteam"
echo '// nothing here' >"$WORK/noteam/Config/Local.xcconfig"
expect "check refuses a Local.xcconfig without a team" 1 "does not set WGEX_TEAM" -- "${CHECK[@]}" --root "$WORK/noteam"
fixture "$WORK/placeholder"
echo 'WGEX_TEAM = ABCDE12345' >"$WORK/placeholder/Config/Local.xcconfig"
expect "check refuses the placeholder team" 1 "still the placeholder" -- "${CHECK[@]}" --root "$WORK/placeholder"
fixture "$WORK/shortteam"
echo 'WGEX_TEAM = abc' >"$WORK/shortteam/Config/Local.xcconfig"
expect "check refuses a malformed team" 1 "not a ten-character team" -- "${CHECK[@]}" --root "$WORK/shortteam"
broken hardcoded project.yml 's/DEVELOPMENT_TEAM: \$(inherited)/DEVELOPMENT_TEAM: ABCDE12345/'
expect "check refuses a placeholder team written into project.yml" 1 "project.yml contains the placeholder team" -- "${CHECK[@]}" --root "$WORK/hardcoded"
broken extgroup Extensions/WGEXTunnel-iOS/WGEXTunnel-iOS.entitlements 's/group\.\$(WGEX_BUNDLE_ID_BASE)/group.example.other/'
expect "check refuses an extension in another application group" 1 "WGEXTunnel-iOS application groups" -- "${CHECK[@]}" --root "$WORK/extgroup"
broken appgroup Apps/WGEXiOS/WGEXiOS.entitlements 's/group\.\$(WGEX_BUNDLE_ID_BASE)/group.example.other/'
expect "check refuses an app in another application group" 1 "WGEXiOS application groups" -- "${CHECK[@]}" --root "$WORK/appgroup"
broken noneNE Extensions/WGEXTunnel-iOS/WGEXTunnel-iOS.entitlements 's/packet-tunnel-provider/dns-proxy/'
expect "check refuses an extension without the packet tunnel entitlement" 1 "packet-tunnel-provider" -- "${CHECK[@]}" --root "$WORK/noneNE"
broken keychain Extensions/WGEXTunnel-iOS/WGEXTunnel-iOS.entitlements 's/\$(AppIdentifierPrefix)\$(WGEX_BUNDLE_ID_BASE)/$(AppIdentifierPrefix)other/'
expect "check refuses different keychain groups" 1 "keychain access group" -- "${CHECK[@]}" --root "$WORK/keychain"
broken extid project.yml 's/\$(WGEX_BUNDLE_ID_BASE)\.tunnel/$(WGEX_BUNDLE_ID_BASE).extension/'
expect "check refuses an extension identifier that is not under the app's" 1 "tunnel extension's bundle identifier" -- "${CHECK[@]}" --root "$WORK/extid"
broken point Extensions/WGEXTunnel-iOS/Info.plist 's/com.apple.networkextension.packet-tunnel/com.apple.widget-extension/'
expect "check refuses an extension that is not a packet tunnel" 1 "is not a com.apple.networkextension.packet-tunnel" -- "${CHECK[@]}" --root "$WORK/point"

# Malformed input is one more problem in the list, never a traceback that hides the others.
malformed() { # malformed <name> <file> <content> <text>: that file replaced, beside an unrelated fault in the other target
  local dir="$WORK/$1" rc=0 out
  fixture "$dir"
  printf '%s' "$3" >"$dir/$2"
  sed 's/group\.\$(WGEX_BUNDLE_ID_BASE)/group.example.other/' "$dir/Apps/WGEXiOS/WGEXiOS.entitlements" >"$dir/edited"
  mv "$dir/edited" "$dir/Apps/WGEXiOS/WGEXiOS.entitlements"
  out="$("${CHECK[@]}" --root "$dir" 2>&1)" || rc=$?
  [[ "$rc" == 1 ]] || fail "$1: exit $rc, wanted 1: $out"
  grep -qF -- "$4" <<<"$out" || fail "$1: missing '$4' in: $out"
  grep -qF -- "WGEXiOS application groups" <<<"$out" || fail "$1: the other problem is not reported: $out"
  ! grep -qF Traceback <<<"$out" || fail "$1: traceback: $out"
  echo "ok: $1 is reported with the other problems"
}
ext_info=Extensions/WGEXTunnel-iOS/Info.plist
malformed arrayroot "$ext_info" '<plist version="1.0"><array/></plist>' "Info.plist is not a property list dictionary"
malformed truncated "$ext_info" '<?xml version="1.0"?><plist version="1.0"><dict>' "Info.plist is missing or is not a property list"
malformed nsextension "$ext_info" '<plist version="1.0"><dict><key>NSExtension</key><string>x</string></dict></plist>' \
  "names no NSExtensionPrincipalClass"
malformed entitlementtypes Extensions/WGEXTunnel-iOS/WGEXTunnel-iOS.entitlements \
  '<plist version="1.0"><dict><key>com.apple.developer.networking.networkextension</key><integer>1</integer><key>keychain-access-groups</key><array><integer>1</integer></array></dict></plist>' \
  "lacks the packet-tunnel-provider"

# --- device.sh: arguments and the dry-run plan, in a throwaway git repository so a dirty tree can be made ------------------
mkdir -p "$WORK/repo/Tools" "$WORK/repo/Config"
cp -R "$ROOT/Tools/device" "$WORK/repo/Tools/"
cp -R "$ROOT/Config/Scripts" "$WORK/repo/Config/"
cp "$ROOT/Config/Base.xcconfig" "$WORK/repo/Config/"
git -C "$WORK/repo" init -q
git -C "$WORK/repo" add -A
git -C "$WORK/repo" -c user.name=t -c user.email=t@example.invalid commit -q -m fixture
DEVICE=(bash "$WORK/repo/Tools/device/device.sh")
expect "no subcommand is a usage error" 2 "usage: just device" -- "${DEVICE[@]}"
expect "unknown subcommand is a usage error" 2 "usage: just device" -- "${DEVICE[@]}" flash
expect "install needs a device" 2 "usage: just device" -- "${DEVICE[@]}" install
expect "install refuses a name that is not an identifier" 1 "not a device identifier" -- "${DEVICE[@]}" install "iPhone; rm -rf"
expect "install plans the install script" 0 "install-ios-device.sh 00008110-001A2B3C4D5E801E" -- \
  "${DEVICE[@]}" install 00008110-001A2B3C4D5E801E --dry-run
expect "install checks the build file first" 0 "stamp.py verify --app" -- \
  "${DEVICE[@]}" install 00008110-001A2B3C4D5E801E --dry-run
expect "list prints the devicectl command" 0 "xcrun devicectl list devices" -- "${DEVICE[@]}" list --dry-run
expect "build takes no unknown flag" 2 "usage: just device" -- "${DEVICE[@]}" build --force
expect "clean tree: build prints the build number" 0 "build number 1" -- "${DEVICE[@]}" build --dry-run
expect "clean tree: build prints the build command without running it" 0 "+ bash Config/Scripts/build.sh ios-device debug" -- \
  "${DEVICE[@]}" build --dry-run
expect "clean tree: build writes the build file" 0 "--revision $(git -C "$WORK/repo" rev-parse HEAD) --tree clean" -- "${DEVICE[@]}" build --dry-run
local_config="$WORK/repo/Config/Local.xcconfig"
echo 'CURRENT_PROJECT_VERSION[config=Release] = 8' >"$local_config"
expect "a Release-only setting leaves the Debug preview at the base value" 0 "build number 1 " -- "${DEVICE[@]}" build --allow-dirty --dry-run
echo 'CURRENT_PROJECT_VERSION[config=Debug] = 7' >>"$local_config"
expect "the preview reads a local Debug setting" 0 "build number 7 " -- "${DEVICE[@]}" build --allow-dirty --dry-run
rm "$local_config"
touch "$WORK/repo/uncommitted"
expect "dirty tree: build refuses" 1 "uncommitted changes" -- "${DEVICE[@]}" build --dry-run
expect "dirty tree: --allow-dirty says so" 0 "(dirty tree)" -- "${DEVICE[@]}" build --allow-dirty --dry-run

expect "dirty tree: the build file will say so" 0 "--tree dirty" -- "${DEVICE[@]}" build --allow-dirty --dry-run

# --- stamp.py: the build file beside the app ---------------------------------------------------------------------------------
STAMP=(python3 -I "$ROOT/Tools/device/stamp.py")
app="$WORK/products/WGEX.app"
first="$(printf '1%.0s' {1..40})" second="$(printf '2%.0s' {1..40})"
make_app() { # make_app <content>: a synthetic bundle
  mkdir -p "$app/PlugIns"
  python3 -I -c 'import plistlib, sys
plistlib.dump({"CFBundleShortVersionString": "2026.12.0", "CFBundleVersion": "7"}, open(sys.argv[1], "wb"))' "$app/Info.plist"
  printf '%s' "$1" >"$app/PlugIns/binary"
}
make_app one
expect "an app without a build file is refused" 1 "no readable build file" -- "${STAMP[@]}" verify --app "$app"
expect "a missing app gets no build file" 1 "WGEX.app" -- "${STAMP[@]}" write --app "$WORK/products/none/WGEX.app" --revision "$first" --tree clean
expect "a build file is written" 0 "revision 111111111111 (clean tree)" -- "${STAMP[@]}" write --app "$app" --revision "$first" --tree clean
expect "the app it was written for passes" 0 "build is revision 111111111111" -- "${STAMP[@]}" verify --app "$app"
make_app two
expect "an app that changed since is refused" 1 "is not the one that 'just device build' made" -- "${STAMP[@]}" verify --app "$app"

# --- device record ---------------------------------------------------------------------------------------------------------
rec() { # rec <out> <stdin text> [extra arguments]: one sitting with fixed facts
  local out="$1" input="$2"
  shift 2
  printf '%s\n' "$input" | "${RECORD[@]}" --device iphone --out "$out" --sha 0123abcd --version 2026.12.0 --build 1 --no-devicectl \
    --model "iPhone 17" --os "iOS 27.0" --date 2026-12-21 "$@"
}
answered() { python3 -I -c 'import json,sys; print(sum(s["result"] is not None for s in json.load(open(sys.argv[1]))["steps"]))' "$1"; }

# A1 pass; A2 fail (the note is required, so an empty one is asked again); A3 pass; quit.
expect "an interrupted sitting is saved and exits 3" 3 "Saved." -- rec "$WORK/r1" $'p\n\nf\n\nbroke\np\n\nq\n'
[[ "$(answered "$WORK/r1/record-iphone.json")" == 3 ]] || fail "expected exactly the 3 answers given"
grep -q '^> \*\*SYNTHETIC DATA ONLY' "$WORK/r1/record-iphone.md" || fail "the record does not say synthetic data at the top"
grep -q '| A2 First launch | none | FAIL | broke |' "$WORK/r1/record-iphone.md" || fail "the failed step is not in the Markdown"
! grep -q '| not available |' "$WORK/r1/record-iphone.md" || fail "a shipped feature is marked as waiting"
echo "ok: answers, the required note and the synthetic-data notice are written"

# Resume: the next prompt is A4 (the step after A3), and nothing answered is asked again.
rec "$WORK/r1" $'p\n\nq\n' >"$WORK/resume.out" || true
grep -q 'Resuming' "$WORK/resume.out" || fail "resume not announced"
! grep -q '^\[A1\]' "$WORK/resume.out" || fail "resume asked an answered step again"
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))["steps"]; assert {s["id"]:s["result"] for s in d}["A4"]=="pass"' \
  "$WORK/r1/record-iphone.json" || fail "resume did not continue at A4"
echo "ok: resume continues after the last answer"
expect "resume refuses another revision" 1 "belongs to revision" -- rec "$WORK/r1" "" --sha ffffffff
cp "$WORK/r1/record-iphone.json" "$WORK/r1.json"
cp "$WORK/r1/record-iphone.md" "$WORK/r1.md"
for revision in 0 0123ab "0123abcd$(printf '0%.0s' {1..33})" 0123ABCD 0123abz ""; do
  expect "resume refuses the malformed revision '$revision'" 1 "not a revision" -- rec "$WORK/r1" "" --sha "$revision"
done
{ cmp -s "$WORK/r1.json" "$WORK/r1/record-iphone.json" && cmp -s "$WORK/r1.md" "$WORK/r1/record-iphone.md"; } ||
  fail "a refused revision rewrote the record"
expect "a shorter valid revision resumes" 3 "Resuming" -- rec "$WORK/r1" q --sha 0123abc
mkdir -p "$WORK/bad"
printf '%s' '{' >"$WORK/bad/record-iphone.json"
expect "a damaged record is refused" 1 "not valid JSON" -- rec "$WORK/bad" ""
[[ "$(cat "$WORK/bad/record-iphone.json")" == '{' ]] || fail "a damaged record was overwritten"

# A step recorded twice is refused: rebuilding the list would keep one answer and drop the other.
for place in before after; do
  mkdir -p "$WORK/twice-$place"
  cp "$WORK/r1/record-iphone.json" "$WORK/r1/record-iphone.md" "$WORK/twice-$place/"
  python3 -I -c 'import json, sys
record = json.load(open(sys.argv[1]))
at = next(i for i, step in enumerate(record["steps"]) if step["id"] == "A2")
record["steps"].insert(at + (sys.argv[2] == "after"), {"id": "A2", "result": "pass", "note": ""})
json.dump(record, open(sys.argv[1], "w"))' "$WORK/twice-$place/record-iphone.json" "$place"
  cp "$WORK/twice-$place/record-iphone.json" "$WORK/twice-$place.json"
  cp "$WORK/twice-$place/record-iphone.md" "$WORK/twice-$place.md"
  expect "a second A2 $place the failed one is refused" 1 "more than once: A2" -- rec "$WORK/twice-$place" "q"
  cmp -s "$WORK/twice-$place.json" "$WORK/twice-$place/record-iphone.json" || fail "the record with a repeated step was rewritten"
  cmp -s "$WORK/twice-$place.md" "$WORK/twice-$place/record-iphone.md" || fail "the Markdown beside a repeated step was rewritten"
done

# Without --sha the record takes revision, tree state, version and build number from the build file, never from Git.
built() { # built <out> [extra arguments]: one short sitting on the build at $app
  local out="$1"
  shift
  printf 'q\n' | "${RECORD[@]}" --app "$app" --device iphone --out "$out" --no-devicectl --model "iPhone 17" --os "iOS 27.0" --date 2026-12-21 "$@"
}
expect "a record refuses an app that its build file does not describe" 1 "is not the one that 'just device build' made" -- built "$WORK/b1"
"${STAMP[@]}" write --app "$app" --revision "$first" --tree dirty >/dev/null
expect "a record reads the build file" 3 "Saved." -- built "$WORK/b1"
grep -qF "| Candidate revision | \`$first\` (working tree had uncommitted changes) |" "$WORK/b1/record-iphone.md" || fail "the build's revision or tree state is not in the record"
grep -qF '| Version and build | 2026.12.0 (7) |' "$WORK/b1/record-iphone.md" || fail "the build's version is not in the record"
expect "the same build resumes" 3 "Resuming" -- built "$WORK/b1"
for field in version build; do
  expect "a $field that is not the built app's is refused" 1 "is not the $field of the built app" -- \
    built "$WORK/b3" "--$field" 8
  [[ ! -e "$WORK/b3/record-iphone.json" ]] || fail "a refused $field was saved"
done
expect "the built app's own version and build are accepted" 3 "Saved." -- built "$WORK/b4" --version 2026.12.0 --build 7
make_app three
"${STAMP[@]}" write --app "$app" --revision "$first" --tree clean >/dev/null
expect "another build of the same revision does not resume" 1 "belongs to another build" -- built "$WORK/b1"
"${STAMP[@]}" write --app "$app" --revision "$second" --tree clean >/dev/null
expect "a build of another revision does not resume" 1 "belongs to another build" -- built "$WORK/b1"
expect "a record without a build file or --sha is refused" 1 "state it with --sha" -- \
  "${RECORD[@]}" --device iphone --out "$WORK/b2" --no-devicectl --model "iPhone 17" --os "iOS 27.0"
grep -qF '(working tree not checked)' "$WORK/r1/record-iphone.md" || fail "a revision given by hand must read as not checked"
echo "ok: a revision given by hand reads as not checked"

v6=0
# Private data never reaches the record: a key, an address, an endpoint and a config line are each refused and asked again.
key="$(python3 -I -c 'print("A"*43+"=")')"
# One sitting per sample: a refused note is asked again, so a second sample would be taken as an answer to that question.
number=0
for sample in "$key" "192.0.2.7 timed out" "vpn.example.net:51820" "Endpoint = x"; do
  number=$((number + 1))
  out="$WORK/private-$number"
  expect "private-looking note $number is refused" 3 "looks like a key, an address or an endpoint" -- \
    rec "$out" "$(printf 'f\n%s\nsafe replacement %s\nq\n' "$sample" "$number")"
  python3 -I -c 'import json, sys
notes = [step["note"] for step in json.load(open(sys.argv[1]))["steps"] if step["result"] == "fail"]
assert notes == [sys.argv[2]], notes' "$out/record-iphone.json" "safe replacement $number" || fail "sample $number: the replacement is not the saved note"
  grep -qF "safe replacement $number |" "$out/record-iphone.md" || fail "sample $number: the replacement is not in the Markdown"
  if grep -rqF -- "$sample" "$out"; then fail "sample $number reached the record"; fi
done
echo "ok: nothing private was stored"
expect "a model that is not plain text is refused" 1 "not acceptable" -- \
  "${RECORD[@]}" --device ipad --out "$WORK/r3" --sha 0123abcd --version 1 --build 1 --no-devicectl --model 'x;rm' --os 'iOS 27'

# Compressed, bracketed and labelled IPv6 addresses are refused too; only the replacement note is kept. A time of day stays.
for address in '2001:db8::1' '[2001:db8::1]:51820' 'peer:2001:db8::1.' 'fe80::1%en0'; do
  out="$WORK/v6-$((++v6))"
  expect "a note naming $address is refused" 3 "looks like a key, an address or an endpoint" -- \
    rec "$out" "$(printf 'f\nno reply from %s today\nfailed at 12:30\nq\n' "$address")"
  grep -q '| FAIL | failed at 12:30 |' "$out/record-iphone.md" || fail "the replacement note is not in the record"
  if grep -rqE 'db8|fe80' "$out"; then fail "an IPv6 address reached the record"; fi
done

# devicectl: only the marketing name and OS are used; the device name and UDID never reach the record.
cat >"$WORK/devices.json" <<'JSON'
{"result": {"devices": [{"identifier": "11111111-2222-3333-4444-555555555555",
  "hardwareProperties": {"udid": "00008110-SYNTHETICUDID0001", "marketingName": "iPad Pro 11-inch", "deviceType": "iPad", "platform": "iOS"},
  "deviceProperties": {"name": "Synthetic Owner's iPad", "osVersionNumber": "27.1"},
  "connectionProperties": {"tunnelState": "connected", "pairingState": "paired"}}]}}
JSON
printf 'q\n' | "${RECORD[@]}" --device ipad --out "$WORK/r4" --sha 0123abcd --version 1 --build 1 --devicectl-json "$WORK/devices.json" >/dev/null || true
grep -q '| Device | iPad Pro 11-inch |' "$WORK/r4/record-ipad.md" || fail "device model not read from devicectl"
grep -q '| OS | iOS 27.1 |' "$WORK/r4/record-ipad.md" || fail "OS not read from devicectl"
if grep -rqE "SYNTHETICUDID|Synthetic Owner|11111111-2222" "$WORK/r4"; then fail "device name or UDID reached the record"; fi
echo "ok: devicectl facts are read, the device name and UDID are not kept"
expect "an iPhone record refuses an iPad's identifier" 1 "but the record is for an iPhone" -- \
  "${RECORD[@]}" --device iphone --out "$WORK/r5" --sha 0123abcd --version 1 --build 1 --devicectl-json "$WORK/devices.json" \
  --udid 00008110-SYNTHETICUDID0001

# Finished: every step answered gives exit 0 and counts every step.
answers="$(python3 -I -c 'print("p\n\n" * 59, end="")')"
expect "a finished sitting exits 0" 0 "Complete." -- rec "$WORK/r6" "$answers"$'\n'
grep -q 'Progress | 59 of 59 answered: 59 pass, 0 fail, 0 not available' "$WORK/r6/record-iphone.md" || fail "final progress line wrong"
echo "ok: a finished record counts every step"

# --- the checklist document and the template list the same steps ---------------------------------------------------------
python3 -I - "$ROOT" <<'PY' || fail "docs/acceptance/iphone-ipad.md and Tools/device/template.json disagree"
import json, re, sys
from pathlib import Path
root = Path(sys.argv[1])
template = json.loads((root / "Tools/device/template.json").read_text())
doc = (root / "docs/acceptance/iphone-ipad.md").read_text()
parts = re.findall(r"^### Part ([A-Z])\. (.+)$", doc, re.M)
assert dict(parts) == template["sections"], (parts, template["sections"])
found = []
for match in re.finditer(r"^#### ([A-Z]\d+)\. (.+?)\n\n\*\*Needs:\*\* (.+?)\n(?:\n\*\*After:\*\* (.+?)\n)?", doc, re.M):
    found.append((match[1], match[2], [] if match[3] == "none" else match[3].split(", "), match[4]))
expected = [(s["id"], s["title"], s["needs"], s.get("after")) for s in template["steps"]]
assert found == expected, "\n".join(map(str, set(found) ^ set(expected)))
assert len(re.findall(r"^#### ", doc, re.M)) == len(expected)
PY
echo "ok: the checklist and the template list the same steps, needs and waiting features"
echo "device tests: all passed"
