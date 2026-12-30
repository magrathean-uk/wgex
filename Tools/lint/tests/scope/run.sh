#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
root="$1"
out="$2/scope"
mkdir -p "$out/repo/Tools/lint" "$out/repo/Config/Scripts" "$out/repo/.plan/nested" "$out/repo/Sources" "$out/bin" "$out/global"
cp "$root/Tools/lint/"{lib.sh,check-public-prose.sh,prose-report.py,public-prose-denylist.txt,check-no-secrets-in-strings.sh,secret-shapes.py,non-secret-shapes.tsv} "$out/repo/Tools/lint/"
cp "$root/Config/Scripts/lib.sh" "$root/Config/Scripts/build_root.py" "$out/repo/Config/Scripts/"
cp "$root/typos.toml" "$out/repo/typos.toml"
cp "$root/Tools/lint/tests/prose/denylisted.md" "$out/repo/.plan/nested/prose.md"
cp "$root/Tools/lint/tests/secrets/base64.swift" "$out/repo/.plan/nested/secret.swift"
cp "$root/Tools/lint/tests/typos/misspelled.md" "$out/repo/.plan/nested/typo.md"
printf 'Clean text.\n' >"$out/repo/Sources/clean.md"
git -C "$out/repo" -c init.defaultBranch=main init -q
git -C "$out/repo" add -f .
(cd "$out/repo" && Tools/lint/check-public-prose.sh && Tools/lint/check-no-secrets-in-strings.sh && typos --force-exclude .plan/nested/typo.md Sources/clean.md)
"$out/repo/Tools/lint/check-public-prose.sh" "$out/repo/.plan/nested/prose.md"
"$out/repo/Tools/lint/check-no-secrets-in-strings.sh" "$out/repo/.plan/nested/secret.swift"
cp "$out/repo/.plan/nested/prose.md" "$out/repo/Sources/prose.md"
cp "$out/repo/.plan/nested/secret.swift" "$out/repo/Sources/secret.swift"
cp "$out/repo/.plan/nested/typo.md" "$out/repo/Sources/typo.md"
if "$out/repo/Tools/lint/check-public-prose.sh" "$out/repo/Sources/prose.md" >/dev/null 2>&1; then exit 1; fi
# The git-ignored list of private names: without it the check says so; with it a listed term fails and is never printed.
"$out/repo/Tools/lint/check-public-prose.sh" "$out/repo/Sources/clean.md" >"$out/no-private.log" 2>&1
grep -q 'no private terms were checked' "$out/no-private.log"
printf '# names\nFixtureHostName\n' >"$out/repo/Tools/lint/private-prose-terms.local.txt"
printf 'Clean text.\nIt ran on fixturehostname.\n' >"$out/repo/Sources/private.md"
if "$out/repo/Tools/lint/check-public-prose.sh" "$out/repo/Sources/private.md" >"$out/private.log" 2>&1; then exit 1; fi
grep -q '^private term #1: Sources/private.md line 2$' "$out/private.log"
if grep -qiE 'fixturehostname|no private terms' "$out/private.log"; then exit 1; fi
# An `#allow <path> <term>` line passes that term in that file only: not another term there, nor the term anywhere else.
printf '\nFixtureAllowedTerm\nFixtureOtherTerm\n#allow Sources/allowed.md FixtureAllowedTerm\n' >>"$out/repo/Tools/lint/public-prose-denylist.txt"
printf 'It names fixtureallowedterm.\n' >"$out/repo/Sources/allowed.md"
cp "$out/repo/Sources/allowed.md" "$out/repo/Sources/not-allowed.md"
"$out/repo/Tools/lint/check-public-prose.sh" "$out/repo/Sources/allowed.md" >/dev/null 2>&1
if "$out/repo/Tools/lint/check-public-prose.sh" "$out/repo/Sources/not-allowed.md" >"$out/elsewhere.log" 2>&1; then exit 1; fi
grep -q 'denylisted term #.*: Sources/not-allowed.md line 1$' "$out/elsewhere.log"
printf 'It names FixtureOtherTerm.\n' >>"$out/repo/Sources/allowed.md"
if "$out/repo/Tools/lint/check-public-prose.sh" "$out/repo/Sources/allowed.md" >"$out/other-term.log" 2>&1; then exit 1; fi
grep -q 'denylisted term #.*: Sources/allowed.md line 2$' "$out/other-term.log"
if grep -q 'line 1$' "$out/other-term.log"; then exit 1; fi
if "$out/repo/Tools/lint/check-no-secrets-in-strings.sh" "$out/repo/Sources/secret.swift" >/dev/null 2>&1; then exit 1; fi
if typos --config "$out/repo/typos.toml" --force-exclude "$out/repo/Sources/typo.md" >/dev/null 2>&1; then exit 1; fi
cat >"$out/bin/git" <<STUB
#!/bin/sh
printf '%s\\n' '$out/global'
STUB
cat >"$out/global/pre-commit" <<STUB
#!/bin/sh
printf global > '$out/global-ran'
STUB
chmod +x "$out/bin/git" "$out/global/pre-commit"
if PATH="$out/bin:/usr/bin:/bin" /bin/bash "$root/.githooks/pre-commit" >"$out/hook.log" 2>&1; then exit 1; fi
# One command each: set -e ignores a failure on the left of &&.
[ -f "$out/global-ran" ]
grep -q 'refusing commit' "$out/hook.log"
cat >"$out/bin/pre-commit" <<STUB
#!/bin/sh
printf framework > '$out/framework-ran'
STUB
chmod +x "$out/bin/pre-commit"
PATH="$out/bin:/usr/bin:/bin" /bin/bash "$root/.githooks/pre-commit"
[ -f "$out/framework-ran" ]
# pre-push tests the checkout, so it runs the gate only for a push of exactly that commit, and always lets a deletion pass.
push="$out/push"
mkdir -p "$push/bin" "$push/repo/Config/Scripts"
cp "$root/Config/Scripts/knobs.py" "$push/repo/Config/Scripts/"
cat >"$push/bin/just" <<STUB
#!/bin/sh
printf 'just %s\n' "\$*" >> '$push/calls'
exit "\$(cat '$push/status')"
STUB
chmod +x "$push/bin/just"
echo 0 >"$push/status"
push_git() { git -C "$push/repo" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"; }
push_git -c init.defaultBranch=main init -q
printf 'one\n' >"$push/repo/file"
push_git add file Config
push_git commit -q -m one
old="$(push_git rev-parse HEAD)"
printf 'two\n' >"$push/repo/file"
push_git commit -q -a -m two
new="$(push_git rev-parse HEAD)"
none=0000000000000000000000000000000000000000
pre_push() { # pre_push <stdin text> [NAME=value...]: the hook in the scratch repository, with only these JUST_* variables
  local input="$1"
  shift
  : >"$push/calls"
  (
    for name in ${!JUST_@}; do unset "$name"; done
    cd "$push/repo" || exit 1
    printf '%b' "$input" | env PATH="$push/bin:$PATH" "$@" /bin/bash "$root/.githooks/pre-push" origin url
  ) >"$push/log" 2>&1
}
pre_push "refs/heads/main $new refs/heads/main $none\n"
grep -qx 'just check' "$push/calls"
# The hook ends with the gate's own status.
echo 3 >"$push/status"
status=0
pre_push "refs/heads/main $new refs/heads/main $none\n" || status=$?
[ "$status" -eq 3 ]
grep -qx 'just check' "$push/calls"
echo 0 >"$push/status"
# A variable that changes what just runs is refused by name, without its value, before just starts; one for colour is not.
for name in JUST_DRY_RUN JUST_JUSTFILE JUST_FIXTURE_UNKNOWN; do
  if pre_push "refs/heads/main $new refs/heads/main $none\n" "$name=true"; then exit 1; fi
  grep -q "refused: inherited $name changes what just runs" "$push/log"
  if grep -q true "$push/log"; then exit 1; fi
  [ ! -s "$push/calls" ]
done
pre_push "refs/heads/main $new refs/heads/main $none\n" JUST_COLOR=never
grep -qx 'just check' "$push/calls"
pre_push "(delete) $none refs/heads/gone $old\n"
[ ! -s "$push/calls" ]
pre_push "(delete) $none refs/heads/gone $old\n" JUST_DRY_RUN=true
[ ! -s "$push/calls" ]
if pre_push "refs/heads/main $new refs/heads/main $none\nrefs/heads/other $old refs/heads/other $none\n"; then exit 1; fi
grep -q 'refs/heads/other .* is not the commit that is checked out' "$push/log"
[ ! -s "$push/calls" ]
printf 'fix\n' >>"$push/repo/file"
if pre_push "refs/heads/main $new refs/heads/main $none\n"; then exit 1; fi
grep -q 'changes or new files that are not in the commit' "$push/log"
[ ! -s "$push/calls" ]
push_git checkout -q file
printf 'new\n' >"$push/repo/untracked"
if pre_push "refs/heads/main $new refs/heads/main $none\n"; then exit 1; fi
[ ! -s "$push/calls" ]
