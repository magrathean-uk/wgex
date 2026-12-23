#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Host-only tools gate. Test seams use ordinary files and recorded payloads.
set -euo pipefail
# Hermetic: no inherited WGEX_*, STUB_* or FAKE_* variable changes a result (WGEX_LAB_VM, WGEX_LAB_TEST_BIN, the deadline
# knobs, the fake tools' FAKE_* channels, ...); a test that needs one sets it itself. Names only, never values.
# WGEX_BUILD_ROOT is kept: it routes build output (Config/Scripts/build_root.py) and selects no behaviour, so an operator's
# choice of where lab-scripts-test builds must keep working.
removed=()
for name in $(compgen -e); do
  case "$name" in
    WGEX_BUILD_ROOT) ;;
    WGEX_* | STUB_* | FAKE_*)
      removed+=("$name")
      unset "$name"
      ;;
  esac
done
if ((${#removed[@]})); then
  list="$(printf '%s, ' "${removed[@]}")"
  printf 'lab tests: removed inherited variables: %s\n' "${list%, }" >&2
fi
root="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$root"
# Prerequisites first, before anything is built or written: a missing tool, an old one or a scratch root that is not a physical
# path stops here with the reason (Tools/lab/prereq.py). Python is the one thing this line cannot check for itself.
command -v python3 >/dev/null 2>&1 || {
  echo 'lab tests: python3 not found on PATH (Toolchain.lock [homebrew] python3); install it first' >&2
  exit 3
}
# The suites compare resolved paths, and macOS can supply a /var/... symlink path with a trailing slash:
# use the physical TMPDIR before the prerequisite check reads it. One that cannot be entered is left as it is, so that the
# check names it with the fix.
if physical="$(cd "${TMPDIR:-/tmp}" 2>/dev/null && pwd -P)"; then
  TMPDIR="$physical"
  export TMPDIR
fi
python3 -I -B Tools/lab/prereq.py --scope lab-scripts || exit 3
# shellcheck source=Config/Scripts/lib.sh
source "$root/Config/Scripts/lib.sh"
configure_caches
build="$(build_root)"
swift test -j "$WGEX_JOBS" --package-path Tools/leakprobe --scratch-path "$build/spm/leakprobe" --cache-path "$(dependency_cache)/swiftpm"
mkdir -p "$build/lab-tools"
xcrun --sdk macosx clang -mmacosx-version-min=26.0 -std=c11 -D WGEX_LAB_BUILD -Wall -Wextra -Werror Tools/lab/tart/guest/foreign-utun.c -o "$build/lab-tools/foreign-utun"
# The fixture refuses on this host (no root, no hypervisor) before it opens any control socket, and its guard checks
# the guest OS version and the hypervisor sysctl before socket().
if foreign_out="$("$build/lab-tools/foreign-utun" 2>&1)"; then foreign_status=0; else foreign_status=$?; fi
[[ "$foreign_status" == 1 && "$foreign_out" == 'foreign-utun: guarded root guest required' ]] || {
  printf 'foreign-utun did not refuse outside a guarded guest (status %s)\n' "$foreign_status" >&2
  exit 1
}
foreign_src="$(<Tools/lab/tart/guest/foreign-utun.c)"
foreign_pre="${foreign_src%%socket(PF_SYSTEM*}"
[[ "$foreign_pre" == *kern.osproductversion* && "$foreign_pre" == *kern.hv_vmm_present* && "$foreign_pre" == *wgex-lab-host* ]] || {
  echo 'foreign-utun must run the guest VM and marker checks before socket()' >&2
  exit 1
}
python3 -I -B Tools/lab/state.py publish-helpers
# A suite counts only when it printed its own closing line: an interpreter error or a shell that stopped half way can leave
# partial output and, through a pipeline or a wrapper, an exit status that looks fine.
log="$(mktemp -d "$TMPDIR/wgex-lab-run.XXXXXX")"
trap 'rm -rf "$log"' EXIT
python3 -I -B -m unittest discover -s Tools/lab/tests -p 'test_*.py' 2>&1 | tee "$log/python.txt"
python_summary="$(sed -n -E 's/^(Ran [0-9]+ tests? in .*)$/\1/p' "$log/python.txt" | tail -n 1)"
# Some tests print after unittest's own summary (the verdict tool's stdout), so the verdict is the last OK/FAILED line.
python_end="$(sed -n -E '/^(OK|FAILED)( |$)/p' "$log/python.txt" | tail -n 1)"
[[ -n "$python_summary" && "$python_end" == OK* ]] || {
  printf 'lab tests: the Python suite did not end with its OK line (final verdict line: %s)\n' "${python_end:-none}" >&2
  exit 1
}
bash Tools/lab/tart/tests/run.sh 2>&1 | tee "$log/tart.txt"
tart_end="$(tail -n 1 "$log/tart.txt")"
[[ "$tart_end" =~ ^tests:\ ([0-9]+)\ passed,\ 0\ failed$ ]] || {
  printf 'lab tests: the Tart suite did not end with its pass line (last line: %s)\n' "$tart_end" >&2
  exit 1
}
# Expected cases and skips, as counted by the suites themselves; the issue evidence quotes this line.
printf 'lab tests: python [%s; %s]; tart [%s passed]\n' "${python_summary%% in *}" "${python_end}" "${BASH_REMATCH[1]}"
shellcheck Tools/lab/*.sh Tools/lab/tart/*.sh Tools/lab/tart/guest/*.sh Tools/lab/tart/tests/*.sh Tools/lab/lima/*.sh Tools/lab/lima/vm-lima Tools/lab/update/*.sh Tools/lab/corpus/*.sh
