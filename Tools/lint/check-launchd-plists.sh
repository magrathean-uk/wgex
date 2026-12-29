#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Fails on any EnvironmentVariables key in a launchd plist or plist template
# under Daemon/ (plan 03 §4: environment never reaches the privileged daemon).
# Usage: check-launchd-plists.sh [file|dir ...]   (default: Daemon/**/*.plist*)
set -euo pipefail
# shellcheck source=Tools/lint/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

plists=()
if (($#)); then
  while IFS= read -r -d '' f; do plists+=("$f"); done < <(expand_args "$@")
else
  # Repository mode fails closed: git must list the files and the repository always has the daemon's plist (M1-32).
  load_repo_files 'Daemon/**/*.plist*' || exit 1
  if ((${#REPO_FILES[@]} == 0)); then
    echo 'check-launchd-plists: no Daemon plists in the repository listing (a broken index or listing)' >&2
    exit 1
  fi
  plists=("${REPO_FILES[@]}")
fi

found=0
checked=0
for f in ${plists[@]+"${plists[@]}"}; do
  case "$f" in *.plist | *.plist.*) ;; *) continue ;; esac
  checked=$((checked + 1))
  # Keys are read with a parser, so that the layout of the XML does not matter. A template's placeholders are plain
  # text to the XML parser. A file that does not parse is refused.
  rc=0
  python3 -I -c '
import plistlib, sys
from xml.etree import ElementTree

with open(sys.argv[1], "rb") as handle:
    data = handle.read()


def keys(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from keys(item)


try:
    if data.startswith(b"bplist"):
        names = list(keys(plistlib.loads(data)))
    else:
        names = [element.text or "" for element in ElementTree.fromstring(data).iter("key")]
except Exception:
    sys.exit(4)
sys.exit(3 if any(name.strip() == "EnvironmentVariables" for name in names) else 0)' "$f" || rc=$?
  case "$rc" in
    0) ;;
    3)
      echo "EnvironmentVariables key in launchd plist: $(rel "$f")" >&2
      found=1
      ;;
    *)
      echo "unreadable launchd plist: $(rel "$f")" >&2
      found=1
      ;;
  esac
done

if ((found)); then
  echo "check-launchd-plists: FAIL" >&2
  exit 1
fi
echo "check-launchd-plists: ok ($checked plist(s))"
