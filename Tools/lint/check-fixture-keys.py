#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Refuse any key-shaped value under Tests/Fixtures that is not on the reviewed list Tools/lint/fixture-keys.tsv.

    check-fixture-keys.py            the files Git tracks there (with WGEX_LINT_INCLUDE_UNTRACKED=1 also the untracked ones)
    check-fixture-keys.py ROOT       every file under ROOT/Tests/Fixtures (self-test)

gitleaks and secret-shapes.py skip that folder because it holds made-up keys on purpose, so this is the only check that reads
it. The list holds the SHA-256 of each made-up value and says where it comes from. ZIP entries are read too. A finding names
the file and the line and the value's SHA-256, never the value.
"""
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
FOLDER = "Tests/Fixtures"
REVIEWED = Path(__file__).with_name("fixture-keys.tsv")
# 32 bytes as base64 or base64url (padded or not, also directly after `PrivateKey=`) and as hexadecimal.
SHAPES = (re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}(?:=|(?![A-Za-z0-9+/=]))"),
          re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}(?:=|(?![A-Za-z0-9_=-]))"),
          re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{64}(?![0-9A-Za-z])"))


def reviewed(path=REVIEWED):
    values = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            fingerprint, reason = line.split("\t", 1)
            if not re.fullmatch(r"[0-9a-f]{64}", fingerprint) or not reason.strip():
                raise ValueError(f"{path.name}: each line is a SHA-256, a tab and where the value comes from")
            values.add(fingerprint)
    return values


def fixture_files(root, tracked):
    if not tracked:
        return sorted(path for path in (root / FOLDER).rglob("*") if path.is_file())
    listing = ["--cached"]
    if os.environ.get("WGEX_LINT_INCLUDE_UNTRACKED") == "1":
        listing += ["--others", "--exclude-standard"]
    done = subprocess.run(["git", "-C", str(root), "ls-files", "-z", *listing, "--deduplicate", "--", FOLDER],
                          capture_output=True, check=False)
    if done.returncode:
        raise ValueError("git could not list the fixtures")
    return sorted(path for name in done.stdout.decode().split("\0") if name and (path := root / name).is_file())


def parts(name, data):
    """(name, bytes) of a file and, for a ZIP, of each entry in it."""
    yield name, data
    if not (name.lower().endswith(".zip") or data.startswith(b"PK\3\4")):
        return
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for entry in archive.infolist():
                yield from parts(f"{name}:{entry.filename}", archive.read(entry))
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, ValueError, EOFError) as error:
        # A damaged sample is judged by its bytes alone; a file that calls itself a ZIP must be readable.
        if name.lower().endswith(".zip"):
            raise ValueError(f"{name}: cannot read the archive ({type(error).__name__})") from None


def findings(name, data, allowed):
    # UTF-16 text differs from ASCII by NUL bytes only, so dropping them reads both; JSON may write a slash as \/.
    text = data.replace(b"\0", b"").replace(b"\\/", b"/").decode("latin-1")
    for number, line in enumerate(re.split(r"\r\n|\r|\n", text), 1):
        for fingerprint in sorted({hashlib.sha256(value.encode()).hexdigest() for shape in SHAPES for value in shape.findall(line)}):
            if fingerprint not in allowed:
                yield f"{name} line {number}: unreviewed key-shaped value, SHA-256 {fingerprint}"


def main(argv):
    root = Path(argv[0]) if argv else ROOT
    try:
        allowed = reviewed()
        files = fixture_files(root, tracked=not argv)
        if not files:
            raise ValueError(f"no files under {FOLDER} (a broken index or listing)")
        found = [line for path in files for name, data in parts(path.relative_to(root).as_posix(), path.read_bytes())
                 for line in findings(name, data, allowed)]
    except (OSError, ValueError) as error:
        print(f"check-fixture-keys: {error}", file=sys.stderr)
        return 1
    for line in found:
        print(line, file=sys.stderr)
    if found:
        print("check-fixture-keys: FAIL. If a value is a key that anyone has used, do not commit it. If you made it up for a test, "
              "add its SHA-256 and where it comes from to Tools/lint/fixture-keys.tsv", file=sys.stderr)
        return 1
    print(f"check-fixture-keys: ok ({len(files)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
