# SPDX-License-Identifier: MIT
"""The digest of the lab peer's public key, as `just lab peer up` found it, kept in the lab state (never the key itself).

`peer up` makes new keys every time, so a fixed fixture value can never match the peer that is actually up. `peer up` records
the 12-hex digest that the live check computes (sha256 of the public key text, first 12 hex characters), and the live
check compares the running peer with it.

  peer-key.py record     read the 12-hex digest from stdin, write it to <state>/peer/server-key-hash (0600, atomic)
  peer-key.py show       print the recorded digest; exit 1 and say so when none is recorded"""
import importlib.util
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("peer_key_state", ROOT / "Tools/lab/state.py")
STATE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(STATE)
DIGEST = re.compile(r"[0-9a-f]{12}")


def record_path(root=ROOT, home=None):
    return STATE.state_directory(root, home) / "peer" / "server-key-hash"


def record(text, root=ROOT, home=None):
    """Store a digest. Anything that is not exactly 12 lowercase hex characters is refused, so a key can never land here."""
    digest = text.strip()
    if not DIGEST.fullmatch(digest):
        raise ValueError("not a 12-hex key digest")
    path = record_path(root, home)
    STATE.ensure_directory(path.parent)
    temporary = path.with_name(path.name + ".next")
    if path.is_symlink() or temporary.is_symlink():
        raise ValueError("unsafe peer key record")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(digest + "\n")
    temporary.replace(path)
    return path


def recorded(root=ROOT, home=None):
    """The recorded digest, or None when `peer up` recorded none (or the file is not a plain digest)."""
    path = record_path(root, home)
    try:
        if path.is_symlink() or not path.is_file():
            return None
        digest = path.read_text().strip()
    except OSError:
        return None
    return digest if DIGEST.fullmatch(digest) else None


def main(argv):
    if argv[1:] == ["record"]:
        try:
            path = record(sys.stdin.read(200))
        except (OSError, ValueError) as error:
            sys.stderr.write(f"peer-key: {error}\n")
            return 1
        print(f"peer key digest recorded: {path}")
        return 0
    if argv[1:] == ["show"]:
        digest = recorded()
        if digest is None:
            sys.stderr.write("peer-key: no digest recorded; run just lab peer up\n")
            return 1
        print(digest)
        return 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
