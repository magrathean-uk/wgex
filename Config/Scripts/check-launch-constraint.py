#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Checks that a thin arm64 Mach-O carries the parent launch constraint slot in its code signature (RISK-30).

Usage: check-launch-constraint.py DAEMON
codesign can drop this slot silently (--preserve-metadata is ignored on a linker-signed input), so the release pipeline runs
this on the signed daemon. The same check as Engine/scripts/check-link.sh, which runs it on the unsigned build product. Reads
bytes only. Exit status 0 when the slot holds a launch-constraint blob; otherwise one line on stderr and status 1.
"""
import pathlib
import struct
import sys

LC_CODE_SIGNATURE = 0x1D
CSSLOT_LAUNCH_CONSTRAINT_PARENT = 9
CSMAGIC_LAUNCH_CONSTRAINT = 0xFADE8181


def has_parent_constraint(data):
    """True when the Mach-O in data has a launch-constraint blob in the parent constraint slot."""
    if data[:4] != bytes.fromhex("cffaedfe"):
        raise ValueError("expected a thin arm64 Mach-O")
    offset = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        command, size = struct.unpack_from("<II", data, offset)
        if command == LC_CODE_SIGNATURE:
            signature = struct.unpack_from("<I", data, offset + 8)[0]
            count = struct.unpack_from(">I", data, signature + 8)[0]
            for index in range(count):
                slot, position = struct.unpack_from(">II", data, signature + 12 + index * 8)
                if slot == CSSLOT_LAUNCH_CONSTRAINT_PARENT:
                    magic, length = struct.unpack_from(">II", data, signature + position)
                    return magic == CSMAGIC_LAUNCH_CONSTRAINT and length > 8
            return False
        offset += size
    return False


def main(argv):
    if len(argv) != 2:
        sys.exit("usage: check-launch-constraint.py DAEMON")
    try:
        found = has_parent_constraint(pathlib.Path(argv[1]).read_bytes())
    except (OSError, ValueError, struct.error) as error:
        sys.exit(f"check-launch-constraint: cannot read {argv[1]}: {error}")
    if not found:
        sys.exit("check-launch-constraint: embedded daemon parent launch constraint missing")
    print("daemon parent launch constraint: present")


if __name__ == "__main__":
    main(sys.argv)
