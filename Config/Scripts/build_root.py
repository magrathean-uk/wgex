# SPDX-License-Identifier: MIT
"""Canonical, checkout-scoped build output resolver for shell and Python tools."""
import hashlib
import os
from pathlib import Path
import sys


def build_root(repository=None, environment=None):
    """Return <base>/<checkout name>-<12 hex digits of its path>, rejecting a relative base, the source tree and its parent.

    The path digest keeps two checkouts with the same folder name apart; Tools/lab/state.py names its folder alike.
    """
    repository = Path(repository) if repository is not None else Path(__file__).resolve().parents[2]
    environment = os.environ if environment is None else environment
    fallback = Path(environment.get("TMPDIR") or "/tmp") / "wgex-build"
    base = Path(environment.get("WGEX_BUILD_ROOT") or environment.get("CLEAN_DEV_BUILDS") or fallback)
    resolved = repository.resolve()
    output = base / f"{resolved.name}-{hashlib.sha256(os.fsencode(resolved)).hexdigest()[:12]}"
    if (not base.is_absolute() or base.resolve() == resolved.parent or base.resolve().is_relative_to(resolved)
            or output.resolve().is_relative_to(resolved)):
        raise ValueError("build_root: WGEX_BUILD_ROOT/build base must be absolute, outside the repository and not the folder it is in")
    return output


if __name__ == "__main__":
    try:
        sys.stdout.write(str(build_root(Path(sys.argv[1]) if len(sys.argv) > 1 else None)))
    except ValueError as error:
        sys.exit(str(error))
