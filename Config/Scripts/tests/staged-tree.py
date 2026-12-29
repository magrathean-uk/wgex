# SPDX-License-Identifier: MIT
"""Prove indexed lint against a fully staged disposable copy, never the real index."""
import os
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]


def listed(*arguments):
    data = subprocess.check_output(["git", "-C", str(ROOT), "ls-files", "-z", *arguments])
    return {name for name in data.decode().split("\0") if name}


def drop_git_variables(environment):
    """Delete every GIT_* name from environment in place, as gate entry does (Config/Scripts/knobs.py, "Git knobs").

    An absolute GIT_INDEX_FILE or GIT_DIR would point `git add -A` and both lint children at the caller's repository."""
    names = [name for name in environment if name.startswith("GIT_")]
    for name in names:
        del environment[name]
    return len(names)


def copy_files(root, names, tree):
    """Copy the named files from root to tree; returns {name: (Git mode, link text or None)} for what was copied.

    A symbolic link stays a link with the same text. One that would not reach a copied file is an error that names it: the
    linters would otherwise read a different tree. An ordinary file deleted from the checkout is left out, as Git would."""
    copied = {}
    for name in sorted(names):
        source, destination = root / name, tree / name
        if source.is_symlink():
            copied[name] = ("120000", os.readlink(source))
        elif source.is_file():
            copied[name] = ("100755" if source.stat().st_mode & 0o100 else "100644", None)
        else:
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination, follow_symlinks=False)
    unsupported = []
    top = Path(os.path.realpath(tree))
    for name, (_, link) in copied.items():
        if link is None:
            continue
        if os.path.isabs(link):
            unsupported.append(f"{name} -> {link} (absolute target)")
        elif not Path(os.path.realpath(tree / name)).is_relative_to(top):
            unsupported.append(f"{name} -> {link} (target outside the repository)")
        elif not (tree / name).is_file():  # not the realpath, which accepts "gone/../file" and "file/"
            unsupported.append(f"{name} -> {link} (target is not a file in the snapshot)")
    if unsupported:
        raise RuntimeError("snapshot cannot keep these symbolic links: " + "; ".join(unsupported))
    return copied


def check_index(tree, copied):
    """Refuse an index of tree that lacks a copied file, or holds it with another mode or another link text."""
    listing = subprocess.check_output(["git", "-C", str(tree), "ls-files", "--stage", "-z"]).decode()
    staged = {}
    for record in filter(None, listing.split("\0")):
        fields, name = record.split("\t", 1)
        staged[name] = fields.split()[:2]
    wrong = []
    for name, (mode, link) in copied.items():
        staged_mode, blob = staged.get(name, (None, None))
        if staged_mode is None:
            wrong.append(f"{name} (not staged)")
        elif staged_mode != mode:
            wrong.append(f"{name} (mode {staged_mode}, not {mode})")
        elif link is not None and subprocess.check_output(
                ["git", "-C", str(tree), "cat-file", "blob", blob]) != os.fsencode(link):
            wrong.append(f"{name} (another link text)")
    if wrong:
        raise RuntimeError("snapshot did not stage these files as copied: " + "; ".join(wrong))


def main():
    started = time.monotonic()
    # Before the first git command, and in place, so that no child process inherits one.
    dropped = drop_git_variables(os.environ)
    if dropped:
        print(f"staged-tree: dropped {dropped} inherited GIT_* variables", flush=True)
    index_name = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "--git-path", "index"], text=True).strip()
    index = Path(index_name) if Path(index_name).is_absolute() else ROOT / index_name
    original_index = hashlib.sha256(index.read_bytes()).digest()
    build = Path(subprocess.check_output(
        ["bash", "-c", 'source "$1"; build_root', "_", str(ROOT / "Config/Scripts/lib.sh")], text=True))
    logs = build / "verification"
    logs.mkdir(parents=True, exist_ok=True)
    tracked = listed("--cached", "--deduplicate")
    new = listed("--others", "--exclude-standard")
    with tempfile.TemporaryDirectory(prefix="wgex-staged-proof-", dir=os.environ["TMPDIR"]) as directory:
        work = Path(directory)
        tree = work / "staged-tree"
        tree.mkdir()
        copied = copy_files(ROOT, tracked | new, tree)
        # Manifest evaluation can inspect ignored binary target paths; never stage these products.
        binary = ROOT / "Packages/WGEXEngine/Binary"
        if binary.is_dir():
            shutil.copytree(binary, tree / "Packages/WGEXEngine/Binary", dirs_exist_ok=True)
        subprocess.run(["git", "init", "-q", "--template=", str(tree)], check=True)
        subprocess.run(["git", "-C", str(tree), "add", "-A"], check=True)
        check_index(tree, copied)
        missing = sorted(new - copied.keys())
        if missing:
            # A nested repository cannot be linted here: refuse it by name, never skip it.
            raise RuntimeError(f"snapshot did not stage every copied/new file: {', '.join(missing)}")
        env = os.environ | {"WGEX_BUILD_ROOT": str(work / "builds")}
        results = []
        for label, command in (("licences", ["bash", "Tools/lint/check-licences.sh"]),
                               ("lint", ["just", "lint"])):
            step = time.monotonic()
            with (logs / f"staged-tree-{label}.log").open("wb") as output:
                result = subprocess.run(command, cwd=tree, env=env, stdout=output, stderr=subprocess.STDOUT)
            elapsed = time.monotonic() - step
            print(f"staged-tree: {label} exit={result.returncode} seconds={elapsed:.2f}", flush=True)
            results.append(result.returncode)
        if hashlib.sha256(index.read_bytes()).digest() != original_index:
            raise RuntimeError("real index changed during the disposable-tree proof")
        links = sum(link is not None for _, link in copied.values())
        print(f"staged-tree: {len(copied)} files ({links} symbolic links), {len(new)} new files all staged; "
              "real index byte hash unchanged", flush=True)
        print(f"staged-tree: total seconds={time.monotonic() - started:.2f}", flush=True)
        return 1 if any(results) else 0


if __name__ == "__main__":
    sys.exit(main())
