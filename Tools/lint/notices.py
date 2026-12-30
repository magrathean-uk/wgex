#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate THIRD_PARTY_NOTICES.md from Vendor/PATCHES.md and go-licenses.

Run as `python3 -I Tools/lint/notices.py [--check] [--output PATH]`.

Default: write THIRD_PARTY_NOTICES.md at the repository root.
--check: verify the adapted and reference source, test-support and Swift package notices and the ledger, and write nothing.
         Every row of the distributed Go module table must have its licence text, and every text its row.
         Offline: upstream source files are not fetched. Every source row links to its origin at the pinned commit and has a
         well-formed SHA-256; every licence text is present and matches its SHA-256; every origin has a NOTICE and a licence
         row; Vendor/ holds nothing else; the Status cells and the "Adapted from" headers in Packages/ agree with the
         Adaptations table.
--output PATH: write somewhere else ("-" for stdout).

Sources:
  * Config/Package.resolved: every Swift package linked into a shipped product must
    have an entry in SWIFT_PACKAGES (version and licence-text digest pinned) and its
    licence text under Config/Licences/. A pin with no entry is an error.
  * Vendor/PATCHES.md (Origins, source file and licence text tables) plus each origin's NOTICE and licence text.
  * `go-licenses report` in Engine/go (distributed) and Tools/testpeer
    (test-only, listed separately as not distributed). If the module is absent
    or go-licenses fails, a clearly marked placeholder section is emitted and
    the exit status stays 0.
  * GO_COPYRIGHTS, for a distributed Go module whose licence file has no copyright notice, compared with the module's
    source files in the Apple builds.

Standard library only. The output is deterministic (no timestamps).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VENDOR = ROOT / "Vendor"
LEDGER = VENDOR / "PATCHES.md"
OWN_MODULE_PREFIX = "github.com/magrathean-uk/wgex"
GO_TEMPLATE = "{{range .}}{{.Name}}\t{{.Version}}\t{{.LicenseName}}\t{{.LicenseURL}}\n{{end}}"

# go-licenses reads the default build without tests, so its reports omit these test-only dependencies.
TEST_MODULES = {
    "gvisor.dev/gvisor": ("Apache-2.0", "0fbab5c58efbdf6d31e8085214f2dd821659c03d73cff3ed2b08e98826ea1cd9"),
    "github.com/google/btree": ("Apache-2.0", "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"),
    "golang.org/x/exp": ("BSD-3-Clause", "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad"),
    "golang.org/x/time": ("BSD-3-Clause", "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad"),
}

# Remote Swift packages linked into shipped products, keyed by the identity in Config/Package.resolved.
# (display name, pinned version, licence summary, text file under Config/Licences/, SHA-256 of that file).
# The text is copied unchanged from the pinned source checkout. A version bump must re-read the upstream
# licence file, replace the copy and update the digest here.
SWIFT_PACKAGES = {
    "sparkle": (
        "Sparkle",
        "2.11.1",
        "MIT, plus the notices of the components its LICENSE file lists (bsdiff and SUSignatureVerifier BSD-style, sais-lite MIT, ed25519 zlib-style)",
        "Sparkle/LICENSE",
        "389a4e4e9a32f059775b13a06e25a591445ba229d2838d26dd3e7c0c45127cfe",
    ),
}
RESOLVED = ROOT / "Config" / "Package.resolved"
LICENCE_DIR = ROOT / "Config" / "Licences"

# The Go standard library is linked into every engine build. Its licence is byte-identical to the
# golang.org/x/* licence files; the digest below is the Go distribution's LICENSE.
GO_STDLIB_DIGEST = "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad"
GO_STDLIB_SOURCE = "Engine/go/vendor/golang.org/x/sys/LICENSE"

# The copyright notice of a distributed module whose licence file has none, as the headers of the source files in the Apple
# builds give it. The generator compares it with those files (check_go_copyrights).
GO_COPYRIGHTS = {
    "golang.zx2c4.com/wireguard": "Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.",
}
# In a licence file: a dated line of its own, so that "the above copyright notice" is not taken for one.
LICENCE_COPYRIGHT = re.compile(r"(?m)^[ \t]*Copyright\b.*\b(?:19|20)\d\d\b")
# In a source file: every line that may be a notice, in any form and with or without a year. A person reads what is new.
SOURCE_COPYRIGHT = re.compile(r"(?im)^[ \t/*#]*((?:.*(?:copyright|\u00a9|\(c\)[ \t]*(?:19|20)\d\d)|\(c\)[ \t]+\w).*?)[ \t*/]*$")
# The package and the targets of the shipped archives (Engine/scripts/lib.sh); the tvOS slices use GOOS=ios too.
APPLE_PACKAGE = "./bridge"
APPLE_SYSTEMS = ("darwin", "ios")

# Vendored modules compiled only for Windows targets (never linked into a shipped product).
WINDOWS_MODULES = {
    "golang.zx2c4.com/wintun": "MIT",
}

# Licence file per origin directory, used for the embedded texts.
LICENCE_FILES = {
    "wireguard-apple": "COPYING",
    "wombat-vpn": "LICENSE",
    "firezone": "LICENSE",
}

# The header line of a WGEX source file with adapted code: "// Adapted from <origin> <path in the origin>/<file>".
ADAPTED_HEADER = re.compile(r"(?m)^// Adapted from (wireguard-apple|wombat-vpn|firezone) (?:swift/apple )?(?:\S+/)?([^/\s]+\.swift)\b")

HEADER = """# Third-party notices

<!-- Generated by Tools/lint/notices.py from Vendor/PATCHES.md and go-licenses. Do not edit. -->

WGEX is MIT-licensed (see `LICENSE`). It includes the third-party material
listed below. Licence texts are reproduced in full for adapted and reference
source. Go module licences are listed with their SPDX names and canonical URLs.

"WireGuard" is a registered trademark of Jason A. Donenfeld. WGEX is not
affiliated with or endorsed by the WireGuard project.
"""


class LedgerError(Exception):
    pass


def table(title: str, columns: tuple[str, ...]) -> list[dict[str, str]]:
    """Return one dict per row of the table under `## title` in Vendor/PATCHES.md."""
    if not LEDGER.is_file():
        raise LedgerError(f"missing {LEDGER.relative_to(ROOT)}")
    lines = LEDGER.read_text(encoding="utf-8").splitlines()
    try:
        start = lines.index(f"## {title}")
    except ValueError as exc:
        raise LedgerError(f"PATCHES.md has no '## {title}' section") from exc
    found: list[list[str]] = []
    for line in lines[start + 1 :]:
        if line.startswith("## "):
            break
        if line.startswith("|"):
            found.append([c.strip().strip("`") for c in line.strip().strip("|").split("|")])
    if len(found) < 3:
        raise LedgerError(f"PATCHES.md '{title}' table is empty")
    header = found[0]
    missing = set(columns) - set(header)
    if missing:
        raise LedgerError(f"'{title}' columns missing: {sorted(missing)}")
    for cells in found[2:]:
        if len(cells) != len(header):
            raise LedgerError(f"ledger row has {len(cells)} cells, expected {len(header)}: {cells[0]}")
    return [dict(zip(header, cells, strict=True)) for cells in found[2:]]


def parse_origins() -> dict[str, dict[str, str]]:
    """Origin folder -> its repository, the subfolder the grant covers, full commit and licence, from the Origins table."""
    origins: dict[str, dict[str, str]] = {}
    for row in table("Origins", ("Directory", "Repository", "Full commit", "Licence")):
        name = row["Directory"].removeprefix("Vendor/").rstrip("/")
        repository = (row["Repository"].split() or [""])[0]
        subfolder = re.search(r"\(`([^`]+/)` only\)", row["Repository"])
        if not (name and repository and row["Licence"]) or not re.fullmatch(r"[0-9a-f]{40}", row["Full commit"]):
            raise LedgerError(f"Origins row needs a directory, repository, licence and 40-character commit: {name or '?'}")
        if name in origins:
            raise LedgerError(f"origin listed twice: {name}")
        origins[name] = {"repository": repository, "subfolder": subfolder.group(1) if subfolder else "",
                         "commit": row["Full commit"], "licence": row["Licence"]}
    return origins


def parse_ledger() -> list[dict[str, str]]:
    """The rows of both file tables; "Table" says which one a row is from."""
    link = "Upstream link"
    sources = table("Source files (upstream, not copied)",
                    ("File", link, "Licence", "Destination package", "Status", "SHA-256 (at the pinned commit)"))
    licences = table("Licence texts (copied)", ("File", link, "Licence", "SHA-256"))
    for row in sources:
        row["Table"], row["SHA-256"] = "source", row.pop("SHA-256 (at the pinned commit)")
    for row in licences:
        row["Table"] = "licence"
    return sources + licences


def licence_file(origin: str) -> str:
    return f"{origin}/{LICENCE_FILES.get(origin, 'LICENSE')}"


def upstream_url(row: dict[str, str]) -> str | None:
    """The address in a row's Markdown link cell."""
    match = re.fullmatch(r"\[[^\]]+\]\((https://[^()\s]+)\)", row["Upstream link"])
    return match.group(1) if match else None


def adaptations() -> dict[str, str]:
    """Upstream file -> the destination cells of its rows in the Adaptations table of Vendor/PATCHES.md."""
    found: dict[str, str] = {}
    for line in LEDGER.read_text(encoding="utf-8").partition("\n## Adaptations\n")[2].splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("| `") and len(cells) == 4:
            found[cells[0].strip("`")] = found.get(cells[0].strip("`"), "") + cells[2]
    return found


def check_adaptations(rows: list[dict[str, str]]) -> list[str]:
    """A source file is `adapted` exactly when it has an Adaptations row, and every adapted file in Packages/ is in one."""
    adapted = adaptations()
    sources = {r["File"]: r["Status"] for r in rows if r["Table"] == "source"}
    problems = [f"{rel}: Status must be '{'adapted' if rel in adapted else 'reference only'}' (Adaptations table)"
                for rel, status in sources.items() if status != ("adapted" if rel in adapted else "reference only")]
    problems += [f"{rel}: in the Adaptations table but not in the source file table" for rel in sorted(set(adapted) - set(sources))]
    for path in sorted((ROOT / "Packages").glob("*/*/**/*.swift")):
        for origin, name in ADAPTED_HEADER.findall(path.read_text(encoding="utf-8")):
            destinations = "".join(cell for rel, cell in adapted.items() if rel.startswith(origin + "/") and rel.endswith("/" + name))
            if f"/{path.name}`" not in destinations and f"`{path.name}`" not in destinations:
                problems.append(f"{path.relative_to(ROOT)}: says it is adapted from {origin} {name} but has no Adaptations row")
    return problems


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_ledger(rows: list[dict[str, str]]) -> list[str]:
    try:
        origins = parse_origins()
    except LedgerError as exc:
        return [str(exc)]
    problems: list[str] = []
    listed: set[str] = set()
    for row in rows:
        rel = row["File"]
        if rel in listed:
            problems.append(f"{rel}: listed twice")
            continue
        listed.add(rel)
        problems += [f"{rel}: empty '{column}' cell" for column, value in row.items() if not value]
        name, _, rest = rel.partition("/")
        origin = origins.get(name)
        if origin is None:
            problems.append(f"{rel}: origin is not in the Origins table")
            continue
        expected = f"{origin['repository']}/blob/{origin['commit']}/{origin['subfolder']}{rest}"
        if upstream_url(row) != expected:
            problems.append(f"{rel}: link must be {expected}")
        if row["Licence"] and row["Licence"] != origin["licence"].split(" (")[0]:
            problems.append(f"{rel}: licence differs from the Origins table")
        digest_ok = re.fullmatch(r"[0-9a-f]{64}", row["SHA-256"]) is not None
        if not digest_ok:
            problems.append(f"{rel}: SHA-256 is not 64 hex digits")
        if row["Table"] == "source":
            if rel == licence_file(name):
                problems.append(f"{rel}: a licence text belongs in the licence table")
        elif rel != licence_file(name):
            problems.append(f"{rel}: the licence table takes only {licence_file(name)}")
        elif not (VENDOR / rel).is_file():
            problems.append(f"{rel}: licence text missing under Vendor/")
        elif digest_ok and sha256(VENDOR / rel) != row["SHA-256"]:
            problems.append(f"{rel}: licence text differs from the ledger SHA-256")
    allowed = {"PATCHES.md"}
    for name in sorted(origins):
        allowed |= {f"{name}/NOTICE", licence_file(name)}
        if not (VENDOR / name / "NOTICE").is_file():
            problems.append(f"Vendor/{name}/NOTICE missing")
        if not any(r["Table"] == "licence" and r["File"] == licence_file(name) for r in rows):
            problems.append(f"{name}: no licence row")
    for path in sorted(p for p in VENDOR.rglob("*") if p.is_symlink() or not p.is_dir()):
        rel = path.relative_to(VENDOR).as_posix()
        if path.name != ".DS_Store" and (rel not in allowed or path.is_symlink()):
            problems.append(f"{rel}: not allowed under Vendor/ (only PATCHES.md, NOTICE and licence texts)")
    return problems + check_adaptations(rows)


def source_section(rows: list[dict[str, str]]) -> str:
    out = ["## Adapted and reference source\n"]
    for name, origin in sorted(parse_origins().items()):
        sources = [r for r in rows if r["Table"] == "source" and r["File"].startswith(name + "/")]
        out.append(f"### {name}\n")
        out.append(f"- Origin: {origin['repository']}")
        out.append(f"- Commit: `{origin['commit']}`")
        out.append(f"- Licence: {origin['licence']}")
        out.append(f"- Files: {len(sources)} listed, not copied into this repository")
        out.append("")
        for status, title in (("adapted", "Adapted in WGEX (destinations in `Vendor/PATCHES.md`):"),
                              ("reference only", "Read for reference only; no code in WGEX is taken from these:")):
            files = [f"  - [`{r['File']}`]({upstream_url(r)})" for r in sources if r["Status"] == status]
            out += [title, "", *files, ""] if files else []
        notice = VENDOR / name / "NOTICE"
        lic = VENDOR / licence_file(name)
        if notice.is_file():
            out.append(f"Origin notice (`Vendor/{name}/NOTICE`):\n")
            out.append("```text\n" + notice.read_text(encoding="utf-8").rstrip() + "\n```\n")
        if lic.is_file():
            out.append(f"Licence text (`Vendor/{licence_file(name)}`):\n")
            out.append("```text\n" + lic.read_text(encoding="utf-8").rstrip() + "\n```\n")
    return "\n".join(out)


def go_env(module_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["GOTOOLCHAIN"] = "local"
    env["GOPROXY"] = "off"
    env["GOWORK"] = "off"
    env["GOFLAGS"] = "-mod=vendor" if (module_dir / "vendor").is_dir() else "-mod=readonly"
    goroot = local_goroot(env)
    if goroot:
        env["GOROOT"] = goroot
    return env


def local_goroot(env: dict[str, str]) -> str:
    """GOROOT of the local toolchain, or "" when it cannot be found.

    go-licenses needs GOROOT to classify standard-library packages, and the gate
    wrapper drops it from the environment, so ask the local `go` for it (no
    network: GOTOOLCHAIN=local is already in env). An existing valid GOROOT in the
    caller's environment is kept as it is.
    """
    current = env.get("GOROOT", "")
    if current and Path(current).is_dir():
        return current
    go = shutil.which("go", path=env.get("PATH"))
    if go is None:
        return ""
    probe = {k: v for k, v in env.items() if k != "GOROOT"}
    try:
        proc = subprocess.run([go, "env", "GOROOT"], env=probe, capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    found = proc.stdout.strip()
    return found if proc.returncode == 0 and found and Path(found).is_dir() else ""


def vendored_versions(module_dir: Path) -> list[tuple[str, str]]:
    """Module versions from vendor/modules.txt, longest module path first."""
    modules = module_dir / "vendor" / "modules.txt"
    found: list[tuple[str, str]] = []
    if modules.is_file():
        for line in modules.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "#" and not parts[1].startswith("#"):
                found.append((parts[1], parts[2]))
    return sorted(found, key=lambda mv: -len(mv[0]))


def go_licences(rel_dir: str) -> tuple[list[tuple[str, str, str, str]] | None, str]:
    """Return (rows, note). rows is None when unavailable; note says why."""
    module_dir = ROOT / rel_dir
    if not (module_dir / "go.mod").is_file():
        return None, f"{rel_dir}/go.mod does not exist yet"
    tool = shutil.which("go-licenses")
    if tool is None:
        return None, "go-licenses is not on PATH"
    with tempfile.TemporaryDirectory(prefix="wgex-notices.") as tmp:
        tpl = Path(tmp) / "report.tpl"
        tpl.write_text(GO_TEMPLATE, encoding="utf-8")
        try:
            proc = subprocess.run(
                [tool, "report", "./...", "--template", str(tpl), "--ignore", OWN_MODULE_PREFIX],
                cwd=module_dir,
                env=go_env(module_dir),
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return None, f"go-licenses could not run: {type(exc).__name__}"
    if proc.returncode != 0:
        first = next((ln for ln in proc.stderr.splitlines() if ln.startswith("E")), "")
        return None, f"go-licenses exited {proc.returncode} in {rel_dir}" + (f" ({first[:160]})" if first else "")
    versions = vendored_versions(module_dir)
    rows = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 4 or parts[0].startswith(OWN_MODULE_PREFIX):
            continue
        name, version, lic, url = parts
        if version == "Unknown":
            version = next((v for m, v in versions if name == m or name.startswith(m + "/")), version)
        if "/vendor/" in url:
            # In -mod=vendor mode go-licenses invents a URL inside this repository; use the repo path.
            url = f"{rel_dir}/vendor/" + url.split("/vendor/", 1)[1]
        rows.append((name, version, lic, url))
    return sorted(set(rows)), ""


def go_table(rows: list[tuple[str, str, str, str]]) -> str:
    if not rows:
        return "_No third-party Go packages reported._\n"
    lines = ["| Module or package | Version | Licence | Licence URL |", "|---|---|---|---|"]
    for name, version, lic, url in rows:
        lines.append(f"| `{name}` | `{version}` | {lic} | {url} |")
    return "\n".join(lines) + "\n"


def resolved_pins(resolved: Path = RESOLVED) -> list[tuple[str, str]]:
    """(identity, version) of every remote Swift package pinned in Package.resolved."""
    try:
        data = json.loads(resolved.read_text(encoding="utf-8"))
        return sorted((pin["identity"], pin["state"].get("version", pin["state"].get("revision", ""))) for pin in data["pins"])
    except (OSError, ValueError, KeyError, AttributeError) as exc:
        raise LedgerError(f"cannot read {resolved.name}: {type(exc).__name__}") from exc


def swift_section(resolved: Path = RESOLVED) -> str:
    """Notices for the remote Swift packages the apps link; fails for any pin with no entry."""
    out = ["## Swift packages (distributed)\n",
           "Remote Swift packages pinned in `Config/Package.resolved` and linked into the Mac app. "
           "Each licence file is reproduced unchanged, including the notices of the components it lists.\n"]
    for identity, version in resolved_pins(resolved):
        entry = SWIFT_PACKAGES.get(identity)
        if entry is None:
            raise LedgerError(f"Swift package '{identity}' is linked but has no notice; add it to SWIFT_PACKAGES and Config/Licences/")
        name, pinned, licence, filename, digest = entry
        if version != pinned:
            raise LedgerError(f"Swift package '{identity}' is pinned at {version} but its notice covers {pinned}; re-read the licence, replace the copy and update SWIFT_PACKAGES")
        path = LICENCE_DIR / filename
        if not path.is_file() or sha256(path) != digest:
            raise LedgerError(f"licence text for Swift package '{identity}' is missing or changed: {path.relative_to(ROOT)}")
        out += [f"### {name}\n", f"- Version: `{version}`", f"- Licence: {licence}",
                f"- Source: `{path.relative_to(ROOT)}` (copied unchanged from the pinned source)\n",
                "```text\n" + path.read_text(encoding="utf-8").rstrip("\n") + "\n```\n"]
    return "\n".join(out)


def go_copyright(module: str, licence_text: str) -> list[str]:
    """The line that adds a distributed module's copyright notice when its licence file has none."""
    if LICENCE_COPYRIGHT.search(licence_text):
        return []
    if module not in GO_COPYRIGHTS:
        raise LedgerError(f"licence file of distributed Go module {module} has no copyright notice; add the one in its source headers to GO_COPYRIGHTS")
    return [f"- Copyright notice in the module's source files (the licence file has none): `{GO_COPYRIGHTS[module]}`"]


def apple_copyrights(module: str) -> set[str]:
    """Every copyright notice in the files of a module that the macOS, iOS and tvOS engine archives compile."""
    module_dir = ROOT / "Engine/go"
    template = ("{{if .Module}}{{if eq .Module.Path \"" + module + "\"}}{{$d := .Dir}}{{range .GoFiles}}{{$d}}/{{.}}\n{{end}}"
                "{{range .CgoFiles}}{{$d}}/{{.}}\n{{end}}{{range .CFiles}}{{$d}}/{{.}}\n{{end}}"
                "{{range .HFiles}}{{$d}}/{{.}}\n{{end}}{{range .SFiles}}{{$d}}/{{.}}\n{{end}}{{end}}{{end}}")
    files: set[str] = set()
    for system in APPLE_SYSTEMS:
        env = go_env(module_dir) | {"GOOS": system, "GOARCH": "arm64", "CGO_ENABLED": "1"}
        try:
            proc = subprocess.run(["go", "list", "-deps", "-f", template, APPLE_PACKAGE], cwd=module_dir, env=env,
                                  capture_output=True, text=True, timeout=300, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LedgerError(f"go list could not run: {type(exc).__name__}") from exc
        if proc.returncode != 0:
            raise LedgerError(f"go list exited {proc.returncode} for {system}: {proc.stderr.strip()[:300]}")
        found = set(proc.stdout.split("\n")) - {""}
        if not found:
            raise LedgerError(f"go list names no {system} source file of {module}")
        files |= found
    return {notice for name in files for notice in SOURCE_COPYRIGHT.findall(Path(name).read_text(encoding="utf-8"))}


def check_go_copyrights() -> None:
    """Hold GO_COPYRIGHTS to the sources in the Apple builds: no other notice may be there, and none may be out of date."""
    for module, notice in GO_COPYRIGHTS.items():
        found = apple_copyrights(module)
        if found != {notice}:
            raise LedgerError(f"copyright notices in the Apple sources of {module} differ from GO_COPYRIGHTS: {sorted(found)}")


def go_text_blocks(rows: list[tuple[str, str, str, str]]) -> list[tuple[str, str]]:
    """(name, licence section) of each distributed Go module, plus the Go standard library."""
    blocks = []
    seen: set[str] = set()
    for name, version, lic, url in rows:
        if url in seen:
            continue
        seen.add(url)
        path = ROOT / url
        if not path.is_file():
            raise LedgerError(f"licence file for distributed Go module {name} not found: {url}")
        text = path.read_text(encoding="utf-8").rstrip("\n")
        blocks.append((name, "\n".join([
            f"#### {name}\n", f"- Version: `{version}`", f"- Licence: {lic}", f"- Source: `{url}`",
            *go_copyright(name, text), "", "```text\n" + text + "\n```\n"])))
    std = ROOT / GO_STDLIB_SOURCE
    if sha256(std) != GO_STDLIB_DIGEST:
        raise LedgerError("Go standard library licence digest changed; review before updating it")
    blocks.append(("Go standard library", "\n".join([
        "#### Go standard library\n", "- Licence: BSD-3-Clause",
        "- Linked into the engine by the Go toolchain; its licence file is identical to the one above for `golang.org/x/*`.\n",
        "```text\n" + std.read_text(encoding="utf-8").rstrip("\n") + "\n```\n"])))
    return blocks


def go_texts(rows: list[tuple[str, str, str, str]]) -> str:
    return "\n".join(["### Licence texts\n", *(block for _, block in go_text_blocks(rows))])


def check_go_texts(notices: str) -> None:
    """Hold the distributed Go licence texts to the rows of their table, without go-licenses. Whether the table names
    every linked module at its vendored version is for check-licences.sh."""
    section = notices.partition("\n## Go modules (distributed)\n")[2].partition("\n## ")[0]
    rows = re.findall(r"^\| `([^`]+)` \| `([^`]+)` \| ([^|]*) \| (\S+) \|$", section, re.M)
    if not rows:
        raise LedgerError("no distributed Go modules are listed; regenerate THIRD_PARTY_NOTICES.md")
    table_part, _, texts = section.partition("\n### Licence texts\n")
    if not table_part.endswith("\n" + go_table(rows)):  # The pattern skipped a line, so its module would go unchecked.
        raise LedgerError("the distributed Go module table has a line that is not a module row; regenerate THIRD_PARTY_NOTICES.md")
    for name, block in go_text_blocks(rows):
        if block.rstrip() not in section:
            raise LedgerError(f"distributed Go licence section missing or stale: {name}; regenerate THIRD_PARTY_NOTICES.md")
    if texts.strip() != go_texts(rows).partition("\n")[2].strip():
        raise LedgerError("distributed Go licence sections do not match the rows of their table; regenerate THIRD_PARTY_NOTICES.md")


def go_section(title: str, rel_dir: str, preface: str, texts: bool = False) -> str:
    rows, note = go_licences(rel_dir)
    out = [f"## {title}\n", preface + "\n"]
    if rows is None:
        out.append(f"> **PLACEHOLDER: Go licence report unavailable.** {note}. Regenerate with `python3 -I Tools/lint/notices.py` once the module builds; do not ship this file as it stands.\n")
    else:
        out.append(go_table(rows))
        if texts:
            check_go_copyrights()
            out.append(go_texts(rows))
        if any(r[2] == "Unknown" for r in rows):
            out.append("> **Warning:** at least one package above has an unidentified licence; resolve before release.\n")
    return "\n".join(out)


def engine_test_section() -> str:
    """Explicit notices for test-only modules, which go-licenses omits because it reads the default build without tests."""
    module_dir = ROOT / "Engine/go"
    versions = dict(vendored_versions(module_dir))
    out = ["## Go engine test support (not distributed)\n",
           "Two routes reach these vendored modules: the ordinary tests of `Engine/go/engine`, which need no build tag, "
           "and the test support built with `-tags wgextest`. They are linked "
           "into `WGEXEngineTest.xcframework` and developer tests, never into production archives. "
           "Licence texts below come from the vendored tree.\n"]
    for module, (licence, digest) in sorted(TEST_MODULES.items()):
        if module not in versions:
            raise LedgerError(f"test-support module absent from vendor/modules.txt: {module}")
        path = module_dir / "vendor" / module / "LICENSE"
        if sha256(path) != digest:
            raise LedgerError(f"test-support licence changed; review before updating its digest: {module}")
        text = path.read_text(encoding="utf-8").rstrip()
        marker = "Apache License" if licence == "Apache-2.0" else "Redistribution and use in source and binary forms"
        if marker not in text:
            raise LedgerError(f"test-support licence does not match {licence}: {module}")
        out += [f"### {module}\n", f"- Version: `{versions[module]}`",
                f"- Licence: {licence}", f"- Source: `{path.relative_to(ROOT)}`\n",
                "```text\n" + text + "\n```\n"]
    return "\n".join(out)


def windows_section() -> str:
    """Notices for vendored modules that only Windows targets compile."""
    module_dir = ROOT / "Engine/go"
    versions = dict(vendored_versions(module_dir))
    out = ["## Go Windows-only vendored module (not distributed)\n",
           "This vendored module is compiled only for Windows targets. WGEX builds no Windows binary, "
           "so it is not linked into any shipped product; its licence is reproduced because the source "
           "is vendored in `Engine/go/vendor/`.\n"]
    for module, licence in sorted(WINDOWS_MODULES.items()):
        if module not in versions:
            raise LedgerError(f"windows-only module absent from vendor/modules.txt: {module}")
        path = module_dir / "vendor" / module / "LICENSE"
        text = path.read_text(encoding="utf-8").rstrip()
        if licence == "MIT" and "Permission is hereby granted, free of charge" not in text:
            raise LedgerError(f"windows-only licence does not match {licence}: {module}")
        out += [f"### {module}\n", f"- Version: `{versions[module]}`",
                f"- Licence: {licence}", f"- Source: `{path.relative_to(ROOT)}`\n",
                "```text\n" + text + "\n```\n"]
    return "\n".join(out)


def render() -> str:
    rows = parse_ledger()
    parts = [
        HEADER,
        source_section(rows),
        engine_test_section(),
        windows_section(),
        swift_section(),
        go_section(
            "Go modules (distributed)",
            "Engine/go",
            "Reported by `go-licenses report ./...` in `Engine/go`. These modules are linked into the shipped engine archive.",
            texts=True,
        ),
        go_section(
            "Go modules (not distributed)",
            "Tools/testpeer",
            "Reported by `go-licenses report ./...` in `Tools/testpeer`. The test peer is a developer tool used for tests only, and its executable is **not distributed**. "
            "The shipped engine also links `golang.org/x/crypto`, `golang.org/x/net`, `golang.org/x/sys` and `golang.zx2c4.com/wireguard`, "
            "so they are listed under \"Go modules (distributed)\" as well. The other modules in this table ship in no product.",
        ),
    ]
    return "\n".join(p.rstrip() + "\n" for p in parts)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="verify the ledger and the generated notices; write nothing")
    ap.add_argument("--resolved", default=str(RESOLVED), help="Package.resolved to check (fixtures)")
    ap.add_argument("--notices", default=str(ROOT / "THIRD_PARTY_NOTICES.md"), help="notices file --check compares (fixtures)")
    ap.add_argument("--output", default=str(ROOT / "THIRD_PARTY_NOTICES.md"), help="output path or - for stdout")
    args = ap.parse_args()
    try:
        rows = parse_ledger()
    except LedgerError as exc:
        print(f"notices: ledger error: {exc}", file=sys.stderr)
        return 1
    problems = check_ledger(rows)
    for p in problems:
        print(f"notices: ledger: {p}", file=sys.stderr)
    if problems:
        return 1
    if args.check:
        try:
            notices = Path(args.notices).read_text(encoding="utf-8")
            for expected in (source_section(rows).rstrip(), engine_test_section().rstrip(), windows_section().rstrip(), swift_section(Path(args.resolved)).rstrip()):
                if expected not in notices:
                    raise LedgerError("adapted and reference source, test-support, Windows-only or Swift package notices stale; regenerate THIRD_PARTY_NOTICES.md")
            check_go_texts(notices)
        except (LedgerError, OSError) as exc:
            print(f"notices: {exc}", file=sys.stderr)
            return 1
        texts = sum(r["Table"] == "licence" for r in rows)
        print(f"notices: ledger ok ({len(rows) - texts} upstream files, {texts} licence texts)")
        return 0
    try:
        text = render()
    except LedgerError as exc:
        print(f"notices: {exc}", file=sys.stderr)
        return 1
    if args.output == "-":
        sys.stdout.write(text)
    else:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"notices: wrote {args.output} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
