# Contributing

WGEX is free and open source so that anyone can check what it does. Builders use their own Apple accounts; the checks do not try to support every setup.

## What the project is today

The Mac app with its root launch daemon and optional `pf` kill switch, and the iPhone and iPad app with its NetworkExtension provider, ship. Linux is paused (a service contract and `wgexctl` exist, no daemon entry point) and Apple TV is parked. Read [docs/overview.md](docs/overview.md) and [docs/support-matrix.md](docs/support-matrix.md) first.

Product rules a change must keep:

- Standard WireGuard `.conf` only.
- Hooks are off by default. On the Mac the choices are to convert them to native settings or to run them anyway. The daemon then runs them as root
  through `/bin/sh`, only after the person and an administrator agreed to the exact text; any change to the text withdraws the consent. Hooks
  never run on iPhone or iPad. Review a change to this path as a change to root code.
- No telemetry and no accounts. Only a signed Mac release with an update feed checks for updates, and the user can turn that off; Debug and Lab builds and the iPhone and iPad app never do.
- English only, native platform controls only.
- A new tunnel has its kill switch off.

Docs describe what `main` ships. Check every claim against the code, and mark an ADR historical rather than rewriting it.

## Toolchain

Toolchain minimum versions live in [`Toolchain.lock`](Toolchain.lock); newer is fine. Install the Homebrew tools
(`brew install just xcodegen swiftlint swiftformat xcbeautify typos-cli shellcheck shfmt
pre-commit gitleaks python@3.15 ripgrep`) and the Go tools at the pinned module versions with
`go install <module>@<version>`, then run:

```sh
just doctor        # minimum versions; newer is fine, older/missing fails
just lint          # every linter on the tree (tracked files only)
just lint-new      # the same linters over tracked files plus untracked, non-ignored ones; never writes the index
just lint-selftest # proves each linter rejects its fixture in Tools/lint/tests/
just bootstrap     # doctor, engine, engine-test, gen; first checkout
just check         # fast gate: doctor, lint, macOS matrix, debug build, unit/race tests
just check-full    # milestone gate: simulator matrix, iOS unit and UI tests, release checks, TSan, fuzz, scripts and Lab compile
just docs-check    # docs/ source present and non-empty, cited paths and relative links resolve
just store check   # App Store listing limits, banned marks, privacy manifests, export key; `just store selftest` proves it (docs/store/)
just packages-matrix   # every package for macOS, iOS Simulator and tvOS Simulator
just testpeer -- --help   # the userspace WireGuard test peer (Tools/testpeer)
```

`just doctor --redact` masks device identifiers, certificate holder names and
the home directory, for pasting into evidence files.

## Before you hand work in

Run these on your change and name what ran, with its result, in the pull request:

- `just lint-new` if you added a file you have not staged (or `just lint` once everything is staged). `just lint` reads only
  the Git index and tracked files, so an unstaged new Swift or shell file is never linted by it and can still look clean.
  `just lint-new` runs the same linters with the same configuration over tracked files plus untracked files that
  `.gitignore` does not ignore. It only reads the index, so it works where you cannot stage (a sandboxed shell or an
  automated worker). It is not the complete gate: `just staged-tree-proof` is, and is slower.
- `just docs-check` when you touched documentation.
- The package tests for the package you changed (`just test <Package>`; `just test WGEXCore` for the core).
- `just tooling-selftest` when `Config/Scripts`, the `justfile` or any shell script changed. It takes about 12 minutes; run
  one class or test while iterating (`python3 -I -B Config/Scripts/tests/run.py IOSDeviceBuildTests`), the whole suite before
  you hand in.

## Prerequisites and order

The project is public so builders can check its claims; each builder brings their own Apple account, and the
checks do not try to support every setup. They need only a public checkout: no `Config/Local.xcconfig`, no private
report, no tag that is not in public Git and no `WGEX_*` variable (the test wrappers remove inherited ones).

- **Host**: macOS 26 or 27, Apple silicon.
- **Shell**: bash 3.2 or newer. The stock `/bin/bash` (3.2) is supported and is what the scripts are tested under;
  `Toolchain.lock` `[shell]` holds the floor. Scripts expand a possibly empty array as `${a[@]+"${a[@]}"}`.
- **Tools**: the versions in `Toolchain.lock` or newer (Python 3.15, Swift 6.4.4, ShellCheck, ripgrep; Go and XcodeGen for
  builds). The Command Line Tools are enough for the docs, package-dependency, tooling and lab-script checks. Full
  Xcode (the selected developer directory must not be `CommandLineTools`) is needed only to build the apps and run hosted tests.
- **Scratch**: an existing, writable, physical (no symlink in the path; on macOS use `/private/tmp/...`, not `/tmp/...`)
  directory outside the checkout with at least 2 GiB free, exported as `TMPDIR`. Nothing is read from it: a new empty one is correct.

Check the host first; it runs no test and writes nothing, and it stops with the missing tool and the fix:

```sh
python3 -I -B Tools/lab/prereq.py            # docs, deps, tooling and lab-scripts scopes
python3 -I -B Tools/lab/prereq.py --scope build   # adds full Xcode, Go and XcodeGen
```

Then, in this order on a fresh clone: `just docs-check`, `just check-package-deps`, `just tooling-selftest`,
`just lab-scripts-test`. `just lab-scripts-test` (`bash Tools/lab/tests/run.sh`) runs the prerequisite check, builds and publishes the
two guest helpers, runs the Python suite and the Tart suite, and ends with one line giving the suites' own counts
(`lab tests: python [Ran N tests; OK (skipped=K)]; tart [P passed]`). A suite that stops without its closing line fails the
wrapper even if the pipeline would have exited 0. A bare `python3 -m unittest discover -s Tools/lab/tests` skips the wrapper's setup:
run the wrapper once first (the helpers stay published); `tests/test_00_prerequisites.py` fails first, with the reason, when they are not.

Two tests of the corpus client are kept apart on purpose. Off a lab VM, `test_client_refuses_outside_a_lab_vm_before_any_xpc`
asserts that the client refuses before any XPC. In a marked lab guest (hypervisor present and a root-owned 0644
`/var/db/wgex-lab-host`) that refusal cannot happen, so it is skipped with its reason and
`test_client_in_a_marked_guest_passes_the_guard_and_reports_one_json_line` runs instead against a service name no WGEX
build uses. Neither assertion is weakened; each skip names the other.

## Rehearsal acceptance

`Tools/lab/cutover-live.py` (producer) and `Tools/lab/check-verdicts.py --rehearsal` (reader) share one contract,
`check-verdicts.rehearsal_errors`: all fourteen checks true and agreeing with their detail, `rehearsalCompleted`, no gaps,
`liveAcceptance`, `dryRun` false, `evidenceKind` `live-rehearsal`, input digests equal to the files of the judging tree
(12-hex prefixes, as reports keep digests), and a runner that is a clean checkout at `sourceCommit`. The producer gives each attempt
a run ID and writes `attempt.json` beside `verdict.json` (`started`, then `accepted` or `rejected`); the reader requires the latest attempt to
be `accepted` with the record's run ID, so an interrupted or failed later attempt cannot leave an earlier success standing. A replaced
`verdict.json` is kept as `verdict-superseded-N.json`; reports from before this contract have no run ID and are history only.
A catalogue check (`--catalogue-only`), a fixture replay and a live rehearsal are different evidence and are not interchangeable.

The release procedure runs both halves and keeps both exits:

```sh
python3 -I -B Tools/lab/cutover-accept.py --report-root Tests/Reports/v2 --guest-os 26 macos26-wgex
```

It writes `acceptance-<run ID>.json` (producer exit, reader exit, reader reasons) next to the verdict, passes the producer's run ID
to `check-verdicts.py --run-id`, and runs the reader even after a failed or killed producer.

## Public revision evidence

Apple build and Mac VM evidence names one commit: a full SHA that a remote branch contains, checked out clean. No tag stands in for it
(`python3 -I Tools/lab/sitting/checks.py e1 --candidate SHA` takes the SHA; the historical `M04-rc` tag is not public and is not a candidate). Use a separate scratch
root per guest and per class, never the daily Mac's own build, and no hosted job. Keep three classes apart: **Lab** (guest, `WGEX_LAB_BUILD`),
**signed test** and **Release** (which must carry no Lab code: `just check-release-link`). `Tools/lab/gate-ledger.py` records, for one class
and guest OS, the candidate, OS and Xcode/Swift versions, every step's exit (kept when non-zero), omissions with reasons, digests of the
installed app, helper and CLI before and after, and the hosted tests actually executed (names and counts; a build-for-testing log executed
none). Capture an initial ledger, then repeat the whole gate on the fixed candidate in a second ledger and verify that second ledger
against the first:

```sh
python3 -I -B Tools/lab/gate-ledger.py verify --ledger SECOND --qualification --initial FIRST --require-tests NAME
```

Changed binaries, stale logs, omissions and a missing step fail.

Before any matrix row is credited, `python3 -I Tools/lab/sitting/checks.py protocol --worktree PATH` must show the same client protocol in `Envelope.swift`,
`Tools/lab/corpus/corpus.py` and the corpus client.

## Hooks

If your Git setup has a global `core.hooksPath` with a gitleaks `pre-commit`
hook, that hook runs first on every commit and is the baseline secrets gate.

Run the repository's checks on demand with:

```sh
pre-commit run --all-files
```

The repository also ships opt-in hooks in [`.githooks/`](.githooks):
`pre-commit` (calls the global `pre-commit` hook first, then the
pre-commit framework on staged files) and `pre-push` (runs `just check`; it refuses first when a pushed commit is not the
one checked out or when the checkout has uncommitted or new files, because the gate would then test something else, and
when a variable such as `JUST_DRY_RUN` is set, because `just` could then exit with 0 without running the gate).
They are not enabled automatically. To enable them for this clone only:

```sh
git config core.hooksPath .githooks
```

This repository-level setting replaces the global hooks path for this clone,
which is why `.githooks/pre-commit` calls the global hook itself. Undo with
`git config --unset core.hooksPath`. Never change the global setting for this
repository.

## Hosted checks

`.github/workflows/checks.yml` runs on every pull request and on `main`, on a Linux runner with a read-only token and no secret:

- gitleaks over the tree and over the new commits, the fixture-key, secret-shape and public-prose checks;
- ShellCheck, shfmt, typos, the licence, notices, launchd and daemon-print checks, `just docs-check`, the source part of
  `just store check`, and the `just device` tests;
- vet, staticcheck, govulncheck and the tests of `Engine/go`, with the Linux adapters that no Mac runs, and vet and staticcheck of
  `Tools/testpeer`.

A secret is public as soon as it is pushed, so the hosted scan only shows that it must be revoked. Run `just lint-new` first.

Nobody but you runs the rest. By hand, on a Mac, before a change goes in: SwiftLint, SwiftFormat and the package dependency check
(`just lint-new`), every Swift build and test, the C ABI and Go tests under the race detector and the test peer's tests
(`just check`), the lab-script and tooling suites, and whatever `just check-full` adds. State the results in the pull request.

## Commits

One commit per reviewed change, imperative subject of at most 72 characters,
and a body naming the commands that prove it and where the evidence lives (a test log, or
a path in the pull request).

Sign off every commit (`git commit -s`); see the
[legal notice](https://github.com/magrathean-uk/.github/blob/main/LEGAL.md).

## Linter fixtures

`Tools/lint/tests/` holds deliberately bad files, one per linter. They are
excluded from `just lint` and pre-commit. The code linters also skip the
vendored Go module tree (`Engine/go/vendor/`) and the design tool's scratch
directories (`Design/.work/`, `Design/.taste-skill/`); the public-prose check
still checks every indexed file. That check knows home folder paths and private host names by their shape; your own names,
servers and key profiles go one a line into the git-ignored list that it names when it runs without one. A made-up key under
`Tests/Fixtures/` needs a line in `Tools/lint/fixture-keys.tsv`. Add a fixture and a case in
`Tools/lint/run-selftests.sh` whenever a linter or rule is added.

## Build output and caches

All builds use `<base>/<checkout-name>-<12 hex digits of its path>`; base is
`WGEX_BUILD_ROOT`, then `CLEAN_DEV_BUILDS`, then `${TMPDIR:-/tmp}/wgex-build`.
Worktrees and clones therefore have separate DerivedData and SwiftPM scratch,
also when their folders have the same name. A checkout that moves gets a new
folder; `just clean` removes only the current one. Swift package tests share one scratch
path; engine integration, TSan and Lab flags use separate paths. Go and SwiftPM
dependency caches live under `${CLEAN_DEVELOPMENT_CACHE_ROOT:-<build-root>}/wgex-deps`.

`just engine` hashes tracked and non-ignored unstaged engine sources and scripts,
the vendored modules (their metadata and their files) and the resolved
APP_VERSION/APP_BUILD values passed to the Go linker. Toolchain.lock minimum versions are eligibility policy, so floor
edits do not invalidate engine sources; preflight enforces the floors before reuse.
Provenance and build logs record the found tool versions. Unrelated Base.xcconfig
settings also leave the digest unchanged. It reuses a complete archive only when provenance and
archive checksums match and every slice holds the current headers and module map.
The source digest is embedded in the existing
`wgex_build_info().script_sha` field and recorded as `source_sha256` in provenance.
`just engine --force` rebuilds; `just engine macos` writes a separate archive
under the build root and leaves the production five-slice archive untouched. It
takes the same lock as a full build, because a clean build of either kind empties
the same Go cache.

One engine build runs per tree at a time. `just engine` and `just engine-test`
take an exclusive kernel lock (`flock`) on `Packages/WGEXEngine/.Binary.build.lock`
(git-ignored); a second writer in the same tree waits, then finds the first one's
build up to date (unless it was forced). `WGEX_ENGINE_LOCK_WAIT` is the wait in whole seconds (default
1800); `1.5`, `30m` or an empty value stop the writer with an error before it builds.
When the wait ends the writer fails naming the lock file, every process that has it
open (found with `lsof`, with its command line) and, as "last writer pid", the pid
the last build recorded in the file, which may have exited and is not necessarily a
holder. The kernel frees the lock when the last process holding the file exits, so a
crashed or killed build leaves nothing stale to clear; the next build removes its
temporaries. A held lock means a live process, possibly an orphaned assembler child,
still has the file open: find it with `lsof Packages/WGEXEngine/.Binary.build.lock`,
wait for it, or stop it only if it is not an engine build. Build steps inherit the
lock's file descriptor on purpose, so an orphan of a build keeps the tree locked; the
risk is that a toolchain helper that daemonises keeps the lock after a good build until
it exits, and every later engine step in that tree then waits and fails. Do not delete
the lock file to get past a wait: that does not free the lock, and a new file would let
a second build in beside the first. The engine
scripts are part of the engine source digest, so changing them needs `just engine`
and `just engine-test` in every tree.

`WGEX_OWN_MAC_BUILD` is reserved for the opt-in `just build-own-mac` recipe.
Every ordinary recipe refuses it when inherited, including empty or zero values;
gate entry also refuses an inherited `WGEX_LAB_BUILD`. Lab gate steps opt in
explicitly. An ordinary Release keeps its existing requirement strings.

Signing identity stays out of the repository. Copy `Config/Local.xcconfig.example` to
the git-ignored `Config/Local.xcconfig` and set `WGEX_TEAM` (your Apple Developer
team), `WGEX_OWN_MAC_LEAF` (the exact common name of your Apple Development
certificate) and `WGEX_OWN_MAC_PROFILE` (the UUID of your installed provisioning
profile). `Config/Base.xcconfig` includes the file when it exists, and
`just build-own-mac` reads all three from it, keeps the exact team and leaf
checks, and writes the pinned values into a generated, git-ignored Swift file
for the daemon requirement. Tests use synthetic identifiers only.

The own-Mac recipe requires external storage mode and an explicit
`WGEX_OWN_MAC_OUTPUT_ROOT`: an absolute internal-disk directory of your choice,
outside the repository. There is no default; an unset or empty variable is
refused. Supply a separate private job `TMPDIR` below the output directory's
parent, without nesting either directory inside the other. Direct Bash preserves
the supplied job temporary directory and session routing. The output directory,
its parent and the temporary directory must belong to the current user, have no
group or other permissions, and contain no symlinked ancestors. Each attempt
name is single use, including failed attempts;
its new DerivedData directory is never reused. The recipe passes
`SWIFT_ACTIVE_COMPILATION_CONDITIONS=$(inherited) WGEX_OWN_MAC_BUILD` directly to
Xcode. `just check-release-link mac` refuses own-Mac policy strings in ordinary
Release products; `just check-release-link mac own-mac` requires the own-Mac
marker in both the app and daemon. These checks inspect binaries without
launching them.

`just lint` scans the Git index and tracked working files, including new staged
files. Stage new files for the normal gate, or run `just lint-new` (`lint.sh --include-untracked`) to lint them
unstaged: it adds the untracked files that `.gitignore` does not ignore and never writes the index. Use explicit
paths and self-tests while preparing a change. `WGEX_OFFLINE=1` explicitly skips the advisory database
check with one line; otherwise an unavailable database fails lint. `docs/` is the tracked
source of the public docs; edit it directly. `just docs-check` fails closed on a
missing or empty source, a cited repository path that does not exist and a
relative link that does not resolve.

## Running inside an outer sandbox

SwiftPM manifest evaluation, xcodebuild package resolution, Xcode run-script phases and Swift macro plugins each wrap themselves in `sandbox-exec`, which fails with `sandbox_apply: Operation not permitted` when the session already runs under a macOS Seatbelt fence. `Config/Scripts/lib.sh` probes once with `/usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true`; only when that fails does it add `-IDEPackageSupportDisableManifestSandbox=YES`, `-IDEPackageSupportDisablePluginExecutionSandbox=YES`, `OTHER_SWIFT_FLAGS='$(inherited) -disable-sandbox'` and `ENABLE_USER_SCRIPT_SANDBOXING=NO` to xcodebuild (`WGEX_XCODEBUILD_SANDBOX_FLAGS`) and `--disable-sandbox` to `swift build`/`swift test` (`WGEX_SWIFTPM_SANDBOX_FLAGS`). Outside a fence both lists are empty and nothing changes. The outer fence still applies, and `TMPDIR` must be set (for example `TMPDIR=/tmp`) for the WGEXCore compile-check tests.

## Gate evidence and test keys

Gates emit `gate-step:` records with an exit status and elapsed seconds. Keep raw
output under the routed build root and record the first green milestone run,
step list and timings in the pull request description.

A gate result is the set of `gate-step:` lines (every step of `just check` or
`just check-full`, each `exit=0`), the final line `check: passed (N gate steps,
all exit=0)` or `check-full: passed (N gate steps, all exit=0)` with N equal to
the number of that recipe's own `gate-step:` lines (check-full's `full/check` step
runs `just check`, which prints its own 12-step `check: passed` line and its own
steps; check-full's N counts its 18 `full/` steps), and the command's exit status. Never accept the text
`check: passed` alone, and never a run with zero `gate-step:` lines: `JUST_DRY_RUN`
and similar `just` variables make the outer `just` echo the recipe and run
nothing. The recipes' first line (`timed-step.py --enter`) refuses to start with
such a `JUST_*` variable in the environment (exit 2, error names the variable),
and the final line is printed by `timed-step.py --done` from a ledger that only
the executed steps write, so a dry run cannot print it. Gate entry also names,
on one `kept from caller:` line, any verdict-changing `WGEX_*` opt-out it passed
on (`WGEX_OFFLINE`); record those with a green result. `just release mac green`
refuses `WGEX_OFFLINE`, so a release never rests on a run without the vulnerability check.

`JUST_QUIET` (or `just --quiet`) also silences that refusal text: the run still
exits 2 with zero `gate-step:` lines, so the rule above rejects it, but the
error naming the variable is not shown. `check` and `check-full` take their
ledger path as a recipe parameter, so never pass them an argument: `just check
lint` would make `lint` the ledger, and `--enter` refuses any ledger path that
is relative or outside `$TMPDIR` (exit 2, nothing created). Run each recipe on
its own.

Every gate step's environment is built from a fixed list, not from a strip list
(`Config/Scripts/knobs.py`, applied by `timed-step.py` at gate entry and by the
tooling self-test to its own process). The list is `PATH`, `HOME`, `TMPDIR`,
`USER`, `LOGNAME`, `SHELL`, `TERM`, `LANG`, `LC_*`, `CODEX_THREAD_ID`, `CLAUDE_CODE_SESSION_ID`, `WGEX_*`,
`GOPROXY`, `GOTOOLCHAIN`, `GOSUMDB`, `GOVULNDB`, `DEVCACHE` and every
`CLEAN_DEV_*` and `CLEAN_DEVELOPMENT_*` name (the routing names
`~/.config/wgex/env.zsh` pins; a self-test reads that file and fails if it names
one the list does not pass). Everything else the caller exported is dropped, so
a variable nobody listed (a build setting such as `OTHER_SWIFT_FLAGS`,
`TEST_RUNNER_<VAR>`, `DYLD_*`, `GIT_*`, a toolchain selector, a knob a newer tool
adds) cannot change a step. Each step that drops anything prints one line with a count, `gate-entry:
LABEL dropped N inherited variables`; the `--enter COMMAND` line (check's bash entry point) also names them;
a value is never printed. Every recipe line runs under `zsh -lc`, so
`env.zsh` re-exports the caches and routing the list leaves out (`GOPATH`,
`GOCACHE`, `XCODE_DERIVED_DATA_PATH`, `SWIFTPM_SHARED_CACHE`, `XDG_*`); a bare
bash or python3 step sees the list only. `GOFLAGS` is not on it (the gate cannot
tell a wrapper's from a caller's). Engine builds and `Config/Scripts/test.sh`
set their own; `Tools/lint/lint.sh`'s `go vet` and `staticcheck` rely on vendor
auto-detection, with the same result.
`GOPROXY`, `GOTOOLCHAIN`, `GOSUMDB` and `GOVULNDB` pass with whatever value any caller exported.
This is acceptable for the wrapped offline gate: its wrapper fixes these values and `WGEX_OFFLINE=1` skips the advisory
database; an unwrapped caller with `WGEX_OFFLINE` unset still chooses these values.

To add a name, edit `GATE_ALLOWED_NAMES` or `GATE_ALLOWED_PREFIXES` in
`knobs.py` (one place; the gate and the self-test both read it), say why in its
docstring, add it to `test_the_allowlist_passes_exactly_its_names_and_prefixes`
and to this paragraph. A test channel that has to cross a gate step (a stub's
log path, say) must be a `WGEX_*` name.

What breaks, on purpose: `DEVELOPER_DIR`, `TOOLCHAINS` and `SDKROOT` overrides
are dropped, so a step gets xcode-select's default; doctor enforces the minimum
versions in `Toolchain.lock` and fails if that default is below the floor; `SSH_AUTH_SOCK`, `HTTPS_PROXY` and the
password-manager session variables are dropped (nothing offline needs them; an online
testpeer run behind a proxy would, and so would anything else that fetches); go
flags (`GOFLAGS`) are set by repository scripts where needed; `GOPATH` comes from
`env.zsh`; `GOCACHE` and `STATICCHECK_CACHE` are set by the repository's scripts. `GOENV` uses go's default file under the trusted
HOME; neither `env.zsh` nor the repository sets it. The outer `just check` line runs before
`timed-step.py`, so the justfile's recipe shell still removes the zsh startup
variables (`ZDOTDIR` and the rest of `knobs.ZSH_KNOB_NAMES`) itself.

HOME and PATH are trusted inputs of the gate. The trust boundary is the user's
own account: a caller who can set HOME can already set PATH and edit every
dotfile, so pinning HOME buys nothing real and would break the routing
`~/.config/wgex/env.zsh` derives from it; both are on the list and pass
unchanged. The rule, the reason for the list and the record of the earlier strip
list's names are in `Config/Scripts/knobs.py`. The tooling self-test runs the
gate entry with hostile environments but does not read these texts; keep them in
step with the code.

The print convention applies to Apps, Daemon, Extensions and package Sources.
Command-line tools under Tools and tests may print their public output. The
daemon exception covers only the version/doctor branch. Never print secrets.
Tests may generate ephemeral keys in memory and store them only in their own
temporary directory; never use a real key active on another device or commit
key material. Fuzz campaigns run against temporary fixture copies so findings
cannot write generated keys into the repository. Crash/findings are retained in
per-test directories under `<build-root>/fuzz-findings/`, with path and seed in
the diagnostic; these private test artifacts must not be committed.

Engine race tests use vendored modules with network downloads disabled. Testpeer
uses the versions pinned in its go.mod/go.sum with `-mod=readonly`; missing
modules populate the dependency cache. `WGEX_OFFLINE=1` disables those downloads
as well as the explicit advisory-database skip.

The build-root override must be an absolute path outside this repository,
including after symlink resolution. BuildIdentifiers generation renames a
same-directory temporary file to keep replacement atomic across volumes.
Full gates run hosted iOS simulator unit tests and the UI smoke explicitly and use fresh Go
race runs (-count=1). Lab flags apply to WGEXBackendMac, WGEXProfileStore and WGEXUI.
Contributors run the iOS WGEX.app test host inside iOS Simulator for these
tests: no Network Extension runs and host networking cannot be changed. Do not
launch the Mac app, daemon or CLI on your own machine; use the lab guests.

The supported SwiftLint entry point is `just lint` (Tools/lint/lint.sh), which
sets WGEX_LINT_ROOT. Direct calls without this variable are unsupported; custom
fixture invocations must set it to their absolute repository root. Print filters anchor to this absolute
root, so Tools/Tests folders above the checkout cannot hide a violation.

## Lab command reference

Guest operations are guarded contributor workflows that run inside a lab VM;
host verification uses only `just lab build` and the mocked harness. `just lab trust` explicitly pins the lab SSH host
key. The guest GUI forms are `just lab gui shot OUT.png`, `dump APP [WINDOW]`,
`click X Y`, `activate APP`, `open-pane TARGET`, `run CMD...` and
`seed-tcc [BINARY...]`, each prefixed with `just lab gui`.
