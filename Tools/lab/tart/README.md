# macOS 26 VM lab

## Default route: clean guest from the prebuilt image

The default way to get a clean macOS guest is the prebuilt Tart image
`ghcr.io/cirruslabs/macos-tahoe-base` (user `admin`, Tart guest agent, no Setup
Assistant). The guest is driven with `tart exec`: no SSH key, no `labuser`, no
sshd, no host-key pinning. Everything below is `just lab clean ...`
(`bash Tools/lab/tart/clean-guest.sh ...`); each step takes `--dry-run` first.
Nothing here launches WGEX on the host, and the wrapper must pass `exec`
through to `tart exec` (it already passes `clone`, `set`, `run`, `get`, `ip`).

1. `just lab clean create --yes-pull` clones the image as `macos26-wgex`
   (4 CPUs, 8192 MiB; about 25 GB on first pull; refused if the guest exists),
   then starts it headless with the VNC console. Without `--yes-pull` it only
   prints the plan. `--image REF` (or `WGEX_LAB_BASE_IMAGE`) may name another
   `ghcr.io/cirruslabs/macos-*-base` image.
2. `just lab clean wait` polls the guest agent until `sw_vers` answers (macOS 26
   accepted, 27 with the usual note).
3. `just lab clean marker` runs `guest/clean-marker.sh` as `admin` (passwordless
   sudo on the image): VM and OS checks, then the root-owned 0644 marker
   `/var/db/wgex-lab-host` naming `{"user":"admin"}`. The guard is then re-read.
4. `just lab build`, then `just lab clean install [WGEX.app]` runs the same host
   checks as the legacy install (signature, build receipt, provenance receipt),
   sends the bundle over the agent's stdin, installs `/Applications/WGEX.app`
   and runs `guest/wrapping-key.sh`. `lab build` first installs the reviewed
   `Package.resolved` into the generated project, as `Config/Scripts/gen.sh`
   does; without it `xcodebuild -showBuildSettings` fails in a fresh worktree and
   the build stops at "prepare provenance failed". That install lives in
   `tart/build.sh`, which is a product path of `check-verdicts.py`
   (`PRODUCT_PATHS`): a change to it must be on `main` before a provenance run
   (`source_commit` compares the product paths with the merge-base with `main`).
   When a build phase fails, `check-verdicts.py` prints a second line,
   `build: cause: ...`, with the failing tool's own error (bounded, credential
   shapes replaced).
5. `just lab clean bootstrap [--reset-floor] [--reboot]` makes the **installed** build
   the running one and proves it. It loads the bundle's daemon plist into the
   system domain if launchd does not know it, then reads the running daemon
   (process, executable, start time) and the install time of the bundle's daemon
   binary and judges them (`Tools/lab/bootstrap-verdict.py`): the line is
   `daemon: ok pid N started S s after the install, build B`, or `daemon: FAIL
   <reason>` with `not-loaded`, `not-running`, `wrong-executable` or
   `older-than-install`. A daemon that started before the install is the
   previous build (a reused guest keeps it running since boot, with the right
   label and path): it is restarted with `launchctl kickstart -k` and judged
   again; the plist's `ThrottleInterval` is 10 s, so launchd may take about ten
   seconds to start the new process, and bootstrap waits for it.
   If the new build still does not run, the usual cause on a reused guest is the
   daemon's build floor: it refuses a bundle older than the highest build it
   ever admitted (`FloorError`, `downgradeDetected`, state file `min-build`).
   The message names the floor and the bundle's build and `--reset-floor`
   (lab guests only: it removes `min-build` and boots the daemon out and in).
   A daemon registered as a background item and booted out cannot be bootstrapped
   again by plain `launchctl` (error 5, "Input/output error"); the route that worked
   was to remove the floor file and restart the guest, so the boot-time load
   starts the new build. `--reboot` does that, and only when the plain route
   failed: it stops and starts the VM through the wrapper (`vm-tart stop`, then
   `run`), waits for the agent and the lab marker, and judges the daemon again.
   The floor file is removed only with `--reset-floor` as well (`--reset-floor
   --reboot`); `--reboot` alone for a floor refusal stops and names
   `--reset-floor`. After the restart the floor is read again: only a floor that
   is above the bundle at that moment is named as the cause. A refusal that is
   only in the log is reported as an earlier one, beside the daemon's latest
   failure. Any other cause points at the daemon log and the approval path
   in "First registration and approval" (Login Items approval is the app's, not
   the script's).
6. `just lab clean import VARIANT FILE|-` pipes a profile from a host file (or
   stdin) into `/Users/admin/lab/wgex-lab-VARIANT.conf` (0600). The profile is
   never printed, put in argv or logged; a symlinked source is refused.
7. `just lab clean header [--out FILE] [--require-published]` prints the
   evidence header (`Tools/lab/evidence-header.py`): git revision, tree state
   (a dirty tree is refused), whether the revision is on `origin/main`, the Lab
   build's source commit and receipt SHA-256, and the guest VM, ProductVersion
   and build, the lab fixtures in force and the UTC time. The measurement commands below write
   it themselves at the top of each file they create, at the moment they create
   it, and save the exact scripts used (with their SHA-256) in `FILE.scripts/`
   beside it, each under its path in `Tools/lab/`; nothing is a static copy. The
   lifecycle, update and removal rows keep theirs under the bare file name. `WGEX_LAB_APP` selects a non-default
   bundle. Work in progress on a branch can be measured with
   `WGEX_LAB_ALLOW_DIRTY=1` (or `header --allow-dirty`): the header then says
   `git-tree: dirty`, so that evidence can never pass for a clean revision.
   The `admin authorisation:` line (and `lab-fixtures: lab-admin-grant`, always together) is decided by one
   guest call that prints exactly `lab-fixture` or `system-dialog`; the host stops on anything else or on a failed
   call. It says `lab fixture` when the fixture or the `admin-grant` note exists, or when the daemon's own record since
   boot (the public line "admin authorisation: lab fixture", read from the guest's unified log) is there. When it
   says `system dialog` the guest also keeps a note that a header was issued.
8. `just lab admin-grant [--void-earlier-headers]` / `just lab admin-grant --restore` (Lab builds only) creates or
   removes the root-owned fixture that lets admin-gated steps (uninstall, hook consent) skip the macOS dialog.
   Ordering: grant first, then write evidence. A grant is refused while an earlier header in this guest session said
   `system dialog`, because that file could then carry steps that skipped the dialog. `--void-earlier-headers`
   overrides this and records it in the guest note; every evidence file written before that grant is then void and
   must be redone. The note survives `--restore`, so later headers keep saying `lab fixture` until the guest is reset.

### Measurements and fixtures on this route

All of these run through `tart exec`, take `--dry-run` first, need the guest
from steps 1 to 7, and write evidence outside the repository (`--out DIR` or
`WGEX_LAB_EVIDENCE_DIR`). A failure is a `FAIL` line and a non-zero exit, never
a blank figure.

- `just lab peerloss plan` prints the 24 variants: profile `split` (the
  `default` import) or `full` (`full4`), kill switch `off`/`on` (a saved profile
  setting, grouped so it is flipped once), traffic `idle`/`traffic`, block
  `out`/`in`/`both`. `just lab peerloss run --profile P --kill-switch K
  --traffic T --block D --out DIR` does one variant:
  1. It reads the saved kill switch from the profile document and stops if it is
     not the variant's.
  2. A status sampler starts in the guest (one sample per second, stamped, any
     failure written as `FAIL`; it runs until a time limit, not a sample count).
  3. After the baseline it loads a pf anchor and **reads everything back**
     (`pfctl -s info`, the main ruleset, the anchor list, the anchor's rules).
     `Tools/lab/measure.py verify` fails the run, with no measurement taken, if
     pf is off, a rule is not read back, the main ruleset has no `anchor
     "com.apple/*"`, a `pass ... quick` rule precedes it, or another anchor is
     evaluated before the lab anchor.
  4. The mechanism: the product's own anchor `com.apple/wgex` may pass endpoint
     traffic (kill switch on), so the lab anchor is `com.apple/000.wgex-lab`
     (children of `com.apple` are evaluated in name order, so it comes first)
     and its rules are `block drop quick` on the underlay interface for the
     endpoint's UDP address and port, outbound, inbound or both. `quick` makes
     the match final, so no later pass rule can reopen the path. The block is
     inside the guest; nothing is changed on the host bridge. If pf is off (kill
     switch off), the script takes its own pf reference and releases it at lift.
  5. At the end of the block the drop counters are read: a blocked direction
     that dropped nothing fails (an idle inbound count of 0 is reported, not
     failed: the peer sends nothing unprompted).
  6. The block is lifted (a guest-side timer lifts it even if the host is lost;
     a lift that worked cancels that timer, and a new block replaces it, so it
     never touches a later run), the run waits for recovery, and the report
     prints the baseline, the first-flip time after the block, the recovery time
     after the lift, failed samples and sample gaps. `--baseline`, `--block-for`
     and `--recover` set the phases (20, 60 and 60 s by default). "State never
     changed" needs samples from before the block until after the lift, at most
     2.5 s apart, and the first one after the lift must still show the baseline.
     Otherwise the first-flip line is a `FAIL` and the run fails. A lift that
     fails is a `FAIL` line and fails the run too. The token of a pf reference
     that could not be released stays in the guest, in
     `~/lab/peerloss/pf-token`, for the next try. A reboot of the guest ends the
     reference itself; delete the file then, or later runs keep failing on it.
  Traffic variants ping the peer's tunnel address 10.77.0.1 five times a second.
  The product's own anchor passes the endpoint with `keep state`, and an
  established state bypasses a block rule added later, so right after the rules
  load the guest kills the pf states of the endpoint in both directions
  (`pfctl -k`); without that the drop counter stays 0 and the run cannot measure.
  The endpoint is read once, at the start, from the imported profile copy
  `~/lab/wgex-lab-VARIANT.conf` (only its `Endpoint` line is read); nothing later
  in the run needs the file, and the run says the private copy can be removed
  from the guest.
- `just lab restart-up --out DIR [--trials N] [--surface cli|app|both]
  [--profile split|full]` restarts the daemon (`launchctl kickstart -k`; the
  product has no restart control) and, per trial and surface, records the
  restart-to-up delay: CLI = `wgex up` accepted, app = the window's action button
  (`wgex.main.action`; `wgex.main.connectionCommand` is a menu command that is
  not in the window; pressed through the in-guest accessibility helper only while
  the tunnel is idle) moved the tunnel out of idle. An app trial counts only when
  the helper reported a delivered press (`rc=0 ... path=element`) before that; a
  tunnel that leaves idle earlier is a failed trial that names the last press
  report. It also records when the tunnel becomes `active`, and every attempt's rc
  and message.
  The app surface first selects the tunnel under test itself: it reads the window
  title (`NAME` or `NAME – status`), and when that is another tunnel it presses the
  sidebar rows' arrow keys (up once per row, then down to the wanted one) and reads
  the title back; a title that is still not the requested name is a failed trial
  (`FAIL the selected tunnel is "...", not NAME; no trial was run`), never a
  measurement of another tunnel. Before each restart the trial waits until the
  daemon is older than 62 s. The plist has `ThrottleInterval 10`, so launchd delays
  a respawn that follows a start by under ten seconds, and an earlier restart would
  measure the throttle, not the product; the script's longer wait is more than enough. The app needs the console session logged
  in with the TCC rows from `gui seed-tcc`.
- `just lab check killswitch --profile P --expect on|off --out DIR` reads the saved kill
  switch from the profile document in the guest (no literal) and writes
  `DIR/killswitch-P-EXPECT.txt` with the evidence header; the line is `killswitch: ok`
  or `killswitch: FAIL ...`. `just lab check exclusions --out DIR` captures the
  product's pf rules and the routes right before and right after the UI dump (one
  guest read each, stamped) and fails if they differ, so the dump and the rules are
  one moment. `Tools/lab/exclusions-compare.py` judges it: the stamps and the route
  table's Expire column of neighbour (ARP) rows, a live countdown, are ignored; a
  missing read or a read that printed a `FAIL` line is a failure, never an empty pass.
- `just lab clean smoke --out DIR [--launches N] [--timeout S]` runs the Mac launch
  smoke on this route (`gui run` needs SSH): the helpers go to `~/lab/gui`,
  `guest/smoke-launch.sh` launches `/Applications/WGEX.app` N times (default 5) as the
  console user, waits for the window (`wgex.main.surface`; the catalogue's
  `wgex.main.profiles` is never exposed by SwiftUI), the status item, walks the
  sidebar, quits and looks for new crash reports. A quit counts only when the guest
  answers that the process is absent, not when that read failed, and the run stops when
  the app is not confirmed gone after a failed quit. `Tools/lab/smoke-verdict.py` prints
  one line per check (`summary`, `requested`, `launches`, `failed`, `crashes`,
  `verdict`) into `DIR/smoke.txt` behind the header. The app must be installed and
  bootstrapped, and the console session logged in with the TCC rows.
- `just lab clean reset-onboarding --out DIR [--wipe-tunnels]` (lab guests only, behind the
  marker guard) quits the app and removes only its first-run state, so the first-run
  screen and its migration steps can be exercised again. The state is in
  `~/Library/Application Support/WGEX/mac-preferences.json`: `onboardingComplete` goes to
  `false` and the `migration` record is removed; the other preferences stay. Tunnel
  documents (`profiles/`), their lab key files (`lab-secrets/`) and the repository journal
  stay too, unless `--wipe-tunnels`; the daemon's installed copies are not touched. The
  files are changed only after the app is gone (a running app writes its preferences back).
  Then open the app in the guest to see setup.

8. `just lab clean ssh` (`--dry-run` first) adds key-only SSH, so the rows that
   drive the guest over SSH (`snapshot`, `gui`, `verdict`, captures, the M07 and
   M08 drivers) run on this guest. Inside the guest, through `tart exec` and the
   image's passwordless sudo, it turns on Remote Login for `admin` with an sshd
   drop-in (`/etc/ssh/sshd_config.d/050-wgex-lab.conf`: password and
   keyboard-interactive off, `AuthenticationMethods publickey`, `AllowUsers`),
   authorises ONE lab-only public key tagged `wgex-lab-ssh`, reads the effective
   sshd settings back, and then pins the guest's host key as `just lab trust`
   does and checks that a password-only attempt is refused. The key pair is
   made on the host under `$WGEX_LAB_VM_ROOT/lab-ssh/` (mode 0600, never printed,
   never in argv, never `~/.ssh`); only the public half reaches the guest.
   Remote Login is switched with `launchctl` because `systemsetup` needs Full
   Disk Access, which the guest agent does not have. `just lab clean ssh
   --remove` removes the authorised key, the drop-in and Remote Login in the
   guest and keeps the key pair on the host. Take the `ready` snapshot afterwards
   (`just lab snapshot ready`): rows restore it, and the snapshot keeps sshd and
   the authorised key.

On this route the SSH defaults are the clean guest's: user `admin`, VM
`macos26-wgex`, the lab key above. `WGEX_LAB_GUEST=legacy` returns to the older
hand-built guests' defaults (user `labuser`, the Mac's `~/.ssh/id_ed25519`);
`WGEX_LAB_USER`, `WGEX_LAB_VM` and `WGEX_LAB_KEY` still override either. The
macOS 27 guest is `WGEX_LAB_VM=macos27-wgex` with `WGEX_LAB_SNAPSHOT_PREFIX=macos27-`.
The rows tied to macOS 27 on purpose (`AUTH-REAL`, `ready-snapshot.py`) keep their
guard and say why in the refusal.

- `just lab ondemand list | pending | plan ROW | run ROW --out DIR` runs the
  on-demand rows no earlier row covered (slow stop then start, duplicate and
  coalesced network events, boot with the network absent, interface loss inside
  the sign-in window, manual stop then an en0 cycle and a wake). They use the
  tart-exec route (the agent keeps answering with en0 down or absent) and need
  the profile's Ethernet rule saved once through the app (`just lab verdict
  ONDEMAND-ETH` does that). The baseline arms that profile, and every scenario
  but the sign-in row starts only while it is the armed one. The verdicts of
  `OD-DUP-EVENTS` and `OD-OFFLINE-BOOT` count only samples that show it armed;
  those of the other rows do not check which profile is armed. `pending` prints
  the generated list of every row that cannot run unattended, with the reason;
  `Tools/lab/pending-rows.py --table` prints every `rows.json` row with whether
  it runs on the clean guest.

- `just lab traffic plan | run --profile split|full|nodns|nodns-split|failstart
  --out DIR [--echo-port N]` (issue 9) proves real traffic and DNS for one
  imported profile with observers outside the app: the peer's own `wg show`
  (handshake time and byte counters), tcpdump on the peer's `wg0`, tcpdump on
  en0 and the tunnel interface in the guest, and a TCP echo on the peer's tunnel
  address. Profiles: `split` = `default`, `full` = `full4`, `nodns` and
  `nodns-split` = the DNS-less variants (`just lab profile nodns`; no DNS line,
  full or split routes), `failstart` = `wrong-key` (a start that cannot finish).
  Import the variant through the app as `wgex-lab-<variant>` first, and have the
  peer up with `just lab relay start` running. The run records, then judges in
  `Tools/lab/traffic.py`: handshake and rising counters, a two-way payload and the
  egress address the far end saw, where the DNS query for a unique name leaves
  (guest en0 against the tunnel interface, and at the far end), a negative
  control (TTL-1 probes to a TEST-NET address outside the lab routes: through the
  tunnel on a full profile, never on a split one; the same probes with the
  tunnel down must leave on en0 and never reach the far end), a resolver change
  while connected (the primary service's DNS is pointed at a TEST-NET address and
  restored, also on failure), and a before-connect against after-disconnect
  compare of routes and resolvers. The tunnel-down control and the compare after a
  failed start count only when the guest acknowledged that the tunnel was idle
  after `down`. For the DNS-less profiles `wgex status`
  `systemDNSRoute` must name where the system resolvers are routed and the
  queries must follow it; the summary says the system resolvers stayed in use.
  Output is `name: ok` or `name: FAIL detail` per check and a non-zero exit on
  any failure; a reading that is missing is a FAIL that says so. The summary
  file holds the evidence header and counts only; the raw record
  (`traffic-<profile>.raw.txt`, lab addresses) stays in the local evidence folder
  and is never attached. IPv6 is named UNVERIFIED in every run: the lab has none.
  The far end is the lab peer; there is no listener on a public address, so a
  public egress address is not observed.

- `just lab lifecycle midsave create|edit|draft | removal PHASE [VARIANT] | upgrade SCENARIO --out DIR` are the three
  lifecycle procedures (an app killed in the middle of a save, removal and reinstall from Settings, the upgrade matrix over two
  bundles). Each takes `--dry-run` first, writes its evidence with the header under `--out`, prints one `name: ok` or
  `name: FAIL detail` line per check and exits 1 on a failure and 3 when only the owner can do the next step (an administrator
  dialog's Cancel, a Login Items approval). Administrator steps use the lab grant (`just lab admin-grant`) only; a password is
  never typed. They drive the app through the M07 accessibility helpers over the guarded session (`just lab clean ssh`), not
  through `tart exec`. Each driver's docstring gives its run order; the rules are in `Tools/lab/lifecycle/lifecycle.py`.
  A `midsave create` that rolled back to no tunnel prints neither `keysLoad` nor `daemonAcceptsTunnel`.
- `just lab diag cases | plan --case C | run --case C --out DIR` exercises the
  diagnostics export and Save Log through the real app (issue 14): Help >
  Export Diagnostics... and the Log page's Save Log, with the save panel driven
  through the accessibility helpers (`guest/save-panel.applescript`,
  `guest/menu-item.applescript`). Cases: `complete`, `restart`, `ring-wrap`
  (more than 4096 daemon status lines, counted from the Lab daemon's own log
  lines), `section-oversize` (a pf section over 1 MiB), `low-space` (a 4 MiB disk
  image filled to the last block), `readonly` (a read-only image), `denied` (a
  folder that refuses writes), `cancelled`, `save-log`. A case that needs a
  failed connection stops before its next step unless the guest saw the
  connection fail and the tunnel return to idle. A window that could not be read
  completely is recorded as `unreadable`, never as `idle`. The guest unpacks the
  archive and compares it with the keys of the imported lab profiles without
  printing them (counts and a profile/key label only); `diag.py` judges the
  record and the archive and prints `name: ok` or `name: FAIL detail`. A scan with
  no lab key to compare against fails. `redaction-setup` cannot be made from
  outside the product and fails by name. `--dry-run` prints the plan only. The
  oversize ruleset and the destination carry a token of the run that set them up.
  Only that run removes them, or for the ruleset a timer after 15 minutes when the
  host is gone; rules or images that were there before, or came later, stay. A
  clean-up that fails is a FAIL line and the run exits 1. A destination left by a
  run that lost its host is refused by the next one before its other steps. The
  refusal names the token; `just lab clean script diag.sh dest release TOKEN`
  removes what that run left.

### Procedures: one list

Run from the repository root. `OUT` is a new directory outside the repository (for example `OUT=/private/tmp/lab-evidence`). Add `--dry-run`
after `just lab` to see any plan first; every step below writes its result under `--out` behind the evidence header, prints one
`name: ok` or `name: FAIL detail` line per check and exits non-zero when a check fails or cannot be made. "SSH" means `just lab clean
ssh` was done once. "Grant" means `just lab admin-grant` (the header says when it was used). "Console" means the owner is logged in at
the guest console with the TCC rows from `just lab gui seed-tcc`.

| Procedure | Command line | A pass prints | Needs | Gives evidence for |
|---|---|---|---|---|
| Build | `just lab build` | no `prepare provenance failed`; `WGEX.app`, `.lab-build.sha256`, `.lab-provenance.json` exist (a failure adds `build: cause: ...`) | a tree whose product paths equal main's | T1, T19 |
| Install and bootstrap | `just lab clean install` then `just lab clean bootstrap` (reused guest: up to 90 s; floor refusal: `--reset-floor --reboot`) | last line `daemon: ok pid N started S s after the install, build B` (the daemon also answered a status request) | | T7 |
| Peer and relay | `just lab peer up`, then `WGEX_LAB_PEER_ADDRESS=127.0.0.1 just lab relay start`; `just lab relay stop` needs no variable | `peer up`'s `next:` line; `relay running`; later `relay stopped` | | T6, T9, T10, T18 |
| Clean SSH | `just lab clean ssh` then `just lab snapshot ready` | `ssh-host-key-pinned: ok`, `ssh-key-only: ok`; `just lab ssh -- 'id -un'` prints `admin` | | the SSH rows, T8 |
| Profile variants | `just lab peer client-conf --variant V` (V: `default full4 nodns nodns-split second psk wrong-key ...`), `just lab clean import V FILE`, then Add Tunnel in the app | `client profile written (0600, not shown)` | peer up | 2, 9, 11 |
| Peer loss | `WGEX_LAB_ALLOW_DIRTY=1 just lab peerloss run --profile split --kill-switch off --traffic traffic --block both --out $OUT` | `== states-killed`, a non-zero drop count, `first-flip` and recovery figures, `ok: evidence in ...` | peer, relay | 9 (loss and return) |
| Restart to up | `WGEX_LAB_ALLOW_DIRTY=1 just lab restart-up --out $OUT --trials 3 --surface both` | each `app` trial starts `selected wgex-lab-default`, delays of seconds, `ok: evidence in ...` | peer, relay, Console | T13, T14 |
| Kill switch, exclusions | `just lab check killswitch --profile split --expect off --out $OUT`; `just lab check exclusions --out $OUT` | `killswitch: ok`; `exclusions: ok pf rules and routes unchanged across the dump` | Console (exclusions) | T12, T15 |
| Launch smoke | `just lab clean smoke --out $OUT --launches 5` | six lines (`summary requested launches failed crashes verdict`) all `ok` | app installed and bootstrapped, Console | T4 |
| First-run reset | `just lab clean reset-onboarding --out $OUT [--wipe-tunnels]` | `quit: ok`, `first-run: ok ...`, `tunnels: ok kept N ...` | | first-run screen |
| Traffic and DNS | `just lab traffic run --profile split\|full\|nodns\|nodns-split\|failstart --out $OUT` (one run per profile; `just lab traffic plan` lists the steps) | every line `name: ok`, `ok: evidence in .../traffic-P.txt`, `note ipv6: UNVERIFIED` | peer, relay, the variant imported as `wgex-lab-<variant>` | 9 |
| Exclusions life cycle | `WGEX_LAB_VM=macos26-wgex WGEX_LAB_USER=admin python3 -I -B Tools/lab/m08/m08-rows.py EXCL-REPLACE-SWITCH --report-root $OUT` | `$OUT/EXCL-REPLACE-SWITCH/verdict.json`: `result: passed`, `liveAcceptance: true`, `switch:protected` met | SSH, Grant, peer with the second client, relay, the `full4` profile saved, the kill switch in force at each traffic window (`killSwitchActive` true; without it the row stops, `notMeasured` unless a check had already failed, and no row turns the switch on yet) | 11 |
| Export and restore | `WGEX_LAB_VM=macos26-wgex WGEX_LAB_USER=admin python3 -I -B Tools/lab/m07/m07-rows.py M07-EXPORT-RESTORE --report-root $OUT` | `result: passed`; `archiveEntries archiveKeys archiveNames tunnelsRemoved restoredAll restoredCount appQuit restoredConnects peerHandshake keysNotInLogs` met | SSH, Grant, peer, relay, Console | 13 |
| On-demand rows | `just lab ondemand run ROW --out $OUT` for ROW in `OD-SLOW-STOP-START OD-DUP-EVENTS OD-OFFLINE-BOOT OD-SIGNIN-LINKLOSS OD-MANUAL-STOP-CYCLE` | each row's named checks `ok`; `OD-SIGNIN-EXTEND` always fails `cannot be made` (no lab driver yet) | the profile's Ethernet rule saved once (`just lab verdict ONDEMAND-ETH`); `OD-MANUAL-STOP-CYCLE`: a Lab daemon with the power injection; `OD-SIGNIN-LINKLOSS`: relay | 10 |
| Pending list | `just lab ondemand pending` | every row that cannot run unattended, with its reason | | 10 |
| Killed save | `just lab lifecycle midsave edit\|create\|draft --out $OUT/mid-KIND` | per relaunch `revisionComplete pendingRepair noKeyMaterialInJournal keysLoad` ok; then `daemonAcceptsTunnel labProfileConnects handshake pskConnects pskHandshake` ok | SSH, Grant, service running, `wgex-lab-default` and `wgex-lab-psk` saved | 2 |
| Removal and reinstall | `just lab lifecycle removal setup\|import\|remove click\|ax\|purge\|cancel\|interrupt keep\|purge\|reboot\|reinstall keep\|purge [--app APP [--newer]] [--continue] --out $OUT/DIR` | every check of the phase `ok`; exit 3 `NEEDS-OWNER` where only the owner can go on | SSH, Grant (`deny` and the real dialog: no Grant, owner at the dialog), the owner's Login Items approval after a reinstall; `wgex-lab-default` saved before `import`, and imported again after `reinstall purge`, before its `--continue` | 6 |
| Upgrade matrix | `bash Tools/lab/update/build.sh` once, then `just lab lifecycle upgrade downgrade\|old-app-new-service\|new-app-old-service\|killed-handoff\|pending-approval\|decline-retry --out $OUT/DIR` | `unchanged@end registrations connects handshake` ok plus the scenario's checks (`downgradeRefused` needs the daemon's refusal line) | SSH, Grant (`decline-retry`: none), a second bundle, the owner for `pending-approval` and `decline-retry` | 7 |
| Update row | `just lab verdict M5.3-07` | `PASS`, including `profilesAndKeysUnchanged oneBackgroundItem handshakeAfterHandoff` | SSH, Grant, a second bundle | 7 |
| Diagnostics | `just lab diag run --case complete\|restart\|ring-wrap\|section-oversize\|low-space\|readonly\|denied\|cancelled\|save-log --out $OUT` (`just lab diag cases` lists them) | `ok: evidence in ...`; `section-oversize` shows `pf-labelled-too-large` and `section-fixed-note` ok; `redaction-setup` always fails `cannot be made` | Console, the lab profiles imported (`wgex-lab-default`, `wgex-lab-wrong-key`) | 14 |
| Decision record | `python3 -I -B Tools/lab/decision.py record --commit SHA --mac-ledger 26=L26.json --mac-ledger 27=L27.json --scope 26=S26.json --device iphone=R.json ...` | three `verdict:` lines (`pass` or `pass-with-waivers`), exit 0 | the evidence of the rows above | 23 |

The order of the multi-phase procedures is in each driver's docstring (`Tools/lab/uninstall/removal.py`,
`Tools/lab/update/matrix.py`, `Tools/lab/lifecycle/midsave.py`). An upgrade scenario that stopped for the owner is resumed with
`--after-approval`, the same bundles and the same `--out`, or with another `--out` and `--attempt DIR`, where `DIR` is the first
run's. It fails unless the first run's evidence names that pending attempt. The pass lines above are what the offline tests check the parsers
against; none of these procedures has run in a guest yet.

## Legacy SSH route

The sections from "One-time owner setup" on describe the older route: an IPSW or
cloned guest, Setup Assistant by hand, a `labuser` account, Remote Login, an SSH
key and `just lab trust`. It stays supported where the scripts are shared
(`provision.sh`, `install-app.sh`, `snapshot.sh`, `gui`, `verdict`) but is
**legacy** for creating and provisioning a clean guest.

These scripts prepare the VM lab. They have been checked offline; the guest,
its registration, approval and the `approved` snapshot were done by the owner on 26 October 2026 (see "First registration and approval" below); no restore-to-SSH timing from step 10 is recorded here; later `ready*` snapshots follow the manual app path section. Nothing
here launches WGEX on the host. Run commands from the repository unless a
step explicitly says to use the guest terminal or the wrapper directory.

## One-time owner setup

1. Select the legacy guest first, in the shell that runs the later steps. Without
   this the scripts use the clean guest's `admin` account and lab-only key:

   ```sh
   unset WGEX_LAB_USER WGEX_LAB_VM WGEX_LAB_SNAPSHOT_PREFIX
   export WGEX_LAB_GUEST=legacy
   export WGEX_LAB_KEY="$HOME/.ssh/id_ed25519"
   ```

   The guest's account is then `labuser`. If you will authorise another key in
   step 2, give the path of its private half instead.
   Repeat this in every new shell that runs a lab command for this guest, the
   agent loop below included. Then either clone a macOS 26 guest you already have: in the wrapper
   directory, `./vm-tart clone SOURCE_VM macos26-wgex`, where `SOURCE_VM` is a
   guest of your choosing, or use the IPSW route below. Hosts may run macOS 26.x
   or 27.x. Provisioning accepts guest ProductVersion 26.x; 27.x is also
   accepted with a note, but does not replace macOS 26 acceptance.
   Optional IPSW creation remains available: `bash Tools/lab/tart/create.sh`
   prints the plan; `--yes-download` explicitly enables creation. Add
   `--ipsw /absolute/path/to/macos26.ipsw` for approved local media. `latest`
   can change and may require about 25 GB. Creation sets 4 CPUs, 8192 MiB RAM
   and a 64 GB disk, and never boots the new guest automatically.
2. In `$WGEX_LAB_VM_ROOT`, run
   `./vm-tart run --vnc macos26-wgex`. Complete Setup Assistant with administrator
   `labuser`; use the lab login standard. Enable Remote Login in System Settings.
   Authorise the public half of `WGEX_LAB_KEY` in this guest user's `authorized_keys`.
   The private key stays on the Mac. Never put a password in a command or file.
3. Establish the lab standard of passwordless sudo inside the guest. If needed,
   open the **guest terminal**, use `sudo visudo -f
   /etc/sudoers.d/wgex-lab-bootstrap`, and enter
   `labuser ALL=(ALL) NOPASSWD: ALL`. This one interactive bootstrap uses the
   guest administrator password. Provisioning checks `sudo -n true`, then
   maintains a validated `/etc/sudoers.d/wgex-lab` entry. Remote Login must
   already work for SSH provisioning; provisioning also enables it explicitly.
   If macOS requires Full Disk Access for `systemsetup`, grant it in the guest
   and rerun provisioning; this has not been verified on the new guest.
4. Resolve the address through `./vm-tart ip --resolver arp macos26-wgex`, with
   `./vm-tart ip --resolver dhcp macos26-wgex` as fallback. In the
   **guest terminal**, print the guest's SSH host-key fingerprint with
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Compare it before accepting
   the key from the Mac:
   `ssh -F /dev/null -o IdentityAgent=none -i "$WGEX_LAB_KEY" -o IdentitiesOnly=yes
   labuser@ADDRESS` for the first interactive connection. That connection records
   the key only in `~/.ssh/known_hosts`, which automation does not read.
   Then run `just lab trust` from the repository. It pins the host key in
   `$WGEX_LAB_VM_ROOT/wgex-known_hosts` (`WGEX_LAB_VM_ROOT` defaults to
   `~/wgex-lab-vm`), the file every lab script reads, and prints its fingerprint.
   Compare that with the one in the guest terminal. If they differ, do not go on:
   delete the line tagged `wgex-lab-guest=macos26` from that file and find out
   which machine answered. Automation requires this pinned host key, key
   authentication and no SSH agent.
5. Run `bash Tools/lab/tart/provision.sh`. Enter a new password for the
   non-admin `tester` account on terminal stdin when prompted; terminal echo
   is disabled. Do not use a password literal, environment variable or file.
   The password goes through SSH stdin and a guest-only pipe to Directory
   Service; it never enters process arguments or a report. Existing `tester`
   accounts retain their passwords. Provisioning verifies the VM sysctl before
   creating a root-owned regular marker `/var/db/wgex-lab-host`, mode 0644,
   containing `{}`. It installs only capture helpers, enables Remote Login and
   creates no package dependencies. It fetches the provisioning report into
   `$WGEX_LAB_REPORTS/provisioning-report.txt` (default `.build/lab-reports/`).
6. Run `bash Tools/lab/tart/snapshot.sh clean`. This shuts down the guest cleanly,
   waits for stopped state, clones it to `macos26-wgex-clean`, restarts it and
   waits for guarded SSH readiness. Existing snapshot names are never replaced.
7. The Lab configuration and `just lab` dispatcher are integrated.
   `lab build` generates the project and invokes `xcodebuild -configuration Lab`
   without checking or contacting a VM. It uses
   `$(build_root)/derived-data`, disables package updates and
   writes a local hash receipt alongside the signed app. It never runs products.
   Lab inherits Debug, adds `WGEX_LAB_BUILD` to local package targets and uses
   the development bundle identifier. Release never defines the Lab condition.
8. In a fresh worktree run `just engine` once first: the engine binary and
   `Packages/WGEXEngine/Binary/provenance.json` are not tracked, and `just lab build`
   stops without them. Then run `just lab build`, then `just lab install` (or supply the absolute path to
   the built `WGEX.app` with its adjacent `.lab-build.sha256` receipt). Installation
   checks signatures and the receipt, transports a `ditto` archive over scp,
   extracts it inside the guest, checks its signature, and uses guest `ditto`
   to install it into `/Applications`. No re-signing takes place. The receipt
   records local build provenance; the Swift guard remains the runtime control.
9. In the guest GUI over VNC, launch the app, register the daemon, and approve it
   in System Settings. The scripts cannot grant this approval. Current Debug
   signing is ad hoc until the signing prerequisites are supplied; daemon
   authentication or approval may require those prerequisites before proceeding.
10. Run `bash Tools/lab/tart/snapshot.sh approved`. Preserve both snapshots.
    Run `just lab up` and check that the reported restore-to-guarded-SSH time is
    under 60 seconds, then run `just lab test smoke` and `just lab down`.

## Agent loop

After the one-time setup:

```sh
just lab up
just lab test smoke
just lab down
```

`up` restores `approved` and boots the working guest. Tests verify macOS 26 (27 is also accepted with a note),
`kern.hv_vmm_present == 1`, and a non-symlink, root-owned 0644 marker before
starting. Without `--keep` they also require the snapshot that the reset will
restore, `approved` under the snapshot prefix in use, to exist and be stopped.
Smoke reads the app's signature, short version and build version,
then reads `sudo -n pfctl -s info`. It does not register or launch anything.
The suite output is saved as `$WGEX_LAB_REPORTS/<UTC-date>-smoke.log`.
After a suite starts, its exit trap restores `approved` on success or failure;
`--keep` suppresses that reset. A failed initial guard never triggers destructive
reset. An unknown suite refuses. Restore failure makes the command fail.
Reset restarts the guest, so finish with `down`.

Other commands: `just lab ssh [-- command ...]`, `just lab snapshot NAME`,
`just lab restore NAME`, and `bash Tools/lab/tart/snapshot.sh list`.
Every restore clones the snapshot, which gives the guest a new MAC and address;
the guest host key is therefore pinned for the host-only subnet in
`$WGEX_LAB_VM_ROOT/wgex-known_hosts` (`-o UserKnownHostsFile`), written
once by `just lab trust` in step 4 of the setup (trust on first use; compare the
printed fingerprint with the one shown in the guest terminal). The lab scripts do
not use `~/.ssh/known_hosts`.
Restore validates that the source clone exists and is stopped before deleting
only the working VM. Snapshots are local Tart clones, never registry pulls.
Both snapshot and restore print elapsed time through guarded SSH readiness;
a restore of `approved` taking 60 seconds or more warns after guarded SSH succeeds.
Clone failure after deletion requires owner recovery from the preserved snapshot.

`just lab reset-btm --yes-reset` explicitly copies and invokes the guarded
`reset-btm.sh` inside the guest. This is the sole reset entry point; resetting
background tasks does not approve a daemon. It is never part of smoke.

## Driving the guest desktop

The guest always runs headless (DEC-112): `lab up` and every restore start it
with `--vnc-experimental --no-graphics`, so no Tart window opens on any host
display. Virtualization.framework's VNC server keeps the guest's display
attached, so guest screencapture and System Events keep working, and
`Tools/lab/console/console.py` types the console login and administrator
approval through it when `WGEX_LAB_VNC_FILE` names a private file for Tart's
address and one-time password (CI=1 keeps Tart from opening the host's Screen
Sharing app). `just lab gui` drives the desktop from SSH:

```sh
just lab gui shot "$TMPDIR/guest.png"   # screencapture inside the guest, copied out
just lab gui dump WGEX 1                 # accessibility tree of a window
just lab gui dump WGEX 1 wgex.protection.lockdown   # targeted walk: window line, first match, ax-walk target=found|missing
just lab gui click 192 546               # click at guest coordinates
just lab gui activate "System Settings"
just lab gui open-pane x-apple.systempreferences:com.apple.LoginItems-Settings.extension
just lab gui run open -a /Applications/WGEX.app
just lab gui seed-tcc                    # one-time, lab only; see below
```

`shot` captures inside the guest's console session; there is no host-window
fallback. Captures are refused inside the repository. Guest commands run as the console user through
`guest/asu.sh` (`launchctl asuser`); a reboot wipes the helpers from the guest,
so every `gui` call re-copies them to `~/lab/gui`.

TCC attributes an SSH session to `/usr/libexec/sshd-keygen-wrapper`, so System
Events and `screencapture` are refused until `guest/seed-tcc.sh` has inserted
allow rows (Accessibility, PostEvent, ListenEvent, ScreenCapture, Full Disk
Access, AppleEvents to System Events) for that binary and the tools it runs.
The script writes the system `TCC.db` directly and restarts `tccd`, which needs
SIP disabled in the guest; the owner disabled it in Recovery on 26 October 2026.
This is a lab-only deviation: the `clean` snapshot predates it, `approved`
includes it, and nothing in the product relies on it.

First registration and approval ran on 26 October 2026 this way: onboarding
Register, Login Items approval without an admin prompt, `launchctl print
system/com.magrathean.WGEXApp.dev.daemon` running, then `just lab snapshot
approved` (78 s). SMAppService reports `notFound` before the first register and
`register()` throws while approval is pending; both are handled in the app.

### Self-driven console (M03-T07, DEC-034)

The console login and the macOS administrator dialog cannot be reached from an
SSH session, so the rows that need them (M5.3-07, M5.3-09, LOGIN-SILENT) type
through the guest's own display. With `WGEX_LAB_VNC_FILE=<absolute path>` set,
`lab_start` (`lib.sh`) starts the restored guest headless with
`--vnc-experimental --no-graphics` (Virtualization.framework's VNC server on
127.0.0.1, no Tart window, DEC-112) and `CI=1`, so Tart writes its
`vnc://` address and one-time password into that file instead of opening the
host's Screen Sharing app. `lab_private_output` (`lib.sh`) opens the file and
checks the open descriptor before Tart writes to it: a regular file with one
link, owned by the user and still the file the path names, then set to 0600
and emptied; a link, a directory, a FIFO or a hard-linked file is refused. `Tools/lab/console/console.py` (standard library
only: `rfb.py` speaks RFB with VNC authentication) reads the file, reads the
lab password from `$WGEX_LAB_VM_ROOT/lab-login` at the moment of use and
types it into the login window (`login`) or SecurityAgent's dialog (`approve`),
never after `--deadline`: connect, authentication and every receive wait at
most until then, and the deadline is checked again right before the password;
`shot OUT.png` captures the framebuffer. The verdict driver runs it at its
`WGEX-G` moments: `login` 30 s after the logout, `approve` once
`gap-actions.sh agent-state` reads `agent=running windows=1`. The password is
never on a command line, in a log or in a capture (the fields show dots), and
only letters, digits and keys that match on the US and British layouts are
typed. Without the variable the guest still starts headless and Tart's VNC
output is discarded.

## Guest captures and Linux peer

Capture commands are always sent to the guest:

```sh
guest_user=labuser
just lab ssh -- bash "/Users/$guest_user/lab/capture/start-capture.sh" en0 baseline
# Substitute the actual guest WireGuard interface, such as utun4:
just lab ssh -- bash "/Users/$guest_user/lab/capture/start-capture.sh" utun4 tunnel
just lab pcaps
```

Helpers accept only `en0` or an explicit `utunN`, with a simple filename label.
They run guest tcpdump with `-w`; pcaps stay below the guest home in `lab/pcap`.
Root-owned PID records scope stop signals to recorded tcpdump processes.
`lab pcaps` stops and flushes guest captures, then uses scp into
`$(build_root)/lab-captures/manual`. Build output must be outside this repository;
symlink destinations are rejected. It fails after the copy when an en0 capture had
ended before it was stopped. Until then a second en0 capture is refused, so that it
cannot hide the gap; a `utunN` capture restarts, because its interface may have been
recreated. A capture started after a guest reboot is separate, and
the gap from before it is not reported: fetch before a reboot. Fetch before a suite
resets the guest, or use `test smoke --keep`. The host never captures traffic.

`just lab peer up` makes and drives the Linux peer with `limactl` directly; no
`vm-lima` wrapper directory is involved (`Tools/lab/lima/vm-lima` is the one
`limactl shell wg-peer -- COMMAND` the other scripts use). `wg-peer.yaml` is a 2
CPU, 2 GiB, 12 GiB vz VM with no mounts. The image is pinned in
`Tools/lab/lima/peer-image.pin` (`location=` an https URL or absolute path,
`digest=sha256:...` or `sha512:...`, which Lima verifies). It names the Debian 13
arm64 release image with the SHA-512 from the template shipped with Lima 2.3.1;
`peer up` refuses to create anything if either line is empty. `peer up` then:

1. creates (first time) and starts the instance,
2. installs `wireguard-tools`, `iperf3`, `python3`, `iproute2`, `tcpdump`
   (`WGEX_LAB_APT_MIRROR` overrides the apt source),
3. generates **new** server and client keys inside the peer (every run; nothing
   secret is in the repository or in evidence), brings up `wg0` (`10.77.0.1/24`)
   and persists the wg-quick boot configuration,
4. writes the matching client `.conf` for the macOS guest to
   `$(python3 Tools/lab/state.py path)/peer/client-VARIANT.conf` (or
   `--client-conf FILE`), mode 0600, never inside the repository and never
   printed, and prints the next steps: `just lab clean import VARIANT FILE` and
   `WGEX_LAB_PEER_ADDRESS=127.0.0.1 just lab relay start` (the Lima forward; see
   below for why the peer's vmnet address is not the target),
5. records a 12-hex digest of the peer's new server key (never the key) in the
   lab state, which the live checks compare the running peer with.

`just lab peer client-conf --variant V` writes the profile again for another
variant with the same keys; `just lab peer down` stops the VM. Because the keys
are new on every `peer up`, import the profile again afterwards.

Far-end observer: `just lab peer observe start [PORT]` starts a TCP and a UDP
listener on `10.77.0.1:PORT` (default 7777) and `tcpdump -i wg0` in the peer. It
reports success only once both listeners are bound; otherwise it fails, stops
what it started and keeps no logs. A port above 65535 is refused before a
running observer is touched. `peer observe show` prints what arrived (listener
lines and wg0 packets) and `peer observe stop` ends it. From the macOS guest,
for example `nc -u 10.77.0.1 7777`, then `peer observe show`: the datagram
arriving there came through the tunnel. The cutover rehearsal and the verdict
driver reach the peer through the same `vm-lima`.

`wg-peer` was previously created on 26 October 2026 from the Debian 13.x
genericcloud arm64 image (336 MB, SHA-512 verified against the published sums).
Two things to know:

- The image's default `https://deb.debian.org` apt mirror did not answer from
  the guest, so the first-boot provision block hung on `apt-get update`; the
  sources were switched to `http://mirrors.tuna.tsinghua.edu.cn` by hand and
  the packages installed afterwards. Recreating the peer needs the same step
  unless the definition grows a mirror override.
- **The host may not reach the peer's vmnet address.** On the Mac this was
  written on, host to `192.168.64.3` gave "No route to host" (UDP) and 100 % ping
  loss, and `tcpdump` in the peer saw nothing; peer to host worked. What does
  work: Lima forwards the peer's UDP 51820 to the host's `127.0.0.1:51820`.
  `just lab peer up` therefore prints
  `WGEX_LAB_PEER_ADDRESS=127.0.0.1 just lab relay start` and names the vmnet
  address only as information. The relay accepts `127.0.0.1` or a
  `192.168.64.2` to `.254` address as its target, and nothing else. The relay
  remembers the peer it was started for in its state directory (`relay/relay.peer`),
  so `just lab relay stop` and a later `relay start` need no address again; an
  address given in `WGEX_LAB_PEER_ADDRESS` wins.
- Tart and Lima guests share the vmnet `192.168.64.0/24` bridge, but its
  members are isolated (bridge100 ports carry the PRIVATE flag): both guests
  reach the host, neither reaches the other. The lab therefore relays
  WireGuard UDP through the host with `host/udp-relay.py` (standard library,
  listens only on the host's vmnet address, no routes or pf changes):

  ```sh
  python3 -I Tools/lab/tart/host/udp-relay.py 192.168.64.1:51820 127.0.0.1:51820
  ```

  (`127.0.0.1:51820` is Lima's forward of the peer's port, see above; the vmnet
  address of the peer works as the target only where the host can reach it.)

  The guest profile's endpoint is then `192.168.64.1:51820`. The peer's `wg0`
  (`10.77.0.1/24`, listen 51820) and the throwaway client key pair live only
  inside the peer (`/etc/wireguard`); the client profile is copied into the
  Mac guest as `~/lab/wgex-lab.conf` with `10.77.0.0/24` as its only route so
  the host's SSH path to the guest is never captured. Lab keys only; never
  reuse them. Peer routing and throughput remain untested.

## macOS 27 guest

`macos27-wgex` (M03-T11) is a clone of the cached Cirrus image
`ghcr.io/cirruslabs/macos-golden-gate-base`, pinned by the sha256 digest that
DEC-019 records (`14f4fc32a778...`), with 4 CPUs and 8192 MiB; the earlier
guest of that name is kept as
`macos27-wgex-prev`. The same scripts drive it with three parameters, whose
defaults are the macOS 26 values:

```sh
export WGEX_LAB_VM=macos27-wgex WGEX_LAB_USER=admin WGEX_LAB_SNAPSHOT_PREFIX=macos27-
just lab restore base      # macos27-base -> macos27-wgex
just lab ssh -- sw_vers
```

`WGEX_LAB_USER` (default `admin`, or `labuser` with `WGEX_LAB_GUEST=legacy`) is
the SSH and console user, also read by `verdict-live.py`.
`WGEX_LAB_SNAPSHOT_PREFIX` (default `$WGEX_LAB_VM-`) must start with the VM's
family (`macos27-`) and end with `-`; a snapshot or restore
that would name the working VM itself is refused. A `macos27` VM must report
macOS 27.x; a `macos26` VM still accepts 27.x with the note.

The image's administrator is `admin` with passwordless sudo, Remote Login on
and automatic login. Bootstrap needs no password: the tart guest agent
(`vm-tart exec macos27-wgex ...`) installed the Mac key's public half in
`/Users/admin/.ssh/authorized_keys`, and the guest's ed25519 host key, read
from `/etc/ssh/ssh_host_ed25519_key.pub` through the agent, is the second line
of `$WGEX_LAB_VM_ROOT/wgex-known_hosts` for the host-only subnet (OpenSSH
accepts any matching line, so both guests verify). `just lab trust` writes
the running guest's line tagged `wgex-lab-guest=macos27` (or `macos26`) and
replaces only the line with that tag or that same key, so the other guest's
line stays. `provision.sh` is not run on this guest (its `tester` account needs
a password); the marker `{"user":"admin"}` was written over SSH with the same
owner and mode checks. The image already holds system TCC allow rows for
`/usr/libexec/sshd-keygen-wrapper` and `/usr/bin/osascript` (Accessibility,
PostEvent, ScreenCapture, AppleEvents to System Events, and Full Disk Access
for the wrapper), so `just lab gui` works over SSH without `seed-tcc`. The
image ships with SIP disabled; the owner enables it in Recovery before the
`macos27-base` snapshot, and `seed-tcc` refuses once SIP is on.

## Safety and offline verification

Only `$WGEX_LAB_VM_ROOT/vm-tart` may operate on Tart guests. No fallback
store exists. Default VM is `macos26-wgex`; `WGEX_LAB_VM` may select a variant
whose name starts `macos26-wgex-`, or `macos27-wgex` and its variants (see
"macOS 27 guest"). Other farm guests are rejected. Override the
Mac key path with `WGEX_LAB_KEY`; no password source is supported. SSH ignores
user configuration and agents and requires trusted host keys. Host networking,
privileged services, routes, DNS and packet filtering are never changed.
The host has 36 GiB RAM and 12 cores; keep to two or three running guests and
stop them afterwards.

The compiled guard additionally needs `WGEX_LAB_BUILD`. Runtime environment
variables cannot enable it. The marker's JSON may later carry hooks such as
`crashAt`; provisioning starts from `{}` and resets those hooks on reruns. A
guest whose lab user is not `labuser` has `{"user":"NAME"}` instead; the guest
scripts read the user from it (`guard.sh` `guest_lab_user`), and the product
ignores the key.
Do not edit the marker on the host. Guest bootstrap checks the VM and OS before
creating it; every other guest mutation requires the complete marker check.

Host scripts accept `--dry-run` as their first argument. They print planned
mutations, simulate guest reads and never contact the guest. Simulated reads
are not evidence of a real guest. Offline tests inject fake tools only with
`--dry-run` and a fixture marker; the real wrapper remains mandatory otherwise.

```sh
bash Tools/lab/tart/tests/run.sh
shellcheck Tools/lab/tart/*.sh Tools/lab/tart/{capture,guest,tests}/*.sh
shfmt -i 2 -ci -d Tools/lab/tart
```

`Tools/lint/run-selftests.sh` has no extension hook, so it was left untouched.
Owner integration note: add `bash Tools/lab/tart/tests/run.sh` as an extra suite
when wiring central self-tests. No dependency has been added.

## Runner updates

`just lab verdict ROW --dry-run` writes only beneath build_root()/lab-verdict-replay by default; source-tree replay output is refused. Live runs require the M1-09 sidebar identifiers. The row catalogue is in `Tools/lab/rows.json`.

The verdict driver restores ready, builds/installs the current Lab app, quits any old app process, performs guarded guest chown/signature verification and daemon kickstart, and reopens the app. `--no-install` skips build/install/refresh only when the orchestrator explicitly asserts that the restored snapshot already has the current secure Lab build. The verdict records that assertion and the individual install steps. `WGEX_LAB_SNAPSHOT` selects a named snapshot instead of ready; it does not imply current binaries.

After every restore or peer re-key, run `just lab profile default` (or dns/full4/dual/lockdown) and import it again. The driver always regenerates the config from the peer and imports it after restore/install. It opens `wgex.main.sidebarImport`, routes the private guest file with `open -a WGEX PATH`, and presses `wgex.importReview.importAndConnect`; blackhole rows use `importLabel` to save before connecting. An imported tunnel starts with its kill switch off, so for a row with `killSwitch` in `rows.json` every import presses `importLabel`; the driver then turns the switch on (`wgex killswitch UUID on --json`, which needs the running app), reads it back from `wgex list --json`, and only then starts the tunnel, or the row stops with `killSwitchNotApplied`. A connect presses `wgex.main.action`, found by its identifier alone, and only while the daemon phase is `idle`, because the same button deactivates a running tunnel (`tunnelNotInactive` otherwise). A duplicate review selects Replace so an obsolete same-name profile is not reused. Sidebar selection reads the public guest profile document to resolve the exact name to one UUID; sidebar status text is never treated as a profile name. SwiftUI sidebar rows ignore clicks, AXPress and AXSelected (run 5, L14), so selection is by keyboard: the AX dump starts with an `AXWindow | name=<title>` line and the main window titles itself with the selected profile name. AppKit joins the navigation title and subtitle with an en dash, so the title reads either `wgex-lab-VARIANT` or `wgex-lab-VARIANT – <status sentence>` (run 6, L16); both forms select, any other title does not, and the ledger records `titleForm` (`exact` or `statusSuffix`). If the title already names the profile, nothing is pressed; otherwise `just lab gui keys WGEX 1 wgex.main.profiles up N fallback` (N = tunnel rows, ordered by on-screen position, plus the page rows below them) reaches the first row and `down I fallback` reaches the UUID's row, then the title must name `wgex-lab-VARIANT` within 5 s or the row fails with `profileSelectionMismatch` before any Connect. Run 6 found no element carrying `wgex.main.profiles` in the AX tree (L17), so the trailing `fallback` lets `guest/arrow-keys.applescript` take the keyboard path from the window: it focuses the outline, table or list that holds a `wgex.main.tunnel.<UUID>` row (walking AXParent from the row), else the window's first outline, table or list, and presses the same keys. The helper prints `path=identifier` or `path=window`; the ledger records it as `selectionPath` (`none` when no key was needed) and a mismatch names it. Without `fallback`, a missing identifier still fails with error 3. AXRadioGroup/AXGroup/AXRadioButton are included in dumps for the duplicate Replace control.

The app has one main window. General, Protection, Background Service, Log and About are sidebar rows below the tunnels
(`wgex.settings.tab.general|protection|service|diagnostics|about`), and the window is titled with the page or tunnel it shows.
The driver opens a page with Command-comma, then clicks the centre of the row's title (a sidebar row ignores AXPress) or, failing
that, moves to it with the arrow keys; only the page's title as the window title counts (`settingsTabNotSelected` otherwise). It
never closes the window: a later step on a tunnel page selects the tunnel again. Lockdown and the sign-in window length are on the
Protection page; Hide Dock icon is General's "Show WGEX in the Dock" switch (`wgex.settings.hideDockIcon`, on means shown), read
back from `showDockIcon` by `gap-actions.sh login-item-state`. LOGIN-SILENT opens the window from the menu bar item with its
Manage Tunnels command (`m07/menu.applescript`, staged in the guest).

`just lab peer up --adopt` explicitly adopts an existing dedicated WireGuard wg0 and re-keys it (new keys on every `peer up`; it records only a 12-hex digest of the server key in the lab state, `peer/server-key-hash`, and the live checks, the cutover rehearsal included, compare the running peer with that digest; the fixture key is the expectation only in offline replays). Peer up also persists the same configuration (plus `Address`) to `/etc/wireguard/wg0.conf`, which `wg-quick@wg0` loads at every peer boot, written atomically with mode 0600; the owner's original file is kept once as `/etc/wireguard/wgex-lab/wg0.conf.pre-wgex-lab` (L10). Before the first connect, prepare compares a 12-hex SHA-256 prefix of the live wg0 public key with the fixture `server.pub` and fails the row with `peerKeyMismatch` (run `just lab peer up`) instead of waiting out the 60 s protected deadline; the key itself never leaves the peer. It refuses another interface type. Verify ownership before choosing adoption; the default still refuses an unowned wg0. Prepare checks ownership with an actionable message before scoped fault cleanup. Cleanup of an absent fault, stale marker or vanished interface is idempotent; unrelated qdiscs are retained.

`WGEX_LAB_SSH_DEADLINE` defaults to **600 seconds** (valid 1..900) for manual command SSH/scp, including long observation scripts; prefer process-filtered `/usr/bin/log stream` during the action for diagnostics (always the absolute path in the guest: `log` is a zsh builtin there, L19). Set `WGEX_LAB_SSH_DEADLINE=900` explicitly if needed. The pipeline overrides short SSH/GUI probes to 90 seconds and observations to 600; clock-hop defaults to 90. Interactive `just lab ssh` has no overall deadline. Keepalives and key-only authentication remain enabled.

Each ledger command includes bounded, credential-redacted stderr. Failed prepare or incomplete rows write README/verdict under build_root()/lab-verdict-failures, including when a source-tree report root was requested. Each failed attempt is kept as `verdict-<n>.json` (exclusive create, `attempt` field) and `verdict.json` is a copy of the latest (L13); only replays and fully accepted rows may keep one verdict; completed rows with failed expectations retain every attempt. Only completed live rows with evaluated windows can write the source evidence tree; dry runs remain under lab-verdict-replay. The foreign-listener regression binds its own ephemeral loopback UDP port and reads it with lsof; it never inspects the live relay state or its port.

`gui shot` accepts paths under build_root() or TMPDIR and stages its temporary file under the build root. The author did not take screenshots. `pcaps` tolerates a missing legacy stop-capture helper and fetches completed files. The verdict runner uses its staged helpers and its own capture directory.

Managed `just lab relay start` reports a foreign listener with lsof and refuses to replace it. The owner must verify the current PID before stopping a foreign process; historical PIDs are not instructions to signal it. Start is idempotent when the managed relay already runs. `just lab relay mtu on|off` controls the row-scoped 1252-byte UDP datagram filter.

The default client profile is IPv4-only split (10.77.0.0/24 AllowedIPs), matching the importable P1-11 setup. `just lab profile full4` generates IPv4 /1 routes; `dual` adds fd77::2/64 and IPv6 /1 routes. Every variant carries `DNS = 10.77.0.1` (L11: since M1-06 a DNS-less tunnel never reports protected) except the two DNS-less ones, `nodns` (full routes) and `nodns-split`, which exist to test the system-resolver route; `dns` has the same content as `default`; Lockdown/wrong-key use full4 routes. Two variants have their own client: `second` (its own key, 10.77.0.3, full routes) is the peer's second authorised client, so two tunnels can handshake with one peer, and `psk` (its own key, 10.77.0.4, split routes) is the client whose peer entry holds a preshared key, the same key being in the profile's `[Peer]` section (`peer up` makes both keys and the preshared key new each time, like every other key). A peer whose state predates them says to run `just lab peer up` again. Select peer topology with `just lab peer up --variant default|full4|dual|dns|nodns|nodns-split|second|psk|lockdown|wrong-key` (one variant, optionally --adopt). Profile generation re-stages the current provision script and guard; never edit them by hand on the peer. Peer up re-keys wg0, so regenerate and import the selected profile afterwards.

Full-tunnel catalogue rows explicitly use full4. Rows declared `dependencies.daemonD5DNSVerification` (daemon D5) until M1-16 merged the fix (e90bfff); M1-10c cleared the key, so live dispatch accepts the rows again, and guest run 6 confirms D5. The dependency mechanism stays available for future gates.

IPERF3 runs a pinned static client in the guest (L12): `just lab iperf3 fetch` downloads userdocs/iperf3-static 3.22.2 `iperf3-arm64-osx-15` (version, asset, URL and SHA-256 recorded in `Toolchain.lock`), verifies the digest before storing it at `~/.wgex-lab/tools/iperf3-static/3.22.2/iperf3`, shared across checkouts, and never places it in the repository; `just lab iperf3 path` prints it only when it verifies. Prepare re-verifies the host copy, stages it after every restore to `~/lab/bin/iperf3` (digest checked again in the guest) and the row runs it by absolute path. A missing or mismatched client fails the row with `iperf3Missing` before the peer's one-shot server starts. The peer already has Debian's iperf3.

Action diagnostics use a guest-only process-filtered log stream, armed before actions and filtered through a FIFO into a numeric count and a tail of at most 50 allowlisted diagnostic lines; raw messages are never persisted. A run of omitted events is one counted line (`<N events omitted; non-diagnostic content>`), so noise cannot push the L7 `status:`, `verifier:`, `pf:` and `ownership:` lines out of a deadline capture (L13). Since M1-10d (L20) the allowlist also keeps the Lab-only `ownership:` verdicts: the fixed event labels (for example `ownership: canary adopted`, `ownership: canary replaced`, `ownership: foreign route`, `ownership: tunnel descriptor missing`) and `ownership: interface <name> index <recorded>-><current> check index|descriptor|link address|address` or `...->absent`, each anchored at the end of the line; any other `ownership:` text is omitted. Observe returns only that count; teardown validates/stops its stage-owned PID. After reboot the stream resumes after SSH, leaving earlier boot events outside diagnostic coverage. Markers must be quoted printf strings for guest zsh, e.g. `printf '%s\n' '===STATUS'`; bare echo ===STATUS is a glob error.

Third live-run recovery: immediately after restore the verdict driver retries short SSH discovery with backoff for up to 120 s before staging. lib.sh also retries Tart ARP/DHCP address publication and SSH within WGEX_LAB_CONNECT_TIMEOUT (default 120 s, maximum 120; probes at most 5 s). The driver uses shorter budgets for short probes. App Quit activates WGEX and polls for the menu bar/item, then falls back through AppleEvent quit and guest-only pkill -x WGEX, requiring exit and recording the path.

Persistent non-secret state lives in ~/.local/state/wgex-lab/<tree-name>-<12-hex-path-digest>/, independent of build/scratch roots. Use `python3 -I -B Tools/lab/state.py path` to inspect the computed path. just test tools compiles under build_root() and publishes the two guest helper binaries plus manifest to stable helpers/; these copies survive a build-root change and are re-staged into the guest after restore. The relay PID/control/log live in stable relay/. pgrep/ps identifies this tree's exact relay command/endpoints even without a current PID file. A matching stable-control process is adopted; a matching old-control process is restarted using stable control. Stop revalidates ownership before signals. Unrelated listeners remain untouched and are reported with PID.

Status and aggregate observation stdout are redacted and capped at 64 KiB each in the ledger. Poll deadlines write named deadline-N.json records in the run's build output, including last status JSON, last 50 already allowlisted stream lines and the ledger tail. The stream filter reconstructs only known public diagnostic fields/messages and omits unknown payloads before writing. Reports/captures/caches remain under routed build/scratch roots; only the owner-requested helper/runtime state is retained in the stable directory.

## Ready snapshots and the manual app path (M1-10d)

A `ready` snapshot (`ready`, `ready6b`, `ready8` and so on) is taken only after
the app's first-run onboarding has completed. A snapshot taken before it boots
to the "Set up WGEX" window with no main window, so prepare cannot find
`wgex.main.sidebarImport` (guest run 6). On this build onboarding is seven
presses of `wgex.onboarding.continue` (welcome, background service, approve the
service, secure install, add your first profile, connection at startup,
automatic failover) and then "Open WGEX" on "Ready to connect":

```sh
guest_user=labuser
just lab restore approved
just lab gui run open -a WGEX
just lab gui activate WGEX
just lab gui dump WGEX 1     # find wgex.onboarding.continue; click the centre (pos + size/2)
just lab gui click X Y       # 7 x Continue, dumping after each; leave the profile, startup and failover steps untouched
just lab gui click X Y       # "Open WGEX"
just lab gui dump WGEX 1     # main window "WGEX – No tunnels" with wgex.main.sidebarImport
just lab ssh -- grep -c '"onboardingComplete":true' "/Users/$guest_user/Library/Application Support/WGEX/mac-preferences.json"
just lab snapshot ready9     # a new name; existing snapshots are never replaced
```

`snapshot.sh` prints this prerequisite for every `ready*` name. On the
`approved` lineage the secure-install step already reads "Secure install
verified", so no admin dialog appears and no authorization right is exercised.
The old authorizationdb pre-allow is therefore not needed, and it is not
accepted any more either: the app accepts the
`com.magrathean.WGEXApp.manage-protection.dev` right only as class rule
`authenticate-admin-nonshared` (admin, not shared, 30 s; M01-T02) and fails closed with
`adminRightRequired` on an `allow` rule, and the daemon rewrites the right at
startup. Do not write authorizationdb rows in the guest.

While the selector fixes (L16, L17) await guest confirmation, the manual app
path from guest run 6 (M1-18 evidence) is the fallback for a connect:

```sh
guest_user=labuser
just lab profile dns          # or default, full4, dual, lockdown
just lab gui activate WGEX
just lab gui run open -a WGEX "/Users/$guest_user/lab/wgex-lab-dns.conf"
just lab gui dump WGEX 1      # review sheet: wgex.importReview.importAndConnect ("Add and Activate")
just lab gui click X Y        # its centre; the imported profile is selected and starts, with its kill switch off
just lab gui dump WGEX 1      # the question about the added file: wgex.importReview.keepFile ("Keep File")
just lab gui click X Y        # its centre
just lab gui dump WGEX 1      # main window: wgex.main.action: Activate, Cancel or Deactivate (macOS 26 dumps no label)
just lab gui click X Y        # the dumped centre: Activate starts, Cancel and Deactivate stop
just lab ssh -- /Applications/WGEX.app/Contents/Helpers/wgex status --json
```

For a row with `killSwitch`, press `wgex.importReview.importLabel` instead, turn the switch on with
`just lab ssh -- /Applications/WGEX.app/Contents/Helpers/wgex killswitch wgex-lab-VARIANT on`, and only then press Activate.

The guest file path is absolute because `gui run` passes arguments as data and
`~` is not expanded. The button reads Activate for an idle tunnel, Cancel while
its start is in flight and Deactivate while it is the running or failed tunnel;
`just lab ssh -- /Applications/WGEX.app/Contents/Helpers/wgex down` stops it
without the window. Read daemon diagnostics in the guest with the absolute
`/usr/bin/log` (the guest login shell is zsh, where `log` is a builtin), for
example
`/usr/bin/log show --last 5m --style compact --predicate 'process == "WGEXDaemon"'`,
and keep its output in the guest or a scratch directory, never in a report.

## ready11: reinstalls keep the wrapping key (M01-T04)

Lab builds stay ad hoc signed (`Config/Signing-AdHoc.xcconfig`), so every rebuild
changes the daemon's cdhash, and the System-keychain wrapping key's decrypt ACL
pins the cdhash of the daemon that was installed when the key was written. Run 9b
F1 showed the result: after `just lab install` the new daemon was refused the key
(`CSSMERR_CSP_OPERATION_AUTH_DENIED`, Secure Install
`needsAttention(wrappingKeyUnavailable)`, failed/backendUnavailable) until an
administrator approved Secure Install. A stable certificate signature is not
available to the lab: the signing settings are product inputs that a verdict
requires unchanged from main, and the Lab daemon itself only writes a cdhash ACL.

`guest/wrapping-key.sh` (run by `just lab install` after every install) therefore
keeps the lab's own key in a root-only escrow inside the guest
(`/var/db/wgex-lab-keys/<service>.key`, 0600, plus the item's creation date) and,
when the installed daemon's cdhash differs from the one the ACL trusts, deletes
the item and re-adds the same bytes trusting only the new daemon. Stored secrets
stay readable, the ACL keeps the single-daemon cdhash shape the daemon writes, the
key never appears in argv, output or the host, and no prompt is raised. A key the
lab did not create (no escrow, or another creation date) is left alone and the
install reports it. The install line names the outcome (`re-trusted`,
`unchanged`, `restored from the lab escrow`, `provisioned and escrowed`), and the
verdict driver records it as `installation.wrappingKey`; after `refresh-install`
it reads `wgex doctor --json` and fails prepare with `wrappingKeyUnreadable`
unless Secure Install is `verified` (`installation.secureInstall`).

The daemon's approval survives a reinstall with no click (the launchd job keeps
running the new binary after `refresh-install`). No authorizationdb row is
written: since M01-T02 the daemon refuses a pre-allowed (`allow`) right, and no
admin-right path runs on an install.

ready11 was made once from ready10 (onboarding done, no profiles, an unescrowed
key and no ciphertext). ready10 no longer exists (DEC-039), so ready11 is the base
for every macOS 26 run and is never replaced. Should a successor ever be needed,
rebuild it from `approved` under a new name: run the onboarding of the manual app
path above first, then

```sh
guest_user=labuser
# Stage guest/wrapping-key.sh and guest/guard.sh under ~/lab/keystage, then:
just lab ssh -- bash "/Users/$guest_user/lab/keystage/wrapping-key.sh" --replace-unescrowed com.magrathean.WGEXApp.dev.daemon
just lab build && just lab install     # re-trusts the escrowed key for the new daemon
just lab ssh -- sudo -n chown -R root:wheel /Applications/WGEX.app   # then kickstart, as refresh-install does
just lab snapshot ready12              # a new name; existing snapshots are never replaced
```

## macos27-ready: the macOS 27 rows' snapshot (M03-T10)

`Tools/lab/ready-snapshot.py` makes `macos27-ready` from `macos27-base` in one run,
the macOS 27 counterpart of ready11:

```sh
export WGEX_LAB_VM=macos27-wgex WGEX_LAB_USER=admin WGEX_LAB_SNAPSHOT_PREFIX=macos27-
export WGEX_LAB_GUEST_PASSWORD_FILE="$TMPDIR/guest-pw"   # 0600, the image's public default; removed when read
python3 -I -B Tools/lab/ready-snapshot.py --out "$(python3 -I -B Tools/lab/state.py path)"   # any directory outside the tree
```

It restores `macos27-base`, builds and installs the Lab app with the wrapping-key
escrow ("provisioned and escrowed": DEC-007's stable lab signing; no authorizationdb
row is written and no password is typed into a WGEX sheet), makes the bundle
root-owned, opens the app, presses Continue twice and Register, and approves the
background item in System Settings. macOS 27 asks for an administrator there; the
driver fills that Login Items sheet only (AUTH-REAL's fill, DEC-034). With the
daemon running and Secure Install already `verified` (the escrowed key is
readable, so no WGEX sheet), it presses Continue until the app records
`onboardingComplete`, checks that the daemon wrote its own right, quits the app and
runs `just lab snapshot ready`. Existing names are never replaced; the run stops
without a snapshot when any check fails. Every run, taken or not, ends with
`just lab down` (the snapshot restarts the guest); a failed stop is recorded in
`ready-snapshot.json` and fails the run. The rows then run with
`WGEX_LAB_SNAPSHOT=ready` and the three macOS 27 parameters, for example
`just lab verdict M5.1-01 --report-root Tests/Reports/v2/macos27` after
`just lab peer up --variant full4`.

`--replace-unescrowed` deletes an unescrowed key only while no `.blob` exists
under the daemon's secrets directory, then provisions an escrowed one. Snapshots
from ready11 on carry the escrow. Never install a build whose bundle version is
lower than one the guest has run: the daemon's floor refuses it
(`downgradeDetected`); restore the snapshot instead.

## ONDEMAND-ETH: the on-demand Ethernet row (M03-T09)

`just lab peer up --variant full4`, then `WGEX_LAB_SNAPSHOT=ready11 just lab verdict ONDEMAND-ETH --report-root Tests/Reports/v2`
(allow 4200 s). The row imports `full4` without connecting and runs the unprotected lead control before Lockdown, which it turns on
and never off (ADR-030 is evaluated by the daemon; the Tart guest has Ethernet and no Wi-Fi, so only the Ethernet rule is measured).
Everything is driven through the product, with no password and no host change:

1. Editor: `wgex.main.editProfile`, tick `wgex.editor.onDemandEthernet`, `wgex.editor.save`; `gap-actions.sh od-policy` reads the saved
   policy back from the app's profile store (`profile.onDemand`: `off` before, `ethernetOnly` after).
2. Arm: on the tunnel page open Connect on demand (`wgex.main.detail.onDemand`), press
   `wgex.main.onDemandToggle.<profile UUID>` once and close the sheet (`wgex.main.sheetDone`); the tunnel comes up with no other
   action.
3. Daemon start: `gap-actions.sh od-restart` sends SIGTERM to the Lab daemon; `od-probe` samples the replacement daemon (pid, status and
   on-demand fields, reduced by `guest/od-status.pl`, never an SSID). Each read is bracketed by two reads of the daemon's pid and start
   time and is kept only when both are available and identical; otherwise it is discarded and its reason (`daemonChanged`,
   `identityUnavailable`) is recorded. Only kept samples whose pid and start time both differ from the old daemon's count.
4. en0 returns: the existing guarded `en0-loss` action cycles en0 inside the guest (20 s down, then up), judged by EN0-LOSS's own checks.
5. Removal: Lockdown on, the tunnel page again, a second press of the toggle in the same sheet (disarm and deactivate) takes the tunnel down (idle, blocked); a second en0 cycle
   must leave it down. While the link is down the daemon may report protection `unknown` for a moment; the check allows that only
   from en0 down to 10 s after it is up.

Saving the rule as off while the tunnel runs leaves the tunnel up by design (ADR-030 section 6 rule 7), so it is not the removal step.

## UNINSTALL: the uninstall row (M03-T15)

`just lab peer up --variant full4`, then `env WGEX_LAB_VNC_FILE="$TMPDIR/vnc-UNINSTALL.txt" WGEX_LAB_SNAPSHOT=ready11 just lab verdict
UNINSTALL --report-root Tests/Reports/v2` (allow 4200 s; four administrator approvals, typed at the guest console by
`console/console.py` as DEC-034 allows). The row imports `full4` without connecting, so its first observation is the pre-tunnel
baseline (inet routes and the resolver sets, default and scoped). It chooses When I log in (the app's own login item) in the tunnel page's Connect automatically sheet, then runs two variants, keep
(`wgex uninstall --yes`) and purge (`wgex uninstall --purge --yes`), each the same way:

1. Connect `full4` and probe protected; read pf (`com.apple/wgex` rules, tables, nested anchors, references), routes, resolvers,
   the launchd job and the BTM items (`uninstall/guest-uninstall.sh pf` and `services`); before the purge, also the state root
   (its generation while protected); quit the app.
2. `guest-uninstall.sh cli-start` runs the product CLI as the console user in the console session (`launchctl asuser`), so its
   administrator dialog appears at the guest console; the driver types it once SecurityAgent shows its window.
3. Read what the uninstall left: status (`wgex status --json` reduced, and the text form's `uninstall:` line), pf, routes, resolvers, launchd and BTM, the console user's
   `up` and `on-demand on` requests (each must be refused with `uninstallFailed`), the app's profile store and, after a purge, the
   daemon state root (file names, and the replayed journal reduced in the pipe to each field's exact type, the generation number
   and fixed booleans for the default settings, the disconnected pf policy and the completed purge marker). Probe unprotected.
4. Open the app: it offers to finish the CLI's uninstall; Finish (`wgex.service.uninstallConfirm`) must remove the launchd job and
   the login item and reach the final screen within 90 s (the ServiceController.unregister hang watch); its Quit
   (`wgex.service.uninstallQuit`) must end the app. A Quit that leaves the app running is recorded, then `stop-app` ends it and
   finalQuitEndsApp is unmet.
5. Fresh secure install from the app: the Background Service page, Register Again
   (`wgex.settings.reRegisterBackgroundService`; in first-run setup `wgex.onboarding.registerBackgroundService`), then the secure install
   action (`wgex.service.actionTitle`, administrator dialog at the guest console); connect `full4` and probe protected. A tunnel that
   does not start within 90 s is recorded with the daemon's start-failure line; the driver then restarts the daemon once
   (`restart-daemon`, recorded) so the next variant can run, and the check stays unmet.

statusReportsUninstalled matches the M05-T14 output: the JSON's top-level `uninstall` is `{"completed": true, "purgeState": <purge
variant>, "pendingStep": null}`, and the text has a line starting `uninstall: completed; the service is uninstalled;` (keep) or
`uninstall: completed (purge); the service is uninstalled;` (purge).

pf keeps an emptied anchor's name listed under `com.apple` once the daemon has loaded it (the baseline lists it too), so the row
requires the anchor empty with no pf reference, and records whether it is listed. The final unprotected tail runs after the purge
variant's fresh install.

dnsAsBeforeTunnel compares both scutil sections, so a tunnel resolver left only in the scoped section fails. stateRootMarkerOnly
requires exactly the fields of the fresh document the purge writes (TunnelController+Uninstall), each of its exact type, and a
generation no lower than the one read while protected. A guest read that fails (launchctl other than 113, pgrep other than 1,
sfltool, pfctl, the state root's sudo or find) is `unknown`, and a failed journal replay is `unreadable`; neither is ever an
absence or a zero, so the check that reads it fails.
