# Decision record for one candidate commit

One record per commit, built by `Tools/lab/decision.py` from the evidence that exists. It prints three verdicts that do not
depend on each other: **Mac**, **iPhone and iPad**, and **Experimental (Linux)**. It is internal qualification only: it tags,
signs and publishes nothing, and the owner's sign-off line stays empty until the owner fills it.

## Inputs

| Input | Where it comes from | Flag |
|---|---|---|
| Mac gate ledger, one per guest OS | `Tools/lab/gate-ledger.py` | `--mac-ledger 26=FILE --mac-ledger 27=FILE` |
| Scope row statuses, one file per guest OS | `decision.py scope-template`, filled in by hand from the row runs | `--scope 26=FILE` |
| iPhone and iPad records | `just device record` (`Tools/device`) | `--device iphone=FILE --device ipad=FILE` |
| Device waivers | a small JSON file, below | `--waivers FILE` |
| Linux status | stated by whoever ran it | `--linux passed|failed|waived|unavailable --linux-commit SHA --linux-reason TEXT` |
| Dependency and licence reviews | `Tools/lint/notices.py --check`, `just check-package-deps`, govulncheck | `--review NAME=STATUS[:REASON]` |

Give one ledger and one scope file per guest OS, and one record per device family. A second one makes its track **invalid**,
whatever the files say.

Every input must name the commit. A Mac ledger carries it as `candidate`; a scope file as `commit`; a device record as
`candidate_sha` (a prefix of seven digits or more is accepted). A Linux `passed` or `failed` must name its commit too.

The scope file lists the 37 rows of `Tools/lab/scope-v2.txt`, each with one status:

- `passed`: the row ran and met its expectation. `evidence` must hold the path of the `verdict.json` that `just lab verdict` wrote
  (absolute, or from the folder of the scope file). The tool opens it and requires the same row, this commit as `sourceCommit`, the
  same guest OS, a Lab build that is the one installed, and an accepted live run.
- `failed`: the row ran and did not.
- `waived`: the owner decided not to require it for this commit. A `reason` is required, as text that is not blank.
- `unavailable`: the row could not be run (no guest, no hardware, a kept gap). Evidence is missing, so the track is withheld.

A device record must hold every step of the checklist in `Tools/device/template.json` exactly once and carry the format of that
checklist. A missing, repeated or unknown step makes it faulty.

Device waivers apply only to a step recorded as `not-available`: `{"waivers": [{"id": "iphone:C6", "reason": "no cellular SIM"}]}`.
A failed step cannot be waived, and the `reason` must be text here too.

## Rules

- A track is **withheld** when a ledger step failed, was omitted, or the binaries changed during the gate; when a ledger lists no
  executed tests; when a row or step failed or is unavailable, or a passed row names no evidence; or when a required ledger (macOS 26 and 27), scope file (26) or record is missing.
- **pass-with-waivers**: nothing failed or is unavailable and at least one waiver is in force. Waivers are listed with their reasons.
- **pass**: everything stated passed.
- **invalid**: the track's input is faulty. The command then exits 1. Faults are: an input that names a different commit, a row or
  step with no status (or an unknown one), evidence that cannot be read or does not show the pass, a ledger of an unknown evidence
  class, a device record that does not hold the whole checklist or does not say that its build came from a clean tree, a waiver with no reason in text or with nothing to waive, a Linux result without its commit.
- A **withheld** verdict is a finding and exits 0. Read the verdict lines, not the exit status.
- A second ledger, scope file or device record for the same guest OS or device family is a fault too, in whatever order the
  files are given.
- `--mac-os` and `--scope-os` name the guest OS versions whose ledger and scope file are required; the defaults are
  `26,27` and `26`. Each needs at least one version: an empty selection is refused, prints no verdict and exits 1.
- One track never changes another: a pending device or an experimental platform holds only its own claims.
- The reviews are printed apart from the verdicts.

## Use

```sh
python3 -I -B Tools/lab/decision.py scope-template --commit SHA --guest-os 26 > scope-26.json   # fill in every status, and the evidence of every passed row
python3 -I -B Tools/lab/decision.py record --commit SHA \
  --mac-ledger 26=ledger-26.json --mac-ledger 27=ledger-27.json --scope 26=scope-26.json \
  --device iphone=record-iphone.json --device ipad=record-ipad.json \
  --linux unavailable --linux-reason "no Linux sitting for this commit" \
  --review dependencies=passed --review licences=passed
```

Add `--json` for a machine-readable copy. Keep private artefacts out of the record: it names rows, steps, counts and reasons only.

## Template

Paste the output under a heading like this and keep the record with the release notes of the commit.

```text
Candidate: <40-hex SHA>
Environment: <host, guest OS builds, device models and OS versions>
Observed outcome: <the three verdict lines>
Outstanding limits: <failed, unavailable and waived items, with reasons>
Owner sign-off:
```
