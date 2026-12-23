# ADR-027 Repositories and publication

Status: Accepted 2026-10-25

**Context.** Planning and research notes can mention personal locations, infrastructure, secret-manager item names, keychain paths and API-key profile names. gitleaks catches keys, not prose.

**Decision.** The public repository holds code, `docs/` with sanitised ADRs, architecture, threat model and user documentation, and no planning or research material. `Tools/lint/check-public-prose.sh` with a denylist runs in `just check`, and a sign-off precedes the first push of the public repository.

**What the check covers.** The tracked denylist holds only terms that may be public themselves, so it cannot name a server, a person or a key profile. The check also refuses home folder paths other than those of the lab guest and of examples, and host names under suffixes that only a private network uses. Private names go one a line into a local list that Git ignores; without that list the check names the file it wanted and says that it looked for none. A green result therefore does not replace reading the diff.
