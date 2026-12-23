# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub security advisories
("Report a vulnerability" on the repository's Security tab). Do not open a
public issue for a suspected vulnerability.

No GitHub account? Email <contact@magrathean.uk> with the subject `SECURITY: wgex`.

Include the affected version or commit, the platform, reproduction steps and
the impact you observed. Never include real private keys or live
configurations; use freshly generated test keys.

## Supported versions

WGEX is pre-alpha. Only the `main` branch receives fixes.

If a release turns out to be vulnerable, it is withdrawn, a fixed version with a higher
build number follows, and a GitHub security advisory names both. Do not go back to an
older version on a Mac: the background service refuses to run below the newest build it
has seen ([`docs/release.md`](docs/release.md#withdrawing-a-release)).

## Telemetry

WGEX collects no telemetry, analytics or crash reports. Debug and Lab builds never
check for updates, and the iPhone and iPad app has no update check. A Release build
of the Mac app checks only when its builder supplied an update feed and signing key, and
you can turn that off ([`docs/updates.md`](docs/updates.md)); the request carries no
profile or identifier beyond what any HTTPS download shows. Some traffic besides your tunnel is
deliberate, for example endpoint name resolution over the underlay network; see
[`docs/protection-semantics.md`](docs/protection-semantics.md) for the exceptions.
