# `scutil --nc` fixtures

**Real shape, sanitised.** The list lines, `nc-show-ondemand-off.txt` and `nc-status-connected.txt` follow output the
lead captured on macOS 27.2 with the official WireGuard app installed. Names, UUIDs, team id, hex and endpoint were
replaced (`home-split`, `home-full`, `AAAAAAAA-0000-4000-8000-00000000000x`, `TEAMID0000`, `vpn.example.net`).
`com.wireguard.macos*` are the real official identifiers.

Shape facts the parser relies on:
- The list bracket is `[VPN:<app id>]` (`com.wireguard.macos`), not the extension id.
- `--nc show` prints the list line, a `VPN <dictionary> { ... }` block with `NEProviderBundleIdentifier` and
  `OnDemandEnabled : TRUE|FALSE`, then a `<app id> <dictionary> { UID : ... }` block. No `UserDefinedName`, and no
  `OnDemandRules` unless on-demand is configured.
- Names are padded with spaces after the closing quote.

| Fixture | Provenance |
| --- | --- |
| `nc-list-official-connected`, `nc-list-official-disconnected` | Real shape. The disconnected one flips `home-split`'s state word. |
| `nc-show-ondemand-off` | Real shape (home-full). |
| `nc-status-connected` | Real shape, first lines only. |
| `nc-status-disconnected` | Invented: a single state word. |
| `nc-show-ondemand-armed` | **Inferred, not captured.** `OnDemandEnabled : TRUE` plus an `OnDemandRules` array, which is plausible when on-demand is on. The rules' inner keys are a guess. |
| `nc-show-no-ondemand-key` | Derived: the real show with the `OnDemandEnabled` line removed, to test the "unreadable" path. |
| `nc-list-mixed-vendors` | Invented other-vendor entries in the real list-line shape (`com.example.*`, look-alike id). Other vendors' real lines are not captured. |
| `nc-list-unexpected-format` | Robustness: a real line followed by an "unknown future line". |
| `nc-list-empty` | Header only. |

Used by `Packages/WGEXCore/Tests/WGEXCoreTests/ScutilNCParserTests.swift` and `OfficialWireGuardDetectorTests.swift`.
