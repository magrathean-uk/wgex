# ADR-021 Platform extras

Status: Accepted 2026-10-25

> Partly historical. Neither the Live Activity nor the state notifications ship: the placeholder extension and the unused notification texts have been removed, and the stored `notifications` value is not read. A tunnel that is blocked, failed or unknown shows that in the app and, on the Mac, in the menu bar icon. The exclusions in the last sentence stand.

**Decision.** iOS Live Activity with a truthful staleness model (`staleDate` 60 s, "Status unknown, open WGEX" stale view, no byte rates, timers for ages, shown for user sessions and attention states within the 8-hour cap, profile name hidden by default, provider-driven updates if spike P5-16a allows). **State notifications** (UserNotifications) on Mac and iOS for transitions to blocked, failed or unknown that the user did not initiate, rate-limited, with "Open WGEX" and "Disconnect" actions (P5-32). No Control Center controls, App Shortcuts, Siri, widgets or Watch.

