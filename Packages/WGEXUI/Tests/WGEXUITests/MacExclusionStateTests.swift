// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    @testable import WGEXUI

    /// Each exclusion on the tunnel page says whether it applies: from the daemon's report while connected, never assumed.
    private struct MacExclusionStateTests {
        private let entries = ["192.0.2.0/24", "example.com", "51413/tcp", "8080/tcp", "gone.example"]

        @Test func `while disconnected every entry says it applies when connected`() {
            let lines = MacExclusionLine.lines(entries, report: nil)
            #expect(lines.map(\.entry) == entries)
            #expect(lines.allSatisfy { $0.state == .appliesWhenConnected && $0.stateText == "applies when connected" })
        }

        @Test func `while connected an entry is applied unless the report names it, and then says why`() {
            var report = TunnelStatus.idle
            report.forceAllIgnoredExclusions = ["192.0.2.0/24"]
            report.unsupportedExclusionPorts = ["8080/tcp"]
            report.unsupportedIPv6ExclusionPorts = ["51413/tcp"]
            report.unresolvedExclusions = ["gone.example"]
            let text = Dictionary(
                uniqueKeysWithValues: MacExclusionLine.lines(entries, report: report).map { ($0.entry, $0.stateText) },
            )
            #expect(text["192.0.2.0/24"] == "not applied: Force all traffic is on")
            #expect(text["8080/tcp"] == "not applied: port exclusions are not supported here")
            #expect(text["gone.example"] == "not applied: the name could not be looked up, so its traffic stays in the tunnel")
            // A port held to IPv4 is not claimed as fully applied.
            #expect(text["51413/tcp"] == "applied to IPv4 only, IPv6 traffic stays in the tunnel")
            #expect(text["example.com"] == "applied")
        }

        @Test func `a resolved host name shows its addresses and who answered; a number needs no lookup`() {
            var report = TunnelStatus.idle
            report.resolvedExclusions = [
                ExclusionResolution(name: "example.com", addresses: ["198.51.100.7", "2001:db8::7"], source: .tunnel),
                ExclusionResolution(name: "gone.example", addresses: ["203.0.113.5"], source: .network),
            ]
            let text = Dictionary(
                uniqueKeysWithValues: MacExclusionLine.lines(entries, report: report).map { ($0.entry, $0.stateText) },
            )
            #expect(text["example.com"] == "applied: 198.51.100.7, 2001:db8::7 (looked up through the tunnel)")
            #expect(text["gone.example"] == "applied: 203.0.113.5 (looked up on the local network)")
            #expect(text["192.0.2.0/24"] == "applied")
            // The list the page copies and the sheet shows carries the same words.
            let shown = TunnelPageRows.exclusionEntries(entries, report: report)
            #expect(shown[1] == "example.com (198.51.100.7, 2001:db8::7 (looked up through the tunnel))")
        }
    }
#endif
