// SPDX-License-Identifier: MIT
import Testing
import WGEXCore
@testable import WGEXUI

/// One route description for the import review, the editor and the tunnel page (#32), and the daemon's exclusion report
/// on the tunnel page (#11).
private struct RouteSummaryTests {
    private func summary(_ ranges: [String], blocked: Bool = false, tableOff: Bool = false) throws -> String {
        try RouteSummary.text(
            allowedIPs: ranges.map { try IPAddressRange($0) }, installsNoRoutes: tableOff, ipv6Blocked: blocked,
        )
    }

    @Test func `all traffic needs both defaults or IPv4 with IPv6 blocked`() throws {
        #expect(try summary(["0.0.0.0/0", "::/0"]) == MacStrings.allTraffic)
        #expect(try summary(["0.0.0.0/0"], blocked: true) == MacStrings.allTraffic)
        // A split route next to the default is covered by it.
        #expect(try summary(["10.0.0.0/8", "0.0.0.0/0"], blocked: true) == MacStrings.allTraffic)
    }

    @Test func `IPv4 default with IPv6 allowed outside never says all traffic`() throws {
        #expect(try summary(["0.0.0.0/0"]) == "All IPv4 traffic, IPv6 not routed")
        #expect(try summary(["0.0.0.0/0", "2001:db8::/32"]) == "All IPv4 traffic, 2001:db8::/32")
    }

    @Test func `IPv6 only and split tunnels name exactly what is routed`() throws {
        #expect(try summary(["::/0"]) == "All IPv6 traffic")
        #expect(try summary(["::/0"], blocked: true) == "All IPv6 traffic")
        #expect(try summary(["10.0.0.0/8", "192.168.1.0/24"], blocked: true) == "10.0.0.0/8, 192.168.1.0/24")
        #expect(try summary(["10.0.0.0/8", "fd00::/8"]) == "10.0.0.0/8, fd00::/8")
        #expect(try summary(["::/0", "10.0.0.0/8"]) == "10.0.0.0/8, All IPv6 traffic")
        #expect(try summary([]) == MacStrings.unavailable)
    }

    @Test func `Table off says no routes are installed whatever AllowedIPs hold`() throws {
        #expect(try summary(["0.0.0.0/0", "::/0"], tableOff: true) == "No routes installed (Table = off)")
        #expect(try summary([], tableOff: true) == "No routes installed (Table = off)")
    }

    @Test func `a long list is shortened on the page and complete elsewhere`() throws {
        let ranges = try ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].map { try IPAddressRange($0) }
        #expect(RouteSummary.text(allowedIPs: ranges, installsNoRoutes: false, ipv6Blocked: false, maxListed: 2)
            == "10.0.0.0/8, 172.16.0.0/12 and 1 more")
        #expect(RouteSummary.text(allowedIPs: ranges, installsNoRoutes: false, ipv6Blocked: false).contains("192.168.0.0/16"))
    }

    @Test func `the editor line agrees with the page for the same profile state`() {
        var model = AllowedIPsModel()
        model.setAllTraffic()
        #expect(model.summaryText(dnsServers: [], ipv6Blocked: true) == MacStrings.allTraffic)
        #expect(model.summaryText(dnsServers: [], installsNoRoutes: true) == MacStrings.noRoutesInstalled)
        #expect(model.summaryText(dnsServers: [], hasExclusions: true) == "All traffic except exclusions")
        model.excludePrivateNetworks()
        #expect(model.summaryText(dnsServers: [], hasExclusions: true) == "All traffic except private networks and exclusions")
    }

    @Test func `exclusions follow the daemon's report, not the saved list`() {
        var status = TunnelStatus.idle
        status.unsupportedIPv6ExclusionPorts = ["51413/tcp"]
        status.unresolvedExclusions = ["gone.example"]
        let entries = ["51413/tcp", "8080/tcp", "gone.example", "192.0.2.0/24"]
        #expect(TunnelPageRows.exclusionEntries(entries, report: nil) == entries)
        #expect(TunnelPageRows.exclusionEntries(entries, report: status) == [
            "51413/tcp (IPv4 only)", "8080/tcp", "gone.example (not resolved, stays in the tunnel)", "192.0.2.0/24",
        ])
        let notes = TunnelPageRows.exclusionNotes(status)
        #expect(notes.count == 2)
        #expect(notes[0].contains("51413/tcp") && notes[0].contains("IPv4 only"))
        // A removed exclusion the daemon still reports stays named until the daemon says otherwise; none is invented.
        #expect(TunnelPageRows.exclusionNotes(.idle).isEmpty)
    }

    /// The daemon never reports a Table = off tunnel without a kill switch as protected, so the page says why.
    @Test(arguments: [(true, false, true), (true, true, false), (false, false, false)])
    func `a Table off tunnel without a kill switch says its routes are not managed`(_ flags: (Bool, Bool, Bool)) {
        var profile = TunnelProfile(name: "Cabin")
        profile.interface.installsNoRoutes = flags.0
        profile.protection.killSwitch = flags.1
        #expect(TunnelPageRows.routeNotes(profile) == (flags.2 ? [MacStrings.routesNotManaged] : []))
    }
}
