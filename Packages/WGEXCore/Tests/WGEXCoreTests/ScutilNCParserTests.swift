// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

import Foundation
import Testing
import WGEXCore

/// Real-shape sanitised fixtures under Tests/Fixtures/scutil (see its README); nothing here runs `scutil`.
internal enum ScutilFixture {
    internal static func text(_ name: String, file: StaticString = #filePath) throws -> String {
        var url = URL(fileURLWithPath: "\(file)")
        for _ in 0 ..< 5 { url.deleteLastPathComponent() }
        return try String(contentsOf: url.appendingPathComponent("Tests/Fixtures/scutil/\(name).txt"), encoding: .utf8)
    }
}

private struct ScutilNCParserTests {
    @Test
    func `list parses name, state, enabled flag and ids from the real shape`() throws {
        let list = try ScutilNCParser.parseList(ScutilFixture.text("nc-list-official-connected"))
        #expect(list.unrecognisedLineCount == 0)
        #expect(list.services.count == 2)
        let split = try #require(list.services.first)
        #expect(split.name == "home-split")
        #expect(split.id == "AAAAAAAA-0000-4000-8000-000000000001")
        #expect(split.state == .connected)
        #expect(split.isEnabled)
        #expect(split.kind == .vpn)
        #expect(split.appBundleID == "com.wireguard.macos")
        #expect(split.listTag == "com.wireguard.macos")
        #expect(split.providerBundleID == nil)
        #expect(split.onDemand == .unknown)
        #expect(list.services[1].name == "home-full")
        #expect(list.services[1].state == .disconnected)
    }

    @Test
    func `disabled services and names with quotes and brackets parse`() {
        let id = "AAAAAAAA-0000-4000-8000-000000000003"
        let line = "  (Disconnected)   \(id) VPN (com.wireguard.macos) \"office \"split\" [lab]\"     [VPN:com.wireguard.macos]"
        let list = ScutilNCParser.parseList("Available network connection services in the current set (*=enabled):\n\(line)\n")
        #expect(list.services.count == 1 && list.unrecognisedLineCount == 0)
        #expect(list.services[0].isEnabled == false)
        #expect(list.services[0].name == #"office "split" [lab]"#)
        #expect(list.services[0].listTag == "com.wireguard.macos")
    }

    @Test
    func `connecting state and unknown state words are kept`() throws {
        let list = try ScutilNCParser.parseList(ScutilFixture.text("nc-list-mixed-vendors"))
        let ppp = try #require(list.services.first { $0.name == "Other retrying" })
        #expect(ppp.kind == .vpn)
        #expect(ppp.state == .connecting)
        #expect(NCConnectionState(word: "Reasserting") == .unknown("Reasserting"))
        #expect(NCConnectionState.unknown("Reasserting").mayBeActive)
    }

    @Test
    func `empty list and unrecognised lines are distinguished`() throws {
        let empty = try ScutilNCParser.parseList(ScutilFixture.text("nc-list-empty"))
        #expect(empty.services.isEmpty && empty.unrecognisedLineCount == 0)
        let odd = try ScutilNCParser.parseList(ScutilFixture.text("nc-list-unexpected-format"))
        #expect(odd.services.count == 1 && odd.unrecognisedLineCount == 1)
    }

    @Test
    func `status reads the first line only`() throws {
        #expect(try ScutilNCParser.parseStatus(ScutilFixture.text("nc-status-connected")) == .connected)
        #expect(try ScutilNCParser.parseStatus(ScutilFixture.text("nc-status-disconnected")) == .disconnected)
        #expect(ScutilNCParser.parseStatus("") == nil)
        #expect(ScutilNCParser.parseStatus("No service\n") == nil)
    }

    @Test
    func `on-demand is armed, off or unknown from the show output`() throws {
        #expect(try ScutilNCParser.parseOnDemand(show: ScutilFixture.text("nc-show-ondemand-armed")) == .armed)
        #expect(try ScutilNCParser.parseOnDemand(show: ScutilFixture.text("nc-show-ondemand-off")) == .off)
        #expect(try ScutilNCParser.parseOnDemand(show: ScutilFixture.text("nc-show-no-ondemand-key")) == .unknown)
        #expect(ScutilNCParser.parseOnDemand(show: "") == .unknown)
    }

    @Test
    func `on-demand accepts TRUE, FALSE, 1 and 0 and rejects anything else`() {
        for (value, expected) in [
            ("TRUE", NCOnDemandState.armed),
            ("true", .armed),
            ("1", .armed),
            ("FALSE", .off),
            ("false", .off),
            ("0", .off),
            ("maybe", .unknown),
            ("", .unknown),
        ] {
            #expect(ScutilNCParser.parseOnDemand(show: "VPN <dictionary> {\n  OnDemandEnabled : \(value)\n}\n") == expected, "\(value)")
        }
    }

    @Test
    func `show carries the provider bundle id`() throws {
        let show = try ScutilFixture.text("nc-show-ondemand-off")
        #expect(ScutilNCParser.parseProviderBundleID(show: show) == "com.wireguard.macos.network-extension")
        #expect(ScutilNCParser.parseProviderBundleID(show: "") == nil)
        // The designated requirement also mentions the id but is not the key.
        #expect(ScutilNCParser.parseProviderBundleID(show: "DesignatedRequirement : identifier \"x\"\n") == nil)
    }

    @Test
    func `applying status and show updates a service`() throws {
        let list = try ScutilNCParser.parseList(ScutilFixture.text("nc-list-official-disconnected"))
        let updated = try list.services[0].applying(
            status: ScutilFixture.text("nc-status-connected"), show: ScutilFixture.text("nc-show-ondemand-armed"),
        )
        #expect(updated.state == .connected && updated.onDemand == .armed)
        #expect(updated.providerBundleID == "com.wireguard.macos.network-extension")
    }

    @Test
    func `garbage and oversized input never trap`() {
        let junk = [
            "",
            "\n\n",
            "* (",
            "* () x y",
            "(Connected) not-a-uuid VPN \"x\"",
            "\u{0}\u{1}",
            "\"\"\"",
            "* (Connected) \(UUID().uuidString) \"\"",
        ]
        for text in junk { _ = ScutilNCParser.parseList(text) }
        let big = String(repeating: "x", count: ScutilNCParser.maximumInputBytes * 2)
        #expect(ScutilNCParser.parseList(big).services.isEmpty)
    }
}
