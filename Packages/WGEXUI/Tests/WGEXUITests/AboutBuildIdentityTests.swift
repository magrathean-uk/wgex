// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct AboutBuildIdentityTests {
        @Test func `engine revision comes from the build and is explicit when missing`() {
            #expect(AboutText.engineRevision([AboutText.engineRevisionKey: "b3bc704ef0ee"]) == "b3bc704ef0ee")
            for info: [String: Any]? in [nil, [:], [AboutText.engineRevisionKey: ""], [AboutText.engineRevisionKey: "  "]] {
                #expect(AboutText.engineRevision(info) == "Not recorded in this build")
            }
        }

        @Test func `version line shows calendar version with build or the development fallback`() {
            let info: [String: Any] = ["CFBundleShortVersionString": "2026.12.0", "CFBundleVersion": "1"]
            #expect(AboutText.versionLine(info).contains("2026.12.0"))
            #expect(AboutText.versionLine(info).contains("1"))
            #expect(AboutText.versionLine(nil).contains(MacStrings.versionDevelopment))
        }

        @Test func `the fixture picker offers no inactive choice and each scenario shows its own verdict`() {
            #expect(!MacFixtureScenario.allCases.map(\.verdict).contains(.inactive))
            for scenario in MacFixtureScenario.allCases {
                let shell = MacShellModel(
                    dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                    profiles: [TunnelProfile(name: "Fixture")],
                    status: .idle,
                )
                let now = Date()
                let report = scenario.report(at: now)
                shell.receive(report.status, at: report.receivedAt)
                shell.tick(at: now)
                #expect(shell.presentation.verdict == scenario.verdict, "\(scenario)")
            }
        }

        @Test func `the debug picker is labelled as a status scenario`() throws {
            let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent().deletingLastPathComponent()
            let source = try String(contentsOf: root.appending(path: "Apps/WGEXMac/DebugUI/MacDebugView.swift"), encoding: .utf8)
            #expect(!source.contains("Orb state"))
            #expect(source.contains("Picker(\"Status scenario\""))
        }

        @Test func `build writes a non-empty engine revision into both app Info plists`() throws {
            var root = URL(filePath: #filePath)
            for _ in 0 ..< 5 { root.deleteLastPathComponent() }
            let goMod = try String(contentsOf: root.appendingPathComponent("Engine/go/go.mod"), encoding: .utf8)
            let line = try #require(goMod.split(separator: "\n").first { $0.contains("golang.zx2c4.com/wireguard v") })
            let revision = String(try #require(line.split(separator: "-").last))
            #expect(revision.count == 12 && revision.allSatisfy(\.isHexDigit))
            for app in ["Apps/WGEXMac/Info.plist", "Apps/WGEXiOS/Info.plist"] {
                let plist = try Data(contentsOf: root.appendingPathComponent(app))
                let info = try #require(PropertyListSerialization.propertyList(from: plist, format: nil) as? [String: Any])
                #expect(info[AboutText.engineRevisionKey] as? String == "$(WGEX_ENGINE_REVISION)", "\(app)")
            }
            let base = try String(contentsOf: root.appendingPathComponent("Config/Base.xcconfig"), encoding: .utf8)
            #expect(base.contains("#include? \"Generated/EngineRevision.xcconfig\""))
        }
    }
#endif
