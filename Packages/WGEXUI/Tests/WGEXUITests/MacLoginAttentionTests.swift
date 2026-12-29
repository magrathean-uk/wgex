// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// "Open WGEX at login", the line that offers it beside a Wi-Fi-name rule, and the attention dot on the menu bar mark.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacLoginAttentionTests {
        private var namedRule: TunnelProfile {
            var profile = TunnelProfile(name: "Named")
            profile.onDemand = .interfaces(.wifiOnly(.onlySSIDs(["Home"])))
            return profile
        }

        private func shell(
            _ profiles: [TunnelProfile], setOpenAtLogin: @escaping (Bool) async throws -> Void = { _ in },
        ) -> MacShellModel {
            var operations = MacShellOperations()
            operations.setOpenAtLogin = setOpenAtLogin
            return MacShellModel(
                dependencies: .init(
                    backend: FakeTunnelBackend(),
                    service: FakeServiceController(),
                    simulated: true,
                    operations: operations,
                ),
                profiles: profiles,
            )
        }

        // MARK: The warning line

        @Test func `the warning shows only for a Wi-Fi-name rule while the switch is off`() {
            var anyNetwork = TunnelProfile(name: "Any")
            anyNetwork.onDemand = .interfaces(.wifiOnly(.anySSID))
            let model = shell([namedRule, anyNetwork, TunnelProfile(name: "Plain")])
            #expect(model.ruleNeedsAppAtLogin(namedRule) == true)
            #expect(model.ruleNeedsAppAtLogin(anyNetwork) == false)
            #expect(model.ruleNeedsAppAtLogin(TunnelProfile(name: "Plain")) == false)
            #expect(model.savedRuleNeedsAppAtLogin)
            #expect(!shell([anyNetwork]).savedRuleNeedsAppAtLogin)
            model.preferences.openAtLogin = true
            #expect(!model.ruleNeedsAppAtLogin(namedRule) && !model.savedRuleNeedsAppAtLogin)
        }

        @Test func `a tunnel that connects at login already keeps WGEX opening at login`() {
            var rule = namedRule
            rule.macOptions.autoConnectAtLogin = true
            let model = shell([rule])
            #expect(model.opensAtLogin && model.loginTunnelKeepsApp)
            #expect(!model.savedRuleNeedsAppAtLogin)
        }

        @Test func `the button turns the login item on and the line goes away`() async {
            var calls: [Bool] = []
            let model = shell([namedRule], setOpenAtLogin: { calls.append($0) })
            #expect(model.savedRuleNeedsAppAtLogin)
            await model.setOpenAtLogin(true)
            #expect(calls == [true])
            #expect(model.preferences.openAtLogin)
            #expect(!model.savedRuleNeedsAppAtLogin)
            await model.setOpenAtLogin(false)
            #expect(calls == [true, false] && model.savedRuleNeedsAppAtLogin)
        }

        @Test func `a login item that cannot be added leaves the switch off and says so`() async {
            let model = shell([namedRule], setOpenAtLogin: { _ in throw MacWorkflowError.loginItem })
            await model.setOpenAtLogin(true)
            #expect(!model.preferences.openAtLogin && model.savedRuleNeedsAppAtLogin)
            #expect(model.operationMessage != nil)
        }

        @Test func `one switch of the login item writes the preferences once`() async {
            var logins = 0
            var writes: [Bool] = []
            var operations = MacShellOperations()
            operations.setOpenAtLogin = { _ in logins += 1 }
            operations.savePreferences = { writes.append($0.openAtLogin) }
            let model = MacShellModel(dependencies: .init(
                backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true, operations: operations,
            ))
            let work = MacUIWork(shell: model, clock: .init(sleep: { _ in }), announce: { _ in })
            work.observePreferences()
            await model.setOpenAtLogin(true)
            for _ in 0 ..< 20 {
                await Task.yield()
            }
            await work.flushPreferences()
            #expect(logins == 1 && writes == [true])
            work.stop()
        }

        @Test func `a first install keeps the login item off`() throws {
            #expect(MacPreferences().openAtLogin == false)
            let old = try JSONDecoder().decode(MacPreferences.self, from: Data(#"{"onboardingComplete":true}"#.utf8))
            #expect(!old.openAtLogin)
        }

        // MARK: The attention mark

        @Test func `the mark carries the dot while another VPN is back or the service must be updated, and not otherwise`() async {
            let profile = TunnelProfile(name: "Home")
            let model = shell([profile])
            model.receiveService(.enabled)
            #expect(!MacStatusSummary(model: model).needsAttention)

            model.offerUpdate(true)
            #expect(MacStatusSummary(model: model).needsAttention)
            model.offerUpdate(false)
            #expect(!MacStatusSummary(model: model).needsAttention)

            // An approval prompt is its own line and does not raise the dot.
            model.receiveService(.requiresApproval)
            model.offerUpdate(true)
            #expect(!MacStatusSummary(model: model).needsAttention)
            model.receiveService(.enabled)
            model.offerUpdate(false)

            var status = TunnelStatus.idle
            status.phase = .active(Generation(rawValue: 1)); status.protection = .protected; status.activeProfileID = profile.id
            status.measuredAt = Date()
            model.receive(status, at: Date())
            model.migration.scan = { MigrationTestScan.scan(.tunnelActive, active: ["home-split"]) }
            await model.migration.refreshWatch()
            #expect(MacStatusSummary(model: model).needsAttention)
            model.migration.dismissReturnWarning()
            #expect(!MacStatusSummary(model: model).needsAttention)
        }

        @Test func `the dot is drawn in the lower right corner only when asked for`() throws {
            func corner(attention: Bool) throws -> CGFloat {
                let image = MacStatusGlyph.image(for: .idle, attention: attention)
                let rep = try #require(NSBitmapImageRep(
                    bitmapDataPlanes: nil, pixelsWide: 36, pixelsHigh: 36, bitsPerSample: 8, samplesPerPixel: 4,
                    hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0,
                ))
                rep.size = NSSize(width: 18, height: 18)
                let context = try #require(NSGraphicsContext(bitmapImageRep: rep))
                NSGraphicsContext.saveGraphicsState()
                NSGraphicsContext.current = context
                image.draw(in: NSRect(x: 0, y: 0, width: 18, height: 18))
                NSGraphicsContext.restoreGraphicsState()
                // Bitmap rows run from the top: the dot's centre is at (14.9, 14.9) of the 18 x 18 grid, so 2x pixel (29, 29).
                return rep.colorAt(x: 29, y: 29)?.alphaComponent ?? 0
            }
            #expect(try corner(attention: false) == 0)
            #expect(try corner(attention: true) > 0.9)
            #expect(MacStatusGlyph.image(for: .idle, attention: true).isTemplate)
        }

        // MARK: What the update line says about a running tunnel

        @Test func `the update line names the running tunnel only while one is active`() {
            let idle = MacServiceNotice(state: .enabled, hostGuarded: false, updateAvailable: true)
            let active = MacServiceNotice(state: .enabled, hostGuarded: false, updateAvailable: true, tunnelActive: true)
            #expect(idle?.line == MacStrings.serviceNeedsUpdate)
            #expect(active?.line.hasPrefix(MacStrings.serviceNeedsUpdate) == true)
            #expect(active?.line.contains("disconnects while the service is replaced") == true)
        }
    }
#endif
