// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Testing
@testable import WGEX
import WGEXAppComposition
import WGEXCore
import WGEXNEClient
import WGEXUI

/// The order in which launch work finishes must not decide what a person is offered or whether a change is kept. No view
/// is drawn in these tests, which is the order a busy machine produces: nothing renders between two awaits.
@MainActor
private struct IOSLaunchOrderTests {
    #if DEBUG || WGEX_LAB_BUILD
        @Test
        func `a first tunnel added during the launch is offered the kill switch although no screen drew the empty list`() async {
            let model = AppModel(arguments: ["-WGEXFakeBackend", "-WGEXFakeScenario", "unprotected"], simulator: true)
            defer { try? FileManager.default.removeItem(at: model.container) }
            await model.loadStoredState()

            #expect(model.profiles.count == 1)
            #expect(model.onboardingComplete)
            #expect(model.listWasEmptyWhenRead, "the list was empty when the stored state was read")
            #expect(IOSFirstTunnelOffer.isDue(
                offer: model.firstTunnelOffer, sawEmptyList: model.listWasEmptyWhenRead, profileIDs: model.profiles.map(\.id),
                migration: model.migration, onboardingComplete: model.onboardingComplete,
                restorationPending: model.restorationPending, addSheetOpen: false, editorOpen: false,
            ))
        }
    #endif

    @Test
    func `a save asked for before the stored state was read is made once it has been read`() async throws {
        let model = AppModel(arguments: ["-WGEXFakeBackend"], simulator: true)
        defer { try? FileManager.default.removeItem(at: model.container) }
        let file = model.container.appendingPathComponent("ios-shell.json")

        model.onboardingComplete = true
        await model.savePreferences()
        #expect(!FileManager.default.fileExists(atPath: file.path), "nothing is written before the read")

        await model.loadStoredState()
        let saved = try JSONDecoder().decode(ShellPreferences.self, from: Data(contentsOf: file))
        #expect(saved.onboardingComplete, "the refused save was not lost")
    }

    @Test
    func `a person who already has tunnels is never recorded as starting from an empty list`() async {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("WGEX-order-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let keychain = FakeKeychain()
        let first = AppModel(composition: IOSAppComposition(container: root, keychain: keychain, backend: nil, simulator: true))
        await first.loadStoredState()
        #expect(first.listWasEmptyWhenRead)
        first.prepareFixture()
        await first.confirmImport()
        first.onboardingComplete = true
        await first.savePreferences()

        let second = AppModel(composition: IOSAppComposition(container: root, keychain: keychain, backend: nil, simulator: true))
        await second.loadStoredState()
        #expect(second.profiles.count == 1)
        #expect(!second.listWasEmptyWhenRead)
    }
}
