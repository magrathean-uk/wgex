// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Testing
@testable import WGEX
import WGEXCore
import WGEXNEClient
import WGEXProfileStore
import WGEXUI

/// Holds the first write it sees until it is released, so a test can act while the write is under way.
private actor WriteGate {
    private var waiting: CheckedContinuation<Void, Never>?
    private(set) var reached = false
    private var open = false

    func pass() async {
        guard !open else { return }
        reached = true
        await withCheckedContinuation { waiting = $0 }
    }

    func release() {
        open = true
        waiting?.resume()
        waiting = nil
    }
}

/// How an end that has to be tried again behaves. The rig is `IOSSignInPauseTests`'.
internal extension IOSSignInPauseTests {
    private func shortRetries(_ model: AppModel) {
        model.applied.signInRetryFirst = .milliseconds(20)
        model.applied.signInRetryEvery = .milliseconds(20)
    }

    @Test
    func `a foreground check during a retry does not cut the retry's restart short`() async throws {
        let rig = try await rig()
        let model = rig.model
        shortRetries(model)
        await model.startSignInPause(rig.home)
        try await settled(model)
        let write = model.applied.access.write
        model.applied.access.write = { _ in throw TunnelError.backendUnavailable }
        rig.clock.advance(IOSSignInPause.length + 1)
        try await TunnelListSupport.until { model.operationMessage == PlatformStrings.signInPauseNotRestored }
        let gate = WriteGate()
        model.applied.access.write = { profile in
            await gate.pass()
            return try await write(profile)
        }
        while await !gate.reached {
            try await Task.sleep(for: .milliseconds(10))
        }
        let check = Task { await model.checkSignInPause() }
        try await Task.sleep(for: .milliseconds(100))
        await gate.release()
        await check.value
        try await TunnelListSupport.until { model.signInPause == nil && !model.isBusy }
        try await settled(model)
        #expect(await forcesAll(rig.system.session(rig.home)), "The tunnel is up again with the kill switch")
        await rig.finish()
    }

    @Test
    func `a tunnel turned off during a pause stays off however the window ends later`() async throws {
        let rig = try await rig(onDemand: true)
        let model = rig.model
        shortRetries(model)
        await model.startSignInPause(rig.home)
        try await settled(model)
        let write = model.applied.access.write
        model.applied.access.write = { _ in throw TunnelError.backendUnavailable }
        await model.setTunnel(rig.home, on: false)
        try await TunnelListSupport.until { model.operationMessage == PlatformStrings.signInPauseNotRestored }
        #expect(try rig.stored().signInPause?.rearms == false, "Kept with the window, for a relaunch too")
        // Back in the foreground after the time ran out: this try asks to arm, and must not.
        rig.clock.advance(IOSSignInPause.length + 1)
        await model.checkSignInPause()
        model.applied.access.write = write
        try await TunnelListSupport.until { model.signInPause == nil && !model.isBusy }
        try await Task.sleep(for: .milliseconds(100))
        #expect(await rig.system.saved(rig.home)?.isOnDemandEnabled == false)
        await rig.finish()
    }

    @Test
    func `a window is kept while the setting under a pause that never began cannot be written back`() async throws {
        let rig = try await rig()
        let model = rig.model
        shortRetries(model)
        let write = model.applied.access.write
        // The paused write finds the tunnel idle; the write that would restore it fails.
        model.applied.access.write = { profile in
            guard profile.protection.effectiveIOS.includeAllNetworks else { return false }
            throw TunnelError.backendUnavailable
        }
        await model.startSignInPause(rig.home)
        #expect(model.signInPause != nil, "The system may still hold the paused configuration")
        #expect(try rig.stored().signInPause != nil)
        model.applied.access.write = write
        try await TunnelListSupport.until { model.signInPause == nil }
        #expect(try rig.stored().signInPause == nil)
        await rig.finish()
    }
}
