// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXDaemonProtocol

/// The packet filter reference WGEX holds while its rules are loaded.
public extension PolicyEnforcer {
    func acquireToken(existing: String?) async throws -> String {
        try await slot.acquire(); defer { slot.release() }
        let replacing = needsReferenceCheck || token == nil
        if replacing {
            try await loadBlockingReplacement()
        }
        if !replacing, try await !runner.isEnabled() {
            try await loadBlockingReplacement()
        }
        // The reference and the blocking load never wait for the earlier-rule check: it only decides what is claimed.
        // A missing anchor is noted, never thrown here: a stop acquires the reference too. A claim refuses it in its own apply.
        stockCheckedForApply = try await readMainRules() != nil
        try await verifyRestoredToken()
        token = try await lifecycle.acquire()
        guard let token else { throw DaemonFailure.pfToken }
        return token
    }

    func releaseToken(_ owned: String) async throws {
        try await slot.acquire(); defer { slot.release() }
        // Empty-anchor apply already releases the reference; never release it twice.
        guard let token else { return }
        guard token == owned, loadedPolicy == .disconnected, verificationStatus == .unprotected else {
            throw DaemonFailure.pfToken
        }
        try await releaseOwnedToken()
    }

    /// Re-acquires a disappeared reference; the diagnostic callback is emitted once per daemon lifetime.
    func repairLiveness() async throws -> String {
        try await slot.acquire(); defer { slot.release() }
        token = try await lifecycle.reconcile(force: true)
        if token == nil {
            try await loadBlockingReplacement()
            token = try await lifecycle.acquire()
        }
        if try await !runner.isEnabled() {
            try await runner.command(["-e"])
        }
        guard let token, try await runner.isEnabled() else { throw DaemonFailure.pfVerification }
        return token
    }

    internal func verifyRestoredToken() async throws {
        guard needsReferenceCheck else { return }
        token = try await lifecycle.reconcile()
        needsReferenceCheck = false
    }
}
