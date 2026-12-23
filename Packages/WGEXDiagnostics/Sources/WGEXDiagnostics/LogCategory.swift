// SPDX-License-Identifier: MIT
import WGEXCore

/// Unified logging categories under the running build's subsystem.
public enum LogCategory: String, Sendable, CaseIterable {
    case app, daemon, provider, engine, routes, dns, pf, xpc, store, pairing, transport, policy
    /// What a person's own hook commands printed; shown on the Mac's Log page and never part of a diagnostics export.
    case hook
    /// Retained for source compatibility with the foundation placeholder.
    case service, profiles

    public static var subsystem: String {
        BuildIdentifiers.current.logSubsystem
    }
}
