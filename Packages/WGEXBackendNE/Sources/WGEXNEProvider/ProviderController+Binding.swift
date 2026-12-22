// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

import WGEXEngineInterface

internal extension ProviderController {
    /// Rebinds the engine's sockets and records the interface they are bound to, so the first-update guard in
    /// `recordBaseline` compares with what the engine really uses after every rebind, not only after the first one.
    func bindSockets(_ engine: any EngineControlling, to interfaceIndex: UInt32?) async throws {
        try await engine.bumpSockets(v4: interfaceIndex, v6: interfaceIndex)
        boundInterface = interfaceIndex
    }
}
