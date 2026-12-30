// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import WGEXCore
import WGEXNEProvider

/// Answers each resolve from a per-call script: pass, fail, park until released (ignoring cancellation), or find an
/// address for the named peers only.
internal actor ScriptedResolver: ProviderEndpointResolving {
    internal enum Step { case pass, fail, park, only([PublicKey]), answer([PublicKey: Endpoint]) }

    internal private(set) var calls = 0
    private var script: [Int: Step] = [:]
    private var parked: [Int: CheckedContinuation<[PublicKey: Endpoint], any Error>] = [:]

    internal func script(call: Int, _ step: Step) {
        script[call] = step
    }

    internal func isParked(_ call: Int) -> Bool {
        parked[call] != nil
    }

    internal func release(call: Int, failing: Bool = false, finding endpoints: [PublicKey: Endpoint] = [:]) {
        guard let continuation = parked.removeValue(forKey: call) else { return }
        if failing {
            continuation.resume(throwing: TunnelError.backendUnavailable)
        } else {
            continuation.resume(returning: endpoints)
        }
    }

    internal func resolve(_: TunnelProfile, interfaceIndex _: UInt32?) async throws -> [PublicKey: Endpoint] {
        calls += 1
        let call = calls
        switch script[call] ?? .pass {
        case .pass, .only, .answer: return [:]
        case .fail: throw TunnelError.backendUnavailable
        case .park: return try await withCheckedThrowingContinuation { parked[call] = $0 }
        }
    }

    internal func resolveAvailable(_ profile: TunnelProfile, interfaceIndex: UInt32?) async throws -> EndpointResolution {
        let found: [PublicKey: Endpoint]
        switch script[calls + 1] {
        case let .only(keys)?:
            found = Dictionary(
                uniqueKeysWithValues: profile.peers.filter { keys.contains($0.publicKey) }
                    .compactMap { peer in peer.endpoint.map { (peer.publicKey, $0) } },
            )
        case let .answer(endpoints)?:
            found = endpoints
        default:
            return try await EndpointResolution(endpoints: resolve(profile, interfaceIndex: interfaceIndex))
        }
        calls += 1
        return EndpointResolution(endpoints: found, unresolved: Set(profile.peers.map(\.publicKey)).subtracting(found.keys))
    }
}
