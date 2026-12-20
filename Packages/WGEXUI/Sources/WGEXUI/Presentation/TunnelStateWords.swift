// SPDX-License-Identifier: MIT

// No platform guard: the Mac and the iPhone and iPad pages share these words and live values.
import Foundation
import WGEXCore

/// One status word for the menu, the sidebar and the tunnel page (SPEC 3), so the three never disagree.
public nonisolated enum MacTunnelState: Equatable, Sendable {
    case inactive, active, activating, reconnecting, blocked
    /// The sign-in window is open until `expires`.
    case signInWindow(expires: Date)
    case notProtected, unknown
    /// A state the Mac does not expect (unsupported); keeps the presentation's own text.
    case other(String)

    /// The app-wide state from the shared presentation (SPEC 3's mapping), the same on the Mac, iPhone and iPad.
    public init(presentation: ProtectionPresentation, status: TunnelStatus) {
        let verdict = presentation.verdict
        // A stopping tunnel is not a settled one: it keeps its own word, whatever it last reported (#30). Blocked keeps its
        // own stopping line, and unknown or stale never claim a settled state.
        if case .stopping = status.phase, verdict == .protected || verdict == .unprotected || verdict == .unsupported {
            self = .other(PhaseStrings.deactivating)
            return
        }
        switch verdict {
        case .protected: self = .active; return
        case .inactive: self = .inactive; return
        case .connecting: self = .activating; return
        case .reasserting: self = .reconnecting; return
        case .blocked: self = .blocked; return
        case .unknown, .stale: self = .unknown; return
        case .captiveWindow, .unprotected, .unsupported: break
        }
        if case let .captiveWindow(expires) = status.protection {
            self = .signInWindow(expires: expires)
        } else if verdict == .unprotected {
            self = status.phase == .idle ? .inactive : .notProtected
        } else {
            self = .other(presentation.primary)
        }
    }

    /// The word the menu's Status line and the tunnel page use.
    public func word(now: Date) -> String {
        switch self {
        case .inactive: MacStrings.inactive
        case .active: MacStrings.active
        case .activating: MacStrings.menuActivating
        case .reconnecting: MacStrings.menuReconnecting
        case .blocked: MacStrings.menuTrafficBlocked
        case let .signInWindow(expires): MacStrings.menuUnprotected(expires.timeIntervalSince(now))
        case .notProtected: MacStrings.menuNotProtected
        case .unknown: MacStrings.menuUnknown
        case let .other(text): text
        }
    }

    /// The short grey word after a tunnel's name in the sidebar; nil when inactive (SPEC 5.1).
    public var sidebarWord: String? {
        switch self {
        case .inactive: nil
        case .active: MacStrings.active
        case .activating: MacStrings.menuActivating
        case .reconnecting: MacStrings.menuReconnecting
        case .blocked: MacStrings.sidebarBlocked
        case .signInWindow, .notProtected: MacStrings.unprotected
        case .unknown: MacStrings.menuUnknown
        case let .other(text): text
        }
    }

    /// The second line under the word: the current traffic treatment or material health change from the presentation, with
    /// the running time as supporting information only, and never a placeholder for a missing start (#30). Nil for Inactive.
    public func detailLine(presentation: ProtectionPresentation, runningFor: String?) -> String? {
        switch self {
        case .inactive:
            return nil
        case .active:
            guard let runningFor else { return presentation.secondary.isEmpty ? nil : presentation.secondary }
            return ProtectionPresentation.joinSentences([presentation.secondary, PhaseStrings.runningFor(runningFor)])
        case .activating, .reconnecting, .blocked, .signInWindow, .notProtected, .unknown, .other:
            return presentation.secondary.isEmpty ? nil : presentation.secondary
        }
    }

    /// The tunnel is up: live rows (traffic, server address, interface) belong on its page.
    public var isUp: Bool {
        switch self {
        case .active, .reconnecting, .signInWindow: true
        default: false
        }
    }
}

/// Live values read from one statistics sample, shared by the menu and the tunnel page.
package nonisolated enum MacLiveTunnelValues {
    /// The address a peer is talking to, as IP:port; nil when the sample has none or only a name.
    package static func endpointInUse(_ peer: PeerConfiguration, sample: TunnelStatistics?) -> String? {
        guard let endpoint = sample?.peers.first(where: { $0.publicKey == peer.publicKey })?.endpoint else { return nil }
        return format(endpoint)
    }

    private static func format(_ endpoint: Endpoint) -> String? {
        (try? IPAddressRange(endpoint.host)) != nil ? EndpointText.format(endpoint) : nil
    }

    /// Every peer with an endpoint, measured or saved, by its address in use, "Unavailable" where unmeasured.
    package static func liveEndpoint(_ profile: TunnelProfile, sample: TunnelStatistics?) -> String {
        // One pass over the sample, not one search per saved peer. The first entry for a key wins, as before.
        var measured: [PublicKey: Endpoint?] = [:]
        for peer in sample?.peers ?? [] where measured[peer.publicKey] == nil {
            measured[peer.publicKey] = .some(peer.endpoint)
        }
        let peers = profile.peers.filter { peer in
            peer.endpoint != nil || (measured[peer.publicKey] ?? nil) != nil
        }
        guard !peers.isEmpty else { return MacStrings.unavailable }
        return peers.map { peer in
            (measured[peer.publicKey] ?? nil).flatMap(format) ?? MacStrings.unavailable
        }.joined(separator: ", ")
    }

    /// Where an endpoint text comes from, so a saved value never passes for an observed one (#44).
    package enum EndpointSource: Equatable, Sendable {
        case observed, saved, missing
    }

    /// The endpoint text with its source: the measured address when the sample has one, else the saved endpoint.
    package static func labelledEndpoint(_ profile: TunnelProfile, sample: TunnelStatistics?) -> (text: String, source: EndpointSource) {
        let observed = profile.peers.compactMap { endpointInUse($0, sample: sample) }
        if observed.count == profile.peers.count, !observed.isEmpty {
            return (observed.joined(separator: ", "), .observed)
        }
        let text = pendingEndpoint(profile, sample: sample)
        return (text, text == MacStrings.unavailable ? .missing : .saved)
    }

    /// Before the server answers the saved endpoint shows (SPEC 4.3); a measured address replaces it per peer.
    /// Callers that can say where the text came from use ``labelledEndpoint(_:sample:)``.
    package static func pendingEndpoint(_ profile: TunnelProfile, sample: TunnelStatistics?) -> String {
        let endpoints = profile.peers.compactMap { peer in
            endpointInUse(peer, sample: sample) ?? peer.endpoint.map(EndpointText.format)
        }
        return endpoints.isEmpty ? MacStrings.unavailable : endpoints.joined(separator: ", ")
    }

    /// Bytes received or sent across all peers; nil without peers or on overflow.
    package static func total(_ sample: TunnelStatistics?, received: Bool) -> UInt64? {
        guard let sample, !sample.peers.isEmpty else { return nil }
        var total: UInt64 = 0
        for peer in sample.peers {
            let sum = total.addingReportingOverflow(received ? peer.rxBytes : peer.txBytes)
            guard !sum.overflow else { return nil }
            total = sum.partialValue
        }
        return total
    }

    /// The most recent handshake of any peer.
    package static func handshake(_ sample: TunnelStatistics?) -> Date? {
        sample?.peers.compactMap(\.lastHandshake).max()
    }
}
