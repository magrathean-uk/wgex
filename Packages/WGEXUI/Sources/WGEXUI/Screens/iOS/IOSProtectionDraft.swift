// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// The Protection page's edit of one tunnel's policy. It belongs to the profile it was opened for, keeps the split-domain
/// text as typed, and writes nothing until the person saves.
public struct IOSProtectionDraft: Equatable, Sendable {
    public let profileID: UUID
    public let profileName: String
    private let saved: ProtectionPolicy
    public private(set) var policy: ProtectionPolicy
    /// The domains field as typed: a trailing comma or space survives until the person finishes.
    public var splitText: String {
        didSet { applySplitText() }
    }

    public init(profile: TunnelProfile) {
        profileID = profile.id; profileName = profile.name
        saved = profile.protection; policy = profile.protection
        if case let .split(domains) = profile.protection.dnsPolicy {
            splitText = domains.joined(separator: ", ")
        } else {
            splitText = ""
        }
    }

    /// The policy as it will be saved: the typed text parsed into domains.
    public var committed: ProtectionPolicy {
        policy
    }

    public var isDirty: Bool {
        policy != saved
    }

    public var includeAllNetworks: Bool {
        get { policy.ios.includeAllNetworks }
        set { policy.ios.includeAllNetworks = newValue }
    }

    public var excludeLocalNetworks: Bool {
        get { policy.ios.excludeLocalNetworks }
        set { policy.ios.excludeLocalNetworks = newValue }
    }

    public var dnsPolicy: DNSPolicy {
        get { policy.dnsPolicy }
        set {
            policy.dnsPolicy = newValue
            if case let .split(domains) = newValue, parsed(splitText) != domains {
                splitText = domains.joined(separator: ", ")
            }
        }
    }

    public mutating func revert() {
        policy = saved
        if case let .split(domains) = saved.dnsPolicy {
            splitText = domains.joined(separator: ", ")
        } else {
            splitText = ""
        }
    }

    private mutating func applySplitText() {
        guard case .split = policy.dnsPolicy else { return }
        let domains = parsed(splitText)
        if policy.dnsPolicy != .split(domains) {
            policy.dnsPolicy = .split(domains)
        }
    }

    private func parsed(_ text: String) -> [String] {
        text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
}
