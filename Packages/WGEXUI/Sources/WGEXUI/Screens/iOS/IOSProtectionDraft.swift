// SPDX-License-Identifier: MIT
import Foundation
import WGEXCore

/// The Protection page's edit of one tunnel's policy. It belongs to the profile it was opened for, keeps the split-domain
/// text as typed, and writes nothing until the person saves.
public struct IOSProtectionDraft: Equatable, Sendable {
    public let profileID: UUID
    public let profileName: String
    private let saved: ProtectionPolicy
    /// The tunnel the policy would be saved on, to judge the draft as the save will.
    private let base: TunnelProfile
    /// The errors the saved policy already has; the tunnel is checked for them once.
    private let savedErrors: Set<ConfigDiagnostic.Code>
    public private(set) var policy: ProtectionPolicy
    /// The domains field as typed: a trailing comma or space survives until the person finishes.
    public var splitText: String {
        didSet { applySplitText() }
    }

    public init(profile: TunnelProfile) {
        profileID = profile.id; profileName = profile.name; base = profile
        saved = profile.protection; policy = profile.protection
        savedErrors = Self.errors(of: profile)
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

    /// False while the policy would be refused at save, as an install refuses it (Split DNS with no domains, an invalid
    /// domain): the Save control is disabled for it. Only errors the saved policy does not already have count.
    public var isValid: Bool {
        var profile = base
        profile.protection = policy
        return Self.errors(of: profile).isSubset(of: savedErrors)
    }

    private static func errors(of profile: TunnelProfile) -> Set<ConfigDiagnostic.Code> {
        Set(profile.validate().filter { $0.severity == .error }.map(\.code))
    }

    /// What the Split DNS domains still need before the policy can be saved: at least one, or a valid name for the entry it
    /// quotes. Nil while nothing is wrong with them.
    public var splitProblem: String? {
        guard case let .split(domains) = policy.dnsPolicy, !isValid else { return nil }
        guard !domains.isEmpty else { return PlatformStrings.splitDomainsNeeded }
        let wrong = domains.first { !TunnelProfile.splitDomainErrors($0).isSubset(of: savedErrors) }
        return wrong.map(PlatformStrings.splitDomainInvalid)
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
