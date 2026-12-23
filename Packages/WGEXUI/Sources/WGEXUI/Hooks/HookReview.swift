// SPDX-License-Identifier: MIT
import SwiftUI
import WGEXCore

/// What the user decides about the hook lines of one tunnel.
public enum HookChoice: Equatable, Sendable {
    /// Hooks stay off (the default).
    case off
    /// Mac only: run this text as root, after administrator authentication.
    case runAnyway
}

/// The daemon's answer about a tunnel's hook consent.
public enum HookConsentReading: Equatable, Sendable {
    /// The daemon answered: the approved hash, or nil when hooks are not approved.
    case known(String?)
    /// The read failed; the state is not known.
    case unknown
}

/// English words of the hook review.
public enum HookStrings {
    public static let title = "Hook commands"
    public static let whyOff = "This configuration has hook lines: shell commands that wg-quick runs when the tunnel starts or stops. "
        + "They are off by default, because a hook runs as root and a configuration file you did not write could use it to take over this Mac."
    public static let whyOffIgnored = "This configuration has hook lines: shell commands that wg-quick runs when the tunnel starts or stops. "
        + "WGEX on this device cannot run them, so they are ignored."
    public static let convertButton = "Convert"
    public static let convertHelp = "Replaces the lines that only set DNS or routes with WGEX's own settings. Other lines stay off."
    public static let convertNothing = "None of these lines can be replaced by a WGEX setting."
    public static let runAnywayButton = "Run anyway"
    public static let runAnywayHelp = "Asks for your administrator password when you save. WGEX then runs this text as root with /bin/sh, "
        + "when the tunnel connects and disconnects. It approves the text only, not the programs and files the text names: "
        + "WGEX refuses to run a hook when a full path written in the text, or a folder above it, is not owned by root or can be written to by others, even if the file does not exist yet. "
        + "It does not check paths built with ~, variables or wildcards: approve such a hook only if you know what it runs. "
        + "Any change to the text turns hooks off and asks again."
    public static let consentUnknown = "WGEX could not read whether hooks are approved for this tunnel. Their state is unknown, not off."
    public static func userWritable(_ path: String) -> String {
        "Names \(path), a place that users, and programs running as a user, can write to. Whatever is there when the hook runs would run as root."
    }

    public static let runRequested = "Hooks will run as written once the tunnel is saved, after you authenticate."
    public static let cancelRunRequest = "Keep hooks off"
    public static let running = "Hooks run as written. You approved this exact text on this Mac."
    public static let turnOff = "Turn hooks off"
    public static let turnOffRequested = "Hooks will be turned off when you save. Until then they stay approved."
    public static let changedSinceApproval = "The hook text changed since you approved it, so hooks are off. Choose Run anyway to approve the new text."
    public static let converted = "The lines that only set DNS or routes were converted. The tunnel keeps those settings."
    public static func linuxOnly(_ tool: String) -> String {
        "Calls \(tool), a Linux-only tool. It will probably fail on macOS."
    }

    public static func phase(_ hook: HookLine) -> String {
        hook.phase.directive
    }
}

/// The review of a tunnel's hook lines, shared by the import review and the editor. It shows the exact text of every
/// retained line; the choices act through the owner's closures, and nothing here runs anything.
public struct HookReviewSection: View {
    private let hooks: [HookLine]
    private let canRun: Bool
    private let choice: HookChoice
    private let didConvert: Bool
    private let consentedHash: String?
    private let consentUnknown: Bool
    private let turnOffPending: Bool
    private let onConvert: () -> Void
    private let onChoose: (HookChoice) -> Void
    private let onTurnOff: () -> Void

    /// - Parameters:
    ///   - canRun: Mac only. Elsewhere "Run anyway" is not offered and the lines are described as ignored.
    ///   - consentedHash: the hash the daemon holds consent for, when this tunnel is already approved.
    ///   - turnOffPending: Turn hooks off was chosen, and the save that carries it out is still to come.
    public init(
        hooks: [HookLine], canRun: Bool, choice: HookChoice, didConvert: Bool = false, consentedHash: String? = nil,
        consentUnknown: Bool = false, turnOffPending: Bool = false,
        onConvert: @escaping () -> Void, onChoose: @escaping (HookChoice) -> Void, onTurnOff: @escaping () -> Void = {},
    ) {
        self.hooks = hooks; self.canRun = canRun; self.choice = choice; self.didConvert = didConvert; self.consentedHash = consentedHash
        self.consentUnknown = consentUnknown; self.turnOffPending = turnOffPending
        self.onConvert = onConvert; self.onChoose = onChoose; self.onTurnOff = onTurnOff
    }

    private var retained: [HookLine] {
        hooks.filter(\.retained)
    }

    private var isApproved: Bool {
        guard let consentedHash else { return false }
        return consentedHash == HookLine.consentHash(of: hooks)
    }

    private var hasConvertible: Bool {
        retained.contains { $0.classification.category == .convertible }
    }

    public var body: some View {
        if !retained.isEmpty || didConvert {
            VStack(alignment: .leading, spacing: 8) {
                Text(HookStrings.title).font(.headline)
                Text(canRun ? HookStrings.whyOff : HookStrings.whyOffIgnored).fixedSize(horizontal: false, vertical: true)
                ForEach(Array(retained.enumerated()), id: \.offset) { _, hook in line(hook) }
                if didConvert {
                    Text(HookStrings.converted).foregroundStyle(.secondary)
                }
                choices
            }
        }
    }

    private func line(_ hook: HookLine) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: "\(HookStrings.phase(hook)) = \(hook.text)").font(.body.monospaced()).hookTextSelection()
            if hook.classification.category == .linuxOnly, let tool = hook.classification.tool {
                Text(HookStrings.linuxOnly(tool)).font(.footnote).foregroundStyle(.orange)
            }
            ForEach(hook.userWritablePaths, id: \.self) { path in
                Text(HookStrings.userWritable(path)).font(.footnote).foregroundStyle(.orange)
            }
        }
    }

    @ViewBuilder private var choices: some View {
        if hasConvertible {
            Button(HookStrings.convertButton, action: onConvert)
            Text(HookStrings.convertHelp).font(.footnote).foregroundStyle(.secondary)
        } else if !retained.isEmpty {
            Text(HookStrings.convertNothing).font(.footnote).foregroundStyle(.secondary)
        }
        if canRun, !retained.isEmpty {
            if consentUnknown {
                Text(HookStrings.consentUnknown).foregroundStyle(.orange)
            } else if isApproved {
                Text(HookStrings.running)
                Button(HookStrings.turnOff, action: onTurnOff)
            } else if choice == .runAnyway {
                Text(HookStrings.runRequested)
                Button(HookStrings.cancelRunRequest) { onChoose(.off) }
            } else {
                if turnOffPending {
                    Text(HookStrings.turnOffRequested)
                } else if consentedHash != nil {
                    Text(HookStrings.changedSinceApproval).foregroundStyle(.secondary)
                }
                Button(HookStrings.runAnywayButton) { onChoose(.runAnyway) }
                Text(HookStrings.runAnywayHelp).font(.footnote).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

private extension View {
    /// Hook lines are selectable where the platform supports text selection; tvOS has none.
    func hookTextSelection() -> some View {
        #if os(tvOS)
            self
        #else
            textSelection(.enabled)
        #endif
    }
}
