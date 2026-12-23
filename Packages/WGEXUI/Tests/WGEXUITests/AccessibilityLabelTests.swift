// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXUI

/// Every component's VoiceOver label is non-empty in every state.
private struct AccessibilityLabelTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test(arguments: PresentationCases.all)
    func `orb and chip labels name the state`(_ testCase: PresentationCase) {
        let presentation = testCase.presentation
        let transport = OrbChip(slot: .transport, glyph: "arrow.left.arrow.right", title: "Relay", colour: .transport)
        let orb = ConnectionOrb.accessibilityLabel(for: presentation, transport: transport)
        #expect(orb.hasPrefix("Tunnel status: \(presentation.primary)."))
        #expect(orb.hasSuffix("Transport: Relay."))
        #expect(!ConnectionOrb.accessibilityLabel(for: presentation).isEmpty)
        #expect(StateChip.accessibilityLabel(title: presentation.verdict.chipTitle) == "Protection: \(presentation.verdict.chipTitle)")
        if let chip = presentation.healthChip {
            #expect(orb.contains(chip.accessibilityLabel))
        }
    }

    @Test
    func `stat tiles`() {
        let values: [StatValue] = [
            .rate(1500),
            .bytes(42),
            .age(since: now.addingTimeInterval(-18), now: now),
            .text("utun7"),
            .unavailable,
        ]
        for value in values {
            for stale in [false, true] {
                let label = StatTile.accessibilityLabel(title: "Download", value: value, isStale: stale)
                #expect(label.hasPrefix("Download, ") && label.count > "Download, ".count)
                #expect(label.hasSuffix(", stale") == stale)
            }
        }
    }

    @Test
    func `events timeline rows`() throws {
        let kinds: [TunnelEvent.Kind] = [
            .phaseChanged, .handshakeCompleted, .txWithoutRx, .endpointChanged, .transportChanged(nil), .transportChanged(TransportID()),
            .pathChanged, .failed(.anotherTunnelActive), .failed(.profileNotFound(UUID())), .failed(.invalidConfiguration(.invalidProfile)),
            .failed(.secretsUnavailable), .failed(.backendUnavailable), .failed(.permissionDenied), .failed(.timedOut),
            .failed(.engine(code: -5)), .failed(.cancelled),
        ] + [ProtectionState.protected, .blocked, .captiveWindow(expires: now), .unprotected, .unsupported, .unknown]
            .map { .protectionChanged($0) }
        let utc = try #require(TimeZone(identifier: "UTC"))
        let locale = Locale(identifier: "en_GB")
        for kind in kinds {
            let event = TunnelEvent(date: now, kind: kind, generation: nil)
            let label = EventsTimeline.accessibilityLabel(for: event, timeZone: utc, locale: locale)
            let time = EventsTimeline.timeText(now, timeZone: utc, locale: locale)
            #expect(time.contains("8:00"), "\(time)")
            #expect(label == "\(time), \(EventDescription.describe(kind).text)")
            #expect(!EventDescription.describe(kind).text.isEmpty)
        }
    }

    @Test
    func `secure install, warning sheet and onboarding`() {
        for state in SecureInstallState.all {
            #expect(!state.title.isEmpty)
            #expect(!state.detail.isEmpty)
            let noAction: [SecureInstallState] = [.checking, .verified, .needsAttention(.notInApplications)]
            #expect((state.actionTitle == nil) == noAction.contains(state))
        }
        #expect(WarningSheet.accessibilityLabel(for: .forceAllTraffic) == "Warning: Force all traffic")
        #expect(OnboardingCopy.stepLabel(index: 2, count: 7) == "Step 2 of 7")
    }

    @Test
    func `fields`() {
        for phase in SecretRevealState.Phase.allCases {
            let label = SecretField.accessibilityLabel(title: "Private key", phase: phase)
            #expect(label.hasPrefix("Private key, "))
        }
        for validation in [FieldValidation.empty, .valid, .invalid("Invalid address")] {
            #expect(CIDRField.accessibilityLabel(title: "Address", validation: validation).hasPrefix("Address, "))
        }
        for model in [AllowedIPsModel(), AllowedIPsModel(["0.0.0.0/0", "::/0"]), AllowedIPsModel(["bad"])] {
            #expect(AllowedIPsEditor.accessibilityLabel(for: model).hasPrefix("Allowed IPs, "))
        }
    }

    @Test(arguments: [nil] + ProtectionVerdict.allCases.map(Optional.some))
    func `profile cards`(_ verdict: ProtectionVerdict?) throws {
        let endpoints: [(Endpoint?, Int)] = try [
            (#require(try? Endpoint(validatingHost: "vpn.example.com", port: 51820)), 1),
            (#require(try? Endpoint(validatingHost: "2001:db8::1", port: 1)), 3),
            (nil, 1),
            (nil, 2),
        ]
        for (endpoint, peers) in endpoints {
            let summary = ProfileSummary(id: UUID(), name: "Home", endpoint: endpoint, peerCount: peers, verdict: verdict)
            #expect(summary.accessibilityLabel.hasPrefix("Home, \(summary.stateTitle), "))
            #expect(!summary.endpointSummary.isEmpty)
            if verdict == .stale || verdict == .unknown || verdict == nil {
                #expect(!summary.stateColour.isProtectionColour)
            }
        }
    }
}
