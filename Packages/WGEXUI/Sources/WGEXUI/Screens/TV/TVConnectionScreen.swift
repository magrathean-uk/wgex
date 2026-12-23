// SPDX-License-Identifier: MIT

#if os(tvOS)
    import SwiftUI
    import WGEXCore

    public struct TVConnectionScreen: View {
        public var name: String
        public var status: TunnelStatus
        public var settings: TVSettings
        public var capability: TVCapability
        public var sampledAt: Date?
        public var busy: Bool
        public var action: (ProtectionAction) -> Void
        @Namespace private var focus
        @FocusState private var connectFocused: Bool

        public init(
            name: String,
            status: TunnelStatus,
            settings: TVSettings,
            capability: TVCapability,
            sampledAt: Date? = nil,
            busy: Bool = false,
            action: @escaping (ProtectionAction) -> Void,
        ) {
            self.name = name; self.status = status; self.settings = settings; self.capability = capability
            self.sampledAt = sampledAt; self.busy = busy; self.action = action
        }

        public var body: some View {
            TimelineView(.periodic(from: .now, by: 1)) { timeline in
                let presentation = TVConnectionState.presentation(
                    status, capability: capability, sampledAt: sampledAt, now: timeline.date,
                )
                ScrollView {
                    VStack(alignment: .leading, spacing: 32) {
                        HStack(spacing: 80) {
                            TVStatusMark(presentation: presentation)
                            VStack(alignment: .leading, spacing: 24) {
                                Text(name).font(.title2)
                                Text(presentation.primary).font(.largeTitle.bold()).accessibilityIdentifier("tv.verdict")
                                Text(presentation.secondary).foregroundStyle(.secondary)
                                operation(presentation.action)
                            }
                        }.focusSection()
                        if capability.canUseTunnels, let handshake = status.health.lastHandshake {
                            StatTile(
                                title: "Last handshake", value: .age(since: handshake, now: timeline.date), isStale: presentation.isStale,
                            )
                        }
                        Text(PlatformStrings.appleTVCannotEnforceAKillSwitch).font(.footnote)
                        if capability.canUseTunnels {
                            LabeledContent("Allow LAN", value: settings.allowLAN ? "On" : "Off")
                            if settings.eventsOnScreen {
                                EventsTimeline(events: TVConnectionState.events(status.recentEvents)).focusSection()
                            }
                        }
                    }.padding(60)
                }
            }
            .focusScope(focus)
            .defaultFocus($connectFocused, true)
            .navigationTitle("Connection")
        }

        /// The one control of this screen. While a request runs it keeps the focus and ignores presses.
        private func operation(_ next: ProtectionAction) -> some View {
            HStack(spacing: 24) {
                Button(next.title) {
                    if !busy {
                        action(next)
                    }
                }
                .buttonStyle(.glassProminent).disabled(!capability.canUseTunnels)
                .focused($connectFocused)
                .prefersDefaultFocus(true, in: focus)
                .accessibilityHint(busy ? PlatformStrings.tvWorking : "")
                .accessibilityIdentifier("tv.connect")
                if busy {
                    ProgressView().accessibilityLabel(PlatformStrings.tvWorking)
                }
            }
        }
    }

    /// A picture of the state, not a control. Its ring moves only while a connection is being made.
    private struct TVStatusMark: View {
        let presentation: ProtectionPresentation
        private static let size = ConnectionOrb.Size.television

        var body: some View {
            ZStack {
                OrbRing(style: presentation.ring, colour: presentation.colour, size: Self.size)
                Image(systemName: presentation.glyph)
                    .font(.system(size: Self.size.glyphSize, weight: .semibold))
                    .foregroundStyle(presentation.colour.color)
            }
            .frame(width: Self.size.diameter, height: Self.size.diameter)
            .accessibilityHidden(true)
        }
    }
#endif
