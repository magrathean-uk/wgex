// SPDX-License-Identifier: MIT

#if os(tvOS)
    import SwiftUI
    import WGEXCore

    public struct TVProfilesScreen: View {
        public var profiles: [TunnelProfile]
        public var selectedID: UUID?
        public var status: TunnelStatus
        public var capability: TVCapability
        public var sampledAt: Date?
        public var busy: Bool
        public var onAction: (TunnelProfile, ProtectionAction) -> Void
        public var onEdit: (TunnelProfile) -> Void
        public var onDelete: (TunnelProfile) -> Void
        public var onPair: () -> Void
        public var onPaste: () -> Void
        @State private var deleting: TunnelProfile?
        @FocusState private var focusedProfile: UUID?
        @Namespace private var focus

        public init(
            profiles: [TunnelProfile],
            selectedID: UUID?,
            status: TunnelStatus,
            capability: TVCapability,
            sampledAt: Date? = nil,
            busy: Bool = false,
            onAction: @escaping (TunnelProfile, ProtectionAction) -> Void,
            onEdit: @escaping (TunnelProfile) -> Void,
            onDelete: @escaping (TunnelProfile) -> Void,
            onPair: @escaping () -> Void,
            onPaste: @escaping () -> Void,
        ) {
            self.profiles = profiles; self.selectedID = selectedID; self.status = status
            self.capability = capability; self.sampledAt = sampledAt; self.busy = busy
            self.onAction = onAction; self.onEdit = onEdit; self.onDelete = onDelete
            self.onPair = onPair; self.onPaste = onPaste
        }

        public var body: some View {
            TimelineView(.periodic(from: .now, by: 1)) { timeline in
                let presentation = TVConnectionState.presentation(
                    status, capability: capability, sampledAt: sampledAt, now: timeline.date,
                )
                ScrollView {
                    VStack(alignment: .leading, spacing: 40) {
                        Text("Profiles").font(.largeTitle.bold())
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 400))], spacing: 40) {
                            ForEach(profiles) { profile in card(profile, selected: presentation) }
                            VStack(spacing: 24) {
                                Button(action: onPair) { Label("Add from iPhone or Mac", systemImage: "qrcode").padding(40) }
                                    .buttonStyle(.card)
                                Button("Paste a configuration", action: onPaste)
                            }.disabled(isLocked).focusSection()
                        }
                        Text("Use a separate configuration for each device.").foregroundStyle(.secondary)
                    }.padding(60)
                }
            }
            .focusScope(focus)
            .defaultFocus($focusedProfile, selectedID)
            .confirmationDialog(
                "Delete this profile?",
                isPresented: Binding(get: { deleting != nil }, set: {
                    if !$0 {
                        deleting = nil
                    }
                }),
                titleVisibility: .visible,
            ) {
                Button("Delete profile", role: .destructive) {
                    if let deleting {
                        onDelete(deleting)
                    }; deleting = nil
                }
                Button("Cancel", role: .cancel) { deleting = nil }
            } message: { Text("The profile and its saved keys will be removed from this Apple TV.") }
        }

        /// Nothing can be added, changed or deleted while a request runs, or in a build without a tunnel.
        private var isLocked: Bool {
            busy || !capability.canUseTunnels
        }

        /// The card names what pressing it does. For the selected profile that is the action of the Connection tab.
        private func card(_ profile: TunnelProfile, selected: ProtectionPresentation) -> some View {
            let isSelected = profile.id == selectedID
            let action: ProtectionAction = isSelected ? selected.action : .connect
            return VStack(spacing: 24) {
                Button {
                    if !busy {
                        onAction(profile, action)
                    }
                } label: {
                    VStack(spacing: 12) {
                        ProfileCard(summary: ProfileSummary(
                            id: profile.id,
                            name: profile.name,
                            endpoint: profile.peers.first?.endpoint,
                            peerCount: profile.peers.count,
                            verdict: isSelected ? selected.verdict : nil,
                        ))
                        if isSelected {
                            Text(selected.primary).font(.headline)
                        }
                        Text(action.title).font(.footnote)
                    }
                    .padding(20)
                }
                .buttonStyle(.card)
                .disabled(!capability.canUseTunnels)
                .focused($focusedProfile, equals: profile.id)
                .prefersDefaultFocus(isSelected, in: focus)
                .accessibilityHint(busy ? PlatformStrings.tvWorking : "")
                HStack {
                    Button("Edit") { onEdit(profile) }.accessibilityLabel("Edit \(profile.name)")
                    Button("Delete", role: .destructive) { deleting = profile }
                        .accessibilityLabel("Delete \(profile.name)")
                }.disabled(isLocked)
            }.focusSection()
        }
    }
#endif
