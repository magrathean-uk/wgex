// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

#if os(iOS)
    import SwiftUI
    import WGEXCore

    /// One tunnel on the first screen: its name and state open its page, and the switch at the end turns it on or off without
    /// leaving the list. The switch is away while the list is edited.
    internal struct IOSTunnelRow<Model: IOSAppState>: View {
        internal let model: Model
        internal let profile: TunnelProfile
        @Binding internal var switching: IOSTunnelSwitching?
        @Environment(\.dynamicTypeSize) private var typeSize
        @Environment(\.editMode) private var editMode

        internal var body: some View {
            HStack(spacing: IOSDesign.Space.medium) {
                NavigationLink(value: IOSPage.tunnel(profile.id)) { label }
                    .accessibilityIdentifier("wgex.tunnel.row.\(profile.id.uuidString)")
                if editMode?.wrappedValue.isEditing != true {
                    Toggle(isOn: Binding(
                        get: { model.isTunnelOn(profile.id) },
                        set: { model.turn(profile.id, on: $0, asking: $switching) },
                    )) {
                        Text(profile.name)
                    }
                    .labelsHidden()
                    .disabled(model.isBusy || model.applyingProfileID == profile.id || model.keyIsMissing(profile.id))
                    .accessibilityIdentifier("wgex.tunnel.listSwitch.\(profile.id.uuidString)")
                }
            }
        }

        /// The name, truncated in the middle so both ends of a long name stay visible (up to three lines at accessibility text
        /// sizes), with the state word under it, so the switch leaves both their room. A tunnel whose private key is not in the
        /// Keychain says so there; it cannot be started (see `IOSAppState`).
        private var label: some View {
            VStack(alignment: .leading, spacing: IOSDesign.Space.micro) {
                Text(profile.name).foregroundStyle(IOSDesign.text)
                    .lineLimit(typeSize.isAccessibilitySize ? 3 : 1).truncationMode(.middle)
                if let word {
                    Text(word).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary).monospacedDigit()
                }
                if model.keyIsMissing(profile.id) {
                    Text(PlatformStrings.keyMissing).font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                        .accessibilityIdentifier("wgex.tunnel.keyMissing.\(profile.id.uuidString)")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }

        private var word: String? {
            IOSTunnelPagePresentation.listWord(
                profileID: profile.id, status: model.status, activeProfileID: model.activeProfileID,
                userInitiated: model.userInitiated, report: model.reportState,
            )
        }
    }

    /// A tunnel the person asked to turn on while another one is on, until they have answered.
    internal struct IOSTunnelSwitching {
        internal let id: UUID
        internal let request: IOSSwitchRequest
    }

    /// Asks before one tunnel replaces another, wherever the person turns one on, as Add and Activate does.
    private struct IOSSwitchDecision<Model: IOSAppState>: ViewModifier {
        let model: Model
        @Binding var switching: IOSTunnelSwitching?
        let confirmed: () -> Void

        func body(content: Content) -> some View {
            content.alert(
                switching?.request.title ?? "",
                isPresented: Binding(get: { switching != nil }, set: { if !$0 { switching = nil } }),
                presenting: switching,
            ) { switching in
                Button(switching.request.confirmTitle) {
                    Task {
                        let again = await model.switchTunnel(to: switching.id, approved: switching.request, proceeding: confirmed)
                        if let again {
                            self.switching = IOSTunnelSwitching(id: switching.id, request: again)
                        }
                    }
                }
                Button(MacStrings.cancel, role: .cancel) {}
            } message: { switching in
                Text(switching.request.message)
            }
        }
    }

    internal extension View {
        /// `confirmed` runs when the person approves the switch, such as to close the sheet that asked.
        func iosSwitchDecision(
            model: some IOSAppState, switching: Binding<IOSTunnelSwitching?>, confirmed: @escaping () -> Void = {},
        ) -> some View {
            modifier(IOSSwitchDecision(model: model, switching: switching, confirmed: confirmed))
        }
    }

    internal extension IOSAppState {
        /// A tunnel's switch was moved. Turning one on while another is on asks first.
        func turn(_ id: UUID, on: Bool, asking switching: Binding<IOSTunnelSwitching?>) {
            if on, let request = switchQuestion(for: id) {
                switching.wrappedValue = IOSTunnelSwitching(id: id, request: request)
            } else {
                Task { await setTunnel(id, on: on) }
            }
        }
    }
#endif
