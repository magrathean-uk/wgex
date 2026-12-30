// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI
    import WGEXCore

    public extension MacShellModel {
        /// A tunnel set to connect at login keeps the app's login item, so the switch cannot be turned off under it.
        var loginTunnelKeepsApp: Bool {
            profiles.contains { $0.macOptions.autoConnectAtLogin }
        }

        /// WGEX is opened at login: the person chose it, or a tunnel connecting at login needs it.
        var opensAtLogin: Bool {
            preferences.openAtLogin || loginTunnelKeepsApp
        }

        /// The profile's on-demand rule lists Wi-Fi names, which the service can read only through the app, and the app is
        /// not opened at login: after a restart the rule quietly stops until WGEX is opened by hand.
        func ruleNeedsAppAtLogin(_ profile: TunnelProfile) -> Bool {
            !opensAtLogin && profile.onDemand.requiresSSID
        }

        /// The same for any saved tunnel: the General page's line.
        var savedRuleNeedsAppAtLogin: Bool {
            // Read once: `opensAtLogin` scans every tunnel.
            !opensAtLogin && profiles.contains { $0.onDemand.requiresSSID }
        }

        /// Turns the login item on or off. The choice is kept only once the login item changed; a failure says so and leaves
        /// the switch where it was.
        func setOpenAtLogin(_ enabled: Bool) async {
            guard !hostGuarded, enabled != preferences.openAtLogin else { return }
            await perform {
                try await self.operations.setOpenAtLogin(enabled)
                self.preferences.openAtLogin = enabled
                await self.savePreferencesNow()
            }
        }

        /// The General switch.
        var openAtLoginBinding: Binding<Bool> {
            Binding(get: { self.opensAtLogin }, set: { value in Task { await self.setOpenAtLogin(value) } })
        }
    }

    // SwiftFormat does not recognise public declarations expanded by @Entry.
    // swiftformat:disable docComments
    public extension EnvironmentValues {
        /// The shell model the editor sheet reads to offer the login item beside an on-demand rule that needs the app.
        @Entry var macOpenAtLoginShell: MacShellModel? = nil
    }

    // swiftformat:enable docComments

    /// One warning line with the button that turns "Open WGEX at login" on. Shown only while `visible`.
    package struct MacOpenAtLoginOffer: View {
        package let model: MacShellModel
        package let visible: Bool
        package let screen: WGEXAccessibility.Screen

        package var body: some View {
            if visible {
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    MacRowCaption(MacStrings.onDemandNeedsAppWarning, tone: .caution)
                    Spacer(minLength: 8)
                    let button = Button(MacStrings.onDemandOpenAtLoginButton) { Task { await model.setOpenAtLogin(true) } }
                    // One identifier per screen, spelled out so the identifier catalogue can see each.
                    Group {
                        switch screen {
                        case .editor:
                            button.wgexControl(.editor, "openAtLoginOffer", label: MacStrings.onDemandOpenAtLoginButton)
                        case .main:
                            button.wgexControl(.main, "openAtLoginOffer", label: MacStrings.onDemandOpenAtLoginButton)
                        default:
                            button.wgexControl(.settings, "openAtLoginOffer", label: MacStrings.onDemandOpenAtLoginButton)
                        }
                    }
                    .disabled(model.busy).lineLimit(1).fixedSize()
                }
            }
        }
    }
#endif
