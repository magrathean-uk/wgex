// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    @testable import WGEXUI

    /// SPEC 5.2 and 5.3: the tunnel page's rows, status words and button, read through its presentation.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacTunnelPageTests {
        private let date = Date(timeIntervalSince1970: 1_800_000_000)
        private let generation = Generation(rawValue: 1)
        private let cabin = TunnelProfile(name: "Cabin")

        private enum State: CaseIterable {
            case active, inactive, activating, reconnecting, blocked, signIn, unknown, notProtected
        }

        private func home() throws -> TunnelProfile {
            var profile = TunnelProfile(name: "Home")
            profile.interface.addresses = try [IPAddressRange("10.8.0.2/24"), IPAddressRange("fd00:8::2/64")]
            profile.interface.dns = try [DNSServer("10.8.0.1")]
            profile.interface.mtu = 1420
            profile.peers = try [.init(
                publicKey: profile.interface.publicKey,
                allowedIPs: [.allIPv4],
                endpoint: Endpoint("vpn.example.net:51820"),
                persistentKeepalive: 25,
            )]
            return profile
        }

        private func status(_ state: State, active: UUID?) -> TunnelStatus {
            let expires = date.addingTimeInterval(272)
            let (phase, protection): (TunnelPhase, ProtectionState) = switch state {
            case .active: (.active(generation), .protected)
            case .inactive: (.idle, .unprotected)
            case .activating: (.preparing(generation), .blocked)
            case .reconnecting: (.reasserting(generation, reason: .wake), .blocked)
            case .blocked: (.failed(.backendUnavailable, blockedByPolicy: true, needsSecrets: false), .blocked)
            case .signIn: (.captiveWindow(generation, expires: expires), .captiveWindow(expires: expires))
            case .unknown: (.active(generation), .unknown)
            case .notProtected: (.active(generation), .unprotected)
            }
            var status = TunnelStatus(phase: phase, protection: protection, transport: nil, health: .idle, recentEvents: [])
            status.activeProfileID = state == .inactive ? nil : active
            status.measuredAt = date
            return status
        }

        private func shell(_ state: State = .active, profiles: [TunnelProfile]? = nil) throws -> MacShellModel {
            let profiles = try profiles ?? [home(), cabin]
            let model = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: profiles,
                status: status(state, active: profiles.first?.id),
                now: date,
            )
            model.receiveService(.enabled)
            return model
        }

        private func sample(_ model: MacShellModel, at seconds: Double, received: UInt64, sent: UInt64 = 0) throws -> TunnelStatistics {
            let key = try #require(model.profiles.first?.interface.publicKey)
            return try TunnelStatistics(
                generation: 1, sampledAt: date.addingTimeInterval(seconds), interfaceName: "utun7", listenPort: nil,
                peers: [.init(
                    publicKey: key, endpoint: Endpoint("203.0.113.7:51820"), lastHandshake: date.addingTimeInterval(-18),
                    rxBytes: received, txBytes: sent, persistentKeepalive: 25,
                )],
            )
        }

        private func page(_ model: MacShellModel, _ index: Int = 0) -> MacTunnelPagePresentation {
            MacTunnelPagePresentation(model: model, profile: model.profiles[index])
        }

        private func rows(_ page: MacTunnelPagePresentation) -> [MacTunnelPagePresentation.Row] {
            page.groups.flatMap(\.rows)
        }

        private func value(_ page: MacTunnelPagePresentation, _ id: String) -> String? {
            rows(page).first { $0.id == id }?.value
        }

        @Test func `groups come in the agreed order with the tunnel name as title`() throws {
            let model = try shell()
            let active = page(model)
            #expect(active.title == "Home")
            #expect(active.groups.map(\.id) == ["traffic", "addresses", "server.0", "protection", "advanced"])
            #expect(active.groups.map(\.title) == ["Traffic", "Addresses", "Server", "Protection", "Advanced"])
            #expect(rows(active).map(\.id) == [
                "download", "upload", "lastHandshake", "tunnelAddress", "ipv6Address", "dns", "routes",
                "peer.0.name", "peer.0.address", "peer.0.publicKey", "peer.0.keepalive",
                "killSwitch", "localNetwork", "exclusions", "onDemand", "startup", "interface", "mtu", "publicKey",
            ])
        }

        private func expected(_ state: State, _ model: MacShellModel) -> (String, String?, String) {
            switch state {
            case .active: ("Active", "Connected, idle. Running for 3 h 12 min.", "Deactivate")
            case .inactive: ("Inactive", nil, "Activate")
            case .activating: ("Activating…", model.presentation.secondary, "Deactivate")
            case .reconnecting: ("Reconnecting…", model.presentation.secondary, "Deactivate")
            case .blocked: ("Traffic blocked", model.presentation.secondary, "Deactivate")
            case .signIn: ("Unprotected for 4:32", "Unprotected for 4:32 to sign in to this network", "Deactivate")
            case .unknown: ("Unknown", model.presentation.secondary, "Deactivate")
            case .notProtected: ("Not protected", model.presentation.secondary, "Deactivate")
            }
        }

        private func expectedExtra(_ state: State) -> MacTunnelPagePresentation.Extra? {
            switch state {
            case .blocked, .activating,
                 .reconnecting: .signIn(note: "Opens 2 minutes without protection so you can reach the sign-in page.")
            case .signIn: .signInOpen(nil)
            case .unknown: .serviceNotAnswering
            default: nil
            }
        }

        @Test(arguments: State.allCases)
        private func `status word second line and button follow the state`(_ state: State) throws {
            let model = try shell(state)
            model.recordSessionStart(at: date.addingTimeInterval(-11520))
            let status = page(model).status
            let want = expected(state, model)
            #expect(status.word == want.0)
            #expect(status.detail == want.1)
            #expect(status.buttonTitle == want.2)
            #expect(status.buttonEnabled)
            #expect(status.extra == expectedExtra(state))
            // One mapping: the menu's Status line says the same word.
            #expect(MacMenuPresentation(model: model).rows.first?.title == "Status: \(status.word)")
        }

        @Test func `stale reports permit deactivating the active tunnel`() throws {
            let model = try shell()
            model.tick(at: date.addingTimeInterval(30))
            for index in 0 ... 1 {
                let status = page(model, index).status
                #expect(status.word == "Unknown")
                #expect(status.buttonEnabled == (index == 0))
                #expect(status.extra == .serviceNotAnswering)
            }
            #expect(page(model).groups.first?.id == "addresses")
        }

        @Test func `idle unprotected reads Inactive and a pending start names itself`() throws {
            let model = try shell(.inactive)
            #expect(page(model).status.word == "Inactive")
            #expect(page(model).status.buttonTitle == "Activate")
            model.pendingAction = .connecting(cabin.id)
            let pending = page(model, 1).status
            #expect(pending.word == "Activating…")
            #expect(pending.detail == model.pendingActionText)
            // The only thing this button can do for a start in flight is cancel it.
            #expect(pending.buttonTitle == "Cancel")
            #expect(pending.buttonEnabled)
            #expect(page(model).status.detail == nil)
            #expect(model.sidebarState(cabin) == "Activating…")
        }

        @Test func `active DNS-free profile shows the system resolver and allows deactivation`() throws {
            var profile = try home()
            profile.interface.dns = []
            let model = try shell(.active, profiles: [profile])
            #expect(page(model).status.buttonTitle == "Deactivate")
            #expect(page(model).status.buttonEnabled)
            #expect(value(page(model), "dns") == "System resolver")
        }

        @Test(arguments: [
            (SystemDNSRoute?.some(.tunnel), "System resolver, through the tunnel"),
            (.some(.outsideTunnel), "System resolver, outside the tunnel"),
            (nil, "System resolver"),
        ])
        func `DNS-free page names the reported system resolver route`(_ route: SystemDNSRoute?, _ want: String) throws {
            var profile = try home()
            profile.interface.dns = []
            var reported = status(.active, active: profile.id)
            reported.systemDNSRoute = route
            let model = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: [profile], status: reported, now: date,
            )
            #expect(value(page(model), "dns") == want)
        }

        @Test func `a profile with DNS has no system resolver row`() throws {
            var reported = try status(.active, active: home().id)
            reported.systemDNSRoute = .tunnel
            let model = try MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: [home()], status: reported, now: date,
            )
            #expect(value(page(model), "dns")?.hasPrefix("System resolver") != true)
        }

        @Test(arguments: [
            (DNSPolicy.systemDefault, SystemDNSRoute?.some(.outsideTunnel), String?.some("System resolver, outside the tunnel")),
            (.split(["corp.example"]), .some(.tunnel), .some("Other domains: System resolver, through the tunnel")),
            (.tunnelAll, .some(.outsideTunnel), .some("Outside the tunnel: a DNS server is not in Allowed IPs")),
            (.tunnelAll, nil, nil),
        ])
        func `a tunnel with DNS servers says where other lookups go`(
            _ policy: DNSPolicy, _ route: SystemDNSRoute?, _ want: String?,
        ) throws {
            var profile = try home()
            profile.protection.dnsPolicy = policy
            var reported = status(.active, active: profile.id)
            reported.systemDNSRoute = route
            let model = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: [profile], status: reported, now: date,
            )
            #expect(value(page(model), "nameLookups") == want)
        }

        @Test func `the sign-in offer follows the sign-in window setting`() throws {
            let model = try shell(.blocked)
            model.preferences.global.captiveWindowSeconds = 60
            #expect(page(model).status.extra == .signIn(note: "Opens 1 minute without protection so you can reach the sign-in page."))
            model.preferences.global.captiveWindowSeconds = 600
            #expect(page(model).status.extra == .signIn(note: "Opens 10 minutes without protection so you can reach the sign-in page."))
        }

        @Test func `Lockdown blocking with no active tunnel offers Activate and Sign In`() throws {
            let model = try shell(.inactive)
            var lockdown = TunnelStatus(phase: .idle, protection: .blocked, transport: nil, health: .idle, recentEvents: [])
            lockdown.measuredAt = date
            model.receive(lockdown, at: date)
            #expect(model.activeProfileID == nil)
            let status = page(model).status
            #expect(status.word == "Traffic blocked")
            #expect(status.buttonTitle == "Activate")
            #expect(status.buttonEnabled)
            #expect(status.extra == .signIn(note: "Opens 2 minutes without protection so you can reach the sign-in page."))
            #expect(page(model).groups.first?.id == "addresses")
            #expect(model.killSwitchWord(for: model.profiles[0]) == "Blocking")
        }

        @Test func `another tunnel's page reads Inactive with no live rows and no zeros`() throws {
            let model = try shell()
            try model.receiveStatistics(sample(model, at: -2, received: 100))
            try model.receiveStatistics(sample(model, at: 0, received: 1100))
            let other = page(model, 1)
            #expect(other.status.word == "Inactive")
            #expect(other.status.detail == nil)
            #expect(other.status.buttonTitle == "Activate")
            #expect(other.groups.map(\.id) == ["protection", "advanced"])
            #expect(other.groups.allSatisfy { $0.id != "traffic" })
            #expect(value(other, "killSwitch") == "Off")
            let inactive = try page(shell(.inactive))
            for page in [other, inactive] {
                #expect(!rows(page).contains { ["download", "upload", "lastHandshake", "interface", "peer.0.address"].contains($0.id) })
                #expect(!rows(page).contains { $0.value == "0" || $0.value.hasPrefix("0 ") })
            }
        }

        @Test func `blocked keeps the handshake and one unavailable transfer row`() throws {
            var saved = try home()
            saved.protection.killSwitch = true
            let model = try shell(.blocked, profiles: [saved, cabin])
            let traffic = try #require(page(model).groups.first)
            #expect(traffic.id == "traffic")
            #expect(traffic.rows.map(\.label) == ["Last handshake", "Download and upload"])
            #expect(traffic.rows.map(\.value) == ["Unavailable", "Unavailable"])
            #expect(value(page(model), "interface") == nil)
            #expect(value(page(model), "killSwitch") == "Blocking")
        }

        @Test func `an active tunnel without a session start or sample says Unavailable instead of hiding lines`() throws {
            // The app first observes a tunnel that was already up: no recorded start and no statistics yet.
            let model = try shell()
            #expect(model.traffic.startedAt == nil)
            let active = page(model)
            #expect(active.status.word == "Active")
            // The duration is supporting information: with no observed start it is left out, never "Unavailable".
            #expect(active.status.detail == model.presentation.secondary)
            #expect(active.status.detail?.contains("Unavailable") == false)
            for id in ["download", "upload", "lastHandshake", "peer.0.address", "interface"] {
                #expect(value(active, id) == "Unavailable", "\(id)")
            }
        }

        @Test func `rates are the measured byte delta, never the service's zero`() throws {
            let model = try shell()
            #expect(model.status.health.rxRate == 0)
            #expect(value(page(model), "download") == "Unavailable")
            try model.receiveStatistics(sample(model, at: -2, received: 100, sent: 50))
            try model.receiveStatistics(sample(model, at: 0, received: 1100, sent: 250))
            let active = page(model)
            #expect(value(active, "download") == "500 B/s · 1.1 kB")
            #expect(value(active, "upload") == "100 B/s · 250 B")
            #expect(value(active, "lastHandshake") == "18 s ago")
            #expect(value(active, "peer.0.address") == "203.0.113.7:51820")
            #expect(value(active, "interface") == "utun7")
            // A sample older than 2.5 intervals is no longer live.
            model.tick(at: date.addingTimeInterval(6))
            #expect(value(page(model), "interface") == "Unavailable")
        }
    }

    /// Saved rows, keys, protection words and the source checks.
    private extension MacTunnelPageTests {
        @Test func `a sample that arrives between two clock ticks is live at once`() throws {
            let model = try shell()
            try model.receiveStatistics(sample(model, at: -2, received: 100, sent: 50))
            try model.receiveStatistics(sample(model, at: 0, received: 1100, sent: 250))
            // The engine stamps the next one half a second after the display's last tick.
            try model.receiveStatistics(sample(model, at: 0.5, received: 1600, sent: 250))
            let between = page(model)
            #expect(value(between, "download")?.hasPrefix("1.0 kB/s · ") == true)
            #expect(value(between, "lastHandshake") == "18 s ago")
            #expect(value(between, "interface") == "utun7")
            // One from far ahead is not a tick late, it is wrong.
            try model.receiveStatistics(sample(model, at: 30, received: 2000, sent: 250))
            #expect(value(page(model), "interface") == "Unavailable")
        }

        @Test private func `saved rows omit what is not configured`() throws {
            var bare = try home()
            bare.interface.addresses = try [IPAddressRange("10.8.0.2/32")]
            bare.interface.dns = []
            bare.interface.mtu = nil
            bare.peers[0].persistentKeepalive = nil
            bare.peers[0].endpoint = nil
            bare.peers[0].allowedIPs = try [IPAddressRange("10.8.0.0/24"), IPAddressRange("192.168.1.0/24")]
            let model = try shell(.inactive, profiles: [bare])
            let saved = page(model)
            #expect(rows(saved).map(\.id) == [
                "tunnelAddress", "routes", "peer.0.publicKey", "killSwitch", "localNetwork", "exclusions", "onDemand", "startup", "mtu",
                "publicKey",
            ])
            #expect(value(saved, "mtu") == "Automatic")
            #expect(value(saved, "routes") == "10.8.0.0/24, 192.168.1.0/24")
            #expect(saved.routes == ["10.8.0.0/24", "192.168.1.0/24"])
            #expect(value(saved, "startup") == "Never")
            #expect(value(saved, "onDemand") == "Off")
            #expect(value(saved, "localNetwork") == "Allowed")
            let full = try page(shell(.inactive))
            #expect(value(full, "routes") == "All traffic")
            #expect(value(full, "peer.0.keepalive") == "Every 25 seconds")
            #expect(value(full, "peer.0.name") == "vpn.example.net")
        }

        @Test private func `several servers repeat the group with numbered titles`() throws {
            var profile = try home()
            let second = try PublicKey(rawValue: Data(repeating: 1, count: 32))
            try profile.peers.append(.init(publicKey: second, allowedIPs: [IPAddressRange("10.9.0.0/16")]))
            let model = try shell(.inactive, profiles: [profile])
            let servers = page(model).groups.filter { $0.id.hasPrefix("server.") }
            #expect(servers.map(\.title) == ["Server 1", "Server 2"])
            #expect(servers[1].rows.map(\.id) == ["peer.1.publicKey"])
            #expect(page(model).routes == ["0.0.0.0/0", "10.9.0.0/16"])
        }

        @Test private func `an empty tunnel has no address rows, no server and no routes`() throws {
            let model = try shell(.inactive, profiles: [TunnelProfile(name: "Empty")])
            let empty = page(model)
            #expect(empty.groups.map(\.id) == ["protection", "advanced"])
            #expect(empty.status.buttonTitle == "Activate")
            #expect(empty.status.buttonEnabled)
        }

        @Test private func `keys are shortened on screen, copied in full, and the private key is absent`() throws {
            let model = try shell()
            let key = model.profiles[0].interface.publicKey.base64
            let row = try #require(rows(page(model)).first { $0.id == "publicKey" })
            #expect(row.label == "This Mac's public key")
            #expect(row.value == "\(key.prefix(6))…\(key.suffix(4))")
            #expect(row.copyValue == key)
            #expect(row.monospaced)
            #expect(rows(page(model)).allSatisfy { !$0.label.localizedCaseInsensitiveContains("private") })
            #expect(rows(page(model)).allSatisfy { $0.link != nil || $0.value == $0.copyValue || $0.monospaced })
        }

        @Test private func `protection rows report state and lead to their pages`() throws {
            var profile = try home()
            profile.macOptions.autoConnectAtLogin = true
            profile
                .onDemand = try #require(MacOnDemandForm(ethernet: false, wifi: true, match: .except, networks: [.init(name: "Cafe")])
                    .policy)
            profile.protection.killSwitch = true
            let model = try shell(profiles: [profile])
            model.preferences.global.allowLAN = true // the global setting no longer drives the row
            let protection = try #require(page(model).groups.first { $0.id == "protection" })
            #expect(protection.rows.map(\.value) == ["On", "Not allowed", "None", "Wi-Fi, except 1 network", "When I log in"])
            #expect(protection.rows.map(\.link) == [.protectionPage, .protectionPage, nil, .onDemand, .startup])
            #expect(MacStartupOption.allCases.map(\.pageWord) == ["Never", "When I log in", "At start-up"])
        }

        @Test private func `the local network row follows the tunnel's kill switch and lockdown`() throws {
            var profile = try home()
            profile.protection.killSwitch = false
            profile.protection.alwaysOnLockdown = false
            func word(_ profile: TunnelProfile) throws -> String? {
                let model = try shell(.inactive, profiles: [profile])
                model.preferences.global.allowLAN = false // ignored
                return value(page(model), "localNetwork")
            }
            #expect(try word(profile) == "Allowed")
            profile.protection.killSwitch = true
            #expect(try word(profile) == "Not allowed")
            profile.protection.killSwitch = false
            profile.protection.alwaysOnLockdown = true
            #expect(try word(profile) == "Not allowed")
        }

        @Test private func `the kill switch row shows the saved setting in every state`() throws {
            for saved in [false, true] {
                var profile = try home()
                profile.protection.killSwitch = saved
                for state in [State.active, .inactive, .unknown, .notProtected] {
                    let model = try shell(state, profiles: [profile])
                    #expect(
                        model.killSwitchWord(for: profile) == (saved ? "On" : "Off"),
                        "saved \(saved), state \(state)",
                    )
                    #expect(value(page(model, 0), "killSwitch") == (saved ? "On" : "Off"), "saved \(saved), state \(state)")
                }
            }
        }

        @Test private func `the kill switch row adds what the daemon measures and ignores other tunnels`() throws {
            var profile = try home()
            profile.protection.killSwitch = true
            let blocked = try shell(.blocked, profiles: [profile])
            #expect(blocked.killSwitchWord(for: profile) == "Blocking")
            // Blocking measured with the setting off (a connect in progress) does not turn the setting on.
            profile.protection.killSwitch = false
            let connecting = try shell(.activating, profiles: [profile])
            #expect(connecting.killSwitchWord(for: profile) == "Off")
            profile.protection.killSwitch = true
            let signIn = try shell(.signIn, profiles: [profile])
            #expect(signIn.killSwitchWord(for: profile) == "Paused")
            // Another tunnel is the active one: this tunnel's page still shows its own saved setting.
            let other = try shell(.active, profiles: [home(), profile])
            #expect(other.killSwitchWord(for: other.profiles[1]) == "On")
            // The app-wide Protection page still follows the measured state.
            #expect(try shell(.blocked).killSwitchWord(for: nil) == "Blocking")
            #expect(try shell(.unknown).killSwitchWord(for: nil) == "Unavailable")
        }

        @Test private func `durations read in hours and minutes and handshakes in words`() {
            #expect(MacTunnelPagePresentation.connectedDuration(date.addingTimeInterval(-45), now: date) == "45 s")
            #expect(MacTunnelPagePresentation.connectedDuration(date.addingTimeInterval(-720), now: date) == "12 min")
            #expect(MacTunnelPagePresentation.connectedDuration(date.addingTimeInterval(-11520), now: date) == "3 h 12 min")
            #expect(MacTunnelPagePresentation.connectedDuration(date.addingTimeInterval(-187_200), now: date) == "2 d 4 h")
            #expect(MacTunnelPagePresentation.longAgo(date.addingTimeInterval(-1), now: date) == "1 second ago")
            #expect(MacTunnelPagePresentation.longAgo(date.addingTimeInterval(-60), now: date) == "1 minute ago")
            #expect(MacTunnelPagePresentation.longAgo(date.addingTimeInterval(-7200), now: date) == "2 hours ago")
        }

        @Test private func `the Mac page uses no orb, tiles, chart or activation switch`() throws {
            let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            let directory = root.appending(path: "Packages/WGEXUI/Sources/WGEXUI/Screens/Mac")
            for file in ["MacStatusViews.swift", "MacTunnelPage.swift"] {
                let source = try String(contentsOf: directory.appending(path: file), encoding: .utf8)
                for banned in ["ConnectionOrb", "StatTile", "MacSessionChart", "Toggle(", "StateChip", "Image(systemName: state"] {
                    #expect(!source.contains(banned), "\(banned) in \(file)")
                }
            }
            #expect(!FileManager.default.fileExists(atPath: directory.appending(path: "MacSessionChart.swift").path))
            let page = try String(contentsOf: directory.appending(path: "MacTunnelPage.swift"), encoding: .utf8)
            #expect(page.contains("await model.toggleMenuTunnel(profile.id)"))
            #expect(!page.contains("toggleConnection"))
            #expect(page.contains("model.activationBlocker"))
        }

        // MARK: Phase, health and recovery (#30)

        private func shell(status: TunnelStatus) throws -> MacShellModel {
            let profiles = try [home(), cabin]
            var status = status
            status.activeProfileID = profiles[0].id
            status.measuredAt = date
            let model = MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                profiles: profiles, status: status, now: date,
            )
            model.receiveService(.enabled)
            return model
        }

        @Test func `a stopping tunnel looks distinct from settled operation and keeps no protected claim`() throws {
            var stopping = status(.active, active: nil)
            stopping.phase = .stopping(generation, reason: .userRequested)
            let model = try shell(status: stopping)
            let stopped = page(model).status
            #expect(stopped.word == PhaseStrings.deactivating)
            #expect(stopped.word != MacStrings.active)
            #expect(stopped.detail?.hasPrefix(PhaseStrings.stoppingTheTunnel) == true)
            #expect(stopped.detail?.contains(PhaseStrings.protectedWhenLastVerified) == true)
            #expect(model.presentation.primary == PhaseStrings.disconnecting)
            #expect(model.presentation.action == .disconnect)
            #expect(model.presentation.healthChip == nil)
            #expect(stopped.buttonTitle == "Deactivate")
            #expect(!page(model).groups.map(\.id).contains("traffic"))
        }

        @Test func `a lost response stays visible beside an unprotected state`() throws {
            var lost = status(.notProtected, active: nil)
            lost.health = TunnelHealth(level: .unresponsive, lastHandshake: date.addingTimeInterval(-180), rxRate: 0, txRate: 0)
            let model = try shell(status: lost)
            let detail = try #require(page(model).status.detail)
            #expect(detail.contains(MacStrings.trafficCanLeaveOutsideTheTunnel))
            #expect(detail.contains(PhaseStrings.peerNotResponding("last handshake 3 min ago")))
            #expect(model.presentation.healthChip?.title == MacStrings.noResponse)
        }

        @Test func `an unavailable network stays visible beside a reconnecting state`() throws {
            var offline = status(.reconnecting, active: nil)
            offline.health = TunnelHealth(level: .offline, lastHandshake: nil, rxRate: 0, txRate: 0)
            let detail = try #require(page(shell(status: offline)).status.detail)
            #expect(detail.contains(MacStrings.wokeFromSleepChecking))
            #expect(detail.contains(PhaseStrings.noNetworkAvailable))
        }

        @Test func `the sign-in pause, remaining time and end action appear together`() throws {
            let status = try page(shell(.signIn)).status
            #expect(status.word == "Unprotected for 4:32")
            #expect(status.detail == "Unprotected for 4:32 to sign in to this network")
            #expect(status.extra == .signInOpen(nil))
        }

        @Test func `an answering service with unverified information differs from no service`() throws {
            var answering = status(.unknown, active: nil)
            answering.serviceResponding = true
            let verified = try page(shell(status: answering)).status
            #expect(verified.state == .unknown)
            #expect(verified.extra == .serviceUnverified)

            let silent = try page(shell(.unknown)).status
            #expect(silent.extra == .serviceNotAnswering)
        }

        @Test func `the list word detail and button agree when the selected tunnel is idle`() throws {
            let model = try shell(.active)
            let idle = page(model, 1).status
            #expect(idle.state == .inactive)
            #expect(idle.word == MacStrings.inactive)
            #expect(idle.detail == nil)
            #expect(idle.buttonTitle == MacStrings.activate)
            #expect(idle.state.sidebarWord == nil)
        }

        // MARK: Values (#44)

        @Test func `addresses keep their prefixes and long lists stay inspectable in full`() throws {
            var profile = try home()
            profile.interface.addresses = try (1 ... 5).map { try IPAddressRange("10.8.0.\($0)/24") }
            profile.interface.dns = try (1 ... 3).map { try DNSServer("10.8.1.\($0)") }
            let model = try shell(profiles: [profile])
            let addresses = try #require(rows(page(model)).first { $0.id == "tunnelAddress" })
            #expect(addresses.value == "10.8.0.1/24 and 4 more")
            #expect(addresses.copyValue == "10.8.0.1/24, 10.8.0.2/24, 10.8.0.3/24, 10.8.0.4/24, 10.8.0.5/24")
            #expect(addresses.entries.count == 5)
            #expect(addresses.isInspectable)
            #expect(addresses.copyActionTitle == PhaseStrings.copyFullValue)
            #expect(rows(page(model)).first { $0.id == "dns" }?.entries == ["10.8.1.1", "10.8.1.2", "10.8.1.3"])
        }

        @Test func `a short single value copies plainly and a shortened key copies in full`() throws {
            let model = try shell()
            let mtu = try #require(rows(page(model)).first { $0.id == "mtu" })
            #expect(!mtu.isInspectable)
            #expect(mtu.copyActionTitle == PhaseStrings.copy)
            let key = try #require(rows(page(model)).first { $0.id == "publicKey" })
            #expect(key.value.contains("…"))
            #expect(key.isInspectable)
            #expect(key.inspection == [key.copyValue])
            #expect(key.copyActionTitle == PhaseStrings.copyFullValue)
        }

        @Test func `a saved endpoint never fills the observed address row`() throws {
            let model = try shell()
            // Up, with no sample: nothing was measured.
            #expect(value(page(model), "peer.0.address") == MacStrings.unavailable)
            #expect(rows(page(model)).first { $0.id == "peer.0.name" }?.label == PhaseStrings.savedName)
            #expect(rows(page(model)).first { $0.id == "peer.0.name" }?.value == "vpn.example.net")
        }

        @Test func `a sample without the peer address says not observed and one without a handshake says so`() throws {
            let model = try shell()
            let key = try #require(model.profiles.first?.interface.publicKey)
            let bare = TunnelStatistics(
                generation: 1, sampledAt: date, interfaceName: "utun7", listenPort: nil,
                peers: [.init(publicKey: key, endpoint: nil, lastHandshake: nil, rxBytes: 0, txBytes: 0, persistentKeepalive: nil)],
            )
            let rows = TunnelPageRows.server(model.profiles[0].peers[0], index: 0, up: true, sample: bare)
            #expect(rows.first { $0.id == "peer.0.address" }?.value == PhaseStrings.notObservedYet)
            #expect(TunnelPageRows.handshakeRow(bare, now: date).value == "No handshake yet")
            #expect(TunnelPageRows.handshakeRow(nil, now: date).value == MacStrings.unavailable)
            // A measured zero stays a zero.
            #expect(UIFormat.bytes(0) == "0 B")
            #expect(UIFormat.rate(0) == "0 B/s")
        }

        @Test func `a total that is no longer live is labelled stale rather than live or missing`() throws {
            let model = try shell()
            let old = try sample(model, at: -60, received: 1_500_000, sent: 84000)
            model.receiveStatistics(old)
            let page = page(model)
            #expect(value(page, "download") == "1.5 MB, last measured 1 min ago")
            #expect(value(page, "upload") == "84 kB, last measured 1 min ago")
        }
    }
#endif
