// SPDX-License-Identifier: MIT

import Foundation
import Testing
@testable import WGEXUI

private struct IOSKeepWatchingTests {
    private let home = UUID(), office = UUID()

    private func reading(
        _ id: UUID, enabled: Bool = true, onDemand: Bool = false, _ status: IOSVPNTakeover.Status = .disconnected,
    ) -> IOSVPNTakeover.Reading {
        .init(profileID: id, isEnabled: enabled, isOnDemandEnabled: onDemand, status: status)
    }

    private func notice(
        _ readings: [IOSVPNTakeover.Reading], wanted: UUID? = nil, other: Bool = false, busy: Bool = false,
    ) -> IOSVPNTakeover.Notice? {
        IOSVPNTakeover.notice(
            readings: readings, userWanted: wanted, otherVPNSeemsActive: other, knownIDs: [home, office], appIsChangingTunnel: busy,
        )
    }

    // MARK: Takeover

    @Test func `A configuration that is no longer enabled means another VPN took over`() {
        #expect(notice([reading(home, enabled: false)], wanted: home) == .init(profileID: home, cause: .configurationDisabled))
        #expect(notice([reading(home, enabled: false, onDemand: true)]) == .init(profileID: home, cause: .configurationDisabled))
    }

    @Test func `A tunnel that is down beside another VPN is a takeover, a hint without one is not`() {
        #expect(notice([reading(home)], wanted: home, other: true) == .init(profileID: home, cause: .droppedForOtherVPN))
        #expect(notice([reading(home, .invalid)], wanted: home, other: true)?.cause == .droppedForOtherVPN)
        #expect(notice([reading(home)], wanted: home, other: false) == nil)
    }

    @Test func `Nothing is warned about unless the tunnel is wanted`() {
        #expect(notice([reading(home, enabled: false)]) == nil, "not connected by the person and no on-demand")
        #expect(notice([reading(home)], other: true) == nil)
        #expect(notice([reading(office, enabled: false)], wanted: home) == nil, "a tunnel nobody asked for")
    }

    @Test func `A tunnel that is up, coming up or going down is not taken over, and neither is one the app is changing`() {
        for status in [IOSVPNTakeover.Status.connected, .connecting, .reasserting, .disconnecting] {
            #expect(notice([reading(home, status)], wanted: home, other: true) == nil)
        }
        #expect(notice([reading(home, enabled: false)], wanted: home, busy: true) == nil)
    }

    @Test func `Switching to another WGEX tunnel is not a takeover, whichever of them connects on demand`() {
        let disabled = reading(home, enabled: false, onDemand: true)
        for status in [IOSVPNTakeover.Status.connected, .connecting, .reasserting] {
            #expect(notice([disabled, reading(office, status)], wanted: office, other: true) == nil)
        }
        #expect(notice([disabled, reading(office)], wanted: office)?.profileID == home, "neither is up")
        #expect(notice([disabled, reading(UUID(), .connected)])?.profileID == home, "a tunnel WGEX does not list")
    }

    @Test func `A tunnel that no longer exists is not warned about, and the one the person connected comes first`() {
        #expect(notice([reading(UUID(), enabled: false, onDemand: true)]) == nil)
        let both = [reading(office, enabled: false, onDemand: true), reading(home, enabled: false)]
        #expect(notice(both, wanted: home)?.profileID == home)
    }

    @Test func `The banner says what happened for each cause and names the tunnel and the way back`() {
        for cause in [IOSVPNTakeover.Cause.configurationDisabled, .droppedForOtherVPN] {
            let text = PlatformStrings.takeoverDetail(cause, tunnelName: "Home")
            #expect(text.contains("Home") && text.lowercased().contains("another vpn"))
            #expect(text.contains("switches the other VPN off"))
        }
        #expect(PlatformStrings.takeoverDetail(.droppedForOtherVPN, tunnelName: "Home").contains("only a hint"))
        #expect(!PlatformStrings.takeoverDetail(.configurationDisabled, tunnelName: "Home").contains("only a hint"))
        #expect(PlatformStrings.takeoverAction == "Turn WGEX Back On")
    }

    // MARK: First tunnel's kill switch

    private func due(
        offer: IOSFirstTunnelOffer? = nil, sawEmpty: Bool = true, ids: [UUID]? = nil, migration: IOSMigrationProgress? = nil,
        onboarded: Bool = true, restoring: Bool = false, add: Bool = false, editor: Bool = false,
    ) -> Bool {
        IOSFirstTunnelOffer.isDue(
            offer: offer, sawEmptyList: sawEmpty, profileIDs: ids ?? [home], migration: migration, onboardingComplete: onboarded,
            restorationPending: restoring, addSheetOpen: add, editorOpen: editor,
        )
    }

    @Test func `A person who adds the first tunnel outside the migration is asked once`() {
        #expect(due())
        #expect(!due(offer: IOSFirstTunnelOffer(killSwitch: false, tunnel: home)), "answered once, never asked again")
        #expect(!due(sawEmpty: false), "a person who already had tunnels is not asked")
        #expect(!due(ids: []))
    }

    @Test func `The offer waits for the add or edit to end and for setup to finish`() {
        #expect(!due(onboarded: false) && !due(restoring: true) && !due(add: true) && !due(editor: true))
    }

    @Test func `Tunnels the migration brought in were offered the choice on its own step`() {
        var migration = IOSMigrationProgress(existing: [])
        #expect(!due(migration: migration), "a run on screen asks on its own step")
        migration.complete()
        #expect(!due(migration: migration), "this tunnel was imported by the run")
        #expect(due(ids: [home], migration: { var run = IOSMigrationProgress(existing: [home]); run.complete(); return run }()))
    }

    @Test func `Stopping the setup leaves the question to the first-tunnel sheet, for every tunnel it brought in`() {
        var stopped = IOSMigrationProgress(existing: [])
        stopped.chooseKillSwitch(true, imported: [home, office])
        stopped.stop()
        #expect(due(ids: [home, office], migration: stopped))
        #expect(IOSFirstTunnelOffer.tunnels(profileIDs: [home, office], migration: stopped) == [home, office])
        #expect(IOSFirstTunnelOffer.tunnels(profileIDs: [home, office], migration: nil) == [home])
        #expect(IOSFirstTunnelOffer(killSwitch: true, tunnels: [home, office]).pending == [home, office])
    }

    @Test func `The answer is off by default, waits for the first connection and survives a relaunch`() throws {
        let off = IOSFirstTunnelOffer(killSwitch: false, tunnel: home)
        #expect(!off.killSwitchChosen && off.pending.isEmpty)
        var on = IOSFirstTunnelOffer(killSwitch: true, tunnel: home)
        #expect(on.killSwitchChosen && on.pending == [home])
        on.failedSave(for: home)
        let decoded = try JSONDecoder().decode(IOSFirstTunnelOffer.self, from: JSONEncoder().encode(on))
        #expect(decoded == on && decoded.failed == [home])
        on.applied(to: home)
        #expect(on.pending.isEmpty && on.failed.isEmpty)
    }

    @Test func `The offer's pending tunnel is due for its kill switch after a handshake, like a migrated one`() {
        let offer = IOSFirstTunnelOffer(killSwitch: true, tunnel: home)
        let start = Date(timeIntervalSince1970: 50)
        let seen = IOSMigrationKillSwitch.Observation(profileID: home, isActive: true, reportIsCurrent: true, handshake: start + 1)
        #expect(IOSMigrationKillSwitch.due(
            pending: offer.pending, observation: seen, connectionStart: start, attempted: [], knownIDs: [home],
        ) == home)
    }
}
