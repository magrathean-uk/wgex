// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import WGEXCore
import WGEXNEClient

/// The system's VPN configurations, in memory: the one thing behind both the backend's client and every configuration write
/// the app makes. `running` is what each session took when it began, as the system would hold it.
internal actor FakeVPNSystem: VPNManagerSystem {
    internal private(set) var stored: [VPNManagerRecord] = []
    internal private(set) var running: [UUID: VPNManagerRecord] = [:]
    private var statuses: [UUID: VPNStatus] = [:]
    private var dates: [UUID: Date] = [:]
    private var sessionStarts: [UUID: Date] = [:]
    private var providerSilent = false
    private var holdConnecting = false
    private var startFailure: TunnelError?
    private var stopFailure: TunnelError?
    private var saveFailure: TunnelError?
    private var loadFailures = 0
    private var loadFailure = false
    /// Reads of the system's configurations so far.
    internal private(set) var loads = 0
    private var providerStatus: TunnelStatus?
    private var sequence: UInt64 = 0
    private let events = AsyncStream<VPNStatusEvent>.makeStream()

    internal init() {}

    // MARK: VPNManagerSystem

    internal func loadAll() throws -> [VPNManagerRecord] {
        loads += 1
        if loadFailures > 0 || loadFailure {
            loadFailures -= loadFailures > 0 ? 1 : 0
            throw TunnelError.backendUnavailable
        }
        return stored.map { record in
            var copy = record
            copy.status = statuses[record.id] ?? .disconnected
            return copy
        }
    }

    internal func save(_ record: VPNManagerRecord) throws {
        if let saveFailure {
            throw saveFailure
        }
        let id = record.configuration.profileID
        stored.removeAll { $0.configuration.profileID == id }
        stored.append(record)
    }

    internal func remove(_ id: UUID) {
        stored.removeAll { $0.id == id }
    }

    internal func start(_ id: UUID, transport _: UUID?) throws {
        if let startFailure {
            throw startFailure
        }
        begin(id)
    }

    internal func stop(_ id: UUID) throws {
        if let stopFailure {
            throw stopFailure
        }
        end(id)
    }

    internal func startConfirmed(_ id: UUID, revision: String?) throws {
        guard stored.first(where: { $0.id == id })?.profileRevision == revision else { throw TunnelError.cancelled }
        try start(id, transport: nil)
    }

    internal func statusEvents() -> AsyncStream<VPNStatusEvent> {
        events.stream
    }

    /// Answers the two messages the app sends: the provider's report, and when it started the running session. A reassert
    /// does not change the start; `silenceProvider` makes it not answer.
    internal func sendProviderMessage(_ id: UUID, data: Data) throws -> Data {
        switch try ProviderCodec.decode(ProviderMessage.self, from: data) {
        case .status:
            guard let providerStatus else { throw TunnelError.backendUnavailable }
            return try ProviderCodec.encode(ProviderReply.status(providerStatus))
        case .sessionStart where !providerSilent:
            let live = statuses[id] == .connected || statuses[id] == .connecting
            return try ProviderCodec.encode(ProviderReply.sessionStart(live ? sessionStarts[id] : nil))
        default:
            throw TunnelError.backendUnavailable
        }
    }

    internal func connectedDate(_ id: UUID) -> Date? {
        statuses[id] == .connected ? dates[id] : nil
    }

    // MARK: What the test does to the system

    /// The configuration the system holds for the tunnel.
    internal func saved(_ id: UUID) -> VPNManagerRecord? {
        stored.first { $0.id == id }
    }

    /// The configuration the tunnel's current session took when it began.
    internal func session(_ id: UUID) -> ProtocolConfiguration? {
        running[id]?.configuration
    }

    /// The person connects the tunnel in Settings > VPN (which selects it), or on-demand does: no call from the app.
    internal func startFromSettings(_ id: UUID) {
        guard let index = stored.firstIndex(where: { $0.id == id }) else { return }
        stored[index].isEnabled = true
        begin(id)
    }

    /// The system ends the connection by itself (the network is gone, the person turned it off in Settings).
    internal func stopFromSettings(_ id: UUID) {
        end(id)
    }

    /// A start now stays at "connecting" until `finishConnecting`.
    internal func holdConnecting(_ hold: Bool) {
        holdConnecting = hold
    }

    internal func finishConnecting(_ id: UUID) {
        set(id, .connected)
    }

    /// The settings cannot be read (the device is locked, the system is busy) until this is turned off.
    internal func failLoads(_ fail: Bool) {
        loadFailure = fail
    }

    internal func failStart(_ error: TunnelError?) {
        startFailure = error
    }

    internal func failStop(_ error: TunnelError?) {
        stopFailure = error
    }

    internal func failSave(_ error: TunnelError?) {
        saveFailure = error
    }

    /// The next `count` reads of the configurations throw.
    internal func failLoads(_ count: Int) {
        loadFailures = count
    }

    /// What the tunnel's own process answers when the app asks for its status; nil answers nothing.
    internal func answer(providerStatus status: TunnelStatus?) {
        providerStatus = status
    }

    /// The person removes the VPN configuration in Settings > VPN.
    internal func removeBehind(_ id: UUID) {
        stored.removeAll { $0.id == id }
    }

    /// Something other than the app changed the saved configuration.
    internal func changeBehind(_ id: UUID, _ change: @Sendable (inout VPNManagerRecord) -> Void) {
        guard let index = stored.firstIndex(where: { $0.id == id }) else { return }
        change(&stored[index])
    }

    /// The date the system will report as the connection's start (it may change when the tunnel reasserts).
    internal func setConnectedDate(_ date: Date, for id: UUID) {
        dates[id] = date
    }

    /// The tunnel is replaced inside the provider by a new session without the app seeing a stop (the system restarted it).
    internal func startNewSession(_ id: UUID, at date: Date) {
        sessionStarts[id] = date
    }

    /// The provider does not answer provider messages.
    internal func silenceProvider(_ silent: Bool) {
        providerSilent = silent
    }

    // MARK: Internals

    private func begin(_ id: UUID) {
        running[id] = stored.first { $0.id == id }
        dates[id] = Date()
        sessionStarts[id] = Date()
        set(id, holdConnecting ? .connecting : .connected)
    }

    private func end(_ id: UUID) {
        running[id] = nil
        set(id, .disconnected)
    }

    private func set(_ id: UUID, _ status: VPNStatus) {
        statuses[id] = status
        sequence += 1
        events.continuation.yield(VPNStatusEvent(managerID: id, sequence: sequence, status: status))
    }
}
