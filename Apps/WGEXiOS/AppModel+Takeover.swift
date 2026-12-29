// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
import Foundation
import Network
import NetworkExtension
import Synchronization
import WGEXCore
import WGEXNEClient
import WGEXUI

/// What the takeover check reads from the system. Tests substitute fixed values.
internal nonisolated struct TakeoverInputs: Sendable {
    /// WGEX's own configurations as the system reports them.
    internal var readings: @Sendable () async -> [IOSVPNTakeover.Reading]
    /// A hint that some VPN-like interface is up, read from the network path once.
    internal var otherVPNSeemsActive: @Sendable () async -> Bool

    /// The fixture backend has no system configurations to read.
    internal static let none = TakeoverInputs(readings: { [] }, otherVPNSeemsActive: { false })

    internal static let system = TakeoverInputs(readings: Self.systemReadings, otherVPNSeemsActive: Self.pathHint)

    /// Only WGEX's own configurations can be read; another app's never are (docs/design/migration.md 3.1).
    private static func systemReadings() async -> [IOSVPNTakeover.Reading] {
        guard let managers = try? await NETunnelProviderManager.loadAllFromPreferences() else { return [] }
        return managers.compactMap { manager in
            guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
                  let data = proto.providerConfiguration?["wgex.configuration"] as? Data,
                  let configuration = try? JSONDecoder().decode(ProtocolConfiguration.self, from: data)
            else { return nil }
            return IOSVPNTakeover.Reading(
                profileID: configuration.profileID, isEnabled: manager.isEnabled,
                isOnDemandEnabled: manager.isOnDemandEnabled, status: Self.status(manager.connection.status),
            )
        }
    }

    private static func status(_ status: NEVPNStatus) -> IOSVPNTakeover.Status {
        switch status {
        case .invalid: .invalid
        case .disconnected: .disconnected
        case .connecting: .connecting
        case .connected: .connected
        case .reasserting: .reasserting
        case .disconnecting: .disconnecting
        @unknown default: .invalid
        }
    }

    /// The path's first report: the same hint the setup step uses, and as unreliable.
    private static func pathHint() async -> Bool {
        await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            let monitor = NWPathMonitor()
            let once = Mutex<CheckedContinuation<Bool, Never>?>(continuation)
            monitor.pathUpdateHandler = { path in
                let seems = IOSVPNHint.seemsActive(
                    interfaceNames: path.availableInterfaces.map(\.name), usesOtherInterface: path.usesInterfaceType(.other),
                )
                monitor.cancel()
                once.withLock { current in
                    current?.resume(returning: seems)
                    current = nil
                }
            }
            monitor.start(queue: DispatchQueue(label: "wgex.takeover.path"))
        }
    }
}

internal extension AppModel {
    /// Reads the system and sets or clears the notice. Called on foreground and on every status or configuration change, so
    /// calls are coalesced: at most one read per `takeoverCoalescing` (500 ms), and callers arriving while one is waiting
    /// share it. A read starts at once when none ran in the last interval.
    func checkTakeover() async {
        if let waiting = watch.takeoverPending {
            await waiting.value
            return
        }
        let interval = watch.takeoverCoalescing
        let wait = watch.lastTakeoverRead.map { interval - $0.duration(to: .now) } ?? .zero
        guard wait > .zero else {
            await readTakeover()
            return
        }
        let task = Task { @MainActor in
            try? await Task.sleep(for: wait)
            watch.takeoverPending = nil
            await readTakeover()
        }
        watch.takeoverPending = task
        await task.value
    }

    private func readTakeover() async {
        watch.lastTakeoverRead = .now
        watch.takeoverEpoch &+= 1
        let epoch = watch.takeoverEpoch
        guard backend != nil, !restorationPending else {
            if takeoverNotice != nil { watch.takeoverNotice = nil }
            return
        }
        let readings = await takeoverInputs.readings()
        let hint = await takeoverInputs.otherVPNSeemsActive()
        // A newer read began during these waits: what this one saw is older, and nothing would correct it afterwards.
        guard epoch == watch.takeoverEpoch else { return }
        let notice = IOSVPNTakeover.notice(
            readings: readings, userWanted: manualStopRequested ? nil : requestedProfileID, otherVPNSeemsActive: hint,
            knownIDs: profiles.map(\.id), appIsChangingTunnel: isBusy || applyingProfileID != nil,
        )
        if notice != takeoverNotice { watch.takeoverNotice = notice }
    }

    /// Checks now, then again on each VPN status and configuration change, until cancelled. No timers.
    func watchTakeover() async {
        // Changes that arrive while a check waits or reads collapse into one more check.
        let changes = AsyncStream<Void>(bufferingPolicy: .bufferingNewest(1)) { continuation in
            let center = NotificationCenter.default
            let tokens = [Notification.Name.NEVPNStatusDidChange, .NEVPNConfigurationChange].map { name in
                center.addObserver(forName: name, object: nil, queue: .main) { _ in continuation.yield() }
            }
            let box = ObserverBox(tokens)
            continuation.onTermination = { _ in box.removeAll() }
        }
        await checkTakeover()
        for await _ in changes {
            if Task.isCancelled { break }
            await checkTakeover()
        }
    }
}

private final nonisolated class ObserverBox: @unchecked Sendable {
    private let tokens: [any NSObjectProtocol]
    init(_ tokens: [any NSObjectProtocol]) { self.tokens = tokens }
    func removeAll() { tokens.forEach { NotificationCenter.default.removeObserver($0) } }
}
