// SPDX-License-Identifier: MIT
import Foundation
import Observation

/// Exporting one tunnel with its keys from the tunnel page: ask, then read the keys, then hand over. The keys are read
/// only after the person confirms, so backing out of the question reads nothing; the ``ExportModel`` that comes out holds
/// a one-use grant for exactly the confirmed purpose. Closing the flow (the sheet goes, the app leaves the foreground)
/// drops the model.
@MainActor @Observable
public final class TunnelExportFlow {
    public enum Phase: Equatable, Sendable {
        case idle
        /// The plain statement that the export holds the private key is on screen.
        case confirming(ExportModel.Purpose)
        case preparing
        /// A confirmed model waits for `takeGrant()`.
        case granted(ExportModel.Purpose)
        case failed
    }

    public private(set) var phase: Phase = .idle
    /// The purpose of the grant `takeGrant()` last handed out.
    public private(set) var lastPurpose: ExportModel.Purpose = .file
    @ObservationIgnored private let load: @MainActor () async throws -> ExportModel
    @ObservationIgnored private var model: ExportModel?
    /// Bumped by every confirm and close, so keys read for a closed or replaced request are thrown away.
    @ObservationIgnored private var generation = 0

    /// `load` reads the tunnel's keys and builds its export model; it runs only after a confirmation.
    public init(load: @escaping @MainActor () async throws -> ExportModel) {
        self.load = load
    }

    /// Opens the question; also the retry after a failure.
    public func request(_ purpose: ExportModel.Purpose) {
        switch phase {
        case .idle, .failed: phase = .confirming(purpose)
        case .confirming, .preparing, .granted: break
        }
    }

    /// The question was dismissed without confirming: nothing was read.
    public func cancelConfirmation() {
        if case .confirming = phase { phase = .idle }
    }

    /// Confirmed: reads the keys. Returns the work so a caller can wait for it.
    @discardableResult
    public func confirm() -> Task<Void, Never>? {
        guard case let .confirming(purpose) = phase else { return nil }
        phase = .preparing
        generation += 1
        let mine = generation
        return Task { @MainActor in
            do {
                let loaded = try await load()
                guard mine == generation, phase == .preparing else { return }
                loaded.request(purpose)
                loaded.confirm()
                model = loaded
                phase = .granted(purpose)
            } catch {
                if mine == generation, phase == .preparing { phase = .failed }
            }
        }
    }

    /// The confirmed model, once; the flow is idle again afterwards.
    public func takeGrant() -> ExportModel? {
        guard case let .granted(purpose) = phase else { return nil }
        lastPurpose = purpose
        defer { model = nil; phase = .idle }
        return model
    }

    /// Drops anything read and starts over.
    public func close() {
        generation += 1
        model?.cancel()
        model = nil
        phase = .idle
    }
}

/// Keeps the screen awake while a QR code is shown and puts the setting back when it is not. The system decides the
/// brightness: nothing here changes it.
@MainActor
public final class ScreenAwakeHold {
    private let read: @MainActor () -> Bool
    private let write: @MainActor (Bool) -> Void
    private var saved: Bool?

    public init(read: @escaping @MainActor () -> Bool, write: @escaping @MainActor (Bool) -> Void) {
        self.read = read
        self.write = write
    }

    public var isHolding: Bool {
        saved != nil
    }

    public func acquire() {
        guard saved == nil else { return }
        saved = read()
        write(true)
    }

    public func release() {
        guard let previous = saved else { return }
        saved = nil
        write(previous)
    }
}
