// SPDX-License-Identifier: MIT
import Foundation
import Observation

/// The steps of exporting every tunnel on a phone or tablet: ask, prepare, hand over, clean up. Nothing is read or
/// written until the person confirms, backing out of the question starts nothing, and a failure leaves a way to ask again.
@MainActor @Observable
public final class ArchiveExportFlow {
    public enum Phase: Equatable, Sendable {
        case idle
        /// The plain statement that the archive holds private keys is on screen.
        case confirming
        case preparing
        /// The archive exists at this URL until `close()`.
        case ready(URL)
        case failed
    }

    public private(set) var phase: Phase = .idle
    @ObservationIgnored private let prepare: @MainActor () async throws -> URL
    @ObservationIgnored private let discard: @MainActor (URL) -> Void
    /// The share sheet for the current archive is on screen.
    @ObservationIgnored private var handedOver = false
    /// Bumped by every start and close, so an archive finished for a closed or replaced request is thrown away.
    @ObservationIgnored private var generation = 0

    /// `prepare` makes the archive and returns where it is; `discard` removes it (and anything made beside it).
    public init(prepare: @escaping @MainActor () async throws -> URL, discard: @escaping @MainActor (URL) -> Void) {
        self.prepare = prepare
        self.discard = discard
    }

    public var isPreparing: Bool {
        phase == .preparing
    }

    /// Opens the question. Also the retry path after a failure.
    public func request() {
        switch phase {
        case .idle, .failed: phase = .confirming
        case .confirming, .preparing, .ready: break
        }
    }

    /// The question was dismissed without confirming.
    public func cancelConfirmation() {
        if phase == .confirming { phase = .idle }
    }

    /// Confirmed: prepares the archive. Returns the work so a caller can wait for it.
    @discardableResult
    public func confirm() -> Task<Void, Never>? {
        guard phase == .confirming else { return nil }
        phase = .preparing
        generation += 1
        let mine = generation
        return Task { @MainActor in
            do {
                let url = try await prepare()
                if mine == generation, phase == .preparing {
                    phase = .ready(url)
                } else {
                    discard(url)
                }
            } catch {
                if mine == generation, phase == .preparing { phase = .failed }
            }
        }
    }

    /// The share sheet or the page closed: the archive is removed and the flow starts over.
    public func close() {
        generation += 1
        if case let .ready(url) = phase { discard(url) }
        handedOver = false
        phase = .idle
    }

    /// The share sheet appeared with the archive.
    public func sheetAppeared() {
        if case .ready = phase { handedOver = true }
    }

    /// The page went away: an archive still being prepared is thrown away when it is done, and one that finished before the
    /// share sheet appeared is thrown away now. One in the share sheet stays until the sheet closes.
    public func leavePage() {
        if handedOver { return }
        close()
    }
}
