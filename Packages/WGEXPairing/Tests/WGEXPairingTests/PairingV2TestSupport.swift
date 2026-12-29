// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation
import Testing
import WGEXCore
@testable import WGEXPairing

/// A store that remembers what it saved, so overwrite review and PSK custody can be checked end to end.
/// Key material is reduced to SHA-256 fingerprints inside the store call and never leaves it in the clear.
package actor RecordingPairingSink: PairingProfileSink {
    package private(set) var stores = 0
    package private(set) var containsCalls = 0
    package private(set) var overwriteRequests = 0
    package private(set) var storedKeys: Set<PublicKey> = []
    package private(set) var pskFingerprints: [PublicKey: Data] = [:]
    package private(set) var peerFlags: [PublicKey: Bool] = [:]
    private var allowOverwrite = false
    private var failStorage = false
    private var scriptedExists: [Bool] = []
    private var storeHook: (@Sendable () async -> Void)?

    package init() {}

    package func configure(allowOverwrite: Bool = false, failStorage: Bool = false, scriptedExists: [Bool] = []) {
        self.allowOverwrite = allowOverwrite; self.failStorage = failStorage; self.scriptedExists = scriptedExists
    }

    package func setStoreHook(_ hook: (@Sendable () async -> Void)?) {
        storeHook = hook
    }

    package func contains(publicKey: PublicKey) -> Bool {
        containsCalls += 1
        return scriptedExists.isEmpty ? storedKeys.contains(publicKey) : scriptedExists.removeFirst()
    }

    package func confirmOverwrite(_: TunnelProfile) -> Bool {
        overwriteRequests += 1; return allowOverwrite
    }

    package func store(_ configuration: consuming ParsedConfiguration) async throws {
        await storeHook?()
        if failStorage {
            throw PairingError.storageFailed
        }
        let fingerprints = try pairingPSKFingerprints(configuration)
        stores += 1; storedKeys.insert(configuration.profile.interface.publicKey)
        pskFingerprints = fingerprints
        peerFlags = Dictionary(uniqueKeysWithValues: configuration.profile.peers.map { ($0.publicKey, $0.hasPresharedKey) })
    }
}

/// SHA-256 of each peer's PSK bytes, keyed by peer public key; peers without a PSK are absent.
package func pairingPSKFingerprints(_ configuration: borrowing ParsedConfiguration) throws -> [PublicKey: Data] {
    var result: [PublicKey: Data] = [:]
    for peer in configuration.profile.peers {
        guard let reference = configuration.profile.secrets.presharedKeys[peer.publicKey] else { continue }
        result[peer.publicKey] = try configuration.secrets.withKey(reference) { Data(SHA256.hash(data: $0)) }
    }
    return result
}

/// Both v2 actors over an in-memory link. QR mode pins the sender to the TV's current invitation via the real QR text.
package struct PairingRig: Sendable {
    package let tv: PairingSession
    package let sender: PairingSender
    package let tvWire: InMemoryPairingTransport
    package let senderWire: InMemoryPairingTransport
    package let sink: RecordingPairingSink
    package let advertisement: TestAdvertisement
    package let clock: TestPairingClock
    package let mode: PairingMode
    /// Replaces `tvWire` as the TV's transport, for a wrapper that holds a call back.
    package var tvOverride: (any PairingTransport)?

    package static func make(
        mode: PairingMode = .qr, sink: RecordingPairingSink = RecordingPairingSink(), clock: TestPairingClock = TestPairingClock(),
    ) async throws -> Self {
        let advertisement = TestAdvertisement()
        let tv = try PairingSession(mode: mode, sink: sink, clock: clock, advertiser: advertisement)
        return try await make(tv: tv, sink: sink, clock: clock, advertisement: advertisement)
    }

    /// A fresh sender and link against an existing TV session, pinned to its current QR.
    package static func make(
        tv: PairingSession, sink: RecordingPairingSink, clock: TestPairingClock, advertisement: TestAdvertisement = TestAdvertisement(),
    ) async throws -> Self {
        let pin = try await tv.qrText.map { try PairingQRCodec.decode($0) }
        let (tvWire, senderWire) = InMemoryPairingTransport.pair()
        return Self(
            tv: tv, sender: PairingSender(pin: pin, clock: clock), tvWire: tvWire, senderWire: senderWire,
            sink: sink, advertisement: advertisement, clock: clock, mode: tv.mode,
        )
    }

    package func start() async throws {
        try await tv.start(transport: tvOverride ?? tvWire); try await sender.start(transport: senderWire)
    }

    /// Through the encapsulation: the TV has spent its invitation and committed to its SAS nonce.
    package func establish() async throws {
        try await start()
        try await tv.advance()
        if mode == .manual {
            #expect(await tv.state == .awaitingKeyCommitAck)
            try await sender.advance(); #expect(await sender.state == .awaitingReveal)
            try await tv.advance()
        }
        #expect(await tv.state == .awaitingEncapsulation)
        try await sender.advance(); #expect(await sender.state == .awaitingSASCommit)
        try await tv.advance(); #expect(await tv.state == .awaitingSASCommit)
    }

    /// Through both SAS reveals: both screens show the same six digits.
    package func handshake(expectedAttempt: Int = 1) async throws {
        try await establish()
        try await sender.advance(); #expect(await sender.state == .awaitingSASReveal)
        try await tv.advance(); #expect(await tv.state == .awaitingSASReveal)
        try await tv.advance(); #expect(await tv.state == .awaitingConfirmation)
        try await sender.advance(); #expect(await sender.state == .awaitingTVConfirmation)
        let sas = try #require(await tv.shortAuthenticationString)
        #expect(sas.utf8.count == 6 && sas.utf8.allSatisfy { (48 ... 57).contains($0) })
        #expect(await sender.shortAuthenticationString == sas)
        #expect(await tv.attempts == expectedAttempt)
    }

    /// The TV user accepts, then the sender user; the sender may seal only after this.
    package func confirm() async throws {
        let sas = try #require(await tv.shortAuthenticationString)
        try await tv.confirmSAS(sas, accepted: true); #expect(await tv.state == .awaitingSenderConfirmation)
        try await sender.advance(); #expect(await sender.state == .awaitingLocalConfirmation)
        try await sender.confirmSAS(sas, accepted: true); #expect(await sender.state == .readyToSeal)
        try await tv.advance(); #expect(await tv.state == .awaitingProfile)
    }

    /// Seal, store and acknowledge.
    package func transfer(_ name: String = "ipv6-dual-stack.conf") async throws {
        try await sender.sendProfile(PairingFixtures.profile(name)); #expect(await sender.state == .awaitingReceipt)
        try await tv.advance(); #expect(await tv.state == .completed)
        try await sender.advance(); #expect(await sender.state == .completed)
    }

    package func cancel() async {
        await tv.cancel(); await sender.cancel()
    }
}

/// Polls an actor-isolated condition that an autonomous timer task will make true.
package func eventually(_ condition: @Sendable () async -> Bool) async -> Bool {
    for _ in 0 ..< 2000 {
        if await condition() {
            return true
        }
        try? await Task.sleep(for: .milliseconds(1))
    }
    return false
}

/// Replaces every frame of `kind` that crosses a link with one whose decoded fields `transform` has edited.
package func pairingRewrite(
    _ kind: PairingMessage.Kind, _ transform: @escaping @Sendable (inout [Data]) -> Void,
) -> InMemoryPairingTransport.Hook {
    { frame in
        guard let message = try? PairingMessage.decode(PairingFrame.decode(frame)), message.kind == kind else { return .pass }
        var fields = message.fields; transform(&fields)
        guard let replacement = try? PairingFrame.encode(PairingMessage(kind, fields).encoded()) else { return .pass }
        return .substitute(replacement)
    }
}
