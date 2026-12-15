// SPDX-License-Identifier: MIT

import Network
import Testing
import WGEXPairing

private struct PairingServiceTests {
    @Test
    func `bonjour type matches the Info.plist key`() {
        #expect(PairingService.bonjourType == "_wgex-pair._tcp")
    }

    /// An unauthenticated discovery hint only: the version is pinned by the QR or the local manual choice.
    @Test
    func `Bonjour metadata advertises version 2 only and carries no session ID`() {
        #expect(PairingBonjourMetadata.accepts(NWTXTRecord(["v": "2"])))
        #expect(!PairingBonjourMetadata.accepts(NWTXTRecord(["v": "2", "sid": "12345678-1234-1234-1234-123456789abc"])))
        #expect(!PairingBonjourMetadata.accepts(NWTXTRecord(["v": "1"])))
        #expect(!PairingBonjourMetadata.accepts(NWTXTRecord()))
    }
}
