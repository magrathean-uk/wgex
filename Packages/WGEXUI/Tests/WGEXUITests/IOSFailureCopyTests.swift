// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
@testable import WGEXUI

private struct IOSFailureCopyTests {
    @Test
    func `a refused permission says what WGEX needs and how to go on`() {
        let text = IOSFailureCopy.startFailure(.permissionDenied)
        #expect(text == IOSFailureCopy.permissionNeeded)
        #expect(text.contains("permission to add VPN configurations") && text.contains("Try again"))
    }

    @Test(arguments: ["00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"])
    func `a missing profile gives the settings advice whatever its identifier`(_ text: String) throws {
        let id = try #require(UUID(uuidString: text))
        #expect(IOSFailureCopy.startFailure(.profileNotFound(id))
            == "The tunnel could not start. Its settings need attention. Review the tunnel and save it again.")
    }

    @Test
    func `every start failure is plain text with the category only, no code and no identifier`() {
        let errors: [TunnelError] = [
            .secretsUnavailable, .invalidConfiguration(.invalidProfile), .profileNotFound(UUID()), .timedOut,
            .engine(code: -7), .backendUnavailable, .cancelled, .busy,
        ]
        for error in errors {
            let text = IOSFailureCopy.startFailure(error)
            #expect(text.hasPrefix("The tunnel could not start."))
            #expect(!text.contains("-7") && !text.contains("engine error"))
        }
        #expect(Set(errors.map(IOSFailureCopy.startFailure)).count >= 5)
    }
}
