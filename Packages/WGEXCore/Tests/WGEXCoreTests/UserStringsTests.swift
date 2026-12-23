// SPDX-License-Identifier: MIT
import Foundation
import Testing
import WGEXCore

private struct UserStringsTests {
    @Test(arguments: ConfigDiagnostic.Code.allCases)
    func `every diagnostic has catalogue copy and round trips`(code: ConfigDiagnostic.Code) throws {
        let value = ConfigDiagnostic(severity: .warning, code: code, line: 7)
        #expect(!value.message.isEmpty)
        #expect(UserStrings.diagnosticCatalogue[code] == value.message)
        #expect(!value.message.lowercased().contains("always " + "protected"))
        #expect(try JSONDecoder().decode(ConfigDiagnostic.self, from: JSONEncoder().encode(value)) == value)
        let error = ConfigValidationError(diagnostics: [value])
        #expect(try JSONDecoder().decode(ConfigValidationError.self, from: JSONEncoder().encode(error)) == error)
    }

    @Test
    func `state names make bounded claims`() {
        #expect([
            UserStrings.protected,
            UserStrings.unprotected,
            UserStrings.unknown,
        ] == [
            "Protected",
            "Unprotected",
            "Unknown",
        ])
    }
}
