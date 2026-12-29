// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal
import WGEXDaemonProtocol

/// Startup outlasted every attempt of `observe`. Reported as `recovering`.
internal struct CLIObservationExhausted: Error {}

extension WGEXCLICore {
    /// Attempts a status read may take while startup restores the policy: the daemon holds each one up to 3 s, then answers
    /// `recovering`, so the CLI reaches the run's first publication (DEC-011) or reports recovery within about 12 s.
    private static let startupAttempts = 4

    /// The status with its telemetry, read again while the daemon answers `recovering` at startup.
    internal func observe() async throws -> StatusTelemetry {
        var attempt = 1
        while true {
            do { return try await client.statusTelemetry() } catch DaemonError.recovering {
                guard attempt < Self.startupAttempts else { throw CLIObservationExhausted() }
                attempt += 1
            }
        }
    }
}
