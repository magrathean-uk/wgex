// SPDX-License-Identifier: MIT

// No platform guard: the Mac and the iPhone and iPad About pages show the same version line (SPEC 8.5, 10).
import Foundation

package nonisolated enum AboutText {
    /// "Version 1.2 (45)", or the Development fallback when the bundle has no version.
    package static func versionLine(_ info: [String: Any]?) -> String {
        let version = (info?["CFBundleShortVersionString"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? MacStrings.versionDevelopment
        guard let build = (info?["CFBundleVersion"] as? String).flatMap({ $0.isEmpty ? nil : $0 }) else {
            return MacStrings.version + version
        }
        return MacStrings.versionWithBuild(version, build)
    }

    /// Info key the build writes from `Packages/WGEXEngine/Binary/provenance.json` (`engine_commit`, shortened).
    package static let engineRevisionKey = "WGEXEngineRevision"
    package static let engineRevisionMissing = "Not recorded in this build"

    /// The engine revision this build records, or an explicit statement that it records none.
    package static func engineRevision(_ info: [String: Any]?) -> String {
        let value = (info?[engineRevisionKey] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let value, !value.isEmpty else { return engineRevisionMissing }
        return value
    }
}
