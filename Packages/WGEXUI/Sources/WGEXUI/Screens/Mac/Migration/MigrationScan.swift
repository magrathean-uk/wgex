// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import WGEXCore

    /// Runs `/usr/sbin/scutil` with fixed arguments and returns its standard output. The app supplies the real runner
    /// (`MacScutilRunner`); tests supply a fake. A runner throws on a missing binary, a non-zero exit, a timeout or output
    /// over `ScutilNCParser.maximumInputBytes`; the scanner treats every throw as "could not look".
    public nonisolated protocol ScutilRunning: Sendable {
        func run(arguments: [String]) async throws -> String
    }

    /// What one look at the Mac's VPN services found.
    public nonisolated enum MigrationScanResult: Sendable, Equatable {
        case scanned(MigrationVPNScan)
        /// `scutil` could not be run or its list could not be read. Treated as `unverified` by the flow.
        case unavailable
    }

    /// `scutil --nc list`, then `scutil --nc show <id>` for each official WireGuard service (and for a VPN service whose
    /// owner the list did not name), classified by `OfficialWireGuardDetector`. Read-only: it never starts, stops or edits
    /// another app's VPN.
    public nonisolated struct ScutilNCScanner: Sendable {
        private let runner: any ScutilRunning
        private let ignoredBundleIDs: Set<String>

        private let deadline: Duration

        /// `deadline` bounds the whole look (the list and every show), not each `scutil` call.
        public init(runner: any ScutilRunning, ignoredBundleIDs: Set<String> = [], deadline: Duration = .seconds(10)) {
            self.runner = runner; self.ignoredBundleIDs = ignoredBundleIDs; self.deadline = deadline
        }

        /// One look, cut off at the deadline: a stuck `scutil` reads as "could not look", never as a hang behind a spinner.
        /// A look that ran out of time starts no further call.
        public func scan() async -> MigrationScanResult {
            let race = ScanRace()
            return await withCheckedContinuation { continuation in
                race.install(continuation)
                let looking = Task { await look() }
                let wait = deadline
                let timer = Task {
                    try? await Task.sleep(for: wait)
                    guard !Task.isCancelled else { return }
                    looking.cancel()
                    race.finish(.unavailable)
                }
                Task {
                    await race.finish(looking.value)
                    timer.cancel()
                }
            }
        }

        /// First result wins; the other is dropped.
        private final class ScanRace: @unchecked Sendable {
            private let lock = NSLock()
            private var continuation: CheckedContinuation<MigrationScanResult, Never>?

            func install(_ continuation: CheckedContinuation<MigrationScanResult, Never>) {
                lock.withLock { self.continuation = continuation }
            }

            func finish(_ result: MigrationScanResult) {
                let taken = lock.withLock { () -> CheckedContinuation<MigrationScanResult, Never>? in
                    defer { continuation = nil }
                    return continuation
                }
                taken?.resume(returning: result)
            }
        }

        private func look() async -> MigrationScanResult {
            // A list without its header line is not a list: empty output is "could not look", never "clear".
            guard let listText = try? await runner.run(arguments: ["--nc", "list"]),
                  listText.contains(Self.listHeader) else { return .unavailable }
            var list = ScutilNCParser.parseList(listText)
            for index in list.services.indices where Self.needsShow(list.services[index]) {
                guard !Task.isCancelled else { return .unavailable }
                // A failed show leaves that service's on-demand state unknown, which the detector reports as unverified.
                guard let show = try? await runner.run(arguments: ["--nc", "show", list.services[index].id]) else { continue }
                list.services[index] = list.services[index].applying(show: show)
            }
            guard !Task.isCancelled else { return .unavailable }
            return .scanned(OfficialWireGuardDetector.scan(list, ignoredBundleIDs: ignoredBundleIDs))
        }

        private static let listHeader = "Available network connection services"

        private static func needsShow(_ service: NCService) -> Bool {
            OfficialWireGuardIdentity.isOfficialMac(service) || OfficialWireGuardIdentity.isUnidentifiedVPN(service)
        }
    }

    /// Names for the screen: the first three, then "and N more".
    public nonisolated enum MigrationNames {
        public static func list(_ names: [String]) -> String {
            let shown = names.prefix(3).map { $0.isEmpty ? MigrationCopy.unnamedTunnel : $0 }
            let extra = names.count - shown.count
            if extra > 0 { return shown.joined(separator: ", ") + MigrationCopy.andMore(extra) }
            switch shown.count {
            case 0: return ""
            case 1: return shown[0]
            default: return shown.dropLast().joined(separator: ", ") + MigrationCopy.and + shown[shown.count - 1]
            }
        }
    }
#endif
