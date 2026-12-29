// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    @testable import WGEXUI

    /// Records every `scutil` call and answers from a script. Synthetic output only; nothing is run.
    private final class ScriptedScutil: ScutilRunning, @unchecked Sendable {
        private let lock = NSLock()
        private var seen: [[String]] = []
        var list: String?
        var shows: [String: String] = [:]

        var calls: [[String]] { lock.withLock { seen } }

        func run(arguments: [String]) async throws -> String {
            lock.withLock { seen.append(arguments) }
            struct Unavailable: Error {}
            if arguments == ["--nc", "list"] {
                guard let list else { throw Unavailable() }
                return list
            }
            guard arguments.count == 3, let show = shows[arguments[2]] else { throw Unavailable() }
            return show
        }
    }

    private enum Scutil {
        static let home = "AAAAAAAA-0000-4000-8000-000000000001"
        static let full = "AAAAAAAA-0000-4000-8000-000000000002"
        static let other = "BBBBBBBB-0000-4000-8000-000000000010"

        static func line(_ state: String, _ id: String, app: String, name: String) -> String {
            "* (\(state))      \(id) VPN (\(app)) \"\(name)\"      [VPN:\(app)]"
        }

        static func list(_ lines: String...) -> String {
            (["Available network connection services in the current set (*=enabled):"] + lines).joined(separator: "\n")
        }

        static func show(onDemand: String) -> String {
            """
            VPN <dictionary> {
              NEProviderBundleIdentifier : com.wireguard.macos.network-extension
              OnDemandEnabled : \(onDemand)
            }
            """
        }
    }

    /// The `scutil` scan of the migration check, against scripted synthetic output.
    @MainActor @Suite(.timeLimit(.minutes(1)))
    private struct MacMigrationScanTests {
        private func scanned(_ runner: ScriptedScutil) async -> MigrationScanResult {
            await ScutilNCScanner(runner: runner).scan()
        }

        @Test func `a connected official tunnel is named and show runs only for official services`() async {
            let runner = ScriptedScutil()
            runner.list = Scutil.list(
                Scutil.line("Connected", Scutil.home, app: "com.wireguard.macos", name: "home-split"),
                Scutil.line("Disconnected", Scutil.full, app: "com.wireguard.macos", name: "home-full"),
                Scutil.line("Connected", Scutil.other, app: "com.example.othervpn", name: "Other VPN"),
            )
            runner.shows = [Scutil.home: Scutil.show(onDemand: "FALSE"), Scutil.full: Scutil.show(onDemand: "FALSE")]
            guard case let .scanned(scan) = await scanned(runner) else { Issue.record("not scanned"); return }
            #expect(scan.verdict == .tunnelActive)
            #expect(scan.activeOfficial.map(\.name) == ["home-split"])
            #expect(scan.otherActiveVPNs.map(\.name) == ["Other VPN"])
            #expect(runner.calls == [["--nc", "list"], ["--nc", "show", Scutil.home], ["--nc", "show", Scutil.full]])
        }

        @Test func `the scan only ever lists and shows, never changes another app's VPN`() async {
            let runner = ScriptedScutil()
            runner.list = Scutil.list(Scutil.line("Connected", Scutil.home, app: "com.wireguard.macos", name: "home-split"))
            runner.shows = [Scutil.home: Scutil.show(onDemand: "TRUE")]
            _ = await scanned(runner)
            for call in runner.calls {
                #expect(call.first == "--nc")
                #expect(["list", "show"].contains(call[1]))
                #expect(!call.contains { ["start", "stop", "disconnect", "select", "set", "remove"].contains($0) })
            }
            #expect(MacScutilRunner.isAllowed(["--nc", "list"]))
            #expect(MacScutilRunner.isAllowed(["--nc", "show", Scutil.home]))
            for refused in [
                ["--nc", "stop", Scutil.home],
                ["--nc", "show", "not-a-uuid"],
                ["--nc", "show"],
                ["-w"],
                [],
                ["--nc", "list", "x"],
            ] {
                #expect(!MacScutilRunner.isAllowed(refused), "\(refused)")
            }
        }

        @Test func `everything down with On-Demand off is clear, armed is not`() async {
            let runner = ScriptedScutil()
            runner.list = Scutil.list(
                Scutil.line("Disconnected", Scutil.home, app: "com.wireguard.macos", name: "home-split"),
                Scutil.line("Disconnected", Scutil.full, app: "com.wireguard.macos", name: "home-full"),
            )
            runner.shows = [Scutil.home: Scutil.show(onDemand: "FALSE"), Scutil.full: Scutil.show(onDemand: "FALSE")]
            guard case let .scanned(clear) = await scanned(runner) else { Issue.record("not scanned"); return }
            #expect(clear.verdict == .clear)
            runner.shows[Scutil.full] = Scutil.show(onDemand: "TRUE")
            guard case let .scanned(armed) = await scanned(runner) else { Issue.record("not scanned"); return }
            #expect(armed.verdict == .onDemandArmed)
            #expect(armed.armedOfficial.map(\.name) == ["home-full"])
        }

        @Test func `a failed show is unverified and a failed list is unavailable`() async {
            let runner = ScriptedScutil()
            runner.list = Scutil.list(Scutil.line("Disconnected", Scutil.home, app: "com.wireguard.macos", name: "home-split"))
            guard case let .scanned(partial) = await scanned(runner) else { Issue.record("not scanned"); return }
            #expect(partial.verdict == .unverified)
            runner.list = nil
            #expect(await scanned(runner) == .unavailable)
        }

        @Test func `no official services at all is clear`() async {
            let runner = ScriptedScutil()
            runner.list = Scutil.list(Scutil.line("Disconnected", Scutil.other, app: "com.example.othervpn", name: "Other VPN"))
            guard case let .scanned(scan) = await scanned(runner) else { Issue.record("not scanned"); return }
            #expect(scan.verdict == .clear)
            #expect(runner.calls == [["--nc", "list"]])
        }

        // MARK: Identity gaps (N1)

        @Test func `the list tag alone names the official app, so its On-Demand is read`() async {
            let runner = ScriptedScutil()
            runner.list = Scutil.list("* (Disconnected)      \(Scutil.home) VPN \"home\"      [VPN:com.wireguard.macos]")
            runner.shows = [Scutil.home: Scutil.show(onDemand: "TRUE")]
            guard case let .scanned(scan) = await scanned(runner) else { Issue.record("not scanned"); return }
            #expect(scan.verdict == .onDemandArmed)
            #expect(scan.armedOfficial.map(\.name) == ["home"])
        }

        @Test func `a VPN no signal names, whose show failed, is unverified and never clear`() async {
            let runner = ScriptedScutil()
            runner.list = Scutil.list("* (Connected)      \(Scutil.other) VPN \"mystery\"")
            guard case let .scanned(scan) = await scanned(runner) else { Issue.record("not scanned"); return }
            #expect(scan.verdict == .unverified)
            #expect(scan.otherActiveVPNs.isEmpty)
            #expect(runner.calls == [["--nc", "list"], ["--nc", "show", Scutil.other]])
            runner.shows = [Scutil.other: "VPN <dictionary> {\n  NEProviderBundleIdentifier : com.example.othervpn.network-extension\n}"]
            guard case let .scanned(named) = await scanned(runner) else { Issue.record("not scanned"); return }
            #expect(named.verdict == .clear && named.otherActiveVPNs.map(\.name) == ["mystery"])
        }

        @Test func `output without the list header is unavailable, not clear`() async {
            let runner = ScriptedScutil()
            runner.list = ""
            #expect(await scanned(runner) == .unavailable)
            runner.list = "something else entirely\n"
            #expect(await scanned(runner) == .unavailable)
            runner.list = Scutil.list()
            guard case let .scanned(none) = await scanned(runner) else { Issue.record("not scanned"); return }
            #expect(none.verdict == .clear)
        }

        @Test func `no further lookup starts once the deadline has passed`() async throws {
            /// Holds the first `show` past the deadline, whatever its task is told.
            actor Held: ScutilRunning {
                private(set) var shows = 0
                private var gate: CheckedContinuation<Void, Never>?
                private let list: String

                init(list: String) { self.list = list }

                func run(arguments: [String]) async throws -> String {
                    if arguments == ["--nc", "list"] { return list }
                    shows += 1
                    if shows == 1 { await withCheckedContinuation { gate = $0 } }
                    return ""
                }

                func release() { gate?.resume(); gate = nil }
            }
            let runner = Held(list: Scutil.list(
                "* (Connected)      \(Scutil.other) VPN \"first\"", "* (Connected)      \(Scutil.full) VPN \"second\"",
            ))
            let result = await ScutilNCScanner(runner: runner, deadline: .milliseconds(200)).scan()
            #expect(result == .unavailable)
            await runner.release()
            try await Task.sleep(for: .milliseconds(200))
            #expect(await runner.shows == 1)
        }

        @Test func `one deadline covers the whole scan`() async {
            // The runner never answers within the test; a result can only be the deadline's.
            struct Stuck: ScutilRunning {
                func run(arguments _: [String]) async throws -> String {
                    try await Task.sleep(for: .seconds(60))
                    return ""
                }
            }
            let result = await ScutilNCScanner(runner: Stuck(), deadline: .milliseconds(200)).scan()
            #expect(result == .unavailable)
        }
    }
#endif
