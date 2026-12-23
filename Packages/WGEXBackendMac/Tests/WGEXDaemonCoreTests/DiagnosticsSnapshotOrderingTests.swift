// SPDX-License-Identifier: MIT
#if os(macOS)
    import Foundation
    import Testing
    @testable import WGEXDaemonCore
    import WGEXDaemonDiagnostics
    import WGEXDaemonProtocol
    import WGEXDiagnostics

    private struct DiagnosticsSnapshotOrderingTests {
        private struct ToolError: Error { let text = "tool-error-detail /private/path 10.9.8.7" }

        private static let request = DiagnosticsRequest(includeLogs: false, since: nil, profileIDs: [])

        /// PF failure, an oversized PF section and an unreadable snapshot each yield a labelled archive without raw tool text.
        @Test(arguments: [
            ("failed", "pf: unavailable (tool-failed)"),
            ("oversized", "pf: unavailable (too-large)"),
            ("unreadable", "pf: unavailable (unreadable)"),
        ])
        func `unavailable PF or snapshot still yields an archive and skips routes and DNS`(kind: String, note: String) async throws {
            let trace = HostTrace()
            let leak = "pf-stdout-detail"
            let adapter = DaemonDiagnosticsAdapter.system(snapshot: {
                if kind == "unreadable" { throw ToolError() }
                return try await DaemonSystemSnapshot.collect(packetFilter: {
                    try trace.record("pf")
                    return PFCommandResult(
                        status: kind == "failed" ? 3 : 0,
                        stdout: kind == "oversized" ? String(repeating: "x", count: (1 << 20) + 1) : leak,
                    )
                }, routes: { try trace.record("routes"); return Data() }, dns: {
                    try trace.record("dns"); throw HostTestError.injected
                })
            })
            let bundle = try await adapter.bundle(Self.request, visibleProfileIDs: [])
            let text = String(decoding: bundle.archive, as: UTF8.self)
            #expect(text.contains("\"partial\":true"))
            #expect(text.contains(note))
            #expect(!text.contains(leak) && !text.contains("tool-error-detail") && !text.contains("10.9.8.7"))
            #expect(!text.contains(String(repeating: "x", count: 64)))
            #expect(trace.calls == (kind == "unreadable" ? [] : ["pf"]))
        }

        @Test
        func `a cancelled snapshot cancels the export instead of producing an archive`() async {
            let adapter = DaemonDiagnosticsAdapter.system(snapshot: { throw CancellationError() })
            await #expect(throws: CancellationError.self) { try await adapter.bundle(Self.request, visibleProfileIDs: []) }
        }

        @Test
        func `a failed redaction setup collects nothing and exports only a manifest that names it`() async throws {
            let trace = HostTrace()
            let adapter = DaemonDiagnosticsAdapter.system(snapshot: { try trace.record("snapshot"); throw ToolError() })
            adapter.recordEngine("engine-line-detail", date: Date(), profileID: nil)
            adapter.disableExports()
            let request = DiagnosticsRequest(includeLogs: true, since: nil, profileIDs: [])
            let bundle = try await adapter.bundle(request, visibleProfileIDs: [])
            let text = String(decoding: bundle.archive, as: UTF8.self)
            #expect(trace.calls.isEmpty)
            #expect(text.contains("\"partial\":true"))
            for note in ["logs", "pf", "routes", "dns"] {
                #expect(text.contains("\(note): unavailable (stored-tunnel-or-key-unreadable)"))
            }
            #expect(!text.contains("engine-line-detail") && !text.contains("tool-error-detail"))
        }

        @Test
        func `available snapshot probes PF then routes then DNS`() async throws {
            let trace = HostTrace()
            _ = try await DaemonSystemSnapshot.collect(packetFilter: {
                try trace.record("pf"); return PFCommandResult()
            }, routes: { try trace.record("routes"); return Data() }, dns: { try trace.record("dns"); return "" })
            #expect(trace.calls == ["pf", "routes", "dns"])
        }

        @Test
        func `deallocated registry preparation retains the concrete sectionUnavailable error`() async throws {
            let harness = try ControllerHarness(), adapter = DaemonDiagnosticsAdapter()
            var registry: ProfileRegistry? = try ProfileRegistry(
                repository: DirectoryProfileRepository(directory: harness.directory), secrets: harness.store, bundles: harness.store,
            )
            let preparation = try #require(registry).diagnosticsPreparation(unavailable: adapter.sectionUnavailableFailure())
            registry = nil
            await #expect(throws: DiagnosticsError.sectionUnavailable) { try await preparation() }
        }
    }
#endif
