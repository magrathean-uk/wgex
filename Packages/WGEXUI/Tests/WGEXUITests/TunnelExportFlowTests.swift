// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXCore
import WGEXUI

/// Exporting one tunnel from its page: the keys are read only after the confirmation, a grant is used once and for the
/// confirmed purpose, and a closed or replaced request leaves nothing behind.
@MainActor
private struct TunnelExportFlowTests {
    private final class Loads {
        var count = 0
        var gate: CheckedContinuation<Void, Never>?
    }

    /// Reads that the test ends one at a time, in any order.
    private final class Reads {
        var pending: [CheckedContinuation<Void, any Error>] = []
    }

    private func flow(_ loads: Loads, fails: Bool = false, waits: Bool = false) -> TunnelExportFlow {
        TunnelExportFlow(load: {
            loads.count += 1
            if waits { await withCheckedContinuation { loads.gate = $0 } }
            if fails { throw ExportError.fileWriteFailed }
            return try ExportModel(parsed: EditorFixtures.parsed())
        })
    }

    @Test func `backing out of the question reads no keys`() {
        let loads = Loads()
        let flow = flow(loads)
        flow.request(.file)
        #expect(flow.phase == .confirming(.file))
        flow.cancelConfirmation()
        #expect(flow.phase == .idle)
        #expect(flow.confirm() == nil)
        #expect(loads.count == 0)
    }

    @Test func `a confirmed QR request hands over one grant for the QR only`() async throws {
        let loads = Loads()
        let flow = flow(loads)
        flow.request(.qr)
        await flow.confirm()?.value
        #expect(loads.count == 1)
        #expect(flow.phase == .granted(.qr))
        let model = try #require(flow.takeGrant())
        #expect(flow.lastPurpose == .qr)
        #expect(flow.phase == .idle)
        #expect(flow.takeGrant() == nil)
        #expect(throws: ExportError.confirmationRequired) { _ = try model.confirmedFileText() }
        _ = try model.confirmedQRPayload()
        #expect(throws: ExportError.confirmationRequired) { _ = try model.confirmedQRPayload() }
    }

    @Test func `closing while the keys are being read throws the result away`() async {
        let loads = Loads()
        let flow = flow(loads, waits: true)
        flow.request(.file)
        let work = flow.confirm()
        while loads.gate == nil { await Task.yield() }
        flow.close()
        loads.gate?.resume()
        await work?.value
        #expect(flow.phase == .idle)
        #expect(flow.takeGrant() == nil)
    }

    @Test(arguments: [false, true])
    func `a read that ends after its request was replaced changes nothing`(_ oldFails: Bool) async throws {
        let reads = Reads()
        let flow = TunnelExportFlow(load: {
            try await withCheckedThrowingContinuation { reads.pending.append($0) }
            return try ExportModel(parsed: EditorFixtures.parsed())
        })
        flow.request(.file)
        let old = flow.confirm()
        while reads.pending.count < 1 { await Task.yield() }
        flow.close()
        flow.request(.qr)
        let replacement = flow.confirm()
        while reads.pending.count < 2 { await Task.yield() }
        if oldFails {
            reads.pending[0].resume(throwing: ExportError.fileWriteFailed)
        } else {
            reads.pending[0].resume()
        }
        await old?.value
        #expect(flow.phase == .preparing)
        #expect(flow.takeGrant() == nil)
        reads.pending[1].resume()
        await replacement?.value
        #expect(flow.phase == .granted(.qr))
        #expect(flow.takeGrant() != nil)
        #expect(flow.takeGrant() == nil)
    }

    @Test func `a failed read can be asked again`() async {
        let loads = Loads()
        let flow = flow(loads, fails: true)
        flow.request(.file)
        await flow.confirm()?.value
        #expect(flow.phase == .failed)
        flow.request(.file)
        #expect(flow.phase == .confirming(.file))
    }

    @Test func `a closed grant cannot be used`() async {
        let loads = Loads()
        let flow = flow(loads)
        flow.request(.file)
        await flow.confirm()?.value
        flow.close()
        #expect(flow.takeGrant() == nil)
    }
}

@MainActor
private struct ScreenAwakeHoldTests {
    @Test func `the previous setting returns and a second acquire does not overwrite it`() {
        var value = true
        let hold = ScreenAwakeHold(read: { value }, write: { value = $0 })
        hold.acquire()
        #expect(value && hold.isHolding)
        value = true
        hold.acquire()
        hold.release()
        #expect(value == true && !hold.isHolding)

        value = false
        hold.acquire()
        hold.acquire()
        #expect(value == true)
        hold.release()
        #expect(value == false && !hold.isHolding)
        hold.release()
        #expect(value == false)
    }
}

private struct ExclusionLineTests {
    private func status(_ configure: (inout TunnelStatus) -> Void) -> TunnelStatus {
        var status = TunnelStatus.idle
        configure(&status)
        return status
    }

    @Test func `while the tunnel is not up every entry applies when connected`() {
        let lines = ExclusionLine.lines(["10.0.0.0/8", "nas.example.com"], report: nil)
        #expect(lines.map(\.state) == [.appliesWhenConnected, .appliesWhenConnected])
        #expect(lines.allSatisfy { $0.stateText == ExclusionStateCopy.appliesWhenConnected })
    }

    @Test func `a running tunnel that has not reported claims nothing about an entry`() {
        let lines = ExclusionLine.lines(["10.0.0.0/8"], report: nil, up: true)
        #expect(lines.map(\.state) == [.notKnown])
        #expect(lines.first?.stateText == ExclusionStateCopy.notKnown)
    }

    @Test func `a running tunnel's report decides each entry and names the reason`() {
        let report = status {
            $0.forceAllIgnoredExclusions = ["10.0.0.0/8"]
            $0.unsupportedExclusionPorts = ["tcp/443"]
            $0.unsupportedIPv6ExclusionPorts = ["udp/53"]
            $0.unresolvedExclusions = ["gone.example.com"]
        }
        let entries = ["10.0.0.0/8", "tcp/443", "udp/53", "gone.example.com", "192.168.1.0/24"]
        let states = ExclusionLine.lines(entries, report: report).map(\.state)
        #expect(states == [
            .notApplied(.forceAllTraffic), .notApplied(.portsUnsupported), .ipv4Only, .notApplied(.notResolved), .applied,
        ])
    }

    @Test func `the tunnel page carries the lines only as applied while it is up`() throws {
        var profile = TunnelProfile(name: "Home")
        profile.exclusions = try TunnelExclusions(entries: ["192.168.50.0/24"])
        func page(up: Bool, reported: Bool = true) -> IOSTunnelPagePresentation {
            var running = TunnelStatus.idle
            running.phase = .active(Generation(rawValue: 1))
            running.protection = .protected
            running.measuredAt = reported ? Date(timeIntervalSince1970: 0) : nil
            return IOSTunnelPagePresentation(
                profile: profile, status: running, activeProfileID: up ? profile.id : nil, userInitiated: true,
                statistics: nil, protection: ProtectionPolicy(ipv6Policy: .tunnel), device: .iPhone,
            )
        }
        #expect(page(up: false).exclusionLines.map(\.state) == [.appliesWhenConnected])
        #expect(page(up: true).exclusionLines.map(\.state) == [.applied])
        #expect(page(up: true, reported: false).exclusionLines.map(\.state) == [.notKnown])
    }
}

private struct HelpCopyTests {
    @Test func `report a problem points at the project's issues page`() {
        #expect(HelpCopy.reportURL.absoluteString == "https://github.com/magrathean-uk/wgex/issues")
    }

    @Test func `the privacy policy row opens the policy page of the project's repository on both platforms`() {
        #expect(HelpCopy.privacyURL.absoluteString == "https://github.com/magrathean-uk/wgex/blob/main/docs/privacy.md")
        #expect(HelpCopy.privacyTitle == "Privacy Policy")
    }

    @Test func `the diagnostics file wraps the log unchanged under a header`() throws {
        let log = Data("# WGEX shared log exported x\n2026-12-20T10:00:00.000Z [app] Tunnel active\n".utf8)
        let file = DiagnosticsReport.data(log: log, appVersion: "Version 1.0 (7)", engineVersion: "abc123")
        let text = try #require(String(data: file, encoding: .utf8))
        #expect(text.hasPrefix("# WGEX diagnostics\n# App: Version 1.0 (7)\n# WireGuard engine: abc123\n"))
        #expect(file.suffix(log.count) == log)
        #expect(text.contains("attach this file to your report yourself") || text.contains("Attach this file to your report yourself"))
        let name = HelpCopy.diagnosticsFilename(at: Date(timeIntervalSince1970: 1_798_000_000))
        #expect(name.hasPrefix("WGEX-diagnostics-") && name.hasSuffix("Z.txt") && !name.contains(" "))
    }
}
