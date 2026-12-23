// SPDX-License-Identifier: MIT
import Foundation
import Testing
@testable import WGEXDaemonCore
import WGEXDaemonProtocol

private struct ProductionCompositionTests {
    private struct FixedSysctl: SysctlReading {
        let value: Int64?
        func integer(named name: String) -> Int64? {
            name == HypervisorPresence.sysctlName ? value : nil
        }
    }

    @Test(arguments: HostGuard.Configuration.allCases, [Int64(0), 1, 2, nil])
    func `configuration host decision table`(configuration: HostGuard.Configuration, hypervisor: Int64?) {
        for marker in [false, true] {
            let expected = configuration == .release || (hypervisor == 1 && (configuration == .debug || marker))
            #expect(HostGuard
                .permits(configuration: configuration, sysctl: FixedSysctl(value: hypervisor), labMarkerValid: marker) == expected)
        }
    }

    @Test
    func `system state root is permitted without a lab marker`() throws {
        let temporary = try StateDirectory.temporaryRoot()
        #expect(StateDirectory.permits(path: "/Library/Application Support/WGEX", temporaryRoot: temporary.path))
        #expect(StateDirectory.permits(path: "/System/Volumes/Data/Library/Application Support/WGEX", temporaryRoot: temporary.path))
        #expect(!StateDirectory.permits(path: "/Library/Application Support/WGEX-other", temporaryRoot: temporary.path))
        let parent = temporary.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: parent) }
        let root = parent.appendingPathComponent("WGEX")
        let directory = try StateDirectory(root: root)
        try directory.replace("state", with: Data([1]))
        #expect(try directory.read("state") == Data([1]))
    }

    @Test(.enabled(if: SystemSysctl().integer(named: HypervisorPresence.sysctlName) == 0))
    func `the physical host is refused by the real read-only guard`() {
        #expect(HostGuard.refuseOwnerMac())
    }
}
