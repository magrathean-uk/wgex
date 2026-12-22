// SPDX-License-Identifier: MIT

#if WGEX_LAB_BUILD
    import Foundation
    import Testing
    @testable import WGEXDaemonProtocol

    /// The lab admin grant is honoured only when every condition holds; each missing one leaves the real dialog path.
    private struct LabAdminGrantTests {
        private struct FixedSysctl: SysctlReading {
            let value: Int64?
            func integer(named name: String) -> Int64? { name == HypervisorPresence.sysctlName ? value : nil }
        }

        private struct Files: LabFixtureInspecting {
            var marker: LabFixtureStatus?
            var fixture: LabFixtureStatus?
            func status(atPath path: String) -> LabFixtureStatus? {
                switch path {
                case LabAdminGrant.markerPath: marker
                case LabAdminGrant.fixturePath: fixture
                default: nil
                }
            }
        }

        static let marker = LabFixtureStatus(isRegularFile: true, ownerUID: 0, ownerGID: 0, permissions: 0o644)
        static let fixture = LabFixtureStatus(isRegularFile: true, ownerUID: 0, ownerGID: 0, permissions: 0o644)

        private func honoured(
            compiled: Bool = true, hypervisor: Int64? = 1, marker: LabFixtureStatus? = marker, fixture: LabFixtureStatus? = fixture,
        ) -> Bool {
            LabAdminGrant(compiledForLab: compiled, sysctl: FixedSysctl(value: hypervisor), files: Files(marker: marker, fixture: fixture))
                .isHonoured()
        }

        @Test func `all conditions together are honoured`() {
            #expect(honoured())
        }

        @Test func `each missing condition is refused`() {
            #expect(!honoured(compiled: false))
            #expect(!honoured(hypervisor: 0))
            #expect(!honoured(hypervisor: nil))
            #expect(!honoured(marker: nil))
            #expect(!honoured(fixture: nil))
        }

        @Test func `a marker or fixture that is not a root owned 0644 regular file is refused`() {
            var status = Self.fixture
            for change in [
                { status.isRegularFile = false }, { status.ownerUID = 501 }, { status.ownerGID = 20 },
                { status.permissions = 0o666 }, { status.permissions = 0o600 },
            ] {
                status = Self.fixture
                change()
                #expect(!honoured(fixture: status))
            }
            var badMarker = Self.marker
            badMarker.ownerUID = 501
            #expect(!honoured(marker: badMarker))
        }

        @Test func `the token has the external form length`() {
            #expect(LabAdminGrant.token.count == 32)
        }

        @Test(.enabled(if: !HypervisorPresence.isVirtualMachine(SystemSysctl()), "proves the guard on a physical host"))
        func `this host never honours the grant`() {
            #expect(!LabAdminGrant().isHonoured())
        }
    }
#endif
