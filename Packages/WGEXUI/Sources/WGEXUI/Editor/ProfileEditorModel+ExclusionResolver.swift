// SPDX-License-Identifier: MIT
import WGEXCore

package extension ProfileEditorModel {
    /// True for a host-name exclusion on a tunnel that sets no DNS server: the Mac then resolves the name on the network
    /// the person is on, so that network decides which addresses it stands for. A tunnel with DNS servers resolves its
    /// names through them, and an address, range or port needs no lookup.
    func exclusionResolvesOnLocalNetwork(_ entry: String) -> Bool {
        guard Self.parts(draft.dns).allSatisfy(\.isEmpty), case .hostName? = try? TunnelExclusions.entry(entry) else { return false }
        return true
    }
}
