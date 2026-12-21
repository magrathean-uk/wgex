// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI

    /// One row per tunnel whose interrupted save is still pending, each with Retry. Shown above the page whichever tunnel is
    /// selected; nothing shows when nothing is pending.
    package struct MacRepairRows: View {
        @Bindable package var model: MacShellModel

        package var body: some View {
            VStack(spacing: 8) {
                ForEach(model.pendingRepairs, id: \.self) { id in
                    let text = MacStrings.repairRow(model.repairTitle(id))
                    GroupBox {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(alignment: .firstTextBaseline, spacing: 12) {
                                Text(text).fixedSize(horizontal: false, vertical: true)
                                Spacer(minLength: 12)
                                Button(model.repairRetrying ? MacStrings.repairRetrying : MacStrings.repairRetry) {
                                    Task { await model.retryPendingRepairs() }
                                }
                                .disabled(model.repairRetrying)
                                .wgexControl(.main, "retryRepair", label: MacStrings.repairRetry, item: id.uuidString)
                            }
                        }
                    }
                    .accessibilityElement(children: .contain)
                    .wgexAX(.main, "repairNotice", label: text, item: id.uuidString)
                }
                if !model.pendingRepairs.isEmpty, let failure = model.repairFailure {
                    Text(failure).font(MacDesign.caption).foregroundStyle(MacDesign.label2)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }
#endif
