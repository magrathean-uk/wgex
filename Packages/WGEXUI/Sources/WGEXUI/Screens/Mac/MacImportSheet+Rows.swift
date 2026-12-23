// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// The rows of the several-configurations list and the small parts the sheet's review shares, moved out of the sheet's
    /// body unchanged.
    internal extension MacImportSheet {
        /// One tunnel of the list: a tick (none for a tunnel with errors), the name, the server, and its state: ready, why it
        /// cannot be added, saving, or why its save failed. A disclosure shows the summary and every warning before adding.
        func listRow(_ review: ImportReviewModel, index: Int) -> some View {
            let endpoint = MacImportSelection.endpoint(review)
            return HStack(alignment: .firstTextBaseline, spacing: 10) {
                Toggle(review.name, isOn: Binding(
                    get: { selection.isTicked(review) },
                    set: { selection.set(review, ticked: $0) },
                ))
                .toggleStyle(.checkbox).labelsHidden().disabled(!review.canImport)
                .wgexControl(.importReview, "itemTick", label: review.name, item: String(index))
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 12) {
                        Text(review.name).lineLimit(1).truncationMode(.middle).layoutPriority(1)
                        Spacer(minLength: 12)
                        Text(endpoint).lineLimit(1).truncationMode(.middle).foregroundStyle(MacDesign.label2)
                            .wgexAX(.importReview, "itemEndpoint", label: endpoint, item: String(index))
                    }
                    Text(rowStatus(review)).font(MacDesign.small).foregroundStyle(MacDesign.label2).lineLimit(2)
                    rowDetails(review)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                // The row's label is the name alone, so the server is its value, as on the one-tunnel review's rows.
                .accessibilityElement(children: .contain)
                .accessibilityLabel(review.name)
                .accessibilityValue(endpoint)
                .wgexAX(.importReview, "item", label: review.name, item: String(index))
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
        }

        func rowStatus(_ review: ImportReviewModel) -> String {
            switch review.saveState {
            case .saving: return ImportCopy.saving
            case let .failed(reason): return reason
            case .saved: return ImportCopy.saved
            case .idle:
                let lines = MacTunnelProblems.lines(review.diagnostics, nameIsEmpty: review.name.isEmpty, numbered: true)
                guard let first = lines.first else { return MacStrings.readyToAdd }
                // A tunnel with warnings only can be added; say so, with the count, before the details.
                return review.canImport ? "\(first) (\(lines.count) to review)" : first
            }
        }

        /// Native disclosure: summary rows and all problem lines for the row, so a warning can be read before adding.
        func rowDetails(_ review: ImportReviewModel) -> some View {
            let summary = review.summary
            let lines = MacTunnelProblems.lines(review.diagnostics, nameIsEmpty: review.name.isEmpty, numbered: true)
            return DisclosureGroup(ImportCopy.details) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: "\(ImportCopy.rowDestination): \(summary.destination)")
                    Text(verbatim: "\(ImportCopy.rowPeers): \(summary.servers)")
                    Text(verbatim: "\(MacStrings.routes): \(summary.routes)").lineLimit(2).truncationMode(.middle)
                    Text(verbatim: "\(MacStrings.dns): \(summary.dns)").lineLimit(2).truncationMode(.middle)
                    ForEach(lines, id: \.self) { Text($0) }
                    if !review.hooks.isEmpty || review.didConvertHooks {
                        HookReviewSection(
                            hooks: review.hooks, canRun: true, choice: review.hookChoice, didConvert: review.didConvertHooks,
                            onConvert: { review.convertHooks() }, onChoose: { review.hookChoice = $0 },
                        ).padding(.top, 6)
                    }
                }
                .font(MacDesign.small).foregroundStyle(MacDesign.label2).frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
            }
            .font(MacDesign.small)
        }

        @ViewBuilder func problems(_ lines: [String]) -> some View {
            if !lines.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(lines, id: \.self) { line in
                        Text(line).font(MacDesign.small).foregroundStyle(MacDesign.label2).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityElement(children: .combine)
                .wgexAX(.importReview, "problems", label: lines.joined(separator: " "))
            }
        }

        func valueRow(_ title: String, value: String) -> some View {
            MacSheetRow(title) {
                Text(value).lineLimit(1).truncationMode(.middle).foregroundStyle(MacDesign.label2).textSelection(.enabled)
            }
            .accessibilityElement(children: .combine)
            .accessibilityValue(value)
        }

        func server(_ profile: TunnelProfile) -> String {
            profile.peers.first?.endpoint.map(EndpointText.format) ?? MacStrings.unavailable
        }

        func addresses(_ profile: TunnelProfile) -> String {
            let text = profile.interface.addresses.map(\.stringRepresentation).joined(separator: ", ")
            return text.isEmpty ? MacStrings.unavailable : text
        }
    }
#endif
