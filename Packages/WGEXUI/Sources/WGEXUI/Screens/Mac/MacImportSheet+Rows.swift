// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// The rows of the several-configurations list and the small parts the sheet's review shares, moved out of the sheet's
    /// body unchanged.
    internal extension MacImportSheet {
        /// One tunnel of the list: a tick (none for a tunnel with errors), the name, the server, and its state: ready, why it
        /// cannot be added, saving, or why its save failed. A disclosure shows the summary, every warning and every choice of the
        /// one-tunnel review before adding. `item` is what Add does with the tunnel; nil when it cannot be added now.
        func listRow(_ review: ImportReviewModel, index: Int, item: ImportBatchPlan.Item?) -> some View {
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
                    if let item, item.name != review.name {
                        Text(ImportCopy.destinationNamed(item.name)).font(MacDesign.small).foregroundStyle(MacDesign.label2).lineLimit(2)
                    }
                    Text(rowStatus(review, item: item)).font(MacDesign.small).foregroundStyle(MacDesign.label2).lineLimit(2)
                    rowDetails(review, index: index, item: item)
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

        func rowStatus(_ review: ImportReviewModel, item: ImportBatchPlan.Item?) -> String {
            switch review.saveState {
            case .saving: return ImportCopy.saving
            case let .failed(reason): return reason
            case .saved: return ImportCopy.saved
            case .idle:
                let lines = MacTunnelProblems.lines(review.diagnostics, nameIsEmpty: review.name.isEmpty, numbered: true)
                guard let first = item.flatMap({ rowNote(review, item: $0) }) ?? lines.first else { return MacStrings.readyToAdd }
                // A tunnel with warnings only can be added; say so, with the count, before the details.
                return review.canImport && !lines.isEmpty ? "\(first) (\(lines.count) to review)" : first
            }
        }

        /// What matters more than the first warning: the saved tunnel it replaces, or another tunnel with the same key.
        private func rowNote(_ review: ImportReviewModel, item: ImportBatchPlan.Item) -> String? {
            if item.replacing != nil { return MacImportAction.summary(for: review) }
            if let other = item.sharesKeyWith { return ImportCopy.sameKeyInList(other) }
            guard review.keyInUseElsewhere else { return nil }
            let offersReplace = !review.replacementRefusedUnfinished && !selection.isTicked(review)
            return offersReplace ? ImportCopy.keyAlreadySaved : MacStrings.keyUsedByAnotherTunnel
        }

        private func rowDestination(_ review: ImportReviewModel, item: ImportBatchPlan.Item?) -> String {
            guard let item, item.replacing == nil else { return review.summary.destination }
            return item.name == review.name ? ImportCopy.destinationNew : ImportCopy.destinationNamed(item.name)
        }

        /// Native disclosure: summary rows, all problem lines and the choices for the row, so a warning can be read before adding.
        func rowDetails(_ review: ImportReviewModel, index: Int, item: ImportBatchPlan.Item?) -> some View {
            let summary = review.summary
            let lines = MacTunnelProblems.lines(review.diagnostics, nameIsEmpty: review.name.isEmpty, numbered: true)
            return DisclosureGroup(ImportCopy.details) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: "\(ImportCopy.rowDestination): \(rowDestination(review, item: item))")
                    Text(verbatim: "\(ImportCopy.rowPeers): \(summary.servers)")
                    Text(verbatim: "\(MacStrings.routes): \(summary.routes)").lineLimit(2).truncationMode(.middle)
                    Text(verbatim: "\(MacStrings.dns): \(summary.dns)").lineLimit(2).truncationMode(.middle)
                    ForEach(lines, id: \.self) { Text($0) }
                    rowChoices(review, index: index, item: item).padding(.top, 6)
                    if showsHooks(review) {
                        hookReview(review).padding(.top, 6)
                    }
                }
                .font(MacDesign.small).foregroundStyle(MacDesign.label2).frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
            }
            .font(MacDesign.small)
        }

        /// The choices of the one-tunnel review: name, IPv6 policy, and Keep both or Replace.
        @ViewBuilder private func rowChoices(_ review: ImportReviewModel, index: Int, item: ImportBatchPlan.Item?) -> some View {
            if review.canImport || review.nameHasError {
                HStack(spacing: 8) {
                    Text(MacStrings.name)
                    TextField(MacStrings.name, text: Binding(get: { review.name }, set: { review.name = $0 })).labelsHidden()
                        .textFieldStyle(.roundedBorder).lineLimit(1)
                        .wgexControl(.importReview, "name", label: MacStrings.name, item: String(index))
                }
                if review.nameHasError {
                    Text(MacImportGuidance.nameStep).fixedSize(horizontal: false, vertical: true)
                }
                if review.showsIPv6PolicyChoice {
                    ImportIPv6PolicyPicker(model: review)
                }
                if review.replacementCandidate != nil {
                    duplicateChoice(
                        review, item: String(index), alreadyReplaced: review.isReplacing && item != nil && item?.replacing == nil,
                    )
                }
            }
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
