// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// The status, footer and detail parts of the Review Tunnel sheet, moved out of the sheet's body unchanged.
    internal extension MacImportSheet {
        /// Ready, saving, failed or added: the four states of one review, each in its own words.
        @ViewBuilder func singleStatus(_ review: ImportReviewModel) -> some View {
            switch review.saveState {
            case .saving:
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(ImportCopy.saving).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                }
                .accessibilityElement(children: .combine).wgexAX(.importReview, "status", label: ImportCopy.saving)
            case let .failed(reason):
                Text(verbatim: "\(reason) \(ImportCopy.retry)").font(MacDesign.small).foregroundStyle(MacDesign.label2)
                    .fixedSize(horizontal: false, vertical: true)
                    .wgexAX(.importReview, "status", label: reason)
            case .saved:
                Text(ImportCopy.saved).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                    .wgexAX(.importReview, "status", label: ImportCopy.saved)
            case .idle:
                if awaitsSavedTunnels {
                    savedTunnelsProgress
                } else if review.canImport {
                    Text(ImportCopy.ready).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                        .wgexAX(.importReview, "status", label: ImportCopy.ready)
                }
            }
        }

        /// Why nothing can be added yet: the saved tunnels the reviews are compared with are still being read.
        var savedTunnelsProgress: some View {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(ImportCopy.readingSavedTunnels).font(MacDesign.small).foregroundStyle(MacDesign.label2)
            }
            .accessibilityElement(children: .combine).wgexAX(.importReview, "status", label: ImportCopy.readingSavedTunnels)
        }

        /// What an earlier Add in this sheet already saved, so a failure on the last item never hides it.
        @ViewBuilder var alreadyAdded: some View {
            if !session.addedNames.isEmpty {
                Text(ImportCopy.addedNames(session.addedNames)).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                    .fixedSize(horizontal: false, vertical: true).lineLimit(3)
            }
        }

        /// Files or items that produced no review, each with its reason.
        @ViewBuilder var skippedList: some View {
            if !session.skipped.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text(ImportCopy.skippedTitle).font(.body.weight(.semibold))
                    ForEach(session.skipped) { item in
                        Text(verbatim: item.line).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading).padding(12).macCard(padding: 0)
                .accessibilityElement(children: .combine)
                .wgexAX(.importReview, "skipped", label: ImportCopy.skippedTitle)
            }
        }

        /// Messages of any number in a bounded area that scrolls, so that the buttons below never leave the sheet.
        func boundedScroll(maxHeight: CGFloat, @ViewBuilder content: () -> some View) -> some View {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) { content() }.frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: maxHeight).fixedSize(horizontal: false, vertical: true)
        }

        /// Progress while files are read; Cancel stays in the button row.
        @ViewBuilder var preparationFooter: some View {
            if let progress = session.progress {
                VStack(alignment: .leading, spacing: 4) {
                    ProgressView(value: Double(progress.done), total: Double(max(progress.total, 1)))
                    Text(ImportCopy.reading(min(progress.done + 1, progress.total), of: progress.total)).font(MacDesign.small)
                        .foregroundStyle(MacDesign.label2)
                }
                .accessibilityElement(children: .combine)
                .wgexAX(.importReview, "progress", label: ImportCopy.preparing)
            }
        }

        /// After a successful import from a file: the file still holds the keys in plain text, so ask. Nothing moves until
        /// Move to Trash is clicked, and it goes to the Trash, never deleted.
        var trashOfferContent: some View {
            VStack(alignment: .leading, spacing: 14) {
                Text(ImportCopy.trashTitle).font(MacDesign.heading).lineLimit(1)
                trashOfferList
                if session.trashFailed || !session.notices.isEmpty || !session.skipped.isEmpty {
                    boundedScroll(maxHeight: 220) {
                        if session.trashFailed {
                            Text(ImportCopy.trashFailed).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        ForEach(session.notices, id: \.self) { notice in
                            Text(notice).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        skippedList
                    }
                }
                if waitingFiles > 0 {
                    Text(ImportCopy.filesWaiting(waitingFiles)).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                        .fixedSize(horizontal: false, vertical: true)
                        .wgexAX(.importReview, "filesWaiting", label: ImportCopy.filesWaiting(waitingFiles))
                }
                // No default action: a Return meant for Add must never land on Move to Trash. Escape keeps the file.
                HStack {
                    if session.trashOffers.isEmpty {
                        Spacer()
                        Button(ImportCopy.done, action: keepFiles)
                            .wgexControl(.importReview, "keepFile", label: ImportCopy.done)
                            .keyboardShortcut(.cancelAction).lineLimit(1)
                    } else {
                        Button(ImportCopy.keepFile, action: keepFiles)
                            .wgexControl(.importReview, "keepFile", label: ImportCopy.keepFile)
                            .keyboardShortcut(.cancelAction).lineLimit(1)
                        Spacer()
                        let title = ImportCopy.moveToTrash(selected: movingCount, of: session.trashOffers.count)
                        Button(title, action: moveToTrash)
                            .wgexControl(.importReview, "moveToTrash", label: title)
                            .buttonStyle(.macPrimary).lineLimit(1).disabled(movingCount == 0)
                    }
                }
            }
        }

        /// How many of the offered files will move: all but the unticked.
        var movingCount: Int { session.trashOffers.count { !session.trashKept.contains($0.id) } }

        /// One file: its sentence. Several: a list of bounded height that scrolls, one standard checkbox per file, ticked.
        @ViewBuilder var trashOfferList: some View {
            if session.trashOffers.count == 1, let source = session.trashOffers.first {
                Text(ImportCopy.trashBody(source.name)).fixedSize(horizontal: false, vertical: true)
            } else if session.trashOffers.count > 1 {
                Text(ImportCopy.trashManyBody).fixedSize(horizontal: false, vertical: true)
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(session.trashOffers) { source in
                            Toggle(isOn: Binding(
                                get: { !session.trashKept.contains(source.id) }, set: { setTrashSelected(source.id, $0) },
                            )) {
                                Text(verbatim: source.name).lineLimit(1).truncationMode(.middle)
                            }
                            .toggleStyle(.checkbox).wgexControl(.importReview, "trashRow", label: source.name)
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(12)
                }.frame(maxHeight: 220).fixedSize(horizontal: false, vertical: true).macCard(padding: 0)
            }
        }

        func reviewDetails(_ review: ImportReviewModel) -> some View {
            @Bindable var review = review
            let summary = review.summary
            return VStack(spacing: 0) {
                MacSheetRow(MacStrings.name) {
                    TextField(MacStrings.name, text: $review.name).labelsHidden().multilineTextAlignment(.trailing)
                        .textFieldStyle(.plain).lineLimit(1)
                        .wgexControl(.importReview, "name", label: MacStrings.name)
                }
                Divider().padding(.leading, 12)
                valueRow(ImportCopy.rowDestination, value: summary.destination)
                    .wgexAX(.importReview, "destination", label: ImportCopy.rowDestination)
                Divider().padding(.leading, 12)
                valueRow(MacStrings.server, value: MacImportSelection.endpoint(review))
                    .wgexAX(.importReview, "endpoint", label: MacStrings.server)
                Divider().padding(.leading, 12)
                valueRow(ImportCopy.rowPeers, value: summary.servers)
                    .wgexAX(.importReview, "peers", label: ImportCopy.rowPeers)
                Divider().padding(.leading, 12)
                valueRow(MacStrings.tunnelAddress, value: summary.addresses)
                    .wgexAX(.importReview, "addresses", label: MacStrings.tunnelAddress)
                Divider().padding(.leading, 12)
                valueRow(MacStrings.routes, value: summary.routes)
                    .wgexAX(.importReview, "routes", label: MacStrings.routes)
                if let exclusions = summary.exclusions {
                    Divider().padding(.leading, 12)
                    // Never shortened: every entry is traffic that leaves outside the tunnel.
                    MacSheetRow(MacStrings.exclusions) {
                        Text(verbatim: exclusions).multilineTextAlignment(.trailing).foregroundStyle(MacDesign.label2)
                            .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityValue(exclusions)
                    .wgexAX(.importReview, "exclusions", label: MacStrings.exclusions)
                }
                Divider().padding(.leading, 12)
                valueRow(MacStrings.dns, value: summary.dns)
                    .wgexAX(.importReview, "dnsServers", label: MacStrings.dns)
            }.macCard(padding: 0)
        }

        /// Whether there is a command to show, or a word to say about the ones that Convert replaced.
        func showsHooks(_ review: ImportReviewModel) -> Bool {
            review.hooks.contains(where: \.retained) || review.didConvertHooks
        }

        /// The commands the file holds, with Convert and Run anyway: the same for one tunnel and for a row of the list.
        func hookReview(_ review: ImportReviewModel) -> some View {
            HookReviewSection(
                hooks: review.hooks, canRun: true, choice: review.hookChoice, didConvert: review.didConvertHooks,
                onConvert: { review.convertHooks() }, onChoose: { review.hookChoice = $0 },
            )
        }

        /// What to do about a name or a file that stops the import.
        @ViewBuilder func nextSteps(_ review: ImportReviewModel) -> some View {
            if review.nameHasError {
                Text(MacImportGuidance.nameStep).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if MacImportGuidance.needsNextStep(review) {
                Text(MacImportGuidance.nextStep).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }

        /// `item` numbers the row of the several-tunnels list; `alreadyReplaced` there says that an earlier row replaces the tunnel.
        func duplicateChoice(_ review: ImportReviewModel, item: String? = nil, alreadyReplaced: Bool = false) -> some View {
            VStack(alignment: .leading, spacing: 8) {
                Text(MacStrings.matchingTunnelExists).font(.body.weight(.semibold))
                if review.replacementRefusedUnfinished {
                    // An unfinished file never replaces a tunnel that can run: only Add, as a new tunnel.
                    Text(MacStrings.finishBeforeReplacing).font(MacDesign.note).fixedSize(horizontal: false, vertical: true)
                        .wgexAX(.importReview, "finishFirst", label: MacStrings.finishBeforeReplacing)
                } else {
                    Text(MacStrings.keepBothOrReplaceTunnel).font(MacDesign.note).foregroundStyle(MacDesign.label2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if !review.replacementRefusedUnfinished { Picker(MacStrings.duplicate, selection: Binding(
                    get: { review.isReplacing }, set: { review.setReplacing($0) },
                )) {
                    Text(MacStrings.keepBoth).tag(false); Text(MacStrings.replace).tag(true)
                }.wgexControl(.importReview, "duplicate", label: MacStrings.duplicate, item: item).pickerStyle(.segmented).labelsHidden() }
                if let summary = alreadyReplaced ? ImportCopy.alreadyReplaced : MacImportAction.summary(for: review) {
                    Text(summary).font(MacDesign.note).fixedSize(horizontal: false, vertical: true)
                }
                if review.isReplacing, !alreadyReplaced {
                    ForEach(review.replacementPSKChanges.removed, id: \.self) { key in
                        Text(MacStrings.removedPeerPSK(key.base64)).font(MacDesign.note).textSelection(.enabled)
                    }
                    ForEach(review.replacementPSKChanges.supplied, id: \.self) { key in
                        Text(MacStrings.suppliedPeerPSK(key.base64)).font(MacDesign.note).textSelection(.enabled)
                    }
                }
                if review.keyInUseElsewhere {
                    Text(MacStrings.usingTheSamePrivateKeyOnTwo).font(MacDesign.note).fixedSize(horizontal: false, vertical: true)
                }
            }.padding(12).macCard(padding: 0)
        }
    }
#endif
