// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// The Add a Tunnel sheet, and after any import the Review Tunnel sheet (SPEC 6.1 and 6.2). Secrets remain in the review
    /// owner's wiped buffers and are borrowed only at confirmation.
    public struct MacImportSheet: View {
        internal let reviews: [ImportReviewModel]
        internal let chooseFile: () -> Void
        internal let paste: () -> Void
        internal let createEmpty: () -> Void
        internal let cancel: () -> Void
        internal let dropProfiles: ([URL]) -> Bool
        internal let saving: Bool
        internal let errorMessage: String?
        internal let session: ImportSession
        internal let moveToTrash: () -> Void
        /// A row's checkbox on the answer screen: the file's id and whether it moves.
        internal let setTrashSelected: (UUID, Bool) -> Void
        internal let keepFiles: () -> Void
        /// Files opened while the answer screen is showing; they are read after the person has chosen.
        internal let waitingFiles: Int
        internal let confirm: (TunnelProfile, borrowing ParsedSecrets, Bool, UUID?) throws -> Void
        internal let confirmAll: ([ImportReviewModel]) -> Void
        /// Setup's migration import: the final buttons only add (nothing connects before the turn-off check).
        internal let addOnly: Bool
        /// The saved tunnels are still being read: nothing can be added before the reviews are compared with them.
        internal let awaitsSavedTunnels: Bool
        /// The stored properties are read by the extensions in MacImportSheet+Rows.swift and MacImportSheet+Review.swift.
        @State internal var selection = MacImportSelection(leavesOutSavedKeys: true)

        /// No review shows Add a Tunnel; one review shows Review Tunnel; several show the ticked list, whose Add button passes
        /// the ticked reviews to `confirmAll`. Saving prevents dismissal and duplicate actions.
        public init(
            review: ImportReviewModel? = nil,
            reviews: [ImportReviewModel] = [],
            chooseFile: @escaping () -> Void = {},
            paste: @escaping () -> Void = {},
            createEmpty: @escaping () -> Void = {},
            cancel: @escaping () -> Void = {},
            dropProfiles: @escaping ([URL]) -> Bool = { _ in false },
            saving: Bool = false,
            errorMessage: String? = nil,
            session: ImportSession = ImportSession(),
            moveToTrash: @escaping () -> Void = {},
            setTrashSelected: @escaping (UUID, Bool) -> Void = { _, _ in },
            keepFiles: @escaping () -> Void = {},
            waitingFiles: Int = 0,
            confirm: @escaping (TunnelProfile, borrowing ParsedSecrets, Bool, UUID?) throws -> Void = { _, _, _, _ in },
            confirmAll: @escaping ([ImportReviewModel]) -> Void = { _ in },
            addOnly: Bool = false,
            awaitsSavedTunnels: Bool = false,
        ) {
            self.addOnly = addOnly; self.awaitsSavedTunnels = awaitsSavedTunnels
            self.reviews = reviews.isEmpty ? review.map { [$0] } ?? [] : reviews
            self.chooseFile = chooseFile; self.paste = paste; self.createEmpty = createEmpty; self.cancel = cancel
            self.dropProfiles = dropProfiles; self.saving = saving; self.errorMessage = errorMessage
            self.session = session; self.moveToTrash = moveToTrash; self.keepFiles = keepFiles
            self.setTrashSelected = setTrashSelected; self.waitingFiles = waitingFiles
            self.confirm = confirm; self.confirmAll = confirmAll
        }

        public var body: some View {
            Group {
                if session.showsTrashScreen {
                    trashOfferContent
                } else if reviews.count > 1 {
                    listContent
                } else if let review = reviews.first {
                    reviewContent(review)
                } else if session.isPreparing {
                    VStack(alignment: .leading, spacing: 14) {
                        Text(MacStrings.addATunnelTitle).font(MacDesign.heading).lineLimit(1)
                        preparationFooter
                        HStack { cancelButton; Spacer() }
                    }
                } else {
                    VStack(alignment: .leading, spacing: 12) {
                        MacAddTunnelView(
                            chooseFile: chooseFile, paste: paste, createEmpty: createEmpty, dismiss: cancel,
                            message: errorMessage,
                        )
                        if !session.skipped.isEmpty {
                            boundedScroll(maxHeight: 220) { skippedList }
                        }
                    }
                }
            }
            // On the whole sheet: the list is gone once fewer than two reviews are left, and they must be released then too.
            .onChange(of: reviews.map(ObjectIdentifier.init), initial: true) { selection.prune(to: reviews) }
            .disabled(saving)
            .interactiveDismissDisabled(saving)
            .dropDestination(for: URL.self) { urls, _ in
                guard !urls.isEmpty, !saving else { return false }
                return dropProfiles(urls)
            }
            .buttonStyle(.macSecondary)
            .padding(20).frame(minWidth: 440, idealWidth: 520, maxWidth: 700).background(MacDesign.pageBackground)
            .accessibilityElement(children: .contain)
            .wgexAX(.importReview, "surface", label: title)
        }

        private var title: String {
            reviews.count > 1 ? MacStrings.reviewTunnelsTitle : reviews.isEmpty ? MacStrings.addATunnelTitle : MacStrings.reviewTunnelTitle
        }

        // MARK: One configuration

        private func reviewContent(_ review: ImportReviewModel) -> some View {
            @Bindable var review = review
            return VStack(alignment: .leading, spacing: 14) {
                Text(MacStrings.reviewTunnelTitle).font(MacDesign.heading).lineLimit(1)
                // Variable content scrolls; the status and the buttons below it never leave the sheet.
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        reviewDetails(review)
                        if review.showsIPv6PolicyChoice {
                            ImportIPv6PolicyPicker(model: review).padding(12).macCard(padding: 0)
                        }
                        if review.replacementCandidate != nil {
                            duplicateChoice(review)
                        }
                        if showsHooks(review) {
                            hookReview(review).frame(maxWidth: .infinity, alignment: .leading).padding(12).macCard(padding: 0)
                        }
                        problems(MacTunnelProblems.lines(review.diagnostics, nameIsEmpty: review.name.isEmpty, numbered: true))
                        nextSteps(review)
                        skippedList
                    }
                }.frame(maxHeight: 420).fixedSize(horizontal: false, vertical: true)
                VStack(alignment: .leading, spacing: 6) {
                    alreadyAdded
                    singleStatus(review)
                    if let errorMessage, review.saveState != .failed(errorMessage) {
                        Text(errorMessage).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                            .fixedSize(horizontal: false, vertical: true)
                            .wgexAX(.importReview, "errorMessage", label: errorMessage)
                    }
                    preparationFooter
                }
                HStack {
                    cancelButton
                    Spacer()
                    let actions = MacImportAction.actions(for: review, addOnly: addOnly)
                    if let plain = actions.plain {
                        Button(plain) { accept(review, activate: false) }
                            .wgexControl(.importReview, "importLabel", label: plain)
                            .disabled(!review.canImport || session.isPreparing || awaitsSavedTunnels).lineLimit(1)
                    }
                    Button(actions.primary) { accept(review, activate: actions.activates) }
                        .wgexControl(.importReview, "importAndConnect", label: actions.primary)
                        .buttonStyle(.macPrimary).disabled(!review.canImport || session.isPreparing || awaitsSavedTunnels)
                        .keyboardShortcut(.defaultAction).lineLimit(1)
                }
            }
        }

        // MARK: Several configurations

        private var listContent: some View {
            let ticked = selection.ticked(in: reviews)
            let tickedIDs = Set(ticked.map(\.id))
            let plan = ImportBatchPlan(reviews, existing: reviews.first?.existingProfiles ?? []) { tickedIDs.contains($0.id) }
            let addTitle = MacImportSelection.buttonTitle(ticked: ticked.count, in: reviews)
            let blocked = reviews.count { !$0.canImport && $0.saveState != .saving }
            return VStack(alignment: .leading, spacing: 14) {
                Text(MacStrings.reviewTunnelsTitle).font(MacDesign.heading).lineLimit(1)
                // Rows, not-read items and guidance scroll together; the totals and the buttons below stay in view.
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        LazyVStack(spacing: 0) {
                            ForEach(Array(reviews.enumerated()), id: \.element.id) { index, review in
                                if index > 0 {
                                    Divider().padding(.leading, 12)
                                }
                                listRow(review, index: index, item: plan[review])
                            }
                        }.macCard(padding: 0)
                        skippedList
                        if let step = MacImportGuidance.listStep(reviews) {
                            Text(step).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }.frame(maxHeight: 360).fixedSize(horizontal: false, vertical: true)
                VStack(alignment: .leading, spacing: 6) {
                    Text(ImportCopy.totals(
                        ready: reviews.count(where: \.canImport), blocked: blocked, skipped: session.skipped.count,
                        added: session.addedNames.count,
                    ))
                    .font(MacDesign.small).foregroundStyle(MacDesign.label2).fixedSize(horizontal: false, vertical: true)
                    .wgexAX(.importReview, "totals", label: ImportCopy.ready)
                    alreadyAdded
                    if awaitsSavedTunnels { savedTunnelsProgress }
                    if let errorMessage {
                        Text(errorMessage).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                            .fixedSize(horizontal: false, vertical: true)
                            .wgexAX(.importReview, "errorMessage", label: errorMessage)
                    }
                    preparationFooter
                }
                HStack {
                    cancelButton
                    Spacer()
                    Button(addTitle) { confirmAll(ticked) }
                        .wgexControl(.importReview, "addAll", label: addTitle)
                        .buttonStyle(.macPrimary).keyboardShortcut(.defaultAction).lineLimit(1)
                        .disabled(ticked.isEmpty || session.isPreparing).disabled(awaitsSavedTunnels)
                }
            }
        }

        // MARK: Parts

        private var cancelButton: some View {
            Button(MacStrings.cancel, action: cancel).wgexControl(.importReview, "cancel", label: MacStrings.cancel)
                .keyboardShortcut(.cancelAction).lineLimit(1)
        }

        private func accept(_ review: ImportReviewModel, activate: Bool) {
            // The destination is the one the reviewer saw: a decision made for another tunnel is already void.
            let replacement = review.replacementTarget
            review.confirm { profile, secrets in
                var profile = profile
                if replacement == nil {
                    profile.name = MacImportNaming.unique(profile.name, among: review.existingProfiles)
                }
                try confirm(profile, secrets, activate, replacement)
            }
        }
    }

    /// What the final buttons of a one-tunnel review say and do, so the review, the affected tunnel and the buttons agree.
    /// A running replacement restarts the tunnel whichever button is used, so it has one button that says so.
    public enum MacImportAction {
        public struct Actions: Equatable {
            /// The plain save button; nil when there is only one way to finish.
            public var plain: String?
            public var primary: String
            /// Whether the primary button also activates the tunnel.
            public var activates: Bool

            public init(plain: String? = nil, primary: String, activates: Bool) {
                self.plain = plain; self.primary = primary; self.activates = activates
            }
        }

        /// `addOnly` is setup's migration import: the only way to finish is the plain save, which never connects.
        /// A tunnel that still needs an address, a server or AllowedIPs is only ever added, never activated from the review.
        public static func actions(for review: ImportReviewModel, addOnly addOnlyRequested: Bool = false) -> Actions {
            let addOnly = addOnlyRequested || review.needsFinishing
            guard let name = review.replacementName else {
                if addOnly { return Actions(plain: nil, primary: MacStrings.add, activates: false) }
                return Actions(plain: MacStrings.add, primary: MacStrings.addAndActivate, activates: true)
            }
            // Whenever a restart will happen the button says so. Only setup's import offers plain Replace for a running tunnel.
            if review.replacementRestartsTunnel, !addOnlyRequested {
                return Actions(plain: nil, primary: MacStrings.replaceAndRestartAction(name), activates: false)
            }
            if addOnly { return Actions(plain: nil, primary: MacStrings.replaceAction(name), activates: false) }
            return Actions(
                plain: MacStrings.replaceAction(name), primary: MacStrings.replaceAndActivateAction(name), activates: true,
            )
        }

        public static func summary(for review: ImportReviewModel) -> String? {
            guard let name = review.replacementName else { return nil }
            return review.replacementRestartsTunnel
                ? MacStrings.runningReplacementSummary(name) : MacStrings.replacementSummary(name)
        }
    }

    /// The next step for a configuration that cannot be added. Fixed words only: never the file's own text or values.
    public enum MacImportGuidance {
        public static let nextStep = "This configuration cannot be added. Cancel, then choose a corrected .conf file."

        public static let nameStep = "Enter a valid name in the Name field."

        /// True when an error remains after correcting the editable name.
        public static func needsNextStep(_ review: ImportReviewModel) -> Bool {
            !review.sourceErrors.isEmpty
        }

        public static func needsNextStep(_ reviews: [ImportReviewModel]) -> Bool {
            reviews.contains { needsNextStep($0) }
        }

        /// The list's own sentence: the tunnels that can be added are not lost because of one that cannot.
        public static func listStep(_ reviews: [ImportReviewModel]) -> String? {
            guard needsNextStep(reviews) else { return nil }
            return ImportCopy.cannotBeAdded(reviews.count { needsNextStep($0) }, othersCan: reviews.contains(where: \.canImport))
        }
    }

    /// Keep Both: a name already in use gets a numbered suffix, as the review always did.
    public enum MacImportNaming {
        public static func unique(_ name: String, among profiles: [TunnelProfile]) -> String {
            ImportRules.uniqueName(name, among: profiles, suffixed: MacStrings.profileNameWithSuffix)
        }
    }

    /// One grouped-form row: a sentence-case label on the left, its value or control on the right, never wrapping.
    package struct MacSheetRow<Value: View>: View {
        private let title: String
        private let value: Value

        package init(_ title: String, @ViewBuilder value: () -> Value) {
            self.title = title; self.value = value()
        }

        package var body: some View {
            HStack(spacing: 12) {
                Text(title).lineLimit(1).layoutPriority(1)
                Spacer(minLength: 12)
                value
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
        }
    }
#endif
