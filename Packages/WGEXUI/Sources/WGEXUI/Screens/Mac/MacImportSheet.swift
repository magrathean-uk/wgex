// SPDX-License-Identifier: MIT

#if os(macOS)
    import SwiftUI
    import WGEXCore

    /// Plain-word problem lines for the Mac sheets (SPEC 6.2 and 6.3). A diagnostic with its own message keeps it; the
    /// generic Core copy, which is shared with other platforms, is reworded in SPEC 3 words where it matters on the Mac.
    package enum MacTunnelProblems {
        package static func text(_ issue: ConfigDiagnostic, nameIsEmpty: Bool = false) -> String {
            if issue.code == .ignoredHook {
                switch issue.hookOutcome {
                case .removedKeyMaterial: return MacStrings.commandRemovedKeyMaterial
                case .removedEmpty: return MacStrings.commandRemovedEmpty
                case .retained, nil: return MacStrings.commandsAreKeptButNotRun
                }
            }
            guard issue.message == UserStrings.diagnostic(issue.code) else { return issue.message }
            switch issue.code {
            case .unsupportedSetting: return MacStrings.settingWasRemoved
            case .duplicatePeer: return MacStrings.serversShareAKey
            case .keyInUseElsewhere: return MacStrings.keyUsedByAnotherTunnel
            case .noAddresses: return MacStrings.needsAnAddress
            case .noPeers: return MacStrings.needsAServer
            case .limitExceeded where nameIsEmpty: return MacStrings.typeATunnelName
            default: return issue.message
            }
        }

        /// One line per distinct problem, errors first.
        package static func lines(_ issues: [ConfigDiagnostic], nameIsEmpty: Bool = false) -> [String] {
            var seen = Set<String>()
            let ordered = issues.filter { $0.severity == .error } + issues.filter { $0.severity == .warning }
            return ordered.map { text($0, nameIsEmpty: nameIsEmpty) }.filter { seen.insert($0).inserted }
        }

        /// SPEC 6.2: "All traffic" for 0.0.0.0/0, with or without ::/0; otherwise the list.
        package static func routes(_ profile: TunnelProfile) -> String {
            let ranges = profile.peers.flatMap(\.allowedIPs).map(\.stringRepresentation)
            guard !ranges.isEmpty else { return MacStrings.unavailable }
            let rest = Set(ranges).subtracting(["0.0.0.0/0", "::/0"])
            return ranges.contains("0.0.0.0/0") && rest.isEmpty ? MacStrings.allTraffic : ranges.joined(separator: ", ")
        }
    }

    /// The Add a Tunnel sheet, and after any import the Review Tunnel sheet (SPEC 6.1 and 6.2). Secrets remain in the review
    /// owner's wiped buffers and are borrowed only at confirmation.
    public struct MacImportSheet: View {
        private let reviews: [ImportReviewModel]
        private let chooseFile: () -> Void
        private let paste: () -> Void
        private let createEmpty: () -> Void
        private let cancel: () -> Void
        private let dropProfiles: ([URL]) -> Bool
        private let saving: Bool
        private let errorMessage: String?
        private let session: ImportSession
        private let moveToTrash: () -> Void
        private let keepFiles: () -> Void
        private let confirm: (TunnelProfile, borrowing ParsedSecrets, Bool, UUID?) throws -> Void
        private let confirmAll: ([ImportReviewModel]) -> Void
        @State private var selection = MacImportSelection()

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
            keepFiles: @escaping () -> Void = {},
            confirm: @escaping (TunnelProfile, borrowing ParsedSecrets, Bool, UUID?) throws -> Void = { _, _, _, _ in },
            confirmAll: @escaping ([ImportReviewModel]) -> Void = { _ in },
        ) {
            self.reviews = reviews.isEmpty ? review.map { [$0] } ?? [] : reviews
            self.chooseFile = chooseFile; self.paste = paste; self.createEmpty = createEmpty; self.cancel = cancel
            self.dropProfiles = dropProfiles; self.saving = saving; self.errorMessage = errorMessage
            self.session = session; self.moveToTrash = moveToTrash; self.keepFiles = keepFiles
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
                        skippedList
                    }
                }
            }
            .disabled(saving)
            .interactiveDismissDisabled(saving)
            .dropDestination(for: URL.self) { urls, _ in
                guard !urls.isEmpty, !saving else { return false }
                return dropProfiles(urls)
            }
            .buttonStyle(.macSecondary)
            .padding(20).frame(width: 520).background(MacDesign.pageBackground)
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
                        problems(MacTunnelProblems.lines(review.diagnostics, nameIsEmpty: review.name.isEmpty))
                        if review.nameHasError {
                            Text(MacImportGuidance.nameStep).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        if MacImportGuidance.needsNextStep(review) {
                            Text(MacImportGuidance.nextStep).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                                .fixedSize(horizontal: false, vertical: true)
                        }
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
                    let actions = MacImportAction.actions(for: review)
                    if let plain = actions.plain {
                        Button(plain) { accept(review, activate: false) }
                            .wgexControl(.importReview, "importLabel", label: plain)
                            .disabled(!review.canImport || session.isPreparing).lineLimit(1)
                    }
                    Button(actions.primary) { accept(review, activate: actions.activates) }
                        .wgexControl(.importReview, "importAndConnect", label: actions.primary)
                        .buttonStyle(.macPrimary).disabled(!review.canImport || session.isPreparing)
                        .keyboardShortcut(.defaultAction).lineLimit(1)
                }
            }
        }

        /// Ready, saving, failed or added: the four states of one review, each in its own words.
        @ViewBuilder private func singleStatus(_ review: ImportReviewModel) -> some View {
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
                if review.canImport {
                    Text(ImportCopy.ready).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                        .wgexAX(.importReview, "status", label: ImportCopy.ready)
                }
            }
        }

        /// What an earlier Add in this sheet already saved, so a failure on the last item never hides it.
        @ViewBuilder private var alreadyAdded: some View {
            if !session.addedNames.isEmpty {
                Text(ImportCopy.addedNames(session.addedNames)).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                    .fixedSize(horizontal: false, vertical: true).lineLimit(3)
            }
        }

        /// Files or items that produced no review, each with its reason.
        @ViewBuilder private var skippedList: some View {
            if !session.skipped.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text(ImportCopy.skippedTitle).font(.body.weight(.semibold))
                    ForEach(session.skipped) { item in
                        Text(verbatim: "\(item.name): \(item.reason)").font(MacDesign.small).foregroundStyle(MacDesign.label2)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading).padding(12).macCard(padding: 0)
                .accessibilityElement(children: .combine)
                .wgexAX(.importReview, "skipped", label: ImportCopy.skippedTitle)
            }
        }

        /// Progress while files are read; Cancel stays in the button row.
        @ViewBuilder private var preparationFooter: some View {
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
        private var trashOfferContent: some View {
            VStack(alignment: .leading, spacing: 14) {
                Text(ImportCopy.trashTitle).font(MacDesign.heading).lineLimit(1)
                ForEach(session.trashOffers) { source in
                    Text(ImportCopy.trashBody(source.name)).fixedSize(horizontal: false, vertical: true)
                }
                if session.trashFailed {
                    Text(ImportCopy.trashFailed).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                ForEach(session.notices, id: \.self) { notice in
                    Text(notice).font(MacDesign.small).foregroundStyle(MacDesign.label2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                skippedList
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
                        Button(ImportCopy.moveToTrash, action: moveToTrash)
                            .wgexControl(.importReview, "moveToTrash", label: ImportCopy.moveToTrash)
                            .buttonStyle(.macPrimary).lineLimit(1)
                    }
                }
            }
        }

        private func reviewDetails(_ review: ImportReviewModel) -> some View {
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
                valueRow(MacStrings.server, value: server(review.profile))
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
                Divider().padding(.leading, 12)
                valueRow(MacStrings.dns, value: summary.dns)
                    .wgexAX(.importReview, "dnsServers", label: MacStrings.dns)
            }.macCard(padding: 0)
        }

        private func duplicateChoice(_ review: ImportReviewModel) -> some View {
            VStack(alignment: .leading, spacing: 8) {
                Text(MacStrings.matchingTunnelExists).font(.body.weight(.semibold))
                Text(MacStrings.keepBothOrReplaceTunnel).font(MacDesign.note).foregroundStyle(MacDesign.label2)
                    .fixedSize(horizontal: false, vertical: true)
                Picker(MacStrings.duplicate, selection: Binding(
                    get: { review.isReplacing }, set: { review.setReplacing($0) },
                )) {
                    Text(MacStrings.keepBoth).tag(false); Text(MacStrings.replace).tag(true)
                }.wgexControl(.importReview, "duplicate", label: MacStrings.duplicate).pickerStyle(.segmented).labelsHidden()
                if let summary = MacImportAction.summary(for: review) {
                    Text(summary).font(MacDesign.note).fixedSize(horizontal: false, vertical: true)
                }
                if review.isReplacing {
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

        // MARK: Several configurations

        private var listContent: some View {
            let ticked = selection.ticked(in: reviews)
            let addTitle = selection.buttonTitle(in: reviews)
            let blocked = reviews.count { !$0.canImport && $0.saveState != .saving }
            return VStack(alignment: .leading, spacing: 14) {
                Text(MacStrings.reviewTunnelsTitle).font(MacDesign.heading).lineLimit(1)
                // Rows, not-read items and guidance scroll together; the totals and the buttons below stay in view.
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        LazyVStack(spacing: 0) {
                            ForEach(reviews) { review in
                                if review !== reviews.first {
                                    Divider().padding(.leading, 12)
                                }
                                listRow(review, index: reviews.firstIndex { $0 === review } ?? 0)
                            }
                        }.macCard(padding: 0)
                        skippedList
                        if MacImportGuidance.needsNextStep(reviews) {
                            Text(MacImportGuidance.nextStep).font(MacDesign.small).foregroundStyle(MacDesign.label2)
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
                        .disabled(ticked.isEmpty || session.isPreparing)
                }
            }
            .onChange(of: reviews.map(ObjectIdentifier.init)) { selection.prune(to: reviews) }
        }

        /// One tunnel of the list: a tick (none for a tunnel with errors), the name, the server, and its state: ready, why it
        /// cannot be added, saving, or why its save failed. A disclosure shows the summary and every warning before adding.
        private func listRow(_ review: ImportReviewModel, index: Int) -> some View {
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

        private func rowStatus(_ review: ImportReviewModel) -> String {
            switch review.saveState {
            case .saving: return ImportCopy.saving
            case let .failed(reason): return reason
            case .saved: return ImportCopy.saved
            case .idle:
                let lines = MacTunnelProblems.lines(review.diagnostics, nameIsEmpty: review.name.isEmpty)
                guard let first = lines.first else { return MacStrings.readyToAdd }
                // A tunnel with warnings only can be added; say so, with the count, before the details.
                return review.canImport ? "\(first) (\(lines.count) to review)" : first
            }
        }

        /// Native disclosure: summary rows and all problem lines for the row, so a warning can be read before adding.
        private func rowDetails(_ review: ImportReviewModel) -> some View {
            let summary = review.summary
            let lines = MacTunnelProblems.lines(review.diagnostics, nameIsEmpty: review.name.isEmpty)
            return DisclosureGroup(ImportCopy.details) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: "\(ImportCopy.rowDestination): \(summary.destination)")
                    Text(verbatim: "\(ImportCopy.rowPeers): \(summary.servers)")
                    Text(verbatim: "\(MacStrings.routes): \(summary.routes)").lineLimit(2).truncationMode(.middle)
                    Text(verbatim: "\(MacStrings.dns): \(summary.dns)").lineLimit(2).truncationMode(.middle)
                    ForEach(lines, id: \.self) { Text($0) }
                }
                .font(MacDesign.small).foregroundStyle(MacDesign.label2).frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
            }
            .font(MacDesign.small)
        }

        // MARK: Parts

        private var cancelButton: some View {
            Button(MacStrings.cancel, action: cancel).wgexControl(.importReview, "cancel", label: MacStrings.cancel)
                .keyboardShortcut(.cancelAction).lineLimit(1)
        }

        @ViewBuilder private func problems(_ lines: [String]) -> some View {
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

        private func valueRow(_ title: String, value: String) -> some View {
            MacSheetRow(title) {
                Text(value).lineLimit(1).truncationMode(.middle).foregroundStyle(MacDesign.label2).textSelection(.enabled)
            }
            .accessibilityElement(children: .combine)
            .accessibilityValue(value)
        }

        private func server(_ profile: TunnelProfile) -> String {
            profile.peers.first?.endpoint.map(EndpointText.format) ?? MacStrings.unavailable
        }

        private func addresses(_ profile: TunnelProfile) -> String {
            let text = profile.interface.addresses.map(\.stringRepresentation).joined(separator: ", ")
            return text.isEmpty ? MacStrings.unavailable : text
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

        public static func actions(for review: ImportReviewModel) -> Actions {
            guard let name = review.replacementName else {
                return Actions(plain: MacStrings.add, primary: MacStrings.addAndActivate, activates: true)
            }
            if review.replacementRestartsTunnel {
                return Actions(plain: nil, primary: MacStrings.replaceAndRestartAction(name), activates: false)
            }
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
    }

    /// Keep Both: a name already in use gets a numbered suffix, as the review always did.
    public enum MacImportNaming {
        public static func unique(_ name: String, among profiles: [TunnelProfile]) -> String {
            let names = Set(profiles.map { $0.name.lowercased() })
            var candidate = name
            var suffix = 2
            while names.contains(candidate.lowercased()) {
                candidate = MacStrings.profileNameWithSuffix(String(name), String(suffix)); suffix += 1
            }
            return candidate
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
