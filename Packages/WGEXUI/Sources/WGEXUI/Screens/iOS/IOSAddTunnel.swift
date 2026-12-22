// SPDX-License-Identifier: MIT

#if os(iOS)
    import SwiftUI
    import UIKit
    import UniformTypeIdentifiers
    import WGEXCore

    /// Where a tunnel comes from. `review` only presents a review that another route queued (Open In, the share sheet).
    public enum IOSImportSource: Sendable {
        case scan, files, paste, review
    }

    /// The Add a Tunnel sheet (SPEC 6.1 carried to iOS by SPEC 10): Scan QR Code…, Import from File… (.conf or .zip),
    /// Paste Configuration… and Create Empty Tunnel. Every source ends in Review Tunnel; a zip with several tunnels ends
    /// in Review Tunnels, the ticked list. Open In and the share sheet arrive here as a queued review.
    public struct IOSAddTunnelSheet<Model: IOSAppState>: View {
        private enum Step: Hashable {
            case scan, paste
        }

        private let model: Model
        private let onDone: () -> Void
        private let createEmpty: () -> Void
        /// True where nothing may connect yet (guided migration): a review offers Add only.
        private let addOnly: Bool
        @State private var path: [Step]
        @State private var picking: Bool
        @State private var selection = MacImportSelection()
        /// Whether the explanation of iOS's VPN request has been read; the first save can cause that request.
        @State private var explained: Bool
        @State private var declined = false
        /// A source asked for before the explanation; it starts only after Continue.
        @State private var heldSource: IOSImportSource?

        /// `createEmpty` closes the sheet and opens the editor for a new tunnel. `installExplained` is true where the
        /// caller (first-run setup) has already explained the request.
        public init(
            model: Model,
            initialSource: IOSImportSource = .review,
            installExplained: Bool = false,
            addOnly: Bool = false,
            createEmpty: @escaping () -> Void,
            onDone: @escaping () -> Void,
        ) {
            self.model = model; self.onDone = onDone; self.createEmpty = createEmpty; self.addOnly = addOnly
            let needsNotice = IOSInstallNotice.isNeeded(
                profileCount: model.profiles.count, restorationPending: model.restorationPending, acknowledged: installExplained,
            )
            _explained = State(initialValue: installExplained)
            _heldSource = State(initialValue: needsNotice && initialSource != .review ? initialSource : nil)
            let initialSource = needsNotice ? IOSImportSource.review : initialSource
            let first: [Step] = switch initialSource {
            case .scan: [.scan]
            case .paste: [.paste]
            case .files, .review: []
            }
            _path = State(initialValue: first)
            _picking = State(initialValue: initialSource == .files)
        }

        private var fileTypes: [UTType] {
            [UTType("com.wireguard.config"), .zip, .plainText].compactMap(\.self)
        }

        public var body: some View {
            NavigationStack(path: $path) {
                root
                    .navigationDestination(for: Step.self) { step in
                        switch step {
                        case .scan: IOSScanPage(model: model) { path = [] }
                        case .paste: IOSPastePage(model: model) { path = [] }
                        }
                    }
            }
            .fileImporter(isPresented: $picking, allowedContentTypes: fileTypes, allowsMultipleSelection: true) { result in
                if case let .success(urls) = result, !urls.isEmpty {
                    model.importFiles(at: urls)
                }
            }
            // A review replaces whatever source page is showing.
            .onChange(of: model.review == nil) { _, empty in
                if !empty {
                    path = []
                }
            }
            .onChange(of: model.profiles.count) { old, new in
                // Add and Activate keeps the sheet open to report the start; a plain Add closes it.
                // The offer to delete the picked files is answered first.
                if new > old, model.review == nil, model.importOutcome == nil, model.pickedFileOffer == nil {
                    onDone()
                }
            }
            .interactiveDismissDisabled(model.isBusy)
            // Named before anything is saved or stopped; an alert is left only by one of its buttons.
            .alert(model.switchRequest?.title ?? "", isPresented: Binding(get: { model.switchRequest != nil }, set: { _ in })) {
                Button(model.switchRequest?.confirmTitle ?? "") { Task { await model.confirmSwitch() } }
                Button(MacStrings.cancel, role: .cancel) { model.cancelSwitch() }
            } message: {
                Text(model.switchRequest?.message ?? "")
            }
        }

        private var noticeNeeded: Bool {
            IOSInstallNotice.isNeeded(
                profileCount: model.profiles.count, restorationPending: model.restorationPending, acknowledged: explained,
            )
        }

        @ViewBuilder private var root: some View {
            if model.restorationPending {
                IOSRestoringView()
            } else if noticeNeeded {
                installNotice
            } else if let offer = model.pickedFileOffer, model.review == nil {
                pickedFileView(offer)
            } else if let outcome = model.importOutcome {
                outcomeView(outcome)
            } else if let review = model.review {
                // A single tunnel in an archive that held other files still shows the list that names them.
                if model.pendingReviewCount > 1 || !model.importSkipped.isEmpty {
                    reviewList
                } else {
                    singleReview(review)
                }
            } else {
                sources
            }
        }

        // MARK: Sources

        private var sources: some View {
            Form {
                Section {
                    Button(PlatformStrings.scanQRCode, systemImage: "qrcode.viewfinder") { path = [.scan] }
                        .accessibilityIdentifier("wgex.importScan")
                    Button(MacStrings.importFromFile, systemImage: "doc.badge.plus") { picking = true }
                        .accessibilityIdentifier("wgex.chooseFile")
                    Button(PlatformStrings.pasteConfiguration, systemImage: "doc.on.clipboard") { path = [.paste] }
                        .accessibilityIdentifier("wgex.importPaste")
                    Button(MacStrings.createEmptyTunnel, systemImage: "square.and.pencil", action: createEmpty)
                        .accessibilityIdentifier("wgex.createEmpty")
                } header: {
                    Text(PlatformStrings.addATunnelMessageIOS).textCase(nil)
                }
                .accessibilityIdentifier("wgex.importSources")
                if let message = model.operationMessage {
                    Section { Text(message) }
                }
            }
            .formStyle(.iosCards)
            .navigationTitle(MacStrings.addATunnelTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button(MacStrings.cancel, action: cancel) } }
        }

        // MARK: Review Tunnel

        private func singleReview(_ review: ImportReviewModel) -> some View {
            ImportReviewScreen(model: review, onImport: { profile, secrets in
                try model.importReviewed(profile, secrets: secrets, connect: false)
            }, onImportAndConnect: { profile, secrets in
                try model.importReviewed(profile, secrets: secrets, connect: true)
            }, labels: ImportReviewLabels(
                title: MacStrings.reviewTunnelTitle, add: MacStrings.add, addAndActivate: MacStrings.addAndActivate,
            ), operationMessage: model.operationMessage, offersActivation: !addOnly)
                .id(ObjectIdentifier(review))
                .formStyle(.iosCards)
                .navigationBarTitleDisplayMode(.inline)
                .safeAreaInset(edge: .top, spacing: 0) {
                    if review.profile.protection.ipv6Policy == .blockOutside {
                        Text(PlatformStrings.ipv6BlockedOutsideTunnel)
                            .font(IOSDesign.footer).foregroundStyle(IOSDesign.textSecondary)
                            .padding(IOSDesign.Space.page).frame(maxWidth: .infinity, alignment: .leading)
                            .background(IOSDesign.pageBackground)
                    }
                }
                .disabled(model.isBusy)
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button(MacStrings.cancel, action: cancel) } }
        }

        // MARK: Add and Activate result

        /// Saving and starting are reported as two results; a failed start says what is connected now.
        private func outcomeView(_ outcome: IOSImportOutcome) -> some View {
            Form {
                Section {
                    Label(outcome.savedLine, systemImage: "checkmark.circle")
                    HStack(spacing: IOSDesign.Space.medium) {
                        switch outcome.start {
                        case .starting, .connecting: ProgressView()
                        case .started: Image(systemName: "checkmark.circle").accessibilityHidden(true)
                        case .failed: Image(systemName: "exclamationmark.triangle").accessibilityHidden(true)
                        }
                        Text(outcome.startLine)
                    }
                    .accessibilityElement(children: .combine)
                }
                if let message = model.operationMessage {
                    Section { Text(message) }
                }
            }
            .formStyle(.iosCards)
            .navigationTitle(MacStrings.addATunnelTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button(MacStrings.done) { model.dismissImportOutcome(); onDone() }
                        .disabled(!outcome.isFinished)
                }
            }
        }

        // MARK: Review Tunnels (M07-T09's ticked list)

        private var reviewList: some View {
            let reviews = model.pendingReviews
            let ticked = selection.ticked(in: reviews)
            let leftOut = reviews.filter { !$0.canImport }.map(\.name)
            let addTitle = selection.buttonTitle(in: reviews)
            return Form {
                Section {
                    ForEach(Array(reviews.enumerated()), id: \.offset) { index, review in
                        Toggle(isOn: Binding(
                            get: { selection.isTicked(review) },
                            set: { selection.set(review, ticked: $0) },
                        )) {
                            Text(review.name).lineLimit(1).truncationMode(.middle)
                            Text(
                                review.canImport ? MacImportSelection.endpoint(review) : review.errors.first?.message ?? MacStrings
                                    .unavailable,
                            )
                            .lineLimit(2)
                        }
                        .toggleStyle(IOSTickStyle())
                        .disabled(!review.canImport)
                        .accessibilityIdentifier("wgex.importReview.item.\(index)")
                    }
                } footer: {
                    if !leftOut.isEmpty {
                        Text(MacStrings.leftOutWithErrors(leftOut.joined(separator: ", ")))
                    }
                }
                if !model.importSkipped.isEmpty {
                    Section(ImportCopy.skippedTitle) {
                        ForEach(model.importSkipped) { item in
                            Text(verbatim: item.line)
                        }
                    }
                }
                if let message = model.operationMessage {
                    Section { Text(message) }
                }
            }
            .formStyle(.iosCards)
            .navigationTitle(MacStrings.reviewTunnelsTitle)
            .navigationBarTitleDisplayMode(.inline)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                IOSSheetActionBar {
                    Button { Task { await add(ticked) } } label: { Text(addTitle).frame(maxWidth: .infinity) }
                        .buttonStyle(.borderedProminent)
                        .disabled(ticked.isEmpty || model.isBusy)
                        .accessibilityIdentifier("wgex.importReview.addAll")
                }
            }
            .disabled(model.isBusy)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button(MacStrings.cancel, action: cancel) } }
            .onChange(of: reviews.map(ObjectIdentifier.init)) { selection.prune(to: model.pendingReviews) }
        }

        /// Saves the ticked reviews in list order and drops the unticked ones, through the queue's own confirm and skip,
        /// so every save takes the single review's path. A save that fails stops here and leaves its review showing.
        private func add(_ ticked: [ImportReviewModel]) async {
            while let review = model.review {
                if ticked.contains(where: { $0 === review }) {
                    let before = model.pendingReviewCount
                    await model.confirmImport()
                    if model.pendingReviewCount == before {
                        return
                    }
                } else {
                    model.skipReview()
                }
            }
        }

        private func cancel() {
            model.cancelImport()
            onDone()
        }
    }

    extension IOSAddTunnelSheet {
        // MARK: Delete the picked files

        /// After the last review of picked files was added: an export from the official app holds every private key in plain
        /// text, so the files are offered for deletion. Nothing is removed until Delete File; a refused removal keeps the
        /// offer and says where to delete the file.
        private func pickedFileView(_ offer: IOSPickedFileOffer) -> some View {
            let many = offer.names.count > 1
            return Form {
                Section {
                    if offer.offersDeletion {
                        Text(PlatformStrings.pickedFileBody(offer.names))
                    }
                    // Each file is its own choice: ticked at first, and only the ticked ones are deleted.
                    if many {
                        ForEach(offer.files) { file in
                            Toggle(file.name, isOn: Binding(
                                get: { model.pickedFileOffer?.files.first { $0.id == file.id }?.isTicked ?? false },
                                set: { model.setPickedFile(file.id, ticked: $0) },
                            ))
                            .accessibilityIdentifier("wgex.pickedFiles.file")
                        }
                    }
                    ForEach(offer.notices, id: \.self) { Text($0) }
                    if offer.failed {
                        Text(PlatformStrings.pickedFileNotRemoved).foregroundStyle(IOSDesign.textSecondary)
                            .accessibilityIdentifier("wgex.pickedFiles.notRemoved")
                    }
                } header: {
                    Text(PlatformStrings.pickedFileTitle).textCase(nil)
                }
                Section {
                    if offer.offersDeletion {
                        // No default action: the destructive choice is never the one a stray tap lands on.
                        Button(many ? PlatformStrings.pickedFilesDeleteSelected : PlatformStrings.pickedFileDelete, role: .destructive) {
                            model.deletePickedFiles()
                            if model.pickedFileOffer == nil { onDone() }
                        }
                        .disabled(!offer.hasTicked)
                        .accessibilityIdentifier("wgex.pickedFiles.delete")
                        Button(many ? PlatformStrings.pickedFilesKeep : PlatformStrings.pickedFileKeep) {
                            model.keepPickedFiles(); onDone()
                        }
                        .accessibilityIdentifier("wgex.pickedFiles.keep")
                    } else {
                        Button(PlatformStrings.pickedFileDone) { model.keepPickedFiles(); onDone() }
                            .accessibilityIdentifier("wgex.pickedFiles.done")
                    }
                }
            }
            .formStyle(.iosCards)
            .navigationTitle(MacStrings.addATunnelTitle)
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarBackButtonHidden()
            .accessibilityIdentifier("wgex.pickedFiles")
        }

        // MARK: Before the first VPN request

        /// Shown before any source, review or draft can reach a save: the first save makes iOS ask to add a VPN.
        /// Not Now leaves everything as it was and says so.
        private var installNotice: some View {
            Form {
                Section {
                    Text(declined ? PlatformStrings.installNoticeDeferred : PlatformStrings.installNoticeBody)
                } header: {
                    Text(declined ? MacStrings.addATunnelTitle : PlatformStrings.installNoticeTitle).textCase(nil)
                }
                if !declined {
                    Section {
                        Button(PlatformStrings.installNoticeContinue, action: acknowledge)
                            .accessibilityIdentifier("wgex.installNotice.continue")
                        Button(PlatformStrings.installNoticeDefer) { declined = true }
                            .accessibilityIdentifier("wgex.installNotice.defer")
                    }
                } else {
                    Section { Button(MacStrings.done, action: cancel) }
                }
            }
            .formStyle(.iosCards)
            .navigationTitle(MacStrings.addATunnelTitle)
            .navigationBarTitleDisplayMode(.inline)
            .accessibilityIdentifier("wgex.installNotice")
        }

        private func acknowledge() {
            explained = true
            switch heldSource {
            case .scan: path = [.scan]
            case .paste: path = [.paste]
            case .files: picking = true
            case .review, nil: break
            }
            heldSource = nil
        }
    }

    /// Shown while stored tunnels are still being restored: a returning user waits, and is not asked to set up again.
    // swiftformat:disable redundantInternal
    internal struct IOSRestoringView: View {
        internal var body: some View {
            ProgressView {
                Text(PlatformStrings.restoringTitle)
                Text(PlatformStrings.restoringBody)
            }
            .padding(IOSDesign.Space.page)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(IOSDesign.pageBackground)
            .accessibilityIdentifier("wgex.restoring")
        }
    }

    /// A device build that cannot open the app group: a dead end by design, never a fallback to temporary storage.
    internal struct IOSStorageUnavailableView: View {
        internal var body: some View {
            ContentUnavailableView {
                Label(PlatformStrings.storageUnavailableTitle, systemImage: "exclamationmark.triangle")
            } description: {
                Text(PlatformStrings.storageUnavailableBody)
            }
            .padding(IOSDesign.Space.page)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(IOSDesign.pageBackground)
            .accessibilityIdentifier("wgex.storageUnavailable")
        }
    }

    /// The stored tunnels cannot be read yet. The app retries when protected data becomes available.
    internal struct IOSLockedView: View {
        internal var body: some View {
            ContentUnavailableView {
                Label(PlatformStrings.lockedTitle, systemImage: "lock")
            } description: {
                Text(PlatformStrings.lockedBody)
            }
            .padding(IOSDesign.Space.page)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(IOSDesign.pageBackground)
            .accessibilityIdentifier("wgex.locked")
        }
    }

    // swiftformat:enable redundantInternal

    /// A sheet page's default action as a full-width primary button, pinned under the cards on the page background.
    private struct IOSSheetActionBar<Content: View>: View {
        @ViewBuilder let content: Content

        var body: some View {
            content
                .padding(.horizontal, IOSDesign.Space.page).padding(.vertical, IOSDesign.Space.groupGap)
                .frame(maxWidth: .infinity)
                .background(IOSDesign.pageBackground)
        }
    }

    /// A tick at the leading edge, as in a system selection list; a review with errors shows none.
    private struct IOSTickStyle: ToggleStyle {
        @Environment(\.isEnabled) private var isEnabled

        func makeBody(configuration: Configuration) -> some View {
            Button { configuration.isOn.toggle() } label: {
                HStack(spacing: IOSDesign.Space.medium) {
                    Image(systemName: configuration.isOn ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(configuration.isOn ? IOSDesign.accent : IOSDesign.label3)
                        .opacity(isEnabled ? 1 : 0)
                        .accessibilityHidden(true)
                    IOSRowLabel { configuration.label }
                    Spacer(minLength: 0)
                }
                // The whole card row, padding included, ticks.
                .frame(minHeight: IOSDesignScale.minimumTouchHeight - 2 * IOSDesign.Space.rowVertical)
                .iosRowHitArea()
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(configuration.isOn ? .isSelected : [])
        }
    }

    /// The camera for a WireGuard QR code. Waiting, denied permission, no camera and an unreadable code each say what
    /// happened and offer the way back to the other sources; a payload opens exactly one review.
    private struct IOSScanPage<Model: IOSAppState>: View {
        let model: Model
        let back: () -> Void
        @State private var state = IOSScanState.preparing
        @State private var attempt = 0
        @Environment(\.openURL) private var openURL

        var body: some View {
            ZStack {
                if let explanation = state.explanation {
                    failure(explanation)
                } else {
                    camera
                }
            }
            .accessibilityIdentifier("wgex.qrScanner")
            .navigationTitle(PlatformStrings.scanQRCode)
            .navigationBarTitleDisplayMode(.inline)
        }

        private var camera: some View {
            IOSQRScannerView(onRunning: {
                state = state.applying(.running)
            }, onPayload: { payload in
                guard state != .delivered else { return }
                state = state.applying(.payload)
                model.prepareScannedCode(payload)
                back()
            }, onFailure: { failure in
                state = state.applying(.failure(failure))
            })
            .id(attempt)
            // The preview fills the area under the navigation bar and follows the window; the bar stays on top.
            .ignoresSafeArea(edges: .bottom)
            .overlay {
                if !state.isPreparing {
                    RoundedRectangle(cornerRadius: IOSDesign.Radius.card)
                        .strokeBorder(.white.opacity(0.9), lineWidth: 3)
                        .aspectRatio(1, contentMode: .fit)
                        .padding(48)
                        .allowsHitTesting(false)
                        .accessibilityHidden(true)
                }
            }
            .overlay(alignment: .bottom) {
                if !state.isPreparing {
                    Text(PlatformStrings.scanGuide)
                        .font(IOSDesign.footer)
                        .padding(IOSDesign.Space.medium)
                        .background(.regularMaterial, in: .capsule)
                        .padding(.bottom, IOSDesign.Space.page)
                }
            }
            .overlay {
                if state.isPreparing {
                    ProgressView(PlatformStrings.scanPreparing)
                        .padding(IOSDesign.Space.page)
                        .background(.regularMaterial, in: .rect(cornerRadius: IOSDesign.Radius.card))
                }
            }
        }

        private func failure(_ explanation: (title: String, body: String)) -> some View {
            ContentUnavailableView {
                Label(explanation.title, systemImage: "camera")
            } description: {
                Text(explanation.body)
            } actions: {
                if state.offersSettings, let url = URL(string: UIApplication.openSettingsURLString) {
                    Button(PlatformStrings.scanOpenSettings) { openURL(url) }
                }
                if state.offersRetry {
                    Button(PlatformStrings.scanTryAgain) { state = .preparing; attempt += 1 }
                }
                Button(PlatformStrings.scanOtherSources, action: back)
            }
        }
    }

    /// A pasted configuration. The text is cleared when the page closes or the app leaves the foreground.
    private struct IOSPastePage<Model: IOSAppState>: View {
        let model: Model
        let back: () -> Void
        @State private var text = ""
        @FocusState private var focused: Bool
        @Environment(\.scenePhase) private var scenePhase

        var body: some View {
            Form {
                Section {
                    TextEditor(text: $text)
                        .focused($focused)
                        .frame(minHeight: 180)
                        .scrollContentBackground(.hidden)
                        .font(IOSDesign.body.monospaced())
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                        .privacySensitive().accessibilityIdentifier("wgex.pasteConfiguration")
                }
            }
            .formStyle(.iosCards)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                IOSSheetActionBar {
                    Button {
                        focused = false
                        model.prepareImport(text)
                        text = ""
                        if model.review == nil {
                            back()
                        }
                    } label: {
                        Text(PlatformStrings.reviewConfiguration).frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(text.isEmpty)
                    .accessibilityIdentifier("wgex.reviewConfiguration")
                }
            }
            .navigationTitle(PlatformStrings.pasteConfiguration)
            .navigationBarTitleDisplayMode(.inline)
            .scrollDismissesKeyboard(.interactively)
            .toolbar {
                ToolbarItemGroup(placement: .keyboard) {
                    Spacer()
                    Button(MacStrings.done) { focused = false }.accessibilityIdentifier("wgex.pasteDone")
                }
            }
            .onChange(of: scenePhase) { _, phase in
                if phase != .active {
                    text = ""
                }
            }
            .onDisappear { text = "" }
        }
    }
#endif
