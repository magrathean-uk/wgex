// SPDX-License-Identifier: MIT
// swiftformat:disable redundantInternal

#if os(macOS)
    import AppKit
    import Darwin
    import Foundation
    import WGEXCore
    import WGEXDaemonClient
    import WGEXUI

    /// Serves what the `wgex` command can ask of the running app. The command line has no Keychain access and never saves a
    /// tunnel, so it leaves a small request in the user's private spool folder; any program of the same user can write one
    /// too, so a request is never trusted for what it says about who sent it. It names an action and a tunnel identifier, and
    /// nothing else. Keys never leave through a request: an export request only opens the app's own export sheet (or its
    /// Export All flow), where the person uses the normal save panel and the normal keys confirmation. Turning the kill
    /// switch on is applied at once; turning it off asks first, in words that do not claim who asked.
    @MainActor
    internal final class MacCLIRequestServer {
        /// The one server of the real app; previews and tests build their own and never set this.
        internal static var running: MacCLIRequestServer?

        /// The question the person sees.
        internal struct Prompt: Equatable {
            internal let title: String
            internal let message: String
            internal let action: String
        }

        /// What came of the question. `expired`: nobody answered while the command was still waiting, so the question went away
        /// by itself and nothing changed; it is not a refusal and starts no quiet period.
        internal enum Answer: Equatable {
            case approved, declined, expired
        }

        private let spool: CLIAppSpool
        private unowned let model: MacAppModel
        private var source: any DispatchSourceFileSystemObject?
        private var draining = false
        private var again = false
        private var promptShowing = false
        /// The refusal times live in memory only. Keeping them across a relaunch would add nothing: a program that can
        /// relaunch the app can also edit its preferences, and every alert still defaults to Cancel and says a program asked.
        private var killSwitchOffRefusedAt: Date?
        private var exportClosedAt: Date?
        private var watchingExport: Task<Void, Never>?
        /// Test seam: the question to the person, answered without a window. The app goes on working while it is open: further
        /// requests are answered busy and the status keeps moving. The date is when the command stops waiting.
        internal var confirm: @MainActor (Prompt, Date) async -> Answer = { await MacCLIRequestServer.askPerson($0, until: $1) }
        /// Test seam: the wall clock, which also dates the request files.
        internal var now: @MainActor () -> Date = { Date() }
        /// Test seam: brings the app forward when its own sheet opens.
        internal var present: @MainActor () -> Void = { NSApp.activate(ignoringOtherApps: true) }
        /// After a refusal, requests of the same kind are ignored for this long. Tests shorten it.
        internal var quietPeriod: TimeInterval = 600
        internal var pollInterval: Duration = .milliseconds(400)
        /// How long an export waits for the main window to show. Tests shorten it.
        internal var windowWait: Duration = .seconds(5)
        /// False from the moment an uninstall removes the app's data until WGEX is set up again. The folder lies in that data, and
        /// looking for requests creates it when it is absent, so nothing is watched or served then.
        private var allowed: Bool {
            !model.persistence.writesSuspended
        }

        internal init(model: MacAppModel, spool: CLIAppSpool = .standard) {
            self.model = model; self.spool = spool
        }

        /// Watches the spool folder and serves what is waiting. Does nothing when the folder is not the user's private one; the
        /// app calls this again each time it becomes active, so a repaired folder is picked up then.
        internal func start() {
            guard allowed, source == nil, (try? spool.prepareDirectory()) != nil else { return }
            let descriptor = open(spool.directory.path, O_EVTONLY | O_CLOEXEC)
            guard descriptor >= 0 else { return }
            let watcher = DispatchSource.makeFileSystemObjectSource(
                fileDescriptor: descriptor, eventMask: [.write, .delete, .rename], queue: .main,
            )
            watcher.setEventHandler { [weak self] in
                MainActor.assumeIsolated { self?.folderChanged() }
            }
            watcher.setCancelHandler { close(descriptor) }
            watcher.resume()
            source = watcher
            wake()
        }

        /// A folder that was removed or moved away gets no more requests, so the one now at its path is watched instead.
        private func folderChanged() {
            guard let source, !source.data.isDisjoint(with: [.delete, .rename]) else { wake(); return }
            source.cancel()
            self.source = nil
            start()
        }

        internal func stop() {
            source?.cancel(); source = nil
            watchingExport?.cancel()
        }

        internal func wake() {
            guard allowed else { return }
            if promptShowing { answerWhilePrompting(); return }
            if draining { again = true; return }
            queueDrain()
        }

        /// While a prompt is on screen nothing else is shown or queued: whatever arrives is answered busy at once.
        internal func answerWhilePrompting() {
            for request in spool.pendingRequests(now: now()).map(\.request) where spool.claim(request) {
                spool.respond(CLIAppResponse(id: request.id, status: .busy))
            }
        }

        /// One request at a time, each fully answered before the next is looked at.
        internal func drain() async {
            guard !draining else { return }
            draining = true
            defer { draining = false }
            repeat {
                again = false
                guard allowed, let next = spool.pendingRequests(now: now()).first, spool.claim(next.request) else { continue }
                await spool.respond(CLIAppResponse(id: next.request.id, status: handle(next.request, submitted: next.submitted)))
                again = true
            } while again
        }

        /// `submitted` is when the command line began to wait: time in the queue counts towards its two minutes.
        internal func handle(_ request: CLIAppRequest, submitted: Date? = nil) async -> CLIAppResponse.Status {
            guard !model.shell.hostGuarded else { return .failed }
            switch request.action {
            case .setKillSwitch: return await setKillSwitch(request, submitted: submitted ?? now())
            case .openExport: return await openExport(request, submitted: submitted ?? now())
            case .openExportAll: return await openExportAll(submitted: submitted ?? now())
            }
        }

        // MARK: Kill switch

        private func setKillSwitch(_ request: CLIAppRequest, submitted: Date) async -> CLIAppResponse.Status {
            guard let id = request.profileID, let enabled = request.enabled,
                  let profile = model.shell.profiles.first(where: { $0.id == id })
            else { return .notFound }
            guard profile.protection.killSwitch != enabled else { return .done }
            guard unobstructed(for: id) else { return .busy }
            guard !enabled else { return await applyKillSwitch(id: id, enabled: true, shownName: nil) }
            if let refused = killSwitchOffRefusedAt, now() < refused.addingTimeInterval(quietPeriod) { return .declinedRecently }
            let restarts = model.shell.isRunningTunnel(id) ? " The running tunnel restarts." : ""
            let name = CLIText.shortName(profile.name)
            let answer = await ask(Prompt(
                title: "Turn off the kill switch?",
                message: "A program on this Mac asked to turn off the kill switch for “\(name)”.\(restarts)\n\n"
                    + "If you did not expect this, choose Cancel.",
                action: "Turn Off",
            ), submitted: submitted)
            switch answer {
            case .declined: killSwitchOffRefusedAt = now(); return .declined
            case .expired: return .failed
            case .approved: break
            }
            return await applyKillSwitch(id: id, enabled: false, shownName: profile.name)
        }

        /// Reads the tunnel again as it is now and changes only the kill-switch flag on that copy. A copy taken before the
        /// alert is never saved: an import or an edit may have replaced the tunnel meanwhile. A tunnel renamed since the person
        /// approved is not the one they were asked about.
        private func applyKillSwitch(id: UUID, enabled: Bool, shownName: String?) async -> CLIAppResponse.Status {
            guard var fresh = model.shell.profiles.first(where: { $0.id == id }) else { return .notFound }
            if let shownName, fresh.name != shownName { return .busy }
            guard unobstructed(for: id) else { return .busy }
            guard fresh.protection.killSwitch != enabled else { return .done }
            fresh.protection.killSwitch = enabled
            do { try await model.saveProtection(fresh) } catch is ProtectionSaveDeferred { return .busy } catch { return .failed }
            return .done
        }

        /// No editor on this tunnel, no import under way.
        private func unobstructed(for id: UUID) -> Bool {
            model.editor?.profileID != id && !model.importSaving
        }

        // MARK: Export

        /// Whether the main window can take another sheet right now: none of the app's own sheets, flows or prompts is up.
        private var windowFree: Bool {
            !promptShowing && watchingExport == nil && model.exportModel == nil && !model.exportAllConfirming
                && !model.exportAllChoosingFile && !model.exportAllRunning && !model.importing && !model.importSaving
                && model.editor == nil
        }

        /// Asks before a request may open one of the app's export flows. The request chose what is exported, so the question
        /// names it and says a program asked; Cancel is the default, so keys typed at a terminal cannot walk through the
        /// flow. A Cancel starts the same quiet period as closing the flow without exporting. Returns the refusal, or nil.
        private func refusesToOpen(_ prompt: Prompt, submitted: Date) async -> CLIAppResponse.Status? {
            switch await ask(prompt, submitted: submitted) {
            case .declined: exportClosedAt = now(); return .declined
            case .expired: return .failed
            case .approved: return nil
            }
        }

        private var exportRefusedRecently: Bool {
            exportClosedAt.map { now() < $0.addingTimeInterval(quietPeriod) } ?? false
        }

        /// Opens the main window, which carries the export sheets, and waits until it shows. Without it nothing would appear.
        private func openMainWindow() async -> Bool {
            model.requestWindow(.manageTunnels)
            present()
            let deadline = ContinuousClock.now + windowWait
            while !model.mainWindowVisible {
                guard ContinuousClock.now < deadline, await (try? Task.sleep(for: .milliseconds(20))) != nil else { return false }
            }
            return true
        }

        /// Opens the app's own export sheet for the tunnel: its normal save panel and keys confirmation do the rest. Nothing
        /// is written for the request.
        private func openExport(_ request: CLIAppRequest, submitted: Date) async -> CLIAppResponse.Status {
            guard let id = request.profileID, let profile = model.shell.profiles.first(where: { $0.id == id }) else { return .notFound }
            guard !exportRefusedRecently else { return .declinedRecently }
            guard windowFree else { return .busy }
            let name = CLIText.shortName(profile.name)
            let question = Prompt(
                title: "Open the export for “\(name)”?",
                message: "A program on this Mac asked to export “\(name)” with its keys. WGEX will open its export sheet for "
                    + "this tunnel; nothing is saved until you confirm there.\n\nIf you did not expect this, choose Cancel.",
                action: "Open Export",
            )
            if let refusal = await refusesToOpen(question, submitted: submitted) { return refusal }
            guard await openMainWindow() else { return .failed }
            do {
                let secrets = try await model.storedSecrets(profile)
                // The tunnel is read again: the sheet must show what is saved now, and nothing else may have opened meanwhile.
                guard windowFree, let fresh = model.shell.profiles.first(where: { $0.id == id }), fresh == profile else { return .busy }
                model.shell.windowSelection = .tunnel(id)
                let sheet = ExportModel(profile: fresh, secrets: secrets)
                model.exportModel = sheet
                let window = model
                watch { window.exportModel === sheet } closed: { !sheet.keysWereReleased }
                return .opened
            } catch { return .failed }
        }

        private func openExportAll(submitted: Date) async -> CLIAppResponse.Status {
            let count = model.shell.profiles.count
            guard count > 0 else { return .failed }
            guard !exportRefusedRecently else { return .declinedRecently }
            guard windowFree else { return .busy }
            let what = count == 1 ? "your tunnel with its keys" : "all \(count) tunnels with their keys"
            let question = Prompt(
                title: "Open Export All?",
                message: "A program on this Mac asked to export \(what). WGEX will ask you to confirm and to choose where "
                    + "to save.\n\nIf you did not expect this, choose Cancel.",
                action: "Continue",
            )
            if let refusal = await refusesToOpen(question, submitted: submitted) { return refusal }
            guard await openMainWindow() else { return .failed }
            guard windowFree, !model.shell.profiles.isEmpty else { return .busy }
            model.requestExportAll()
            guard model.exportAllConfirming else { return .busy }
            let window = model
            watch { window.exportAllConfirming || window.exportAllChoosingFile || window.exportAllRunning } closed: {
                // A saved or failed archive is an attempt; a cancelled or abandoned flow ends with neither.
                switch window.exportAllOutcome {
                case .archiveSaved, .failed: false
                default: true
                }
            }
            return .opened
        }

        /// Follows the app's own flow until it ends. A flow that ends without a key having been exported starts the quiet
        /// period for further open-export requests.
        private func watch(
            while open: @escaping @MainActor () -> Bool, closed withoutExport: @escaping @MainActor () -> Bool,
        ) {
            watchingExport = Task { [weak self] in
                defer { self?.watchingExport = nil }
                while !Task.isCancelled {
                    guard let self else { return }
                    if open() { try? await Task.sleep(for: pollInterval); continue }
                    // One more look: between the confirmation closing and the save starting nothing is open for a moment.
                    try? await Task.sleep(for: pollInterval)
                    if open() { continue }
                    if withoutExport() { exportClosedAt = now() }
                    return
                }
            }
        }

        // MARK: Alert

        /// Asks, and answers `expired` for a yes that comes after the command line has stopped waiting, or while the app's data
        /// is being removed: nothing changes then. A request that waited too long before it got here is not asked about at all.
        private func ask(_ prompt: Prompt, submitted: Date) async -> Answer {
            let expiry = submitted.addingTimeInterval(CLIAppSpool.defaultWait)
            guard now() < expiry else { return .expired }
            promptShowing = true
            let answer = await confirm(prompt, expiry)
            promptShowing = false
            return answer == .approved && (now() >= expiry || !allowed) ? .expired : answer
        }

        /// A modal question with Cancel as the default button: a stray Return typed at the terminal must not approve it.
        ///
        /// The alert is started by the run loop, not by this task: a task on the main actor runs inside the main queue, and an
        /// alert started there would hold up everything else on that queue (further requests, status updates) until it closes.
        private static func askPerson(_ prompt: Prompt, until expiry: Date) async -> Answer {
            await withCheckedContinuation { continuation in
                MacUninstallComposition.onMainRunLoop { continuation.resume(returning: showAlert(prompt, until: expiry)) }
            }
        }

        private static func showAlert(_ prompt: Prompt, until expiry: Date) -> Answer {
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = prompt.title
            alert.informativeText = prompt.message
            alert.addButton(withTitle: "Cancel")
            alert.addButton(withTitle: prompt.action)
            NSApp.activate(ignoringOtherApps: true)
            let expiring = Task { await end(alert, at: expiry) }
            defer { expiring.cancel() }
            return switch alert.runModal() {
            case .alertSecondButtonReturn: .approved
            case .abort: .expired
            default: .declined
            }
        }

        /// Ends the question when the command has stopped waiting, so a person who comes back later never answers a request that
        /// is over. Waits while another alert is in front: only this one is ended.
        private static func end(_ alert: NSAlert, at expiry: Date) async {
            do {
                try await Task.sleep(for: .seconds(max(0, expiry.timeIntervalSinceNow)))
                while NSApp.modalWindow !== alert.window { try await Task.sleep(for: .milliseconds(200)) }
            } catch { return }
            NSApp.stopModal(withCode: .abort)
            // The modal loop looks at its stop code only after an event, and this did not come from one.
            if let wake = NSEvent.otherEvent(
                with: .applicationDefined, location: .zero, modifierFlags: [], timestamp: 0, windowNumber: 0, context: nil,
                subtype: 0, data1: 0, data2: 0,
            ) { NSApp.postEvent(wake, atStart: true) }
        }
    }

    private extension MacCLIRequestServer {
        /// The queued pass reads the model, which the server does not own, so the task keeps it until the pass ends.
        func queueDrain() {
            Task { [model] in
                await drain()
                withExtendedLifetime(model) {}
            }
        }
    }

    internal extension MacCLIRequestServer {
        var isWatching: Bool {
            source != nil
        }

        /// WGEX is set up again after an uninstall that removed or was to remove the app's data: serves what is waiting.
        func resume() {
            start()
            wake()
        }
    }

    internal extension MacAppModel {
        /// Starts serving the command line's requests once the real daemon composition exists; previews do not. Safe to repeat:
        /// a server that is already watching its folder is left alone.
        func startCLIRequests() {
            guard daemon != nil else { return }
            let server = MacCLIRequestServer.running ?? MacCLIRequestServer(model: self)
            MacCLIRequestServer.running = server
            server.start()
        }
    }
#endif
