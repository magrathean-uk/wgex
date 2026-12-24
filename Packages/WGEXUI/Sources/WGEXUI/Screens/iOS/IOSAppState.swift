// SPDX-License-Identifier: MIT

#if os(iOS)
    import Foundation
    import Observation
    import SwiftUI
    import WGEXCore

    /// The shell's UI seam; storage and backend ownership remain in the application.
    @MainActor
    public protocol IOSAppState: AnyObject, Observable {
        var profiles: [TunnelProfile] { get }
        var selectedProfileID: UUID? { get set }
        var status: TunnelStatus { get }
        var protection: ProtectionPolicy { get set }
        var onboardingComplete: Bool { get set }
        /// The guided migration's saved progress; the app writes it with its preferences and reads it at launch.
        var migration: IOSMigrationProgress? { get set }
        var backendMessage: String { get }
        var operationMessage: String? { get }
        /// The tunnel `operationMessage` is about; nil when it is about no one tunnel.
        var operationMessageProfileID: UUID? { get }
        var isBusy: Bool { get }
        var userInitiated: Bool { get }
        /// Where the status report stands: waiting for the first one, current, or interrupted (#31).
        var reportState: IOSReportState { get }
        /// Asks the status source again after an interruption; the same restart the foreground uses.
        func checkStatusAgain() async
        var review: ImportReviewModel? { get }
        var importDiagnostics: [ConfigDiagnostic] { get }
        /// Files of an imported archive that were not tunnels, each with its reason; the review names them.
        var importSkipped: [ImportSkipped] { get }
        /// Reviews still waiting, the current one included; an archive queues one review per configuration.
        var pendingReviewCount: Int { get }
        /// Every review still waiting, the current one first; a zip import shows them as one ticked list.
        var pendingReviews: [ImportReviewModel] { get }
        var editor: ProfileEditorModel? { get }
        /// The profile the system reports running or starting, whoever started it (app, Settings > VPN, on-demand).
        var activeProfileID: UUID? { get }
        /// The active profile while a saved edit is being applied to its running tunnel, until the tunnel is back.
        var applyingProfileID: UUID? { get }
        /// The active tunnel's latest live sample while a detail watches it; nil otherwise.
        var statistics: TunnelStatistics? { get }
        /// The tunnel `statistics` was read from; a detail shows a sample only for its own tunnel.
        var statisticsProfileID: UUID? { get }
        /// Reads the current Wi-Fi SSID for the on-demand editor; nil where no VPN configuration can be installed.
        var connectedNetwork: (() async -> ConnectedNetworkReading)? { get }
        /// Merged app and extension lines, with UTC timestamps, while View Log is open.
        var logText: String { get }
        func watchLog() async
        /// A fresh UTF-8 snapshot with the shared log's export header.
        func exportLog() -> Data
        /// Writes a temporary ZIP only for an explicit export action. The share sheet removes it on dismissal.
        func exportArchive() async throws -> URL
        /// Reads one tunnel's keys and builds its export model. Called only after the person has confirmed that the export
        /// holds private keys.
        func exportModel(for profile: TunnelProfile) async throws -> ExportModel
        /// The pinned wireguard-go revision used by the bundled provider.
        var engineVersion: String { get }
        /// The bundled third-party notices, read once; nil when the build could not load them.
        var acknowledgements: String? { get }
        func toggleConnection() async
        /// Turns one tunnel on or off; turning one on stops any other first (one VPN at a time on iOS).
        func setTunnel(_ id: UUID, on: Bool) async
        /// Samples the active tunnel about once a second until the caller's task is cancelled; nothing polls otherwise.
        func watchStatistics() async
        func deleteProfile(_ id: UUID) async
        func prepareImport(_ text: String)
        func prepareScannedCode(_ payload: String)
        func reportScanFailure(_ failure: IOSScanFailure)
        func importFile(at url: URL)
        /// Why a file opened from another app was refused, until dismissed. Such a file has no review, so no sheet opens for it.
        var refusedFile: String? { get }
        func dismissRefusedFile()
        func createFromScratch()
        func skipReview()
        /// Drops every review. Does nothing while one is being saved.
        func cancelImport()
        /// Opens the next file that arrived while an import was being saved, if any. The shell calls it once no sheet or editor
        /// is open, so the file is reviewed after that import instead of replacing it.
        func openHeldImport()
        func confirmImport() async
        func importReviewed(_ profile: TunnelProfile, secrets: borrowing ParsedSecrets, connect: Bool) throws
        func deleteProfiles(at offsets: IndexSet) async
        func moveProfiles(from offsets: IndexSet, to destination: Int)
        func openEditor(_ profile: TunnelProfile) async
        /// Saves an edit and returns only when the outcome is known: it throws `EditorSaveRejected` when the edit was not
        /// saved and `EditorSaveUnconfirmed` when the wait ended before it could say. The editor stays dirty on a throw.
        func saveEditor(_ profile: TunnelProfile, secrets: borrowing ParsedSecrets) async throws
        func closeEditor()
        func savePreferences() async
        /// Add and Activate while another tunnel runs: set until the person confirms or cancels the switch.
        var switchRequest: IOSSwitchRequest? { get }
        /// The saved and started results of the last Add and Activate, until dismissed.
        var importOutcome: IOSImportOutcome? { get }
        /// The running tunnel whose saved protection change waits for a restart.
        var protectionRestartID: UUID? { get }
        func restartTunnel(_ id: UUID) async
        func confirmSwitch() async
        func cancelSwitch()
        func dismissImportOutcome()
        /// Saves one tunnel's protection policy, whichever tunnel is selected or running. False when it was not saved.
        func saveProtection(_ policy: ProtectionPolicy, for id: UUID) async -> Bool
        /// Saves the kill switch for a tunnel that has just proved itself, and when that tunnel is up restarts it (stop, start,
        /// wait until it is up again) so the saved setting is really in force. False when it was not saved. A restart that
        /// fails leaves the tunnel as the failure handling defines and tells the person the kill switch is on at the next connect.
        func armKillSwitch(_ policy: ProtectionPolicy, for id: UUID) async -> Bool
        /// The tunnel `armKillSwitch` is restarting; its page and the list show "Turning on the kill switch…". Nil otherwise.
        var killSwitchRestartingID: UUID? { get }
        /// The Pause for Sign-In window that is open, if any. The saved kill switch never changes; the VPN configuration does,
        /// until the window ends (AppModel+SignInPause.swift).
        var signInPause: IOSSignInPause? { get }
        /// Restarts the tunnel without the kill switch for the window's length. Only while the kill switch is in force.
        func startSignInPause(_ id: UUID) async
        /// Ends the window now: the saved setting is written back and the tunnel restarts with the kill switch.
        func endSignInPause() async
        /// Reads each file, queues one review per tunnel in them all, and tracks the files for the deletion offer.
        func importFiles(at urls: [URL])
        /// Files dropped on the iPad: read like picked ones; a copy the system handed over in place of the original is read,
        /// removed at once, and never offered for deletion.
        func importDroppedFiles(_ files: [IOSDroppedFile])
        /// The files to offer for deletion after the last review was added; nil while nothing is offered.
        var pickedFileOffer: IOSPickedFileOffer? { get }
        /// Ticks or unticks one offered file (ticked at first).
        func setPickedFile(_ id: UUID, ticked: Bool)
        /// Delete File, or Delete Selected: removes the ticked files (the system's trash where the file has one, else deleting it).
        func deletePickedFiles()
        /// Keep File: leaves them where they are.
        func keepPickedFiles()
        /// When the system says this tunnel's current connection began; nil when unknown or not connected.
        func connectedDate(of id: UUID) async -> Date?
        /// True when this tunnel's private key is not in the Keychain (a backup restored to another device): it is listed as
        /// needing its file again and cannot be started.
        func keyIsMissing(_ id: UUID) -> Bool
        /// True on a device build that cannot open the app group: nothing is read or written and a blocking page is shown.
        var storageUnavailable: Bool { get }
        /// True until the stored tunnels and preferences have been read once; a returning user sees a loading state, not setup.
        var restorationPending: Bool { get }
        /// True while the stored tunnels cannot be read (device locked, store denied). The list is then unknown, not empty,
        /// so the shell shows a locked state and never first-run setup.
        var storeLocked: Bool { get }
        /// Stored tunnels this version cannot read. They are not in `profiles`: they are listed apart, and only deleted from here.
        var unreadableTunnels: [IOSUnreadableTunnel] { get }
        /// Stops the tunnel if it runs and deletes everything stored for it.
        func deleteUnreadable(_ id: UUID) async
        /// True when the list held no tunnel at the moment the stored state was read. The model records it with the read, so
        /// the first-tunnel offer never depends on a screen having drawn the empty list in between.
        var listWasEmptyWhenRead: Bool { get }
        /// The kill switch offered at the first tunnel added outside the migration; nil until the person has answered.
        var firstTunnelOffer: IOSFirstTunnelOffer? { get set }
        /// The first-connect self-test while it runs; nil otherwise.
        var selfTestProgress: IOSSelfTestProgress? { get }
        /// The tunnel under test while `selfTestProgress` is set.
        var selfTestProfileID: UUID? { get }
        /// A failed self-test, shown until dismissed.
        var selfTestFailure: IOSSelfTestFailureNotice? { get }
        /// Tests a migrated tunnel after its first connection. It judges the tunnel (records a pass, or disconnects it) unless
        /// the calling task is cancelled first, which judges nothing. `connectionStart` is when this connection began.
        func runSelfTest(_ id: UUID, connectionStart: Date) async
        func dismissSelfTestFailure()
        /// WGEX's configuration seems to have been replaced by another VPN; nil when all is well.
        var takeoverNotice: IOSVPNTakeover.Notice? { get }
        /// Reads the system's configurations once; the foreground and every change notification call it.
        func checkTakeover() async
        /// Calls `checkTakeover` on every VPN status and configuration change notification until cancelled.
        func watchTakeover() async
    }

    public extension IOSAppState {
        var migration: IOSMigrationProgress? {
            get { nil }
            set {}
        }

        var operationMessageProfileID: UUID? { nil }

        /// What a place about tunnel `id` shows of `operationMessage`: nothing when the message is about another tunnel. With nil,
        /// only a message about no one tunnel.
        func operationMessage(for id: UUID?) -> String? {
            IOSOperationMessage.shown(operationMessage, about: operationMessageProfileID, on: id)
        }

        /// `operationMessage` where several tunnels are listed, naming the one it is about.
        var listedOperationMessage: String? {
            IOSOperationMessage.listed(operationMessage, name: profiles.first { $0.id == operationMessageProfileID }?.name)
        }

        /// What to ask before tunnel `id` is turned on: nil when no other tunnel is on.
        func switchQuestion(for id: UUID) -> IOSSwitchRequest? {
            guard let running = activeProfileID, running != id, isTunnelOn(running),
                  let current = profiles.first(where: { $0.id == running }), let next = profiles.first(where: { $0.id == id })
            else { return nil }
            return IOSSwitchRequest(runningName: current.name, incomingName: next.name, savesIncoming: false)
        }

        var restorationPending: Bool { false }
        var storageUnavailable: Bool { false }
        func keyIsMissing(_: UUID) -> Bool { false }
        var killSwitchRestartingID: UUID? { nil }
        var signInPause: IOSSignInPause? { nil }
        func startSignInPause(_: UUID) async {}
        func endSignInPause() async {}
        func importFiles(at urls: [URL]) { for url in urls { importFile(at: url) } }
        func importDroppedFiles(_ files: [IOSDroppedFile]) { importFiles(at: files.map(\.url)) }
        var pickedFileOffer: IOSPickedFileOffer? { nil }
        func setPickedFile(_: UUID, ticked _: Bool) {}
        func deletePickedFiles() {}
        func keepPickedFiles() {}
        func connectedDate(of _: UUID) async -> Date? { nil }
        func armKillSwitch(_ policy: ProtectionPolicy, for id: UUID) async -> Bool { await saveProtection(policy, for: id) }
        var storeLocked: Bool { false }
        var unreadableTunnels: [IOSUnreadableTunnel] { [] }
        func deleteUnreadable(_: UUID) async {}
        func openHeldImport() {}
        var listWasEmptyWhenRead: Bool { false }
        var acknowledgements: String? { nil }
        var firstTunnelOffer: IOSFirstTunnelOffer? {
            get { nil }
            set {}
        }

        var selfTestProgress: IOSSelfTestProgress? { nil }
        var selfTestProfileID: UUID? { nil }
        var refusedFile: String? { nil }
        func dismissRefusedFile() {}
        var selfTestFailure: IOSSelfTestFailureNotice? { nil }
        func runSelfTest(_: UUID, connectionStart _: Date) async {}
        func dismissSelfTestFailure() {}
        var takeoverNotice: IOSVPNTakeover.Notice? { nil }
        func checkTakeover() async {}
        func watchTakeover() async {}
        func checkStatusAgain() async {}
        func exportModel(for _: TunnelProfile) async throws -> ExportModel { throw ExportError.unsupportedPlatform }
        var switchRequest: IOSSwitchRequest? { nil }
        var importOutcome: IOSImportOutcome? { nil }
        var importSkipped: [ImportSkipped] { [] }
        var protectionRestartID: UUID? { nil }
        func restartTunnel(_: UUID) async {}
        func confirmSwitch() async {}
        func cancelSwitch() {}
        func dismissImportOutcome() {}
        func saveProtection(_: ProtectionPolicy, for _: UUID) async -> Bool { true }

        /// Whether the tunnel's page has something to show of its first connection: a running test, the restart for the kill
        /// switch or a failed test.
        func hasFirstConnectNotice(for id: UUID) -> Bool {
            selfTestProfileID == id || killSwitchRestartingID == id || selfTestFailure?.profileID == id
        }

        /// Whether the Add sheet closes once the offer to delete the picked files is answered: not while the offer stays, and not
        /// while Add and Activate still has its result to show.
        var closesAfterPickedFiles: Bool { pickedFileOffer == nil && importOutcome == nil }

        /// Files refused or left out of an import are remembered for the clean-up advice at once: an import that ends without
        /// being opened again would otherwise let it say the WireGuard app may go.
        func noteUnread(_ names: [String]) {
            guard !names.isEmpty, var progress = migration else { return }
            progress.leaveOut(names)
            if progress != migration { migration = progress }
        }

        /// Names what the waiting import would leave behind if it ended without the reviews in `added`, so the clean-up
        /// advice never tells a person to delete the only copy of a tunnel.
        func noteLeftOut(added: [ImportReviewModel] = []) {
            let reviewed = pendingReviews.filter { review in !added.contains { $0 === review } }.map(\.name)
            // A file of the archive that is no configuration is no tunnel, and the row "and N more" has no reason.
            let unread = importSkipped.filter { !$0.reason.isEmpty && $0.reason != ImportCopy.notAConfFile }.map(\.name)
            guard !(reviewed + unread).isEmpty, var progress = migration else { return }
            progress.leaveOut(reviewed + unread)
            if progress != migration { migration = progress }
        }

        /// The deletion routes share this: tunnels are deleted by identity, so a reordered or changed list deletes what was named.
        func deleteProfiles(ids: [UUID]) async {
            let offsets = IndexSet(profiles.enumerated().filter { ids.contains($0.element.id) }.map(\.offset))
            if !offsets.isEmpty {
                await deleteProfiles(at: offsets)
            }
        }

        /// The switch state: on while the tunnel is up or on its way up.
        func isTunnelOn(_ id: UUID) -> Bool {
            guard activeProfileID == id else { return false }
            switch status.phase {
            case .idle, .failed, .stopping: return false
            default: return true
            }
        }

        var selectedProfile: TunnelProfile? {
            profiles.first { $0.id == selectedProfileID }
        }

        var statusPresentation: IOSStatusPresentation {
            IOSStatusPresentation(status: status, userInitiated: userInitiated, report: reportState)
        }

        /// The one application-level line for a waiting, interrupted or unattributed report; nil when nothing needs saying.
        var statusNotice: IOSStatusNotice? {
            IOSStatusPresentation.notice(
                status: status, report: reportState, activeProfileID: activeProfileID,
                knownProfileIDs: Set(profiles.map(\.id)), userInitiated: userInitiated,
            )
        }

        var presentation: ProtectionPresentation {
            statusPresentation.protection
        }
    }
#endif
