// SPDX-License-Identifier: MIT
import Foundation

/// What an export attempt is known to have done, shown where the export was started. A share sheet that was only opened
/// has no outcome: the system gives no word on whether anything was delivered.
public nonisolated enum ExportOutcome: Equatable, Sendable {
    /// The QR code is on screen.
    case qrShown
    /// One configuration file was written to the chosen place.
    case fileSaved(name: String)
    /// The archive of every tunnel was written to the chosen place.
    case archiveSaved(tunnels: Int, name: String)
    /// The person closed the save panel; nothing was written.
    case cancelled
    case failed(Failure)

    public enum Failure: Equatable, Sendable {
        /// Keys could not be read or the file could not be written.
        case generic
        /// The configuration is too big for any QR code.
        case qrTooLarge
        /// The QR code could not be generated.
        case qrGeneration
        /// The space is too small to draw the code with whole pixels per module.
        case qrNoRoom
        case archiveTooManyTunnels
        case archiveTooLarge
        /// One tunnel of the archive could not be read; nothing was written.
        case archiveTunnelUnreadable(name: String)
    }

    public var isFailure: Bool {
        if case .failed = self { true } else { false }
    }

    public var message: String {
        switch self {
        case .qrShown: ExportCopy.qrShown
        case let .fileSaved(name): ExportCopy.fileSaved(name)
        case let .archiveSaved(tunnels, name): ExportCopy.archiveSaved(tunnels: tunnels, name: name)
        case .cancelled: ExportCopy.cancelled
        case .failed(.generic): ExportCopy.failedGeneric
        case .failed(.qrTooLarge): ExportCopy.qrTooLarge
        case .failed(.qrGeneration): ExportCopy.qrGeneration
        case .failed(.qrNoRoom): ExportCopy.qrNoRoom
        case .failed(.archiveTooManyTunnels): ExportCopy.archiveTooMany
        case .failed(.archiveTooLarge): ExportCopy.archiveTooLarge
        case let .failed(.archiveTunnelUnreadable(name)): ExportCopy.archiveTunnelUnreadable(name)
        }
    }
}

/// Words for the export choices: what each one contains and who can use it.
public nonisolated enum ExportCopy {
    public static let sectionTitle = "Export"
    public static let tunnelPreparing = "Reading this tunnel's keys…"

    /// Labels the row that names the tunnel a sheet or a keys confirmation is about.
    public static let tunnelLabel = "Tunnel"
    // The three single-tunnel exports, named by purpose and scope.
    public static let shareTitle = "Share without keys"
    public static let shareNote =
        "Shares this tunnel's settings with the keys left out. It cannot connect on its own. WGEX does not learn whether a share was completed."
    public static let fileTitle = "Save this tunnel as a .conf file with keys…"
    public static let fileNote = "Writes this one tunnel, with its private key and any preshared keys, to a file you choose."
    public static let qrTitle = "Show this tunnel as a QR code with keys"
    public static let qrNote =
        "Draws this one tunnel, with its private key, as a code on this screen. It is cleared when you close this window."

    /// A tunnel that cannot run yet (no address, server or AllowedIPs range): its file is a draft, and no QR code is drawn for it.
    public static let unfinished = "A tunnel that is not finished cannot connect yet, so its file is a draft, and no QR code is offered for it."
    public static let originalLinesOmitted = "Comments and unsupported lines from the original file are not included."

    /// Lines the file keeps from the original that the tunnel does not use, so what is exported is not only what WGEX shows.
    public static func unusedLinesKept(_ count: Int) -> String {
        count == 1
            ? "This file keeps 1 line from the original that WGEX does not use."
            : "This file keeps \(count) lines from the original that WGEX does not use."
    }

    public static let fileConfirmTitle = "Save this tunnel with its keys?"
    public static let fileConfirmMessage =
        "The .conf file contains the private key and any preshared keys of this one tunnel. Anyone with the file can use it. Save it only to a location you trust."
    public static let fileConfirmButton = "Save with Keys"
    public static let qrConfirmTitle = "Show the QR code with keys?"
    public static let qrConfirmMessage =
        "The QR code contains the private key of this one tunnel. Anyone who scans it can use the tunnel. Show it only where nobody else can see it."
    public static let qrConfirmButton = "Show QR Code"

    // The archive of every tunnel.
    public static let archiveTitle = "Export all tunnels with keys…"
    public static let archiveNote =
        "Writes every tunnel, each as its own .conf, into one .zip. The archive holds the private key and any preshared keys of every tunnel."
    public static let archiveConfirmTitle = "Export every tunnel with its keys?"
    public static let archiveConfirmMessage =
        "The .zip contains the private key and any preshared keys of every tunnel. Anyone with the file can use all of them. Save it only to a location you trust. WGEX can open it again as an import."
    public static let archiveConfirmButton = "Prepare Archive with Keys"
    public static let archivePreparing = "Preparing the archive…"
    public static let archiveFailed = "The archive could not be prepared. Nothing was shared. You can try again."
    public static let archiveRetry = "Try Again"
    public static let archiveReadyNote = "The archive is ready. Choose where to send it; it is deleted when you close the sheet."

    // Outcomes.
    public static let qrShown = "The QR code is shown below. It disappears when you close this window."
    public static func fileSaved(_ name: String) -> String {
        "Saved \(name). The file contains private keys."
    }

    public static func archiveSaved(tunnels: Int, name: String) -> String {
        "Saved \(tunnels) \(tunnels == 1 ? "tunnel" : "tunnels") to \(name). The archive contains private keys."
    }

    public static let cancelled = "Nothing was saved."
    public static let failedGeneric = MacStrings.theConfigurationCouldNotBe
    public static let qrTooLarge = MacStrings.thisConfigurationIsTooLargeFor
    public static let qrGeneration = "The QR code could not be generated. Save the tunnel as a file instead."
    public static let qrNoRoom = "There is not enough room to draw the QR code sharply. Enlarge the window and try again."
    public static let archiveTooMany = MacStrings.exportAllTooMany
    public static let archiveTooLarge = MacStrings.exportAllTooLarge
    public static func archiveTunnelUnreadable(_ name: String) -> String {
        "No archive was saved, because “\(name)” could not be exported. Check that the keys of that tunnel are available and try again."
    }
}
