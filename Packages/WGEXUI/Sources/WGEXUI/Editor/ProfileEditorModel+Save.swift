// SPDX-License-Identifier: MIT
import Foundation

/// Where an editor save is: nothing yet, writing, applying to a running tunnel, done, or ended without a confirmed result.
public enum EditorSaveStage: Equatable, Sendable {
    case idle
    case saving
    case applying
    case saved
    /// Not known whether the edit was saved or applied; the draft stays dirty.
    case unconfirmed(String)
    /// The edit was not saved; the draft stays dirty.
    case failed(String)

    /// True while the owner is still working, so the controls stay busy and the progress shows.
    public var isWorking: Bool {
        self == .saving || self == .applying
    }

    /// The text the editor shows for this stage, if any.
    public var message: String? {
        switch self {
        case .idle, .saved: nil
        case .saving: "Saving…"
        case .applying: "Applying changes to the running tunnel…"
        case let .unconfirmed(text), let .failed(text): text
        }
    }
}

/// An error that carries the copy the editor shows for it.
public protocol EditorSaveMessage: Error {
    var message: String { get }
}

/// The edit was not saved. The editor keeps the draft.
public struct EditorSaveRejected: EditorSaveMessage, Equatable {
    public let message: String

    public init(message: String) {
        self.message = message
    }
}

/// The wait ended before the owner could say whether the edit was saved or applied. The draft stays dirty; the owner
/// reports the late result itself.
public struct EditorSaveUnconfirmed: EditorSaveMessage, Equatable {
    public let message: String

    public init(message: String) {
        self.message = message
    }
}

/// Save-stage reporting and the discard check: moved out of the model body unchanged.
public extension ProfileEditorModel {
    /// The owner reports that the saved edit is now being applied to a running tunnel.
    func noteApplying() {
        if saveStage == .saving {
            saveStage = .applying
        }
    }

    static func failureText(_ error: any Error) -> String {
        (error as? any EditorSaveMessage)?.message ?? MacStrings.theProfileCouldNotBeSavedCheck
    }

    func requestDiscard() -> Bool {
        showsDiscardConfirmation = isDirty
        return !isDirty
    }
}
