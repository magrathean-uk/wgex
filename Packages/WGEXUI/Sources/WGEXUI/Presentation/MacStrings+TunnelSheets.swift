// SPDX-License-Identifier: MIT

import Foundation

/// SPEC 6.1 to 6.5: the Add a Tunnel, Review Tunnel and Edit sheets, Delete Tunnel and the empty window (M07-T04).
public nonisolated extension MacStrings {
    /// Title of the Add a Tunnel sheet (SPEC 6.1).
    static let addATunnelTitle = "Add a Tunnel"
    /// What the Add a Tunnel sheet is for, including the window-wide drop target.
    static let addATunnelMessage = "Use a WireGuard configuration made for this Mac. You can also drop a file anywhere on this window."
    /// Add a Tunnel row and empty-window button that read a configuration from the clipboard.
    static let pasteFromClipboard = "Paste from Clipboard"
    /// Add a Tunnel row and menu command that open the editor on a new tunnel with a fresh key pair.
    static let createEmptyTunnel = "Create Empty Tunnel"
    /// One-line answer when the clipboard holds no WireGuard configuration.
    static let clipboardHoldsNoConfiguration = "The clipboard does not hold a WireGuard configuration."
    /// Title of the review sheet for one imported configuration (SPEC 6.2).
    static let reviewTunnelTitle = "Review Tunnel"
    /// Title of the review sheet for several imported configurations.
    static let reviewTunnelsTitle = "Review Tunnels"
    /// Review row and edit group heading for the peer.
    static let server = "Server"
    // The Review row "Tunnel address" and the Edit row "Keepalive" use the tunnel page's declarations
    // (`MacStrings+TunnelPage.swift`): one word, one declaration.
    /// Review button that saves and then activates the tunnel (SPEC 3 says Activate, not Connect).
    static let addAndActivate = "Add and Activate"
    /// Review button that saves every configuration without errors.
    static let addAll = "Add All"
    /// Second line of a review list row without problems.
    static let readyToAdd = "Ready to add"
    /// Heading of the duplicate choice in the review sheet.
    static let matchingTunnelExists = "A tunnel with this name or key already exists"
    /// Explains the duplicate choice.
    static let keepBothOrReplaceTunnel = "Keeping both adds this one under a new name. Replacing updates the saved tunnel."
    /// Shown instead of the Replace choice when the file is unfinished and the saved tunnel it matches can run.
    static let finishBeforeReplacing = "Finish it in the editor first, or add it as a new tunnel."
    /// Plain-word notice for PreUp, PostUp, PreDown and PostDown commands: kept in the tunnel's text, never run.
    static let commandsAreKeptButNotRun = "Commands such as PostUp are kept in the text but are not run."
    /// Plain-word notice for a command line that was not stored because it contained key material.
    static let commandRemovedKeyMaterial = "A command was removed because it contained key material. It was not saved and is not run."
    /// Plain-word notice for a command directive with no command.
    static let commandRemovedEmpty = "A command line was removed because it is empty."
    /// Plain-word problem for a setting the Mac cannot apply.
    static let settingWasRemoved = "A setting that does not apply on the Mac was removed."
    /// Plain-word problem when two servers share a public key.
    static let serversShareAKey = "Two servers have the same public key. Remove one of them."
    /// Plain-word problem when another tunnel already uses this key.
    static let keyUsedByAnotherTunnel = "Another tunnel uses this key. Using one key twice can interrupt both tunnels."
    /// Plain-word problem for a tunnel saved without an address; it blocks activation, not saving (DEC-088).
    static let addAnAddressBeforeActivating = "Add an address before activating this tunnel."
    /// Plain-word problem for a tunnel saved without a server; it blocks activation, not saving (DEC-088).
    static let addAServerBeforeActivating = "Add a server before activating this tunnel."
    /// Why an incomplete tunnel cannot be activated; shown on the tunnel page and for the menu and login start.
    static let activationNeedsAddressAndServer = "Add an address and a server before activating this tunnel."
    /// The tunnel has an address and a server, but no server has an AllowedIPs range, so nothing would use it.
    static let activationNeedsAllowedIPs = "Add an AllowedIPs range to a server before activating this tunnel."
    /// A tunnel that must be complete (an import, or a saved complete tunnel) lacks an address.
    static let needsAnAddress = "This tunnel needs at least one address."
    /// A tunnel that must be complete (an import, or a saved complete tunnel) lacks a server.
    static let needsAServer = "This tunnel needs at least one server."
    /// The name check (1 to 128 characters) in plain words.
    static let typeATunnelName = "Type a name for this tunnel."
    /// On-demand and start-up need a tunnel that can be activated.
    static let incompleteTunnelOptions =
        "Add an address, and a server with an AllowedIPs range, before choosing on-demand or start-up options."
    /// Edit sheet title for a tunnel that has not been saved yet.
    static let newTunnelTitle = "New Tunnel"
    /// Edit sheet button that adds a server group.
    static let addServer = "Add Server"
    /// Edit sheet button that removes one server group.
    static let removeServer = "Remove Server"
    /// Edit sheet button that swaps the form for the WireGuard file.
    static let editAsText = "Edit as Text"
    /// Text editor button that fills in the key values the text view hides.
    static let showKeys = "Show Keys"
    /// Text editor button that hides the key values again.
    static let hideKeys = "Hide Keys"
    /// Text editor note while the key values are hidden.
    static let keysAreHiddenInTheText = "Keys are hidden. Show Keys to read or change them; a hidden key stays as it is."
    /// Text editor note for the hook lines the file may carry.
    static let textHooksNote = "Hook lines (PreUp, PostUp and the like) are kept with the tunnel and stay off unless you approve them with Run anyway."
    /// Edit sheet button that returns from the WireGuard file to the form.
    static let editAsForm = "Edit as Form"
    /// Edit group for listen port, MTU and search domains.
    static let advanced = "Advanced"
    /// Edit group for the start-up choices.
    static let startUp = "Start-up"
    /// Edit button that replaces the key pair.
    static let generateKeyPair = "Generate Key Pair"
    /// Confirmation before a new key pair replaces an existing one.
    static let newKeyPairWarning = "A new key pair changes this Mac's public key. Update the server before activating."
    /// Confirmation before unsaved edits are dropped.
    static let tunnelChangesWillBeLost = "Your changes to this tunnel will be lost."
    /// Button that drops unsaved edits.
    static let discardChangesAction = "Discard Changes"
    /// Button that returns to the edit sheet.
    static let keepEditingAction = "Keep Editing"
    /// Accessibility action that reveals the private key.
    static let show = "Show"
    /// Value of the preshared key row when the server has none.
    static let noPresharedKey = "None"
    /// Lead line when Edit as Text holds text that is not a WireGuard configuration.
    static let textIsNotAConfiguration = "This text is not a WireGuard configuration that WGEX can use."
    /// Edit as Text had to close (the app or window went away) with text that does not parse; the text was dropped.
    static let textChangesDiscarded = "Your text changes could not be applied and were discarded."
    /// Tooltip and accessibility hint of a revealed key.
    static let keyRowHelp = "Click to hide. Paste a key to replace it."
    /// Tooltip and accessibility hint of a hidden key.
    static let hiddenKeyRowHelp = "Click to show. Paste Key puts the key on the clipboard here."
    /// Button beside a key that takes the key on the clipboard.
    static let pasteKey = "Paste Key"
    /// A paste into a key row that is not a WireGuard key; nothing changed.
    static let clipboardHoldsNoKey = "The clipboard does not hold a WireGuard key."
    /// Second line of the delete alert.
    static let deleteCannotBeUndone = "This cannot be undone."
    /// Destructive button of the delete alert.
    static let deleteAction = "Delete"
    /// Empty window message (SPEC 6.5).
    static let addAConfigurationMadeForThisMac = "Add a WireGuard configuration made for this Mac."
    /// Small line under the empty window's buttons.
    static let orDropAConfFileHere = "or drop a .conf file here"

    /// Accessibility label of the Paste Key button beside one key.
    static func pasteKeyLabel(_ title: String) -> String {
        "\(pasteKey), \(title)"
    }

    /// Edit sheet title for a saved tunnel.
    static func editTunnelTitle(_ name: String) -> String {
        "Edit \(name)"
    }

    /// Delete alert title.
    static func deleteTunnelTitle(_ name: String) -> String {
        "Delete \(name)?"
    }

    /// Delete alert line for the active tunnel.
    static func tunnelWillBeDeactivatedFirst(_ name: String) -> String {
        "\(name) is active. It will be deactivated first."
    }

    /// A delete that could not deactivate the tunnel first; `reason` is the resolved error copy, if any.
    static func tunnelNotDeletedNotDeactivated(_ name: String, reason: String?) -> String {
        let lead = "\(name) could not be deactivated, so it was not deleted."
        return reason.map { lead + " " + $0 } ?? lead
    }

    /// A saved start-before-login choice could not be restored after a reinstall and was turned off.
    static func startBeforeLoginTurnedOff(_ name: String) -> String {
        "\(name) no longer starts before login, because another tunnel on this Mac already does."
    }

    /// Review list button when some tunnels are unticked: "Add 2".
    static func addCount(_ count: Int) -> String {
        "Add \(count)"
    }

    /// Names the review items Add All leaves out.
    static func leftOutWithErrors(_ names: String) -> String {
        "Not added because of errors: \(names)."
    }
}
