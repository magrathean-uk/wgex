// SPDX-License-Identifier: MIT

/// Enumerated static copy for the string regression suite.
public nonisolated extension MacStrings {
    /// All static catalogue values; dynamic templates are exercised by presenter tests.
    /// M07-T04, T05 and T06 append their copy through `MacStrings+Coverage+TunnelSheets|Pages|Setup.swift`.
    static let catalogue: [String] =
        aboutCatalogue + accessibilityCatalogue + editorCatalogue + eventsCatalogue + exportCatalogue +
        formattingCatalogue + importCatalogue + onboardingCatalogue + profilesCatalogue + protectionCatalogue + serviceCatalogue +
        workflowCatalogue + sessionCatalogue + tunnelPageCatalogue + settingsCatalogue + shellCatalogue + statusCatalogue +
        transportCatalogue +
        onDemandCatalogue + tunnelSheetsCatalogue + appPagesCatalogue + setupCatalogue + exclusionsCatalogue + commandsCatalogue +
        serviceNextStepCatalogue + menuBarShellCatalogue + commandLineCatalogue

    private static let aboutCatalogue: [String] = [
        acknowledgementsCouldNotBeLoaded, thanksToWireGuard, version, wireGuardTrademarkDisclaimer, acknowledgements,
        about, openSourceWireGuardClient, wGEXIsMITLicensedItUsesWire, wireGuardLicence, wombatLicence,
        firezoneSwiftComponents, firezoneLicence, thirdPartyLicenceNoticesAre, wireGuardIsARegistered, acknowledgementsUnavailable,
    ]

    private static let accessibilityCatalogue: [String] = [
        staleQualifier, connectionStatus,
    ]

    private static let editorCatalogue: [String] = [
        dns, dnsSystemResolver, dnsSystemResolverThroughTunnel, dnsSystemResolverOutsideTunnel, mtu, name, addresses, endpoint,
        nameLookups, dnsServerOutsideTunnel, killSwitchSystemResolver,
        interface, listenPort, allowedIPs, publicKey,
        profileEditor, privateKey, presharedKey, searchDomains, peers,
        persistentKeepaliveSeconds, keepaliveValidation, ipv6Policy, tunnelIPv6, blockIPv6OutsideTheTunnel,
        allowIPv6OutsideTheTunnel, ipv6OutsideTunnelConsequence, dnsPolicy, allDNSThroughTheTunnel, splitDNS, systemDNS,
        dnsMatchDomains, macOSOptions, save, discardChanges, yourUnsavedProfileChangesWill,
        keepEditing, generateKeypair, replacingThisKeyChangesThe, newLink, existingServer, copyPSK, generatePSK, pskGuidance, addPeer,
        removePeer,
        movePeerUp, movePeerDown, excludePrivateNetworksRemovesR, errors, warnings,
        theProfileCouldNotBeSavedCheck, aKeypairCouldNotBeGeneratedTry, saveUnavailableUntilErrorsAre, updateKey, newKeyBase64,
        removePresharedKey, address, allowedIP, remove,
        allTraffic, noRoutesInstalled, routesNotManaged, allIPv4Traffic, allIPv6Traffic, ipv6NotRouted,
        excludePrivateNetworks, add, copy, hide,
        revealOnce, revealedOnceOpenTheEditorAgain, allTrafficExceptPrivateNetworks, allIPv4TrafficExceptPrivate, singleRange,
    ]

    private static let eventsCatalogue: [String] = [
        eventsFormat,
        rawLog, rawLogsAreNotAvailableFromThis, noLogLinesYet, saveLog, theLogCouldNotBeSaved,
        statusChanged, handshakeCompleted, noReplyFromThePeer, peerEndpointChanged,
        transportChanged, networkChangedReconnecting, connectionFailed, captiveWindowOpened, killSwitchNotAvailableOnThis,
        anotherTunnelIsConnected, tunnelNotFound, theConfigurationIsInvalid, keysAreUnavailable, backgroundServiceFailed,
        permissionDenied, timedOut, events, noEventsYet,
    ]

    private static let exportCatalogue: [String] = [
        export, exportProfile,
        showQRCode, thisQRCodeContainsThePrivate, thisConfigurationIsTooLargeFor,
        theConfigurationCouldNotBe, exportAllTunnels, exportAllTitle, exportAllWarning, exportAllWithKeys, exportAllFilename,
        exportAllTooMany, exportAllTooLarge,
    ]

    private static let formattingCatalogue: [String] = [
        text1Minute, b, mB, gB, tB,
        ago, text1Second,
    ]

    private static let importCatalogue: [String] = [
        importLabel, routes,
        duplicate, keepBoth,
        replace, usingTheSamePrivateKeyOnTwo, importCouldNotBeCompletedTry,
        importFromFile, theProfileCouldNotBeImported, reviewImportTitle, importAndConnectAction,
        duplicateProfiles, aProfileWithThisNameAlready, thisPublicKeyIsAlready,
        theConfigurationIsNotValidUTF8,
        importUnavailableUntilErrors,
    ]

    private static let onboardingCatalogue: [String] = [
        off, connectAtLogin, connectAtBootBeforeLogin,
        continueLabel,
    ]

    private static let profilesCatalogue: [String] = [
        chooseATunnel, tunnels,
        noTunnelsTitle, noEndpoint,
    ]

    private static let protectionCatalogue: [String] = [
        text5Minutes, text10Minutes,
        unprotectedWebTrafficIsAllowed, confirmOpenCaptiveWindow,
        killSwitch, lockdown, allowLocalNetwork,
        captiveWindowEndedRestoring,
        readToTheEndToContinue, turnOn, keepOff,
    ]

    private static let serviceCatalogue: [String] = [
        secureInstall, hostGuardBackgroundService, approveAndStartTheBackground, addAProfileBeforeChoosingA,
        completeSecureInstallBefore,
        downgradeState, downgradeDetected, appVersionState,
        uninstallWGEXEllipsis, uninstallWGEXQuestion, uninstallEffects, alsoRemoveProfilesAndSettings,
        uninstallEllipsis, uninstalling, tryAgain, notNow, finishUninstallingWGEX, finishUninstallExplanation,
        finishUninstallResumeExplanation, finishUninstall, uninstallDaemonFailed, uninstallServiceFailed, uninstallAppDataFailed,
        wgexIsUninstalled, wgexCanBeMovedToTheBin,
        simulateApproval, backgroundService,
        checkingSecureInstall, secureInstallVerified, secureInstallNeedsAttention, verifyingTheAppLocationAndThe,
        wGEXIsInApplicationsAndThe,
        moveWGEXToTheApplications, secureInstallNeededWGEXCanBe, thePrivilegedServiceCouldNotBe, thePrivilegedServiceIsOlder,
        verifyAgain, updateService,
        needsApproval,
        running,
        startBeforeLogin, theMacMustBeUnlockedBeforeThe, startingBeforeLoginRequires, secureInstallNeededSecureThe,
    ]

    private static let sessionCatalogue: [String] = [
        download, upload,
    ]

    private static let tunnelPageCatalogue: [String] = [
        activate, deactivate, usingHotelWiFi, openBackgroundService,
        trafficGroup, serverGroup, advancedGroup, lastHandshake, downloadAndUpload,
        tunnelAddress, ipv6Address, keepalive, localNetwork, connectOnDemand,
        connectAutomatically, thisMacsPublicKey, killSwitchOn, killSwitchBlocking, killSwitchPaused,
        killSwitchOnAfterReconnect, killSwitchOffAfterReconnect,
        localNetworkAllowed, localNetworkNotAllowed, startupNever, startupAtLogin, startupAtStartUp,
        startupNote, onDemandEthernetAndWiFi, editEllipsis, deleteTunnel,
    ]

    private static let settingsCatalogue: [String] = [
        backgroundServicePage, logPage, addTunnel, sidebarBlocked,
        general, openWGEXAtLogin, openAtLoginNote, openAtLoginKeptByTunnel, protection,
        diagnostics,
        exportDiagnostics, exportDiagnosticsEllipsis, exportEllipsis, includeLogs, theArchiveHoldsTheseRedactedItems,
        diagnosticsContentRedactedLogs, diagnosticsContentFirewall, diagnosticsContentRoutes, diagnosticsContentManifest,
        diagnosticsSaved, diagnosticsSavedPartial, theDiagnosticsCouldNotBeSaved, diagnosticsFilename("x"),
        automatic, settingsCommand, settingsTitle,
    ] + updatesCatalogue

    private static let updatesCatalogue: [String] = [
        checkForUpdates, checkForUpdatesAutomatically, automaticUpdatesNote, installUpdateAndRestartEllipsis, installAndRestart,
        installUpdateEllipsis, later, updateInstallExplanation, updateWaitsForTrial,
    ]

    private static let shellCatalogue: [String] = [
        dismiss,
        cancel, quitWGEX,
        done,
        aboutWGEX, setupCommand, appName, tunnelMenu,
    ]

    private static let statusCatalogue: [String] = [
        recoveryNoPrimaryInterface, recoveryProfileUnavailable, recoveryResolverUnavailable,
        recoveryMonitorStartFailed, recoveryReconciliationFailed, recoveryIntentStartFailed, recoveryBlockingPolicyFailed,
        moreThanOneProfileStartsBeforeLogin,
        stale, trafficBlocked, unavailable, inactive,
        protected, connecting, checkingTheTunnelAndProtection, waitingForTheServer, reconnecting,
        openWGEXToReconnectTraffic, theConnectionFailedTheKill, disconnectingTheKillSwitchIs, theKillSwitchIsBlockingTraffic,
        signInToThisNetwork,
        unprotected, trafficCanLeaveOutsideTheTunnel, thisDeviceCannotEnforceAKill, connected, notConnected,
        noReportYet, trafficOutsideTheTunnelIs, unprotectedMeanwhile, networkChangedChecking, wokeFromSleepChecking,
        switchingTransportChecking, tryingTheNextEndpointChecking, theTunnelCouldNotBeVerified, vpnExtensionStatusIsUnavailable,
        secureInstallIsNotComplete,
        networkSettingsAreStillBeing, theReportedStateDoesNotMatch, trafficMayLeaveOutsideThe, vpnExtension, noKillSwitch,
        unknown, statusUnknown, connectedTransferring, connectedIdle, connectedNoNetworkAvailable,
        slowReplies, noResponse, noNetwork, noHandshakeYet, activeTunnel,
        protectionCannotBeVerified, lastKnown, active,
    ]

    private static let transportCatalogue: [String] = [
        directWireGuard, transport, chooseTransport,
    ]

    private static let workflowCatalogue: [String] = [
        finishingUpdate, needsApprovalAgain, serviceResponding, serviceRecoveringTitle,
        serviceRecoveringConsequence, serviceRecoveringAction, serviceRecoveringUnmeasured,
        secureInstallNotReporting,
        revisionConflictTitle, revisionConflictConsequence, revisionConflictAction,
        dnsUnverifiedTitle, dnsUnverifiedConsequence, dnsUnverifiedAction,
        deletionBlockedTitle, deletionBlockedConsequence, deletionBlockedAction,
        loginItemTitle, loginItemConsequence, loginItemAction,
        fixtureUnavailableTitle, fixtureUnavailableConsequence, fixtureUnavailableAction,
        importSourceTitle, importSourceConsequence, importSourceAction,
        configurationTitle, configurationConsequence, configurationAction,
        missingProfileTitle, missingProfileConsequence, missingProfileAction,
        secretsTitle, secretsConsequence, secretsAction,
        serviceTitle, serviceConsequence, serviceAction,
        permissionTitle, permissionConsequence, permissionAction,
        timeoutTitle, timeoutConsequence, timeoutAction,
        engineTitle, engineConsequence, engineAction,
        cancelledTitle, cancelledConsequence, cancelledAction,
        secureCancelledTitle, secureCancelledConsequence, secureCancelledAction,
        hostGuardTitle, hostGuardConsequence, hostGuardAction,
        unsupportedTitle, unsupportedConsequence, unsupportedAction,
        protocolMismatchTitle, protocolMismatchConsequence, protocolMismatchAction,
        serviceOutdatedTitle, serviceOutdatedConsequence, serviceOutdatedAction,
        appTooOldTitle, appTooOldConsequence, appTooOldAction,
        downgradeTitle, downgradeConsequence, downgradeAction,
        secureRequiredTitle, secureRequiredConsequence, secureRequiredAction,
        busyTitle, busyConsequence, busyAction,
        activeProfileTitle, activeProfileConsequence, activeProfileAction,
        documentTitle, documentConsequence, documentAction,
        storeTitle, storeConsequence, storeAction,
        unknownTitle, unknownConsequence, unknownAction,
        deleteProfileAction,

        quarantinedProfiles, transactionsSetAside, repairUnnamedTunnel, repairRetry, repairRetrying, repairStillPending,
        menuUnknown, menuOpenWGEX, manageTunnels, importTunnelsFromFile, menuSignInConfirmation, menuSignInWarning, menuSignIn,
        menuEndSignIn, menuMoreTime, signInExtendedOnce,
        menuBlocked,
        menuSignInMayHelp, signInLockdownLine, signInLockdownTitle, signInLockdownConsequence,
        menuSignInOpen, menuServiceUnavailable, menuWaiting, menuActivating, menuReconnecting, menuTrafficBlocked, menuNotProtected,
        menuHandshake, menuKillSwitch,
        endTrialTitle, endTrialKeep, endTrialConfirm, trialRunning, trialChanged, registerAgainUnreachedTitle,
        registerAgainUnreachedWarning, trialAwakeTime, trialSleepPauses, menuCutoverTrialHelp,
    ]
}
