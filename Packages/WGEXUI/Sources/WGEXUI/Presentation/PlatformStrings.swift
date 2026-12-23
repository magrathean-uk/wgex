// SPDX-License-Identifier: MIT

/// Device-specific copy kept separate from Mac workflows.
public nonisolated enum PlatformStrings {
    /// Every static platform disclosure is checked by the string suite.
    public static let catalogue = iosCatalogue + onboardingCatalogue + migrationCatalogue + selfTestCatalogue + serverHelpCatalogue
        + tvCatalogue
}
