// SPDX-License-Identifier: MIT

import SwiftUI
import WGEXUI

/// The onboarding step component.
public struct SetupComponentsGallery: View {
    /// Creates the gallery.
    public init() {}

    /// The view body.
    public var body: some View {
        VStack(alignment: .leading, spacing: 24) {
            OnboardingStep(
                title: "Approve the service",
                message: "WGEX needs a background service to run the tunnel and enforce protection when this app is closed.",
                index: 3,
                count: 7,
                primary: OnboardingAction("Continue") {},
                secondary: OnboardingAction("Not now") {},
            )
            .frame(minHeight: 520)
        }
    }
}

#Preview("Setup components, light") {
    ScrollView { SetupComponentsGallery().previewTraits(.light) }
}

#Preview("Setup components, dark") {
    ScrollView { SetupComponentsGallery().previewTraits(.dark) }
}

#Preview("Setup components, every variant") {
    PreviewTraitsMatrix { SetupComponentsGallery() }
}
