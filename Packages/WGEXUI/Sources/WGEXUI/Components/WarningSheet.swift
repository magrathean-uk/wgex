// SPDX-License-Identifier: MIT

import SwiftUI

/// One group of a consent sheet: a short heading over the paragraphs that belong under it.
public nonisolated struct WarningSection: Sendable, Hashable {
    /// Heading; empty for a section without one.
    public var heading: String
    /// Paragraphs under the heading.
    public var paragraphs: [String]

    /// Creates a section.
    public init(heading: String = "", paragraphs: [String]) {
        self.heading = heading
        self.paragraphs = paragraphs
    }
}

/// Copy for a consent sheet whose confirmation unlocks only after the end is visible.
public nonisolated struct WarningContent: Sendable, Hashable {
    /// Title.
    public var title: String
    /// Groups of paragraphs: consequences first, then recovery.
    public var sections: [WarningSection]
    /// Confirmation button title.
    public var confirmTitle: String
    /// Cancel button title.
    public var cancelTitle: String
    /// Hint shown until the end is reached.
    public var gateHint: String

    /// Every paragraph in reading order.
    public var paragraphs: [String] {
        sections.flatMap(\.paragraphs)
    }

    /// Creates content from grouped paragraphs.
    public init(
        title: String,
        sections: [WarningSection],
        confirmTitle: String,
        cancelTitle: String,
        gateHint: String = MacStrings.readToTheEndToContinue,
    ) {
        self.title = title
        self.sections = sections
        self.confirmTitle = confirmTitle
        self.cancelTitle = cancelTitle
        self.gateHint = gateHint
    }

    /// Creates content from one ungrouped run of paragraphs.
    public init(
        title: String,
        paragraphs: [String],
        confirmTitle: String,
        cancelTitle: String,
        gateHint: String = MacStrings.readToTheEndToContinue,
    ) {
        self.init(
            title: title, sections: [WarningSection(paragraphs: paragraphs)],
            confirmTitle: confirmTitle, cancelTitle: cancelTitle, gateHint: gateHint,
        )
    }

    /// iOS "Kill switch" consent (plan 06 §4.2, ADR-009): update
    /// lockout, update-time leak, CarPlay and Personal Hotspot, local DNS and mDNS,
    /// grouped by what changes, what can go wrong and how to recover.
    public static let killSwitch = WarningContent(
        title: PlatformStrings.killSwitch,
        sections: [
            WarningSection(heading: PlatformStrings.warningWhatChanges, paragraphs: [
                PlatformStrings.killSwitchSendsEverything,
                PlatformStrings.thisIsARoutingPolicyNotAPromise,
            ]),
            WarningSection(heading: PlatformStrings.warningWhatCanGoWrong, paragraphs: [
                PlatformStrings.appStoreAndTestFlightUpdates,
                PlatformStrings.whileAnUpdateInstallsTraffic,
                PlatformStrings.withLocalNetworkAccessAllowed,
                PlatformStrings.withLocalNetworkAccessBlocked,
                PlatformStrings.killSwitchHotelWiFi,
            ]),
            WarningSection(heading: PlatformStrings.warningHowToRecover, paragraphs: [
                PlatformStrings.ifYouLoseInternetAfterAnUpdate,
            ]),
        ],
        confirmTitle: MacStrings.turnOn,
        cancelTitle: MacStrings.keepOff,
    )
}

/// What a scroll view reports about its content: enough to say whether the end is on screen.
public nonisolated struct WarningScrollMetrics: Sendable, Hashable {
    /// Height of all content.
    public var contentHeight: Double
    /// Bottom edge of the visible rectangle, in content coordinates.
    public var visibleBottom: Double

    /// Creates metrics.
    public init(contentHeight: Double, visibleBottom: Double) {
        self.contentHeight = contentHeight
        self.visibleBottom = visibleBottom
    }
}

/// Whether the reader has reached the end of a ``WarningSheet``. The end counts as reached only when the scroll
/// view reports real geometry showing it: content that fits, or a visible rectangle that touches the content's bottom.
public nonisolated struct WarningGate: Sendable, Hashable {
    /// Points of slack for rounding and fractional scales.
    public static let tolerance = 1.0

    /// Whether the end was reached.
    public private(set) var reachedEnd = false

    /// Creates a closed gate.
    public init() {}

    /// Confirmation is enabled only after the end is reached.
    public var canConfirm: Bool {
        reachedEnd
    }

    /// Reads one geometry report. Empty content proves nothing; once open, the gate stays open for this sheet.
    public mutating func observe(_ metrics: WarningScrollMetrics) {
        guard metrics.contentHeight > 0 else { return }
        if metrics.visibleBottom >= metrics.contentHeight - Self.tolerance {
            reachedEnd = true
        }
    }
}

/// A consent sheet: consequences in a scroll view, confirmation disabled until the end of the text is actually
/// visible (at once when it all fits). Cancel is always available.
public struct WarningSheet: View {
    private let content: WarningContent
    private let onConfirm: () -> Void
    private let onCancel: () -> Void
    @State private var gate = WarningGate()

    /// Creates a sheet.
    public init(content: WarningContent, onConfirm: @escaping () -> Void, onCancel: @escaping () -> Void) {
        self.content = content
        self.onConfirm = onConfirm
        self.onCancel = onCancel
    }

    /// The view body.
    public var body: some View {
        VStack(spacing: Spacing.large) {
            ScrollView {
                VStack(alignment: .leading, spacing: Spacing.large) {
                    Text(content.title)
                        .font(.title2.weight(.bold))
                        .accessibilityLabel(Self.accessibilityLabel(for: content))
                        .accessibilityAddTraits(.isHeader)
                    ForEach(Array(content.sections.enumerated()), id: \.offset) { _, section in
                        sectionView(section)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(Spacing.glassPadding)
            }
            .onScrollGeometryChange(for: WarningScrollMetrics.self) { geometry in
                WarningScrollMetrics(
                    contentHeight: geometry.contentSize.height,
                    visibleBottom: geometry.visibleRect.maxY,
                )
            } action: { _, metrics in
                gate.observe(metrics)
            }
            footer
        }
    }

    private func sectionView(_ section: WarningSection) -> some View {
        VStack(alignment: .leading, spacing: Spacing.medium) {
            if !section.heading.isEmpty {
                Text(section.heading)
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
            }
            ForEach(section.paragraphs, id: \.self) { paragraph in
                Text(paragraph)
                    .font(Typography.body)
                    .fixedSize(horizontal: false, vertical: true)
                #if os(tvOS)
                    .focusable()
                #endif
            }
        }
    }

    private var footer: some View {
        VStack(spacing: Spacing.small) {
            if !gate.canConfirm {
                Text(content.gateHint)
                    .font(Typography.caption)
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: Spacing.medium) {
                Button(content.cancelTitle, action: onCancel)
                    .buttonStyle(.glass)
                Button(content.confirmTitle, action: onConfirm)
                    .buttonStyle(.glassProminent).prominentTint()
                    .disabled(!gate.canConfirm)
                    .accessibilityHint(gate.canConfirm ? "" : content.gateHint)
            }
        }
        .padding([.horizontal, .bottom], Spacing.glassPadding)
    }

    /// "Warning: Kill switch".
    public static func accessibilityLabel(for content: WarningContent) -> String {
        MacStrings.warning(String(content.title))
    }
}
