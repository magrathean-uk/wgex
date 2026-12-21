// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal

import Foundation
import SwiftUI

/// Whether a history reader follows new entries. Following starts on, is turned off by the reader moving away from the
/// end and back on only by returning to the end or asking for the latest entries. A change to the content never moves a
/// reader who is not following.
package nonisolated struct HistoryFollow: Equatable, Sendable {
    package private(set) var following = true

    package init() {}

    /// The reader finished a scroll; `atEnd` is whether the last entry is in view.
    package mutating func userScrolled(atEnd: Bool) {
        following = atEnd
    }

    /// The content changed. Returns whether the view should move to the end.
    package func contentChanged() -> Bool {
        following
    }

    /// "Jump to Latest": resumes following.
    package mutating func jumpToLatest() {
        following = true
    }

    /// A different representation opened: it starts at its end.
    package mutating func reset() {
        following = true
    }
}

/// Keeps a scroll container at its end while following, and offers a way back once the reader has moved away.
package struct HistoryFollowing: ViewModifier {
    @Binding internal var follow: HistoryFollow
    internal let proxy: ScrollViewProxy
    internal let endID: AnyHashable
    /// Changes whenever the shown content changes.
    internal let token: AnyHashable
    @State private var atEnd = true

    package func body(content: Content) -> some View {
        content
            .onScrollGeometryChange(for: Bool.self) { geometry in
                geometry.visibleRect.maxY >= geometry.contentSize.height - 24
            } action: { _, isAtEnd in
                atEnd = isAtEnd
                // Content growth moves the end away without the reader scrolling; only a settled scroll is read.
            }
            .onScrollPhaseChange { _, phase in
                if phase == .idle { follow.userScrolled(atEnd: atEnd) }
            }
            .onChange(of: token) {
                if follow.contentChanged() { proxy.scrollTo(endID, anchor: .bottom) }
            }
            .onAppear { proxy.scrollTo(endID, anchor: .bottom) }
            .overlay(alignment: .bottom) {
                if !follow.following {
                    Button(HistoryCopy.jumpToLatest) {
                        follow.jumpToLatest()
                        proxy.scrollTo(endID, anchor: .bottom)
                    }
                    .buttonStyle(.bordered)
                    .padding(.bottom, 8)
                    .accessibilityIdentifier("wgex.log.latest")
                }
            }
    }
}

package extension View {
    func historyFollowing(
        _ follow: Binding<HistoryFollow>, proxy: ScrollViewProxy, endID: some Hashable, token: some Hashable,
    ) -> some View {
        modifier(HistoryFollowing(follow: follow, proxy: proxy, endID: AnyHashable(endID), token: AnyHashable(token)))
    }
}
