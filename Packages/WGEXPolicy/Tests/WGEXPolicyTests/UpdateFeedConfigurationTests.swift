// SPDX-License-Identifier: MIT

import Foundation
import Testing
import WGEXPolicy

/// The repository's placeholder feed and key must never start an updater; a real pair must.
private struct UpdateFeedConfigurationTests {
    private static let key = Data((0 ..< 32).map(UInt8.init)).base64EncodedString()

    @Test
    func `the committed placeholders and every empty or malformed value leave updates unconfigured`() {
        let placeholder = "https://updates.example.invalid/wgex/appcast.xml"
        #expect(UpdateFeedConfiguration(feed: placeholder, publicEDKey: Self.key) == nil)
        #expect(UpdateFeedConfiguration(feed: "https://example.org/appcast.xml", publicEDKey: "REPLACE_WITH_BASE64_ED25519_PUBLIC_KEY") ==
            nil)
        #expect(UpdateFeedConfiguration(feed: "https://example.org/appcast.xml", publicEDKey: Data(count: 31).base64EncodedString()) == nil)
        for feed in [nil, "", "http://example.org/appcast.xml", "https://localhost/appcast.xml", "https://u:p@example.org/a.xml"] {
            #expect(UpdateFeedConfiguration(feed: feed, publicEDKey: Self.key) == nil, "\(feed ?? "nil")")
        }
        #expect(UpdateFeedConfiguration(feed: "https://example.org/appcast.xml", publicEDKey: nil) == nil)
    }

    @Test
    func `an https feed on a real host with a 32 byte key is accepted`() {
        let configuration = UpdateFeedConfiguration(
            feed: "https://github.com/owner/wgex/releases/latest/download/appcast.xml",
            publicEDKey: Self.key,
        )
        #expect(configuration?.feed.host == "github.com")
        #expect(configuration?.publicEDKey == Self.key)
    }
}
