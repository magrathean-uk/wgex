// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXTesting
    import WGEXUI

    /// #52: sampling follows visible measurements, and a late sample from an earlier session never lands on the new one.
    @MainActor
    private struct MacLiveConsumerTests {
        private let date = Date(timeIntervalSince1970: 1_800_000_000)

        private func shell(generation: UInt64) -> MacShellModel {
            MacShellModel(
                dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: true),
                status: .init(
                    phase: .active(.init(rawValue: generation)), protection: .protected, transport: nil, health: .idle, recentEvents: [],
                ),
                now: date,
            )
        }

        private func sample(_ seconds: Double, generation: UInt64, received: UInt64) -> TunnelStatistics {
            let profile = TunnelProfile(name: "Fixture")
            return TunnelStatistics(
                generation: generation, sampledAt: date.addingTimeInterval(seconds), interfaceName: "utun7", listenPort: nil,
                peers: [PeerStatistics(
                    publicKey: profile.interface.publicKey, endpoint: nil, lastHandshake: nil, rxBytes: received, txBytes: 0,
                    persistentKeepalive: nil,
                )],
            )
        }

        @Test func `a window showing only settings keeps no measurement work and hiding the last consumer stops it`() {
            let work = MacUIWork(shell: shell(generation: 1), announce: { _ in })
            work.visibility(true, surface: "main", measures: false)
            #expect(!work.isSampling)
            work.measuring(true, surface: "main")
            #expect(work.isSampling)
            work.visibility(true, surface: "menu")
            work.measuring(false, surface: "main")
            #expect(work.isSampling)
            work.visibility(false, surface: "menu")
            #expect(!work.isSampling)
            // A hidden surface cannot become a consumer.
            work.visibility(false, surface: "main")
            work.measuring(true, surface: "main")
            #expect(!work.isSampling)
            work.stop()
        }

        @Test func `sampling starts only with a measuring page, a visible window and an active tunnel`() {
            let model = shell(generation: 1)
            let work = MacUIWork(shell: model, announce: { _ in })
            // The window is visible but shows settings: no consumer registered.
            work.visibility(true, surface: "main", measures: false)
            #expect(!work.isSampling)
            // The tunnel page declares itself through the shell, the way `macMeasurementConsumer` does.
            model.measurementConsumer?(true, "main")
            #expect(work.isSampling)
            // Leaving the page (Settings) withdraws it.
            model.measurementConsumer?(false, "main")
            #expect(!work.isSampling)
            // A page that appears before its window is reported visible counts once the window is.
            work.visibility(false, surface: "main", measures: false)
            model.measurementConsumer?(true, "main")
            #expect(!work.isSampling)
            work.visibility(true, surface: "main", measures: false)
            #expect(work.isSampling)
            work.visibility(false, surface: "main", measures: false)
            #expect(!work.isSampling)
            work.stop()
            #expect(model.measurementConsumer == nil)
        }

        @Test func `a delayed sample from the previous session is not shown on the new one`() {
            let model = shell(generation: 2)
            model.receiveStatistics(sample(0, generation: 1, received: 900))
            #expect(model.statistics == nil)
            #expect(!model.traffic.hasMeasurements)
            model.receiveStatistics(sample(1, generation: 2, received: 10))
            model.receiveStatistics(sample(0, generation: 1, received: 999_999))
            #expect(model.statistics?.generation == 2)
            #expect(model.traffic.rates(at: date.addingTimeInterval(1), generation: 1) == nil)
        }

        @Test func `a measured zero rate is a rate and a missing one is nil`() throws {
            var traffic = MacSessionTraffic()
            #expect(traffic.rates(at: date, generation: 1) == nil)
            traffic.append(sample(0, generation: 1, received: 100))
            #expect(traffic.rates(at: date, generation: 1) == nil)
            traffic.append(sample(2, generation: 1, received: 100))
            let rate = try #require(traffic.rates(at: date.addingTimeInterval(2), generation: 1))
            #expect(rate.download == 0)
            #expect(traffic.rates(at: date.addingTimeInterval(60), generation: 1) == nil)
        }

        @Test func `peer deltas are matched by key whatever the order`() throws {
            let first = try PrivateKey.generate().publicKey()
            let second = try PrivateKey.generate().publicKey()
            func stat(_ seconds: Double, _ keys: [(PublicKey, UInt64)]) -> TunnelStatistics {
                TunnelStatistics(
                    generation: 1, sampledAt: date.addingTimeInterval(seconds), interfaceName: "utun7", listenPort: nil,
                    peers: keys.map {
                        PeerStatistics(
                            publicKey: $0.0, endpoint: nil, lastHandshake: nil, rxBytes: $0.1, txBytes: 0, persistentKeepalive: nil,
                        )
                    },
                )
            }
            var traffic = MacSessionTraffic()
            traffic.append(stat(0, [(first, 100), (second, 1000)]))
            traffic.append(stat(2, [(second, 1200), (first, 150)]))
            #expect(traffic.rates(at: date.addingTimeInterval(2), generation: 1)?.download == 125)
        }
    }
#endif
