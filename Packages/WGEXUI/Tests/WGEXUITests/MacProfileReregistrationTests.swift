// SPDX-License-Identifier: MIT

#if os(macOS)
    import Foundation
    import Testing
    import WGEXCore
    import WGEXProfileStore
    import WGEXTesting
    import WGEXUI

    /// M04-T34 (bug A, rc9 sitting): after an uninstall that kept the tunnels, the reinstalled service knew none of them, and
    /// `up` and `cutover start` failed profileNotFound until each tunnel was saved again.
    @MainActor
    private struct MacProfileReregistrationTests {
        @Test
        func `complete tunnels the service lost are installed again and keep their keys`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            // The app's store admits incomplete tunnels (DEC-088), so the registration's own completeness check is what
            // keeps the empty one from the daemon.
            let store = ProfileStore(container: root, admitsIncomplete: true)
            let secrets = InMemorySecretStore()
            let saving = MacProfileRepository(container: root, store: store, secrets: secrets)
            let first = try EditorFixtures.parsed()
            let second = try EditorFixtures.parsed()
            let kept = try await saving.save(first.profile, secrets: first.secrets, previous: nil)
            let lost = try await saving.save(second.profile, secrets: second.secrets, previous: nil)
            let empty = TunnelProfile(name: "Empty")
            try await store.save(empty)
            let keys = try await Self.keyCount(secrets, [kept, lost])
            #expect(try await store.list().contains { $0.id == empty.id })

            let repository = MacProfileRepository(container: root, store: store, secrets: secrets)
            var asked: [UUID] = []
            let sent = try await repository.registerMissing { profile, _ in
                asked.append(profile.id)
                return profile.id != kept.id
            }
            #expect(sent == [lost.id])
            #expect(Set(asked) == [kept.id, lost.id])
            #expect(!asked.contains(empty.id))
            #expect(try await Self.keyCount(secrets, [kept, lost]) == keys)
            #expect(keys > 0)

            // A service that refuses one query or install leaves the rest to go ahead, and the next connection tries again.
            let again = try await repository.registerMissing { profile, _ in
                if profile.id == kept.id {
                    throw TunnelError.busy
                }
                return true
            }
            #expect(again == [lost.id])
        }

        /// A save while the service is away reports success, and starts without the app use the service's copy: the mark outlives
        /// the app, and only a pass that sent the tunnel, or a save the service took, clears it.
        @Test
        func `an edit the service did not take is marked and sent on the next connection`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let store = ProfileStore(container: root)
            let secrets = InMemorySecretStore()
            var ready = false
            var failure: TunnelError?
            var installed: [String] = []
            let access = MacProfileDaemonAccess(permitted: true, prepare: { _ in }, install: { profile in
                if let failure { throw failure }
                installed.append(profile.name)
            }, remove: { _, _ in })
            access.isReady = { ready }
            let repository = MacProfileRepository(
                container: root, store: store, secrets: secrets, installProfile: access.install, isAcknowledged: access.isAcknowledged,
            )
            let parsed = try EditorFixtures.parsed()
            let saved = try await repository.save(parsed.profile, secrets: parsed.secrets, previous: nil)
            #expect(installed.isEmpty)

            let relaunched = MacProfileRepository(container: root, store: store, secrets: secrets)
            #expect(relaunched.isUnacknowledged(saved.id))
            try await relaunched.registerMissing { _, _ in throw TunnelError.busy }
            #expect(relaunched.isUnacknowledged(saved.id))
            let sent = try await relaunched.registerMissing { _, _ in true }
            #expect(sent == [saved.id])
            #expect(!relaunched.isUnacknowledged(saved.id))

            ready = true
            failure = .timedOut
            var edited = parsed.profile
            edited.name = "Edited"
            let unanswered = try await repository.save(edited, secrets: parsed.secrets, previous: saved)
            #expect(repository.isUnacknowledged(saved.id))
            failure = nil
            edited.name = "Edited again"
            _ = try await repository.save(edited, secrets: parsed.secrets, previous: unanswered)
            #expect(installed == ["Edited again"])
            #expect(!repository.isUnacknowledged(saved.id))
        }

        @Test
        func `the mark stays when a later save is cut off before it changed anything`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let store = ProfileStore(container: root)
            let secrets = InMemorySecretStore()
            let parsed = try EditorFixtures.parsed()
            let away = MacProfileRepository(container: root, store: store, secrets: secrets, isAcknowledged: { _ in false })
            let saved = try await away.save(parsed.profile, secrets: parsed.secrets, previous: nil)
            #expect(away.isUnacknowledged(saved.id))
            let cutOff = MacProfileRepository(container: root, store: store, secrets: secrets, crashPoint: { point in
                if point == .intentWritten { throw MacProfileRepository.SimulatedTermination() }
            })
            var edited = parsed.profile
            edited.name = "Edited"
            await #expect(throws: MacProfileRepository.SimulatedTermination.self) {
                try await cutOff.save(edited, secrets: parsed.secrets, previous: saved)
            }
            // The app that starts next has sent nothing itself, so it does not know the service's copy.
            let relaunched = MacProfileRepository(container: root, store: store, secrets: secrets)
            try await relaunched.reconcile()
            #expect(try relaunched.pendingRepairs().isEmpty)
            #expect(try await store.load(saved.id) == saved)
            #expect(relaunched.isUnacknowledged(saved.id))
        }

        /// Secure Install with a new wrapping key removes the service's copies of the keys and leaves its registrations, so the pass
        /// for lost tunnels sends nothing. A running tunnel needs its keys there too, for its next start.
        @Test(arguments: [true, false], [true, false])
        func `secure install sends the keys of a tunnel the service starts by itself`(armed: Bool, running: Bool) async throws {
            let options = armed ? MacProfileOptions() : MacStartupOption.boot.profileOptions
            let automatic = try EditorFixtures.profile().importedCopy(id: UUID(), macOptions: options)
            let manual = automatic.importedCopy(id: UUID(), macOptions: MacProfileOptions())
            var sent: [UUID] = []
            let model = MacShellModel(dependencies: MacShellDependencies(
                backend: FakeTunnelBackend(), service: FakeServiceController(initial: .enabled), simulated: false,
                operations: MacShellOperations(
                    saveStartup: { profile, option in
                        #expect(!armed && option == .boot)
                        sent.append(profile.id)
                    },
                    secureInstall: { .verified },
                    armOnDemand: { profile in
                        #expect(armed)
                        sent.append(profile.id)
                    },
                ),
            ), profiles: [automatic, manual])
            model.receiveService(.enabled)
            model.receiveConnection(.connected(daemonBuild: 1))
            let phase: TunnelPhase = running ? .active(Generation(rawValue: 4)) : .idle
            model.receive(MacActiveEditRig.status(
                active: running ? automatic.id : nil, phase: phase, armed: armed ? automatic.id : nil,
            ), at: Date())
            await model.verifySecureInstall()
            #expect(model.secureInstall == .verified)
            #expect(sent == [automatic.id])
        }

        /// Another copy of WGEX changed the tunnel: the save says so instead of passing for complete, and nothing sends this
        /// copy's version later, before the person has reviewed the tunnel.
        @Test
        func `a revision conflict fails the save and leaves nothing to send`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let store = ProfileStore(container: root)
            var conflicts = false
            let access = MacProfileDaemonAccess(permitted: true, prepare: { _ in }, install: { _ in
                if conflicts { throw TunnelError.revisionConflict }
            }, remove: { _, _ in })
            access.isReady = { true }
            let repository = MacProfileRepository(
                container: root, store: store, secrets: InMemorySecretStore(),
                installProfile: access.install, isAcknowledged: access.isAcknowledged,
            )
            let parsed = try EditorFixtures.parsed()
            let saved = try await repository.save(parsed.profile, secrets: parsed.secrets, previous: nil)
            conflicts = true
            var edited = parsed.profile
            edited.name = "Stale edit"
            await #expect(throws: TunnelError.revisionConflict) {
                try await repository.save(edited, secrets: parsed.secrets, previous: saved)
            }
            #expect(try await store.load(saved.id) == saved)
            #expect(try repository.pendingRepairs().isEmpty)
            #expect(!repository.isUnacknowledged(saved.id))
        }

        /// A tunnel an earlier version registered, and that no longer counts as complete, would fail the service's check for
        /// ever and hold up its start-up recovery. The pass removes its registration and nothing else: the saved tunnel and
        /// its keys stay (no purge), and complete tunnels are left alone.
        @Test
        func `a saved tunnel that is no longer complete loses its registration and keeps its keys`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            let store = ProfileStore(container: root, admitsIncomplete: true)
            let secrets = InMemorySecretStore()
            let parsed = try EditorFixtures.parsed()
            let saving = MacProfileRepository(container: root, store: store, secrets: secrets)
            let complete = try await saving.save(parsed.profile, secrets: parsed.secrets, previous: nil)
            // As an earlier version left it: saved with its keys, its routes empty by today's rules.
            let second = try EditorFixtures.parsed()
            var routeless = try await saving.save(second.profile, secrets: second.secrets, previous: nil)
            for index in routeless.peers.indices {
                routeless.peers[index].allowedIPs = []
            }
            try await store.save(routeless)
            #expect(!routeless.peers.isEmpty && !routeless.isComplete)
            #expect(try await Self.keyCount(secrets, [complete, routeless]) == 2)

            var refuses = true
            var removed: [UUID] = []
            var purged: [Bool] = []
            let repository = MacProfileRepository(
                container: root, store: store, secrets: secrets,
                removeProfile: { id, purge in
                    removed.append(id); purged.append(purge)
                    if refuses { throw TunnelError.busy }
                },
            )
            // A service that refuses is asked again on the next connection.
            try await repository.registerMissing { _, _ in false }
            #expect(removed == [routeless.id])
            refuses = false
            try await repository.registerMissing { _, _ in false }
            #expect(removed == [routeless.id, routeless.id])
            #expect(purged == [false, false], "the keys stay")
            #expect(try await Set(store.list().map(\.id)) == [complete.id, routeless.id])
            #expect(try await Self.keyCount(secrets, [complete, routeless]) == 2)
        }

        /// M04-T34 review: a verified reconnect during a save dropped the pass, and the lost tunnels stayed missing until
        /// another connection. The pass waits for the transaction's end instead.
        @Test
        func `a pass asked for during a transaction runs when it ends`() async throws {
            let root = MacWorkflowTests.scratch()
            defer { try? FileManager.default.removeItem(at: root) }
            var release: CheckedContinuation<Void, Never>?
            // A deletion held at its status check stands for any transaction in flight.
            let repository = MacProfileRepository(
                container: root, store: ProfileStore(container: root, admitsIncomplete: true), secrets: InMemorySecretStore(),
                checkDeletion: { _ in
                    await withCheckedContinuation { release = $0 }
                    throw TunnelError.busy
                },
            )
            let deleting = Task { try? await repository.delete(TunnelProfile(name: "Gone")) }
            for _ in 0 ..< 5000 where release == nil {
                await Task.yield()
            }
            #expect(repository.isBusy)
            var passes = 0
            await repository.whenIdle { passes += 1 }
            #expect(passes == 0)
            try #require(release).resume()
            await deleting.value
            for _ in 0 ..< 5000 where passes == 0 {
                await Task.yield()
            }
            #expect(passes == 1)
            await repository.whenIdle { passes += 1 }
            #expect(passes == 2)
        }
    }

    private extension MacProfileReregistrationTests {
        @Test
        func `a verified install on each connection asks the app to install missing tunnels`() async throws {
            let model = MacShellModel(dependencies: .init(backend: FakeTunnelBackend(), service: FakeServiceController(), simulated: false))
            var ready = 0
            model.daemonHooks.secureInstallStatus = { .needsAttention(.bundleWritable) }
            model.daemonHooks.daemonReady = { ready += 1 }
            // Only connection events start a read; each is awaited before the answer changes.
            model.receiveConnection(.connected(daemonBuild: 1))
            let unverified = try #require(model.secureInstallTask)
            await unverified.value
            #expect(ready == 0)

            // A verified answer that arrives after its connection has gone counts for nothing.
            var held: CheckedContinuation<Void, Never>?
            model.daemonHooks.secureInstallStatus = {
                await withCheckedContinuation { held = $0 }
                return .verified
            }
            model.receiveConnection(.connected(daemonBuild: 1))
            let superseded = try #require(model.secureInstallTask)
            for _ in 0 ..< 10000 where held == nil {
                await Task.yield()
            }
            let late = try #require(held)
            model.receiveConnection(.disconnected(lastError: nil))
            late.resume()
            await superseded.value
            #expect(ready == 0)

            model.daemonHooks.secureInstallStatus = { .verified }
            for connection in 1 ... 2 {
                model.receiveConnection(.connected(daemonBuild: 1))
                let verified = try #require(model.secureInstallTask)
                await verified.value
                #expect(ready == connection)
                model.receiveConnection(.disconnected(lastError: nil))
            }
        }

        private static func keyCount(_ store: InMemorySecretStore, _ profiles: [TunnelProfile]) async throws -> Int {
            var count = 0
            for profile in profiles {
                guard case let .daemonStore(id) = profile.secrets.privateKey else { continue }
                if try await store.exists(SecretID(profileID: profile.id, kind: .privateKey, id: id)) {
                    count += 1
                }
            }
            return count
        }
    }
#endif
