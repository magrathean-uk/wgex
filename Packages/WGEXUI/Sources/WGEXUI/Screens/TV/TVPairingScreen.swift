// SPDX-License-Identifier: MIT

#if os(tvOS)
    import SwiftUI

    public struct TVPairingScreen: View {
        @Bindable private var model: TVPairingModel
        private let isSample: Bool
        /// `isSample` marks a pairing without a receiver behind it, as in the simulator.
        public init(model: TVPairingModel, isSample: Bool = false) {
            self.model = model; self.isSample = isSample
        }

        public var body: some View {
            ScrollView {
                VStack(spacing: 32) {
                    Text("Add from iPhone or Mac").font(.largeTitle.bold())
                    if isSample {
                        Text(PlatformStrings.tvSamplePairing)
                    }
                    content
                    if model.snapshot.isLive {
                        Text("Expires in \(model.countdown)").monospacedDigit()
                            .accessibilityLabel("Pairing code expires in \(model.secondsRemaining) seconds")
                        Text("Attempts: \(model.snapshot.attempts) of 3").font(.footnote)
                    }
                    if model.snapshot.stage != .completed {
                        Button("New code") { Task { await model.newCode() } }.disabled(model.isBusy)
                    }
                }.padding(60).focusSection()
            }
            .task {
                await model.newCode()
                while !Task.isCancelled {
                    do { try await Task.sleep(for: .milliseconds(250)) } catch { break }
                    await model.refresh()
                }
                await model.stop()
            }
            .onDisappear { Task { await model.stop() } }
            .confirmationDialog("Replace the existing profile?", isPresented: Binding(
                get: { model.snapshot.stage == .overwrite },
                set: {
                    if !$0 {
                        Task { await model.overwrite(false) }
                    }
                },
            ), titleVisibility: .visible) {
                Button("Replace existing", role: .destructive) { Task { await model.overwrite(true) } }
                Button("Cancel", role: .cancel) { Task { await model.overwrite(false) } }
            } message: { Text(PlatformStrings.tvReplaceProfile) }
        }

        @ViewBuilder private var content: some View {
            switch model.snapshot.stage {
            case .waiting:
                TVPairingQR(payload: model.snapshot.payload)
                if model.snapshot.lastAttemptFailed {
                    Text(PlatformStrings.tvAttemptNotFinished)
                }
                Text(PlatformStrings.tvNoSender).foregroundStyle(.secondary)
            case .confirmSAS:
                Text("Confirm this code").font(.title2)
                if let sas = model.snapshot.sas {
                    Text(sas.prefix(3) + " " + sas.suffix(3)).font(.largeTitle.monospacedDigit())
                        .accessibilityLabel("Confirmation code " + sas.map(String.init).joined(separator: " "))
                }
                Text("Compare all six digits on both devices before accepting.")
                HStack {
                    Button("Accept") { Task { await model.confirm(true) } }.disabled(!model.canConfirm)
                    Button("Decline", role: .cancel) { Task { await model.confirm(false) } }
                }.focusSection()
            case .receiving: ProgressView(PlatformStrings.tvAwaitingProfile)
            case .overwrite: Text("Review the overwrite confirmation before continuing.")
            case .completed: Label(PlatformStrings.tvPairingCompleted, systemImage: "checkmark.circle")
            case .expired: Text(PlatformStrings.tvPairingExpired)
            case .exhausted: Text(PlatformStrings.tvPairingExhausted)
            case .failed: Text(PlatformStrings.tvPairingFailed)
            case .stopped: Text(PlatformStrings.tvPairingStopped)
            }
        }
    }

    /// The pairing code, drawn with whole device pixels per module. The matrix is made when the payload changes, not on every
    /// evaluation of `body`, and the bitmap is kept for the size it was drawn at.
    private struct TVPairingQR: View {
        let payload: String
        @State private var store: QRImageStore?
        @Environment(\.displayScale) private var displayScale
        private static let points: CGFloat = 400

        var body: some View {
            Group {
                if let store, let matrix = store.matrix,
                   let perModule = QRRendering.pixelsPerModule(
                       matrixWidth: matrix.width, availablePixels: Int((Self.points * max(displayScale, 1)).rounded(.down)),
                   ), let image = store.image(pixelsPerModule: perModule)
                {
                    Image(decorative: image, scale: max(displayScale, 1)).interpolation(.none)
                } else {
                    Text("Preparing pairing code")
                }
            }
            .frame(width: Self.points, height: Self.points)
            .background(.white)
            .onChange(of: payload, initial: true) { _, payload in store = Self.makeStore(payload) }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Pairing QR code")
        }

        private static func makeStore(_ payload: String) -> QRImageStore? {
            guard payload.hasPrefix("wgex-pair://v2/"),
                  let matrix = try? QRRendering.matrix(for: Data(payload.utf8), level: "M") else { return nil }
            return QRImageStore(matrix: matrix)
        }
    }
#endif
