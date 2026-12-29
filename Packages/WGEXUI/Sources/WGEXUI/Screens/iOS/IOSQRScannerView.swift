// SPDX-License-Identifier: MIT

// swiftformat:disable redundantInternal
#if os(iOS)
    @preconcurrency import AVFoundation
    import SwiftUI
    import UIKit

    /// Camera preview that reports the first QR payload, or a failure. Nothing is logged, stored or kept after delivery.
    public struct IOSQRScannerView: UIViewControllerRepresentable {
        private let onPayload: @MainActor (String) -> Void
        private let onFailure: @MainActor (IOSScanFailure) -> Void
        private let onRunning: @MainActor () -> Void
        private let onInterruption: @MainActor (Bool) -> Void

        /// `onRunning` fires once, when the camera is delivering frames; until then the owner shows a preparing state.
        /// `onInterruption` says that the system withholds the camera (true) and that it is back (false).
        public init(
            onRunning: @escaping @MainActor () -> Void = {},
            onInterruption: @escaping @MainActor (Bool) -> Void = { _ in },
            onPayload: @escaping @MainActor (String) -> Void,
            onFailure: @escaping @MainActor (IOSScanFailure) -> Void,
        ) {
            self.onRunning = onRunning; self.onInterruption = onInterruption; self.onPayload = onPayload; self.onFailure = onFailure
        }

        public func makeUIViewController(context _: Context) -> IOSQRScannerController {
            IOSQRScannerController(onRunning: onRunning, onInterruption: onInterruption, onPayload: onPayload, onFailure: onFailure)
        }

        public func updateUIViewController(_: IOSQRScannerController, context _: Context) {}
    }

    @MainActor
    public final class IOSQRScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
        private let onPayload: @MainActor (String) -> Void
        private let onFailure: @MainActor (IOSScanFailure) -> Void
        private let onRunning: @MainActor () -> Void
        private let onInterruption: @MainActor (Bool) -> Void
        private let session = AVCaptureSession()
        private let queue = DispatchQueue(label: "wgex.qr-scanner")
        private var preview: AVCaptureVideoPreviewLayer?
        private var rotation: AVCaptureDevice.RotationCoordinator?
        private var attempt = IOSScanAttempt()

        internal init(
            onRunning: @escaping @MainActor () -> Void,
            onInterruption: @escaping @MainActor (Bool) -> Void,
            onPayload: @escaping @MainActor (String) -> Void,
            onFailure: @escaping @MainActor (IOSScanFailure) -> Void,
        ) {
            self.onRunning = onRunning; self.onInterruption = onInterruption; self.onPayload = onPayload; self.onFailure = onFailure
            super.init(nibName: nil, bundle: nil)
        }

        @available(*, unavailable) internal required init?(coder _: NSCoder) {
            fatalError("init(coder:) is not supported")
        }

        override public func viewDidLoad() {
            super.viewDidLoad()
            // The page shows its own preparing state over this; the preview layer covers it once frames arrive.
            view.backgroundColor = .secondarySystemBackground
            view.clipsToBounds = true
            prepare()
        }

        override public func viewWillAppear(_ animated: Bool) {
            super.viewWillAppear(animated)
            // A Back gesture that was given up returns to the same controller, which stopped when it began.
            guard attempt.comeBack() else { return }
            if preview == nil {
                prepare()
            } else {
                observeInterruptions()
                start(resuming: true)
            }
        }

        private func prepare() {
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized: configure()
            case .notDetermined:
                AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                    Task { @MainActor in granted ? self?.configure() : self?.finish(.cameraDenied) }
                }
            default: finish(.cameraDenied)
            }
        }

        override public func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            // A window change (rotation, Split View, Stage Manager) resizes the view; the preview follows it exactly.
            preview?.frame = view.bounds
            if let angle = rotation?.videoRotationAngleForHorizonLevelPreview,
               preview?.connection?.isVideoRotationAngleSupported(angle) == true
            {
                preview?.connection?.videoRotationAngle = angle
            }
        }

        override public func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            attempt.leave()
            NotificationCenter.default.removeObserver(self)
            stop()
        }

        private func configure() {
            guard preview == nil, !attempt.finished else { return }
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  session.canAddInput(input)
            else { return finish(.cameraUnavailable) }
            session.addInput(input)
            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else { return finish(.cameraUnavailable) }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            guard output.availableMetadataObjectTypes.contains(.qr) else { return finish(.cameraUnavailable) }
            output.metadataObjectTypes = [.qr]
            let layer = AVCaptureVideoPreviewLayer(session: session)
            layer.videoGravity = .resizeAspectFill
            layer.frame = view.bounds
            view.layer.addSublayer(layer)
            preview = layer
            rotation = AVCaptureDevice.RotationCoordinator(device: device, previewLayer: layer)
            view.setNeedsLayout()
            // Without it the camera stops as soon as WGEX is beside another app on an iPad.
            if session.isMultitaskingCameraAccessSupported {
                session.isMultitaskingCameraAccessEnabled = true
            }
            // Permission can be granted after the page was left; the camera then waits for its return.
            guard attempt.accepts else { return }
            observeInterruptions()
            start(resuming: false)
        }

        private func observeInterruptions() {
            let center = NotificationCenter.default
            center.removeObserver(self)
            center.addObserver(
                self, selector: #selector(sessionWasInterrupted), name: AVCaptureSession.wasInterruptedNotification, object: session,
            )
            center.addObserver(
                self, selector: #selector(sessionInterruptionEnded), name: AVCaptureSession.interruptionEndedNotification, object: session,
            )
        }

        /// Starts the camera and reports what came of it. A start that the system withholds is an interruption, not a failure.
        private func start(resuming: Bool) {
            let session = session
            guard attempt.accepts else { return }
            queue.async { [weak self] in
                if !session.isRunning {
                    session.startRunning()
                }
                let running = session.isRunning
                let interrupted = session.isInterrupted
                Task { @MainActor in
                    guard let self, self.attempt.accepts else { return }
                    if interrupted {
                        self.onInterruption(true)
                    } else if !running {
                        self.finish(.cameraUnavailable)
                    } else if resuming {
                        self.onInterruption(false)
                    } else {
                        self.onRunning()
                    }
                }
            }
        }

        // The session posts from any thread, so the notifications are taken off the main actor and handled on it.

        @objc private nonisolated func sessionWasInterrupted() {
            Task { @MainActor in
                guard attempt.accepts else { return }
                onInterruption(true)
            }
        }

        @objc private nonisolated func sessionInterruptionEnded() {
            Task { @MainActor in
                guard attempt.accepts else { return }
                start(resuming: true)
            }
        }

        public nonisolated func metadataOutput(
            _: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from _: AVCaptureConnection,
        ) {
            let payload = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue
            MainActor.assumeIsolated {
                guard attempt.accepts else { return }
                if let payload, !payload.isEmpty {
                    guard attempt.finish() else { return }
                    stop(); onPayload(payload)
                } else {
                    finish(.unreadable)
                }
            }
        }

        private func finish(_ failure: IOSScanFailure) {
            // A failure found while the page is away is found again when it returns.
            guard attempt.finish() else { return }
            stop(); onFailure(failure)
        }

        private func stop() {
            let session = session
            queue.async {
                if session.isRunning {
                    session.stopRunning()
                }
            }
        }
    }
#endif
