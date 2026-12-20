// SPDX-License-Identifier: MIT
import SwiftUI
import WGEXCore
#if !os(tvOS)
    import CoreGraphics
    import CoreImage
    import CoreImage.CIFilterBuiltins
#endif

#if !os(tvOS)
    /// The dark and light modules of one QR symbol, without its quiet zone. Row 0 is the top row.
    package struct QRMatrix: Equatable, Sendable {
        package let width: Int
        package let modules: [Bool]

        package init(width: Int, modules: [Bool]) {
            precondition(modules.count == width * width)
            self.width = width; self.modules = modules
        }
    }

    package enum QRFailure: Error, Equatable, Sendable {
        case tooLarge, generationFailed

        package var outcome: ExportOutcome.Failure {
            switch self {
            case .tooLarge: .qrTooLarge
            case .generationFailed: .qrGeneration
            }
        }
    }

    /// Turns a payload into a matrix once, then into a bitmap with a whole number of pixels per module and a quiet zone.
    package enum QRRendering {
        /// A QR symbol needs a quiet zone at least four modules wide on every side.
        package static let quietModules = 4
        /// Largest payload at level L (version 40, byte mode).
        package static let maxPayloadBytes = 2953
        /// One context for every render; creating one is far dearer than using it.
        private static let context = CIContext()

        package static func matrix(for payload: borrowing SecretText) throws(QRFailure) -> QRMatrix {
            guard payload.byteCount <= maxPayloadBytes else { throw .tooLarge }
            var data = payload.bytes.withUnsafeBytes { Data($0) }
            defer { data.resetBytes(in: 0 ..< data.count) }
            return try matrix(for: data, level: "L")
        }

        package static func matrix(for data: Data, level: String) throws(QRFailure) -> QRMatrix {
            guard data.count <= maxPayloadBytes else { throw .tooLarge }
            let filter = CIFilter.qrCodeGenerator()
            filter.message = data; filter.correctionLevel = level
            // The filter draws one point per module and adds a one-module white edge of its own; both are read back and the
            // edge is dropped, so the quiet zone is exactly `quietModules` wherever the symbol is drawn.
            let edge = 1
            guard let output = filter.outputImage, output.extent.width == output.extent.height,
                  output.extent.width >= 21 + 2 * Double(edge), output.extent.width <= 177 + 2 * Double(edge),
                  let image = context.createCGImage(output, from: output.extent) else { throw .generationFailed }
            let width = image.width
            var pixels = [UInt8](repeating: 255, count: width * width)
            let drawn = pixels.withUnsafeMutableBytes { buffer -> Bool in
                guard let context = CGContext(
                    data: buffer.baseAddress, width: width, height: width, bitsPerComponent: 8, bytesPerRow: width,
                    space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue,
                ) else { return false }
                context.interpolationQuality = .none
                context.draw(image, in: CGRect(x: 0, y: 0, width: width, height: width))
                return true
            }
            guard drawn else { throw .generationFailed }
            let inner = width - 2 * edge
            var modules: [Bool] = []
            modules.reserveCapacity(inner * inner)
            for row in edge ..< (width - edge) {
                for column in edge ..< (width - edge) { modules.append(pixels[row * width + column] < 128) }
            }
            // Version 1 is 21 modules and each version adds 4.
            guard (inner - 21) % 4 == 0 else { throw .generationFailed }
            return QRMatrix(width: inner, modules: modules)
        }

        /// Pixels per module for a square of `availablePixels`, or nil when even one pixel per module does not fit.
        package static func pixelsPerModule(matrixWidth: Int, availablePixels: Int) -> Int? {
            let perModule = availablePixels / (matrixWidth + 2 * quietModules)
            return perModule >= 1 ? perModule : nil
        }

        /// Side in pixels of the finished bitmap.
        package static func side(matrixWidth: Int, pixelsPerModule: Int) -> Int {
            (matrixWidth + 2 * quietModules) * pixelsPerModule
        }

        /// The symbol, its quiet zone and nothing else, drawn pixel by pixel so no module has a fractional width.
        package static func bitmap(_ matrix: QRMatrix, pixelsPerModule: Int) -> CGImage? {
            guard pixelsPerModule >= 1 else { return nil }
            let side = side(matrixWidth: matrix.width, pixelsPerModule: pixelsPerModule)
            var pixels = [UInt8](repeating: 255, count: side * side)
            let offset = quietModules * pixelsPerModule
            for row in 0 ..< matrix.width {
                for column in 0 ..< matrix.width where matrix.modules[row * matrix.width + column] {
                    for y in 0 ..< pixelsPerModule {
                        let start = (offset + row * pixelsPerModule + y) * side + offset + column * pixelsPerModule
                        pixels.replaceSubrange(start ..< start + pixelsPerModule, with: repeatElement(0, count: pixelsPerModule))
                    }
                }
            }
            guard let provider = CGDataProvider(data: Data(pixels) as CFData) else { return nil }
            return CGImage(
                width: side, height: side, bitsPerComponent: 8, bitsPerPixel: 8, bytesPerRow: side,
                space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.none.rawValue),
                provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent,
            )
        }
    }

    /// Holds the matrix and the one bitmap for the current output size; `release()` drops both.
    package final class QRImageStore {
        package private(set) var matrix: QRMatrix?
        package let failure: QRFailure?
        private var cached: (pixelsPerModule: Int, image: CGImage)?
        /// How many bitmaps were drawn; a size or payload that did not change must not add to it.
        package private(set) var renders = 0

        package init(matrix: QRMatrix) {
            self.matrix = matrix; failure = nil
        }

        package init(failure: QRFailure) {
            matrix = nil; self.failure = failure
        }

        package func image(pixelsPerModule: Int) -> CGImage? {
            guard let matrix else { return nil }
            if let cached, cached.pixelsPerModule == pixelsPerModule { return cached.image }
            guard let image = QRRendering.bitmap(matrix, pixelsPerModule: pixelsPerModule) else { return nil }
            cached = (pixelsPerModule, image); renders += 1
            return image
        }

        package func release() {
            matrix = nil; cached = nil
        }
    }
#endif

/// A local QR preview. The code is drawn with a whole number of device pixels per module and a four-module white border
/// inside the square it is given; secret bytes are released after the matrix is made, and the matrix and bitmap are
/// released when this view goes (the export sheet drops it on Done, on leaving and on the app becoming inactive).
public struct QRCodeView: View {
    #if !os(tvOS)
        private let store: QRImageStore
        @Environment(\.displayScale) private var displayScale
    #endif

    public init(payload: consuming SecretText) {
        #if !os(tvOS)
            do { store = try QRImageStore(matrix: QRRendering.matrix(for: payload)) }
            catch { store = QRImageStore(failure: error) }
        #endif
    }

    /// Why no code can be shown, if so.
    public var failure: ExportOutcome.Failure? {
        #if os(tvOS)
            .qrGeneration
        #else
            store.failure?.outcome
        #endif
    }

    public var body: some View {
        #if os(tvOS)
            ContentUnavailableView(EditorStrings.qrUnavailable, systemImage: "qrcode")
        #else
            GeometryReader { proxy in
                let side = min(proxy.size.width, proxy.size.height)
                content(availablePoints: side)
                    .frame(width: proxy.size.width, height: proxy.size.height)
            }
            .aspectRatio(1, contentMode: .fit)
            .privacySensitive()
        #endif
    }

    #if !os(tvOS)
        @ViewBuilder private func content(availablePoints: CGFloat) -> some View {
            if let failure = store.failure {
                ContentUnavailableView(
                    failure == .tooLarge ? ExportCopy.qrTooLarge : ExportCopy.qrGeneration, systemImage: "qrcode",
                )
            } else if let matrix = store.matrix {
                let scale = max(displayScale, 1)
                if let perModule = QRRendering.pixelsPerModule(
                    matrixWidth: matrix.width, availablePixels: Int((availablePoints * scale).rounded(.down)),
                ), let image = store.image(pixelsPerModule: perModule) {
                    // Not resizable: the bitmap lands one image pixel on one device pixel.
                    Image(decorative: image, scale: scale)
                        .interpolation(.none)
                        .accessibilityLabel(EditorStrings.qrWarning)
                } else {
                    ContentUnavailableView(ExportCopy.qrNoRoom, systemImage: "qrcode")
                }
            }
        }
    #endif
}
