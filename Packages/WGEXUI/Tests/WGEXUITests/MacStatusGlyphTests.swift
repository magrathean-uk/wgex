// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit
    import Foundation
    import Testing
    @testable import WGEXUI

    @MainActor
    private struct MacStatusGlyphTests {
        /// Alpha coverage of the 18 pt template at a backing scale, row by row.
        static func alpha(_ state: MenuBarIconState, scale: Int) throws -> [UInt8] {
            let rep = try bitmap(state, scale: scale, ink: .black, background: nil)
            var values: [UInt8] = []
            for y in 0 ..< rep.pixelsHigh {
                for x in 0 ..< rep.pixelsWide {
                    values.append(UInt8((rep.colorAt(x: x, y: y)?.alphaComponent ?? 0) * 255))
                }
            }
            return values
        }

        /// A preview: the template's coverage tinted with `ink` over `background`, as the menu bar would show it.
        static func tinted(_ state: MenuBarIconState, scale: Int, ink: NSColor, background: NSColor) throws -> NSBitmapImageRep {
            let coverage = try bitmap(state, scale: scale, ink: .black, background: nil)
            let result = try bitmap(state, scale: scale, ink: .black, background: background, drawing: false)
            let back = try #require(background.usingColorSpace(.deviceRGB))
            let front = try #require(ink.usingColorSpace(.deviceRGB))
            for y in 0 ..< coverage.pixelsHigh {
                for x in 0 ..< coverage.pixelsWide {
                    let a = coverage.colorAt(x: x, y: y)?.alphaComponent ?? 0
                    let mix = NSColor(
                        deviceRed: back.redComponent * (1 - a) + front.redComponent * a,
                        green: back.greenComponent * (1 - a) + front.greenComponent * a,
                        blue: back.blueComponent * (1 - a) + front.blueComponent * a, alpha: 1,
                    )
                    result.setColor(mix, atX: x, y: y)
                }
            }
            return result
        }

        /// The template drawn into a bitmap.
        static func bitmap(
            _ state: MenuBarIconState,
            scale: Int,
            ink _: NSColor,
            background: NSColor?,
            drawing: Bool = true,
        ) throws -> NSBitmapImageRep {
            let points = Int(MacStatusGlyph.side)
            let rep = try #require(NSBitmapImageRep(
                bitmapDataPlanes: nil, pixelsWide: points * scale, pixelsHigh: points * scale, bitsPerSample: 8,
                samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0,
            ))
            rep.size = NSSize(width: points, height: points)
            let context = try #require(NSGraphicsContext(bitmapImageRep: rep))
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = context
            if let background {
                background.setFill()
                NSRect(x: 0, y: 0, width: points, height: points).fill()
            }
            if drawing { MacStatusGlyph.image(for: state).draw(in: NSRect(x: 0, y: 0, width: points, height: points)) }
            NSGraphicsContext.restoreGraphicsState()
            return rep
        }

        @Test(arguments: [1, 2])
        func `every state renders at eighteen points and differs from every other`(scale: Int) throws {
            let states = MenuBarIconState.allCases
            let images = try states.map { try Self.alpha($0, scale: scale) }
            for (state, pixels) in zip(states, images) {
                #expect(pixels.count == 18 * 18 * scale * scale)
                #expect(pixels.contains { $0 > 200 }, "\(state) draws something solid")
            }
            // At least this many pixels must change clearly, so a 1-pixel wobble cannot pass as a new state.
            let minimum = 6 * scale * scale
            for i in states.indices {
                for j in states.indices where j > i {
                    let changed = zip(images[i], images[j]).filter { abs(Int($0) - Int($1)) >= 96 }.count
                    #expect(changed >= minimum, "\(states[i]) and \(states[j]) differ in only \(changed) pixels at \(scale)x")
                }
            }
        }

        @Test func `images are templates at eighteen points`() {
            for state in MenuBarIconState.allCases {
                let image = MacStatusGlyph.image(for: state)
                #expect(image.isTemplate)
                #expect(image.size == NSSize(width: 18, height: 18))
            }
        }

        @Test func `every verdict has A mark and the listed states are all reachable`() {
            let reached = Set(ProtectionVerdict.allCases.map(\.menuBarIcon))
            #expect(reached == Set(MenuBarIconState.allCases))
            #expect(ProtectionVerdict.protected.menuBarIcon == .verified)
            #expect(ProtectionVerdict.connecting.menuBarIcon == .pending)
            #expect(ProtectionVerdict.reasserting.menuBarIcon == .reconnecting)
            #expect(ProtectionVerdict.inactive.menuBarIcon == .idle)
            #expect(ProtectionVerdict.unprotected.menuBarIcon == .unprotected)
            #expect(ProtectionVerdict.blocked.menuBarIcon == .blocked)
            #expect(ProtectionVerdict.captiveWindow.menuBarIcon == .paused)
            #expect(ProtectionVerdict.unknown.menuBarIcon == .unknown)
        }

        /// Writes the previews the reviewer looks at when WGEX_ICON_PREVIEWS names a directory.
        @Test func `writes previews when asked`() throws {
            guard let path = ProcessInfo.processInfo.environment["WGEX_ICON_PREVIEWS"] else { return }
            let directory = URL(fileURLWithPath: path)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let appearances: [(String, NSColor, NSColor)] = [
                ("light", .black, NSColor(white: 0.93, alpha: 1)), ("dark", .white, NSColor(white: 0.16, alpha: 1)),
            ]
            for (name, ink, background) in appearances {
                for state in MenuBarIconState.allCases {
                    for scale in [1, 2, 8] {
                        let rep = try Self.tinted(state, scale: scale, ink: ink, background: background)
                        let data = try #require(rep.representation(using: .png, properties: [:]))
                        try data.write(to: directory.appendingPathComponent("\(state.rawValue)-\(name)-\(scale)x.png"))
                    }
                }
            }
        }
    }
#endif
