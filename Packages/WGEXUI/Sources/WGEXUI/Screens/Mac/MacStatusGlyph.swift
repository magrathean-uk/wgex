// SPDX-License-Identifier: MIT

#if os(macOS)
    import AppKit

    /// The 18 pt menu-bar marks, drawn in code as template images (black with alpha; AppKit tints them).
    /// Every mark keeps the S-shaped tunnel of the app icon and changes only the middle swelling.
    /// Coordinates are the 18 x 18 grid of the artwork, origin top left.
    public enum MacStatusGlyph {
        public static let side: CGFloat = 18

        /// A new template image; the drawing runs per backing scale, so 1x and 2x stay crisp.
        /// `attention` adds the small dot in the lower right, cut clear of the tunnel, in the same template ink.
        public static func image(for state: MenuBarIconState, attention: Bool = false) -> NSImage {
            let image = NSImage(size: NSSize(width: side, height: side), flipped: true) { _ in
                draw(state)
                if attention { attentionDot() }
                return true
            }
            image.isTemplate = true
            return image
        }

        private static let ink = NSColor.black

        // MARK: Drawing

        private static func draw(_ state: MenuBarIconState) {
            ink.set()
            tunnel(gap: state == .paused ? 3.4 : (state == .reconnecting ? 3.7 : 2.4)).stroke()
            switch state {
            case .verified:
                capsule().fill()
                clear(keyhole())
            case .pending:
                interruptedOutline()
            case .reconnecting:
                returnArrow()
            case .idle:
                outline()
            case .unprotected:
                outline()
                slash()
            case .blocked:
                barrier().fill()
                clear(exclamation())
            case .paused:
                clock()
            case .unknown:
                disc().fill()
                question()
            }
        }

        /// The S: bottom run, right bend, middle run (broken where the swelling sits), left bend, top run.
        private static func tunnel(gap: CGFloat) -> NSBezierPath {
            let path = NSBezierPath()
            path.lineWidth = 2
            path.lineCapStyle = .butt
            path.move(to: NSPoint(x: 2, y: 14.25))
            path.line(to: NSPoint(x: 12.25, y: 14.25))
            bend(path, to: NSPoint(x: 12.25, y: 9), bulge: 1)
            path.line(to: NSPoint(x: 9 + gap, y: 9))
            path.move(to: NSPoint(x: 9 - gap, y: 9))
            path.line(to: NSPoint(x: 5.75, y: 9))
            bend(path, to: NSPoint(x: 5.75, y: 3.75), bulge: -1)
            path.line(to: NSPoint(x: 16, y: 3.75))
            return path
        }

        /// A semicircle from the current point to `end` (same x), bulging right (+1) or left (-1).
        private static func bend(_ path: NSBezierPath, to end: NSPoint, bulge: CGFloat) {
            let start = path.currentPoint
            let radius = abs(end.y - start.y) / 2
            let midY = (start.y + end.y) / 2
            let tip = NSPoint(x: start.x + bulge * radius, y: midY)
            let k = radius * 0.5523
            path.curve(
                to: tip, controlPoint1: NSPoint(x: start.x + bulge * k, y: start.y),
                controlPoint2: NSPoint(x: tip.x, y: midY + (start.y < end.y ? -k : k)),
            )
            path.curve(
                to: end, controlPoint1: NSPoint(x: tip.x, y: midY + (start.y < end.y ? k : -k)),
                controlPoint2: NSPoint(x: end.x + bulge * k, y: end.y),
            )
        }

        private static func capsule() -> NSBezierPath {
            NSBezierPath(roundedRect: NSRect(x: 6, y: 6.5, width: 6, height: 5), xRadius: 2.5, yRadius: 2.5)
        }

        private static func barrier() -> NSBezierPath {
            NSBezierPath(roundedRect: NSRect(x: 5.8, y: 6, width: 6.4, height: 6), xRadius: 2, yRadius: 2)
        }

        private static func disc() -> NSBezierPath {
            NSBezierPath(ovalIn: NSRect(x: 5.6, y: 5.6, width: 6.8, height: 6.8))
        }

        private static func outline() {
            let path = NSBezierPath(roundedRect: NSRect(x: 6.55, y: 7.05, width: 4.9, height: 3.9), xRadius: 1.95, yRadius: 1.95)
            path.lineWidth = 0.9
            path.stroke()
        }

        /// Two separate brackets with open top and bottom, and a dot between them.
        private static func interruptedOutline() {
            let left = NSBezierPath()
            left.lineWidth = 1.6
            left.lineCapStyle = .butt
            left.move(to: NSPoint(x: 8.2, y: 7.15))
            left.curve(
                to: NSPoint(x: 6.65, y: 9), controlPoint1: NSPoint(x: 7.2, y: 7.15), controlPoint2: NSPoint(x: 6.65, y: 8),
            )
            left.curve(
                to: NSPoint(x: 8.2, y: 10.85), controlPoint1: NSPoint(x: 6.65, y: 10), controlPoint2: NSPoint(x: 7.2, y: 10.85),
            )
            left.stroke()
            let right = NSBezierPath()
            right.lineWidth = 1.6
            right.lineCapStyle = .butt
            right.move(to: NSPoint(x: 9.8, y: 7.15))
            right.curve(
                to: NSPoint(x: 11.35, y: 9), controlPoint1: NSPoint(x: 10.8, y: 7.15), controlPoint2: NSPoint(x: 11.35, y: 8),
            )
            right.curve(
                to: NSPoint(x: 9.8, y: 10.85), controlPoint1: NSPoint(x: 11.35, y: 10), controlPoint2: NSPoint(x: 10.8, y: 10.85),
            )
            right.stroke()
            NSBezierPath(ovalIn: NSRect(x: 8.15, y: 8.15, width: 1.7, height: 1.7)).fill()
        }

        /// Three quarters of a circle ending in an arrow head: go round again.
        private static func returnArrow() {
            let centre = NSPoint(x: 9, y: 9)
            let radius: CGFloat = 3.0
            func point(_ degrees: CGFloat) -> NSPoint {
                let a = degrees * .pi / 180
                return NSPoint(x: centre.x + radius * cos(a), y: centre.y + radius * sin(a))
            }
            let arc = NSBezierPath()
            arc.lineWidth = 1.6
            arc.lineCapStyle = .butt
            // y grows downwards, so increasing angles run clockwise on screen.
            let start: CGFloat = -30
            let end: CGFloat = 215
            arc.move(to: point(start))
            var degrees = start
            while degrees < end {
                degrees += 10
                arc.line(to: point(min(degrees, end)))
            }
            arc.stroke()
            // Head at the end, pointing along the clockwise tangent.
            let tip = point(end)
            let tangent = CGFloat(end + 90) * .pi / 180
            let ahead = NSPoint(x: tip.x + 3.0 * cos(tangent), y: tip.y + 3.0 * sin(tangent))
            let normal = tangent + .pi / 2
            let head = NSBezierPath()
            head.move(to: ahead)
            head.line(to: NSPoint(x: tip.x + 2.4 * cos(normal), y: tip.y + 2.4 * sin(normal)))
            head.line(to: NSPoint(x: tip.x - 2.4 * cos(normal), y: tip.y - 2.4 * sin(normal)))
            head.close()
            head.fill()
        }

        /// A diagonal cut through the whole mark with a clear margin either side.
        private static func slash() {
            let line = NSBezierPath()
            line.move(to: NSPoint(x: 2.5, y: 15.5))
            line.line(to: NSPoint(x: 15.5, y: 2.5))
            line.lineCapStyle = .round
            line.lineWidth = 4.2
            erase { line.stroke() }
            line.lineWidth = 1.6
            line.stroke()
        }

        private static func clock() {
            let face = NSBezierPath(ovalIn: NSRect(x: 5.45, y: 5.45, width: 7.1, height: 7.1))
            erase { NSBezierPath(ovalIn: NSRect(x: 4.6, y: 4.6, width: 8.8, height: 8.8)).fill() }
            face.lineWidth = 1.3
            face.stroke()
            let hands = NSBezierPath()
            hands.lineWidth = 1.2
            hands.lineCapStyle = .round
            hands.move(to: NSPoint(x: 9, y: 6.9))
            hands.line(to: NSPoint(x: 9, y: 9))
            hands.line(to: NSPoint(x: 10.6, y: 9.9))
            hands.stroke()
        }

        /// The needs-attention dot. The bottom run of the S ends at x 12.25, so the lower right corner is free; a clear margin
        /// still keeps the dot apart from the mark in light, dark and tinted menu bars.
        private static func attentionDot() {
            let centre = NSPoint(x: 14.9, y: 14.9)
            erase { NSBezierPath(ovalIn: NSRect(x: centre.x - 3.3, y: centre.y - 3.3, width: 6.6, height: 6.6)).fill() }
            ink.set()
            NSBezierPath(ovalIn: NSRect(x: centre.x - 2.3, y: centre.y - 2.3, width: 4.6, height: 4.6)).fill()
        }

        // MARK: Cut-outs

        private static func keyhole() -> NSBezierPath {
            let path = NSBezierPath()
            path.appendOval(in: NSRect(x: 8.05, y: 7.55, width: 1.9, height: 1.9))
            path.move(to: NSPoint(x: 8.3, y: 10.75))
            path.line(to: NSPoint(x: 8.5, y: 9.0))
            path.line(to: NSPoint(x: 9.5, y: 9.0))
            path.line(to: NSPoint(x: 9.7, y: 10.75))
            path.close()
            return path
        }

        private static func exclamation() -> NSBezierPath {
            let path = NSBezierPath()
            path.appendRoundedRect(NSRect(x: 8.2, y: 6.8, width: 1.6, height: 2.8), xRadius: 0.5, yRadius: 0.5)
            path.appendOval(in: NSRect(x: 8.2, y: 10.1, width: 1.6, height: 1.6))
            return path
        }

        /// Cut out of the solid disc: a hook, a short stem and a dot.
        private static func question() {
            let hook = NSBezierPath()
            hook.move(to: NSPoint(x: 7.7, y: 8.0))
            hook.curve(to: NSPoint(x: 9, y: 6.9), controlPoint1: NSPoint(x: 7.7, y: 7.3), controlPoint2: NSPoint(x: 8.2, y: 6.9))
            hook.curve(to: NSPoint(x: 10.3, y: 8.0), controlPoint1: NSPoint(x: 9.8, y: 6.9), controlPoint2: NSPoint(x: 10.3, y: 7.3))
            hook.curve(to: NSPoint(x: 9, y: 9.2), controlPoint1: NSPoint(x: 10.3, y: 8.6), controlPoint2: NSPoint(x: 9, y: 8.6))
            hook.line(to: NSPoint(x: 9, y: 9.7))
            hook.lineWidth = 1.2
            hook.lineCapStyle = .butt
            erase {
                hook.stroke()
                NSBezierPath(ovalIn: NSRect(x: 8.4, y: 10.3, width: 1.2, height: 1.2)).fill()
            }
        }

        private static func clear(_ path: NSBezierPath) {
            erase { path.fill() }
        }

        private static func erase(_ body: () -> Void) {
            guard let context = NSGraphicsContext.current else { return }
            context.saveGraphicsState()
            context.compositingOperation = .clear
            body()
            context.restoreGraphicsState()
        }
    }
#endif
