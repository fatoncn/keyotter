import AppKit

/// Draws the menu bar icon, an otter in profile, as a template image that macOS tints for light and dark menu bars.
/// The coordinates are those of the final artwork on its 18 × 18 canvas, with y pointing down.
enum OtterIconRenderer {
    enum State: CaseIterable {
        /// Mouth closed: nothing is let through without asking.
        case locked
        /// A key held level in the mouth: at least one grant is active.
        case active
    }

    static let points = 18

    static func image(for state: State, accessibilityDescription: String? = nil) -> NSImage {
        let size = NSSize(width: points, height: points)
        let image = NSImage(size: size)
        for scale in [1, 2] {
            guard let bitmap = bitmap(of: state, scale: scale) else { continue }
            bitmap.size = size
            image.addRepresentation(bitmap)
        }
        image.isTemplate = true
        image.accessibilityDescription = accessibilityDescription
        return image
    }

    private static func bitmap(of state: State, scale: Int) -> NSBitmapImageRep? {
        guard let bitmap = NSBitmapImageRep(
            bitmapDataPlanes: nil, pixelsWide: points * scale, pixelsHigh: points * scale, bitsPerSample: 8, samplesPerPixel: 4,
            hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0
        ), let context = NSGraphicsContext(bitmapImageRep: bitmap)?.cgContext else { return nil }
        // Bitmaps count y upwards: (x, y) becomes (scale * x, scale * (18 - y)).
        context.translateBy(x: 0, y: CGFloat(points * scale))
        context.scaleBy(x: CGFloat(scale), y: -CGFloat(scale))
        context.setShouldAntialias(true)
        context.setFillColor(CGColor(gray: 0, alpha: 1))

        let (solids, holes) = shapes(of: state)
        context.beginTransparencyLayer(auxiliaryInfo: nil)
        context.setBlendMode(.normal)
        for solid in solids {
            context.addPath(solid)
            context.fillPath()
        }
        // Only once everything solid is there, or the head behind the ring of the key would show through it.
        context.setBlendMode(.destinationOut)
        for hole in holes {
            context.fillEllipse(in: hole)
            // At 18 pixels a hole covers no pixel completely. The one in its middle is cleared, to keep it open.
            let pixel = 1 / CGFloat(scale)
            context.fill(CGRect(
                x: (hole.midX / pixel).rounded(.down) * pixel, y: (hole.midY / pixel).rounded(.down) * pixel, width: pixel, height: pixel
            ))
        }
        context.endTransparencyLayer()
        return bitmap
    }

    private static func shapes(of state: State) -> (solids: [CGPath], holes: [CGRect]) {
        let body = CGMutablePath()
        let point = { (x: CGFloat, y: CGFloat) in CGPoint(x: x, y: y) }
        switch state {
        case .locked:
            body.move(to: point(2.3, 15.6))
            body.addCurve(to: point(7.2, 4.3), control1: point(2.0, 11.0), control2: point(2.6, 5.4))
            body.addCurve(to: point(13.6, 6.8), control1: point(9.9, 3.6), control2: point(12.6, 4.7))
            body.addCurve(to: point(15.5, 9.1), control1: point(14.5, 7.2), control2: point(15.5, 7.9))
            body.addCurve(to: point(12.7, 11.4), control1: point(15.5, 10.6), control2: point(14.2, 11.3))
            body.addLine(to: point(11.2, 11.6))
            body.addCurve(to: point(11.4, 15.6), control1: point(10.7, 12.6), control2: point(10.9, 14.2))
            body.closeSubpath()
            let (ear, nose) = (circle(5.2, 5.6, radius: 1.55), circle(14.5, 8.45, radius: 0.85))
            return ([path(ear), body, path(nose)], [circle(9.98, 7.6, radius: 0.88)])
        case .active:
            body.move(to: point(1.6, 15.4))
            body.addCurve(to: point(6.2, 4.3), control1: point(1.4, 11.0), control2: point(2.0, 5.3))
            body.addCurve(to: point(11.9, 6.6), control1: point(8.6, 3.7), control2: point(11.0, 4.7))
            body.addCurve(to: point(13.3, 8.8), control1: point(12.7, 7.0), control2: point(13.3, 7.6))
            body.addCurve(to: point(10.9, 10.8), control1: point(13.3, 10.1), control2: point(12.2, 10.7))
            body.addLine(to: point(9.8, 11.0))
            body.addCurve(to: point(10.1, 15.4), control1: point(9.4, 12.1), control2: point(9.6, 13.9))
            body.closeSubpath()
            let key = CGMutablePath()
            key.addLines(between: [
                point(12.8, 10.0), point(17.5, 10.0), point(17.5, 11.5), point(16.5, 11.5), point(16.5, 13.2), point(15.3, 13.2),
                point(15.3, 11.5), point(14.5, 11.5), point(14.5, 12.8), point(13.4, 12.8), point(13.4, 11.5), point(12.8, 11.5)
            ])
            key.closeSubpath()
            let (ear, ring) = (circle(4.2, 5.5, radius: 1.4), circle(11.4, 10.75, radius: 1.75))
            return ([path(ear), body, path(ring), key], [circle(8.6, 7.45, radius: 0.8), circle(11.4, 10.75, radius: 0.7)])
        }
    }

    private static func circle(_ x: CGFloat, _ y: CGFloat, radius: CGFloat) -> CGRect {
        CGRect(x: x - radius, y: y - radius, width: 2 * radius, height: 2 * radius)
    }

    private static func path(_ circle: CGRect) -> CGPath { CGPath(ellipseIn: circle, transform: nil) }
}
