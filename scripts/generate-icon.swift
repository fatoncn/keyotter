#!/usr/bin/env swift
// Draws the app icon: an otter in profile, holding a key, on a rounded square of sea mist and glacier teal.
// System frameworks only. The shapes and colours are final artwork: do not adjust them here.
import AppKit
import SwiftUI

private func squirclePath(in rect: CGRect, radius: CGFloat) -> CGPath {
    RoundedRectangle(cornerRadius: radius, style: .continuous).path(in: rect).cgPath
}

private func drawKeyOtterMark(in ctx: CGContext, ink: CGColor) {
    let opaqueErase = CGColor(srgbRed: 0, green: 0, blue: 0, alpha: 1.0)
    ctx.saveGState()
    ctx.translateBy(x: 512, y: 514)
    ctx.scaleBy(x: 35.5, y: 35.5)
    ctx.translateBy(x: -9.35, y: -9.75)

    ctx.beginTransparencyLayer(auxiliaryInfo: nil)

    // 1. Back round ear
    ctx.setBlendMode(.normal)
    ctx.setFillColor(ink)
    ctx.fillEllipse(in: CGRect(x: 4.2 - 1.4, y: 5.5 - 1.4, width: 2.8, height: 2.8))

    // 2. Upright side-profile neck + head + snout silhouette (Scheme A: 1:1 original Style 3 floating bust)
    let r: CGFloat = 0.42
    let body = CGMutablePath()
    body.move(to: CGPoint(x: 1.6 + r, y: 15.4))
    body.addQuadCurve(to: CGPoint(x: 1.6, y: 15.4 - r), control: CGPoint(x: 1.6, y: 15.4))
    body.addCurve(to: CGPoint(x: 6.2, y: 4.3),
                  control1: CGPoint(x: 1.4, y: 11.0),
                  control2: CGPoint(x: 2.0, y: 5.3))
    body.addCurve(to: CGPoint(x: 11.9, y: 6.6),
                  control1: CGPoint(x: 8.6, y: 3.7),
                  control2: CGPoint(x: 11.0, y: 4.7))
    body.addCurve(to: CGPoint(x: 13.3, y: 8.8),
                  control1: CGPoint(x: 12.7, y: 7.0),
                  control2: CGPoint(x: 13.3, y: 7.6))
    body.addCurve(to: CGPoint(x: 10.9, y: 10.8),
                  control1: CGPoint(x: 13.3, y: 10.1),
                  control2: CGPoint(x: 12.2, y: 10.7))
    body.addLine(to: CGPoint(x: 9.8, y: 11.0))
    body.addCurve(to: CGPoint(x: 10.05, y: 15.4 - r),
                  control1: CGPoint(x: 9.4, y: 12.1),
                  control2: CGPoint(x: 9.6, y: 13.9))
    body.addQuadCurve(to: CGPoint(x: 10.1 - r, y: 15.4), control: CGPoint(x: 10.1, y: 15.4))
    body.closeSubpath()
    ctx.addPath(body)
    ctx.fillPath()

    // 3. Round punched-out eye
    ctx.saveGState()
    ctx.setBlendMode(.destinationOut)
    ctx.setFillColor(opaqueErase)
    ctx.fillEllipse(in: CGRect(x: 8.6 - 0.80, y: 7.45 - 0.80, width: 1.60, height: 1.60))
    ctx.restoreGState()

    // 4. Key shaft & double downward teeth
    ctx.setBlendMode(.normal)
    ctx.setFillColor(ink)
    let shaft = CGMutablePath()
    shaft.addRoundedRect(in: CGRect(x: 12.8, y: 10.0, width: 4.7, height: 1.5), cornerWidth: 0.18, cornerHeight: 0.18)
    shaft.addRoundedRect(in: CGRect(x: 13.4, y: 11.1, width: 1.1, height: 1.7), cornerWidth: 0.16, cornerHeight: 0.16)
    shaft.addRoundedRect(in: CGRect(x: 15.3, y: 11.1, width: 1.2, height: 2.1), cornerWidth: 0.16, cornerHeight: 0.16)
    ctx.addPath(shaft)
    ctx.fillPath()

    // 5. Key bow outer circle + punched-out inner hole
    let keyBow = CGMutablePath()
    keyBow.addEllipse(in: CGRect(x: 11.4 - 1.75, y: 10.75 - 1.75, width: 3.50, height: 3.50))
    keyBow.addEllipse(in: CGRect(x: 11.4 - 0.70, y: 10.75 - 0.70, width: 1.40, height: 1.40))
    ctx.addPath(keyBow)
    ctx.fillPath(using: .evenOdd)
    ctx.saveGState()
    ctx.setBlendMode(.destinationOut)
    ctx.setFillColor(opaqueErase)
    ctx.fillEllipse(in: CGRect(x: 11.4 - 0.70, y: 10.75 - 0.70, width: 1.40, height: 1.40))
    ctx.restoreGState()

    ctx.endTransparencyLayer()
    ctx.restoreGState()
}

private func render(pixels: Int) throws -> Data {
    guard let bitmap = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels, bitsPerSample: 8, samplesPerPixel: 4,
        hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0
    ), let ctx = NSGraphicsContext(bitmapImageRep: bitmap)?.cgContext else {
        throw CocoaError(.fileWriteUnknown)
    }
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high

    // Everything below is laid out on a 1024-point canvas, y down; shadows ignore the transform.
    let scale = CGFloat(pixels) / 1024.0
    ctx.scaleBy(x: scale, y: scale)
    ctx.translateBy(x: 0, y: 1024)
    ctx.scaleBy(x: 1, y: -1)

    let cardRect = CGRect(x: 100, y: 100, width: 824, height: 824)
    let cornerRadius: CGFloat = 185.4
    let cardPath = squirclePath(in: cardRect, radius: cornerRadius)

    // Soft ambient drop shadow
    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -14 * scale),
        blur: 30 * scale,
        color: NSColor(srgbRed: 0.04, green: 0.14, blue: 0.18, alpha: 0.22).cgColor
    )
    ctx.addPath(cardPath)
    ctx.setFillColor(NSColor(srgbRed: 0.95, green: 0.995, blue: 0.995, alpha: 1.0).cgColor)
    ctx.fillPath()
    ctx.restoreGState()

    let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!
    ctx.saveGState()
    ctx.addPath(cardPath)
    ctx.clip()

    // Three-stop vertical gradient, sunlit sea mist to glacier teal
    let baseColors = [
        NSColor(srgbRed: 0.95, green: 0.995, blue: 0.995, alpha: 1.0).cgColor,
        NSColor(srgbRed: 0.81, green: 0.945, blue: 0.955, alpha: 1.0).cgColor,
        NSColor(srgbRed: 0.48, green: 0.80, blue: 0.86, alpha: 1.0).cgColor
    ] as CFArray
    if let gradient = CGGradient(colorsSpace: colorSpace, colors: baseColors, locations: [0.0, 0.56, 1.0]) {
        ctx.drawLinearGradient(gradient, start: CGPoint(x: 512, y: 100), end: CGPoint(x: 512, y: 924), options: [])
    }

    // Center radial white glow
    let glowColors = [
        NSColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 0.85).cgColor,
        NSColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 0.0).cgColor
    ] as CFArray
    if let radial = CGGradient(colorsSpace: colorSpace, colors: glowColors, locations: [0.0, 1.0]) {
        ctx.drawRadialGradient(
            radial,
            startCenter: CGPoint(x: 500, y: 495),
            startRadius: 0,
            endCenter: CGPoint(x: 500, y: 495),
            endRadius: 365,
            options: [.drawsBeforeStartLocation]
        )
    }

    // KeyOtter side-profile otter mark (#181C20)
    drawKeyOtterMark(in: ctx, ink: CGColor(srgbRed: 0.094, green: 0.110, blue: 0.125, alpha: 1.0))

    // Inner white specular rim + outer tinted rim
    ctx.addPath(squirclePath(in: cardRect.insetBy(dx: 3, dy: 3), radius: cornerRadius - 2.5))
    ctx.setStrokeColor(NSColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 0.72).cgColor)
    ctx.setLineWidth(4.0)
    ctx.strokePath()

    ctx.addPath(squirclePath(in: cardRect.insetBy(dx: 1.5, dy: 1.5), radius: cornerRadius - 1.2))
    ctx.setStrokeColor(NSColor(srgbRed: 0.10, green: 0.42, blue: 0.50, alpha: 0.28).cgColor)
    ctx.setLineWidth(3.0)
    ctx.strokePath()

    ctx.restoreGState()

    guard let png = bitmap.representation(using: .png, properties: [:]) else { throw CocoaError(.fileWriteUnknown) }
    return png
}

private func writeICNS(to path: String) throws {
    let iconset = FileManager.default.temporaryDirectory.appendingPathComponent("keyotter-\(UUID().uuidString).iconset")
    try FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: iconset) }
    for points in [16, 32, 128, 256, 512] {
        try render(pixels: points).write(to: iconset.appendingPathComponent("icon_\(points)x\(points).png"))
        try render(pixels: points * 2).write(to: iconset.appendingPathComponent("icon_\(points)x\(points)@2x.png"))
    }
    let iconutil = try Process.run(
        URL(fileURLWithPath: "/usr/bin/iconutil"), arguments: ["-c", "icns", iconset.path, "-o", path]
    )
    iconutil.waitUntilExit()
    guard iconutil.terminationStatus == 0 else { throw CocoaError(.fileWriteUnknown) }
}

let arguments = Array(CommandLine.arguments.dropFirst())
do {
    switch (arguments.first, arguments.count) {
    case ("--icns", 2): try writeICNS(to: arguments[1])
    case ("--png", 2): try render(pixels: 256).write(to: URL(fileURLWithPath: arguments[1]))
    default:
        fputs("Usage: swift scripts/generate-icon.swift (--icns <out.icns> | --png <out.png>)\n", stderr)
        exit(1)
    }
} catch {
    fputs("generate-icon: \(error.localizedDescription)\n", stderr)
    exit(1)
}
