#!/usr/bin/env swift
// Draws the app icon: a white key on a slate-to-indigo rounded square. System frameworks only.
// The key is drawn by hand because Apple does not allow SF Symbols in app icons.
import AppKit
import SwiftUI

/// A key pointing down, centred on the origin (y axis up), with its hole left open.
private func keyPath() -> CGPath {
    let bow = CGPath(ellipseIn: CGRect(x: -128, y: 26, width: 256, height: 256), transform: nil)
    let hole = CGPath(ellipseIn: CGRect(x: -54, y: 118, width: 108, height: 108), transform: nil)
    func bar(_ rect: CGRect, radius: CGFloat) -> CGPath {
        CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
    }
    return bow
        .union(bar(CGRect(x: -38, y: -282, width: 76, height: 350), radius: 30))
        .union(bar(CGRect(x: -20, y: -250, width: 138, height: 66), radius: 20))
        .union(bar(CGRect(x: -20, y: -142, width: 112, height: 66), radius: 20))
        .subtracting(hole)
}

private func render(pixels: Int) throws -> Data {
    guard let bitmap = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels, bitsPerSample: 8, samplesPerPixel: 4,
        hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0
    ), let context = NSGraphicsContext(bitmapImageRep: bitmap)?.cgContext else {
        throw CocoaError(.fileWriteUnknown)
    }
    // Everything below is laid out on a 1024-point canvas; shadows ignore the transform.
    let scale = CGFloat(pixels) / 1024
    context.scaleBy(x: scale, y: scale)
    let color = { (red: CGFloat, green: CGFloat, blue: CGFloat, alpha: CGFloat) in
        CGColor(srgbRed: red, green: green, blue: blue, alpha: alpha)
    }

    let card = RoundedRectangle(cornerRadius: 185, style: .continuous)
        .path(in: CGRect(x: 100, y: 100, width: 824, height: 824)).cgPath
    context.saveGState()
    context.setShadow(offset: CGSize(width: 0, height: -12 * scale), blur: 28 * scale, color: color(0.05, 0.07, 0.15, 0.32))
    context.addPath(card)
    context.setFillColor(color(0.16, 0.20, 0.40, 1))
    context.fillPath()
    context.restoreGState()

    context.saveGState()
    context.addPath(card)
    context.clip()
    let gradient = CGGradient(
        colorsSpace: CGColorSpace(name: CGColorSpace.sRGB),
        colors: [color(0.36, 0.42, 0.88, 1), color(0.20, 0.25, 0.53, 1), color(0.10, 0.13, 0.25, 1)] as CFArray,
        locations: [0, 0.55, 1]
    )!
    context.drawLinearGradient(gradient, start: CGPoint(x: 260, y: 924), end: CGPoint(x: 764, y: 100), options: [
        .drawsBeforeStartLocation, .drawsAfterEndLocation
    ])
    context.addPath(card)
    context.setStrokeColor(color(1, 1, 1, 0.16))
    context.setLineWidth(8)
    context.strokePath()
    context.restoreGState()

    let key = keyPath()
    var tilt = CGAffineTransform(rotationAngle: .pi / 4)
    let bounds = key.copy(using: &tilt)!.boundingBoxOfPath
    context.translateBy(x: 512 - bounds.midX, y: 512 - bounds.midY)
    context.concatenate(tilt)
    context.addPath(key)
    context.setFillColor(color(1, 1, 1, 1))
    context.fillPath()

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
