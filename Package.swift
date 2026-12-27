// swift-tools-version: 5.10
import PackageDescription

// The app target is called NanoKeyApp because `NanoKey` and `nanokey` would be the same file
// on macOS's default case-insensitive volumes. scripts/build-app.sh restores the final names.
let package = Package(
    name: "NanoKey",
    platforms: [.macOS(.v14)],
    targets: [
        .systemLibrary(name: "CBSM"),
        .target(name: "NanoKeyCore", dependencies: ["CBSM"]),
        .executableTarget(name: "NanoKeyApp", dependencies: ["NanoKeyCore"]),
        .executableTarget(name: "nanokey", dependencies: ["NanoKeyCore"]),
        .testTarget(name: "NanoKeyTests", dependencies: ["NanoKeyCore", "NanoKeyApp", "nanokey"])
    ]
)
