// swift-tools-version: 5.10
import PackageDescription

// The app target is called KeyOtterApp because `KeyOtter` and `keyotter` would be the same file
// on macOS's default case-insensitive volumes. scripts/build-app.sh restores the final names.
let package = Package(
    name: "KeyOtter",
    platforms: [.macOS(.v14)],
    targets: [
        .systemLibrary(name: "CBSM"),
        .target(name: "KeyOtterCore", dependencies: ["CBSM"]),
        .executableTarget(name: "KeyOtterApp", dependencies: ["KeyOtterCore"]),
        .executableTarget(name: "keyotter", dependencies: ["KeyOtterCore"]),
        .testTarget(name: "KeyOtterTests", dependencies: ["KeyOtterCore", "KeyOtterApp", "keyotter"])
    ]
)
