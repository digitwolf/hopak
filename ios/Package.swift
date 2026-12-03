// swift-tools-version: 6.0

import PackageDescription

// hopak for iOS (DESIGN.md section 11.2), built on Linux with xtool. Always build through
// scripts/deploy.sh: it uses the patched xtool (Network Extension entitlement) and the `swift` shim
// that forces SwiftPM's native build system, which the iOS SDK on Linux requires.
//
// Two library products, one per bundle (xtool.yml names them): the app `Hopak` and the
// packet-tunnel extension `HopakTunnel`. `CHopakSpoke` is the spoke engine, a Rust static library
// (ios/spoke-engine, packed by ios/spoke-engine/build-ios.sh; gitignored). Only the extension links it:
// it adds about 8 MB, and the app only parses a profile's public fields. The spike S4 probe
// (ios/rust-probe) is no longer linked: both libraries carry ring with the same symbols.
let package = Package(
    name: "Hopak",
    platforms: [
        .iOS(.v17),
    ],
    products: [
        .library(name: "Hopak", targets: ["Hopak"]),
        .library(name: "HopakTunnel", targets: ["HopakTunnel"]),
    ],
    targets: [
        // Identifiers and the App Group container, derived at run time (xtool rewrites them).
        .target(
            name: "HopakShared",
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // SwiftUI app (App life cycle). Never @State, #Preview or @Entry: their macros need a macOS-only plugin.
        .target(
            name: "Hopak",
            dependencies: ["HopakShared"],
            swiftSettings: [.swiftLanguageMode(.v6)],
            linkerSettings: [.linkedFramework("NetworkExtension")]
        ),
        // NEPacketTunnelProvider in spoke mode; NSExtensionPrincipalClass is HopakTunnel.PacketTunnelProvider.
        .target(
            name: "HopakTunnel",
            dependencies: ["HopakShared", "CHopakSpoke"],
            swiftSettings: [.swiftLanguageMode(.v6)],
            linkerSettings: [.linkedFramework("NetworkExtension")]
        ),
        .binaryTarget(
            name: "CHopakSpoke",
            path: "CHopakSpoke.xcframework"
        ),
    ]
)
