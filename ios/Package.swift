// swift-tools-version: 6.0

import PackageDescription

// wgmesh for iOS (DESIGN.md section 11.2), built on Linux with xtool. Always build through
// scripts/deploy.sh: it uses the patched xtool (Network Extension entitlement) and the `swift` shim
// that forces SwiftPM's native build system, which the iOS SDK on Linux requires.
//
// Two library products, one per bundle (xtool.yml names them): the app `WGMesh` and the
// packet-tunnel extension `WGMeshTunnel`. `CWgmeshProbe` is the spike S4 Rust static library
// (ios/rust-probe, packed by ios/rust-probe/build-ios.sh; gitignored); the engine's `CWgmesh` replaces it in M4.
let package = Package(
    name: "WGMesh",
    platforms: [
        .iOS(.v17),
    ],
    products: [
        .library(name: "WGMesh", targets: ["WGMesh"]),
        .library(name: "WGMeshTunnel", targets: ["WGMeshTunnel"]),
    ],
    targets: [
        // Identifiers and the App Group container, derived at run time (xtool rewrites them).
        .target(
            name: "WGMeshShared",
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // SwiftUI app (App life cycle). Never @State, #Preview or @Entry: their macros need a macOS-only plugin.
        .target(
            name: "WGMesh",
            dependencies: ["WGMeshShared"],
            swiftSettings: [.swiftLanguageMode(.v6)],
            linkerSettings: [.linkedFramework("NetworkExtension")]
        ),
        // NEPacketTunnelProvider; NSExtensionPrincipalClass is WGMeshTunnel.PacketTunnelProvider.
        .target(
            name: "WGMeshTunnel",
            dependencies: ["WGMeshShared", "CWgmeshProbe"],
            swiftSettings: [.swiftLanguageMode(.v6)],
            linkerSettings: [.linkedFramework("NetworkExtension")]
        ),
        .binaryTarget(
            name: "CWgmeshProbe",
            path: "CWgmeshProbe.xcframework"
        ),
    ]
)
