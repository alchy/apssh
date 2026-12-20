// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()

// Resolve prebuilt C++20 shared libraries (`libapchat_v2.dylib` & `libapchat_totp.dylib`)
// and Ithaca C ABI headers (`<ithaca/ap/ap_c.h>`).
let envLibDir = ProcessInfo.processInfo.environment["APCHAT_APPLE_LIB_DIR"]?
    .trimmingCharacters(in: .whitespacesAndNewlines)

var candidateLibDirs: [String] = []
if let envLibDir, !envLibDir.isEmpty {
    candidateLibDirs.append(URL(fileURLWithPath: envLibDir).standardized.path)
}
candidateLibDirs.append(contentsOf: [
    packageDir.appendingPathComponent("../../../build-apchat/lib").standardized.path,
    packageDir.appendingPathComponent("../../build-apchat/lib").standardized.path,
    "/tmp/apple-c-apchat/lib"
])

let nativeLibDir = candidateLibDirs.first(where: {
    FileManager.default.fileExists(atPath: "\($0)/libapchat_v2.dylib")
}) ?? candidateLibDirs[0]

let ithacaIncludeDir = packageDir.appendingPathComponent("../../../deps/ithaca-lib/include").standardized.path
let apchatIncludeDir = packageDir.appendingPathComponent("../../include").standardized.path

let cHeaderSwiftSettings: [SwiftSetting] = [
    .unsafeFlags(["-Xcc", "-I\(ithacaIncludeDir)", "-Xcc", "-I\(apchatIncludeDir)"])
]

let apchatV2LinkerSettings: [LinkerSetting] = [
    .unsafeFlags([
        "-L\(nativeLibDir)",
        "-lapchat_v2",
        "-Xlinker", "-rpath", "-Xlinker", nativeLibDir
    ]),
    .linkedFramework("Security")
]

let apchatTotpLinkerSettings: [LinkerSetting] = [
    .unsafeFlags([
        "-L\(nativeLibDir)",
        "-lapchat_totp",
        "-Xlinker", "-rpath", "-Xlinker", nativeLibDir
    ]),
    .linkedFramework("LocalAuthentication"),
    .linkedFramework("Security")
]

let package = Package(
    name: "APChatAppleClient",
    platforms: [
        .macOS(.v14),
        .iOS(.v17)
    ],
    products: [
        .library(name: "APDesignSystem", targets: ["APDesignSystem"]),
        .library(name: "APCoreBridge", targets: ["APCoreBridge"]),
        .library(name: "APTotpContract", targets: ["APTotpContract"]),
        .library(name: "APTotpBridge", targets: ["APTotpBridge"]),
        .library(name: "APLayouts", targets: ["APLayouts"]),
        .executable(name: "APChatApp", targets: ["APChatApp"]),
        .executable(name: "APChatTotpHelper", targets: ["APChatTotpHelper"])
    ],
    targets: [
        // Physically isolated C-interop module for libapchat_v2 (ZERO TOTP symbols).
        .systemLibrary(
            name: "CAPChatV2",
            path: "Sources/CAPChatV2"
        ),
        // Physically isolated C-interop module for libapchat_totp (ZERO chat/network symbols).
        .systemLibrary(
            name: "CAPChatTotp",
            path: "Sources/CAPChatTotp"
        ),
        .target(
            name: "APDesignSystem",
            path: "Sources/APDesignSystem"
        ),
        // Pure Swift TOTP enclave contract + local stdio IPC client (ZERO C/native/network dependencies).
        .target(
            name: "APTotpContract",
            path: "Sources/APTotpContract"
        ),
        // ISOLATION: APCoreBridge imports ONLY CAPChatV2 + APDesignSystem, NEVER CAPChatTotp or APTotpBridge.
        .target(
            name: "APCoreBridge",
            dependencies: ["CAPChatV2", "APDesignSystem"],
            path: "Sources/APCoreBridge",
            swiftSettings: cHeaderSwiftSettings,
            linkerSettings: apchatV2LinkerSettings
        ),
        // ISOLATION: APTotpBridge depends ONLY on CAPChatTotp + APTotpContract (NEVER APCoreBridge or CAPChatV2).
        .target(
            name: "APTotpBridge",
            dependencies: ["CAPChatTotp", "APTotpContract"],
            path: "Sources/APTotpBridge",
            swiftSettings: cHeaderSwiftSettings,
            linkerSettings: apchatTotpLinkerSettings
        ),
        // ISOLATION: APLayouts depends ONLY on APDesignSystem + APCoreBridge + APTotpContract (NEVER APTotpBridge or CAPChatTotp).
        .target(
            name: "APLayouts",
            dependencies: ["APDesignSystem", "APCoreBridge", "APTotpContract"],
            path: "Sources/APLayouts"
        ),
        // ISOLATION (C-06 / Gate G4): APChatApp NEVER links APTotpBridge or CAPChatTotp; talks to APChatTotpHelper over local IPC!
        .executableTarget(
            name: "APChatApp",
            dependencies: ["APDesignSystem", "APCoreBridge", "APTotpContract", "APLayouts"],
            path: "Sources/APChatApp",
            exclude: ["Info.plist"]
        ),
        // ISOLATION (C-06 / Gate G4): Standalone air-gapped helper executable linking ONLY APTotpBridge + APTotpContract (ZERO network / ZERO libapchat_v2).
        .executableTarget(
            name: "APChatTotpHelper",
            dependencies: ["APTotpContract", "APTotpBridge"],
            path: "Sources/APChatTotpHelper"
        ),
        .testTarget(
            name: "APChatClientTests",
            dependencies: ["CAPChatV2", "APCoreBridge", "APTotpContract", "APTotpBridge", "APDesignSystem", "APLayouts"],
            path: "Tests/APChatClientTests",
            swiftSettings: cHeaderSwiftSettings
        )
    ]
)
