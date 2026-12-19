// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()

// Resolve prebuilt C++20 shared libraries (`libapchat_v2.dylib` & `libapchat_totp.dylib`)
// and Ithaca C ABI headers (`<ithaca/ap/ap_c.h>`).
let candidateLibDirs = [
    packageDir.appendingPathComponent("../../../build-apchat/lib").standardized.path,
    packageDir.appendingPathComponent("../../build-apchat/lib").standardized.path
]
let nativeLibDir = candidateLibDirs.first(where: { FileManager.default.fileExists(atPath: $0) })
    ?? candidateLibDirs[0]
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

// Support running `swift test` on macOS CommandLineTools without full Xcode installed.
let cltFrameworks = "/Library/Developer/CommandLineTools/Library/Developer/Frameworks"
let cltUsrLib = "/Library/Developer/CommandLineTools/Library/Developer/usr/lib"
let hasCltTesting = FileManager.default.fileExists(atPath: "\(cltFrameworks)/Testing.framework")

let testSwiftSettings: [SwiftSetting] = hasCltTesting
    ? [.unsafeFlags(["-F", cltFrameworks], .when(platforms: [.macOS]))]
    : []

let testLinkerSettings: [LinkerSetting] = hasCltTesting
    ? [.unsafeFlags([
        "-F", cltFrameworks,
        "-Xlinker", "-rpath", "-Xlinker", cltFrameworks,
        "-Xlinker", "-rpath", "-Xlinker", cltUsrLib
    ], .when(platforms: [.macOS]))]
    : []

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
        .executable(name: "APChatApp", targets: ["APChatApp"])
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
        // Pure Swift TOTP enclave contract (ZERO C/native/network dependencies).
        .target(
            name: "APTotpContract",
            path: "Sources/APTotpContract"
        ),
        // ISOLATION: APCoreBridge imports ONLY CAPChatV2, NEVER CAPChatTotp.
        .target(
            name: "APCoreBridge",
            dependencies: ["CAPChatV2"],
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
        .target(
            name: "APLayouts",
            dependencies: ["APDesignSystem", "APCoreBridge", "APTotpContract"],
            path: "Sources/APLayouts"
        ),
        .executableTarget(
            name: "APChatApp",
            dependencies: ["APDesignSystem", "APCoreBridge", "APTotpContract", "APTotpBridge", "APLayouts"],
            path: "Sources/APChatApp",
            exclude: ["Info.plist"]
        ),
        .testTarget(
            name: "APChatClientTests",
            dependencies: ["APCoreBridge", "APTotpContract", "APTotpBridge", "APDesignSystem", "APLayouts"],
            path: "Tests/APChatClientTests",
            swiftSettings: cHeaderSwiftSettings + testSwiftSettings,
            linkerSettings: testLinkerSettings
        )
    ]
)
