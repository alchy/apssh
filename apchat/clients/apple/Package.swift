// swift-tools-version: 6.0
import Foundation
import PackageDescription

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
        .library(name: "APLayouts", targets: ["APLayouts"]),
        .executable(name: "APChatApp", targets: ["APChatApp"])
    ],
    targets: [
        .target(
            name: "APDesignSystem",
            path: "Sources/APDesignSystem"
        ),
        .target(
            name: "APCoreBridge",
            path: "Sources/APCoreBridge"
        ),
        .target(
            name: "APLayouts",
            dependencies: ["APDesignSystem", "APCoreBridge"],
            path: "Sources/APLayouts"
        ),
        .executableTarget(
            name: "APChatApp",
            dependencies: ["APDesignSystem", "APCoreBridge", "APLayouts"],
            path: "Sources/APChatApp"
        ),
        .testTarget(
            name: "APChatClientTests",
            dependencies: ["APCoreBridge", "APDesignSystem"],
            path: "Tests/APChatClientTests",
            swiftSettings: testSwiftSettings,
            linkerSettings: testLinkerSettings
        )
    ]
)
