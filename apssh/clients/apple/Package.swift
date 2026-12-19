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
    name: "APSSHAppleClient",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "APSSHDesignSystem", targets: ["APSSHDesignSystem"]),
        .library(name: "APSSHCoreBridge", targets: ["APSSHCoreBridge"]),
        .library(name: "APSSHLayouts", targets: ["APSSHLayouts"]),
        .executable(name: "APSSHApp", targets: ["APSSHApp"])
    ],
    targets: [
        .target(
            name: "APSSHDesignSystem",
            path: "Sources/APSSHDesignSystem"
        ),
        .target(
            name: "APSSHCoreBridge",
            dependencies: ["APSSHDesignSystem"],
            path: "Sources/APSSHCoreBridge"
        ),
        .target(
            name: "APSSHLayouts",
            dependencies: ["APSSHDesignSystem", "APSSHCoreBridge"],
            path: "Sources/APSSHLayouts",
            linkerSettings: [.linkedFramework("Security")]
        ),
        .executableTarget(
            name: "APSSHApp",
            dependencies: ["APSSHDesignSystem", "APSSHCoreBridge", "APSSHLayouts"],
            path: "Sources/APSSHApp"
        ),
        .testTarget(
            name: "APSSHClientTests",
            dependencies: ["APSSHCoreBridge", "APSSHDesignSystem", "APSSHLayouts"],
            path: "Tests/APSSHClientTests",
            swiftSettings: testSwiftSettings,
            linkerSettings: testLinkerSettings
        )
    ]
)
