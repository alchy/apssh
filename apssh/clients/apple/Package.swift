// swift-tools-version: 6.0
import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()

// Vyhledani predprelozene sdilene knihovny libapssh.dylib a C ABI hlavicek ithaca-lib + apssh.
let candidateLibDirs = [
    packageDir.appendingPathComponent("../../../build-apssh/lib").standardized.path,
    packageDir.appendingPathComponent("../../build-apssh/lib").standardized.path
]
let nativeLibDir = candidateLibDirs.first(where: { FileManager.default.fileExists(atPath: $0) })
    ?? candidateLibDirs[0]
let ithacaIncludeDir = packageDir.appendingPathComponent("../../../deps/ithaca-lib/include").standardized.path
let apsshIncludeDir = packageDir.appendingPathComponent("../../include").standardized.path

let cHeaderSwiftSettings: [SwiftSetting] = [
    .unsafeFlags(["-Xcc", "-I\(ithacaIncludeDir)", "-Xcc", "-I\(apsshIncludeDir)"])
]

let apsshLinkerSettings: [LinkerSetting] = [
    .unsafeFlags([
        "-L\(nativeLibDir)",
        "-lapssh",
        "-Xlinker", "-rpath", "-Xlinker", nativeLibDir
    ]),
    .linkedFramework("Security")
]

// Podpora pro spusteni swift test nad macOS CommandLineTools bez plneho Xcode.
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
        .macOS(.v14),
        .iOS(.v17)
    ],
    products: [
        .library(name: "APSSHDesignSystem", targets: ["APSSHDesignSystem"]),
        .library(name: "APSSHCoreBridge", targets: ["APSSHCoreBridge"]),
        .library(name: "APSSHLayouts", targets: ["APSSHLayouts"]),
        .executable(name: "APSSHApp", targets: ["APSSHApp"])
    ],
    targets: [
        .systemLibrary(
            name: "CAPSSH",
            path: "Sources/CAPSSH"
        ),
        .target(
            name: "APSSHDesignSystem",
            path: "Sources/APSSHDesignSystem"
        ),
        .target(
            name: "APSSHCoreBridge",
            dependencies: ["CAPSSH", "APSSHDesignSystem"],
            path: "Sources/APSSHCoreBridge",
            swiftSettings: cHeaderSwiftSettings,
            linkerSettings: apsshLinkerSettings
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
            dependencies: ["CAPSSH", "APSSHCoreBridge", "APSSHDesignSystem", "APSSHLayouts"],
            path: "Tests/APSSHClientTests",
            swiftSettings: cHeaderSwiftSettings + testSwiftSettings,
            linkerSettings: testLinkerSettings
        )
    ]
)
