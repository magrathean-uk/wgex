// SPDX-License-Identifier: MIT

// swift-tools-version: 6.4
import PackageDescription

private let swiftSettings: [SwiftSetting] = [
    .swiftLanguageMode(.v6),
    .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
    .enableUpcomingFeature("InferIsolatedConformances"),
    .enableUpcomingFeature("MemberImportVisibility"),
    .enableUpcomingFeature("ExistentialAny"),
    .treatAllWarnings(as: .error),
]

private let package = Package(
    name: "WGEXProfileStore",
    platforms: [.macOS(.v26), .iOS(.v27), .tvOS(.v27)],
    products: [
        .library(name: "WGEXProfileStore", targets: ["WGEXProfileStore"]),
    ],
    dependencies: [
        .package(path: "../WGEXCore"),
    ],
    targets: [
        .target(
            name: "WGEXProfileStore",
            dependencies: [.product(name: "WGEXCore", package: "WGEXCore")],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "WGEXProfileStoreTests",
            dependencies: ["WGEXProfileStore", .product(name: "WGEXCore", package: "WGEXCore")],
            swiftSettings: swiftSettings,
        ),
    ],
)
