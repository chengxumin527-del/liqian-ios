// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "LiQianCore",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(name: "LiQianCore", targets: ["LiQianCore"]),
    ],
    targets: [
        .target(
            name: "CZLib",
            path: "Sources/CZLib",
            publicHeadersPath: "include",
            linkerSettings: [
                .linkedLibrary("z"),
            ]
        ),
        .target(
            name: "LiQianCore",
            dependencies: ["CZLib"],
            path: "Sources/LiQianCore"
        ),
        .testTarget(
            name: "LiQianCoreTests",
            dependencies: ["LiQianCore"],
            path: "Tests/LiQianCoreTests",
            exclude: ["Fixtures"]
        ),
    ]
)
