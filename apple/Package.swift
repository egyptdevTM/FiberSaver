// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "FiberSaverApple",
    defaultLocalization: "en",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "FiberSaverCore",
            targets: ["FiberSaverCore"]
        ),
        .executable(
            name: "fibersaver",
            targets: ["fibersaver-cli"]
        ),
    ],
    targets: [
        .target(
            name: "FiberSaverCore",
            linkerSettings: [
                .linkedLibrary("sqlite3"),
            ]
        ),
        .executableTarget(
            name: "fibersaver-cli",
            dependencies: ["FiberSaverCore"]
        ),
        .testTarget(
            name: "FiberSaverCoreTests",
            dependencies: ["FiberSaverCore"]
        ),
    ]
)
