// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "macmailgate",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "MacMailGateCore",
            targets: ["MacMailGateCore"]
        ),
        .executable(
            name: "MacMailGateApp",
            targets: ["MacMailGateApp"]
        )
    ],
    targets: [
        .target(
            name: "MacMailGateCore",
            path: "Sources/MacMailGateCore"
        ),
        .executableTarget(
            name: "MacMailGateApp",
            dependencies: ["MacMailGateCore"],
            path: "Sources/MacMailGateApp"
        ),
        .testTarget(
            name: "MacMailGateCoreTests",
            dependencies: ["MacMailGateCore"],
            path: "Tests/MacMailGateCoreTests"
        )
    ]
)
