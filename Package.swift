// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "DanielSecurity",
    platforms: [.macOS(.v14)],
    targets: [
        // Scanning engine: Foundation only, no UI. Shared by the app and the headless CLI.
        .target(name: "SecurityCore", path: "Sources/SecurityCore"),
        .executableTarget(
            name: "DanielSecurity",
            dependencies: ["SecurityCore"],
            path: "Sources/DanielSecurity"
        ),
    ],
    swiftLanguageVersions: [.v5]
)
