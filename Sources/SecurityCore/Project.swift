import Foundation

/// One thing you want to keep secure: an iOS app, a website, an API, or a whole AWS backend.
/// Every module is optional, so a project can be as small as "this one URL".
public struct Project: Codable, Identifiable, Hashable, Sendable {
    public enum Kind: String, Codable, CaseIterable, Sendable {
        case iosApp = "iOS app", website = "Website", api = "API / backend", generic = "Other"
        public var symbol: String {
            switch self {
            case .iosApp: "iphone"
            case .website: "globe"
            case .api: "server.rack"
            case .generic: "shield"
            }
        }
    }

    public struct AWS: Codable, Hashable, Sendable {
        public var enabled = false
        public var profile = ""            // blank = default credentials chain
        public var regions: [String] = ["us-east-1"]
        /// Name/stack globs for THIS project's resources when the account is shared. Empty = whole account.
        public var scopePatterns: [String] = []
        public init() {}
    }

    public struct Endpoints: Codable, Hashable, Sendable {
        public var enabled = false
        public var baseURLs: [String] = []
        public var authPaths: [String] = []     // must reject anonymous requests
        public var publicPaths: [String] = []
        public var rateLimitProbe = false       // sends a 60-request burst
        public var dnsChecks = true             // SPF / DMARC / CAA / dangling CNAME
        public init() {}
    }

    public struct Mobile: Codable, Hashable, Sendable {
        public var enabled = false
        public var ipaPath = ""                 // .ipa, .xcarchive or .app
        public init() {}
    }

    public struct Source: Codable, Hashable, Sendable {
        public var enabled = false
        public var folders: [String] = []       // repos: secrets, risky code, dependency CVEs
        public var dependencyCVEs = true
        public init() {}
    }

    public struct Deep: Codable, Hashable, Sendable {
        public var prowler = false
        public var nuclei = false
        public var trivy = false
        public init() {}
    }

    public var id = UUID()
    public var name: String
    public var kind: Kind
    public var aws = AWS()
    public var endpoints = Endpoints()
    public var mobile = Mobile()
    public var source = Source()
    public var deep = Deep()

    public init(name: String, kind: Kind) {
        self.name = name
        self.kind = kind
        switch kind {
        case .iosApp:
            mobile.enabled = true; source.enabled = true; endpoints.enabled = true; aws.enabled = true
        case .website:
            endpoints.enabled = true; source.enabled = true
        case .api:
            endpoints.enabled = true; source.enabled = true; aws.enabled = true
        case .generic:
            endpoints.enabled = true
        }
    }

    public var enabledModules: [String] {
        var m: [String] = []
        if aws.enabled { m.append("AWS") }
        if endpoints.enabled { m.append("Endpoints") }
        if mobile.enabled { m.append("iOS app") }
        if source.enabled { m.append("Source") }
        if deep.prowler || deep.nuclei || deep.trivy { m.append("Deep scan") }
        return m
    }
}

// MARK: - Persistence

/// ~/Library/Application Support/DanielSecurity
///   projects.json
///   decisions/<project-id>.json
///   reports/<project-id>/<yyyyMMdd-HHmmss>.json
public final class Store: @unchecked Sendable {
    public static let shared = Store()
    public let root: URL

    public init(root: URL? = nil) {
        if let root {
            self.root = root
        } else if let env = ProcessInfo.processInfo.environment["DANIELSECURITY_HOME"] {
            self.root = URL(fileURLWithPath: env)
        } else {
            self.root = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support/DanielSecurity")
        }
        try? FileManager.default.createDirectory(at: self.root, withIntermediateDirectories: true)
    }

    private var projectsFile: URL { root.appendingPathComponent("projects.json") }
    private func decisionsFile(_ id: UUID) -> URL { root.appendingPathComponent("decisions/\(id.uuidString).json") }
    private func reportsDir(_ id: UUID) -> URL { root.appendingPathComponent("reports/\(id.uuidString)") }

    static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return e
    }()
    static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()

    // Projects
    public func loadProjects() -> [Project] {
        guard let data = try? Data(contentsOf: projectsFile),
              let p = try? Store.decoder.decode([Project].self, from: data) else { return [] }
        return p
    }

    public func saveProjects(_ projects: [Project]) {
        guard let data = try? Store.encoder.encode(projects) else { return }
        try? data.write(to: projectsFile, options: .atomic)
        chmod(projectsFile.path, 0o600)
    }

    // Decisions made in the app
    public func loadDecisions(_ id: UUID) -> [DecisionRule] {
        guard let data = try? Data(contentsOf: decisionsFile(id)),
              let r = try? Store.decoder.decode(DecisionFile.self, from: data) else { return [] }
        return r.suppressions
    }

    public func saveDecisions(_ id: UUID, _ rules: [DecisionRule]) {
        let url = decisionsFile(id)
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        if let data = try? Store.encoder.encode(DecisionFile(suppressions: rules)) {
            try? data.write(to: url, options: .atomic)
        }
    }

    // Reports
    public func saveReport(_ r: ScanReport) {
        let dir = reportsDir(r.projectID)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let data = try? Store.encoder.encode(r) {
            try? data.write(to: dir.appendingPathComponent("\(r.id).json"), options: .atomic)
        }
    }

    public func reports(for id: UUID, limit: Int = 30) -> [ScanReport] {
        let dir = reportsDir(id)
        let files = ((try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.pathExtension == "json" }
            .sorted { $0.lastPathComponent > $1.lastPathComponent }
            .prefix(limit)
        return files.compactMap { try? Store.decoder.decode(ScanReport.self, from: Data(contentsOf: $0)) }
    }

    public func deleteReports(for id: UUID) {
        try? FileManager.default.removeItem(at: reportsDir(id))
        try? FileManager.default.removeItem(at: decisionsFile(id))
    }
}
