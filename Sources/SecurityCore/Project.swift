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

    /// Outside-in: what an attacker can discover and do starting from your domains and public app build.
    public struct Recon: Codable, Hashable, Sendable {
        public enum Environment: String, Codable, CaseIterable, Sendable {
            case production = "Production (detection only, never writes)"
            case staging = "Staging copy (write-capable tests allowed)"
        }
        public enum Level: String, Codable, CaseIterable, Sendable {
            case passive = "Passive only"
            case safe = "Safe verification"
            case testAccounts = "Safe verification + test accounts"
        }
        public var enabled = true
        public var domains: [String] = []            // root domains you own, e.g. example.com
        public var certificateLogs = true            // subdomains from certificate transparency
        public var javascript = true                 // mine front-end bundles for endpoints, IDs, keys
        public var codeSearch = true                 // public GitHub code mentioning your domains/IDs
        public var appBuild = true                   // extract endpoints/IDs/keys from the iOS build
        public var level: Level = .safe
        public var authorized = false                // "I own or may test these" - required for active tests
        public var maxHosts = 30
        public var testUserA = ""                    // usernames; passwords/tokens live in the keychain
        public var testUserB = ""
        public var objectPaths: [String] = []        // e.g. /users/{id}, /posts/{postId} for cross-user tests
        public var injection = true                  // send detection-only injection probes (XSS, SQL, NoSQL, SSTI, traversal, redirect, SSRF)
        public var aiTests = false                   // send a few short messages to AI/chat endpoints (costs tokens, may be stored)
        public var crawl = true                      // browse the site in a headless browser to see real requests and test DOM XSS
        public var racePaths: [String] = []          // staging: "POST /api/redeem {json}" - must succeed once; tried in parallel
        public var environment: Environment = .production
        public init() {}

        public var active: Bool { authorized && level != .passive }

        enum CodingKeys: String, CodingKey {
            case enabled, domains, certificateLogs, javascript, codeSearch, appBuild, level, authorized, maxHosts, testUserA, testUserB, objectPaths
            case injection, environment, aiTests, racePaths, crawl
        }

        public init(from d: Decoder) throws {
            let c = try d.container(keyedBy: CodingKeys.self)
            func v<T: Decodable>(_ k: CodingKeys, _ def: T) -> T { ((try? c.decodeIfPresent(T.self, forKey: k)) ?? nil) ?? def }
            enabled = v(.enabled, true); domains = v(.domains, []); certificateLogs = v(.certificateLogs, true)
            javascript = v(.javascript, true); codeSearch = v(.codeSearch, true); appBuild = v(.appBuild, true)
            level = v(.level, .safe); authorized = v(.authorized, false); maxHosts = v(.maxHosts, 30)
            testUserA = v(.testUserA, ""); testUserB = v(.testUserB, ""); objectPaths = v(.objectPaths, [])
            injection = v(.injection, true); environment = v(.environment, .production)
            aiTests = v(.aiTests, false); racePaths = v(.racePaths, []); crawl = v(.crawl, true)
        }
    }

    /// What attackers go after when they don't break the app: your accounts, build pipeline, dependencies and dev machine.
    public struct Accounts: Codable, Hashable, Sendable {
        public var enabled = true
        public var githubRepos: [String] = []        // owner/repo; repos from Source folders are added automatically
        public var thisMac = true                    // npm/AWS tokens and AI-tool MCP servers on this Mac (names only, never values)
        public var leakedLogins = true               // infostealer exposure counts for your domains, registrar lock/expiry
        public init() {}
        enum CodingKeys: String, CodingKey { case enabled, githubRepos, thisMac, leakedLogins }
        public init(from d: Decoder) throws {
            let c = try d.container(keyedBy: CodingKeys.self)
            enabled = ((try? c.decodeIfPresent(Bool.self, forKey: .enabled)) ?? nil) ?? true
            githubRepos = ((try? c.decodeIfPresent([String].self, forKey: .githubRepos)) ?? nil) ?? []
            thisMac = ((try? c.decodeIfPresent(Bool.self, forKey: .thisMac)) ?? nil) ?? true
            leakedLogins = ((try? c.decodeIfPresent(Bool.self, forKey: .leakedLogins)) ?? nil) ?? true
        }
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
    public var recon = Recon()
    public var accounts = Accounts()

    public init(name: String, kind: Kind) {
        self.name = name
        self.kind = kind
        // Outside-in first. Inside-the-account AWS checks are an optional confirm step, off by default.
        recon.enabled = true
        endpoints.enabled = true
        if kind == .iosApp { mobile.enabled = true }
    }

    enum CodingKeys: String, CodingKey { case id, name, kind, aws, endpoints, mobile, source, deep, recon, accounts }

    /// Tolerant decoding so projects saved by older versions keep loading.
    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        kind = (try? c.decode(Kind.self, forKey: .kind)) ?? .generic
        aws = (try? c.decodeIfPresent(AWS.self, forKey: .aws)) ?? AWS()
        endpoints = (try? c.decodeIfPresent(Endpoints.self, forKey: .endpoints)) ?? Endpoints()
        mobile = (try? c.decodeIfPresent(Mobile.self, forKey: .mobile)) ?? Mobile()
        source = (try? c.decodeIfPresent(Source.self, forKey: .source)) ?? Source()
        deep = (try? c.decodeIfPresent(Deep.self, forKey: .deep)) ?? Deep()
        accounts = (try? c.decodeIfPresent(Accounts.self, forKey: .accounts)) ?? Accounts()
        if let r = try? c.decodeIfPresent(Recon.self, forKey: .recon) {
            recon = r
        } else {
            // Upgrading from the inside-out version: seed outside-in recon from the configured URLs,
            // and make the credentialed AWS checks the optional confirm step they now are.
            recon = Recon()
            recon.domains = Array(Set(endpoints.baseURLs.compactMap { URL(string: $0.contains("://") ? $0 : "https://" + $0)?.host }
                .map(Project.apex))).sorted()
            aws.enabled = false
        }
    }

    /// example.com for www.example.com / api.example.co.uk -> example.co.uk
    public static func apex(_ host: String) -> String {
        let parts = host.lowercased().split(separator: ".").map(String.init)
        guard parts.count > 2 else { return host.lowercased() }
        let sld = parts[parts.count - 2], tld = parts[parts.count - 1]
        let n = (tld.count == 2 && ["co", "com", "net", "org", "gov", "ac", "edu"].contains(sld)) ? 3 : 2
        return parts.suffix(n).joined(separator: ".")
    }

    public var enabledModules: [String] {
        var m: [String] = []
        if recon.enabled { m.append(recon.active ? "Attacker's view" : "Attacker's view (passive)") }
        if aws.enabled { m.append("AWS inside") }
        if endpoints.enabled { m.append("Endpoints") }
        if mobile.enabled { m.append("iOS app") }
        if source.enabled { m.append("Source") }
        if accounts.enabled { m.append("Accounts & supply chain") }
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
