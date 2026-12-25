import Foundation

// MARK: - Severity / scope

public enum Severity: String, Codable, CaseIterable, Comparable, Sendable {
    case critical, high, medium, low, info, pass

    public var rank: Int { Severity.allCases.firstIndex(of: self)! }
    public static func < (a: Severity, b: Severity) -> Bool { a.rank < b.rank }

    public var label: String {
        switch self {
        case .critical: "Critical"
        case .high: "High"
        case .medium: "Medium"
        case .low: "Low"
        case .info: "Info"
        case .pass: "Passed"
        }
    }
    /// Score penalty per finding.
    public var weight: Int {
        switch self {
        case .critical: 25
        case .high: 10
        case .medium: 4
        case .low: 1
        default: 0
        }
    }
    public var isActionable: Bool { self != .info && self != .pass }
}

/// Who a finding belongs to when an AWS account is shared by several projects.
public enum Scope: String, Codable, Sendable {
    case project   // this project's own resources
    case account   // account-wide settings shared by every project in the account
    case other     // another project's resources - hidden, not scored, never exported
}

public enum FindingCategory: String, Codable, CaseIterable, Sendable {
    case attack = "Attack path"     // something an outsider can actually do, verified
    case exposure = "Exposure"      // discovered from outside: hosts, leaked IDs/keys, open services
    case aws = "AWS"
    case endpoints = "Endpoints"
    case dns = "DNS"
    case mobile = "iOS"
    case source = "Source"
    case dependencies = "Dependencies"
    case supplyChain = "Supply chain"
    case accounts = "Accounts"
}

// MARK: - Finding

public struct Decision: Codable, Hashable, Sendable {
    public enum Kind: String, Codable, Sendable { case falsePositive = "false_positive", accepted }
    public var kind: Kind
    public var reason: String
    public var by: String
    public var date: String
    public var source: String   // "app" or the repo file it came from

    public var kindLabel: String { kind == .accepted ? "Accepted risk" : "False positive" }
}

public struct Finding: Codable, Identifiable, Hashable, Sendable {
    public var checkID: String
    public var title: String
    public var severity: Severity
    public var category: FindingCategory
    public var resource: String
    public var evidence: String
    public var remediation: String
    public var refs: [String]
    public var scope: Scope = .project
    public var decision: Decision?
    /// How an outsider gets here, step by step (attack findings only).
    public var path: [PathStep]?

    public var id: String { "\(checkID)|\(resource)|\(title)" }
    public var isOpen: Bool { decision == nil && scope != .other }

    public init(_ checkID: String, _ title: String, _ severity: Severity, _ category: FindingCategory,
                resource: String = "", evidence: String = "", fix: String = "", refs: [String] = [], path: [PathStep]? = nil) {
        self.path = path
        self.checkID = checkID
        self.title = title
        self.severity = severity
        self.category = category
        self.resource = resource
        self.evidence = evidence
        self.remediation = fix
        self.refs = refs
    }
}

/// One step of an attack path, e.g. ("Found in", "main.js on www.example.com").
public struct PathStep: Codable, Hashable, Sendable {
    public var label: String
    public var detail: String
    public init(_ label: String, _ detail: String) { self.label = label; self.detail = detail }
}

// MARK: - Attack surface (what an outsider can see)

public struct Surface: Codable, Sendable {
    public struct Host: Codable, Hashable, Sendable, Identifiable {
        public var name: String
        public var addresses: [String] = []
        public var cname: String = ""
        public var provider: String = ""          // AWS, Cloudflare, Vercel, …
        public var services: [String] = []        // CloudFront, Next.js, WordPress, …
        public var status: Int?
        public var title: String = ""
        public var source: String = ""            // seed, certificate logs, JavaScript, app build
        public var login: Bool?                   // page has a password field / sign-in form
        public var id: String { name }
        public init(name: String, source: String) { self.name = name; self.source = source }
    }

    public struct Artifact: Codable, Hashable, Sendable, Identifiable {
        public var kind: String                   // e.g. "Cognito user pool", "S3 bucket", "API endpoint", "Secret"
        public var value: String                  // secrets are stored masked
        public var source: String                 // where an outsider finds it
        public var id: String { kind + "|" + value }
        public init(kind: String, value: String, source: String) { self.kind = kind; self.value = value; self.source = source }
    }

    /// WordPress core, plugin or theme on a host, with what the advisory feeds say about its version.
    public struct Component: Codable, Hashable, Sendable, Identifiable {
        public var host: String
        public var kind: String                   // "core", "plugin" or "theme"
        public var slug: String
        public var name: String
        public var version: String?
        public var exact: Bool                    // false: the version is a guess from asset URLs
        public var latest: String?
        public var worst: Severity?               // of the known vulnerabilities in this version
        public var vulnerabilities: [String]      // one line each: CVE, severity, name, fixed version
        public var note: String                   // up to date, withdrawn, version not visible, …
        public var id: String { host + "|" + kind + "|" + slug }
    }

    public var hosts: [Host] = []
    public var components: [Component]?           // optional: reports from older versions don't have it
    public var artifacts: [Artifact] = []
    public var stack: [String] = []              // one-line summary of detected technology
    public init() {}
}

// MARK: - What the attacker's view tried

/// One thing the scan tried as an outsider, including the ones that were stopped.
/// Scenarios use these to show where a chain is blocked, not just where it works.
public struct Attempt: Codable, Hashable, Sendable {
    public enum Outcome: String, Codable, Sendable { case worked, blocked, inconclusive, skipped }
    public var area: String        // e.g. api.unauth, api.forged, identity.guest, cognito.signup, s3.list, takeover, ws, secret, testaccounts.login, api.bola, api.admin
    public var target: String
    public var outcome: Outcome
    public var detail: String
    public init(_ area: String, _ target: String, _ outcome: Outcome, _ detail: String) {
        self.area = area; self.target = target; self.outcome = outcome; self.detail = detail
    }
}

public struct ReconRun: Codable, Sendable {
    /// "passive", "safe" or "testAccounts"
    public var level: String
    public var attempts: [Attempt]
    public init(level: String, attempts: [Attempt]) { self.level = level; self.attempts = attempts }
}

// MARK: - Report

public struct ScanReport: Codable, Identifiable, Sendable {
    public var id: String          // yyyyMMdd-HHmmss
    public var projectID: UUID
    public var projectName: String
    public var started: Date
    public var finished: Date?
    public var findings: [Finding]
    public var log: [String]
    public var cancelled = false
    public var surface: Surface?
    public var recon: ReconRun?
    public var stealth = false                 // this run blended in (no DanielSecurity identity)
    public var actions: [AttackAction] = []    // live-attack timeline: every request made

    public var score: Int { Scoring.score(findings) }

    public func counts(includeDecided: Bool = false) -> [Severity: Int] {
        var c: [Severity: Int] = [:]
        for f in findings where f.scope != .other && (includeDecided || f.decision == nil) {
            c[f.severity, default: 0] += 1
        }
        return c
    }
}

public enum Scoring {
    /// 0-100. Starts at 100 and deducts by severity with diminishing returns.
    /// Other projects' findings and decided findings don't count.
    public static func score(_ findings: [Finding]) -> Int {
        let penalty = findings.filter { $0.isOpen }.reduce(0) { $0 + $1.severity.weight }
        return Int((100.0 / (1.0 + Double(penalty) / 60.0)).rounded())
    }
}

public enum Refs {
    public static let masvs = "https://mas.owasp.org/MASVS/"
    public static let mobileTop10 = "https://owasp.org/www-project-mobile-top-10/"
    public static let apiTop10 = "https://owasp.org/API-Security/editions/2023/en/0x11-t10/"
    public static let cisAWS = "https://www.cisecurity.org/benchmark/amazon_web_services"
    public static let fsbp = "https://docs.aws.amazon.com/securityhub/latest/userguide/fsbp-standard.html"
    public static let headers = "https://owasp.org/www-project-secure-headers/"
    public static let webTop10 = "https://owasp.org/Top10/"
}

// Reports saved by older versions lack newer fields; decode tolerantly so history never disappears.
extension ScanReport {
    enum CodingKeys: String, CodingKey {
        case id, projectID, projectName, started, finished, findings, log, cancelled, surface, recon, stealth, actions
    }
    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        projectID = try c.decode(UUID.self, forKey: .projectID)
        projectName = (try? c.decodeIfPresent(String.self, forKey: .projectName)) ?? nil ?? ""
        started = try c.decode(Date.self, forKey: .started)
        finished = (try? c.decodeIfPresent(Date.self, forKey: .finished)) ?? nil
        findings = (try? c.decodeIfPresent([Finding].self, forKey: .findings)) ?? nil ?? []
        log = (try? c.decodeIfPresent([String].self, forKey: .log)) ?? nil ?? []
        cancelled = (try? c.decodeIfPresent(Bool.self, forKey: .cancelled)) ?? nil ?? false
        surface = (try? c.decodeIfPresent(Surface.self, forKey: .surface)) ?? nil
        recon = (try? c.decodeIfPresent(ReconRun.self, forKey: .recon)) ?? nil
        stealth = (try? c.decodeIfPresent(Bool.self, forKey: .stealth)) ?? nil ?? false
        actions = (try? c.decodeIfPresent([AttackAction].self, forKey: .actions)) ?? nil ?? []
    }
}
