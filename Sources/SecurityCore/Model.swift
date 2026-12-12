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
    case aws = "AWS"
    case endpoints = "Endpoints"
    case dns = "DNS"
    case mobile = "iOS"
    case source = "Source"
    case dependencies = "Dependencies"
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

    public var id: String { "\(checkID)|\(resource)|\(title)" }
    public var isOpen: Bool { decision == nil && scope != .other }

    public init(_ checkID: String, _ title: String, _ severity: Severity, _ category: FindingCategory,
                resource: String = "", evidence: String = "", fix: String = "", refs: [String] = []) {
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
