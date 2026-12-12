import Foundation
#if canImport(Glibc)
import Glibc
#endif

/// A saved decision that a finding is a false positive or an accepted (intended) risk.
/// Same JSON shape the coding agent writes to `<repo>/.danielsecurity/suppressions.json`
/// (the older `.sentinel/suppressions.json` is still read).
public struct DecisionRule: Codable, Hashable, Sendable {
    public var checkID: String
    public var resource: String      // exact resource, substring, or glob; "*" = any
    public var kind: Decision.Kind
    public var reason: String
    public var by: String
    public var date: String

    enum CodingKeys: String, CodingKey {
        case checkID = "check_id", resource, kind, reason, by, date
    }

    public init(checkID: String, resource: String, kind: Decision.Kind, reason: String, by: String, date: String) {
        self.checkID = checkID; self.resource = resource; self.kind = kind
        self.reason = reason; self.by = by; self.date = date
    }

    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        checkID = DecisionRule.mapLegacyCheckID(try c.decode(String.self, forKey: .checkID))
        resource = (try? c.decode(String.self, forKey: .resource)) ?? "*"
        kind = (try? c.decode(Decision.Kind.self, forKey: .kind)) ?? .accepted
        reason = try c.decode(String.self, forKey: .reason)
        by = (try? c.decode(String.self, forKey: .by)) ?? ""
        date = (try? c.decode(String.self, forKey: .date)) ?? ""
    }

    /// The Python version called endpoint checks "api.*".
    public static func mapLegacyCheckID(_ id: String) -> String {
        id.hasPrefix("api.") ? "web." + id.dropFirst(4) : id
    }

    public func matches(_ f: Finding) -> Bool {
        guard checkID == f.checkID || glob(checkID, f.checkID) else { return false }
        let pat = resource.isEmpty ? "*" : resource
        if pat == "*" { return true }
        let res = f.resource.lowercased(), p = pat.lowercased()
        return res == p || glob(p, res) || res.contains(p)
    }
}

struct DecisionFile: Codable {
    var suppressions: [DecisionRule]
}

/// Combines decisions made in the app with decisions committed to each repo.
public struct DecisionSet: Sendable {
    public var appRules: [DecisionRule]
    public var repoRules: [(rule: DecisionRule, file: String)]

    public init(appRules: [DecisionRule], repoFolders: [String]) {
        self.appRules = appRules
        var repo: [(DecisionRule, String)] = []
        for folder in repoFolders where !folder.isEmpty {
          for name in [".danielsecurity/suppressions.json", ".sentinel/suppressions.json"] {
            let url = URL(fileURLWithPath: (folder as NSString).expandingTildeInPath).appendingPathComponent(name)
            guard let data = try? Data(contentsOf: url) else { continue }
            if let f = try? JSONDecoder().decode(DecisionFile.self, from: data) {
                repo += f.suppressions.map { ($0, url.path) }
            } else if let arr = try? JSONDecoder().decode([DecisionRule].self, from: data) {
                repo += arr.map { ($0, url.path) }
            }
          }
        }
        self.repoRules = repo
    }

    public func decision(for f: Finding) -> Decision? {
        if let r = appRules.first(where: { $0.matches(f) }) {
            return Decision(kind: r.kind, reason: r.reason, by: r.by, date: r.date, source: "app")
        }
        if let (r, file) = repoRules.first(where: { $0.rule.matches(f) }) {
            return Decision(kind: r.kind, reason: r.reason, by: r.by, date: r.date, source: file)
        }
        return nil
    }
}

/// Decides whether an AWS finding belongs to this project, the shared account, or another project.
public struct Scoper: Sendable {
    public let patterns: [String]

    public init(_ patterns: [String]) {
        self.patterns = patterns.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }.filter { !$0.isEmpty }
    }

    static let accountWide = try! NSRegularExpression(pattern:
        #"^aws\.(iam\.(root|password_policy)|scan\.root|cloudtrail|guardduty$|securityhub|accessanalyzer$|config|s3\.account_pab|ec2\.ebs_default_enc|permission|setup)"#)

    public func classify(_ f: Finding) -> Scope {
        let isCloud = f.category == .aws || f.checkID.hasPrefix("prowler.")
        guard isCloud else { return .project }   // endpoints, app, source are configured per project
        if Scoper.accountWide.firstMatch(in: f.checkID, range: NSRange(f.checkID.startIndex..., in: f.checkID)) != nil {
            return .account
        }
        if patterns.isEmpty { return .project }
        let res = f.resource.lowercased()
        if ["", "account", "root"].contains(res) || res.range(of: #"^[a-z]{2}(-gov)?-[a-z]+-\d$"#, options: .regularExpression) != nil {
            return .account
        }
        var tokens = Set([res])
        for seps in [" ·,()", " ·,()=:/"] {
            for t in res.components(separatedBy: CharacterSet(charactersIn: seps)) where !t.isEmpty { tokens.insert(t) }
        }
        for p in patterns {
            let pat = p.contains(where: { "*?[".contains($0) }) ? p : "*\(p)*"
            if tokens.contains(where: { glob(pat, $0) }) { return .project }
        }
        return .other
    }
}

/// Shell-style glob match (case as given).
public func glob(_ pattern: String, _ s: String) -> Bool {
    fnmatch(pattern, s, 0) == 0
}
