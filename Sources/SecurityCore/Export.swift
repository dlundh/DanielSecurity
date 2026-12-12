import Foundation

/// Turns findings into work orders for a coding agent (Claude), plus a readable report and JSON.
public enum Exporter {
    public enum Area: String, CaseIterable, Codable {
        case attack = "Attack paths (fix first)", app = "App code", backend = "Backend & site code", infra = "Cloud infrastructure",
             edge = "Web & API configuration", dns = "DNS & email", pipeline = "Build pipeline & dependencies", accounts = "Accounts & this Mac"
        var whereText: String {
            switch self {
            case .attack: "Wherever the chain is cheapest to break - usually an IAM role policy, Cognito setting, API authorizer/ownership check, bucket policy or a leaked key"
            case .app: "Xcode project (Swift/Obj-C, Info.plist, entitlements, Package.resolved)"
            case .backend: "Repo code - API handlers, auth middleware, site code, package manifests"
            case .infra: "IaC (CDK / SAM / SST / Amplify / CloudFormation / Terraform), or the AWS console if not codified"
            case .edge: "Web server / CloudFront / API Gateway / WAF config, or response-header middleware"
            case .dns: "DNS provider (Route 53, Cloudflare, …)"
            case .pipeline: "Repo: .github/workflows, package.json / .npmrc, GitHub repo settings"
            case .accounts: "Account settings (GitHub, registrar, AWS, AI tools) - mostly done by a person"
            }
        }
    }

    public struct Task: Codable {
        public var id: String
        public var checkID: String
        public var title: String
        public var severity: Severity
        public var area: Area
        public var shared: Bool
        public var humanAction: String
        public var remediation: String
        public var refs: [String]
        public var locations: [Location]
        public var path: [String] = []
        public struct Location: Codable { public var resource: String; public var evidence: String }
    }

    static func area(_ f: Finding) -> Area {
        switch f.category {
        case .attack: return .attack
        case .exposure: return .edge
        case .mobile: return .app
        case .aws: return .infra
        case .dns: return .dns
        case .supplyChain: return .pipeline
        case .accounts: return .accounts
        case .dependencies: return f.resource.contains("SwiftURL") || f.resource.contains("CocoaPods") ? .app : .backend
        case .source: return f.checkID.hasPrefix("trivy.") && !f.checkID.hasPrefix("trivy.secret") ? .infra : .backend
        case .endpoints:
            return ["web.auth", "web.excessive", "web.error", "web.jwt", "web.cookie", "web.outdated_lib", "web.mixed_content"]
                .contains(where: { f.checkID.hasPrefix($0) }) ? .backend : .edge
        }
    }

    static let manual: [(String, String)] = [
        (#"^aws\.iam\.root"#, "Requires signing in as the AWS root user."),
        (#"^aws\.iam\.user_mfa"#, "MFA must be enrolled by the user themselves."),
        (#"^aws\.guardduty\.finding"#, "Investigate the GuardDuty finding in the console before archiving it."),
        (#"(\.secret$|env_secret|key_age|key_unused)"#, "The exposed credential must be REVOKED / ROTATED at its provider by a person; the agent can only remove it from code."),
        (#"^aws\.scan\.root"#, "Re-run DanielSecurity with a non-root audit profile."),
        (#"^aws\.accessanalyzer"#, "Confirm with the owner whether the external access is intended."),
        (#"^dns\."#, "DNS changes are made at the DNS provider; the agent can prepare the exact records."),
        (#"^(acct|mac)\."#, "Account and machine settings are changed by a person; the agent can list the exact steps."),
        (#"^supply\.(worm_ioc|npm_token_repo)"#, "Treat as a compromise: a person must rotate tokens and review audit logs."),
    ]

    static let priority: [Severity: String] = [.critical: "P0 - fix before next release", .high: "P1 - fix in next build",
                                               .medium: "P2 - schedule soon", .low: "P3 - hardening", .info: "P4 - review", .pass: "-"]

    /// Groups identical issues across resources into one task. Decided and other-project findings are excluded.
    public static func tasks(_ findings: [Finding]) -> [Task] {
        var order: [String] = []
        var groups: [String: Task] = [:]
        for f in findings where f.severity.isActionable && f.isOpen {   // info items are context, not tasks
            let key = f.checkID + "|" + (f.checkID.hasPrefix("aws.iam.key") ? f.title.replacingOccurrences(of: #"\d+"#, with: "#", options: .regularExpression) : f.title)
            if groups[key] == nil {
                order.append(key)
                groups[key] = Task(id: "", checkID: f.checkID, title: f.title, severity: f.severity, area: area(f), shared: f.scope == .account,
                                   humanAction: manual.first { f.checkID.matches($0.0) }?.1 ?? "", remediation: f.remediation, refs: f.refs, locations: [],
                                   path: (f.path ?? []).map { "\($0.label): \($0.detail)" })
            }
            if f.severity < groups[key]!.severity { groups[key]!.severity = f.severity }
            groups[key]!.locations.append(.init(resource: f.resource, evidence: f.evidence))
        }
        var tasks = order.map { groups[$0]! }.sorted { ($0.severity, Area.allCases.firstIndex(of: $0.area)!) < ($1.severity, Area.allCases.firstIndex(of: $1.area)!) }
        for i in tasks.indices { tasks[i].id = String(format: "SEC-%03d", i + 1) }
        return tasks
    }

    static func rules(_ name: String) -> String {
        """
        ## Instructions for the coding agent

        You're fixing security findings from an automated scan of **\(name)**. Most were found from an attacker's point of view (no inside access) and come with the attack path that proves them - break each path at its cheapest point. The findings were filtered to \(name)'s own resources and shared account settings; other projects in the same cloud account are deliberately left out.

        1. **Check before you change.** For each task confirm (a) the resource really belongs to \(name) and (b) where it is defined. If it's defined in another project's code, or in no code you can see, **don't change it live**: the owner's next deploy would undo it and it might break that project. Report it instead.
        2. **Infrastructure changes go in code** (CDK / SAM / SST / Amplify / CloudFormation / Terraform) in this repo. If a resource isn't codified, give the exact AWS CLI command in your summary instead of running it.
        3. **Don't break what's already shipped.** If a change affects what released app versions or live pages depend on (direct S3 URLs, API routes, auth flows, response shapes), don't apply it in one step. Propose a staged rollout: ship the client change, enforce a minimum version or force update, then lock down.
        4. **Verify the finding is real before fixing it.** Scanners can mistake names, ARNs, timestamps or secret *names* for secret *values*, and flag routes that are public on purpose (webhooks verified by signature, public listings). In those cases change nothing and record a decision (rule 9).
        5. Work in **priority order** (P0 first). Reference the task ID in commits (`fix(SEC-004): …`). Only change what the task needs.
        6. **Never hide a finding.** Don't suppress warnings, loosen checks, catch-and-ignore errors, or move a secret somewhere else in a client.
        7. **Secrets:** delete them if nothing reads them; otherwise read them at runtime from Secrets Manager / SSM SecureString. Rotating a leaked credential is a **HUMAN ACTION**: list it, don't skip it.
        8. Add or update a test wherever the code has tests near the change (e.g. an anonymous request to a protected route returns 401).
        9. **Record decisions** for false positives and intentional exposure in `.danielsecurity/suppressions.json` at the repo root so future scans stop reporting them:
           `{"suppressions": [{"check_id": "<check>", "resource": "<resource or glob>", "kind": "false_positive" | "accepted", "reason": "<why>", "by": "agent", "date": "YYYY-MM-DD"}]}`
           Use `accepted` only for real exposure that is intended. Keep reasons specific - a human reviews them in the PR.
        10. When done, give a summary table (Task ID | Status: fixed / partial / not ours / false positive / accepted / needs human | Files changed | Notes), plus a checklist of the HUMAN ACTION items.

        """
    }

    static func verify(_ t: Task) -> String {
        if let tool = ["prowler", "nuclei", "trivy"].first(where: { t.checkID.hasPrefix($0 + ".") }) {
            return "Re-scan in DanielSecurity with the \(tool.capitalized) deep scan on; this finding must be gone."
        }
        return "Re-scan in DanielSecurity; check `\(t.checkID)` must no longer report these locations."
    }

    public static func fixPlan(project: String, report: ScanReport, findings: [Finding]) -> String {
        let tasks = tasks(findings)
        let exceptions = findings.filter { $0.decision != nil && $0.scope != .other }
        let other = report.findings.filter { $0.scope == .other && $0.severity.isActionable }.count
        let when = DateFormatter.localizedString(from: report.started, dateStyle: .medium, timeStyle: .short)
        var counts: [Severity: Int] = [:]
        for t in tasks { counts[t.severity, default: 0] += 1 }
        var out = ["# \(project) Security Fix Plan", "",
                   "_Generated by DanielSecurity from the scan of \(when). Security score: \(report.score)/100._", "",
                   "**\(tasks.count) tasks:** " + Severity.allCases.filter { (counts[$0] ?? 0) > 0 }.map { "\(counts[$0]!) \($0.rawValue)" }.joined(separator: ", "), ""]
        if other > 0 { out += ["_\(other) findings that belong to other projects in the same AWS account were left out._", ""] }
        if let sf = report.surface, !sf.hosts.isEmpty || !sf.artifacts.isEmpty {
            out += ["## What an attacker can see", "",
                    "- **Stack:** " + (sf.stack.isEmpty ? "-" : sf.stack.joined(separator: ", ")),
                    "- **Hosts:** \(sf.hosts.filter { $0.status != nil }.count) live of \(sf.hosts.count) discovered: " + sf.hosts.filter { $0.status != nil }.prefix(15).map { $0.name }.joined(separator: ", ")]
            let ids = sf.artifacts.filter { $0.kind != "API path" && $0.kind != "Public code mention" }
            if !ids.isEmpty { out.append("- **Exposed identifiers:** " + ids.prefix(15).map { "\($0.kind) `\($0.value)` (\($0.source))" }.joined(separator: "; ")) }
            out.append("")
        }
        out += scenarios(Scenarios.build(report), tasks: tasks)
        out += [rules(project), "## Task index", "", "| ID | Priority | Area | Task | Locations | Human? |", "|---|---|---|---|---|---|"]
        for t in tasks {
            let p = priority[t.severity]!.components(separatedBy: " -")[0]
            out.append("| \(t.id) | \(p) | \(t.area.rawValue)\(t.shared ? " (shared account)" : "") | \(t.title.replacingOccurrences(of: "|", with: "/")) | \(t.locations.count) | \(t.humanAction.isEmpty ? "" : "yes") |")
        }
        for a in Area.allCases {
            let at = tasks.filter { $0.area == a }
            guard !at.isEmpty else { continue }
            out += ["", "---", "", "## \(a.rawValue)", "_Where: \(a.whereText)_", ""]
            for t in at {
                out += ["### \(t.id) · \(t.title)", "- **Priority:** \(priority[t.severity]!) (\(t.severity.rawValue))", "- **Check:** `\(t.checkID)`"]
                if !t.humanAction.isEmpty { out.append("- **⚠ HUMAN ACTION:** \(t.humanAction)") }
                if !t.path.isEmpty { out.append("- **Attack path:** " + t.path.joined(separator: " → ")) }
                if t.shared { out.append("- **Shared account setting:** affects every project in the AWS account - check the impact on the others first.") }
                out.append("- **Affected:**")
                for l in t.locations.prefix(25) {
                    var line = l.resource.isEmpty ? "  - (account-wide)" : "  - `\(l.resource)`"
                    let ev = l.evidence.trimmed.replacingOccurrences(of: "\n", with: " · ")
                    if !ev.isEmpty { line += " — \(ev.prefix(300))" }
                    out.append(line)
                }
                if t.locations.count > 25 { out.append("  - …and \(t.locations.count - 25) more") }
                out += ["- **Required fix:** \(t.remediation.isEmpty ? "See references." : t.remediation)", "- **Done when:** \(verify(t))"]
                if !t.refs.isEmpty { out.append("- **References:** " + t.refs.prefix(3).joined(separator: ", ")) }
                out.append("")
            }
        }
        if !exceptions.isEmpty {
            out += ["", "---", "", "## Documented exceptions: do NOT change these", "",
                    "These were reviewed and marked as false positives or accepted risks. They're listed so you don't redo them.", "",
                    "| Check | Resource | Decision | Reason |", "|---|---|---|---|"]
            for f in exceptions {
                let d = f.decision!
                out.append("| `\(f.checkID)` | \(f.resource.replacingOccurrences(of: "|", with: "/")) | \(d.kindLabel.lowercased()) | \(d.reason.replacingOccurrences(of: "|", with: "/")) |")
            }
        }
        return out.joined(separator: "\n")
    }

    /// Attack scenarios as Markdown: full steps for the ones that work, one line each for the rest.
    public static func scenarios(_ list: [Scenario], tasks: [Task] = []) -> [String] {
        guard !list.isEmpty else { return [] }
        let live = list.filter { $0.verdict == .works || $0.verdict == .worksIf }
        var out = ["## How an attacker gets in", "",
                   "_Each scenario is a plan an outsider would follow, with every step marked from what the scan saw: WORKS (the attacker gets through), IF (works only with something extra), BLOCKED, NOT TESTED. Fixing the marked step breaks the whole chain._", ""]
        if live.isEmpty { out += ["No scenario works from outside in this scan.", ""] }
        let mark: [Scenario.State: String] = [.works: "[WORKS]", .needs: "[IF]", .blocked: "[BLOCKED]", .untested: "[NOT TESTED]", .unreached: "[not reached]"]
        for (n, sc) in live.enumerated() {
            out += ["### \(n + 1). \(sc.goal) - \(sc.verdict.rawValue)",
                    "- **Who:** \(sc.attacker) · **What they get:** \(sc.impact) · **Severity:** \(sc.effectiveSeverity.label)",
                    "- **Verdict:** \(sc.summary)"]
            for (i, st) in sc.steps.enumerated() {
                var line = "  \(i + 1). \(mark[st.state]!) **\(st.action)**\(st.optional ? " _(optional)_" : "") - \(st.outcome)"
                if !st.evidence.isEmpty {
                    let ev = st.evidence.replacingOccurrences(of: #"\s*\n\s*"#, with: "; ", options: .regularExpression)
                    line += " _(\(ev.prefix(260)))_"
                }
                if i == sc.breakStep { line += "  ← **break the chain here**" }
                out.append(line)
            }
            if let b = sc.breakStep {
                let fix = sc.steps[b].fix
                let task = tasks.first { !$0.remediation.isEmpty && $0.remediation == fix }
                out.append("- **Fix:** \(task.map { "\($0.id) - " } ?? "")\(fix)")
            }
            out.append("")
        }
        let rest = list.filter { $0.verdict == .blocked || $0.verdict == .untested }
        if !rest.isEmpty {
            out += ["**Also tried:**", ""]
            for sc in rest {
                out.append("- [\(sc.verdict == .blocked ? "BLOCKED" : "NOT TESTED")] \(sc.goal) - \(sc.summary)" + (sc.verdict == .untested ? " (\(sc.howToTest))" : ""))
            }
            out.append("")
        }
        return out
    }

    /// One finding as Markdown (for pasting into a chat or issue).
    public static func fixPlanSnippet(_ f: Finding) -> String {
        var out = ["### \(f.title)", "- **Severity:** \(f.severity.label) · **Check:** `\(f.checkID)`"]
        if !f.resource.isEmpty { out.append("- **Resource:** `\(f.resource)`") }
        if !f.evidence.isEmpty { out.append("- **Evidence:** \(f.evidence)") }
        if !f.remediation.isEmpty { out.append("- **Fix:** \(f.remediation)") }
        if !f.refs.isEmpty { out.append("- **References:** " + f.refs.joined(separator: ", ")) }
        return out.joined(separator: "\n")
    }

    public static func claudePrompt(project: String, report: ScanReport, findings: [Finding]) -> String {
        """
        I ran a security scan (DanielSecurity) on \(project). The fix plan is below.

        Please work through it in the project folders you have access to:
        - First check each task: is the resource really ours, where is it defined, and is the finding real? Then give me a short plan per codebase and flag anything that could break shipped app versions, live pages, or other projects in the account, or that needs a decision from me.
        - Then fix the P0 tasks, then P1.
        - Record false positives and intentional exposure in .danielsecurity/suppressions.json as the plan describes.
        - When you're done, give me the summary table and a separate checklist of the HUMAN ACTION items I have to do myself.


        """ + fixPlan(project: project, report: report, findings: findings)
    }

    public static func json(project: String, report: ScanReport, findings: [Finding]) -> String {
        struct Out: Codable { var generator = "DanielSecurity"; var project: String; var score: Int; var started: Date; var scenarios: [Scenario]; var tasks: [Task] }
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        let data = (try? e.encode(Out(project: project, score: report.score, started: report.started, scenarios: Scenarios.build(report), tasks: tasks(findings)))) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }

    public static func report(project: String, report: ScanReport) -> String {
        let open = report.findings.filter { $0.isOpen && $0.severity != .pass }.sorted { ($0.severity, $0.category.rawValue) < ($1.severity, $1.category.rawValue) }
        let decided = report.findings.filter { $0.decision != nil && $0.scope != .other }
        let when = DateFormatter.localizedString(from: report.started, dateStyle: .medium, timeStyle: .short)
        var out = ["# \(project) Security Report - \(when)", "", "**Security score: \(report.score)/100**", ""]
        let c = report.counts()
        out.append(Severity.allCases.map { "\($0.label): \(c[$0] ?? 0)" }.joined(separator: " | "))
        out += [""] + scenarios(Scenarios.build(report))
        var cur: Severity?
        for f in open {
            if f.severity != cur { cur = f.severity; out += ["", "## \(f.severity.label)", ""] }
            out.append("### [\(f.category.rawValue)] \(f.title)")
            if !f.resource.isEmpty { out.append("- **Resource:** `\(f.resource)`") }
            if !f.evidence.isEmpty { out.append("- **Evidence:** \(f.evidence.prefix(500))") }
            if !f.remediation.isEmpty { out.append("- **Fix:** \(f.remediation)") }
            if !f.refs.isEmpty { out.append("- **Refs:** " + f.refs.joined(separator: ", ")) }
            out.append("")
        }
        if !decided.isEmpty {
            out += ["", "## Accepted risks & false positives", ""]
            for f in decided { out.append("- [\(f.decision!.kindLabel)] **\(f.title)** - `\(f.resource)`: \(f.decision!.reason)") }
        }
        return out.joined(separator: "\n")
    }
}
