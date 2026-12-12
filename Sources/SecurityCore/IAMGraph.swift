import Foundation

// AWS privilege-escalation graph (inside view, read-only).
// Reads IAM with get-account-authorization-details, turns each principal's effective policy into edges
// for the known escalation techniques, and runs a shortest-path search from every place an attacker can
// get a foothold to "administrator of the account". The same idea as PMapper / Cloudsplaining / Rhino's
// escalation catalogue. Simplifications (stated in the evidence): conditions are treated as satisfiable,
// permission boundaries and SCPs aren't applied, explicit unconditional Denies are.

struct IAMStatement {
    var allow: Bool
    var actions: [String]
    var notActions: [String]
    var resources: [String]
    var notResources: [String]
    var conditional: Bool
}

final class IAMPrincipal {
    let arn: String, name: String, kind: String     // user, role, group
    var statements: [IAMStatement] = []
    var trust: [J] = []                              // role trust statements
    var groups: [String] = []
    var attachedCustomerPolicies: [String] = []      // ARNs of customer-managed policies attached (incl. via groups)
    var instanceProfile = false
    var tags: [String: String] = [:]
    var lastUsed = ""                                // RoleLastUsed.LastUsedDate
    init(arn: String, name: String, kind: String) { self.arn = arn; self.name = name; self.kind = kind }
}

enum IAMEval {
    static func wild(_ pattern: String, _ value: String) -> Bool {
        if pattern == "*" { return true }
        let p = pattern.lowercased(), v = value.lowercased()
        if !p.contains("*") && !p.contains("?") { return p == v }
        let rx = "^" + NSRegularExpression.escapedPattern(for: p).replacingOccurrences(of: "\\*", with: ".*").replacingOccurrences(of: "\\?", with: ".") + "$"
        return v.range(of: rx, options: .regularExpression) != nil
    }
    static func list(_ any: Any?) -> [String] {
        if let s = any as? String { return [s] }
        return (any as? [Any])?.compactMap { $0 as? String } ?? []
    }
    static func doc(_ any: Any?) -> J? {
        if let d = any as? J { return d }
        if let s = any as? String {
            let t = s.removingPercentEncoding ?? s
            return parseJSON(t) as? J
        }
        return nil
    }
    static func statements(_ docAny: Any?) -> [IAMStatement] {
        guard let d = doc(docAny) else { return [] }
        let st: [J] = (d["Statement"] as? [J]) ?? ((d["Statement"] as? J).map { [$0] } ?? [])
        return st.map {
            IAMStatement(allow: $0.s("Effect") == "Allow", actions: list($0["Action"]), notActions: list($0["NotAction"]),
                         resources: list($0["Resource"]), notResources: list($0["NotResource"]), conditional: $0["Condition"] != nil)
        }
    }
    static func matches(_ s: IAMStatement, _ action: String, _ resource: String) -> Bool {
        let actionOK = !s.actions.isEmpty ? s.actions.contains { wild($0, action) } : (!s.notActions.isEmpty && !s.notActions.contains { wild($0, action) })
        guard actionOK else { return false }
        if !s.resources.isEmpty { return s.resources.contains { wild($0, resource) } }
        if !s.notResources.isEmpty { return !s.notResources.contains { wild($0, resource) } }
        return false
    }
    /// Allowed, and whether only conditionally.
    static func allows(_ p: IAMPrincipal, _ action: String, _ resource: String) -> (Bool, Bool) {
        if p.statements.contains(where: { !$0.allow && !$0.conditional && matches($0, action, resource) }) { return (false, false) }
        let hits = p.statements.filter { $0.allow && matches($0, action, resource) }
        return (!hits.isEmpty, !hits.isEmpty && hits.allSatisfy { $0.conditional })
    }
    static func isAdmin(_ p: IAMPrincipal) -> Bool {
        p.statements.contains { $0.allow && !$0.conditional && $0.notActions.isEmpty
            && $0.actions.contains { $0 == "*" || $0.lowercased() == "iam:*" } && $0.resources.contains("*") }
    }
}

struct IAMEdge { var to: String; var how: String; var conditional: Bool }

extension AWSScanner {
    func iamEscalation() async throws {
        let details = try await aws("iam", "get-account-authorization-details", ["--filter", "User", "Role", "Group", "LocalManagedPolicy"])
        final class Docs: @unchecked Sendable { let lock = NSLock(); var map: [String: Any] = [:]
            func set(_ k: String, _ v: Any?) { lock.lock(); map[k] = v; lock.unlock() } }
        let docs = Docs()                               // policy ARN -> default version document
        for p in details.a("Policies") {
            let def = p.a("PolicyVersionList").first { ($0["IsDefaultVersion"] as? Bool) == true }
            docs.set(p.s("Arn"), def?["Document"])
        }
        // AWS-managed policies attached anywhere: fetch their default versions (a few dozen at most).
        var attachedAWS = Set<String>()
        for k in ["UserDetailList", "RoleDetailList", "GroupDetailList"] {
            for e in details.a(k) { for m in e.a("AttachedManagedPolicies") where m.s("PolicyArn").contains(":aws:policy/") { attachedAWS.insert(m.s("PolicyArn")) } }
        }
        await forEachConcurrently(Array(attachedAWS.prefix(80)), limit: 6) { [self] arn in
            guard let meta = await tryAWS("iam", "get-policy", ["--policy-arn", arn])?.d("Policy"),
                  let v = await tryAWS("iam", "get-policy-version", ["--policy-arn", arn, "--version-id", meta.s("DefaultVersionId")]) else { return }
            docs.set(arn, v.d("PolicyVersion")["Document"])
        }
        let policyDocs = docs.map
        // Lambda functions -> role (for UpdateFunctionCode)
        var fnRoles: [(String, String)] = []   // (function ARN, role ARN)
        for region in (regionsCfg.isEmpty ? ["us-east-1"] : regionsCfg).prefix(4) {
            if let j = await tryAWS("lambda", "list-functions", [], region) { for f in j.a("Functions") { fnRoles.append((f.s("FunctionArn"), f.s("Role"))) } }
        }

        let an = IAMAnalysis.analyze(details: details, policyDocs: policyDocs, fnRoles: fnRoles)
        guard !an.nodes.isEmpty else { return }
        let account = an.account, nodes = an.nodes
        let admin = "ADMIN"
        var reported = 0
        for (p, who, sev, hops) in an.paths {
            let conditional = hops.contains { $0.1.conditional }
            let stack = p.tags["aws:cloudformation:stack-name"].map { " · stack=\($0)" } ?? ""
            let res = "\(p.kind)/\(p.name)\(stack)"
            if isOther(res) { continue }
            reported += 1
            let steps = [PathStep("Start as", who)] + hops.map { (from, e) in
                PathStep(e.to == admin ? "\(nodes[from]?.name ?? from) can" : "As \(nodes[from]?.name ?? from)", e.how + (e.conditional ? " (if its policy condition is met)" : ""))
            } + [PathStep("Result", "administrator of the whole AWS account \(account)")]
            r.add(Finding("aws.privesc.path", "Path to AWS admin from \(who)", conditional ? (sev == .critical ? .high : .medium) : sev, .attack,
                          resource: res,
                          evidence: "\(hops.count) step(s): " + hops.map { $0.1.how }.joined(separator: " → ")
                            + "\n(Graph over \(nodes.count) principals and \(an.edgeCount) escalation edges; conditions treated as satisfiable, permission boundaries and SCPs not applied.)",
                          fix: "Break the first hop: remove the permission it uses from \(p.name) (or scope it to specific resources). Never give app-facing roles iam:*, iam:PassRole on '*', policy-editing or sts:AssumeRole on '*'. Use permission boundaries for roles that create other roles.",
                          refs: ["https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/", "https://github.com/nccgroup/PMapper"],
                          path: steps))
            if reported >= 12 { break }
        }
        let df = ISO8601DateFormatter()
        for (role, accts) in an.externalTrust {
            let stack = role.tags["aws:cloudformation:stack-name"].map { " · stack=\($0)" } ?? ""
            if isOther("role/\(role.name)\(stack)") { continue }
            let last = df.date(from: role.lastUsed).map { Int(Date().timeIntervalSince($0) / 86400) }
            r.add(Finding("aws.trust.external", "Another AWS account can assume role \(role.name)", last == nil || last! > 90 ? .medium : .low, .accounts,
                          resource: "role/\(role.name)\(stack)",
                          evidence: "Trusted accounts: \(accts.joined(separator: ", ")) · last used: \(last.map { "\($0) days ago" } ?? "never")",
                          fix: "Confirm you still use this vendor. Remove the trust if not; otherwise require an ExternalId and scope the role's permissions to what the vendor needs. A vendor breach becomes your breach through roles like this.",
                          path: [PathStep("The vendor's AWS account is breached", accts.first ?? ""), PathStep("Assume \(role.name)", "act inside your account")]))
        }
        for (role, who) in an.aiInvoke {
            r.add(Finding("aws.ai.invoke", "\(who.prefix(1).uppercased() + who.dropFirst()) can run Bedrock AI models on your bill", .high, .attack,
                          resource: "role/\(role.name)",
                          evidence: "Role \(role.name) allows bedrock:InvokeModel",
                          fix: "Remove bedrock:InvokeModel from app-facing roles and call models from your backend, behind auth and per-user rate limits. Stolen or guest credentials with model access are resold for 'LLMjacking' and can run up thousands of dollars a day.",
                          refs: ["https://www.sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack"],
                          path: [PathStep("Get credentials as", who), PathStep("Call bedrock:InvokeModel", "you pay for every token")]))
        }
        if reported == 0 {
            r.add(Finding("aws.privesc.none", "No path to AWS admin from any foothold", .pass, .attack,
                          resource: "account \(account)",
                          evidence: "Checked \(an.entryCount) footholds over \(nodes.count) principals and \(an.edgeCount) escalation edges"))
        }
        r.attempt("aws.privesc", "account \(account)", reported > 0 ? .worked : .blocked,
                  reported > 0 ? "\(reported) foothold(s) can reach administrator" : "No foothold reaches administrator (\(an.entryCount) checked)")
    }
}

struct IAMAnalysis {
    var account = ""
    var nodes: [String: IAMPrincipal] = [:]
    var edgeCount = 0
    var entryCount = 0
    var paths: [(principal: IAMPrincipal, who: String, severity: Severity, hops: [(String, IAMEdge)])] = []
    var externalTrust: [(role: IAMPrincipal, accounts: [String])] = []
    var aiInvoke: [(role: IAMPrincipal, who: String)] = []

    static func analyze(details: J, policyDocs: [String: Any], fnRoles: [(String, String)]) -> IAMAnalysis {
        var out = IAMAnalysis()
        func managed(_ e: J) -> [IAMStatement] { e.a("AttachedManagedPolicies").flatMap { IAMEval.statements(policyDocs[$0.s("PolicyArn")]) } }
        func inline(_ e: J, _ key: String) -> [IAMStatement] { e.a(key).flatMap { IAMEval.statements($0["PolicyDocument"]) } }
        func tags(_ e: J) -> [String: String] { Dictionary(e.a("Tags").map { ($0.s("Key"), $0.s("Value")) }, uniquingKeysWith: { a, _ in a }) }

        var groups: [String: IAMPrincipal] = [:]
        for g in details.a("GroupDetailList") {
            let p = IAMPrincipal(arn: g.s("Arn"), name: g.s("GroupName"), kind: "group")
            p.statements = managed(g) + inline(g, "GroupPolicyList")
            p.attachedCustomerPolicies = g.a("AttachedManagedPolicies").map { $0.s("PolicyArn") }.filter { !$0.contains(":aws:policy/") }
            groups[p.name] = p
        }
        var nodes: [String: IAMPrincipal] = [:]
        for u in details.a("UserDetailList") {
            let p = IAMPrincipal(arn: u.s("Arn"), name: u.s("UserName"), kind: "user")
            p.groups = u.strings("GroupList")
            p.statements = managed(u) + inline(u, "UserPolicyList") + p.groups.flatMap { groups[$0]?.statements ?? [] }
            p.attachedCustomerPolicies = u.a("AttachedManagedPolicies").map { $0.s("PolicyArn") }.filter { !$0.contains(":aws:policy/") }
                + p.groups.flatMap { groups[$0]?.attachedCustomerPolicies ?? [] }
            p.tags = tags(u)
            nodes[p.arn] = p
        }
        for rl in details.a("RoleDetailList") {
            let p = IAMPrincipal(arn: rl.s("Arn"), name: rl.s("RoleName"), kind: "role")
            p.statements = managed(rl) + inline(rl, "RolePolicyList")
            p.attachedCustomerPolicies = rl.a("AttachedManagedPolicies").map { $0.s("PolicyArn") }.filter { !$0.contains(":aws:policy/") }
            p.trust = ((IAMEval.doc(rl["AssumeRolePolicyDocument"])?["Statement"]) as? [J]) ?? []
            p.instanceProfile = !rl.a("InstanceProfileList").isEmpty
            p.lastUsed = rl.d("RoleLastUsed").s("LastUsedDate")
            p.tags = tags(rl)
            nodes[p.arn] = p
        }
        guard !nodes.isEmpty else { return out }
        let account = nodes.keys.first?.components(separatedBy: ":").dropFirst(4).first ?? ""

        // Trust helpers
        func trusts(_ role: IAMPrincipal, principal: IAMPrincipal) -> Bool {
            role.trust.contains { st in
                guard st.s("Effect") == "Allow", IAMEval.list(st["Action"]).contains(where: { IAMEval.wild($0, "sts:AssumeRole") }) else { return false }
                let aws = IAMEval.list((st["Principal"] as? J)?["AWS"]) + ((st["Principal"] as? String) == "*" ? ["*"] : [])
                return aws.contains { $0 == principal.arn || $0 == "arn:aws:iam::\(account):root" || $0 == account || $0 == "*" }
            }
        }
        func trustedServices(_ role: IAMPrincipal) -> [String] {
            role.trust.filter { $0.s("Effect") == "Allow" }.flatMap { IAMEval.list(($0["Principal"] as? J)?["Service"]) }
        }
        func can(_ p: IAMPrincipal, _ action: String, _ resource: String = "*") -> (Bool, Bool) { IAMEval.allows(p, action, resource) }

        // Edges
        let admin = "ADMIN"
        var edges: [String: [IAMEdge]] = [:]
        func edge(_ from: IAMPrincipal, _ to: String, _ how: String, _ cond: Bool) { edges[from.arn, default: []].append(IAMEdge(to: to, how: how, conditional: cond)) }
        let services: [(String, [String], String)] = [
            ("lambda.amazonaws.com", ["lambda:CreateFunction"], "create a Lambda function that runs as"),
            ("ec2.amazonaws.com", ["ec2:RunInstances"], "launch an EC2 instance that runs as"),
            ("ecs-tasks.amazonaws.com", ["ecs:RunTask"], "run an ECS task as"),
            ("cloudformation.amazonaws.com", ["cloudformation:CreateStack"], "create a CloudFormation stack that runs as"),
            ("glue.amazonaws.com", ["glue:CreateDevEndpoint"], "create a Glue endpoint that runs as"),
            ("codebuild.amazonaws.com", ["codebuild:CreateProject", "codebuild:StartBuild"], "run a CodeBuild job as"),
            ("sagemaker.amazonaws.com", ["sagemaker:CreateNotebookInstance"], "start a SageMaker notebook as"),
        ]
        let roles = nodes.values.filter { $0.kind == "role" }
        let users = nodes.values.filter { $0.kind == "user" }
        for p in nodes.values {
            if IAMEval.isAdmin(p) { edge(p, admin, "already has full administrator rights", false); continue }
            // Rewrite its own permissions
            let selfMods: [(String, String)] = p.kind == "user"
                ? [("iam:AttachUserPolicy", p.arn), ("iam:PutUserPolicy", p.arn)] + p.groups.flatMap { g in [("iam:AttachGroupPolicy", groups[g]?.arn ?? ""), ("iam:PutGroupPolicy", groups[g]?.arn ?? "")] }
                : [("iam:AttachRolePolicy", p.arn), ("iam:PutRolePolicy", p.arn)]
            for (act, res) in selfMods where !res.isEmpty {
                let (ok, c) = can(p, act, res)
                if ok { edge(p, admin, "give itself admin with \(act)", c); break }
            }
            for pol in p.attachedCustomerPolicies {
                let (ok, c) = can(p, "iam:CreatePolicyVersion", pol)
                if ok { edge(p, admin, "rewrite its own policy \(pol.components(separatedBy: "/").last ?? pol) with iam:CreatePolicyVersion", c); break }
            }
            if p.kind == "user" {
                for g in groups.values where IAMEval.isAdmin(g) {
                    let (ok, c) = can(p, "iam:AddUserToGroup", g.arn)
                    if ok { edge(p, admin, "add itself to the admin group \(g.name)", c); break }
                }
            }
            // Become another user
            for u in users where u.arn != p.arn {
                for act in ["iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"] {
                    let (ok, c) = can(p, act, u.arn)
                    if ok { edge(p, u.arn, "\(act) for user \(u.name)", c); break }
                }
            }
            // Become a role
            for rl in roles where rl.arn != p.arn {
                let (assume, ac) = can(p, "sts:AssumeRole", rl.arn)
                if assume && trusts(rl, principal: p) { edge(p, rl.arn, "assume role \(rl.name)", ac); continue }
                if assume, case let (ok, c) = can(p, "iam:UpdateAssumeRolePolicy", rl.arn), ok {
                    edge(p, rl.arn, "rewrite \(rl.name)'s trust policy, then assume it", c || ac); continue
                }
                let (pass, pc) = can(p, "iam:PassRole", rl.arn)
                if pass {
                    let svc = trustedServices(rl)
                    if let s = services.first(where: { s in svc.contains(s.0) && s.1.allSatisfy { can(p, $0).0 } }) {
                        edge(p, rl.arn, "\(s.2) \(rl.name) (iam:PassRole)", pc); continue
                    }
                }
                if rl.instanceProfile, case let (ok, c) = can(p, "ssm:SendCommand"), ok {
                    edge(p, rl.arn, "run commands on an EC2 instance using \(rl.name) (ssm:SendCommand)", c); continue
                }
            }
            for (fn, roleArn) in fnRoles where roleArn != p.arn && nodes[roleArn] != nil {
                let (ok, c) = can(p, "lambda:UpdateFunctionCode", fn)
                if ok { edge(p, roleArn, "replace the code of \(fn.components(separatedBy: ":").last ?? fn), which runs as \(nodes[roleArn]!.name)", c) }
            }
        }

        // Footholds an attacker can get
        var entries: [(IAMPrincipal, String, Severity)] = []
        for rl in roles {
            let fed = rl.trust.flatMap { IAMEval.list(($0["Principal"] as? J)?["Federated"]) }
            let condText = rl.trust.map { "\($0["Condition"] ?? "")" }.joined()
            if fed.contains("cognito-identity.amazonaws.com") {
                entries.append(condText.contains("unauthenticated") ? (rl, "anyone using the app, without logging in (Cognito guest role)", .critical)
                                                                   : (rl, "any logged-in app user (Cognito authenticated role)", .critical))
            } else if fed.contains(where: { $0.contains("token.actions.githubusercontent.com") }) {
                entries.append((rl, "a GitHub Actions workflow (OIDC role)", condText.contains(":sub") ? .high : .critical))
            } else if rl.trust.contains(where: { IAMEval.list(($0["Principal"] as? J)?["AWS"]).contains("*") && $0["Condition"] == nil }) {
                entries.append((rl, "anyone with any AWS account (trust policy allows *)", .critical))
            } else if trustedServices(rl).contains("lambda.amazonaws.com"), fnRoles.contains(where: { $0.1 == rl.arn }) {
                entries.append((rl, "code running in one of your Lambda functions (e.g. after an injection bug)", .high))
            } else if rl.instanceProfile {
                entries.append((rl, "an app on EC2 (e.g. via SSRF to instance metadata)", .high))
            }
        }
        for u in users { entries.append((u, "anyone who gets \(u.name)'s access key or password", .high)) }

        // Shortest path from each foothold to admin (BFS)
        func path(from start: String) -> [(String, IAMEdge)]? {
            var prev: [String: (String, IAMEdge)] = [:]
            var seen: Set<String> = [start], queue = [start]
            while !queue.isEmpty {
                let cur = queue.removeFirst()
                for e in edges[cur] ?? [] where !seen.contains(e.to) {
                    seen.insert(e.to); prev[e.to] = (cur, e)
                    if e.to == admin {
                        var out: [(String, IAMEdge)] = []
                        var n = admin
                        while let (p, ed) = prev[n] { out.insert((p, ed), at: 0); n = p }
                        return out
                    }
                    queue.append(e.to)
                }
            }
            return nil
        }
        out.account = account
        out.nodes = nodes
        // Vendors / other AWS accounts that can assume your roles
        for rl in roles {
            let accts = rl.trust.filter { $0.s("Effect") == "Allow" }.flatMap { IAMEval.list(($0["Principal"] as? J)?["AWS"]) }
                .compactMap { $0.firstMatch(#"\d{12}"#) }.filter { $0 != account }
            if !accts.isEmpty { out.externalTrust.append((rl, Array(Set(accts)).sorted())) }
        }
        // App-facing footholds that can run paid AI models
        for (p, who, _) in entries where IAMEval.allows(p, "bedrock:InvokeModel", "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude").0 {
            out.aiInvoke.append((p, who))
        }
        out.edgeCount = edges.values.reduce(0) { $0 + $1.count }
        out.entryCount = entries.count
        for (p, who, sev) in entries.sorted(by: { $0.2 < $1.2 }) {
            guard let hops = path(from: p.arn) else { continue }
            if hops.count == 1, p.kind == "user", hops[0].1.how.hasPrefix("already has") { continue }   // existing admin users are reported by the IAM checks
            out.paths.append((p, who, sev, hops))
        }
        return out
    }
}
