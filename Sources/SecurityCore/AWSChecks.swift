import Foundation

// AWS cloud posture checks through the AWS CLI (read-only Describe/List/Get calls).
// Uses whatever the CLI is configured with: profiles, SSO, env vars. CIS AWS + AWS FSBP.

struct AWSError: Error {
    var code: String
    var message: String
    var isPermission: Bool {
        ["AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError",
         "AuthorizationErrorException"].contains(code)
    }
    var isSkippable: Bool {
        ["OptInRequired", "SubscriptionRequiredException", "UnrecognizedClientException", "InvalidClientTokenId",
         "InvalidAccessException", "EndpointConnectionError"].contains(code)
    }
}

final class AWSCLI: @unchecked Sendable {
    let exe: String
    let profile: String

    init?(profile: String) {
        guard let exe = Shell.which("aws") else { return nil }
        self.exe = exe
        self.profile = profile
    }

    func call(_ svc: String, _ op: String, _ args: [String] = [], region: String? = nil) async throws -> J {
        var a = [svc, op] + args + ["--output", "json", "--no-cli-pager"]
        if let region { a += ["--region", region] }
        if !profile.isEmpty { a += ["--profile", profile] }
        let r = await Shell.run(exe, a, timeout: 180)
        if r.status != 0 {
            let err = r.stderr.trimmed
            let code = err.firstMatch(#"(?<=An error occurred \()[A-Za-z0-9.]+(?=\))"#)
                ?? (err.contains("Could not connect to the endpoint") ? "EndpointConnectionError" : "CLIError")
            throw AWSError(code: code, message: String(err.prefix(400)))
        }
        if r.stdout.isEmpty { return [:] }
        return (try? JSONSerialization.jsonObject(with: r.stdout)) as? J ?? [:]
    }
}

final class AWSScanner: @unchecked Sendable {
    let r: Reporter
    let cli: AWSCLI
    let regionsCfg: [String]
    private let lock = NSLock()
    private var account = ""
    private var credReport: [[String: String]]?
    private var publicBuckets: [String] = []
    private var cfOriginsCache: [String: [String]]?
    private var primaryRegion = "us-east-1"

    /// Synchronous lock helper (NSLock.lock() can't be called directly from async code).
    @discardableResult
    func locked<T>(_ body: () -> T) -> T { lock.lock(); defer { lock.unlock() }; return body() }

    init(reporter: Reporter, cli: AWSCLI, regions: [String]) {
        r = reporter
        self.cli = cli
        regionsCfg = regions.map { $0.trimmed }.filter { !$0.isEmpty }
    }

    func add(_ id: String, _ title: String, _ sev: Severity, _ res: String = "", ev: String = "", fix: String = "",
             refs: [String] = [Refs.cisAWS]) {
        r.add(Finding(id, title, sev, .aws, resource: res, evidence: ev, fix: fix, refs: refs))
    }

    /// With scope patterns set, resources that belong to other projects only get the cheap checks
    /// (their findings are hidden anyway) - this skips most per-resource CLI calls in shared accounts.
    var scoped: Bool { !r.scoper.patterns.isEmpty }
    func isOther(_ rid: String) -> Bool {
        scoped && r.scoper.classify(Finding("aws.probe", "", .info, .aws, resource: rid)) == .other
    }
    func isMine(_ rid: String) -> Bool {
        !scoped || r.scoper.classify(Finding("aws.probe", "", .info, .aws, resource: rid)) == .project
    }

    func aws(_ svc: String, _ op: String, _ args: [String] = [], _ region: String? = nil) async throws -> J {
        try await cli.call(svc, op, args, region: region)
    }

    /// Like `aws` but returns nil instead of throwing (for optional per-resource lookups).
    func tryAWS(_ svc: String, _ op: String, _ args: [String] = [], _ region: String? = nil) async -> J? {
        try? await cli.call(svc, op, args, region: region)
    }

    func guarded(_ name: String, _ body: () async throws -> Void) async {
        do { try await body() } catch let e as AWSError {
            if e.isPermission {
                add("aws.permission.\(name)", "Couldn't run the '\(name)' check (permission denied)", .info,
                    ev: e.message, fix: "Attach the AWS managed policies SecurityAudit and ViewOnlyAccess to the scanning identity.")
            } else if e.isSkippable {
                r.note("skip \(name): \(e.code)")
            } else {
                r.note("error in \(name): \(e.code) \(e.message.prefix(160))")
            }
        } catch {
            r.note("error in \(name): \(error)")
        }
    }

    // MARK: entry

    func run(from p0: Double, to p1: Double) async {
        r.stage("AWS · checking credentials", p0)
        let ident: J
        do { ident = try await aws("sts", "get-caller-identity") } catch let e as AWSError {
            add("aws.setup", "No usable AWS credentials, so the AWS checks were skipped", .info, ev: e.message,
                fix: "Configure the AWS CLI (`aws configure --profile <name>` or `aws sso login --profile <name>`) and set that profile on the project.")
            return
        } catch { return }
        account = ident.s("Account")
        r.note("AWS: authenticated as \(ident.s("Arn"))")
        if ident.s("Arn").hasSuffix(":root") {
            add("aws.scan.root", "Scanner is running with ROOT credentials", .high, ident.s("Arn"),
                fix: "Never use root day to day. Create an audit role with SecurityAudit + ViewOnlyAccess.")
        }
        var regions = regionsCfg
        if regions.isEmpty { regions = await enabledRegions() }
        primaryRegion = regions.contains("us-east-1") ? "us-east-1" : (regions.first ?? "us-east-1")
        r.note("AWS: regions \(regions.joined(separator: ", "))")

        let global: [(String, () async throws -> Void)] = [
            ("iam_root", iamRoot), ("iam_users", iamUsers), ("iam_password_policy", iamPasswordPolicy),
            ("iam_policies", iamPolicies), ("iam_roles_trust", iamRolesTrust), ("iam_escalation_graph", iamEscalation),
            ("cloudfront", cloudfront), ("s3", s3), ("s3_account_pab", s3AccountPAB),
            ("route53_takeover", route53Takeover), ("cloudtrail", cloudtrail),
        ]
        let regional: [(String, (String) async throws -> Void)] = [
            ("guardduty", guardduty), ("securityhub", securityhub), ("access_analyzer", accessAnalyzer),
            ("config", configRecorder), ("ec2_sg", ec2SecurityGroups), ("ec2_instances", ec2Instances),
            ("ebs", ebs), ("rds", rds), ("lambda", lambdas), ("apigw_rest", apigwREST), ("apigw_http", apigwHTTP),
            ("appsync", appsync), ("cognito_userpools", cognitoUserPools), ("cognito_identity", cognitoIdentity),
            ("dynamodb", dynamodb), ("secrets", secrets), ("kms", kms), ("elb", elb), ("ecr", ecr),
            ("sns_sqs", snsSQS), ("acm", acm), ("opensearch", opensearch),
        ]
        let total = Double(global.count + regional.count * regions.count)
        var done = 0.0
        for (name, fn) in global {
            if r.cancelled { return }
            r.stage("AWS · \(name)", p0 + (p1 - p0) * done / total)
            await guarded(name, fn)
            done += 1
        }
        let jobs = regions.flatMap { reg in regional.map { (reg, $0.0, $0.1) } }
        let counter = Counter()
        await forEachConcurrently(jobs, limit: 4) { [self] (reg, name, fn) in
            if r.cancelled { return }
            await guarded("\(name)@\(reg)") { try await fn(reg) }
            let n = counter.increment()
            r.stage("AWS · \(reg) · \(name)", p0 + (p1 - p0) * (done + Double(n)) / total)
        }
    }

    func enabledRegions() async -> [String] {
        guard let j = await tryAWS("ec2", "describe-regions", [], "us-east-1") else { return ["us-east-1"] }
        return j.a("Regions").map { $0.s("RegionName") }.sorted()
    }

    // MARK: IAM

    func credentialReport() async throws -> [[String: String]] {
        if let c = locked({ credReport }) { return c }
        for _ in 0..<10 {
            let st = try await aws("iam", "generate-credential-report")
            if st.s("State") == "COMPLETE" { break }
            try await Task.sleep(nanoseconds: 2_000_000_000)
        }
        let j = try await aws("iam", "get-credential-report")
        let raw = Data(base64Encoded: j.s("Content")).map { String(decoding: $0, as: UTF8.self) } ?? j.s("Content")
        var lines = raw.split(separator: "\n").map(String.init)
        guard !lines.isEmpty else { return [] }
        let header = lines.removeFirst().split(separator: ",", omittingEmptySubsequences: false).map(String.init)
        let rows = lines.map { line -> [String: String] in
            let cols = line.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
            var row: [String: String] = [:]
            for (i, h) in header.enumerated() where i < cols.count { row[h] = cols[i] }
            return row
        }
        locked { credReport = rows }
        return rows
    }

    func iamRoot() async throws {
        let summ = try await aws("iam", "get-account-summary").d("SummaryMap")
        if summ.i("AccountMFAEnabled") != 1 {
            add("aws.iam.root_mfa", "Root account has no MFA", .critical, "root",
                fix: "Enable a hardware key or passkey MFA on the root user (IAM > Security credentials).",
                refs: [Refs.cisAWS, "https://docs.aws.amazon.com/IAM/latest/UserGuide/enable-mfa-for-root.html"])
        } else {
            add("aws.iam.root_mfa", "Root account MFA enabled", .pass, "root")
        }
        if (summ.i("AccountAccessKeysPresent") ?? 0) > 0 {
            add("aws.iam.root_keys", "Root account has access keys", .critical, "root",
                fix: "Delete root access keys. Use IAM roles / Identity Center for programmatic access.")
        }
        if let root = try await credentialReport().first(where: { $0["user"] == "<root_account>" }),
           let last = parseDate(root["password_last_used"]), daysSince(last) < 30 {
            add("aws.iam.root_recent_use", "Root account used in the last 30 days", .medium, "root",
                ev: "password_last_used=\(root["password_last_used"] ?? "")",
                fix: "Reserve root for the few tasks that need it; use an admin role via IAM Identity Center.")
        }
    }

    func iamUsers() async throws {
        for u in try await credentialReport() where u["user"] != "<root_account>" {
            let name = u["user"] ?? "?"
            if u["password_enabled"] == "true" && u["mfa_active"] != "true" {
                add("aws.iam.user_mfa", "Console user without MFA", .high, name,
                    fix: "Require MFA for every console user, or move people to IAM Identity Center (SSO).")
            }
            for k in ["1", "2"] where u["access_key_\(k)_active"] == "true" {
                let rot = u["access_key_\(k)_last_rotated"] ?? ""
                let age = parseDate(rot).map(daysSince) ?? 0
                if age > 90 {
                    add("aws.iam.key_age", "Access key \(k) older than 90 days (\(age)d)", .medium, name, ev: "last_rotated=\(rot)",
                        fix: "Rotate it - or better, replace long-lived keys with roles (OIDC for CI, instance/Lambda roles, SSO for people).")
                }
                let used = u["access_key_\(k)_last_used_date"] ?? "N/A"
                if ["N/A", "no_information"].contains(used) && age > 30 {
                    add("aws.iam.key_unused", "Active access key \(k) never used", .medium, name,
                        fix: "Deactivate and delete unused keys - they're pure attack surface.")
                }
            }
            if u["password_enabled"] == "true", let last = parseDate(u["password_last_used"]), daysSince(last) > 90 {
                add("aws.iam.stale_user", "Console user inactive for more than 90 days", .low, name, fix: "Disable console access for dormant users.")
            }
        }
        let users = try await aws("iam", "list-users").a("Users").map { $0.s("UserName") }
        await forEachConcurrently(users, limit: 6) { [self] user in
            guard let j = await tryAWS("iam", "list-attached-user-policies", ["--user-name", user]) else { return }
            if j.a("AttachedPolicies").contains(where: { $0.s("PolicyName") == "AdministratorAccess" }) {
                add("aws.iam.user_admin", "IAM user has AdministratorAccess attached directly", .high, user,
                    fix: "Grant admin through a role assumed with MFA, not directly on a user. Apply least privilege.")
            }
        }
    }

    func iamPasswordPolicy() async throws {
        let p: J
        do { p = try await aws("iam", "get-account-password-policy").d("PasswordPolicy") } catch let e as AWSError where e.code == "NoSuchEntity" {
            add("aws.iam.password_policy", "No IAM password policy set", .medium, "account",
                fix: "Set a password policy: minimum length 14, reuse prevention 24.")
            return
        }
        var issues: [String] = []
        if (p.i("MinimumPasswordLength") ?? 0) < 14 { issues.append("min length \(p.i("MinimumPasswordLength") ?? 0) (<14)") }
        if (p.i("PasswordReusePrevention") ?? 0) < 24 { issues.append("reuse prevention < 24") }
        if !issues.isEmpty {
            add("aws.iam.password_policy", "Weak IAM password policy", .low, "account", ev: issues.joined(separator: "; "),
                fix: "Raise minimum length to 14+ and reuse prevention to 24.")
        }
    }

    func iamPolicies() async throws {
        let pols = try await aws("iam", "list-policies", ["--scope", "Local", "--only-attached"]).a("Policies")
        await forEachConcurrently(pols, limit: 6) { [self] pol in
            guard let v = await tryAWS("iam", "get-policy-version", ["--policy-arn", pol.s("Arn"), "--version-id", pol.s("DefaultVersionId")])
            else { return }
            for st in statements(v.d("PolicyVersion")["Document"]) where st.s("Effect") == "Allow" {
                let acts = st.strings("Action"), res = st.strings("Resource")
                let name = pol.s("PolicyName")
                if acts.contains("*") && res.contains("*") {
                    add("aws.iam.star_policy", "Customer policy grants *:* (full admin)", .high, name, ev: jsonString(st),
                        fix: "Scope actions and resources to what the workload actually needs.")
                } else if res.contains("*"), acts.contains(where: { $0.hasSuffix(":*") }) {
                    add("aws.iam.service_star", "Customer policy grants service-wide wildcard (\(acts.filter { $0.hasSuffix(":*") }.joined(separator: ", "))) on all resources",
                        .medium, name, ev: jsonString(st), fix: "Replace service:* with specific actions and restrict Resource ARNs.")
                }
                if acts.contains("iam:PassRole") && res.contains("*") {
                    add("aws.iam.passrole", "iam:PassRole on * (privilege escalation path)", .high, name, ev: jsonString(st),
                        fix: "Restrict PassRole to specific role ARNs.",
                        refs: ["https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"])
                }
            }
        }
    }

    func iamRolesTrust() async throws {
        let roles = try await aws("iam", "list-roles").a("Roles").filter { !$0.s("Path").hasPrefix("/aws-service-role/") }
        for role in roles {
            let name = role.s("RoleName")
            for st in statements(role["AssumeRolePolicyDocument"]) where st.s("Effect") == "Allow" {
                let pr = st["Principal"]
                let awsP: [String] = (pr as? J)?.strings("AWS") ?? ((pr as? String).map { [$0] } ?? [])
                let fed: [String] = (pr as? J)?.strings("Federated") ?? []
                let cond = st.d("Condition")
                if awsP.contains("*") && cond.isEmpty {
                    add("aws.iam.role_trust_star", "Role can be assumed by ANY AWS principal", .critical, name, ev: jsonString(st),
                        fix: "Restrict the trust policy Principal to specific accounts/roles.")
                }
                if fed.contains(where: { $0.contains("token.actions.githubusercontent.com") }),
                   !jsonString(cond, max: 4000).contains("token.actions.githubusercontent.com:sub") {
                    add("aws.iam.github_oidc", "GitHub OIDC role doesn't restrict the 'sub' claim", .critical, name, ev: jsonString(cond),
                        fix: "Add a StringLike condition on token.actions.githubusercontent.com:sub = repo:<org>/<repo>:*. Without it, ANY GitHub repo can assume this role.",
                        refs: ["https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-amazon-web-services"])
                }
                if fed.contains(where: { $0.contains("cognito-identity.amazonaws.com") }),
                   jsonString(cond, max: 4000).contains("unauthenticated") {
                    let att = await tryAWS("iam", "list-attached-role-policies", ["--role-name", name])?.a("AttachedPolicies").map { $0.s("PolicyName") } ?? []
                    let inl = await tryAWS("iam", "list-role-policies", ["--role-name", name])?.strings("PolicyNames") ?? []
                    add("aws.cognito.unauth_role", "Cognito guest (unauthenticated) role exists - review its permissions", .medium, name,
                        ev: "attached=\(att) inline=\(inl)",
                        fix: "Anyone with the identity pool ID (it ships in the app) gets these AWS credentials. Keep them minimal or disable guest access.",
                        refs: ["https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html"])
                }
            }
        }
    }

    // MARK: S3

    func cfOrigins() async -> [String: [String]] {
        if let c = locked({ cfOriginsCache }) { return c }
        var m: [String: [String]] = [:]
        if let j = await tryAWS("cloudfront", "list-distributions", [], "us-east-1") {
            for d in j.d("DistributionList").a("Items") {
                for o in d.d("Origins").a("Items") { m[o.s("DomainName").lowercased(), default: []].append(d.s("Id")) }
            }
        }
        locked { cfOriginsCache = m }
        return m
    }

    func s3() async throws {
        let buckets = try await aws("s3api", "list-buckets").a("Buckets").map { $0.s("Name") }
        r.note("AWS: \(buckets.count) S3 buckets")
        let origins = await cfOrigins()
        await forEachConcurrently(buckets, limit: 6) { [self] b in
            let loc = await tryAWS("s3api", "get-bucket-location", ["--bucket", b])?.str("LocationConstraint") ?? "us-east-1"
            let reg = loc.isEmpty ? "us-east-1" : loc
            var name = b
            if !isMine(name) {
                let tags = await tryAWS("s3api", "get-bucket-tagging", ["--bucket", b], reg)?.a("TagSet") ?? []
                name += owner(tags)
            }
            let light = isOther(name)
            let cfIDs = Set(origins.filter { $0.key.hasPrefix(b.lowercased() + ".s3") }.flatMap { $0.value }).sorted()
            let isPublic = await tryAWS("s3api", "get-bucket-policy-status", ["--bucket", b], reg)?.d("PolicyStatus").b("IsPublic") ?? false
            let pab = await tryAWS("s3api", "get-public-access-block", ["--bucket", b], reg)?.d("PublicAccessBlockConfiguration")
            let pabOK = pab.map { !$0.isEmpty && $0.values.allSatisfy { ($0 as? Bool) == true || ($0 as? NSNumber)?.boolValue == true } } ?? false
            if isPublic {
                locked { publicBuckets.append(b) }
                add("aws.s3.public_policy", "S3 bucket policy makes the bucket PUBLIC", .critical, name,
                    ev: cfIDs.isEmpty ? "No CloudFront distribution uses this bucket as an origin."
                        : "Already a CloudFront origin (\(cfIDs.joined(separator: ", "))) - clients may still use direct S3 URLs.",
                    fix: "Serve it through CloudFront with Origin Access Control and make the bucket private. CHECK FIRST whether shipped app versions or websites load objects straight from s3.amazonaws.com URLs. If they do, locking the bucket breaks them, so do it in stages: (1) ship a build that only uses CloudFront URLs; (2) enforce a minimum app version / force update; (3) once old versions are gone, remove the public statement and enable Block Public Access. Change the policy in the stack that owns the bucket.",
                    refs: [Refs.fsbp, "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-s3.html"])
            }
            if light { return }
            if let acl = await tryAWS("s3api", "get-bucket-acl", ["--bucket", b], reg) {
                for g in acl.a("Grants") {
                    let uri = g.d("Grantee").s("URI")
                    if uri.hasSuffix("/AllUsers") || uri.hasSuffix("/AuthenticatedUsers") {
                        let perm = g.s("Permission")
                        add("aws.s3.public_acl", "S3 bucket ACL grants \(perm) to \(uri.components(separatedBy: "/").last ?? uri)",
                            ["WRITE", "FULL_CONTROL"].contains(perm) ? .critical : .high, name,
                            fix: "Set Object Ownership to 'Bucket owner enforced' (disables ACLs) and enable Block Public Access.")
                    }
                }
            }
            if !pabOK && !isPublic {
                add("aws.s3.bucket_pab", "Bucket-level Block Public Access not fully enabled", .low, name,
                    fix: "Enable all Block Public Access settings on the bucket.")
            }
            if let v = await tryAWS("s3api", "get-bucket-versioning", ["--bucket", b], reg), v.s("Status") != "Enabled" {
                add("aws.s3.versioning", "Bucket versioning off (no recovery from deletion or ransomware)", .low, name,
                    fix: "Enable versioning (plus a lifecycle rule to expire old versions) on buckets holding user content.")
            }
            let pol = await tryAWS("s3api", "get-bucket-policy", ["--bucket", b], reg)?.str("Policy")
            let tls = statements(pol.flatMap(parseJSON)).contains {
                $0.s("Effect") == "Deny" && jsonString($0.d("Condition"), max: 4000).contains("aws:SecureTransport")
            }
            if !tls {
                add("aws.s3.tls_only", "Bucket policy doesn't enforce TLS (aws:SecureTransport)", .low, name,
                    fix: "Add a Deny statement for requests where aws:SecureTransport is false.")
            }
            if let cors = await tryAWS("s3api", "get-bucket-cors", ["--bucket", b], reg) {
                for rule in cors.a("CORSRules") where rule.strings("AllowedOrigins").contains("*")
                    && !Set(rule.strings("AllowedMethods")).isDisjoint(with: ["PUT", "POST", "DELETE"]) {
                    add("aws.s3.cors_write", "S3 CORS allows write methods from any origin", .medium, name, ev: jsonString(rule),
                        fix: "Restrict AllowedOrigins to your domains.")
                }
            }
        }
    }

    func s3AccountPAB() async throws {
        var ev = "not configured"
        do {
            let cfg = try await aws("s3control", "get-public-access-block", ["--account-id", account], "us-east-1").d("PublicAccessBlockConfiguration")
            if !cfg.isEmpty && cfg.values.allSatisfy({ ($0 as? NSNumber)?.boolValue == true }) {
                add("aws.s3.account_pab", "S3 account-level Block Public Access fully enabled", .pass, "account")
                return
            }
            ev = jsonString(cfg)
        } catch let e as AWSError where e.code.contains("NoSuchPublicAccessBlockConfiguration") {}
        let pub = locked { publicBuckets.sorted() }
        if !pub.isEmpty { ev += " · currently public buckets: \(pub.joined(separator: ", "))" }
        add("aws.s3.account_pab", "S3 account-level Block Public Access not fully enabled", .high, "account", ev: ev,
            fix: (pub.isEmpty ? "No bucket is public right now, so this is safe to enable. "
                  : "Turning this on immediately cuts off public access to: \(pub.joined(separator: ", ")). Resolve those buckets first, then enable it. ")
                + "Enable all four settings at the account level so a future mistake can't expose a bucket.")
    }

    // MARK: Logging & detection

    func cloudtrail() async throws {
        let trails = try await aws("cloudtrail", "describe-trails", ["--include-shadow-trails"], primaryRegion).a("trailList")
        let multi = trails.filter { $0.b("IsMultiRegionTrail") }
        if multi.isEmpty {
            add("aws.cloudtrail.multiregion", "No multi-region CloudTrail trail", .high, "account",
                fix: "Create one multi-region trail logging to a locked-down S3 bucket. Without it you can't investigate an incident.")
            return
        }
        for t in multi {
            let home = t.s("HomeRegion").isEmpty ? primaryRegion : t.s("HomeRegion")
            let st = await tryAWS("cloudtrail", "get-trail-status", ["--name", t.s("TrailARN")], home)
            if st?.b("IsLogging") == false {
                add("aws.cloudtrail.logging", "CloudTrail trail exists but isn't logging", .high, t.s("Name"), fix: "Start logging on the trail.")
            } else {
                add("aws.cloudtrail.multiregion", "Multi-region CloudTrail is logging", .pass, t.s("Name"))
            }
            if !t.b("LogFileValidationEnabled") {
                add("aws.cloudtrail.validation", "CloudTrail log file validation off", .low, t.s("Name"), fix: "Enable log file integrity validation.")
            }
        }
    }

    func guardduty(_ region: String) async throws {
        let ids = try await aws("guardduty", "list-detectors", [], region).strings("DetectorIds")
        guard let det = ids.first else {
            add("aws.guardduty", "GuardDuty not enabled", .medium, region,
                fix: "Enable GuardDuty (cheap for small accounts; detects credential theft, crypto-mining, recon).")
            return
        }
        let crit = #"{"Criterion":{"service.archived":{"Eq":["false"]},"severity":{"Gte":4}}}"#
        let fids = try await aws("guardduty", "list-findings", ["--detector-id", det, "--finding-criteria", crit, "--max-items", "50"], region).strings("FindingIds")
        guard !fids.isEmpty else { return }
        let fs = try await aws("guardduty", "get-findings", ["--detector-id", det, "--finding-ids"] + fids, region).a("Findings")
        for f in fs {
            let sv = Double(f.s("Severity")) ?? 4
            let sev: Severity = sv >= 8 ? .critical : sv >= 7 ? .high : sv >= 4 ? .medium : .low
            add("aws.guardduty.finding", "GuardDuty: \(f.s("Title"))", sev, "\(region) · \(f.d("Resource").s("ResourceType"))",
                ev: String(f.s("Description").prefix(400)), fix: "Investigate in the GuardDuty console; archive it once resolved.",
                refs: ["https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html"])
        }
    }

    func securityhub(_ region: String) async throws {
        guard region == primaryRegion else { return }
        do { _ = try await aws("securityhub", "describe-hub", [], region) } catch let e as AWSError
            where ["InvalidAccessException", "ResourceNotFoundException"].contains(e.code) {
            add("aws.securityhub", "Security Hub not enabled", .low, region,
                fix: "Optional: enable Security Hub with AWS Foundational Security Best Practices for continuous monitoring.")
        }
    }

    func accessAnalyzer(_ region: String) async throws {
        let an = try await aws("accessanalyzer", "list-analyzers", ["--type", "ACCOUNT"], region).a("analyzers")
        guard let arn = an.first?.s("arn") else {
            if region == primaryRegion {
                add("aws.accessanalyzer", "IAM Access Analyzer not enabled", .low, region,
                    fix: "Enable IAM Access Analyzer (free) - it flags resources shared outside your account.")
            }
            return
        }
        let fs = try await aws("accessanalyzer", "list-findings", ["--analyzer-arn", arn, "--filter", #"{"status":{"eq":["ACTIVE"]}}"#], region).a("findings")
        for f in fs {
            let pub = f.b("isPublic")
            let principal = jsonString(f.d("principal"), max: 2000)
            if principal.contains("cognito-identity.amazonaws.com") {
                add("aws.accessanalyzer.cognito", "\(f.s("resourceType")) trusted by Cognito identity pools (expected)", .info, f.s("resource"),
                    ev: principal, fix: "Normal for Cognito identity pools. Make sure the trust policy pins cognito-identity.amazonaws.com:aud to your pool ID and amr to authenticated/unauthenticated.")
                continue
            }
            add("aws.accessanalyzer.external", "\(f.s("resourceType")) shared \(pub ? "PUBLICLY" : "outside the account")", pub ? .high : .medium,
                f.s("resource"), ev: jsonString(f.d("principal")), fix: "Confirm this access is intended; otherwise tighten the resource policy.")
        }
    }

    func configRecorder(_ region: String) async throws {
        guard region == primaryRegion else { return }
        if try await aws("configservice", "describe-configuration-recorders", [], region).a("ConfigurationRecorders").isEmpty {
            add("aws.config", "AWS Config not recording", .info, region, fix: "Optional: enable AWS Config for resource change history (adds cost).")
        }
    }

    // MARK: Compute & network

    func ec2SecurityGroups(_ region: String) async throws {
        var attached = Set<String>()
        for eni in try await aws("ec2", "describe-network-interfaces", [], region).a("NetworkInterfaces") {
            for g in eni.a("Groups") { attached.insert(g.s("GroupId")) }
        }
        for sg in try await aws("ec2", "describe-security-groups", [], region).a("SecurityGroups") {
            let inUse = attached.contains(sg.s("GroupId"))
            let res = "\(region) · \(sg.s("GroupId")) (\(sg.s("GroupName")))\(owner(sg.a("Tags")))" + (inUse ? "" : " · unattached")
            for perm in sg.a("IpPermissions") {
                let open = perm.a("IpRanges").contains { $0.s("CidrIp") == "0.0.0.0/0" } || perm.a("Ipv6Ranges").contains { $0.s("CidrIpv6") == "::/0" }
                guard open else { continue }
                let lo = perm.i("FromPort") ?? 0, hi = perm.i("ToPort") ?? 65535
                let all = perm.s("IpProtocol") == "-1" || (lo == 0 && hi == 65535)
                let hits = all ? [(0, "ALL ports")] : riskyPorts.filter { lo <= $0.0 && $0.0 <= hi }
                guard !hits.isEmpty else { continue }
                let labels = hits.map { $0.0 == 0 ? $0.1 : "\($0.1) (\($0.0))" }
                if !inUse {
                    add("aws.ec2.sg_unused_open", "Unused security group allows \(labels.joined(separator: ", ")) from the internet", .low, res,
                        ev: "Not attached to any network interface, so nothing is exposed today - but whoever attaches it later exposes that port.",
                        fix: "Delete the unused security group (safe: nothing uses it), or remove the 0.0.0.0/0 rule.")
                } else if all {
                    add("aws.ec2.sg_all_open", "Security group open to the internet on ALL ports (in use)", .critical, res,
                        fix: "Restrict ingress to required ports (usually 443 only, via a load balancer).")
                } else {
                    for (port, svc) in hits {
                        add("aws.ec2.sg_risky_port", "\(svc) (port \(port)) open to the internet (in use)",
                            [2375, 6379, 27017, 9200, 11211].contains(port) ? .critical : .high, res,
                            fix: "Close \(port) to 0.0.0.0/0. Use SSM Session Manager instead of SSH/RDP; keep databases in private subnets.")
                    }
                }
            }
        }
    }

    func ec2Instances(_ region: String) async throws {
        for res in try await aws("ec2", "describe-instances", [], region).a("Reservations") {
            for i in res.a("Instances") where i.d("State").s("Name") != "terminated" {
                let id = "\(region) · \(i.s("InstanceId"))\(owner(i.a("Tags")))"
                if i.d("MetadataOptions").s("HttpTokens") != "required" {
                    add("aws.ec2.imdsv1", "EC2 instance allows IMDSv1 (SSRF can steal its credentials)", .high, id,
                        fix: "Require IMDSv2: `aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required`.")
                }
                if i.has("PublicIpAddress") {
                    add("aws.ec2.public_ip", "EC2 instance has a public IP", .info, id, ev: i.s("PublicIpAddress"),
                        fix: "Prefer private subnets behind a load balancer or CloudFront; check only the intended ports are exposed.")
                }
            }
        }
        if let e = await tryAWS("ec2", "get-ebs-encryption-by-default", [], region), !e.b("EbsEncryptionByDefault") {
            add("aws.ec2.ebs_default_enc", "EBS encryption by default is off", .low, region, fix: "Enable EBS encryption by default in this region.")
        }
    }

    func ebs(_ region: String) async throws {
        let snaps = try await aws("ec2", "describe-snapshots", ["--owner-ids", "self"], region).a("Snapshots")
        await forEachConcurrently(snaps, limit: 6) { [self] s in
            let id = s.s("SnapshotId")
            if let a = await tryAWS("ec2", "describe-snapshot-attribute", ["--snapshot-id", id, "--attribute", "createVolumePermission"], region),
               a.a("CreateVolumePermissions").contains(where: { $0.s("Group") == "all" }) {
                add("aws.ebs.public_snapshot", "EBS snapshot is PUBLIC", .critical, "\(region) · \(id)",
                    fix: "Remove the 'all' createVolumePermission now and turn on 'Block public access for EBS snapshots'.")
            }
        }
    }

    func rds(_ region: String) async throws {
        for db in try await aws("rds", "describe-db-instances", [], region).a("DBInstances") {
            let id = "\(region) · \(db.s("DBInstanceIdentifier"))\(owner(db.a("TagList")))"
            if db.b("PubliclyAccessible") {
                add("aws.rds.public", "RDS instance is publicly accessible", .high, id, fix: "Set PubliclyAccessible=false and keep the DB in private subnets.")
            }
            if !db.b("StorageEncrypted") {
                add("aws.rds.encryption", "RDS storage not encrypted", .medium, id, fix: "Encrypt at rest (snapshot -> encrypted copy -> restore).")
            }
            if (db.i("BackupRetentionPeriod") ?? 0) < 7 {
                add("aws.rds.backups", "RDS backup retention \(db.i("BackupRetentionPeriod") ?? 0) days (<7)", .low, id, fix: "Keep backups for at least 7 days.")
            }
            if !db.b("DeletionProtection") {
                add("aws.rds.deletion", "RDS deletion protection off", .low, id, fix: "Enable deletion protection on production databases.")
            }
        }
        for s in try await aws("rds", "describe-db-snapshots", ["--snapshot-type", "manual"], region).a("DBSnapshots") {
            let sid = s.s("DBSnapshotIdentifier")
            if let a = await tryAWS("rds", "describe-db-snapshot-attributes", ["--db-snapshot-identifier", sid], region),
               a.d("DBSnapshotAttributesResult").a("DBSnapshotAttributes").contains(where: { $0.s("AttributeName") == "restore" && $0.strings("AttributeValues").contains("all") }) {
                add("aws.rds.public_snapshot", "RDS snapshot is PUBLIC", .critical, "\(region) · \(sid)", fix: "Remove the public restore permission now.")
            }
        }
    }

    // MARK: Serverless & APIs

    func lambdas(_ region: String) async throws {
        let fns = try await aws("lambda", "list-functions", [], region).a("Functions")
        let origins = await cfOrigins()
        let today = Date()
        await forEachConcurrently(fns, limit: 6) { [self] fn in
            let name = fn.s("FunctionName"), arn = fn.s("FunctionArn")
            var rid = "\(region) · \(name)"
            if !isMine(rid) {
                let tags = await tryAWS("lambda", "list-tags", ["--resource", arn], region)?.d("Tags") ?? [:]
                rid += owner(tags)
            }
            let light = isOther(rid)
            if let rt = fn.str("Runtime"), let dep = lambdaDeprecation[rt] {
                if dep <= today {
                    add("aws.lambda.runtime", "Lambda uses deprecated runtime \(rt) (no security patches since \(dayString(dep)))", .high, rid,
                        fix: "Upgrade the runtime in the stack that owns this function (nodejs24.x / python3.13+), then redeploy. A live change gets reverted on the next deploy.",
                        refs: ["https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html"])
                } else if dep.timeIntervalSince(today) < 120 * 86400 {
                    add("aws.lambda.runtime_soon", "Lambda runtime \(rt) is deprecated on \(dayString(dep))", .low, rid, fix: "Plan the runtime upgrade.")
                }
            }
            for (k, v) in fn.d("Environment").d("Variables") {
                let val = "\(v)"
                if Secrets.highConfidence(val) {
                    add("aws.lambda.env_secret", "Hard-coded credential in Lambda env var '\(k)'", .high, rid, ev: "\(k)=\(val.prefix(6))…",
                        fix: "Move it to Secrets Manager / SSM SecureString and read it at runtime (or delete the variable if the code never reads it). Then rotate it - anyone with lambda:GetFunctionConfiguration could read it.")
                } else if Secrets.isSecretName(k) && Secrets.looksSecret(val) {
                    add("aws.lambda.env_secret_name", "Likely secret value in Lambda env var '\(k)'", .high, rid, ev: "\(k)=<\(val.count) chars, high entropy>",
                        fix: "Move it to Secrets Manager / SSM SecureString and read it at runtime (or delete the variable if the code never reads it). Then rotate it.")
                }
            }
            if light { return }
            // Function URL first: a public URL legitimately needs public permission statements.
            var urls = await tryAWS("lambda", "list-function-url-configs", ["--function-name", name], region)?.a("FunctionUrlConfigs")
            if urls == nil, let one = await tryAWS("lambda", "get-function-url-config", ["--function-name", name], region) { urls = [one] }
            let publicURL = (urls ?? []).first { $0.s("AuthType") == "NONE" }
            var behindCF = false
            if let u = publicURL {
                let host = URL(string: u.s("FunctionUrl"))?.host?.lowercased() ?? "-"
                behindCF = origins.keys.contains(host)
                add("aws.lambda.url_noauth",
                    "Public Lambda Function URL (AuthType NONE)" + (behindCF ? " - also a CloudFront origin, so it can be called directly, skipping CloudFront" : ""),
                    .medium, rid, ev: u.s("FunctionUrl") + (behindCF ? " (CloudFront origin)" : ""),
                    fix: (behindCF
                          ? "Make CloudFront the only caller: set the URL's AuthType to AWS_IAM, add a CloudFront Origin Access Control (type lambda) to that origin, and grant cloudfront.amazonaws.com lambda:InvokeFunctionUrl with an AWS:SourceArn condition for the distribution. "
                          : "If browsers or apps call it directly, it must check auth itself (validate the JWT) and should be throttled - or put it behind API Gateway. If only CloudFront should call it, use AuthType AWS_IAM + CloudFront Origin Access Control. ")
                        + "Do NOT just delete the Principal:* permissions while AuthType is NONE: public URLs need both lambda:InvokeFunctionUrl and lambda:InvokeFunction, so removing them takes the endpoint down. Change it in the stack that owns the function.",
                    refs: ["https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-lambda.html",
                           "https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html"])
            }
            if let pol = await tryAWS("lambda", "get-policy", ["--function-name", name], region)?.str("Policy") {
                for st in statements(parseJSON(pol)) where isPublicPrincipal(st["Principal"]) && st.d("Condition").isEmpty {
                    let acts = st.strings("Action")
                    if publicURL != nil && acts.allSatisfy({ ["lambda:InvokeFunction", "lambda:InvokeFunctionUrl"].contains($0) }) { continue }
                    add("aws.lambda.public_policy", "Lambda resource policy lets anyone invoke the function directly", .critical, rid, ev: jsonString(st),
                        fix: "This function has no public URL, so nothing should need Principal:*. Restrict Principal to the calling service (e.g. apigateway.amazonaws.com) with an AWS:SourceArn condition.")
                }
            }
        }
    }

    func apigwREST(_ region: String) async throws {
        for api in try await aws("apigateway", "get-rest-apis", [], region).a("items") {
            let aid = api.s("id")
            let rid = "\(region) · \(api.s("name")) (\(aid))\(owner(api.d("tags")))"
            var open: [String] = []
            if let res = await tryAWS("apigateway", "get-resources", ["--rest-api-id", aid, "--embed", "methods"], region) {
                for item in res.a("items") {
                    for (m, meta) in item.d("resourceMethods") where m != "OPTIONS" {
                        let md = meta as? J ?? [:]
                        if (md.str("authorizationType") ?? "NONE") == "NONE" && !md.b("apiKeyRequired") { open.append("\(m) \(item.s("path"))") }
                    }
                }
            }
            if !open.isEmpty {
                add("aws.apigw.no_auth", "\(open.count) API Gateway method(s) with no authorizer", .medium, rid,
                    ev: open.prefix(25).joined(separator: ", ") + (open.count > 25 ? " …" : ""),
                    fix: "Attach a Cognito or Lambda authorizer to every route that isn't meant to be public. Routes that are public on purpose (a webhook verified by signature, public listings) should be marked 'Accepted' with the reason instead (OWASP API2).",
                    refs: ["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"])
            }
            for st in (await tryAWS("apigateway", "get-stages", ["--rest-api-id", aid], region))?.a("item") ?? [] {
                let srid = "\(rid) · stage \(st.s("stageName"))"
                if !st.has("webAclArn") {
                    add("aws.apigw.waf", "API Gateway stage has no WAF", .low, srid, fix: "Attach AWS WAF with the common rule set and a rate-based rule.")
                }
                let ms = st.d("methodSettings").d("*/*")
                if (ms.str("loggingLevel") ?? "OFF") == "OFF" && !st.has("accessLogSettings") {
                    add("aws.apigw.logging", "API Gateway stage has no access or execution logging", .low, srid, fix: "Enable access logging to CloudWatch.")
                }
                if ms.b("dataTraceEnabled") {
                    add("aws.apigw.datatrace", "API Gateway full request/response tracing is on", .medium, srid,
                        fix: "Turn off data trace in production - it logs tokens and personal data.")
                }
                if !ms.has("throttlingBurstLimit") && !ms.has("throttlingRateLimit") {
                    add("aws.apigw.throttle", "No stage-level throttling (account default of 10k rps applies)", .low, srid,
                        fix: "Set stage throttling sized to real traffic to limit cost and abuse (OWASP API4).")
                }
            }
        }
    }

    func apigwHTTP(_ region: String) async throws {
        for api in try await aws("apigatewayv2", "get-apis", [], region).a("Items") {
            let aid = api.s("ApiId")
            let rid = "\(region) · \(api.s("Name")) (\(aid), \(api.s("ProtocolType")))\(owner(api.d("Tags")))"
            let routes = await tryAWS("apigatewayv2", "get-routes", ["--api-id", aid], region)?.a("Items") ?? []
            let open = routes.filter { ($0.str("AuthorizationType") ?? "NONE") == "NONE" }
                .map { $0.s("RouteKey") }.filter { !$0.hasPrefix("OPTIONS") && $0 != "$disconnect" }
            if !open.isEmpty {
                add("aws.apigw.v2_no_auth", "\(open.count) HTTP/WebSocket API route(s) without an authorizer", .medium, rid,
                    ev: open.prefix(25).joined(separator: ", "),
                    fix: "Attach a JWT (Cognito) authorizer or confirm the backend authenticates each route; for WebSockets, authorize $connect. Routes that are public on purpose should be marked 'Accepted' with the reason.")
            }
            let cors = api.d("CorsConfiguration")
            if cors.strings("AllowOrigins").contains("*") && cors.b("AllowCredentials") {
                add("aws.apigw.cors", "HTTP API CORS: wildcard origin with credentials", .medium, rid, ev: jsonString(cors), fix: "List explicit origins.")
            }
        }
    }

    func appsync(_ region: String) async throws {
        for api in try await aws("appsync", "list-graphql-apis", [], region).a("graphqlApis") {
            let rid = "\(region) · \(api.s("name"))\(owner(api.d("tags")))"
            let modes = [api.s("authenticationType")] + api.a("additionalAuthenticationProviders").map { $0.s("authenticationType") }
            if modes.contains("API_KEY") {
                add("aws.appsync.apikey", "AppSync API accepts API_KEY auth", .medium, rid, ev: "modes=\(modes)",
                    fix: "API keys ship inside the app and are public. Use Cognito user pools (+ IAM for guests) and per-field auth rules.")
            }
            if api.s("introspectionConfig") != "DISABLED" {
                add("aws.appsync.introspection", "AppSync GraphQL introspection enabled", .low, rid, fix: "Disable introspection in production.")
            }
            if !api.has("logConfig") { add("aws.appsync.logging", "AppSync logging off", .low, rid, fix: "Enable field-level ERROR logging.") }
            if !api.has("wafWebAclArn") { add("aws.appsync.waf", "AppSync API has no WAF", .low, rid, fix: "Attach WAF with a rate-based rule.") }
        }
    }

    func cognitoUserPools(_ region: String) async throws {
        for p in try await aws("cognito-idp", "list-user-pools", ["--max-results", "60"], region).a("UserPools") {
            guard let d = await tryAWS("cognito-idp", "describe-user-pool", ["--user-pool-id", p.s("Id")], region)?.d("UserPool") else { continue }
            let rid = "\(region) · \(d.s("Name")) (\(p.s("Id")))\(owner(d.d("UserPoolTags")))"
            if (d.str("MfaConfiguration") ?? "OFF") == "OFF" {
                add("aws.cognito.mfa", "Cognito user pool MFA is OFF", .medium, rid,
                    fix: "Set MFA to OPTIONAL at minimum (offer TOTP or passkeys); REQUIRED for admin pools.")
            } else if d.str("MfaConfiguration") == "OPTIONAL" {
                add("aws.cognito.mfa_optional", "Cognito MFA is optional (only users who turn it on are protected)", .info, rid,
                    fix: "Fine for a consumer app; nudge users to turn it on and require it for admins.")
            } else {
                add("aws.cognito.mfa_on", "Cognito MFA is required", .pass, rid)
            }
            if (d.d("UserPoolAddOns").str("AdvancedSecurityMode") ?? "OFF") != "OFF" || d.s("UserPoolTier") == "PLUS" {
                add("aws.cognito.threat_on", "Cognito threat protection is on", .pass, rid)
            }
            let minLen = d.d("Policies").d("PasswordPolicy").i("MinimumLength") ?? 0
            if minLen < 10 {
                add("aws.cognito.password", "Cognito minimum password length is \(minLen)", .low, rid,
                    fix: "Raise it to 10-12+ (NIST 800-63B favours length over complexity).")
            }
            if (d.d("UserPoolAddOns").str("AdvancedSecurityMode") ?? "OFF") == "OFF" && d.s("UserPoolTier") != "PLUS" {
                add("aws.cognito.threat_protection", "Cognito threat protection (compromised credentials, adaptive auth) off", .low, rid,
                    fix: "Consider the Plus tier's threat protection in ENFORCED mode if the budget allows.")
            }
            if d.s("DeletionProtection") != "ACTIVE" {
                add("aws.cognito.deletion", "Cognito user pool deletion protection off", .medium, rid,
                    fix: "Enable deletion protection - losing the pool means losing every user account.")
            }
            if isOther(rid) { continue }
            let clients = await tryAWS("cognito-idp", "list-user-pool-clients", ["--user-pool-id", p.s("Id"), "--max-results", "60"], region)?.a("UserPoolClients") ?? []
            for c in clients {
                guard let cd = await tryAWS("cognito-idp", "describe-user-pool-client", ["--user-pool-id", p.s("Id"), "--client-id", c.s("ClientId")], region)?.d("UserPoolClient") else { continue }
                let crid = "\(rid) · client \(cd.s("ClientName"))"
                if cd.s("PreventUserExistenceErrors") != "ENABLED" {
                    add("aws.cognito.user_enum", "App client reveals whether a user exists", .medium, crid,
                        fix: "Set PreventUserExistenceErrors=ENABLED (stops account enumeration).")
                }
                let flows = cd.strings("ExplicitAuthFlows")
                if flows.contains("ALLOW_USER_PASSWORD_AUTH") || flows.contains("USER_PASSWORD_AUTH") {
                    add("aws.cognito.plain_pw_flow", "App client allows USER_PASSWORD_AUTH (password sent as plain JSON)", .low, crid,
                        fix: "Prefer SRP or passkeys; disable USER_PASSWORD_AUTH unless you're migrating users.")
                }
                let unit = cd.d("TokenValidityUnits").str("RefreshToken") ?? "days"
                let v = Double(cd.i("RefreshTokenValidity") ?? 30)
                let days = ["seconds": v / 86400, "minutes": v / 1440, "hours": v / 24][unit] ?? v
                if days > 90 {
                    add("aws.cognito.refresh", "Refresh tokens are valid for \(Int(days)) days", .low, crid,
                        fix: "Shorten refresh token lifetime (30-90 days) and enable refresh token rotation.")
                }
                if cd["EnableTokenRevocation"] as? Bool == false {
                    add("aws.cognito.revocation", "Token revocation disabled", .medium, crid, fix: "Enable token revocation so logout actually ends sessions.")
                }
            }
        }
    }

    func cognitoIdentity(_ region: String) async throws {
        for p in try await aws("cognito-identity", "list-identity-pools", ["--max-results", "60"], region).a("IdentityPools") {
            guard let d = await tryAWS("cognito-identity", "describe-identity-pool", ["--identity-pool-id", p.s("IdentityPoolId")], region) else { continue }
            let rid = "\(region) · \(d.s("IdentityPoolName")) (\(p.s("IdentityPoolId")))\(owner(d.d("IdentityPoolTags")))"
            if d.b("AllowUnauthenticatedIdentities") {
                add("aws.cognito.guest", "Identity pool allows unauthenticated (guest) identities", .medium, rid,
                    fix: "Anyone can get AWS credentials for the guest role using the pool ID from your app. Turn it off if not needed, or keep the guest role to the bare minimum.")
            }
            if d.b("AllowClassicFlow") {
                add("aws.cognito.classic", "Identity pool allows the classic (basic) auth flow", .medium, rid, fix: "Disable the classic flow.")
            }
        }
    }

    // MARK: Data

    func dynamodb(_ region: String) async throws {
        let tables = try await aws("dynamodb", "list-tables", [], region).strings("TableNames")
        await forEachConcurrently(tables, limit: 6) { [self] t in
            var rid = "\(region) · \(t)"
            if isOther(rid) {
                // name doesn't match: check the owning stack before skipping
                let arn = "arn:aws:dynamodb:\(region):\(account):table/\(t)"
                let tags = await tryAWS("dynamodb", "list-tags-of-resource", ["--resource-arn", arn], region)?.a("Tags") ?? []
                rid += owner(tags)
                if isOther(rid) { return }
            }
            guard let desc = await tryAWS("dynamodb", "describe-table", ["--table-name", t], region)?.d("Table") else { return }
            let arn = desc.s("TableArn")
            let pitr = await tryAWS("dynamodb", "describe-continuous-backups", ["--table-name", t], region)?
                .d("ContinuousBackupsDescription").d("PointInTimeRecoveryDescription").s("PointInTimeRecoveryStatus")
            if pitr != "ENABLED" {
                add("aws.dynamodb.pitr", "DynamoDB point-in-time recovery off", .medium, rid,
                    fix: "Enable PITR - it's your undo button for bad writes or a malicious wipe.")
            }
            if !desc.b("DeletionProtectionEnabled") {
                add("aws.dynamodb.deletion", "DynamoDB deletion protection off", .low, rid, fix: "Enable deletion protection on production tables.")
            }
            if let pol = await tryAWS("dynamodb", "get-resource-policy", ["--resource-arn", arn], region)?.str("Policy"),
               statements(parseJSON(pol)).contains(where: { isPublicPrincipal($0["Principal"]) && $0.s("Effect") == "Allow" }) {
                add("aws.dynamodb.policy", "DynamoDB resource policy allows any principal", .high, rid, ev: String(pol.prefix(300)))
            }
        }
    }

    func secrets(_ region: String) async throws {
        for s in try await aws("secretsmanager", "list-secrets", [], region).a("SecretList") {
            let rid = "\(region) · \(s.s("Name"))\(owner(s.a("Tags")))"
            if !s.b("RotationEnabled") {
                add("aws.secrets.rotation", "Secret isn't rotated automatically", .info, rid,
                    fix: "Enable rotation for database credentials; rotate third-party API keys on a schedule.")
            }
            if let last = parseDate(s["LastAccessedDate"]), daysSince(last) > 180 {
                add("aws.secrets.unused", "Secret not accessed in 180+ days", .low, rid, fix: "Delete unused secrets.")
            }
        }
    }

    func kms(_ region: String) async throws {
        let keys = try await aws("kms", "list-keys", [], region).a("Keys").map { $0.s("KeyId") }
        await forEachConcurrently(keys, limit: 6) { [self] k in
            guard let md = await tryAWS("kms", "describe-key", ["--key-id", k], region)?.d("KeyMetadata"),
                  md.s("KeyManager") == "CUSTOMER", md.s("KeyState") == "Enabled", md.s("KeySpec") == "SYMMETRIC_DEFAULT" else { return }
            if let rot = await tryAWS("kms", "get-key-rotation-status", ["--key-id", k], region), !rot.b("KeyRotationEnabled") {
                add("aws.kms.rotation", "Customer KMS key rotation off", .low, "\(region) · \(k)", fix: "Enable automatic key rotation.")
            }
            if let pol = await tryAWS("kms", "get-key-policy", ["--key-id", k, "--policy-name", "default"], region)?.str("Policy"),
               statements(parseJSON(pol)).contains(where: { $0.s("Effect") == "Allow" && isPublicPrincipal($0["Principal"]) && $0.d("Condition").isEmpty }) {
                add("aws.kms.public", "KMS key policy allows any principal", .critical, "\(region) · \(k)")
            }
        }
    }

    // MARK: Edge

    func cloudfront() async throws {
        let j = try await aws("cloudfront", "list-distributions", [], "us-east-1")
        for d in j.d("DistributionList").a("Items") {
            let aliases = d.d("Aliases").strings("Items")
            let rid = d.s("DomainName") + (aliases.isEmpty ? "" : " (\(aliases.joined(separator: ", ")))")
            let mp = d.d("ViewerCertificate").s("MinimumProtocolVersion")
            if ["SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"].contains(mp) {
                add("aws.cloudfront.tls", "CloudFront allows old TLS (\(mp))", .medium, rid, fix: "Use the TLSv1.2_2021 security policy or newer.")
            }
            let behaviors = [d.d("DefaultCacheBehavior")] + d.d("CacheBehaviors").a("Items")
            for b in behaviors where b.s("ViewerProtocolPolicy") == "allow-all" {
                add("aws.cloudfront.http", "CloudFront behavior allows plain HTTP", .medium, rid, ev: b.str("PathPattern") ?? "default",
                    fix: "Set ViewerProtocolPolicy to redirect-to-https.")
            }
            if d.s("WebACLId").isEmpty {
                add("aws.cloudfront.waf", "CloudFront distribution has no WAF", .low, rid,
                    fix: "Attach WAF (CloudFront's flat-rate plans include it).")
            }
            for o in d.d("Origins").a("Items") {
                let dom = o.s("DomainName")
                if dom.contains(".s3") && !dom.contains("s3-website") && o.s("OriginAccessControlId").isEmpty
                    && o.d("S3OriginConfig").s("OriginAccessIdentity").isEmpty {
                    add("aws.cloudfront.oac", "S3 origin without Origin Access Control (bucket is probably public)", .medium, rid, ev: dom,
                        fix: "Use Origin Access Control and make the bucket private.")
                }
                if o.d("CustomOriginConfig").s("OriginProtocolPolicy") == "http-only" {
                    add("aws.cloudfront.origin_http", "CloudFront talks to its origin over plain HTTP", .medium, rid, ev: dom, fix: "Use https-only to the origin.")
                }
            }
        }
    }

    /// Dangling DNS -> subdomain takeover.
    func route53Takeover() async throws {
        let buckets = Set(try await aws("s3api", "list-buckets").a("Buckets").map { $0.s("Name") })
        var ebEnvs = Set<String>()
        for reg in regionsCfg.isEmpty ? [primaryRegion] : regionsCfg {
            for e in (await tryAWS("elasticbeanstalk", "describe-environments", [], reg))?.a("Environments") ?? [] {
                ebEnvs.insert(e.s("CNAME").lowercased())
            }
        }
        for z in try await aws("route53", "list-hosted-zones").a("HostedZones") where !z.d("Config").b("PrivateZone") {
            let rrs = await tryAWS("route53", "list-resource-record-sets", ["--hosted-zone-id", z.s("Id")])?.a("ResourceRecordSets") ?? []
            for rr in rrs {
                let name = rr.s("Name").trimmingCharacters(in: CharacterSet(charactersIn: "."))
                var targets = rr.a("ResourceRecords").map { $0.s("Value").lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) }
                if rr.has("AliasTarget") { targets.append(rr.d("AliasTarget").s("DNSName").lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))) }
                for t in targets {
                    if t.contains(".s3-website") || t.hasSuffix(".s3.amazonaws.com") {
                        let bucket = t.contains(".s3-website") ? name : String(t.components(separatedBy: ".s3")[0])
                        if !buckets.contains(bucket) {
                            add("aws.route53.takeover_s3", "Dangling DNS -> S3 bucket you don't own (subdomain takeover)", .critical, name,
                                ev: "\(rr.s("Type")) -> \(t)",
                                fix: "Delete the record or recreate the bucket in your account. Someone else could claim the bucket and serve content on your domain.",
                                refs: ["https://github.com/EdOverflow/can-i-take-over-xyz"])
                        }
                    }
                    if t.hasSuffix(".elasticbeanstalk.com") && !ebEnvs.isEmpty && !ebEnvs.contains(t) {
                        add("aws.route53.takeover_eb", "Dangling DNS -> Elastic Beanstalk environment not found", .high, name, ev: t, fix: "Delete the stale record.")
                    }
                }
            }
        }
    }

    func elb(_ region: String) async throws {
        for lb in try await aws("elbv2", "describe-load-balancers", [], region).a("LoadBalancers") {
            let arn = lb.s("LoadBalancerArn"), rid = "\(region) · \(lb.s("LoadBalancerName"))"
            for l in (await tryAWS("elbv2", "describe-listeners", ["--load-balancer-arn", arn], region))?.a("Listeners") ?? [] {
                if l.s("Protocol") == "HTTP" && !l.a("DefaultActions").contains(where: { $0.s("Type") == "redirect" }) {
                    add("aws.elb.http", "Load balancer serves plain HTTP without redirecting", .medium, rid, ev: "port \(l.s("Port"))",
                        fix: "Make the HTTP listener redirect to HTTPS.")
                }
                let pol = l.s("SslPolicy")
                if l.s("Protocol") == "HTTPS" && (pol.contains("2016") || pol.contains("TLS-1-0") || pol.contains("TLS-1-1")) {
                    add("aws.elb.tls", "Load balancer TLS policy is outdated (\(pol))", .medium, rid, fix: "Use ELBSecurityPolicy-TLS13-1-2-2021-06 or newer.")
                }
            }
            if lb.s("Type") == "application",
               let attrs = await tryAWS("elbv2", "describe-load-balancer-attributes", ["--load-balancer-arn", arn], region),
               !attrs.a("Attributes").contains(where: { $0.s("Key") == "routing.http.drop_invalid_header_fields.enabled" && $0.s("Value") == "true" }) {
                add("aws.elb.desync", "ALB doesn't drop invalid header fields (request smuggling)", .low, rid,
                    fix: "Enable routing.http.drop_invalid_header_fields.enabled.")
            }
        }
    }

    func ecr(_ region: String) async throws {
        for repo in try await aws("ecr", "describe-repositories", [], region).a("repositories") {
            let rid = "\(region) · \(repo.s("repositoryName"))"
            if !repo.d("imageScanningConfiguration").b("scanOnPush") {
                add("aws.ecr.scan", "ECR repository doesn't scan images on push", .low, rid, fix: "Enable scan on push (or Inspector enhanced scanning).")
            }
            if let pol = await tryAWS("ecr", "get-repository-policy", ["--repository-name", repo.s("repositoryName")], region)?.str("policyText"),
               statements(parseJSON(pol)).contains(where: { isPublicPrincipal($0["Principal"]) && $0.s("Effect") == "Allow" }) {
                add("aws.ecr.public", "ECR repository policy allows any principal", .high, rid, ev: String(pol.prefix(300)))
            }
        }
    }

    func snsSQS(_ region: String) async throws {
        for t in try await aws("sns", "list-topics", [], region).a("Topics") {
            let arn = t.s("TopicArn")
            if let a = await tryAWS("sns", "get-topic-attributes", ["--topic-arn", arn], region),
               policyIsPublic(a.d("Attributes").str("Policy")) {
                add("aws.sns.public", "SNS topic policy allows any principal", .high, "\(region) · \(arn.components(separatedBy: ":").last ?? arn)",
                    fix: "Restrict Principal or add an aws:SourceAccount condition.")
            }
        }
        for q in (try await aws("sqs", "list-queues", [], region)).strings("QueueUrls") {
            if let a = await tryAWS("sqs", "get-queue-attributes", ["--queue-url", q, "--attribute-names", "Policy"], region),
               policyIsPublic(a.d("Attributes").str("Policy")) {
                add("aws.sqs.public", "SQS queue policy allows any principal", .high, "\(region) · \(q.components(separatedBy: "/").last ?? q)",
                    fix: "Restrict Principal or add an aws:SourceArn condition.")
            }
        }
    }

    func acm(_ region: String) async throws {
        for c in try await aws("acm", "list-certificates", ["--certificate-statuses", "ISSUED"], region).a("CertificateSummaryList") {
            if let na = parseDate(c["NotAfter"]), na.timeIntervalSinceNow < 30 * 86400, c.s("RenewalEligibility") != "ELIGIBLE" {
                add("aws.acm.expiry", "Certificate expires in \(Int(na.timeIntervalSinceNow / 86400)) days and won't auto-renew", .high,
                    "\(region) · \(c.s("DomainName"))", fix: "Fix DNS validation or reissue the certificate.")
            }
        }
    }

    func opensearch(_ region: String) async throws {
        for d in try await aws("opensearch", "list-domain-names", [], region).a("DomainNames") {
            guard let st = await tryAWS("opensearch", "describe-domain", ["--domain-name", d.s("DomainName")], region)?.d("DomainStatus") else { continue }
            if !st.has("VPCOptions") && policyIsPublic(st.str("AccessPolicies")) {
                add("aws.opensearch.public", "OpenSearch domain is public with an open access policy", .critical, "\(region) · \(d.s("DomainName"))",
                    fix: "Move it into a VPC or restrict the access policy; enable fine-grained access control.")
            }
        }
    }
}

// MARK: - Helpers

final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    func increment() -> Int { lock.lock(); defer { lock.unlock() }; n += 1; return n }
}

let riskyPorts: [(Int, String)] = [
    (22, "SSH"), (3389, "RDP"), (3306, "MySQL"), (5432, "PostgreSQL"), (1433, "MSSQL"), (27017, "MongoDB"),
    (6379, "Redis"), (9200, "Elasticsearch"), (11211, "Memcached"), (2375, "Docker API"), (5601, "Kibana"),
    (8080, "Alt-HTTP admin"), (9000, "Admin/MinIO"),
]

/// Lambda runtime deprecation dates (AWS Lambda runtimes page). Past the date = no more security patches.
/// Verify periodically: https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
let lambdaDeprecation: [String: Date] = {
    let raw: [String: String] = [
        "nodejs10.x": "2021-07-30", "nodejs12.x": "2023-03-31", "nodejs14.x": "2023-12-04", "nodejs16.x": "2024-06-12",
        "nodejs18.x": "2025-09-01", "nodejs20.x": "2026-04-30", "nodejs22.x": "2027-04-30", "nodejs24.x": "2028-04-30",
        "python2.7": "2021-07-15", "python3.6": "2022-07-18", "python3.7": "2023-12-04", "python3.8": "2024-10-14",
        "python3.9": "2025-12-15", "python3.10": "2026-10-31", "python3.11": "2027-06-30", "python3.12": "2028-10-31",
        "python3.13": "2029-06-30", "ruby2.7": "2023-12-07", "ruby3.2": "2026-03-31", "ruby3.3": "2027-03-31",
        "java8": "2024-01-08", "go1.x": "2024-01-08", "provided": "2024-01-08", "provided.al2": "2026-07-31",
        "dotnetcore3.1": "2023-04-03", "dotnet6": "2024-12-20", "dotnet7": "2024-05-14", "dotnet8": "2026-11-10",
    ]
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.timeZone = TimeZone(identifier: "UTC")
    f.dateFormat = "yyyy-MM-dd"
    return raw.compactMapValues { f.date(from: $0) }
}()

func dayString(_ d: Date) -> String {
    let f = DateFormatter()
    f.dateFormat = "yyyy-MM-dd"
    f.timeZone = TimeZone(identifier: "UTC")
    return f.string(from: d)
}

/// Policy documents arrive as JSON objects, JSON strings, or URL-encoded strings.
func statements(_ doc: Any?) -> [J] {
    var d = doc
    if let s = d as? String { d = parseJSON(s) ?? parseJSON(s.removingPercentEncoding ?? "") }
    guard let j = d as? J else { return [] }
    if let one = j["Statement"] as? J { return [one] }
    return j.a("Statement")
}

func isPublicPrincipal(_ p: Any?) -> Bool {
    if let s = p as? String { return s == "*" }
    if let j = p as? J { return j.strings("AWS").contains("*") }
    return false
}

func policyIsPublic(_ pol: String?) -> Bool {
    statements(pol.flatMap(parseJSON)).contains { $0.s("Effect") == "Allow" && isPublicPrincipal($0["Principal"]) && $0.d("Condition").isEmpty }
}

let ownerTags = ["aws:cloudformation:stack-name", "sst:app", "serverlessrepo:applicationId", "app", "App", "application",
                 "Application", "project", "Project", "service", "Service"]

/// " · stack=X" suffix from resource tags, so findings can be scoped to the project that owns them.
func owner(_ tags: Any?) -> String {
    var t: [String: String] = [:]
    if let arr = tags as? [J] {
        for x in arr { t[x.s("Key")] = x.s("Value") }
    } else if let d = tags as? J {
        for (k, v) in d { t[k] = "\(v)" }
    }
    for k in ownerTags { if let v = t[k], !v.isEmpty { return " · stack=\(v)" } }
    return ""
}
