import Foundation

// Safe verification: use what an outsider discovered the way an attacker would, and record every
// working chain as an attack path. Rules:
//   - never uses your own AWS credentials (AWS CLI runs unsigned or with credentials an outsider obtained)
//   - read-only: GET/list/describe calls with tiny limits; reports field NAMES, never record values
//   - no password guessing; the only login attempts are one for a made-up user and your own test accounts
//   - the only writes are no-op updates of a test account's own attributes (same value back)

struct AWSCreds { var key: String; var secret: String; var session: String }

final class Attacks: @unchecked Sendable {
    let r: Reporter
    let ctx: ReconContext
    let cfg: Project.Recon
    let secrets: ScanSecrets
    let http: HTTPClient
    let aws = Shell.which("aws")
    var signupOpen: [String: Bool] = [:]          // pool -> open
    var openRoutes: [URL] = []                    // routes that answered with data without login (injection targets)
    var protectedRoutes: [URL] = []               // routes that answered 401/403 without login (bypass targets)
    private var requests = 0
    private let lock = NSLock()

    init(reporter: Reporter, ctx: ReconContext, config: Project.Recon, secrets: ScanSecrets) {
        r = reporter
        self.ctx = ctx
        cfg = config
        self.secrets = secrets
        http = HTTPClient(stealth: reporter.stealth, sink: reporter.actionSink)
    }

    func attack(_ id: String, _ title: String, _ sev: Severity, _ res: String, ev: String = "", fix: String = "",
                refs: [String] = [], path: [PathStep]) {
        r.add(Finding(id, title, sev, sev == .pass ? .attack : (sev == .info ? .exposure : .attack), resource: res, evidence: ev, fix: fix, refs: refs, path: path))
    }

    func budget() -> Bool {
        lock.lock(); defer { lock.unlock() }
        requests += 1
        return requests <= 1500
    }

    /// AWS CLI as an outsider: unsigned, or signed with credentials an outsider obtained. Never your profile.
    func outsider(_ args: [String], region: String?, creds: AWSCreds? = nil) async -> (J?, String) {
        guard let aws else { return (nil, "aws CLI not installed") }
        var a = args + ["--output", "json", "--no-cli-pager"]
        if let region { a += ["--region", region] }
        var env: [String: String] = [:]
        if let c = creds {
            env = ["AWS_ACCESS_KEY_ID": c.key, "AWS_SECRET_ACCESS_KEY": c.secret]
            if !c.session.isEmpty { env["AWS_SESSION_TOKEN"] = c.session }
        } else {
            a.append("--no-sign-request")
        }
        let res = await Shell.run(aws, a, timeout: 40, env: env)
        rec("aws", args.first ?? "aws", "\(args.first ?? "aws").\(region ?? "us-east-1").amazonaws.com",
            "/" + (args.count > 1 ? args[1] : ""), res.status == 0 ? "ok" : "denied", ua: "aws-cli/2 (stolen credentials)")
        if res.status == 0 {
            return ((try? JSONSerialization.jsonObject(with: res.stdout)) as? J ?? [:], "")
        }
        let code = res.stderr.firstMatch(#"(?<=An error occurred \()[A-Za-z0-9.]+(?=\))"#) ?? "Error"
        return (nil, code + ": " + String(res.stderr.trimmed.components(separatedBy: "operation: ").last?.prefix(200) ?? ""))
    }

    static func region(of id: String) -> String { id.firstMatch(Extract.region) ?? "us-east-1" }

    /// Note one action for the live-attack timeline (only kept during a stealth run).
    func rec(_ kind: String, _ method: String, _ host: String, _ path: String, _ status: String, ua: String = "") {
        guard r.stealth != nil else { return }
        r.record(AttackAction(kind: kind, method: method, host: host, path: path,
                              ua: ua.isEmpty ? (r.stealth?.ua() ?? "") : ua, status: status, mine: !AttackAction.external(host)))
    }

    func src(_ kind: Found.Kind, _ value: String) -> String {
        ctx.all(kind).first { $0.value == value }?.source ?? "public client code"
    }

    // MARK: run

    func run(from p0: Double, to p1: Double) async {
        let span = p1 - p0
        let steps: [(String, () async -> Void)] = [
            ("browser crawl", browserCrawl), ("API specs", loadOpenAPI), ("leaked keys", validateSecrets), ("Cognito user pools", cognitoUserPools), ("Cognito identity pools", identityPools),
            ("S3 buckets", buckets), ("takeovers", takeovers), ("APIs without login", unauthenticatedAPIs),
            ("injection (detection-only)", injection), ("request bodies", requestBodies), ("access-control bypasses", accessBypasses), ("Next.js middleware bypass", nextMiddlewareBypass), ("sign-in flows", signInFlows),
            ("admin & login panels", loginPanels), ("AI endpoints", aiEndpoints), ("cache poisoning", unkeyedHeaders), ("request smuggling", smuggling), ("WebSockets", websockets), ("AppSync", appsync),
            ("Firebase", firebase), ("Supabase", supabase),
        ]
        for (i, (name, step)) in steps.enumerated() {
            if r.cancelled { return }
            r.stage("Attacker's view · trying \(name)", p0 + span * 0.8 * Double(i) / Double(steps.count))
            await step()
        }
        if cfg.level == .testAccounts && !r.cancelled {
            r.stage("Attacker's view · cross-user tests with test accounts", p0 + span * 0.85)
            await TestAccounts(attacks: self).run()
        }
    }

    // MARK: Leaked secrets

    func validateSecrets() async {
        for f in ctx.all(.secret) {
            let type = f.extra["type"] ?? "Secret"
            let fromPublic = f.source.hasPrefix("public GitHub") || f.source.contains(".js") || f.source.hasPrefix("HTML") || f.source.hasPrefix("app build")
            var live: Bool? = nil
            var detail = ""
            switch type {
            case "AWS access key ID":
                if let sec = f.extra["secretKey"] {
                    let (j, err) = await outsider(["sts", "get-caller-identity"], region: "us-east-1", creds: AWSCreds(key: f.value, secret: sec, session: ""))
                    live = j != nil
                    detail = j?.s("Arn") ?? err
                }
            case "Stripe live secret key", "Stripe restricted key":
                (live, detail) = await probe("https://api.stripe.com/v1/balance", ["Authorization": "Bearer \(f.value)"])
            case "GitHub token":
                (live, detail) = await probe("https://api.github.com/user", ["Authorization": "Bearer \(f.value)", "User-Agent": "DanielSecurity"])
            case "OpenAI API key":
                (live, detail) = await probe("https://api.openai.com/v1/models", ["Authorization": "Bearer \(f.value)"])
            case "Anthropic API key":
                (live, detail) = await probe("https://api.anthropic.com/v1/models", ["x-api-key": f.value, "anthropic-version": "2023-06-01"])
            case "SendGrid key":
                (live, detail) = await probe("https://api.sendgrid.com/v3/scopes", ["Authorization": "Bearer \(f.value)"])
            case "Slack token":
                (live, detail) = await probe("https://slack.com/api/auth.test", ["Authorization": "Bearer \(f.value)"], okMarker: "\"ok\":true")
            default: break
            }
            r.attempt("secret.use", "\(type) from \(f.source)", live == true ? .worked : live == false ? .blocked : .inconclusive,
                      live == true ? "Provider accepted it: \(detail)" : live == false ? "Provider rejected it (revoked)" : "Couldn't test this key type automatically")
            if live == false && type != "JWT" {
                attack("attack.secret.dead", "\(type) exposed in \(f.source) (no longer valid)", .low, f.source, ev: Secrets.mask(f.value),
                       fix: "It's revoked, but remove it from the code/history anyway so the next one doesn't end up there too.",
                       path: [PathStep("Found in", f.source), PathStep("Tested", "Rejected by the provider")])
                continue
            }
            attack("attack.secret", live == true ? "LIVE \(type) exposed to the public" : "\(type) exposed to the public",
                   live == true || fromPublic ? .critical : .high, f.source,
                   ev: Secrets.mask(f.value) + (detail.isEmpty ? "" : " · \(detail)"),
                   fix: "Revoke/rotate it at the provider now, then remove it from the client/repo (and git history). Anything shipped in an app, a website bundle or a public repo is readable by anyone. Call the provider from your backend instead.",
                   path: [PathStep("Found in", f.source)] + (live == true ? [PathStep("Validated", "Provider accepted it: \(detail)")] : []))
        }
        for g in ctx.all(.googleKey) {
            attack("attack.googlekey", "Google API key in public client code", .info, g.source, ev: Secrets.mask(g.value),
                   fix: "Normal for Maps/Firebase clients, but restrict it in Google Cloud Console to your bundle ID / website referrers and only the APIs you use, or anyone can bill usage to you.",
                   path: [PathStep("Found in", g.source)])
        }
    }

    func probe(_ url: String, _ headers: [String: String], okMarker: String? = nil) async -> (Bool?, String) {
        let res = await http.fetch(URL(string: url)!, headers: headers, timeout: 12)
        guard let st = res.status else { return (nil, "") }
        if let m = okMarker { return (res.text.contains(m), "HTTP \(st)") }
        return (st == 200 ? true : (st == 401 || st == 403) ? false : nil, "HTTP \(st)")
    }

    // MARK: Cognito user pools

    func poolClientPairs() -> [(pool: String, client: String, source: String)] {
        let pools = ctx.all(.userPool), clients = ctx.all(.appClient)
        var pairs: [(String, String, String)] = []
        for c in clients {
            if let p = c.extra["pool"] { pairs.append((p, c.value, c.source)); continue }
            for p in pools { pairs.append((p.value, c.value, c.source)) }
        }
        var seen = Set<String>()
        return pairs.filter { seen.insert($0.0 + $0.1).inserted }.prefix(8).map { ($0.0, $0.1, $0.2) }
    }

    func cognitoUserPools() async {
        for (pool, client, source) in poolClientPairs() {
            let region = Attacks.region(of: pool)
            let probeUser = r.stealth?.probeEmail() ?? "danielsecurity-probe-\(UUID().uuidString.prefix(8).lowercased())@example.invalid"
            let base = [PathStep("Found in", source), PathStep("Pool / client", "\(pool) / \(client)")]
            // Is self sign-up open? The only conclusive probe uses a password that passes the API's 6-character minimum,
            // which would create an (unconfirmable) user if the pool's policy were very weak - so it only runs when
            // test data is allowed (test-account mode). Otherwise it's reported as untested.
            if cfg.level == .testAccounts {
                let (j, err) = await outsider(["cognito-idp", "sign-up", "--client-id", client, "--username", probeUser, "--password", "aaaaaa"], region: region)
                if err.contains("ResourceNotFound") || err.contains("does not exist") { continue }
                if err.contains("SECRET_HASH") || err.lowercased().contains("secret hash") {
                    attack("attack.cognito.secret_client", "App client requires a secret (can't be used from outside)", .pass, pool, path: base)
                    continue
                }
                if err.contains("NotAuthorizedException") && err.lowercased().contains("signup is not permitted") {
                    signupOpen[pool] = false
                    r.attempt("cognito.signup", pool, .blocked, "SignUp → 'SignUp is not permitted'")
                    attack("attack.cognito.signup_closed", "Self sign-up is closed on \(pool)", .pass, pool, path: base)
                } else if j != nil || err.contains("InvalidPasswordException") || err.contains("UsernameExistsException") {
                    signupOpen[pool] = true
                    r.attempt("cognito.signup", pool, .worked, j != nil ? "SignUp created a user" : "SignUp accepted by the pool")
                    attack("attack.cognito.signup_open", "Anyone can create an account in \(pool)", j != nil ? .medium : .info, pool,
                           ev: j != nil ? "The probe user \(probeUser) was CREATED with the password 'aaaaaa' - the pool's password policy is very weak. Delete this unconfirmed user."
                                        : "SignUp is accepted by the pool (the probe was stopped by the password policy).",
                           fix: (j != nil ? "Strengthen the password policy (length 10+). " : "")
                            + "Open sign-up is normal for consumer apps. It means every 'logged-in user' permission (authenticated IAM role, APIs that only check for a valid token) is effectively public - DanielSecurity tests those paths with the test accounts.",
                           path: base + [PathStep("SignUp (no login)", "accepted by the pool")])
                } else {
                    r.note("Recon: sign-up probe on \(client): \(err.prefix(140))")
                }
            } else {
                r.attempt("cognito.signup", pool, .skipped, "Only runs at the test-account level")
                r.add(Finding("attack.cognito.signup_untested", "Whether anyone can sign up to \(pool) wasn't tested", .info, .exposure, resource: pool,
                              fix: "The only conclusive test could create a user, so it runs only in test-account mode. If your app has a public sign-up screen, assume anyone can get a logged-in token.",
                              path: base))
            }
            // User enumeration: one login attempt for a user that cannot exist.
            let (_, e2) = await outsider(["cognito-idp", "initiate-auth", "--client-id", client, "--auth-flow", "USER_PASSWORD_AUTH",
                                          "--auth-parameters", "USERNAME=\(probeUser),PASSWORD=Not-A-Real-Password-1!"], region: region)
            r.attempt("cognito.enum", pool, e2.contains("UserNotFoundException") ? .worked : e2.contains("NotAuthorizedException") ? .blocked : .inconclusive,
                      e2.contains("UserNotFoundException") ? "Login for a made-up email → 'user does not exist'"
                        : e2.contains("NotAuthorizedException") ? "Login for a made-up email → generic 'incorrect username or password'" : String(e2.prefix(120)))
            if e2.contains("UserNotFoundException") {
                attack("attack.cognito.user_enum", "Attackers can check whether any email has an account (user enumeration)", .medium, pool,
                       ev: "Login for a made-up user returns UserNotFoundException instead of a generic error",
                       fix: "Set PreventUserExistenceErrors = ENABLED on the app client. Enumeration feeds credential-stuffing and targeted phishing.",
                       refs: ["https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pool-managing-errors.html"],
                       path: base + [PathStep("InitiateAuth", "made-up user → 'user does not exist'")])
            } else if e2.contains("NotAuthorizedException") {
                attack("attack.cognito.no_enum", "Login errors don't reveal which accounts exist", .pass, pool, path: base)
            } else {
                r.note("Recon: user-enumeration probe on \(client) not conclusive: \(e2.prefix(140))")
            }
        }
    }

    // MARK: Cognito identity pools -> AWS credentials

    func identityPools() async {
        for f in ctx.all(.identityPool).prefix(4) {
            let region = Attacks.region(of: f.value)
            let base = [PathStep("Found in", f.source), PathStep("Identity pool", f.value)]
            let (idj, err) = await outsider(["cognito-identity", "get-id", "--identity-pool-id", f.value], region: region)
            guard let identity = idj?.str("IdentityId") else {
                if err.contains("NotAuthorized") || err.lowercased().contains("unauthenticated") {
                    r.attempt("identity.guest", f.value, .blocked, "GetId without login → '\(err.prefix(90))'")
                    attack("attack.identity.guest_off", "Guest (unauthenticated) AWS access is off for \(f.value)", .pass, f.value, path: base)
                } else {
                    r.note("Recon: get-id for \(f.value): \(err.prefix(120))")
                }
                continue
            }
            let (cj, err2) = await outsider(["cognito-identity", "get-credentials-for-identity", "--identity-id", identity], region: region)
            guard let c = cj?.d("Credentials"), let key = c.str("AccessKeyId") else {
                r.note("Recon: guest credentials for \(f.value): \(err2.prefix(120))")
                continue
            }
            let creds = AWSCreds(key: key, secret: c.s("SecretKey"), session: c.s("SessionToken"))
            await reportCredentials(creds, region: region, who: "anyone (no login)",
                                    path: base + [PathStep("GetId + GetCredentialsForIdentity", "no login needed → temporary AWS keys")],
                                    resource: f.value, idPrefix: "attack.identity.guest")
        }
    }

    /// Probe what a set of outsider-obtained AWS credentials can read. Read-only, tiny limits.
    func reportCredentials(_ creds: AWSCreds, region: String, who: String, path: [PathStep], resource: String, idPrefix: String) async {
        let me = await outsider(["sts", "get-caller-identity"], region: region, creds: creds).0?.s("Arn") ?? "?"
        var can: [(Severity, String)] = []
        func ok(_ args: [String], _ reg: String? = nil) async -> J? { await outsider(args, region: reg ?? region, creds: creds).0 }
        if let j = await ok(["s3api", "list-buckets"]) { can.append((.high, "list all \(j.a("Buckets").count) S3 buckets in the account")) }
        for b in ctx.all(.bucket).prefix(6) {
            if let j = await ok(["s3api", "list-objects-v2", "--bucket", b.value, "--max-items", "3"]) {
                can.append((.high, "list files in s3://\(b.value) (e.g. \(j.a("Contents").first?.s("Key") ?? "-"))"))
            }
        }
        if let j = await ok(["dynamodb", "list-tables"]) {
            let tables = j.strings("TableNames")
            can.append((.medium, "list \(tables.count) DynamoDB tables"))
            for t in tables.prefix(6) {
                if let s = await ok(["dynamodb", "scan", "--table-name", t, "--limit", "1", "--max-items", "1"]), let item = s.a("Items").first {
                    can.append((.critical, "read rows from table \(t) (fields: \(item.keys.sorted().prefix(8).joined(separator: ", ")))"))
                }
            }
        }
        for p in ctx.all(.userPool).prefix(3) {
            if let j = await ok(["cognito-idp", "list-users", "--user-pool-id", p.value, "--limit", "1"], Attacks.region(of: p.value)), !j.a("Users").isEmpty {
                can.append((.critical, "list user accounts (emails/phones) in \(p.value)"))
            }
        }
        if let j = await ok(["secretsmanager", "list-secrets", "--max-items", "5"]) { can.append((.high, "list \(j.a("SecretList").count)+ secret names")) }
        if let j = await ok(["ssm", "describe-parameters", "--max-items", "5"]) { can.append((.medium, "list \(j.a("Parameters").count)+ SSM parameters")) }
        if let j = await ok(["lambda", "list-functions", "--max-items", "5"]) { can.append((.medium, "list \(j.a("Functions").count)+ Lambda functions and their settings")) }
        if await ok(["iam", "list-roles", "--max-items", "3"]) != nil { can.append((.medium, "enumerate IAM roles")) }
        if await ok(["appsync", "list-graphql-apis"]) != nil { can.append((.low, "list AppSync APIs")) }
        if await ok(["sns", "list-topics"]) != nil { can.append((.low, "list SNS topics")) }

        r.attempt(idPrefix == "attack.identity.guest" ? "identity.guest" : "identity.authenticated", resource, .worked,
                  "Got AWS keys as \(who); " + (can.isEmpty ? "no data access beyond identity calls" : "can " + can.map { $0.1 }.prefix(3).joined(separator: "; ")))
        let worst = can.map { $0.0 }.min() ?? .low
        let role = me.components(separatedBy: "assumed-role/").last?.components(separatedBy: "/").first ?? me
        let caps = can.map { $0.1 }
        let Who = who.prefix(1).uppercased() + who.dropFirst()
        attack(idPrefix, caps.isEmpty
               ? "\(Who) can get AWS credentials (role \(role) - no extra access found)"
               : "\(Who) can get AWS credentials that can \(caps.first!)",
               caps.isEmpty ? .low : worst, resource,
               ev: "Role: \(me)\nCan: " + (caps.isEmpty ? "nothing beyond identity calls (tested S3, DynamoDB, Cognito, Secrets Manager, SSM, Lambda, IAM, AppSync, SNS)" : caps.joined(separator: "\n     ")),
               fix: caps.isEmpty
                ? "Fine as long as the role stays this narrow. If guest access isn't needed, turn off unauthenticated identities on the pool."
                : "Scope the role to exactly what the app needs, per user: e.g. S3 access only to `private/${cognito-identity.amazonaws.com:sub}/*`, DynamoDB only with a `dynamodb:LeadingKeys` condition on the user's id, and no list/scan on whole tables or user pools. Turn off guest access if the app doesn't need it.",
               refs: ["https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html",
                      "https://docs.aws.amazon.com/cognito/latest/developerguide/role-based-access-control.html"],
               path: path + [PathStep("Signed in to AWS as", role)] + caps.prefix(4).map { PathStep("Can", $0) })
    }

    // MARK: S3 from outside

    func buckets() async {
        for b in ctx.all(.bucket).prefix(12) {
            guard budget() else { return }
            let url = URL(string: "https://s3.amazonaws.com/\(b.value)/?list-type=2&max-keys=3")!
            var res = await http.fetch(url, timeout: 10)
            if res.status == 301, let ep = res.text.firstMatch(#"(?<=<Endpoint>)[^<]+"#), let u2 = URL(string: "https://\(ep)/\(b.value)/?list-type=2&max-keys=3") {
                res = await http.fetch(u2, timeout: 10)
            }
            let base = [PathStep("Found in", b.source), PathStep("Bucket", b.value)]
            r.attempt("s3.list", b.value, res.status == 200 && res.text.contains("<ListBucketResult") ? .worked
                      : (res.status == 404 && res.text.contains("NoSuchBucket")) ? .worked : res.status == 403 ? .blocked : .inconclusive,
                      res.status == 200 ? "Anonymous listing returned files" : res.status == 404 ? "Bucket name is unclaimed" : res.status == 403 ? "AccessDenied for anonymous listing" : "HTTP \(res.status.map(String.init) ?? "-")")
            if res.status == 200 && res.text.contains("<ListBucketResult") {
                let keys = res.text.allMatches(#"(?<=<Key>)[^<]+"#).map { $0.0 }
                attack("attack.s3.list", "Anyone can list the files in s3://\(b.value)", .high, b.value, ev: "e.g. " + keys.prefix(3).joined(separator: ", "),
                       fix: "Remove public s3:ListBucket (and s3:GetObject unless the files are meant to be public), serve through CloudFront with Origin Access Control, and turn on Block Public Access.",
                       path: base + [PathStep("GET (no login)", "bucket listing returned")])
            } else if res.status == 404 && res.text.contains("NoSuchBucket") {
                attack("attack.s3.takeover", "Your app/site references s3://\(b.value), which doesn't exist - anyone can create it", .critical, b.value,
                       fix: "Create the bucket in your account right away (or remove the reference). Whoever registers it controls the files your app/site loads from it.",
                       refs: ["https://github.com/EdOverflow/can-i-take-over-xyz"],
                       path: base + [PathStep("GET", "NoSuchBucket - the name is unclaimed")])
            } else if res.status == 403 {
                attack("attack.s3.private", "s3://\(b.value) doesn't allow anonymous listing", .pass, b.value, path: base)
            }
        }
    }

    // MARK: Subdomain takeover fingerprints

    func takeovers() async {
        let hosts = ctx.locked { ctx.hosts.values.filter { !$0.cname.isEmpty } }
        let sigs: [(String, String, String)] = [
            ("NoSuchBucket", "S3", "Create the bucket with that exact name in your account, or delete the DNS record."),
            ("There isn't a GitHub Pages site here", "GitHub Pages", "Delete the DNS record or re-add the custom domain to your Pages repo."),
            ("no-such-app", "Heroku", "Delete the DNS record or re-create the Heroku app with this domain."),
            ("No such app", "Heroku", "Delete the DNS record or re-create the Heroku app with this domain."),
            ("DEPLOYMENT_NOT_FOUND", "Vercel", "Delete the DNS record or attach the domain to a Vercel project."),
            ("Not Found - Request ID", "Netlify", "Delete the DNS record or attach the domain to a Netlify site."),
            ("The specified bucket does not exist", "S3", "Create the bucket in your account or delete the DNS record."),
            ("404 Web Site not found", "Azure", "Delete the DNS record or re-create the Azure resource."),
        ]
        await DNSChecks(reporter: r).takeoverOnly(hosts.map { $0.name })
        var claimable: [String] = []
        defer {
            r.attempt("takeover", "\(hosts.count) subdomains with CNAMEs", hosts.isEmpty ? .skipped : claimable.isEmpty ? .blocked : .worked,
                      claimable.isEmpty ? "None of the \(hosts.count) CNAME targets (\(Set(hosts.map { $0.provider }.filter { !$0.isEmpty }).sorted().joined(separator: ", "))) is unclaimed"
                                        : "Unclaimed: " + claimable.joined(separator: ", "))
        }
        for h in hosts.prefix(40) {
            guard budget() else { return }
            for scheme in ["https", "http"] {
                let res = await http.fetch(URL(string: "\(scheme)://\(h.name)/")!, timeout: 8)
                guard let _ = res.status else { continue }
                if let sig = sigs.first(where: { res.text.contains($0.0) }) {
                    claimable.append("\(h.name) (\(sig.1))")
                    attack("attack.takeover", "Subdomain \(h.name) can be taken over (\(sig.1))", .critical, h.name,
                           ev: "\(h.name) → \(h.cname); page says '\(sig.0)'", fix: sig.2,
                           refs: ["https://github.com/EdOverflow/can-i-take-over-xyz"],
                           path: [PathStep("Found via", h.source), PathStep("CNAME", h.cname), PathStep("Response", "unclaimed \(sig.1) resource")])
                }
                break
            }
        }
    }

    // MARK: APIs without login

    func apiBases() -> [String] {
        // Dedicated API hosts first, then the sites themselves: many apps serve /api or /rest from the same origin.
        let web = ctx.locked { ctx.hosts.values.filter { ($0.status ?? 0) >= 200 && ($0.status ?? 0) < 400 }.map { $0.name } }.sorted().prefix(4).map { ctx.origin($0) }
        return apiHosts() + web.filter { !apiHosts().contains($0) }
    }

    func apiHosts() -> [String] {
        var bases = Set(ctx.all(.apiEndpoint).filter { $0.extra["websocket"] == nil }.map { $0.value })
        for h in ctx.locked({ Array(ctx.hosts.values) }) where h.status != nil && (h.name.hasPrefix("api") || h.services.contains("AWS Lambda / API Gateway")) {
            bases.insert(ctx.origin(h.name))
        }
        return bases.sorted()
    }

    func unauthenticatedAPIs() async {
        let paths = ctx.locked { ctx.paths }
        // Routes found in your code, plus a short list of common names attackers try against any API they find.
        let common = ["/health", "/status", "/version", "/config", "/me", "/user", "/users", "/profile", "/profiles", "/account", "/accounts",
                      "/admin", "/search", "/feed", "/posts", "/events", "/calendar", "/venues", "/artists", "/videos", "/tips", "/payments",
                      "/orders", "/notifications", "/messages", "/uploads", "/files", "/settings", "/stats", "/reports", "/export", "/debug"]
        let concrete = Array(Set(paths.keys.filter { !$0.contains("{") && !$0.contains(":") && !$0.contains("$") } + common)).sorted()
        // Parent routes joined with fragments, the way the app's own code builds URLs at runtime
        let parents = paths.keys.filter { !$0.contains("{") && !$0.contains("$") && $0.split(separator: "/").count >= 2 }.sorted().prefix(12)
        let frags = ctx.locked { Array(ctx.fragments) }.sorted().prefix(20)
        let combos = parents.flatMap { p in frags.map { p + $0 } }.filter { paths[$0] == nil }
        var requestsList: [(URL, String)] = []
        for b in apiBases() {
            requestsList.append((URL(string: b)!, b))
            for p in concrete.prefix(90) {
                if let u = URL(string: b + p) { requestsList.append((u, paths[p] ?? "")) }
            }
        }
        if let b = apiBases().first {
            for c in combos.prefix(150) { if let u = URL(string: b + c) { requestsList.append((u, "route pieces joined as your code does")) } }
        }
        // Same-origin API paths on your web hosts (routes the site's own JavaScript calls relative to itself)
        let mined = Set(paths.keys)
        for h in ctx.locked({ ctx.hosts.values.filter { $0.status == 200 }.map { $0.name } }).prefix(4) {
            for p in concrete.filter({ $0.hasPrefix("/api") || (mined.contains($0) && (paths[$0] ?? "").contains(h)) }).prefix(30) {
                if let u = URL(string: ctx.origin(h) + p) { requestsList.append((u, paths[p] ?? "")) }
            }
        }
        final class Results: @unchecked Sendable {
            let lock = NSLock()
            var open: [(String, String, Int, [String])] = []
            var protected = 0
            var protectedURLs: [URL] = []
            func add(_ x: (String, String, Int, [String])) { lock.lock(); open.append(x); lock.unlock() }
            func protect() { lock.lock(); protected += 1; lock.unlock() }
            func protect(_ u: URL) { lock.lock(); protected += 1; protectedURLs.append(u); lock.unlock() }
        }
        let results = Results()
        let forgedOK = Results()
        let adminBlocked = Results(), adminOpen = Results()
        let forged = Stealth.forgedAdminToken(sub: r.stealth?.identity ?? "danielsecurity")
        await forEachConcurrently(Array(requestsList.prefix(420)), limit: 4) { [self] (u, source) in
            guard budget() else { return }
            let res = await http.fetch(u, timeout: 10)
            guard let st = res.status else { return }
            if u.path.lowercased().contains("admin") { st == 200 ? adminOpen.protect() : (st == 401 || st == 403) ? adminBlocked.protect() : () }
            if st == 401 || st == 403 {
                results.protect(u)
                let f = await http.fetch(u, headers: ["Authorization": "Bearer " + forged], timeout: 10)
                if let s2 = f.status, s2 < 300, f.text != res.text {
                    forgedOK.protect()
                    attack("attack.api.alg_none", "API accepts a forged, unsigned token: \(u.path.isEmpty ? u.host ?? "" : u.path)", .critical, u.absoluteString,
                           ev: "No token → \(st); forged alg=none token claiming admin → \(s2)",
                           fix: "Verify JWT signatures against the issuer's JWKS, pin RS256, and check iss/aud/exp/token_use (aws-jwt-verify / jose). Or use an API Gateway JWT/Cognito authorizer.",
                           path: [PathStep("Found in", source), PathStep("No token", "HTTP \(st)"), PathStep("Forged token (alg=none)", "HTTP \(s2) - accepted")])
                }
                return
            }
            guard st == 200, let json = try? JSONSerialization.jsonObject(with: res.body) else { return }
            let (keys, records) = Attacks.shape(json)
            results.add((u.absoluteString, source, records, keys))
        }
        let pii: Set<String> = ["email", "phone", "phonenumber", "phone_number", "password", "passwordhash", "address", "dob", "birthdate",
                                "lat", "lng", "latitude", "longitude", "token", "accesstoken", "refreshtoken", "ssn", "stripecustomerid", "devicetoken", "pushtoken"]
        for (url, source, records, keys) in results.open {
            let p = URL(string: url)?.path ?? url
            if p.range(of: #"(?i)/(admin|internal|config|configuration|management|debug)(/|$|-)"#, options: .regularExpression) != nil {
                attack("attack.api.admin_anon", "Admin or configuration endpoint answers without login: \(p)", .high, url,
                       ev: "\(records) record(s); fields: \(keys.sorted().prefix(10).joined(separator: ", "))",
                       fix: "Require an admin role on every admin/configuration route; serve internal configuration only to your backend.",
                       path: [PathStep("Found in", source), PathStep("GET \(p) (no login)", "200 - admin data")])
                continue
            }
            let hits = keys.filter { pii.contains($0.lowercased().replacingOccurrences(of: "_", with: "")) || pii.contains($0.lowercased()) }
            if !hits.isEmpty {
                attack("attack.api.pii", "API returns personal data without login: \(URL(string: url)?.path ?? url)", .high, url,
                       ev: "\(records) record(s); sensitive fields: \(hits.sorted().joined(separator: ", "))",
                       fix: "Require auth on this route, or strip personal fields from the public response. If the route is meant to be public, mark it Accepted and keep its response minimal (OWASP API3).",
                       path: [PathStep("Found in", source), PathStep("GET (no login)", "200 with \(records) record(s)"), PathStep("Contains", hits.sorted().joined(separator: ", "))])
            } else if records >= 2 {
                attack("attack.api.open", "API returns data without login: \(URL(string: url)?.path ?? url)", .low, url,
                       ev: "\(records) records; fields: \(keys.sorted().prefix(10).joined(separator: ", "))",
                       fix: "Fine if this data is meant to be public (mark it Accepted). Otherwise add an authorizer.",
                       path: [PathStep("Found in", source), PathStep("GET (no login)", "200 with \(records) records")])
            }
        }
        openRoutes = results.open.compactMap { URL(string: $0.0) }
        protectedRoutes = results.protectedURLs
        let probed = min(requestsList.count, 260)
        let hostsList = Set(requestsList.compactMap { $0.0.host }).sorted()
        if probed == 0 {
            r.attempt("api.unauth", "-", .skipped, "No API endpoints were found in the app build or website code")
        } else {
            r.attempt("api.unauth", hostsList.joined(separator: ", "), results.open.isEmpty ? .blocked : .worked,
                      "\(probed) URLs called without login: \(results.protected) require login, \(results.open.count) answered with data")
            r.attempt("api.forged", hostsList.joined(separator: ", "), results.protected == 0 ? .inconclusive : forgedOK.protected > 0 ? .worked : .blocked,
                      results.protected == 0 ? "No login-protected route found to try a forged token on"
                        : forgedOK.protected > 0 ? "\(forgedOK.protected) of \(results.protected) protected routes accepted an unsigned token"
                        : "All \(results.protected) protected routes rejected an unsigned (alg=none) admin token")
            let admin = requestsList.prefix(420).map { $0.0 }.filter { $0.path.lowercased().contains("admin") }
            if !admin.isEmpty {
                r.attempt("api.admin.anon", Set(admin.map { $0.path }).sorted().prefix(4).joined(separator: ", "),
                          adminOpen.protected > 0 ? .worked : adminBlocked.protected > 0 ? .blocked : .inconclusive,
                          "\(admin.count) admin URL(s) called without login: \(adminBlocked.protected) require login, \(adminOpen.protected) answered")
            }
        }
        r.note("Recon: probed \(requestsList.prefix(420).count) API URLs: \(results.open.count) answer without login, \(results.protected) require auth")
    }

    /// Field names and record count of a JSON response (values are never kept).
    static func shape(_ json: Any) -> ([String], Int) {
        var keys = Set<String>()
        var records = 0
        func walk(_ o: Any, _ depth: Int) {
            guard depth < 6 else { return }
            if let a = o as? [Any] {
                records = max(records, a.count)
                for x in a.prefix(5) { walk(x, depth + 1) }
            } else if let d = o as? J {
                if records == 0 { records = 1 }
                for (k, v) in d { keys.insert(k); walk(v, depth + 1) }
            }
        }
        walk(json, 0)
        return (Array(keys), records)
    }

    // MARK: WebSocket APIs

    func websockets() async {
        for f in ctx.all(.apiEndpoint).filter({ $0.extra["websocket"] != nil }).prefix(4) {
            guard let url = URL(string: f.value) else { continue }
            let (ok, err) = await Attacks.websocketConnects(url, ua: r.stealth?.ua())
            rec("ws", "CONNECT", url.host ?? "", url.path.isEmpty ? "/" : url.path, ok ? "open" : "refused")
            let base = [PathStep("Found in", f.source), PathStep("WebSocket API", f.value)]
            r.attempt("ws.connect", f.value, ok ? .worked : (err.contains("401") || err.contains("403") || err.lowercased().contains("bad response")) ? .blocked : .inconclusive,
                      ok ? "Connected with no token" : "Connection without a token refused")
            if ok {
                attack("attack.ws.noauth", "WebSocket API accepts connections without login", .medium, f.value,
                       ev: "Connected and exchanged a ping with no token",
                       fix: "Add a REQUEST authorizer to the $connect route that validates the user's JWT (passed as a query parameter or header), and check the caller on each route/message. Without it, anyone can connect and call every route the API exposes.",
                       refs: ["https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-lambda-auth.html"],
                       path: base + [PathStep("Connect (no token)", "accepted")])
            } else if err.contains("401") || err.contains("403") || err.lowercased().contains("bad response") {
                attack("attack.ws.auth", "WebSocket API rejects connections without login", .pass, f.value, path: base)
            }
        }
    }

    /// Opens a WebSocket and sends one ping. Nothing else is sent.
    static func websocketConnects(_ url: URL, ua: String? = nil) async -> (Bool, String) {
        final class Once: @unchecked Sendable {
            let lock = NSLock(); var done = false
            func first() -> Bool { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
        }
        let once = Once()
        var wreq = URLRequest(url: url)
        if let ua { wreq.setValue(ua, forHTTPHeaderField: "User-Agent") }
        let task = URLSession.shared.webSocketTask(with: wreq)
        task.resume()
        return await withCheckedContinuation { cont in
            task.sendPing { err in
                guard once.first() else { return }
                task.cancel(with: .normalClosure, reason: nil)
                cont.resume(returning: (err == nil, err.map { "\($0)" } ?? ""))
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + 10) {
                guard once.first() else { return }
                task.cancel(with: .goingAway, reason: nil)
                cont.resume(returning: (false, "timeout"))
            }
        }
    }

    // MARK: AppSync

    func appsync() async {
        var pairs: [(String, String, String)] = []
        for k in ctx.all(.appsyncKey) { if let e = k.extra["endpoint"] { pairs.append((e, k.value, k.source)) } }
        for g in ctx.all(.graphql) { if let k = g.extra["apiKey"] { pairs.append((g.value, k, g.source)) } }
        var seen = Set<String>()
        for (endpoint, key, source) in pairs where seen.insert(endpoint + key).inserted {
            let base = [PathStep("Found in", source), PathStep("Endpoint + public API key", endpoint)]
            guard let schema = await gql(endpoint, key, "{ __schema { queryType { fields { name } } } }"),
                  let fields = (((schema["__schema"] as? J)?["queryType"] as? J)?["fields"] as? [J])?.map({ $0.s("name") }) else { continue }
            attack("attack.appsync.schema", "Public AppSync API key reveals the full GraphQL schema", .medium, endpoint,
                   ev: "\(fields.count) queries, e.g. \(fields.prefix(8).joined(separator: ", "))",
                   fix: "Disable introspection, and only expose truly public data through the API_KEY auth mode (per-field @aws_api_key).",
                   path: base + [PathStep("Introspection", "\(fields.count) queries listed")])
            for q in fields.filter({ $0.hasPrefix("list") || $0.hasPrefix("search") }).prefix(8) {
                if let d = await gql(endpoint, key, "query { \(q)(limit: 1) { items { __typename } } }"),
                   let items = (d[q] as? J)?["items"] as? [Any], !items.isEmpty {
                    attack("attack.appsync.read", "Public API key can read \(q) records", .high, endpoint,
                           fix: "Change \(q)'s auth to Cognito user pools (owner-based rules) unless these records are meant to be public.",
                           path: base + [PathStep("Query \(q)", "returned records with only the public key")])
                }
            }
        }
    }

    func gql(_ endpoint: String, _ key: String, _ query: String) async -> J? {
        guard budget(), let url = URL(string: endpoint) else { return nil }
        var req = URLRequest(url: url, timeoutInterval: 12)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(key, forHTTPHeaderField: "x-api-key")
        if let ua = r.stealth?.ua() { req.setValue(ua, forHTTPHeaderField: "User-Agent") }
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["query": query])
        if let h = url.host { rec("http", "POST", h, url.path.isEmpty ? "/graphql" : url.path, "sent") }
        guard let (d, _) = try? await URLSession.shared.data(for: req), let j = (try? JSONSerialization.jsonObject(with: d)) as? J else { return nil }
        return j["data"] as? J
    }

    // MARK: Firebase

    func firebase() async {
        for f in ctx.all(.firebase).prefix(3) {
            let base = [PathStep("Found in", f.source), PathStep("Firebase project", f.value)]
            let dbURL = f.extra["databaseURL"] ?? "https://\(f.value)-default-rtdb.firebaseio.com"
            let db = await http.fetch(URL(string: dbURL + "/.json?shallow=true")!, timeout: 10)
            if db.status == 200 {
                let empty = db.text.trimmed == "null"
                attack("attack.firebase.rtdb", empty ? "Firebase Realtime Database is readable by anyone (currently empty)" : "Firebase Realtime Database is readable by anyone",
                       empty ? .medium : .critical, dbURL,
                       ev: empty ? "" : "top-level keys: \((parseJSON(db.text) as? J)?.keys.sorted().prefix(10).joined(separator: ", ") ?? "?")",
                       fix: "Lock the rules: `\".read\": \"auth != null\"` at minimum, with per-user rules (`$uid === auth.uid`).",
                       path: base + [PathStep("GET /.json (no login)", "200")])
            }
            if let key = f.extra["apiKey"] {
                for coll in ["users", "profiles", "accounts", "orders", "messages", "posts"] {
                    guard budget() else { break }
                    let u = URL(string: "https://firestore.googleapis.com/v1/projects/\(f.value)/databases/(default)/documents/\(coll)?pageSize=1&key=\(key)")!
                    let res = await http.fetch(u, timeout: 10)
                    if res.status == 200, res.text.contains("\"documents\"") {
                        attack("attack.firebase.firestore", "Firestore collection '\(coll)' is readable by anyone", .critical, f.value,
                               fix: "Fix Firestore security rules: require request.auth and restrict documents to their owner.",
                               path: base + [PathStep("GET \(coll) (no login)", "documents returned")])
                    }
                }
                var req = URLRequest(url: URL(string: "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=\(key)")!, timeoutInterval: 10)
                req.httpMethod = "POST"
                req.setValue("application/json", forHTTPHeaderField: "Content-Type")
                if let ua = r.stealth?.ua() { req.setValue(ua, forHTTPHeaderField: "User-Agent") }
                req.httpBody = Data(#"{"email":"not-an-email","password":"a","returnSecureToken":true}"#.utf8)   // invalid on purpose: never creates a user
                rec("http", "POST", "identitytoolkit.googleapis.com", "/v1/accounts:signUp", "sent")
                if let (d, _) = try? await URLSession.shared.data(for: req) {
                    let t = String(decoding: d, as: UTF8.self)
                    if t.contains("INVALID_EMAIL") || t.contains("WEAK_PASSWORD") {
                        attack("attack.firebase.signup_open", "Anyone can create a Firebase account for \(f.value)", .info, f.value,
                               fix: "Normal for consumer apps; it means rules that only check `auth != null` are effectively public.",
                               path: base + [PathStep("signUp (no login)", "accepted by Firebase Auth")])
                    }
                }
            }
            if let bucket = f.extra["storageBucket"] {
                let s = await http.fetch(URL(string: "https://firebasestorage.googleapis.com/v0/b/\(bucket)/o?maxResults=3")!, timeout: 10)
                if s.status == 200, s.text.contains("\"items\"") {
                    attack("attack.firebase.storage", "Firebase Storage bucket can be listed by anyone", .high, bucket,
                           fix: "Require auth in Storage rules and scope paths to the user's uid.",
                           path: base + [PathStep("List files (no login)", "200")])
                }
            }
        }
    }

    // MARK: Supabase

    func supabase() async {
        for f in ctx.all(.supabase).prefix(3) {
            guard let anon = f.extra["anonKey"] else { continue }
            let base = [PathStep("Found in", f.source), PathStep("Supabase project + public anon key", f.value)]
            let h = ["apikey": anon, "Authorization": "Bearer \(anon)"]
            let spec = await http.fetch(URL(string: "\(f.value)/rest/v1/")!, headers: h, timeout: 10)
            let tables = ((parseJSON(spec.text) as? J)?.d("definitions").keys).map { Array($0) } ?? []
            for t in tables.sorted().prefix(12) {
                guard budget() else { break }
                let res = await http.fetch(URL(string: "\(f.value)/rest/v1/\(t)?select=*&limit=1")!, headers: h, timeout: 10)
                if res.status == 200, let arr = parseJSON(res.text) as? [J], let row = arr.first {
                    attack("attack.supabase.table", "Table '\(t)' is readable with the public anon key", .critical, f.value,
                           ev: "fields: \(row.keys.sorted().prefix(10).joined(separator: ", "))",
                           fix: "Enable Row Level Security on '\(t)' and add policies scoped to auth.uid(). Never rely on the anon key being secret.",
                           refs: ["https://supabase.com/docs/guides/database/postgres/row-level-security"],
                           path: base + [PathStep("GET /rest/v1/\(t)", "rows returned")])
                }
            }
        }
    }
}

// MARK: - Two test accounts: cross-user access and privilege escalation

struct TestAccounts {
    let a: Attacks
    init(attacks: Attacks) { a = attacks }

    struct Session { var id = ""; var access = ""; var idToken = ""; var ids = Set<String>(); var label: String }

    func login(_ acct: ScanSecrets.Account, label: String) async -> Session? {
        var s = Session(label: label)
        if !acct.token.isEmpty {
            s.access = acct.token; s.idToken = acct.token
        } else if acct.isSet {
            for (pool, client, _) in a.poolClientPairs() {
                let (j, err) = await a.outsider(["cognito-idp", "initiate-auth", "--client-id", client, "--auth-flow", "USER_PASSWORD_AUTH",
                                                 "--auth-parameters", "USERNAME=\(acct.username),PASSWORD=\(acct.password)"], region: Attacks.region(of: pool))
                if let res = j?.d("AuthenticationResult"), let at = res.str("AccessToken") {
                    s.access = at; s.idToken = res.s("IdToken"); break
                }
                a.r.note("Recon: test \(label) login via \(client): \(err.prefix(140))")
            }
        }
        guard !s.access.isEmpty else { return nil }
        let p = JWT.payload(s.idToken.isEmpty ? s.access : s.idToken) ?? [:]
        s.id = p.s("sub")
        for k in ["sub", "username", "cognito:username", "email", "preferred_username"] { if let v = p.str(k), !v.isEmpty { s.ids.insert(v) } }
        // Some apps nest the user in the token (e.g. {"data": {"id": 7, "email": …}, "bid": 6})
        for (k, v) in p where k != "iat" && k != "exp" && k != "nbf" {
            if let d = v as? J { for kk in ["id", "email", "username", "userId"] { if let x = d[kk] { s.ids.insert("\(x)") } } }
            else if k.range(of: #"(?i)^(uid|userid|user_id|bid|accountid|tenantid|id)$"#, options: .regularExpression) != nil { s.ids.insert("\(v)") }
        }
        s.ids = s.ids.filter { $0.count >= 1 && $0 != "0" }
        return s
    }

    static func emails(_ text: String) -> Set<String> {
        Set(text.allMatches(#"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,12}"#).map { $0.0.lowercased() }
            .filter { !$0.hasSuffix("@example.invalid") && !$0.contains("noreply") && !$0.contains("no-reply") && !$0.contains("support@") })
    }
    static func looksLikeObjectID(_ s: String) -> Bool {
        s.range(of: #"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24})$"#, options: .regularExpression) != nil
    }

    func run() async {
        guard a.secrets.userA.isSet && a.secrets.userB.isSet else {
            a.r.add(Finding("attack.testaccounts.unset", "Cross-user tests skipped: add two test accounts in project settings", .info, .exposure,
                            fix: "Create two ordinary test users in your app (with a little data each) and enter them under Test accounts. DanielSecurity then checks whether one user can read or change the other's data."))
            return
        }
        guard var A = await login(a.secrets.userA, label: "A"), var B = await login(a.secrets.userB, label: "B") else {
            a.r.attempt("testaccounts.login", "A, B", .inconclusive, "Couldn't sign in the test accounts")
            a.r.add(Finding("attack.testaccounts.login", "Couldn't sign in the test accounts", .info, .exposure,
                            fix: "If your app client only allows SRP sign-in, paste each test user's ID or access token instead of a password (tokens expire after ~1 hour)."))
            return
        }
        a.r.attempt("testaccounts.login", "A, B", .worked, "Both test accounts signed in")
        let ownIDs = A.ids                                   // from A's own token, before any responses are read
        let myEmails = TestAccounts.emails(ownIDs.joined(separator: " "))
        // 1. Logged-in user -> AWS credentials (authenticated identity-pool role)
        for f in a.ctx.all(.identityPool).prefix(2) {
            guard let pool = a.ctx.all(.userPool).first?.value, !A.idToken.isEmpty else { break }
            let region = Attacks.region(of: f.value)
            let login = "cognito-idp.\(Attacks.region(of: pool)).amazonaws.com/\(pool)=\(A.idToken)"
            guard let id = await a.outsider(["cognito-identity", "get-id", "--identity-pool-id", f.value, "--logins", login], region: region).0?.str("IdentityId"),
                  let c = await a.outsider(["cognito-identity", "get-credentials-for-identity", "--identity-id", id, "--logins", login], region: region).0?.d("Credentials"),
                  let key = c.str("AccessKeyId") else {
                a.r.attempt("identity.authenticated", f.value, .blocked, "The identity pool gave no AWS keys for test user A's login")
                continue
            }
            let open = a.signupOpen[pool] == true
            await a.reportCredentials(AWSCreds(key: key, secret: c.s("SecretKey"), session: c.s("SessionToken")), region: region,
                                      who: open ? "any user who signs up" : "any logged-in user",
                                      path: [PathStep("Found in", f.source)] + (open ? [PathStep("SignUp", "open to anyone")] : [])
                                        + [PathStep("Log in as test user A", "ID token"), PathStep("GetCredentialsForIdentity", "temporary AWS keys")],
                                      resource: f.value, idPrefix: "attack.identity.authenticated")
        }
        // 2. Writable privilege attributes (no-op: write back the current value)
        if let pool = a.ctx.all(.userPool).first?.value, let user = await a.outsider(["cognito-idp", "get-user", "--access-token", A.access], region: Attacks.region(of: pool)).0 {
            for attr in user.a("UserAttributes") where attr.s("Name").range(of: #"(?i)role|admin|group|tier|plan|premium|pro|staff|verified|credit|balance|level|perm"#, options: .regularExpression) != nil
                && attr.s("Name").hasPrefix("custom:") {
                let (ok, err) = await a.outsider(["cognito-idp", "update-user-attributes", "--access-token", A.access,
                                                  "--user-attributes", "Name=\(attr.s("Name")),Value=\(attr.s("Value"))"], region: Attacks.region(of: pool))
                a.r.attempt("cognito.attr", attr.s("Name"), ok != nil ? .worked : .blocked, ok != nil ? "User could rewrite it" : "Rejected")
                if ok != nil {
                    a.attack("attack.cognito.writable_attr", "Users can change their own \(attr.s("Name"))", .critical, pool,
                             ev: "UpdateUserAttributes accepted a write to \(attr.s("Name")) using only the user's own token (the same value was written back)",
                             fix: "Remove write permission for \(attr.s("Name")) from the app client's writable attributes, and never trust user-writable attributes for authorization.",
                             path: [PathStep("Log in as test user A", "access token"), PathStep("UpdateUserAttributes", "\(attr.s("Name")) is writable")])
                } else if err.contains("NotAuthorized") {
                    a.attack("attack.cognito.attr_protected", "\(attr.s("Name")) can't be changed by users", .pass, pool, path: [PathStep("UpdateUserAttributes", "rejected")])
                }
            }
        }
        await crossUser(A: A, B: B, ownIDs: ownIDs, myEmails: myEmails)
    }

    /// Signs in both test accounts and runs only the cross-user tests (used by the self-test).
    func crossUserFromBrowser() async {
        guard let A = await login(a.secrets.userA, label: "A"), let B = await login(a.secrets.userB, label: "B") else { return }
        await crossUser(A: A, B: B, ownIDs: A.ids, myEmails: TestAccounts.emails(A.ids.joined(separator: " ")), full: false)
    }

    func crossUser(A A0: Session, B B0: Session, ownIDs: Set<String>, myEmails: Set<String>, full: Bool = true) async {
        var A = A0, B = B0
        // 3. Cross-user reads on your APIs
        let bases = a.apiBases()
        let paths = a.ctx.locked { Array(a.ctx.paths.keys) } + a.cfg.objectPaths
        func get(_ u: URL, _ s: Session) async -> HTTPResult {
            var res = await a.http.fetch(u, headers: ["Authorization": "Bearer \(s.idToken.isEmpty ? s.access : s.idToken)"], timeout: 10)
            if res.status == 401 || res.status == 403, !s.idToken.isEmpty {
                res = await a.http.fetch(u, headers: ["Authorization": "Bearer \(s.access)"], timeout: 10)
            }
            return res
        }
        func harvest(_ data: Data, into s: inout Session) {
            guard let j = try? JSONSerialization.jsonObject(with: data) else { return }
            func walk(_ o: Any, _ d: Int) {
                guard d < 5, s.ids.count < 40 else { return }
                if let dict = o as? J {
                    for (k, v) in dict {
                        if k.range(of: #"(?i)^(id|uuid|sub|userid|user_id|ownerid|owner|username|handle)$|id$"#, options: .regularExpression) != nil,
                           let sv = (v as? String) ?? (v as? NSNumber).map({ "\($0)" }), sv.count >= 3 { s.ids.insert(sv) }
                        walk(v, d + 1)
                    }
                } else if let arr = o as? [Any] { for x in arr.prefix(5) { walk(x, d + 1) } }
            }
            walk(j, 0)
        }
        var concrete: [URL] = []
        for b in bases { for p in paths where !p.contains("{") && !p.contains("$") && !p.contains(":") { if let u = URL(string: b + p) { concrete.append(u) } } }
        let browserGETs = a.ctx.locked { a.ctx.apiGETs }                 // what the signed-in app really requested, queries included
        // Interleave mined routes and browser URLs so neither crowds the other out of the capped lists below
        var mixed: [URL] = [], seenU = Set<String>()
        for i in 0..<max(concrete.count, browserGETs.count) {
            for u in [i < concrete.count ? concrete[i] : nil, i < browserGETs.count ? browserGETs[i] : nil].compactMap({ $0 }) where seenU.insert(u.absoluteString).inserted { mixed.append(u) }
        }
        concrete = mixed
        var foreign = Set<String>()                                     // object IDs seen in A's responses that aren't A's
        var exposureSeen = Set<String>()
        var adminTried = 0, adminOpen = 0
        defer {
            if adminTried > 0 {
                a.r.attempt("api.admin.user", "\(adminTried) admin route(s)", adminOpen > 0 ? .worked : .blocked,
                            adminOpen > 0 ? "\(adminOpen) admin route(s) answered an ordinary user" : "All \(adminTried) admin route(s) refused an ordinary user")
            }
        }
        for u in concrete.prefix(120) {
            let ra = await get(u, A), rb = await get(u, B)
            if u.path.lowercased().contains("admin") { adminTried += 1; if ra.status == 200 { adminOpen += 1 } }
            if ra.status == 200 {
                harvest(ra.body, into: &A)
                var tmp = Session(label: "x"); harvest(ra.body, into: &tmp)
                foreign.formUnion(tmp.ids.filter { TestAccounts.looksLikeObjectID($0) })
                // Excessive data exposure: an ordinary user is handed other people's email addresses
                let others = TestAccounts.emails(ra.text).subtracting(myEmails)
                if others.count >= 2, exposureSeen.insert(u.path).inserted {
                    a.attack("attack.api.excessive_data", "\(u.path) gives an ordinary user other people's email addresses", .high, u.absoluteString,
                             ev: "Signed in as test user A, the response contained \(others.count) email address(es) that aren't A's",
                             fix: "Return only the fields the screen needs. Build response DTOs explicitly instead of serialising whole user/owner objects (OWASP API3 - excessive data exposure).",
                             refs: ["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"],
                             path: [PathStep("Log in as test user A", "ordinary account"), PathStep("GET \(u.path)", "other users' emails (and often IDs) in the response")])
                }
            }
            if rb.status == 200 { harvest(rb.body, into: &B) }
            if u.path.lowercased().contains("admin"), ra.status == 200 {
                a.attack("attack.api.admin", "Ordinary user can use admin endpoint \(u.path)", .critical, u.absoluteString,
                         fix: "Check the caller's role/group server-side (e.g. cognito:groups contains 'admin') on every admin route.",
                         path: [PathStep("Log in as test user A", "ordinary account"), PathStep("GET \(u.path)", "200")])
            }
        }
        let bOnly = Array(B.ids.subtracting(A.ids).prefix(6))
        var tested = 0, leaks = 0
        // Templates (/users/{id}) and concrete URLs that contain A's own identifiers
        var candidates: [(String, String)] = []   // (url with B id, description)
        for b in bases {
            for p in paths {
                if let range = p.range(of: #"\{[^}]+\}|:[A-Za-z_]+|\$\{[^}]+\}"#, options: .regularExpression) {
                    for bid in bOnly { candidates.append((b + p.replacingCharacters(in: range, with: bid), p)) }
                } else {
                    for aid in A.ids where p.contains(aid) { for bid in bOnly { candidates.append((b + p.replacingOccurrences(of: aid, with: bid), p)) } }
                }
            }
        }
        // Other people's objects: swap foreign IDs (and small numbers for numeric IDs) into URLs the app really calls
        foreign.subtract(ownIDs)
        let idSlot = #"^([0-9]+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24}|null|undefined)$"#
        var swaps: [(String, String)] = []
        for u in concrete where swaps.count < 120 {
            let segs = u.path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
            for (i, sgm) in segs.enumerated() where sgm.range(of: idSlot, options: .regularExpression) != nil {
                let numeric = Int(sgm) != nil || sgm == "null" || sgm == "undefined"
                let uuidish = sgm.contains("-") || sgm.count == 24
                let values = (uuidish || sgm == "null" ? foreign.filter { $0.contains("-") || $0.count == 24 }.sorted().prefix(4).map { $0 } : [])
                    + (numeric ? ["1", "2", "3"] : [])
                for v in values where v != sgm {
                    var s2 = segs; s2[i] = v
                    var c = URLComponents(url: u, resolvingAgainstBaseURL: false); c?.path = s2.joined(separator: "/")
                    if let nu = c?.url { swaps.append((nu.absoluteString, segs.enumerated().map { $0.offset == i ? "{id}" : $0.element }.joined(separator: "/"))) }
                }
            }
            for item in URLComponents(url: u, resolvingAgainstBaseURL: false)?.queryItems ?? [] where item.name.range(of: #"(?i)id$"#, options: .regularExpression) != nil {
                let vals = Int(item.value ?? "") != nil || (item.value ?? "").isEmpty ? ["1", "2", "3"] : foreign.sorted().prefix(4).map { $0 }
                for v in vals where v != item.value {
                    var c = URLComponents(url: u, resolvingAgainstBaseURL: false)
                    let items = (c?.queryItems ?? []).map { $0.name == item.name ? URLQueryItem(name: $0.name, value: v) : $0 }
                    c?.queryItems = items
                    if let nu = c?.url { swaps.append((nu.absoluteString, u.path + "?\(item.name)={id}")) }
                }
            }
        }
        // Route templates from JavaScript ("/api/v2/vehicle/{carId}/location"): the service prefix comes from URLs the app
        // really calls (/identity/api/v2/vehicle/vehicles → /identity), and the slot gets other people's IDs
        let foreignIDs = foreign.filter { $0.contains("-") || $0.count == 24 }.sorted().prefix(4)
        for p in paths where p.range(of: #"\{[A-Za-z_]\w*\}"#, options: .regularExpression) != nil && swaps.count < 160 {
            let segs = p.split(separator: "/").map(String.init)
            let stem = "/" + segs.prefix(min(3, segs.firstIndex { $0.hasPrefix("{") } ?? segs.count)).joined(separator: "/")
            var prefixes = Set([""])
            for g in browserGETs { if let r = g.path.range(of: stem), r.lowerBound > g.path.startIndex { prefixes.insert(String(g.path[..<r.lowerBound])) } }
            for b in bases { for pre in prefixes {
                guard let range = p.range(of: #"\{[A-Za-z_]\w*\}"#, options: .regularExpression) else { continue }
                for v in (foreignIDs.isEmpty ? ["1", "2", "3"] : Array(foreignIDs)) {
                    swaps.append((b + pre + p.replacingCharacters(in: range, with: v), pre + p))
                }
            } }
        }
        // Query IDs the JavaScript adds that the browser didn't use ("?report_id=" on /mechanic_report)
        let minedIDParams = a.ctx.locked { a.ctx.params.values.flatMap { $0 } }.filter { $0.range(of: #"(?i)(_id|Id)$"#, options: .regularExpression) != nil }
        for u in browserGETs where u.query == nil && swaps.count < 200 {
            for name in Set(minedIDParams) {
                let stem = name.replacingOccurrences(of: #"(?i)_?id$"#, with: "", options: .regularExpression).lowercased()
                guard stem.count >= 3, u.path.lowercased().contains(stem) else { continue }
                for v in ["1", "2", "3"] {
                    var c = URLComponents(url: u, resolvingAgainstBaseURL: false); c?.queryItems = [URLQueryItem(name: name, value: v)]
                    if let nu = c?.url { swaps.append((nu.absoluteString, u.path + "?\(name)={id}")) }
                }
            }
        }
        var leakedTemplates = Set<String>()
        func norm(_ t: String) -> String { t.replacingOccurrences(of: #"\{[^}]*\}"#, with: "{id}", options: .regularExpression) }
        for (urlString, template0) in swaps where !leakedTemplates.contains(norm(template0)) {
            let template = norm(template0)
            guard let u = URL(string: urlString), a.budget() else { continue }
            tested += 1
            let res = await get(u, A)
            guard res.status == 200 else { continue }
            let others = TestAccounts.emails(res.text).subtracting(myEmails)
            guard !others.isEmpty, (try? JSONSerialization.jsonObject(with: res.body)) != nil else { continue }
            leakedTemplates.insert(template); leaks += 1
            a.attack("attack.api.bola", "User A can read other users' data at \(template)", .critical, urlString,
                     ev: "With A's token, asking for an object that isn't A's returned 200 with another person's data (\(others.count) email address(es) that aren't A's)",
                     fix: "Check ownership on every object access: load the object, compare its owner to the caller from the verified token, return 404 if they differ (OWASP API1 - BOLA).",
                     refs: ["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"],
                     path: [PathStep("Log in as test user A", "ordinary account"), PathStep("Find someone else's ID", "in lists the app shows, or by counting"),
                            PathStep("GET \(template)", "200 - another user's data returned to A")])
        }
        for (urlString, template) in candidates.prefix(80) {
            guard let u = URL(string: urlString) else { continue }
            tested += 1
            let asA = await get(u, A)
            guard asA.status == 200 else { continue }
            let text = asA.text
            let asB = await get(u, B)
            // B's data came back to A only if one of B's own identifiers is in the response as a real value
            let leaked = bOnly.contains { TestAccounts.hasID(text, $0) } && !A.ids.contains { TestAccounts.hasID(text, $0) && !B.ids.contains($0) }
            _ = asB
            if leaked {
                leaks += 1
                a.attack("attack.api.bola", "User A can read user B's data at \(template)", .critical, urlString,
                         ev: "Request for B's object with A's token returned 200 with B's data (\(Attacks.shape((try? JSONSerialization.jsonObject(with: asA.body)) ?? [:]).0.sorted().prefix(8).joined(separator: ", ")))",
                         fix: "Check ownership on every object access: load the object, compare its owner to the caller's `sub` from the verified token, return 404 if they differ. Don't trust IDs from the URL or body (OWASP API1 - BOLA).",
                         refs: ["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"],
                         path: [PathStep("Log in as test user A", "ordinary account"), PathStep("Learn B's id", "from B's own responses"),
                                PathStep("GET \(template) with B's id", "200 - B's data returned to A")])
            }
        }
        if tested > 0 {
            a.r.attempt("api.bola", "\(tested) requests", leaks > 0 ? .worked : .blocked,
                        leaks > 0 ? "\(leaks) route(s) returned B's data to A" : "\(tested) requests for B's objects with A's token were refused")
        } else {
            a.r.attempt("api.bola", "-", .skipped, "No object URLs to try")
        }
        if tested > 0 && leaks == 0 {
            a.attack("attack.api.bola_ok", "No cross-user data access found (\(tested) attempts)", .pass, bases.first ?? "", path: [PathStep("Tested", "\(tested) requests for B's objects using A's token")])
        } else if tested == 0 {
            a.r.add(Finding("attack.api.bola_untested", "Cross-user tests had no object URLs to try", .info, .exposure,
                            fix: "Add your object routes under Test accounts → Object paths, e.g. /users/{id}, /posts/{postId}, /tips/{id}."))
        }
        guard full else { return }
        await accessMatrix(A: A, B: B, urls: Array(concrete.prefix(80)))
        predictableIDs(A: A, B: B)
        await massAssignment(A: A, urls: Array(concrete.prefix(80)))
        await registrationMassAssignment()
        await cacheDeception(A: A, urls: Array(concrete.prefix(80)))
        await raceConditions(A: A)
        await tokenAttacks(A: A, urls: Array(concrete.prefix(80)))   // last: ends by signing test user A out
    }
}
