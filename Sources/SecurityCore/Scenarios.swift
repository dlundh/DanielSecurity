import Foundation

// Attack scenarios: the findings and surface of one scan, re-told as the step-by-step plans a real attacker
// would follow to reach a goal (an account, your data, your AWS account, your customers' money).
// Every step is marked from evidence: works (the attacker gets through), needs (works only with something
// outside the scan - a victim's click, another bug), blocked (verified stopped), or untested.
// Scenarios are derived on the fly from a report, so decisions and older reports work too.

public struct Scenario: Codable, Identifiable, Sendable {
    public enum Verdict: String, Codable, Sendable, CaseIterable {
        case works = "Works now", worksIf = "Works if…", untested = "Not tested", blocked = "Blocked"
        public var rank: Int { Verdict.allCases.firstIndex(of: self)! }
    }
    public enum State: String, Codable, Sendable {
        case works, needs, untested, blocked, unreached
    }
    public struct Step: Codable, Hashable, Sendable {
        public var state: State
        public var action: String          // what the attacker does
        public var outcome: String         // what happened / what they get
        public var evidence: String = ""   // from the scan
        public var command: String = ""    // read-only command to see it yourself
        public var fix: String = ""        // what breaks the chain at this step
        public var optional = false        // helps the attacker but isn't required
        public init(_ state: State, _ action: String, _ outcome: String, evidence: String = "", command: String = "", fix: String = "", optional: Bool = false) {
            self.state = state; self.action = action; self.outcome = outcome
            self.evidence = evidence; self.command = command; self.fix = fix; self.optional = optional
        }
    }

    public var id: String
    public var goal: String             // e.g. "Read another user's private data"
    public var attacker: String         // who can do this
    public var impact: String           // what they end up with
    public var severity: Severity       // how bad it is if it works
    public var steps: [Step]
    public var verdict: Verdict = .untested
    public var summary = ""
    public var breakStep: Int?          // the step to fix first
    public var howToTest = ""

    /// Severity used for ranking: full if it works, one notch lower if it needs something extra.
    public var effectiveSeverity: Severity {
        switch verdict {
        case .works: severity
        case .worksIf: Severity.allCases[min(severity.rank + 1, Severity.low.rank)]
        default: .info
        }
    }

    mutating func settle(untestedHint: String) {
        var blockedAt: Int?
        for i in steps.indices where !steps[i].optional {
            if blockedAt != nil { if steps[i].state != .blocked { steps[i].state = .unreached } ; continue }
            if steps[i].state == .blocked { blockedAt = i }
        }
        let req = steps.indices.filter { !steps[$0].optional }
        if let b = blockedAt {
            verdict = .blocked
            summary = "Stopped at step \(b + 1): \(steps[b].outcome)"
        } else if let u = req.first(where: { steps[$0].state == .untested }) {
            verdict = .untested
            summary = "Step \(u + 1) wasn't tested: \(steps[u].action.lowercasedFirst)"
            howToTest = untestedHint
        } else if req.contains(where: { steps[$0].state == .needs }) {
            verdict = .worksIf
            summary = "Works if " + req.filter { steps[$0].state == .needs }.map { steps[$0].outcome.lowercasedFirst.trimmingCharacters(in: CharacterSet(charactersIn: ".")) }.joined(separator: ", and ")
        } else {
            verdict = .works
            summary = "Every step worked in this scan"
        }
        if verdict == .works || verdict == .worksIf {
            breakStep = req.first { steps[$0].state == .works && !steps[$0].fix.isEmpty }
                ?? req.first { !steps[$0].fix.isEmpty }
        }
    }
}

extension String {
    var lowercasedFirst: String {
        guard let f = first else { return self }
        // keep acronyms/proper nouns (AWS, API, Cognito…) as they are
        if count > 1, let second = dropFirst().first, second.isUppercase { return self }
        if ["Cognito", "Firebase", "Supabase", "AppSync", "S3", "Gmail", "Google", "GitHub", "Chrome", "Safari", "DMARC", "MFA", "HSTS", "CSP"].contains(where: { hasPrefix($0) }) { return self }
        return f.lowercased() + dropFirst()
    }
}

public enum Scenarios {
    public static func build(_ report: ScanReport, project: Project? = nil) -> [Scenario] {
        let f = Facts(report, project: project)
        var out: [Scenario] = []
        let makers: [(Facts) -> [Scenario]] = [leakedKeys, guestAWS, signupAWS, forgedToken, openAPI, crossUser, admin, database, storage,
                                               websocket, lambdaURL, takeover, passwordReuse, phishing, wifi, scriptInjection,
                                               injections, pathBypass, oauthTheft, tokenAfterLogout, awsTakeover,
                                               knownExploits, supplyChain, stolenLogins, connectedApps, aiAbuse, edgeAttacks]
        for make in makers {
            out += make(f)
        }
        for i in out.indices { out[i].settle(untestedHint: f.hint(out[i])) }
        return out.sorted {
            ($0.verdict.rank, $0.effectiveSeverity.rank, $0.severity.rank, -$0.steps.count) < ($1.verdict.rank, $1.effectiveSeverity.rank, $1.severity.rank, -$1.steps.count)
        }
    }

    // MARK: - Facts about one scan

    struct Facts {
        let findings: [Finding]
        let surface: Surface
        let attempts: [Attempt]
        let level: String?           // nil: attacker's view off
        let insideView: Bool
        let appBuild: String
        let decided: Set<String>

        init(_ r: ScanReport, project: Project?) {
            findings = r.findings.filter { $0.scope != .other && $0.decision?.kind != .falsePositive }
            surface = r.surface ?? Surface()
            attempts = r.recon?.attempts ?? []
            level = r.recon?.level ?? (r.surface != nil ? "legacy" : nil)
            insideView = r.findings.contains { $0.checkID.hasPrefix("aws.") && $0.checkID != "aws.setup" }
            appBuild = project?.mobile.ipaPath ?? ""
            decided = Set(r.findings.filter { $0.decision?.kind == .accepted }.map { $0.id })
        }

        func has(_ id: String) -> [Finding] { findings.filter { $0.checkID == id } }
        func prefixed(_ p: String) -> [Finding] { findings.filter { $0.checkID.hasPrefix(p) } }
        func tried(_ area: String) -> [Attempt] { attempts.filter { $0.area == area } }
        func art(_ kind: String) -> [Surface.Artifact] { surface.artifacts.filter { $0.kind == kind } }
        var active: Bool { level == "safe" || level == "testAccounts" }
        var accounts: Bool { level == "testAccounts" }

        var apiPaths: [Surface.Artifact] { art("API path") }
        var apiEndpoints: [Surface.Artifact] { art("API endpoint").filter { !$0.value.hasPrefix("wss://") } }
        var userPools: [Surface.Artifact] { art("Cognito user pool") }
        var loginPaths: [Surface.Artifact] {
            apiPaths.filter { $0.value.range(of: #"(?i)(sign_?in|log_?in|auth|session|password)"#, options: .regularExpression) != nil }
        }
        var loginHosts: [Surface.Host] { surface.hosts.filter { $0.login == true } }
        var hasAccounts: Bool {
            !userPools.isEmpty || !prefixed("aws.cognito.").isEmpty || !art("Firebase project").isEmpty || !art("Supabase project").isEmpty || !loginPaths.isEmpty
                || !loginHosts.filter { !isMailHost($0.name) }.isEmpty || !has("web.http.login").isEmpty
        }
        var domains: [String] {
            let d = Set(prefixed("dns.").map { $0.resource }.filter { $0.contains(".") && !$0.contains(" ") })
            return d.sorted()
        }
        var mainSite: String {
            let scanned = Set(prefixed("web.").map { $0.resource }.filter { !$0.contains("/") && $0.contains(".") })
            return domains.first(where: { scanned.contains($0) }) ?? domains.first ?? scanned.sorted().first ?? "your site"
        }
        func isMailHost(_ h: String) -> Bool { h.hasPrefix("mail.") || h.hasPrefix("webmail.") || h.hasPrefix("smtp.") || h.hasPrefix("imap.") }

        /// Where an outsider finds the app's identifiers, in words.
        func whereFound(_ a: Surface.Artifact?) -> String {
            guard let s = a?.source, !s.isEmpty else { return "your app build or website code" }
            if s.hasPrefix("app build (") { return "the iOS app (" + s.dropFirst("app build (".count) }
            if s.hasPrefix("HTML of ") { return "the page source of " + s.dropFirst("HTML of ".count) }
            return s
        }
        /// A read-only command that shows the value where an attacker finds it.
        func command(find value: String, in a: Surface.Artifact?) -> String {
            guard let a else { return "" }
            if a.source.hasPrefix("app build") {
                if appBuild.lowercased().hasSuffix(".ipa") { return "unzip -p \"\(appBuild)\" | strings | grep -F '\(value)' | head -1" }
                return "grep -raoF '\(value)' \"\(appBuild.isEmpty ? "<YourApp>.app" : appBuild)\" | head -1"
            }
            if a.source.hasPrefix("HTML of ") {
                return "curl -s https://\(a.source.dropFirst("HTML of ".count))/ | grep -oF '\(value)' | head -1"
            }
            if a.source.contains(" on "), a.source.contains(".js") {
                let parts = a.source.components(separatedBy: " on ")
                let host = parts.last ?? "", file = parts.first ?? ""
                return "curl -s https://\(host)/ | grep -o '[^\"]*\(file)' | head -1   # the script URL, then: curl -s <that URL> | grep -oF '\(value)'"
            }
            return ""
        }

        /// What it takes to test an untested scenario.
        func hint(_ s: Scenario) -> String {
            let needsAccounts = s.steps.contains { $0.state == .untested && $0.action.range(of: #"(?i)account|log in|sign in|another user|ordinary"#, options: .regularExpression) != nil }
            let needsInside = s.steps.contains { $0.state == .untested && $0.outcome.contains("inside view") }
            if level == nil { return "Turn on \"Attacker's view\" in the project settings and add your domains." }
            if level == "legacy" { return "Scan again: this scan was made before DanielSecurity recorded each attempt." }
            if level == "passive" { return "Tick \"I own these domains…\" in the project settings so DanielSecurity can try this (read-only)." }
            if needsAccounts && !accounts { return "Choose \"Safe verification + test accounts\" and add two ordinary test users in the project settings." }
            if needsInside { return "Turn on the optional inside view (AWS) to confirm this from your account's settings." }
            return "Add the missing pieces in the project settings (app build, object paths), then scan again."
        }

        /// Step: "create an ordinary account"
        func signupStep(_ pool: String?) -> Scenario.Step {
            let action = "Create an ordinary account" + (pool.map { " in \($0)" } ?? "")
            if !has("attack.cognito.signup_open").isEmpty || tried("cognito.signup").contains(where: { $0.outcome == .worked }) {
                return .init(.works, action, "Anyone can sign up", evidence: "SignUp was accepted by the user pool")
            }
            if !has("attack.cognito.signup_closed").isEmpty {
                return .init(.blocked, action, "Self sign-up is closed", evidence: "SignUp → 'SignUp is not permitted'")
            }
            if !has("attack.cognito.secret_client").isEmpty {
                return .init(.blocked, action, "The app client needs a secret, so it can't be used from outside")
            }
            if tried("testaccounts.login").contains(where: { $0.outcome == .worked }) {
                return .init(.works, action, "Ordinary accounts exist (your test accounts signed in)")
            }
            return .init(.needs, action, "The app has a public sign-up screen (true for most consumer apps)",
                         evidence: "Sign-up isn't probed below the test-account level, because the only conclusive probe could create a user")
        }

        /// Step: what stops a stolen or guessed password from being enough.
        func mfaStep() -> Scenario.Step {
            let action = "Sign in with the password"
            if let m = has("aws.cognito.mfa").first {
                return .init(.works, action, "No second factor is asked: MFA is off", evidence: "Inside view: \(m.resource)", fix: m.remediation)
            }
            if !has("aws.cognito.mfa_optional").isEmpty {
                return .init(.works, action, "Most users have no second factor: MFA is optional",
                             evidence: "Inside view: MFA is OPTIONAL - only users who turned it on are protected",
                             fix: "Prompt users to turn on MFA or passkeys; require it for admin and creator accounts.")
            }
            if !has("aws.cognito.mfa_on").isEmpty {
                return .init(.blocked, action, "A second factor is required (MFA is on)")
            }
            if userPools.isEmpty {
                return .init(.needs, action, "The account has no second factor (unknown for this app)",
                             evidence: "DanielSecurity can't see from outside whether your login asks for a second factor.")
            }
            return .init(.needs, action, "The account has no second factor (MFA setting unknown)",
                         evidence: "Turn on the optional inside view (AWS) to read the user pool's MFA setting.")
        }
    }

    // MARK: - Leaked keys

    static func leakedKeys(_ f: Facts) -> [Scenario] {
        let search = f.tried("secret.search")
        let found = f.has("attack.secret") + f.has("attack.secret.dead")
        guard !search.isEmpty || !found.isEmpty else { return [] }
        var steps: [Scenario.Step] = []
        let looked = (search.first?.target ?? "your app, website and public code").replacingOccurrences(of: #", ([^,]+)$"#, with: " and $1", options: .regularExpression)
        if let live = f.has("attack.secret").first {
            steps.append(.init(.works, "Search \(looked) for secret keys", "Found \(found.count) key(s)",
                               evidence: f.has("attack.secret").map { "\($0.title) - \($0.resource)" }.joined(separator: "\n")))
            let validated = f.tried("secret.use").first { $0.outcome == .worked }
            steps.append(.init(validated != nil ? .works : .needs, "Use the key against its provider",
                               validated != nil ? "The provider accepted it" : "The key is still live (couldn't be confirmed automatically, so treat it as live)",
                               evidence: validated?.detail ?? live.evidence, fix: live.remediation))
        } else if !found.isEmpty {
            steps.append(.init(.works, "Search \(looked) for secret keys", "Found \(found.count) key(s)", evidence: found.map { $0.title }.joined(separator: "\n")))
            steps.append(.init(.blocked, "Use the key against its provider", "The provider rejects it - it has been revoked",
                               evidence: f.tried("secret.use").map { $0.detail }.joined(separator: "\n")))
        } else {
            steps.append(.init(.blocked, "Search \(looked) for secret keys", "No secret keys are exposed", evidence: search.first?.detail ?? ""))
        }
        return [Scenario(id: "keys", goal: "Use a secret key left in your app, website or public code",
                         attacker: "Anyone who downloads the app or views your site", impact: "Whatever the key unlocks: payments, email sending, AI or cloud bills, data",
                         severity: .critical, steps: steps)]
    }

    // MARK: - Cognito identity pools

    static func guestAWS(_ f: Facts) -> [Scenario] {
        let pools = f.art("Cognito identity pool")
        let guest = f.has("attack.identity.guest").first
        guard !pools.isEmpty || guest != nil || !f.has("attack.identity.guest_off").isEmpty else { return [] }
        let pool = pools.first?.value ?? guest?.resource ?? "the identity pool"
        let region = pool.components(separatedBy: ":").first ?? "us-east-1"
        var steps: [Scenario.Step] = [
            .init(.works, "Pull the identity pool ID out of \(f.whereFound(pools.first))", "Gets \(pool)",
                  command: f.command(find: pool, in: pools.first)),
        ]
        let ask = "Ask Cognito for guest AWS keys, without logging in"
        let cmd = "aws cognito-identity get-id --identity-pool-id \(pool) --region \(region) --no-sign-request"
        if let g = guest {
            steps.append(.init(.works, ask, "Cognito hands out temporary AWS keys", evidence: g.evidence.components(separatedBy: "\n").first ?? "", command: cmd,
                               fix: "Turn off unauthenticated identities on \(pool) if the app doesn't need guest access."))
            if g.severity <= .medium {
                steps.append(.init(.works, "Use the keys to read your data", g.title.replacingOccurrences(of: "Anyone (no login) can get AWS credentials that can ", with: "The keys can "),
                                   evidence: g.evidence, fix: g.remediation))
            } else {
                steps.append(.init(.blocked, "Use the keys to read your data", "The guest role can't read anything (S3, DynamoDB, Cognito, Secrets Manager, SSM, Lambda, IAM were tried)",
                                   evidence: g.evidence))
            }
        } else if !f.has("attack.identity.guest_off").isEmpty || f.tried("identity.guest").contains(where: { $0.outcome == .blocked }) {
            steps.append(.init(.blocked, ask, "Cognito refuses: guest access is off", evidence: f.tried("identity.guest").first?.detail ?? "", command: cmd))
            steps.append(.init(.unreached, "Use the keys to read your data", "-"))
        } else {
            steps.append(.init(.untested, ask, "Not tried yet", command: cmd))
            steps.append(.init(.untested, "Use the keys to read your data", "Not tried yet"))
        }
        return [Scenario(id: "guest-aws", goal: "Get into your AWS account through the app's guest access",
                         attacker: "Anyone with the app or website", impact: "Your files and database rows, without an account",
                         severity: (guest?.severity ?? .high) < .high ? .critical : .high, steps: steps)]
    }

    static func signupAWS(_ f: Facts) -> [Scenario] {
        let pools = f.art("Cognito identity pool")
        guard !pools.isEmpty, !f.userPools.isEmpty else { return [] }
        let auth = f.has("attack.identity.authenticated").first
        var steps: [Scenario.Step] = [
            .init(.works, "Read the user pool, app client and identity pool IDs from \(f.whereFound(pools.first))",
                  "Gets \(f.userPools.first!.value) and \(pools.first!.value)"),
            f.signupStep(f.userPools.first?.value),
        ]
        let trade = "Log in and trade the login for AWS keys"
        if let a = auth {
            steps.append(.init(.works, trade, "Any logged-in user gets temporary AWS keys", evidence: a.evidence.components(separatedBy: "\n").first ?? ""))
            if a.severity <= .medium {
                steps.append(.init(.works, "Use the keys to read other users' data", a.title.components(separatedBy: " that can ").last.map { "The keys can " + $0 } ?? a.title,
                                   evidence: a.evidence, fix: a.remediation))
            } else {
                steps.append(.init(.blocked, "Use the keys to read other users' data", "The logged-in role is narrow - nothing beyond identity calls worked", evidence: a.evidence))
            }
        } else if f.tried("identity.authenticated").contains(where: { $0.outcome == .blocked }) {
            steps.append(.init(.blocked, trade, "The identity pool doesn't give AWS keys to logged-in users", evidence: f.tried("identity.authenticated").first!.detail))
            steps.append(.init(.unreached, "Use the keys to read other users' data", "-"))
        } else {
            steps.append(.init(.untested, trade, "Needs a test account to try"))
            steps.append(.init(.untested, "Use the keys to read other users' data", "Needs a test account to try"))
        }
        return [Scenario(id: "signup-aws", goal: "Sign up, then use the app's AWS access to read other users' data",
                         attacker: "Anyone who creates an account", impact: "Other users' files and records through AWS directly, bypassing your API",
                         severity: .critical, steps: steps)]
    }

    // MARK: - APIs

    static func apiFound(_ f: Facts) -> Scenario.Step? {
        let unauth = f.tried("api.unauth").first
        guard !f.apiEndpoints.isEmpty || !f.apiPaths.isEmpty || unauth != nil else { return nil }
        let where_ = Set((f.apiPaths + f.apiEndpoints).map { f.whereFound($0) }).sorted().prefix(2).joined(separator: " and ")
        var ev = (f.apiEndpoints.map { $0.value }.prefix(3) + ["\(f.apiPaths.count) routes, e.g. " + f.apiPaths.prefix(5).map { $0.value }.joined(separator: ", ")]).joined(separator: "\n")
        if let maps = f.has("recon.sourcemaps").first { ev += "\nPublic source maps make this easier: \(maps.resource)" }
        return .init(.works, "Read your API's address and routes from \(where_.isEmpty ? "your app or site" : where_)",
                     "Gets \(f.apiEndpoints.count) API endpoint(s) and \(f.apiPaths.count) routes", evidence: ev)
    }

    static let forgedToken_ = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJkYW5pZWxzZWN1cml0eSIsImNvZ25pdG86Z3JvdXBzIjpbImFkbWluIl0sImV4cCI6NDEwMjQ0NDgwMH0."

    static func forgedToken(_ f: Facts) -> [Scenario] {
        guard let find = apiFound(f), !f.apiEndpoints.isEmpty || f.tried("api.unauth").first?.outcome != .skipped else { return [] }
        let unauth = f.tried("api.unauth").first
        var steps = [find]
        if let u = unauth, u.outcome != .skipped {
            steps.append(.init(.works, "Call every route without logging in to see which are protected", u.detail.components(separatedBy: ": ").last ?? u.detail, evidence: u.detail))
        } else {
            steps.append(.init(.untested, "Call every route without logging in to see which are protected", "Not tried yet"))
        }
        let forge = "Send a forged, unsigned token claiming to be an admin"
        let target = f.apiEndpoints.first?.value ?? "https://<api>"
        let cmd = "curl -i -H 'Authorization: Bearer \(forgedToken_)' \(target)\(f.apiPaths.first?.value ?? "/")"
        if let hit = f.has("attack.api.alg_none").first {
            steps.append(.init(.works, forge, "The API accepts it - it doesn't verify token signatures", evidence: hit.evidence, command: cmd, fix: hit.remediation))
        } else if let hit = f.has("attack.auth.jwt_forgery").first {
            steps.append(.init(.works, "Forge a token (edited payload, stripped signature, key confusion or kid injection)",
                               "The API accepts it: " + (hit.title.components(separatedBy: "(").last?.dropLast().description ?? "forged"),
                               evidence: hit.evidence, fix: hit.remediation))
        } else if let t = f.tried("auth.tokens").first, t.outcome == .blocked, f.tried("api.forged").first?.outcome != .worked {
            steps.append(.init(.blocked, forge, "Rejected - unsigned, tampered, key-confusion and kid-injection tokens were all refused", evidence: t.detail, command: cmd))
        } else if let a = f.tried("api.forged").first {
            steps.append(.init(a.outcome == .blocked ? .blocked : a.outcome == .worked ? .works : .untested, forge,
                               a.outcome == .blocked ? "Rejected: signatures are verified" : a.detail, evidence: a.detail, command: cmd))
        } else {
            steps.append(.init(.untested, forge, "Not tried yet", command: cmd))
        }
        steps.append(.init(.works, "Call your API as any user or as an admin", "Full control over what the API can do"))
        return [Scenario(id: "forged-token", goal: "Act as any user (or an admin) on your API with a forged login token",
                         attacker: "Anyone on the internet", impact: "Every user's account and data, and admin actions",
                         severity: .critical, steps: steps)]
    }

    static func openAPI(_ f: Facts) -> [Scenario] {
        guard let find = apiFound(f) else { return [] }
        let pii = f.has("attack.api.pii"), open = f.has("attack.api.open")
        let call = "Call the routes without logging in and collect what comes back"
        var steps = [find]
        var sev = Severity.high
        let inside = f.has("aws.apigw.v2_no_auth").map { "Inside view: \($0.title) (\($0.resource.components(separatedBy: " · ").dropFirst().first ?? ""))" }
        let insideNote = inside.isEmpty ? "" : "\n" + inside.joined(separator: "\n") + "\nThose routes check the login in code or are public by design - what matters is what they return, tested here."
        if !pii.isEmpty {
            steps.append(.init(.works, call, "Personal data comes back: " + pii.map { $0.evidence }.joined(separator: "; "),
                               evidence: pii.map { $0.resource }.joined(separator: "\n") + insideNote, fix: pii.first!.remediation))
        } else if !open.isEmpty {
            sev = .low
            steps.append(.init(.works, call, "Only non-personal data comes back (\(open.count) route(s))",
                               evidence: open.map { "\($0.resource): \($0.evidence)" }.joined(separator: "\n") + insideNote, fix: open.first!.remediation))
        } else if let u = f.tried("api.unauth").first, u.outcome != .skipped {
            steps.append(.init(u.outcome == .blocked ? .blocked : .untested, call,
                               u.outcome == .blocked ? "Nothing sensitive answers without login" : u.detail, evidence: u.detail + insideNote))
        } else if f.tried("api.unauth").first?.outcome == .skipped {
            steps.append(.init(.untested, call, "Your API's address wasn't found in public code, so the routes couldn't be called"))
        } else {
            steps.append(.init(.untested, call, "Not tried yet", evidence: insideNote.trimmed))
        }
        return [Scenario(id: "open-api", goal: sev == .low ? "Read data from API routes that don't need a login" : "Collect your users' personal data from API routes that don't need a login",
                         attacker: "Anyone on the internet", impact: sev == .low ? "Data you publish anyway" : "Emails, phone numbers, locations or tokens of your users",
                         severity: sev, steps: steps)]
    }

    static func crossUser(_ f: Facts) -> [Scenario] {
        guard let find = apiFound(f), f.hasAccounts else { return [] }
        var steps = [find, f.signupStep(f.userPools.first?.value)]
        let login = f.tried("testaccounts.login").first
        steps.append(.init(login?.outcome == .worked ? .works : .untested, "Log in and note the IDs in your own responses",
                           login?.outcome == .worked ? "Gets its own user ID and object IDs" : "Needs two test accounts to try"))
        let swap = "Ask for another user's objects by swapping in their ID"
        if let hit = f.has("attack.api.bola").first {
            steps.append(.init(.works, swap, "Another user's data comes back", evidence: f.has("attack.api.bola").map { "\($0.resource): \($0.evidence)" }.joined(separator: "\n"), fix: hit.remediation))
        } else if let b = f.tried("api.bola").first {
            steps.append(.init(b.outcome == .blocked ? .blocked : .untested, swap,
                               b.outcome == .blocked ? "Refused: ownership is checked" : "No object URLs to try - add them under Test accounts → Object paths", evidence: b.detail))
        } else {
            steps.append(.init(.untested, swap, "Needs two test accounts to try"))
        }
        return [Scenario(id: "cross-user", goal: "Read another user's private data with an ordinary account",
                         attacker: "Anyone who creates an account", impact: "Any user's private data (and often the ability to change it)",
                         severity: .critical, steps: steps)]
    }

    static func admin(_ f: Facts) -> [Scenario] {
        let routes = f.apiPaths.filter { $0.value.lowercased().contains("admin") }
        let anon = f.tried("api.admin.anon").first, user = f.tried("api.admin.user").first, attrs = f.tried("cognito.attr")
        guard !routes.isEmpty || anon != nil || user != nil || !attrs.isEmpty else { return [] }
        var steps: [Scenario.Step] = []
        if !routes.isEmpty {
            steps.append(.init(.works, "Find admin routes in \(f.whereFound(routes.first))", "Gets \(routes.count) admin route(s)",
                               evidence: routes.prefix(6).map { $0.value }.joined(separator: ", ")))
        }
        let anonWorked = anon?.outcome == .worked
        steps.append(.init(anon == nil ? .untested : anonWorked ? .works : anon!.outcome == .blocked ? .blocked : .untested,
                           "Call them without logging in",
                           anon == nil ? "Not tried yet" : anonWorked ? "An admin route answers without login" : "They require a login",
                           evidence: anon?.detail ?? "", optional: !anonWorked))
        if !anonWorked {
            steps.append(f.signupStep(f.userPools.first?.value))
            if let w = f.has("attack.cognito.writable_attr").first ?? f.has("attack.authz.mass_assignment").first {
                steps.append(.init(.works, "Give the account an admin flag by editing its own profile", "The app lets users rewrite \(w.title.components(separatedBy: "change their own ").last ?? "it")",
                                   evidence: w.evidence, fix: w.remediation))
            } else if !attrs.isEmpty {
                steps.append(.init(.blocked, "Give the account an admin flag by editing its own profile", "Role-like attributes can't be changed by users", optional: true))
            }
            let call = "Call the admin routes as an ordinary user"
            if let hit = f.has("attack.api.admin").first ?? f.has("attack.authz.bfla").first {
                steps.append(.init(.works, call, "Privileged routes answer an ordinary user",
                                   evidence: (f.has("attack.api.admin") + f.has("attack.authz.bfla")).map { $0.resource }.joined(separator: "\n"), fix: hit.remediation))
            } else if let u = user {
                steps.append(.init(u.outcome == .blocked ? .blocked : .works, call, u.outcome == .blocked ? "Refused: the admin role is checked" : u.detail, evidence: u.detail))
            } else {
                steps.append(.init(.untested, call, "Needs a test account to try"))
            }
        }
        return [Scenario(id: "admin", goal: "Use your admin functions without being an admin",
                         attacker: anonWorked ? "Anyone on the internet" : "Anyone who creates an account", impact: "Whatever your admins can do: change or delete content, see all users",
                         severity: .critical, steps: steps)]
    }

    // MARK: - Data stores

    static func database(_ f: Facts) -> [Scenario] {
        var out: [Scenario] = []
        let fb = f.art("Firebase project"), sb = f.art("Supabase project"), gql = f.art("AppSync API key") + f.art("GraphQL endpoint")
        for (kind, arts, hits, name) in [("Firebase", fb, f.prefixed("attack.firebase.rtdb") + f.prefixed("attack.firebase.firestore"), "firebase"),
                                         ("Supabase", sb, f.prefixed("attack.supabase"), "supabase"),
                                         ("AppSync", gql, f.has("attack.appsync.read") + f.has("attack.appsync.schema"), "appsync")] where !arts.isEmpty || !hits.isEmpty {
            var steps: [Scenario.Step] = [.init(.works, "Read the \(kind) project and its public key from \(f.whereFound(arts.first))", "Gets \(arts.first?.value ?? hits.first?.resource ?? kind)")]
            let read = "Read the database directly with the public key"
            if let h = hits.first(where: { $0.severity <= .high }) ?? hits.first {
                steps.append(.init(.works, read, hits.map { $0.title }.joined(separator: "; "), evidence: hits.map { $0.evidence }.filter { !$0.isEmpty }.joined(separator: "\n"), fix: h.remediation))
            } else {
                steps.append(.init(f.active ? .blocked : .untested, read, f.active ? "The security rules refuse anonymous reads" : "Not tried yet"))
            }
            out.append(Scenario(id: "db-" + name, goal: "Read your \(kind) database directly, skipping your app",
                                attacker: "Anyone with the app or website", impact: "Records in your database", severity: .critical, steps: steps))
        }
        return out
    }

    static func storage(_ f: Facts) -> [Scenario] {
        let buckets = f.art("S3 bucket")
        let tries = f.tried("s3.list")
        guard !buckets.isEmpty || !tries.isEmpty || !f.has("attack.firebase.storage").isEmpty else { return [] }
        let names = buckets.map { $0.value }
        var steps: [Scenario.Step] = [.init(.works, "Read bucket names from \(f.whereFound(buckets.first))", "Gets " + names.prefix(4).joined(separator: ", "))]
        let list = "List and download the files without logging in"
        let hits = f.has("attack.s3.list") + f.has("attack.firebase.storage"), claim = f.has("attack.s3.takeover")
        var inside = f.has("aws.s3.public_policy").filter { names.contains($0.resource) }.map { "Inside view: \($0.title) - \($0.resource)" }
        inside += f.has("aws.s3.public_acl").filter { names.contains($0.resource) }.map { "Inside view: \($0.title) - \($0.resource)" }
        if let c = claim.first {
            steps.append(.init(.works, "Register the bucket name your app points at", "It's unclaimed - whoever creates it controls the files your app loads",
                               evidence: c.resource, command: "curl -s https://s3.amazonaws.com/\(c.resource)/", fix: c.remediation))
        } else if let h = hits.first {
            steps.append(.init(.works, list, hits.map { $0.title }.joined(separator: "; "), evidence: h.evidence, command: "curl -s 'https://s3.amazonaws.com/\(h.resource)/?list-type=2&max-keys=5'", fix: h.remediation))
        } else if !tries.isEmpty {
            let blocked = tries.allSatisfy { $0.outcome == .blocked }
            steps.append(.init(blocked ? .blocked : .untested, list, blocked ? "Anonymous listing is denied" : "Inconclusive",
                               evidence: (tries.map { "\($0.target): \($0.detail)" } + inside).joined(separator: "\n"),
                               command: names.first.map { "curl -s 'https://s3.amazonaws.com/\($0)/?list-type=2&max-keys=5'" } ?? ""))
            if blocked && !inside.isEmpty {
                steps.append(.init(.needs, "Guess a file's exact name and download it", "The attacker knows or guesses a file path (bucket allows public reads of individual files)",
                                   evidence: inside.joined(separator: "\n"), fix: "Serve files through CloudFront with Origin Access Control or signed URLs and remove the public-read statement."))
                steps[1].optional = true
            }
        } else {
            steps.append(.init(.untested, list, "Not tried yet"))
        }
        return [Scenario(id: "storage", goal: "Download your stored files (uploads, media, backups)",
                         attacker: "Anyone with the app or website", impact: "Files in your buckets, including other users' uploads",
                         severity: .high, steps: steps)]
    }

    static func websocket(_ f: Facts) -> [Scenario] {
        let ws = f.art("API endpoint").filter { $0.value.hasPrefix("wss://") }
        let t = f.tried("ws.connect")
        guard !ws.isEmpty || !t.isEmpty else { return [] }
        var steps: [Scenario.Step] = [.init(.works, "Read the WebSocket address from \(f.whereFound(ws.first))", "Gets \(ws.first?.value ?? t.first?.target ?? "the WebSocket API")")]
        let inside = f.has("aws.apigw.v2_no_auth").filter { $0.resource.contains("WebSocket") || $0.resource.lowercased().contains("socket") }
            .map { "Inside view: \($0.title) - only $connect needs one, and it's tested here" }.joined(separator: "\n")
        let connect = "Connect without logging in"
        if let hit = f.has("attack.ws.noauth").first {
            steps.append(.init(.works, connect, "The connection is accepted", evidence: inside, command: "npx wscat -c '\(hit.resource)'", fix: hit.remediation))
            steps.append(.init(.works, "Send and receive live messages", "Can call every route the WebSocket API exposes"))
        } else if let a = t.first {
            steps.append(.init(a.outcome == .blocked ? .blocked : .untested, connect, a.outcome == .blocked ? "Refused without a token" : a.detail,
                               evidence: inside, command: "npx wscat -c '\(a.target)'"))
            steps.append(.init(.unreached, "Send and receive live messages", "-"))
        } else {
            steps.append(.init(.untested, connect, "Not tried yet", evidence: inside))
        }
        return [Scenario(id: "websocket", goal: "Join your live sessions without logging in", attacker: "Anyone with the app",
                         impact: "Live messages and actions in real-time features", severity: .high, steps: steps)]
    }

    static func lambdaURL(_ f: Facts) -> [Scenario] {
        let urls = f.has("aws.lambda.url_noauth")
        guard !urls.isEmpty else { return [] }
        let known = f.surface.artifacts.filter { $0.value.contains("lambda-url") }
        return [Scenario(id: "lambda-url", goal: "Call a Lambda function directly through its public URL",
                         attacker: "Anyone who learns the URL", impact: "Whatever the function does, without your API's checks", severity: .medium, steps: [
                            known.isEmpty
                                ? .init(.needs, "Learn the function's URL", "The URL leaks (logs, a client, a guess) - it isn't in your public code today",
                                        evidence: urls.map { $0.resource }.joined(separator: "\n"))
                                : .init(.works, "Read the function's URL from \(f.whereFound(known.first))", "Gets \(known.first!.value)"),
                            .init(.works, "Call it without any credentials", "It runs - the URL has AuthType NONE",
                                  evidence: "Inside view: " + urls.map { $0.title }.joined(separator: "; "), fix: urls.first!.remediation),
                         ])]
    }

    // MARK: - Subdomains

    static func takeover(_ f: Facts) -> [Scenario] {
        let hits = f.has("attack.takeover") + f.has("dns.takeover") + f.has("attack.s3.takeover")
        let t = f.tried("takeover").first
        guard !f.surface.hosts.isEmpty || !hits.isEmpty else { return [] }
        let live = f.surface.hosts.filter { $0.status != nil }.count
        var steps: [Scenario.Step] = [.init(.works, "List your subdomains from public certificate logs", "Gets \(f.surface.hosts.count) names, \(live) live",
                                            evidence: f.surface.hosts.prefix(8).map { $0.name }.joined(separator: ", "),
                                            command: f.domains.first.map { "curl -s 'https://crt.sh/?q=%25.\($0)&output=json' | jq -r '.[].name_value' | sort -u" } ?? "")]
        let find = "Find one that points at a deleted cloud service"
        if let h = hits.first {
            steps.append(.init(.works, find, hits.map { $0.title }.joined(separator: "; "), evidence: h.evidence, fix: h.remediation))
            steps.append(.init(.works, "Claim the service and put a page on your real subdomain",
                               "Can host a fake login on your own domain, and receive cookies set for the whole domain"))
        } else if let t {
            steps.append(.init(t.outcome == .blocked || t.outcome == .skipped ? .blocked : .untested, find,
                               t.outcome == .skipped ? "No subdomain points at a third-party service" : t.outcome == .blocked ? "Every CNAME target is still yours" : t.detail,
                               evidence: t.detail))
            steps.append(.init(.unreached, "Claim the service and put a page on your real subdomain", "-"))
        } else {
            steps.append(.init(.untested, find, "Not tried yet"))
            steps.append(.init(.untested, "Claim the service and put a page on your real subdomain", "Not tried yet"))
        }
        return [Scenario(id: "takeover", goal: "Take over one of your subdomains", attacker: "Anyone on the internet",
                         impact: "A convincing phishing page on your real domain, and your users' cookies", severity: .critical, steps: steps)]
    }

    // MARK: - Accounts and passwords

    static func passwordReuse(_ f: Facts) -> [Scenario] {
        guard f.hasAccounts else { return [] }
        var steps: [Scenario.Step] = []
        if let p = f.userPools.first {
            let client = f.art("Cognito app client").first?.value ?? "<client>"
            steps.append(.init(.works, "Read the login endpoint from \(f.whereFound(p))", "Gets user pool \(p.value) and app client \(client) - enough to log in from a script"))
        } else if let l = f.loginPaths.first {
            steps.append(.init(.works, "Find the sign-in page", "Gets \(l.value) (from \(l.source))"))
        } else if let h = f.loginHosts.first {
            steps.append(.init(.works, "Find the sign-in page", "Gets https://\(h.name)/ (\(h.title.isEmpty ? "login form" : h.title))"))
        } else if let c = f.prefixed("aws.cognito.").first {
            steps.append(.init(.works, "Read the login endpoint from the app", "The app signs users in with Cognito (\(c.resource.components(separatedBy: " · ").last ?? c.resource))"))
        }
        if let re = f.has("attack.auth.reset_enum").first {
            steps.append(.init(.works, "Check which email addresses have accounts", "The password-reset error says whether an email is registered",
                               evidence: re.evidence, fix: re.remediation, optional: true))
        } else if let e = f.tried("cognito.enum").first {
            steps.append(.init(e.outcome == .worked ? .works : e.outcome == .blocked ? .blocked : .untested, "Check which email addresses have accounts",
                               e.outcome == .worked ? "The login error says whether an email is registered" : "Login errors don't reveal it",
                               evidence: e.detail, fix: f.has("attack.cognito.user_enum").first?.remediation ?? "", optional: true))
        }
        steps.append(.init(.needs, "Try email/password pairs leaked from other sites' breaches",
                           "Some users reused a password from a breached site (some always do)"))
        let tp = f.has("aws.cognito.threat_protection").first, rl = f.has("web.ratelimit")
        let keep = "Keep trying thousands of logins without being blocked"
        if let t = tp {
            var ev = "Inside view: \(t.title)"
            if let pw = f.has("aws.cognito.password").first { ev += "\nInside view: \(pw.title)" }
            steps.append(.init(.works, keep, "Nothing checks for breached passwords or unusual sign-ins", evidence: ev,
                               fix: "Turn on Cognito threat protection (compromised-credential detection and adaptive authentication), and put a WAF rate-based rule on sign-in."))
        } else if !f.has("aws.cognito.threat_on").isEmpty {
            steps.append(.init(.blocked, keep, "Cognito threat protection blocks known-breached passwords and risky sign-ins"))
        } else if let r = rl.first(where: { $0.severity != .pass }) {
            steps.append(.init(.works, keep, "No rate limiting was seen", evidence: r.evidence, fix: r.remediation))
        } else if !rl.isEmpty {
            steps.append(.init(.blocked, keep, "Rate limiting kicks in", evidence: rl.first!.resource))
        } else {
            steps.append(.init(.needs, keep, "Logins aren't throttled (not probed - that would mean hammering your login)",
                               evidence: f.userPools.isEmpty ? "Check your sign-in endpoint has rate limiting or a WAF rate-based rule."
                                                             : "Turn on the optional inside view (AWS) to check Cognito threat protection."))
        }
        steps.append(f.mfaStep())
        return [Scenario(id: "password-reuse", goal: "Break into user accounts with passwords leaked from other sites",
                         attacker: "Anyone with a breach list", impact: "Full control of the accounts of users who reuse passwords",
                         severity: .high, steps: steps)]
    }

    static func phishing(_ f: Facts) -> [Scenario] {
        var out: [Scenario] = []
        for d in f.domains {
            let dm = f.findings.filter { $0.resource == d && ($0.checkID.hasPrefix("dns.dmarc") || $0.checkID.hasPrefix("dns.spf")) }
            guard !dm.isEmpty else { continue }
            let spoof = "Send an email that says it's from support@\(d)"
            let cmd = "dig +short TXT _dmarc.\(d); dig +short TXT \(d) | grep spf"
            var steps: [Scenario.Step] = []
            let weak = dm.filter { ["dns.dmarc.none", "dns.dmarc.missing", "dns.spf.plusall", "dns.spf.neutral", "dns.spf.missing", "dns.spf.multiple"].contains($0.checkID) }
            if dm.contains(where: { $0.checkID == "dns.dmarc" }) && !dm.contains(where: { $0.checkID == "dns.spf.plusall" }) {
                steps.append(.init(.blocked, spoof, "Gmail, Outlook and others reject or junk it: DMARC is enforced", command: cmd))
            } else {
                let dmarcFix = (dm.first { $0.checkID.hasPrefix("dns.dmarc") && $0.severity != .pass }?.remediation).map { $0 } ?? ""
                steps.append(.init(.works, spoof,
                                   dm.contains { $0.checkID == "dns.dmarc.missing" } ? "Nothing tells receivers to reject it: there's no DMARC policy"
                                     : "Receivers are told to deliver it anyway (DMARC p=none); only their spam filters stand in the way",
                                   evidence: weak.map { $0.title }.joined(separator: "\n"), command: cmd,
                                   fix: dmarcFix.isEmpty ? "Publish DMARC p=quarantine, then p=reject once your real senders pass SPF/DKIM." : dmarcFix))
            }
            if let red = f.has("attack.inject.redirect").first(where: { $0.resource.contains(d) }) ?? f.has("attack.inject.redirect").first {
                steps.append(.init(.works, "Make the link start with your real domain", "Your open redirect forwards it to the attacker's page",
                                   evidence: red.evidence, fix: red.remediation, optional: true))
            }
            if f.hasAccounts {
                steps.append(.init(.needs, "Link to a copy of your login page on a look-alike domain", "A user clicks the link and types their password"))
                steps.append(f.mfaStep())
            } else {
                steps.append(.init(.needs, "Link to a copy of your booking or payment page on a look-alike domain", "A customer clicks the link and pays or enters their details"))
            }
            out.append(Scenario(id: "phish-" + d, goal: f.hasAccounts ? "Phish your users' passwords with email sent as \(d)" : "Trick your customers with email sent as \(d)",
                                attacker: "Anyone who can send email", impact: f.hasAccounts ? "User accounts and passwords" : "Customers' payments and personal details, and your reputation",
                                severity: .high, steps: steps))
        }
        return out
    }

    static func wifi(_ f: Facts) -> [Scenario] {
        let httpLogin = f.has("web.http.login")
        let invalid = f.has("web.tls.invalid")
        let noHSTS = f.has("web.header.hsts").map { $0.resource }
        let ats = f.has("ios.ats.arbitrary") + f.has("ios.ats.domain")
        let loginHosts = Set(f.loginHosts.map { $0.name } + (f.loginPaths.isEmpty ? [] : [f.mainSite]) + httpLogin.map { $0.resource })
        let mailLogin = invalid.filter { f.isMailHost($0.resource) || loginHosts.contains($0.resource) }
        let stripHosts = noHSTS.filter { loginHosts.contains($0) }
        guard !httpLogin.isEmpty || !mailLogin.isEmpty || !stripHosts.isEmpty || !ats.isEmpty else { return [] }
        let legacy = Set(f.has("web.tls.legacy").map { $0.resource }).sorted()
        let legacyNote = legacy.isEmpty ? "" : "\nAlso: \(legacy.joined(separator: ", ")) accept TLS 1.0/1.1 - not a practical way in today, but fix it for compliance."
        var steps: [Scenario.Step] = [.init(.needs, "Get on the same network as a user (café, hotel or airport Wi-Fi, or a fake hotspot)", "The attacker shares a network with a user")]
        let down = "Make the victim's browser or app talk to the attacker instead of your server"
        if let h = httpLogin.first {
            steps.append(.init(.works, down, "The login page is served over plain HTTP, so nothing needs to be faked", evidence: httpLogin.map { $0.evidence }.joined(separator: "\n") + legacyNote, fix: h.remediation))
        } else if let m = mailLogin.first {
            steps.append(.init(.works, down, "\(m.resource)'s certificate is already invalid, so users click through the warning - an attacker's certificate looks the same",
                               evidence: mailLogin.map { "\($0.resource): \($0.evidence)" }.joined(separator: "\n") + legacyNote, command: "curl -vI https://\(m.resource)/ 2>&1 | grep -i 'certificate\\|subject\\|SSL'", fix: m.remediation))
        } else if let a = ats.first {
            steps.append(.init(.works, down, "The app allows plain HTTP (App Transport Security exception)", evidence: ats.map { $0.title }.joined(separator: "\n"), fix: a.remediation))
        } else if let s = stripHosts.first {
            steps.append(.init(.needs, down, "The user opens \(s) from a typed address or an http:// link - without HSTS the first request can be kept on plain HTTP (modern browsers try HTTPS first, which narrows this)",
                               evidence: "No Strict-Transport-Security on: " + stripHosts.joined(separator: ", ") + legacyNote, command: "curl -sI https://\(s)/ | grep -i strict-transport",
                               fix: f.has("web.header.hsts").first?.remediation ?? ""))
        }
        let appOnly = httpLogin.isEmpty && mailLogin.isEmpty && stripHosts.isEmpty
        let allApp = !f.has("ios.ats.arbitrary").isEmpty
        let mail = !mailLogin.isEmpty && httpLogin.isEmpty
        if appOnly {
            let hosts = f.has("ios.ats.domain").map { $0.title.components(separatedBy: " to ").last ?? $0.resource }
            steps.append(.init(.works, "Read and change that traffic as it passes through",
                               allApp ? "Sees and can alter anything the app sends over plain HTTP" : "Sees and can alter what the app exchanges with " + hosts.joined(separator: ", ")))
        } else {
            steps.append(.init(.works, "Read the password or session as it passes through", "Gets the login and everything after it"))
        }
        return [Scenario(id: "wifi", goal: mail ? "Steal your mailbox passwords on shared Wi-Fi" : appOnly ? "Read or tamper with the app's traffic on shared Wi-Fi" : "Steal passwords and sessions on shared Wi-Fi",
                         attacker: "Someone on the same network",
                         impact: mail ? "Your email - and with it, password resets for everything else" : appOnly ? (allApp ? "Anything the app sends unencrypted" : "Data the app loads from those hosts, and anything it sends there") : "User accounts",
                         severity: appOnly && !allApp ? .medium : .high, steps: steps)]
    }

    static func scriptInjection(_ f: Facts) -> [Scenario] {
        let noCSP = f.has("web.header.csp") + f.has("web.header.csp_weak")
        guard !noCSP.isEmpty || !f.has("attack.inject.xss").isEmpty else { return [] }
        let hosts = Set(noCSP.map { $0.resource }).sorted()
        let outdated = f.has("web.outdated_lib")
        var steps: [Scenario.Step] = []
        let inject = "Find a way to inject a script into one of your pages (an XSS bug)"
        if let x = f.has("attack.inject.xss").first {
            steps.append(.init(.works, inject, "Confirmed: \(x.title)", evidence: x.evidence, fix: x.remediation))
        } else if let o = outdated.first {
            steps.append(.init(.works, inject, "Pages load libraries with known XSS issues", evidence: outdated.map { "\($0.resource): \($0.title)" }.joined(separator: "\n"), fix: o.remediation))
        } else if let t = f.tried("inject").first, t.outcome != .skipped {
            steps.append(.init(.needs, inject, "There's an XSS bug the scan can't reach (stored or DOM-based) - reflected XSS was tested and not found", evidence: t.detail))
        } else {
            steps.append(.init(.needs, inject, "There's an XSS bug in a page (injection testing didn't run)"))
        }
        if let first = noCSP.first {
            let weak = noCSP.contains { $0.checkID == "web.header.csp_weak" }
            steps.append(.init(.works, "Have the browser run it", weak ? "The Content-Security-Policy allows inline scripts, so it runs" : "No Content-Security-Policy, so nothing stops it",
                               evidence: "On: " + hosts.joined(separator: ", "), command: "curl -sI https://\(hosts[0])/ | grep -i content-security-policy",
                               fix: first.remediation))
        } else {
            steps.append(.init(.needs, "Have the browser run it", "The page's Content-Security-Policy doesn't block it (most inline payloads are blocked)",
                               fix: "Keep the CSP strict (nonces, no 'unsafe-inline') and fix the injection itself."))
        }
        let cookies = f.has("web.cookie").filter { $0.severity <= .medium }
        if f.hasAccounts {
            steps.append(.init(.works, "Act as the logged-in user", "The script runs with the user's session: it can read tokens from storage and call your API as them",
                               evidence: cookies.map { $0.title }.joined(separator: "\n")))
        } else {
            steps.append(.init(.works, "Rewrite the page in the visitor's browser", "Can swap booking or payment links, or skim what visitors type"))
        }
        return [Scenario(id: "xss", goal: f.hasAccounts ? "Hijack logged-in users' sessions through a script injection" : "Tamper with your pages in visitors' browsers",
                         attacker: "Anyone who finds an injection bug", impact: f.hasAccounts ? "Accounts of users who open the page" : "Visitors' bookings, payments and details",
                         severity: .high, steps: steps)]
    }
}
