import Foundation

// Scenarios for injection, access-control bypasses, OAuth, token revocation and AWS account takeover.

extension Scenarios {
    static func injections(_ f: Facts) -> [Scenario] {
        let attempt = f.tried("inject").first
        let blind = f.tried("inject.blind").first
        guard attempt != nil || !f.prefixed("attack.inject.").isEmpty else { return [] }
        let classes: [(String, String, String, String, Severity)] = [
            ("attack.inject.sqli", "Read your whole database through SQL injection", "Every table: users, payments, private data", "sqli", .critical),
            ("attack.inject.sqli_bool", "Read your whole database through SQL injection", "Every table: users, payments, private data", "sqli", .critical),
            ("attack.inject.nosql", "Bypass your database filters with NoSQL operators", "Records that belong to other users", "nosql", .critical),
            ("attack.inject.ssti", "Run code on your server through template injection", "Your server, its secrets and its AWS credentials", "ssti", .critical),
            ("attack.inject.traversal", "Read files off your server through path traversal", "Config files, keys and source code", "traversal", .critical),
            ("attack.inject.ssrf", "Steal your server's AWS credentials through SSRF", "The server's AWS role - see the AWS takeover scenario for how far it goes", "ssrf", .critical),
            ("attack.inject.host", "Poison password-reset links or cached pages with a fake Host header", "Reset tokens or visitors sent to an attacker's site", "host", .high),
            ("attack.inject.crlf", "Inject response headers (CRLF)", "Cookies set on your domain, poisoned caches", "crlf", .high),
        ]
        var out: [Scenario] = []
        var done = Set<String>()
        for (id, goal, impact, key, sev) in classes {
            guard !done.contains(key), let hit = f.has(id).first else { continue }
            done.insert(key)
            var steps: [Scenario.Step] = [
                .init(.works, "Find the parameter", "Gets \(hit.path?.dropFirst().first?.detail ?? hit.resource)",
                      evidence: hit.path?.first.map { "\($0.label): \($0.detail)" } ?? ""),
                .init(.works, hit.path?.dropFirst(2).first?.label ?? "Send the probe", hit.path?.dropFirst(2).first?.detail ?? hit.title,
                      evidence: hit.evidence, fix: hit.remediation),
            ]
            if key == "ssrf", let priv = f.has("aws.privesc.path").first(where: { $0.title.contains("EC2") }) {
                steps.append(.init(.works, "Use the server's role", "It leads to AWS administrator", evidence: priv.evidence))
            }
            out.append(Scenario(id: "inject-" + key, goal: goal, attacker: "Anyone on the internet", impact: impact, severity: sev, steps: steps))
        }
        // Blind cases from Nuclei DAST
        for hit in f.findings.filter({ $0.checkID.hasPrefix("attack.inject.nuclei.") }).prefix(4) {
            out.append(Scenario(id: "inject-" + hit.checkID, goal: "Exploit \(hit.title)", attacker: "Anyone on the internet",
                                impact: "Depends on the flaw - often data or code execution", severity: hit.severity, steps: [
                                    .init(.works, hit.path?.first?.label ?? "Fuzz the parameter", hit.path?.first?.detail ?? hit.resource),
                                    .init(.works, "Confirm it", hit.path?.last?.detail ?? "matched", evidence: hit.evidence, fix: hit.remediation),
                                ]))
        }
        if out.isEmpty, let a = attempt {
            var steps: [Scenario.Step] = [
                .init(a.outcome == .skipped ? .untested : .works, "Find inputs: query parameters, search boxes and filters", a.outcome == .skipped ? a.detail : "Gets \(a.target)"),
                .init(a.outcome == .blocked ? .blocked : .untested, "Send injection probes (XSS, SQL, NoSQL, template, traversal, redirect, header, SSRF)",
                      a.outcome == .blocked ? "Nothing was injectable" : a.detail, evidence: a.detail),
            ]
            if let b = blind {
                steps.append(.init(b.outcome == .blocked ? .blocked : b.outcome == .skipped ? .untested : .works, "Try blind injection with out-of-band callbacks",
                                   b.outcome == .blocked ? "No callbacks received" : b.detail, evidence: b.detail, optional: true))
            }
            out.append(Scenario(id: "inject", goal: "Inject code or queries through your app's inputs", attacker: "Anyone on the internet",
                                impact: "Your database, files or server", severity: .critical, steps: steps))
        }
        return out
    }

    static func pathBypass(_ f: Facts) -> [Scenario] {
        let t = f.tried("authz.bypass").first
        guard t != nil || !f.has("attack.authz.bypass").isEmpty else { return [] }
        var steps: [Scenario.Step] = [.init(.works, "Find routes that require a login", t.map { "Gets \($0.target)" } ?? "Found")]
        if let hit = f.has("attack.authz.bypass").first {
            steps.append(.init(.works, "Request them with a path or header trick (case, slashes, ;, %2f, HEAD, X-Original-URL)",
                               hit.title.components(separatedBy: "(").last.map { "Works: " + $0.dropLast() } ?? "Works",
                               evidence: hit.evidence, command: "curl -i '\(hit.resource)'", fix: hit.remediation))
        } else if let t {
            steps.append(.init(t.outcome == .blocked ? .blocked : .untested, "Request them with a path or header trick (case, slashes, ;, %2f, HEAD, X-Original-URL)",
                               t.outcome == .blocked ? "Every variant was refused" : t.detail, evidence: t.detail))
        }
        return [Scenario(id: "path-bypass", goal: "Skip your login check with a path trick", attacker: "Anyone on the internet",
                         impact: "Whatever the protected routes return", severity: .critical, steps: steps)]
    }

    static func oauthTheft(_ f: Facts) -> [Scenario] {
        let t = f.tried("auth.oauth")
        guard !t.isEmpty || !f.has("attack.auth.oauth_redirect").isEmpty || !f.has("attack.auth.oauth_localhost").isEmpty else { return [] }
        var steps: [Scenario.Step] = [.init(.works, "Read your sign-in domain and app client from the app or site", "Gets \(t.first?.target ?? "the hosted sign-in page")")]
        let send = "Send a victim a real sign-in link whose redirect goes to the attacker"
        if let hit = f.has("attack.auth.oauth_redirect").first {
            steps.append(.init(.works, send, "Your sign-in page accepts the attacker's redirect", evidence: hit.evidence, fix: hit.remediation))
            steps.append(.init(.needs, "Wait for the victim to sign in", "A user signs in through the link (it's your real page, so they will)"))
            steps.append(.init(.works, "Exchange the code for their tokens", "Full access to the account"))
        } else if let hit = f.has("attack.auth.oauth_localhost").first {
            steps.append(.init(.needs, send, "The attacker controls something on the victim's machine listening on localhost", evidence: hit.evidence, fix: hit.remediation))
            steps.append(.init(.works, "Receive the sign-in code on localhost", "Full access to the account"))
        } else {
            steps.append(.init(.blocked, send, "Unregistered redirect URLs are rejected", evidence: t.first?.detail ?? ""))
        }
        return [Scenario(id: "oauth", goal: "Steal accounts through your own sign-in page", attacker: "Anyone who can send a link",
                         impact: "User accounts, without knowing their passwords", severity: .critical, steps: steps)]
    }

    static func tokenAfterLogout(_ f: Facts) -> [Scenario] {
        let t = f.tried("auth.revocation").first
        guard t != nil else { return [] }
        let hit = f.has("attack.auth.no_revocation").first
        let lifetime = f.has("attack.auth.long_tokens").first
        return [Scenario(id: "revocation", goal: "Keep using a stolen login after the user signs out", attacker: "Anyone who gets hold of a token",
                         impact: "The account, until the token expires", severity: .medium, steps: [
                            .init(.needs, "Get a user's token", "A token leaks (lost phone, log file, browser extension, proxy)"),
                            .init(.works, "Wait for the user to sign out or change their password", "-"),
                            hit != nil ? .init(.works, "Keep using the token", "Still accepted after sign-out" + (lifetime.map { " - for up to \($0.title.components(separatedBy: "for ").last ?? "hours")" } ?? ""),
                                               evidence: hit!.evidence, fix: hit!.remediation)
                                       : .init(.blocked, "Keep using the token", "Refused after sign-out", evidence: t!.detail),
                         ])]
    }

    static func awsTakeover(_ f: Facts) -> [Scenario] {
        let paths = f.has("aws.privesc.path")
        guard !paths.isEmpty || !f.has("aws.privesc.none").isEmpty else { return [] }
        if paths.isEmpty {
            return [Scenario(id: "aws-takeover", goal: "Take over your whole AWS account", attacker: "Anyone who gets a foothold",
                             impact: "Every resource in the account", severity: .critical, steps: [
                                .init(.works, "Get a foothold (guest credentials, a leaked key, a compromised function)", "Assume an attacker gets one"),
                                .init(.blocked, "Escalate to administrator", "No path from any foothold to admin", evidence: f.has("aws.privesc.none").first?.evidence ?? ""),
                             ])]
        }
        return paths.prefix(3).enumerated().map { i, p in
            let start = p.path?.first?.detail ?? "a foothold"
            let footholdState: Scenario.State
            var footholdNote = "An attacker gets this foothold"
            if start.contains("without logging in") {
                let guest = f.has("attack.identity.guest").first
                footholdState = guest != nil ? .works : (f.tried("identity.guest").first?.outcome == .blocked ? .blocked : .needs)
                footholdNote = guest != nil ? "Guest AWS keys are handed out (verified from outside)" : footholdState == .blocked ? "Guest access is off" : "Guest access is on for this pool"
            } else if start.contains("logged-in") {
                let open = f.has("attack.cognito.signup_open").first != nil
                footholdState = f.has("attack.identity.authenticated").first != nil || open ? .works : .needs
                footholdNote = open ? "Anyone can sign up and get these keys" : "An attacker has (or creates) an ordinary account"
            } else if start.contains("any AWS account") {
                footholdState = .works; footholdNote = "Any AWS account can assume it"
            } else {
                footholdState = .needs
            }
            var steps: [Scenario.Step] = [.init(footholdState, "Start as " + start, footholdNote)]
            for h in (p.path ?? []).dropFirst().dropLast() {
                steps.append(.init(.works, h.label, h.detail, fix: steps.count == 1 ? p.remediation : ""))
            }
            steps.append(.init(.works, "Act as administrator", p.path?.last?.detail ?? "administrator of the account",
                               evidence: p.evidence))
            return Scenario(id: "aws-takeover-\(i)", goal: "Take over your whole AWS account from \(start)", attacker: start.prefix(1).uppercased() + start.dropFirst(),
                            impact: "Every resource in the account - all projects in it, data, billing", severity: .critical, steps: steps)
        }
    }
}
