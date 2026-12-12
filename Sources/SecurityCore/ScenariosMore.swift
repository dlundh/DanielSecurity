import Foundation

// Scenarios for injection, access-control bypasses, OAuth, token revocation and AWS account takeover.

extension Scenarios {
    static func injections(_ f: Facts) -> [Scenario] {
        let attempt = f.tried("inject").first ?? f.tried("inject.body").first ?? f.tried("inject.dom").first
        let blind = f.tried("inject.blind").first
        guard attempt != nil || !f.prefixed("attack.inject.").isEmpty else { return [] }
        let classes: [(String, String, String, String, Severity)] = [
            ("attack.inject.sqli", "Read your whole database through SQL injection", "Every table: users, payments, private data", "sqli", .critical),
            ("attack.inject.sqli_bool", "Read your whole database through SQL injection", "Every table: users, payments, private data", "sqli", .critical),
            ("attack.inject.login_bypass", "Sign in as your first user (often the admin) without a password", "That account and everything it can do", "login", .critical),
            ("attack.inject.body_sqli", "Read your whole database through SQL injection", "Every table: users, payments, private data", "sqli", .critical),
            ("attack.inject.body_nosql", "Bypass your database filters with NoSQL operators", "Records that belong to other users", "nosql", .critical),
            ("attack.inject.body_ssti", "Run code on your server through template injection", "Your server, its secrets and its AWS credentials", "ssti", .critical),
            ("attack.inject.body_traversal", "Read files off your server through path traversal", "Config files, keys and source code", "traversal", .critical),
            ("attack.inject.body_ssrf", "Steal your server's AWS credentials through SSRF", "The server's AWS role - see the AWS takeover scenario for how far it goes", "ssrf", .critical),
            ("attack.inject.dom_xss", "Take over a visitor's session with a crafted link (DOM XSS)", "Their account, their data, anything they can do in your app", "domxss", .high),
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

// Scenarios for known-vulnerable software, supply chain, stolen logins, connected apps, AI cost and cache/edge attacks.
extension Scenarios {
    static func knownExploits(_ f: Facts) -> [Scenario] {
        let vulns = f.has("recon.version.exploited") + f.has("recon.version.vuln") + f.has("recon.version.eol")
        let mw = f.has("attack.next.middleware_bypass").first
        let versions = f.has("recon.version")
        guard !vulns.isEmpty || mw != nil || !versions.isEmpty else { return [] }
        if let mw {
            return [Scenario(id: "exploit-next", goal: "Walk past your login with a public Next.js exploit", attacker: "Anyone on the internet",
                             impact: "Pages and APIs behind your middleware login", severity: .critical, steps: [
                                .init(.works, "Spot that the site runs Next.js", "From headers and /_next/ assets"),
                                .init(.works, "Add the x-middleware-subrequest header", mw.title, evidence: mw.evidence, command: "curl -i -H 'x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware' '\(mw.resource)'", fix: mw.remediation),
                             ])]
        }
        guard let worst = vulns.sorted(by: { $0.severity < $1.severity }).first else {
            return [Scenario(id: "exploit", goal: "Use a public exploit for the software you run", attacker: "Anyone scanning the internet",
                             impact: "Often the whole server", severity: .critical, steps: [
                                .init(.works, "Read your software versions from outside", versions.map { $0.title.replacingOccurrences(of: " is visible to attackers", with: "") }.joined(separator: ", ")),
                                .init(.blocked, "Match them to known exploits", "No known vulnerabilities or end-of-life versions"),
                             ])]
        }
        let exploited = worst.checkID == "recon.version.exploited"
        return [Scenario(id: "exploit", goal: "Use a public exploit for the software you run", attacker: "Anyone scanning the internet",
                         impact: "Often code execution on the server, or bypassing its login", severity: .critical, steps: [
                            .init(.works, "Read your software versions from outside", worst.path?.first?.detail ?? worst.resource),
                            .init(.works, "Match them to public advisories", worst.title, evidence: worst.evidence, fix: worst.remediation),
                            .init(exploited ? .works : .needs, "Run a public exploit",
                                  exploited ? "Attackers are already exploiting this flaw in the wild (CISA KEV)" : "The vulnerable feature is reachable on your site (exploits are usually public within days)"),
                         ])]
    }

    static func supplyChain(_ f: Facts) -> [Scenario] {
        let unpinned = f.has("supply.unpinned_actions"), scripts = f.has("supply.install_scripts") + f.has("mac.npm_scripts"), mcp = f.has("mac.mcp_unpinned")
        let pwn = f.has("supply.pwn_request") + f.has("supply.script_injection")
        let tokens = f.has("mac.npm_token") + f.has("mac.aws_keys") + f.has("supply.npm_publish") + f.has("acct.github_token_write")
        let worm = f.has("supply.worm_ioc")
        guard !(unpinned + scripts + mcp + pwn + tokens + worm).isEmpty else { return [] }
        var out: [Scenario] = []
        if let w = worm.first {
            out.append(Scenario(id: "supply-worm", goal: "A supply-chain worm is already in your repo", attacker: "An npm worm operator", impact: "Your tokens and every package you publish",
                                severity: .critical, steps: [.init(.works, "Worm marker found", w.resource, evidence: w.evidence, fix: w.remediation)]))
        }
        if let p = pwn.first {
            out.append(Scenario(id: "supply-pr", goal: "Take over your repo with a pull request or issue", attacker: "Anyone with a GitHub account",
                                impact: "Your repo secrets, deploy credentials and the code you ship", severity: .critical, steps: [
                                    .init(.works, "Open a pull request or issue on your public repo", "Anyone can"),
                                    .init(.works, p.path?.last?.label ?? "Your workflow runs it", p.title, evidence: p.resource, fix: p.remediation),
                                    .init(.works, "Use the job's secrets and token", "Push code, steal cloud credentials, publish packages"),
                                ]))
        }
        var steps: [Scenario.Step] = []
        let entry = unpinned.first ?? scripts.first ?? mcp.first
        steps.append(.init(.needs, "Compromise one package, GitHub Action or MCP server you depend on", "One maintainer account in your dependency tree is hijacked (this happened to hundreds of packages in 2026)"))
        if let e = entry {
            steps.append(.init(.works, "Get your build or your Mac to run it", e.title, evidence: e.evidence, fix: e.remediation))
        } else {
            steps.append(.init(.blocked, "Get your build or your Mac to run it", "Actions are pinned, install scripts are off and MCP servers are pinned"))
        }
        if let t = tokens.first {
            steps.append(.init(.works, "Steal the tokens it finds", t.title, evidence: t.evidence, fix: t.remediation))
        } else {
            steps.append(.init(.needs, "Steal the tokens it finds", "Tokens are present in the environment it runs in"))
        }
        steps.append(.init(.works, "Publish malware as you, or log into your cloud", "The worm spreads through your packages and accounts"))
        out.append(Scenario(id: "supply", goal: "Get into your accounts through a poisoned dependency", attacker: "Supply-chain worm operators",
                            impact: "npm, GitHub and AWS access - and everyone who installs your packages", severity: .critical, steps: steps))
        return out
    }

    static func stolenLogins(_ f: Facts) -> [Scenario] {
        let staff = f.has("acct.infostealer_staff").first, users = f.has("acct.infostealer_users").first
        let panels = f.has("attack.login_panel"), gh = f.has("acct.github_2fa_off").first
        let none = f.has("acct.infostealer_none").first
        guard staff != nil || users != nil || !panels.isEmpty || gh != nil || none != nil else { return [] }
        var out: [Scenario] = []
        var steps: [Scenario.Step] = []
        if let s = staff ?? users {
            steps.append(.init(.works, "Buy infostealer logs that mention your domain", s.title, evidence: s.evidence, fix: s.remediation))
        } else if let n = none {
            steps.append(.init(.blocked, "Buy infostealer logs that mention your domain", "None found", evidence: n.evidence))
        } else {
            steps.append(.init(.needs, "Get a password or session from an infostealer log or a phishing kit", "One of your admins' machines or sessions is compromised"))
        }
        if let p = panels.sorted(by: { $0.severity < $1.severity }).first {
            steps.append(.init(.works, "Find where to use it", p.title, evidence: panels.map { $0.resource }.prefix(6).joined(separator: "\n"), fix: p.remediation))
        } else {
            steps.append(.init(.works, "Find where to use it", "Your registrar, GitHub, AWS or email login pages"))
        }
        steps.append(.init(.needs, "Log in", "The stolen session is still valid, or the account has no phishing-resistant MFA",
                           evidence: f.has("acct.checklist").first?.evidence ?? "", fix: "Passkeys or hardware keys on every control-plane account; short session lifetimes; sign out other sessions after a password reset."))
        out.append(Scenario(id: "stolen-logins", goal: "Log into your admin accounts with stolen credentials", attacker: "Anyone who buys infostealer logs",
                            impact: "Whatever that account controls - often everything", severity: .critical, steps: steps))
        if let g = gh {
            out.append(Scenario(id: "github-takeover", goal: "Take over your GitHub account", attacker: "Anyone with your GitHub password",
                                impact: "Every repo and pipeline you own", severity: .critical, steps: [
                                    .init(.needs, "Get your GitHub password", "It's phished, reused or in an infostealer log"),
                                    .init(.works, "Sign in", "No second factor is asked", evidence: g.resource, fix: g.remediation),
                                ]))
        }
        return out
    }

    static func connectedApps(_ f: Facts) -> [Scenario] {
        let apps = f.has("acct.github_app"), trust = f.has("aws.trust.external")
        guard !apps.isEmpty || !trust.isEmpty else { return [] }
        var steps: [Scenario.Step] = [.init(.needs, "Breach one of your vendors", "A tool you connected is breached (as Salesloft Drift and Gainsight were)")]
        if let a = apps.sorted(by: { $0.severity < $1.severity }).first {
            steps.append(.init(.works, "Use its access to your GitHub", a.title, evidence: apps.map { $0.title }.prefix(6).joined(separator: "\n"), fix: a.remediation))
        }
        if let t = trust.first {
            steps.append(.init(.works, "Use its access to your AWS account", t.title, evidence: trust.map { "\($0.resource): \($0.evidence)" }.prefix(4).joined(separator: "\n"), fix: t.remediation))
        }
        return [Scenario(id: "vendors", goal: "Get in through an app or vendor you connected", attacker: "Whoever breaches your vendor",
                         impact: "The access you granted that vendor", severity: .high, steps: steps)]
    }

    static func aiAbuse(_ f: Facts) -> [Scenario] {
        let open = f.has("attack.ai.open").first, bedrock = f.has("aws.ai.invoke").first, leak = f.has("attack.ai.prompt_leak").first
        let tried = f.tried("ai.endpoints").first
        guard open != nil || bedrock != nil || tried != nil else { return [] }
        if let b = bedrock {
            return [Scenario(id: "ai-bedrock", goal: "Run AI models on your AWS bill", attacker: (b.path?.first?.detail).map { $0.prefix(1).uppercased() + $0.dropFirst() } ?? "Anyone with the app",
                             impact: "Your AWS bill - LLMjacking runs up thousands a day", severity: .high, steps: [
                                .init(f.has("attack.identity.guest").isEmpty ? .needs : .works, "Get the app's AWS credentials", b.path?.first?.detail ?? "-"),
                                .init(.works, "Call Bedrock InvokeModel", b.title, evidence: b.evidence, fix: b.remediation),
                             ])]
        }
        var steps: [Scenario.Step] = [.init(.works, "Find your AI endpoint", tried?.target ?? open?.resource ?? "-")]
        if let o = open {
            steps.append(.init(.works, "Send it requests without logging in", "The model answers", evidence: o.evidence, fix: o.remediation))
            if let l = leak { steps.append(.init(.works, "Make it reveal its instructions", l.title, evidence: l.evidence, fix: l.remediation, optional: true)) }
        } else if let t = tried {
            steps.append(.init(t.outcome == .skipped ? .untested : .blocked, "Send it requests without logging in", t.outcome == .skipped ? t.detail : "No model reply without a login", evidence: t.detail))
        }
        return [Scenario(id: "ai", goal: "Use your AI feature for free, on your bill", attacker: "Anyone on the internet", impact: "Your AI spend, and anything the model can reach",
                         severity: .high, steps: steps)]
    }

    static func edgeAttacks(_ f: Facts) -> [Scenario] {
        var out: [Scenario] = []
        let defs: [(String, String, String, String)] = [
            ("attack.cache.deception", "Steal logged-in users' pages from your CDN cache", "Anyone who can send a link", "Other users' private pages"),
            ("attack.cache.unkeyed", "Poison your cached pages for every visitor", "Anyone on the internet", "Your home page for all visitors"),
            ("attack.edge.smuggling", "Hijack other users' requests (request smuggling)", "Anyone on the internet", "Other users' requests and sessions"),
            ("attack.edge.race", "Redeem a one-time action many times (race condition)", "Anyone with an account", "Money, credits or vouchers"),
        ]
        for (id, goal, who, impact) in defs {
            guard let hit = f.has(id).first, hit.severity <= .medium else { continue }
            let steps = (hit.path ?? []).enumerated().map { i, p in
                Scenario.Step(.works, p.label, p.detail, evidence: i == 0 ? hit.evidence : "", fix: i == (hit.path?.count ?? 1) - 1 ? hit.remediation : "")
            }
            out.append(Scenario(id: id, goal: goal, attacker: who, impact: impact, severity: hit.severity, steps: steps))
        }
        return out
    }
}
