import Foundation

/// Credentials supplied at scan time (from the keychain or environment). Never written to disk.
public struct ScanSecrets: Sendable {
    public struct Account: Sendable {
        public var username = ""
        public var password = ""
        public var token = ""          // pasted access/ID token, used if no password
        public init(username: String = "", password: String = "", token: String = "") {
            self.username = username; self.password = password; self.token = token
        }
        public var isSet: Bool { !token.isEmpty || (!username.isEmpty && !password.isEmpty) }
    }
    public var bearer = ""             // legacy single test token for endpoint checks
    public var userA = Account()
    public var userB = Account()
    public init(bearer: String = "", userA: Account = Account(), userB: Account = Account()) {
        self.bearer = bearer; self.userA = userA; self.userB = userB
    }
}

/// Runs every enabled module of a project and returns the report.
public enum ScanEngine {
    public static func makeReporter(for project: Project, appRules: [DecisionRule]) -> Reporter {
        Reporter(scoper: Scoper(project.aws.scopePatterns),
                 decisions: DecisionSet(appRules: appRules, repoFolders: project.source.folders))
    }

    public static func run(_ project: Project, reporter r: Reporter, secrets: ScanSecrets = ScanSecrets(),
                           stealth: Stealth? = nil) async -> ScanReport {
        r.stealth = stealth
        let started = Date()
        let id: String = {
            let f = DateFormatter()
            f.dateFormat = "yyyyMMdd-HHmmss"
            f.locale = Locale(identifier: "en_US_POSIX")
            return f.string(from: started)
        }()
        r.note("Scan of \(project.name) started")

        var plan: [(String, Double)] = []
        var surface: Surface?
        var reconLevel: String?
        var discoveredSites: [String] = []
        if project.recon.enabled { plan.append(("recon", 0.5)) }
        if project.aws.enabled { plan.append(("aws", 0.35)) }
        if project.endpoints.enabled { plan.append(("web", 0.2)) }
        if project.mobile.enabled { plan.append(("ios", 0.1)) }
        if project.source.enabled { plan.append(("source", 0.15)) }
        if project.accounts.enabled { plan.append(("accounts", 0.12)) }
        if project.deep.prowler || project.deep.nuclei || project.deep.trivy { plan.append(("deep", 0.3)) }
        let total = max(plan.reduce(0) { $0 + $1.1 }, 0.0001)
        var pos = 0.0

        for (module, weight) in plan {
            if r.cancelled { break }
            let a = pos / total, b = (pos + weight) / total
            switch module {
            case "recon":
                let cfg = project.recon
                let domains = cfg.domains.map { $0.trimmed.lowercased() }.filter { !$0.isEmpty }
                if domains.isEmpty && project.mobile.ipaPath.isEmpty {
                    r.add(Finding("recon.setup", "Add the domains you own to see your attack surface", .info, .exposure,
                                  fix: "Edit the project and list your root domains (e.g. example.com). DanielSecurity maps what an attacker can find from them."))
                    break
                }
                let ctx = ReconContext(domains: domains)
                await Discovery(reporter: r, ctx: ctx, config: cfg, ipaPath: project.mobile.ipaPath,
                                extraURLs: project.endpoints.baseURLs).run(from: a, to: a + (b - a) * 0.5)
                if cfg.active && !r.cancelled {
                    await Attacks(reporter: r, ctx: ctx, config: cfg, secrets: secrets).run(from: a + (b - a) * 0.5, to: b)
                } else if !cfg.authorized {
                    r.add(Finding("recon.passive", "Only passive discovery ran: confirm you own these targets to enable safe verification", .info, .exposure,
                                  fix: "In project settings, tick 'I own these or am authorised to test them'. Active tests then try what an attacker would (guest credentials, open sign-up, APIs without login, public buckets) - read-only."))
                }
                surface = ctx.surface
                reconLevel = cfg.active ? (cfg.level == .testAccounts ? "testAccounts" : "safe") : "passive"
                discoveredSites = surface?.hosts.filter { ($0.status ?? 0) >= 200 && ($0.status ?? 0) < 400 }.map { "https://\($0.name)" } ?? []
            case "aws":
                if let cli = AWSCLI(profile: project.aws.profile) {
                    await AWSScanner(reporter: r, cli: cli, regions: project.aws.regions).run(from: a, to: b)
                } else {
                    r.add(Finding("aws.setup", "AWS CLI not found, so the AWS checks were skipped", .info, .aws,
                                  fix: "Install it with `brew install awscli`, then configure a profile."))
                }
            case "web":
                var ep = project.endpoints
                let have = Set(ep.baseURLs.compactMap { URL(string: $0.contains("://") ? $0 : "https://" + $0)?.host })
                ep.baseURLs += discoveredSites.filter { URL(string: $0)?.host.map { !have.contains($0) } ?? false }.prefix(8)
                await WebScanner(reporter: r, config: ep, bearer: secrets.bearer).run(from: a, to: b)
            case "ios":
                r.stage("iOS app · unpacking", a)
                if project.mobile.ipaPath.trimmed.isEmpty {
                    r.add(Finding("ios.setup", "No IPA configured, so the iOS app checks were skipped", .info, .mobile,
                                  fix: "Point the project at an Xcode-exported .ipa, .xcarchive or .app."))
                } else {
                    await MobileScanner(reporter: r, path: project.mobile.ipaPath).run()
                }
            case "accounts":
                await AccountsScanner(reporter: r, project: project).run(from: a, to: b)
            case "source":
                await SourceScanner(reporter: r, folders: project.source.folders, dependencyCVEs: project.source.dependencyCVEs).run(from: a, to: b)
            case "deep":
                if project.deep.prowler { r.stage("Deep scan · Prowler (10-30 min)", a); await DeepScan.prowler(r, profile: project.aws.profile, regions: project.aws.regions) }
                if project.deep.nuclei && !r.cancelled { r.stage("Deep scan · Nuclei", a + (b - a) / 2); await DeepScan.nuclei(r, targets: project.endpoints.baseURLs) }
                if project.deep.trivy && !r.cancelled { r.stage("Deep scan · Trivy", a + (b - a) * 0.8); await DeepScan.trivy(r, folders: project.source.folders) }
            default: break
            }
            pos += weight
        }
        let finished = Date()
        r.note(r.cancelled ? "Scan stopped" : "Scan finished in \(Int(finished.timeIntervalSince(started)))s - \(r.findings.count) results")
        r.stage(r.cancelled ? "Stopped" : "Complete", 1)
        var report = ScanReport(id: id, projectID: project.id, projectName: project.name, started: started, finished: finished,
                                findings: r.findings, log: r.log, cancelled: r.cancelled)
        report.surface = surface
        if let lvl = reconLevel { report.recon = ReconRun(level: lvl, attempts: r.attempts) }
        report.stealth = stealth != nil
        report.actions = r.actions
        return report
    }

    /// Re-apply scope and decisions to an existing report (after a decision or settings change).
    public static func reapply(_ report: ScanReport, project: Project, appRules: [DecisionRule]) -> ScanReport {
        let scoper = Scoper(project.aws.scopePatterns)
        let ds = DecisionSet(appRules: appRules, repoFolders: project.source.folders)
        var rep = report
        rep.findings = report.findings.map { f in
            var f = f
            f.scope = scoper.classify(f)
            f.decision = ds.decision(for: f)
            return f
        }
        return rep
    }
}
