import Foundation

/// Runs every enabled module of a project and returns the report.
public enum ScanEngine {
    public static func makeReporter(for project: Project, appRules: [DecisionRule]) -> Reporter {
        Reporter(scoper: Scoper(project.aws.scopePatterns),
                 decisions: DecisionSet(appRules: appRules, repoFolders: project.source.folders))
    }

    public static func run(_ project: Project, reporter r: Reporter, bearer: String = "") async -> ScanReport {
        let started = Date()
        let id: String = {
            let f = DateFormatter()
            f.dateFormat = "yyyyMMdd-HHmmss"
            f.locale = Locale(identifier: "en_US_POSIX")
            return f.string(from: started)
        }()
        r.note("Scan of \(project.name) started")

        var plan: [(String, Double)] = []
        if project.aws.enabled { plan.append(("aws", 0.45)) }
        if project.endpoints.enabled { plan.append(("web", 0.2)) }
        if project.mobile.enabled { plan.append(("ios", 0.1)) }
        if project.source.enabled { plan.append(("source", 0.15)) }
        if project.deep.prowler || project.deep.nuclei || project.deep.trivy { plan.append(("deep", 0.3)) }
        let total = max(plan.reduce(0) { $0 + $1.1 }, 0.0001)
        var pos = 0.0

        for (module, weight) in plan {
            if r.cancelled { break }
            let a = pos / total, b = (pos + weight) / total
            switch module {
            case "aws":
                if let cli = AWSCLI(profile: project.aws.profile) {
                    await AWSScanner(reporter: r, cli: cli, regions: project.aws.regions).run(from: a, to: b)
                } else {
                    r.add(Finding("aws.setup", "AWS CLI not found, so the AWS checks were skipped", .info, .aws,
                                  fix: "Install it with `brew install awscli`, then configure a profile."))
                }
            case "web":
                await WebScanner(reporter: r, config: project.endpoints, bearer: bearer).run(from: a, to: b)
            case "ios":
                r.stage("iOS app · unpacking", a)
                if project.mobile.ipaPath.trimmed.isEmpty {
                    r.add(Finding("ios.setup", "No IPA configured, so the iOS app checks were skipped", .info, .mobile,
                                  fix: "Point the project at an Xcode-exported .ipa, .xcarchive or .app."))
                } else {
                    await MobileScanner(reporter: r, path: project.mobile.ipaPath).run()
                }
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
        return ScanReport(id: id, projectID: project.id, projectName: project.name, started: started, finished: finished,
                          findings: r.findings, log: r.log, cancelled: r.cancelled)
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
