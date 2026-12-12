import Foundation
import SecurityCore

enum Headless {
    static func value(_ args: [String], _ flag: String) -> String? {
        guard let i = args.firstIndex(of: flag), i + 1 < args.count else { return nil }
        return args[i + 1]
    }

    static func main(_ args: [String]) {
        let store = Store.shared
        let projects = store.loadProjects()
        if args.contains("--help") {
            print("""
            DanielSecurity
              --list                                   list projects
              --scan <name> [--attack [realistic|fast]] [--export fixplan|claude|json|report|scenarios|timeline] [--out <file>] [--fail-on …]
                   --attack: run the active checks without identifying as DanielSecurity (watch your own monitoring)
              --scenarios <name>                       how an attacker gets in, from the latest saved scan (no new scan)
            Env: DANIELSECURITY_BEARER  test-user access token (otherwise the one saved in the app's keychain entry is used)
            """)
            exit(0)
        }
        if args.contains("--list") {
            for p in projects {
                let last = store.reports(for: p.id, limit: 1).first
                print("\(p.name)\t\(p.kind.rawValue)\t\(p.enabledModules.joined(separator: ", "))\t\(last.map { "score \($0.score)" } ?? "never scanned")")
            }
            exit(0)
        }
        if let name = value(args, "--scenarios") {
            guard let p = projects.first(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }),
                  let r = store.reports(for: p.id, limit: 1).first else {
                FileHandle.standardError.write(Data("No saved scan for that project.\n".utf8)); exit(2)
            }
            print(Exporter.scenarios(Scenarios.build(r, project: p)).joined(separator: "\n"))
            exit(0)
        }
        guard let name = value(args, "--scan"),
              let p = projects.first(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame || $0.id.uuidString == name }) else {
            FileHandle.standardError.write(Data("Project not found. Use --list.\n".utf8))
            exit(2)
        }
        let env = ProcessInfo.processInfo.environment
        var secrets = Keychain.scanSecrets(for: p)
        if let b = env["DANIELSECURITY_BEARER"] { secrets.bearer = b }
        if let t = env["DANIELSECURITY_TOKEN_A"] { secrets.userA.token = t }
        if let t = env["DANIELSECURITY_TOKEN_B"] { secrets.userB.token = t }
        if let u = env["DANIELSECURITY_USER_A"], let p = env["DANIELSECURITY_PASS_A"] { secrets.userA.username = u; secrets.userA.password = p }
        if let u = env["DANIELSECURITY_USER_B"], let p = env["DANIELSECURITY_PASS_B"] { secrets.userB.username = u; secrets.userB.password = p }
        let reporter = ScanEngine.makeReporter(for: p, appRules: store.loadDecisions(p.id))
        final class Last: @unchecked Sendable { var stage = "" }
        let last = Last()
        reporter.onChange = {
            let s = reporter.currentStage
            if s != last.stage { last.stage = s; print(String(format: "[%5.1f%%] %@", reporter.progress * 100, s)) }
        }
        var stealth: Stealth?
        if let i = args.firstIndex(of: "--attack") {
            let pace: Stealth.Pacing = (i + 1 < args.count && args[i + 1] == "fast") ? .fast : .realistic
            stealth = Stealth(pacing: pace)
            print("Live attack: blending in as \(stealth!.userAgents.count) client types, \(pace.rawValue.lowercased()) pace. Watch your monitoring.")
        }
        let scanSecrets = secrets
        let theStealth = stealth
        setvbuf(stdout, nil, _IOLBF, 0)   // progress lines appear live when output goes to a file
        MainPump.prepare()
        let report = MainPump.run { await ScanEngine.run(p, reporter: reporter, secrets: scanSecrets, stealth: theStealth) }
        store.saveReport(report)
        let c = report.counts()
        print("\n\(p.name): score \(report.score)/100  " + Severity.allCases.map { "\($0.rawValue)=\(c[$0] ?? 0)" }.joined(separator: "  "))
        let sc = Scenarios.build(report, project: p)
        print("Attack scenarios: " + Scenario.Verdict.allCases.map { v in "\(sc.filter { $0.verdict == v }.count) \(v.rawValue.lowercased())" }.joined(separator: ", "))
        if theStealth != nil {
            let mine = report.actions.filter { $0.mine }.count
            print("Live attack: \(report.actions.count) requests sent (\(mine) to your infrastructure). Use --export timeline for the full list.")
        }

        if let kind = value(args, "--export") {
            let text: String = switch kind {
            case "json": Exporter.json(project: p.name, report: report, findings: report.findings)
            case "report": Exporter.report(project: p.name, report: report)
            case "claude": Exporter.claudePrompt(project: p.name, report: report, findings: report.findings)
            case "scenarios": Exporter.scenarios(sc).joined(separator: "\n")
            case "timeline":
                (["time,kind,method,host,path,status,user_agent,yours"] + report.actions.map { a in
                    let f = ISO8601DateFormatter()
                    return "\(f.string(from: a.time)),\(a.kind),\(a.method),\(a.host),\(a.path),\(a.status),\"\(a.ua)\",\(a.mine)"
                }).joined(separator: "\n")
            default: Exporter.fixPlan(project: p.name, report: report, findings: report.findings)
            }
            if let out = value(args, "--out") {
                try? text.write(toFile: (out as NSString).expandingTildeInPath, atomically: true, encoding: .utf8)
                print("Wrote \(out)")
            } else {
                print(text)
            }
        }
        let failOn = Severity(rawValue: value(args, "--fail-on") ?? "high") ?? .high
        let failing = report.findings.contains { $0.isOpen && $0.severity <= failOn && $0.severity.isActionable }
        exit(failing ? 1 : 0)
    }
}
