import Foundation

// Optional deep-scan integrations. If installed (brew install prowler nuclei trivy), their results land
// in the same report. They're how the scan stays current: those projects add checks constantly.
//   Prowler - 500+ AWS checks (CIS, FSBP, NIST…)    Nuclei - daily-updated CVE/misconfig templates
//   Trivy   - IaC misconfigurations + repo secrets

public enum DeepScan {
    public static var available: [String: Bool] {
        ["prowler": Shell.which("prowler") != nil, "nuclei": Shell.which("nuclei") != nil, "trivy": Shell.which("trivy") != nil]
    }

    static func sev(_ s: String) -> Severity {
        switch s.lowercased() {
        case "critical": .critical
        case "high": .high
        case "medium": .medium
        case "low": .low
        default: .info
        }
    }

    static func tempDir() -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("danielsecurity-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    static func prowler(_ r: Reporter, profile: String, regions: [String]) async {
        guard let exe = Shell.which("prowler") else { return }
        let out = tempDir()
        var args = ["aws", "--output-formats", "json-ocsf", "--output-directory", out.path, "--status", "FAIL", "--no-banner"]
        if !profile.isEmpty { args += ["--profile", profile] }
        if !regions.isEmpty { args += ["--filter-region"] + regions }
        r.note("Prowler: running (this can take 10-30 minutes)")
        _ = await Shell.run(exe, args, timeout: 3600)
        var n = 0
        let files = FileManager.default.enumerator(atPath: out.path)?.allObjects.compactMap { $0 as? String }.filter { $0.hasSuffix(".ocsf.json") } ?? []
        for f in files {
            guard let d = try? Data(contentsOf: out.appendingPathComponent(f)), let items = (try? JSONSerialization.jsonObject(with: d)) as? [J] else { continue }
            for it in items where it.s("status_code") == "FAIL" {
                let fi = it.d("finding_info"), rem = it.d("remediation")
                let res = it.a("resources").prefix(2).map { $0.str("uid") ?? $0.s("name") }.joined(separator: ", ")
                r.add(Finding("prowler.\(it.d("metadata").str("event_code") ?? fi.s("uid"))", fi.str("title") ?? "Prowler finding",
                              sev(it.s("severity")), .aws, resource: res, evidence: String(it.s("status_detail").prefix(400)),
                              fix: String(rem.s("desc").prefix(500)), refs: rem.strings("references").prefix(2).map { $0 }))
                n += 1
            }
        }
        r.note("Prowler: imported \(n) failed checks")
        try? FileManager.default.removeItem(at: out)
    }

    static func nuclei(_ r: Reporter, targets: [String]) async {
        guard let exe = Shell.which("nuclei"), !targets.isEmpty else { return }
        let dir = tempDir()
        let list = dir.appendingPathComponent("targets.txt"), out = dir.appendingPathComponent("out.jsonl")
        try? targets.joined(separator: "\n").write(to: list, atomically: true, encoding: .utf8)
        r.note("Nuclei: updating templates and scanning")
        _ = await Shell.run(exe, ["-update-templates", "-silent"], timeout: 300)
        _ = await Shell.run(exe, ["-l", list.path, "-jsonl", "-o", out.path, "-silent", "-severity", "low,medium,high,critical",
                                  "-rate-limit", "50", "-exclude-tags", "dos,fuzz,intrusive"], timeout: 1800)
        var n = 0
        for line in ((try? String(contentsOf: out, encoding: .utf8)) ?? "").split(separator: "\n") {
            guard let it = parseJSON(String(line)) as? J else { continue }
            let info = it.d("info")
            r.add(Finding("nuclei.\(it.s("template-id"))", info.str("name") ?? "Nuclei finding", sev(info.s("severity")), .endpoints,
                          resource: it.s("matched-at"), evidence: String(info.s("description").prefix(400)),
                          fix: String((info.str("remediation") ?? "See the template's references.").prefix(400)),
                          refs: info.strings("reference").prefix(3).map { $0 }))
            n += 1
        }
        r.note("Nuclei: imported \(n) findings")
        try? FileManager.default.removeItem(at: dir)
    }

    static func trivy(_ r: Reporter, folders: [String]) async {
        guard let exe = Shell.which("trivy") else { return }
        for folder in folders {
            let path = (folder as NSString).expandingTildeInPath
            guard FileManager.default.fileExists(atPath: path) else { continue }
            let out = tempDir().appendingPathComponent("trivy.json")
            r.note("Trivy: scanning \(path)")
            _ = await Shell.run(exe, ["fs", "--scanners", "misconfig,secret", "--format", "json", "--output", out.path, "--quiet", path], timeout: 900)
            guard let d = try? Data(contentsOf: out), let j = (try? JSONSerialization.jsonObject(with: d)) as? J else { continue }
            for res in j.a("Results") {
                for m in res.a("Misconfigurations") where m.s("Status") == "FAIL" {
                    r.add(Finding("trivy.\(m.s("ID"))", m.str("Title") ?? "IaC misconfiguration", sev(m.s("Severity")), .source,
                                  resource: "IaC · \(res.s("Target"))", evidence: String(m.s("Message").prefix(400)),
                                  fix: String(m.s("Resolution").prefix(400)), refs: m.str("PrimaryURL").map { [$0] } ?? []))
                }
                for s in res.a("Secrets") {
                    r.add(Finding("trivy.secret", "Secret in repo: \(s.s("Title"))", sev(s.s("Severity")), .source,
                                  resource: "\(res.s("Target")):\(s.s("StartLine"))", evidence: String(s.s("Match").prefix(120)),
                                  fix: "Rotate the credential and purge it from git history (git filter-repo)."))
                }
            }
        }
    }
}
