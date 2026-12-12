import Foundation

// Source repositories: hard-coded secrets, risky code patterns per language, repo hygiene,
// and live dependency vulnerability lookups on OSV.dev (OWASP Mobile M2 / Web A06).

final class SourceScanner: @unchecked Sendable {
    let r: Reporter
    let folders: [String]
    let checkDeps: Bool
    var seenSecrets = Set<String>()

    init(reporter: Reporter, folders: [String], dependencyCVEs: Bool) {
        r = reporter
        self.folders = folders.map { ($0.trimmed as NSString).expandingTildeInPath }.filter { !$0.isEmpty }
        checkDeps = dependencyCVEs
    }

    static let textExtensions: Set<String> = [
        "swift", "m", "mm", "h", "plist", "json", "strings", "xcconfig", "entitlements", "js", "mjs", "cjs", "ts", "tsx", "jsx",
        "vue", "svelte", "py", "rb", "php", "cs", "java", "kt", "go", "rs", "dart", "yaml", "yml", "toml", "ini", "cfg", "conf",
        "env", "txt", "xml", "config", "properties", "sh", "tf", "tfvars", "html", "htm", "graphql", "sql", "gradle",
    ]
    static let skipDirs: Set<String> = ["node_modules", ".git", "Pods", "Carthage", ".build", "DerivedData", "build", "dist", ".next",
                                        "SourcePackages", ".swiftpm", "vendor", ".venv", "venv", "__pycache__", "cdk.out", ".aws-sam",
                                        ".serverless", ".sst", "coverage", "bin", "obj", ".terraform", ".gradle"]

    struct Smell { let re: NSRegularExpression; let title: String; let sev: Severity; let ref: String; let exts: Set<String> }

    static func smell(_ re: String, _ title: String, _ sev: Severity, _ ref: String, _ exts: Set<String>) -> Smell {
        Smell(re: try! NSRegularExpression(pattern: re, options: [.caseInsensitive]), title: title, sev: sev, ref: ref, exts: exts)
    }

    static let apple: Set<String> = ["swift", "m", "mm", "h"]
    static let js: Set<String> = ["js", "mjs", "cjs", "ts", "tsx", "jsx", "vue", "svelte"]

    static let smells: [Smell] = [
        // iOS / Swift
        smell(#"allowsInvalidSSLCertificate\s*=\s*true|validatesDomainName\s*=\s*false|DisabledTrustEvaluator|DisabledEvaluator\("#, "TLS certificate validation disabled", .critical, "MASVS-NETWORK-1", apple),
        smell(#"didReceive\s+challenge[\s\S]{0,400}?URLCredential\(trust:"#, "Custom TLS challenge handler that may trust any certificate", .high, "MASVS-NETWORK-1", apple),
        smell(#"UserDefaults[\s\S]{0,60}?(token|password|secret|jwt|session)"#, "Sensitive value stored in UserDefaults (plain plist)", .high, "MASVS-STORAGE-1", apple),
        smell(#"@AppStorage\("[^"]*(token|password|secret|jwt)"#, "Sensitive value in @AppStorage (UserDefaults)", .high, "MASVS-STORAGE-1", apple),
        smell(#"kSecAttrAccessibleAlways\b|kSecAttrAccessibleAlwaysThisDeviceOnly"#, "Keychain item with deprecated 'Always' accessibility", .medium, "MASVS-STORAGE-1", apple),
        smell(#"(print|NSLog|os_log|debugPrint)\([^)]*(token|password|jwt|secret|authorization)"#, "Credential written to logs", .medium, "MASVS-STORAGE-2", apple),
        smell(#"allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs"#, "WebView file-URL universal access enabled", .high, "MASVS-PLATFORM-2", apple),
        smell(#"\bUIWebView\b"#, "Deprecated UIWebView in use", .medium, "MASVS-PLATFORM-2", apple),
        smell(#"NSKeyedUnarchiver\.unarchiveObject\(|unarchiveTopLevelObjectWithData"#, "Insecure NSKeyedUnarchiver (use requiringSecureCoding)", .medium, "MASVS-CODE-4", apple),
        smell(#"UIPasteboard\.general\.(string|setValue|items)\s*="#, "Writes to the general pasteboard (other apps can read it)", .low, "MASVS-STORAGE-2", apple),
        smell(#"Insecure\.MD5|Insecure\.SHA1"#, "CryptoKit 'Insecure' hash used", .low, "MASVS-CRYPTO-1", apple),
        // JavaScript / TypeScript (web + Node backends)
        smell(#"\beval\s*\(|new\s+Function\s*\("#, "eval / new Function (code injection risk)", .medium, "OWASP A03 Injection", js),
        smell(#"dangerouslySetInnerHTML|\.innerHTML\s*=\s*[^'"`;]*\$\{|v-html="#, "Raw HTML injection into the DOM (XSS risk)", .medium, "OWASP A03 Injection", js),
        smell(#"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0"#, "TLS certificate validation disabled (Node)", .high, "OWASP A02", js),
        smell(#"jwt\.decode\([^)]*\)(?![\s\S]{0,200}verify)"#, "JWT decoded without verification", .medium, "OWASP API2", js),
        smell(#"child_process[\s\S]{0,200}?exec(Sync)?\(\s*`[^`]*\$\{"#, "Shell command built from a template string (command injection)", .high, "OWASP A03 Injection", js),
        smell(#"(query|execute)\(\s*`[^`]*(SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{"#, "SQL built with string interpolation (SQL injection)", .high, "OWASP A03 Injection", js),
        smell(#"origin\s*:\s*['"]\*['"][\s\S]{0,120}credentials\s*:\s*true|credentials\s*:\s*true[\s\S]{0,120}origin\s*:\s*['"]\*['"]"#, "CORS: any origin with credentials", .medium, "OWASP API8", js),
        smell(#"localStorage\.setItem\(\s*['"][^'"]*(token|jwt|session)"#, "Auth token stored in localStorage (readable by any XSS)", .low, "OWASP A07", js),
        // Python
        smell(#"verify\s*=\s*False"#, "TLS verification disabled (requests verify=False)", .high, "OWASP A02", ["py"]),
        smell(#"\byaml\.load\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)"#, "yaml.load without SafeLoader (code execution)", .high, "OWASP A08", ["py"]),
        smell(#"\bpickle\.loads?\("#, "pickle.load on data (code execution if untrusted)", .medium, "OWASP A08", ["py"]),
        smell(#"subprocess\.[a-z_]+\([^)]*shell\s*=\s*True"#, "subprocess with shell=True (command injection)", .medium, "OWASP A03 Injection", ["py"]),
        smell(#"execute\(\s*f['"][^'"]*(SELECT|INSERT|UPDATE|DELETE)"#, "SQL built with an f-string (SQL injection)", .high, "OWASP A03 Injection", ["py"]),
        smell(#"^\s*DEBUG\s*=\s*True"#, "DEBUG = True", .medium, "OWASP A05", ["py"]),
        // PHP
        smell(#"(mysql_query|mysqli_query|->query)\s*\([^;]*\$_(GET|POST|REQUEST|COOKIE)"#, "SQL query uses request input directly (SQL injection)", .critical, "OWASP A03 Injection", ["php"]),
        smell(#"echo\s+\$_(GET|POST|REQUEST)"#, "Request input echoed without escaping (XSS)", .high, "OWASP A03 Injection", ["php"]),
        smell(#"\b(eval|assert|system|shell_exec|passthru|exec)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)"#, "Request input passed to eval/exec (remote code execution)", .critical, "OWASP A03 Injection", ["php"]),
        smell(#"(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST)"#, "File include from request input (LFI/RFI)", .critical, "OWASP A03 Injection", ["php"]),
        smell(#"\bunserialize\s*\(\s*\$_"#, "unserialize on request input (object injection)", .high, "OWASP A08", ["php"]),
        smell(#"display_errors['"]?\s*,\s*['"]?(1|on)"#, "display_errors turned on", .low, "OWASP A05", ["php", "ini"]),
        // C# / .NET
        smell(#"ServerCertificateValidationCallback\s*=\s*\([^)]*\)\s*=>\s*true|ServerCertificateCustomValidationCallback\s*=[^;]*=>\s*true|DangerousAcceptAnyServerCertificateValidator"#, "TLS certificate validation disabled (.NET)", .high, "OWASP A02", ["cs"]),
        smell(#"TypeNameHandling\s*=\s*TypeNameHandling\.(All|Auto|Objects)"#, "Json.NET TypeNameHandling (deserialization RCE)", .high, "OWASP A08", ["cs"]),
        smell(#"new\s+SqlCommand\(\s*\$?"[^"]*(SELECT|INSERT|UPDATE|DELETE)[^"]*"\s*\+"#, "SQL built with string concatenation (SQL injection)", .high, "OWASP A03 Injection", ["cs"]),
        smell(#"BinaryFormatter"#, "BinaryFormatter (insecure deserialization)", .high, "OWASP A08", ["cs"]),
        // Infra-as-code quick wins
        smell(#"0\.0\.0\.0/0[\s\S]{0,80}(22|3389|3306|5432|6379|27017)\b"#, "IaC opens an admin/database port to the internet", .high, "CIS AWS", ["tf", "yaml", "yml", "json", "ts"]),
        smell(#"publicReadAccess\s*:\s*true|PublicRead\b|blockPublicAccess\s*:\s*(undefined|null|BlockPublicAccess\.BLOCK_ACLS)"#, "IaC makes an S3 bucket publicly readable", .medium, "AWS FSBP S3.2", ["ts", "js", "py", "yaml", "yml", "json"]),
        smell(#"(authorizationType|AuthorizationType)\s*[:=]\s*['"]?NONE"#, "IaC defines an API route with no authorizer", .low, "OWASP API2", ["ts", "js", "py", "yaml", "yml", "json"]),
    ]

    func add(_ id: String, _ title: String, _ sev: Severity, _ res: String, ev: String = "", fix: String = "", refs: [String] = [], cat: FindingCategory = .source) {
        r.add(Finding(id, title, sev, cat, resource: res, evidence: ev, fix: fix, refs: refs))
    }

    func run(from p0: Double, to p1: Double) async {
        guard !folders.isEmpty else {
            add("src.setup", "No source folders configured, so source checks were skipped", .info, "", fix: "Add the project's repo folders.")
            return
        }
        for (i, root) in folders.enumerated() {
            if r.cancelled { return }
            r.stage("Source · \((root as NSString).lastPathComponent)", p0 + (p1 - p0) * 0.5 * Double(i) / Double(folders.count))
            let tracked = await gitTrackedFiles(root)
            scanTree(root, gitTracked: tracked)
        }
        if checkDeps {
            await DependencyScanner(reporter: r, folders: folders).run(from: p0 + (p1 - p0) * 0.5, to: p1)
        }
    }

    func scanTree(_ root: String, gitTracked: Set<String>?) {
        let fm = FileManager.default
        guard fm.fileExists(atPath: root) else {
            add("src.missing", "Source folder not found", .info, root)
            return
        }
        let rootURL = URL(fileURLWithPath: root)
        var hits: [String: (Smell, [String])] = [:]
        var files = 0
        guard let en = fm.enumerator(at: rootURL, includingPropertiesForKeys: [.isDirectoryKey, .fileSizeKey], options: [],
                                     errorHandler: { _, _ in true }) else { return }
        while let u = en.nextObject() as? URL {
            let name = u.lastPathComponent
            if (try? u.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true {
                if SourceScanner.skipDirs.contains(name) || name.hasSuffix(".xcassets") || name.hasSuffix(".framework") { en.skipDescendants() }
                continue
            }
            let ext = u.pathExtension.lowercased()
            let isEnv = name == ".env" || name.hasPrefix(".env.")
            guard SourceScanner.textExtensions.contains(ext) || isEnv || ["Dockerfile", "Podfile", "Procfile"].contains(name) else { continue }
            guard let size = try? u.resourceValues(forKeys: [.fileSizeKey]).fileSize, size < 2_000_000,
                  let data = try? Data(contentsOf: u) else { continue }
            files += 1
            let rel = String(u.path.dropFirst(rootURL.path.count + 1))
            let text = String(decoding: data, as: UTF8.self)
            if isEnv && !name.hasSuffix(".example") && !name.hasSuffix(".sample") && !name.hasSuffix(".template") {
                let tracked = gitTracked?.contains(rel) ?? false
                add("src.envfile", tracked ? ".env file committed to git: \(rel)" : ".env file in the project: \(rel)", tracked ? .high : .low, rel,
                    fix: tracked ? "Remove it from git (git rm --cached), add it to .gitignore, rotate every secret in it, and purge it from history."
                                 : "Make sure it's in .gitignore and never copied into a build or deployed bundle.")
            }
            for f in SourceScanner.secretFindings(in: text, file: rel, category: .source, seen: &seenSecrets) {
                var f = f
                if gitTracked?.contains(rel) == true { f.evidence += " (committed to git)" }
                r.add(f)
            }
            // Code patterns only in first-party code: skip minified / bundled / vendored files (secrets are still checked above).
            let vendored = name.contains(".min.") || name.hasSuffix(".bundle.js") || name.hasSuffix(".chunk.js")
                || rel.contains("/vendor/") || rel.contains("/lib/") || rel.contains("/plugins/") || rel.contains("/third_party/")
                || rel.contains("wwwroot/lib/") || SourceScanner.isMinified(text)
            for s in SourceScanner.smells where s.exts.contains(ext) && !vendored {
                for m in s.re.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
                    let line = text.prefix(m.range.location).filter { $0 == "\n" }.count + 1
                    hits[s.title, default: (s, [])].1.append("\(rel):\(line)")
                }
            }
            if name.hasSuffix(".entitlements"), let r = text.range(of: "get-task-allow"), text[r.upperBound...].prefix(60).contains("<true/>") {
                add("ios.src.taskallow", "Entitlements file sets get-task-allow = true", .medium, rel, cat: .mobile)
            }
            if ext == "plist", let r = text.range(of: "NSAllowsArbitraryLoads"), text[r.upperBound...].prefix(60).contains("<true/>") {
                add("ios.src.ats", "Info.plist disables App Transport Security", .high, rel, cat: .mobile)
            }
        }
        for (_, (s, locs)) in hits {
            add("src.smell", s.title, s.sev, "\(locs.count) location(s) in \((root as NSString).lastPathComponent)",
                ev: locs.prefix(20).joined(separator: "\n"), fix: "Review and fix each listed location (\(s.ref)).",
                refs: s.ref.hasPrefix("MASVS") ? [Refs.masvs] : [Refs.webTop10])
        }
        let gi = (try? String(contentsOfFile: root + "/.gitignore", encoding: .utf8)) ?? ""
        if fm.fileExists(atPath: root + "/.git") {
            for must in [".env", "*.p12", "*.pem"] where !gi.contains(must) {
                add("src.gitignore", ".gitignore doesn't exclude \(must)", .low, (root as NSString).lastPathComponent + "/.gitignore",
                    fix: "Add `\(must)` to .gitignore so secrets never reach the repo.")
            }
        }
        r.note("Source: scanned \(files) files in \(root)")
    }

    /// Long average line length = generated/minified file.
    static func isMinified(_ text: String) -> Bool {
        let lines = text.reduce(into: 1) { if $1 == "\n" { $0 += 1 } }
        return text.count > 2000 && text.count / lines > 400
    }

    /// Files tracked by git (nil if not a git repo or git missing).
    func gitTrackedFiles(_ root: String) async -> Set<String>? {
        guard FileManager.default.fileExists(atPath: root + "/.git"), let git = Shell.which("git") else { return nil }
        let res = await Shell.run(git, ["-C", root, "ls-files"], timeout: 30)
        guard res.status == 0 else { return nil }
        return Set(res.out.split(separator: "\n").map(String.init))
    }

    static func secretFindings(in text: String, file: String, category: FindingCategory, seen: inout Set<String>) -> [Finding] {
        var out: [Finding] = []
        let range = NSRange(text.startIndex..., in: text)
        for p in Secrets.patterns {
            for m in p.regex.matches(in: text, range: range) {
                guard let r = Range(m.range, in: text) else { continue }
                let val = String(text[r])
                guard seen.insert(p.name + "|" + val).inserted else { continue }
                if p.name == "Generic secret assignment" {
                    if val.matches(#"(?i)placeholder|example|your_|xxxx|changeme|\*\*\*|<|\$\{|process\.env|os\.environ|getenv"#) { continue }
                    let rhs = val.firstMatch(#"(?<=['"])[^'"]+(?=['"]$)"#) ?? val
                    if !Secrets.looksSecret(rhs) { continue }
                }
                let line = text[..<r.lowerBound].filter { $0 == "\n" }.count + 1
                out.append(Finding("\(category == .mobile ? "ios" : "src").secret", "\(p.name) found", p.severity, category,
                                   resource: "\(file):\(line)", evidence: Secrets.mask(val), fix: Secrets.fix(for: p.name),
                                   refs: ["https://owasp.org/www-project-mobile-top-10/2023-risks/m1-improper-credential-usage"]))
            }
        }
        return out
    }
}

// MARK: - Dependencies via OSV.dev

struct DependencyScanner {
    let r: Reporter
    let folders: [String]

    init(reporter: Reporter, folders: [String]) {
        r = reporter
        self.folders = folders
    }

    struct Pkg: Hashable { let eco: String; let name: String; let version: String }

    /// File-system walk (synchronous: directory enumerators can't be iterated from async code).
    func collectPackages() -> [Pkg: String] {
        var pkgs: [Pkg: String] = [:]
        let fm = FileManager.default
        for root in folders {
            guard let en = fm.enumerator(at: URL(fileURLWithPath: root), includingPropertiesForKeys: [.isDirectoryKey]) else { continue }
            while let u = en.nextObject() as? URL {
                let name = u.lastPathComponent
                if (try? u.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true {
                    if SourceScanner.skipDirs.contains(name) && name != "SourcePackages" { en.skipDescendants() }
                    continue
                }
                let rel = (root as NSString).lastPathComponent + "/" + String(u.path.dropFirst(root.count + 1))
                for p in parse(u, name) where pkgs[p] == nil { pkgs[p] = rel }
            }
        }
        return pkgs
    }

    func run(from p0: Double, to p1: Double) async {
        let pkgs = collectPackages()
        r.note("Dependencies: \(pkgs.count) packages")
        guard !pkgs.isEmpty else {
            r.add(Finding("deps.none", "No lockfiles found", .info, .dependencies, resource: folders.joined(separator: ", "),
                          fix: "Supported: Package.resolved, package-lock.json, yarn.lock, requirements*.txt, Pipfile.lock, packages.lock.json, Gemfile.lock, composer.lock, Podfile.lock."))
            return
        }
        let pods = pkgs.keys.filter { $0.eco == "CocoaPods" }
        if !pods.isEmpty {
            r.add(Finding("deps.cocoapods", "\(pods.count) CocoaPods dependencies (not covered by OSV)", .info, .dependencies,
                          evidence: pods.prefix(40).map { "\($0.name) \($0.version)" }.joined(separator: ", "),
                          fix: "CocoaPods trunk is read-only now; move to Swift Package Manager so dependencies keep getting patched and can be scanned."))
        }
        let q = pkgs.keys.filter { $0.eco != "CocoaPods" }.sorted { $0.name < $1.name }
        var vulnTotal = 0
        for start in stride(from: 0, to: q.count, by: 500) {
            let chunk = Array(q[start..<min(q.count, start + 500)])
            r.stage("Dependencies · OSV lookup \(start + chunk.count)/\(q.count)", p0 + (p1 - p0) * Double(start) / Double(max(1, q.count)))
            let body: J = ["queries": chunk.map { ["package": ["ecosystem": $0.eco, "name": $0.name], "version": $0.version] }]
            guard let results = await post("https://api.osv.dev/v1/querybatch", body)?.a("results") else {
                r.add(Finding("deps.osv", "Couldn't reach OSV.dev, so the dependency CVE lookup was skipped", .info, .dependencies))
                return
            }
            for (pkg, res) in zip(chunk, results) {
                let ids = res.a("vulns").map { $0.s("id") }
                guard !ids.isEmpty else { continue }
                vulnTotal += ids.count
                var details: [J] = []
                for id in ids.prefix(6) { if let d = await get("https://api.osv.dev/v1/vulns/\(id)") { details.append(d) } }
                var sev = maxSeverity(details)
                let fixed = Array(Set(details.flatMap(fixedVersions))).sorted { versionLess($0, $1) }
                var title = "\(pkg.name)@\(pkg.version) has \(ids.count) known vulnerabilit\(ids.count == 1 ? "y" : "ies")"
                if ids.contains(where: { $0.hasPrefix("MAL-") }) { title = "MALICIOUS package: \(pkg.name)@\(pkg.version)"; sev = .critical }
                r.add(Finding("deps.vuln", title, sev, .dependencies, resource: "\(pkg.eco) · \(pkgs[pkg] ?? "")",
                              evidence: details.map { "\($0.s("id")): \($0.s("summary").prefix(90))" }.joined(separator: "\n"),
                              fix: fixed.isEmpty ? "Upgrade to the latest patched release." : "Upgrade to \(fixed.suffix(1).joined()) or later.",
                              refs: ids.prefix(4).map { "https://osv.dev/vulnerability/\($0)" }))
            }
        }
        if vulnTotal == 0 {
            r.add(Finding("deps.clean", "No known vulnerabilities in \(q.count) dependencies", .pass, .dependencies))
        }
    }

    func post(_ url: String, _ body: J) async -> J? {
        var req = URLRequest(url: URL(string: url)!, timeoutInterval: 30)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        guard let (d, _) = try? await URLSession.shared.data(for: req) else { return nil }
        return (try? JSONSerialization.jsonObject(with: d)) as? J
    }

    func get(_ url: String) async -> J? {
        guard let (d, _) = try? await URLSession.shared.data(from: URL(string: url)!) else { return nil }
        return (try? JSONSerialization.jsonObject(with: d)) as? J
    }

    func maxSeverity(_ details: [J]) -> Severity {
        var best: Severity?
        func bump(_ s: Severity) { if best == nil || s < best! { best = s } }
        for d in details {
            switch d.d("database_specific").s("severity").uppercased() {
            case "CRITICAL": bump(.critical)
            case "HIGH": bump(.high)
            case "MODERATE", "MEDIUM": bump(.medium)
            case "LOW": bump(.low)
            default: break
            }
            for s in d.a("severity") {
                if let v = Double(s.s("score")) { bump(v >= 9 ? .critical : v >= 7 ? .high : v >= 4 ? .medium : .low) }
            }
        }
        return best ?? .medium
    }

    func fixedVersions(_ d: J) -> [String] {
        d.a("affected").flatMap { $0.a("ranges") }.flatMap { $0.a("events") }.compactMap { $0.str("fixed") }
            .filter { !$0.matches(#"^[0-9a-f]{40}$"#) }
    }

    func parse(_ u: URL, _ name: String) -> [Pkg] {
        guard let data = try? Data(contentsOf: u) else { return [] }
        let text = String(decoding: data, as: UTF8.self)
        switch name {
        case "Package.resolved":
            let j = (try? JSONSerialization.jsonObject(with: data)) as? J ?? [:]
            let pins = j.a("pins").isEmpty ? j.d("object").a("pins") : j.a("pins")
            return pins.compactMap { p -> Pkg? in
                let loc = p.str("location") ?? p.s("repositoryURL")
                guard let v = p.d("state").str("version"), !loc.isEmpty else { return nil }
                var n = loc.replacingOccurrences(of: #"^https?://"#, with: "", options: .regularExpression)
                if n.hasSuffix(".git") { n.removeLast(4) }
                return Pkg(eco: "SwiftURL", name: n, version: v)
            }
        case "package-lock.json":
            let j = (try? JSONSerialization.jsonObject(with: data)) as? J ?? [:]
            var out = j.d("packages").compactMap { (path, meta) -> Pkg? in
                let m = meta as? J ?? [:]
                guard !path.isEmpty, let v = m.str("version"), !m.b("link") else { return nil }
                return Pkg(eco: "npm", name: m.str("name") ?? String(path.components(separatedBy: "node_modules/").last ?? path), version: v)
            }
            if out.isEmpty {
                func walk(_ deps: J) { for (n, m) in deps { let mm = m as? J ?? [:]; if let v = mm.str("version") { out.append(Pkg(eco: "npm", name: n, version: v)) }; walk(mm.d("dependencies")) } }
                walk(j.d("dependencies"))
            }
            return out
        case "yarn.lock":
            var out: [Pkg] = [], cur: String?
            for line in text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init) {
                if !line.hasPrefix(" "), line.hasSuffix(":"), !line.hasPrefix("#") {
                    let spec = line.dropLast().split(separator: ",")[0].trimmingCharacters(in: CharacterSet(charactersIn: "\" "))
                    if let at = spec.dropFirst().lastIndex(of: "@") { cur = String(spec[spec.startIndex..<at]) }
                } else if line.trimmed.hasPrefix("version"), let c = cur {
                    out.append(Pkg(eco: "npm", name: c, version: line.split(separator: " ").last.map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "\"")) } ?? ""))
                    cur = nil
                }
            }
            return out
        case "Pipfile.lock":
            let j = (try? JSONSerialization.jsonObject(with: data)) as? J ?? [:]
            return (j.d("default").map { $0 } + j.d("develop").map { $0 }).compactMap { (n, m) -> Pkg? in
                guard let v = (m as? J)?.str("version") else { return nil }
                return Pkg(eco: "PyPI", name: n, version: v.replacingOccurrences(of: "==", with: ""))
            }
        case "packages.lock.json":
            let j = (try? JSONSerialization.jsonObject(with: data)) as? J ?? [:]
            return j.d("dependencies").values.compactMap { $0 as? J }.flatMap { fw in
                fw.compactMap { (n, m) -> Pkg? in (m as? J)?.str("resolved").map { Pkg(eco: "NuGet", name: n, version: $0) } }
            }
        case "Gemfile.lock":
            return text.allMatches(#"(?m)^    ([A-Za-z0-9_\-.]+) \(([\d.]+)\)$"#).compactMap { (m, _) -> Pkg? in
                let parts = m.trimmed.components(separatedBy: " (")
                return parts.count == 2 ? Pkg(eco: "RubyGems", name: parts[0], version: String(parts[1].dropLast())) : nil
            }
        case "composer.lock":
            let j = (try? JSONSerialization.jsonObject(with: data)) as? J ?? [:]
            return (j.a("packages") + j.a("packages-dev")).compactMap { p -> Pkg? in
                let v = p.s("version").trimmingCharacters(in: CharacterSet(charactersIn: "v"))
                return v.isEmpty ? nil : Pkg(eco: "Packagist", name: p.s("name"), version: v)
            }
        case "Podfile.lock":
            return text.allMatches(#"(?m)^  - ([A-Za-z0-9_\-+/.]+) \(([\d.]+)\)"#).compactMap { (m, _) -> Pkg? in
                let s = m.dropFirst(4)
                guard let open = s.firstIndex(of: "(") else { return nil }
                return Pkg(eco: "CocoaPods", name: String(s[..<open]).trimmed, version: String(s[s.index(after: open)...].dropLast()))
            }
        default:
            if name.hasPrefix("requirements") && name.hasSuffix(".txt") {
                return text.split(separator: "\n").compactMap { line -> Pkg? in
                    let l = String(line).trimmed
                    guard let eq = l.range(of: "=="), !l.hasPrefix("#") else { return nil }
                    let n = l[..<eq.lowerBound].replacingOccurrences(of: #"\[.*\]"#, with: "", options: .regularExpression).trimmed
                    let v = l[eq.upperBound...].split(separator: ";")[0].split(separator: " ")[0]
                    return Pkg(eco: "PyPI", name: n, version: String(v))
                }
            }
            return []
        }
    }
}
