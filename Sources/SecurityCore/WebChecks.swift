import Foundation
import Security

// External checks against websites and APIs: TLS, headers, cookies, CORS, exposed files,
// auth enforcement, error leakage, outdated front-end libraries, DNS/email posture.
// Safe by default: GET/HEAD/OPTIONS/TRACE only, a handful of requests per target.
// OWASP API Security Top 10 (2023), OWASP Top 10, OWASP Secure Headers.

struct HTTPResult {
    var status: Int?
    var headers: [String: String]     // lowercased keys
    var body: Data
    var error: String?
    var url: URL
    var text: String { String(decoding: body.prefix(300_000), as: UTF8.self) }
    var cookies: [HTTPCookie] {
        HTTPCookie.cookies(withResponseHeaderFields: headers.reduce(into: [:]) { $0[$1.key == "set-cookie" ? "Set-Cookie" : $1.key] = $1.value }, for: url)
    }
}

final class HTTPClient: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private var session: URLSession!
    private let lock = NSLock()
    private var trusts: [String: SecTrust] = [:]
    static let ua = "DanielSecurity/1.0 (+self-audit)"
    let stealth: Stealth?
    let sink: (@Sendable (AttackAction) -> Void)?

    init(stealth: Stealth? = nil, sink: (@Sendable (AttackAction) -> Void)? = nil) {
        self.stealth = stealth
        self.sink = sink
        super.init()
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 12
        cfg.httpCookieStorage = nil
        cfg.urlCache = nil
        // In a normal scan we identify honestly. In a stealth run we blend in and rotate per request.
        cfg.httpAdditionalHeaders = ["User-Agent": stealth?.ua() ?? HTTPClient.ua]
        session = URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
    }

    func trust(for host: String) -> SecTrust? { lock.lock(); defer { lock.unlock() }; return trusts[host] }

    // Don't follow redirects - we want to see them.
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let t = challenge.protectionSpace.serverTrust {
            lock.lock(); trusts[challenge.protectionSpace.host] = t; lock.unlock()
        }
        completionHandler(.performDefaultHandling, nil)
    }

    func fetch(_ url: URL, method: String = "GET", headers: [String: String] = [:], body: Data? = nil, timeout: TimeInterval = 12) async -> HTTPResult {
        if let s = stealth { await s.pace() }
        var req = URLRequest(url: url, timeoutInterval: timeout)
        req.httpMethod = method
        req.httpBody = body
        var ua = HTTPClient.ua
        if let given = headers["User-Agent"] { ua = given }
        else if let s = stealth { ua = s.ua(); req.setValue(ua, forHTTPHeaderField: "User-Agent") }
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        do {
            let (data, resp) = try await session.data(for: req)
            let h = (resp as? HTTPURLResponse)?.allHeaderFields.reduce(into: [String: String]()) {
                $0["\($1.key)".lowercased()] = "\($1.value)"
            } ?? [:]
            let st = (resp as? HTTPURLResponse)?.statusCode
            record(url, method, ua, st.map(String.init) ?? "err")
            return HTTPResult(status: st, headers: h, body: data, error: nil, url: url)
        } catch {
            record(url, method, ua, "err")
            return HTTPResult(status: nil, headers: [:], body: Data(), error: (error as NSError).localizedDescription
                              + " [\((error as NSError).code)]", url: url)
        }
    }

    private func record(_ url: URL, _ method: String, _ ua: String, _ status: String) {
        guard let sink else { return }
        let host = url.host ?? ""
        sink(AttackAction(kind: "http", method: method, host: host, path: url.path.isEmpty ? "/" : url.path,
                          ua: ua, status: status, mine: !AttackAction.external(host)))
    }
}

final class WebScanner: @unchecked Sendable {
    let r: Reporter
    let project: Project.Endpoints
    let bearer: String
    let http: HTTPClient
    private var jwtDone = false

    init(reporter: Reporter, config: Project.Endpoints, bearer: String) {
        r = reporter
        project = config
        self.bearer = bearer.trimmed
        http = HTTPClient(stealth: reporter.stealth, sink: reporter.actionSink)
    }

    func add(_ id: String, _ title: String, _ sev: Severity, _ res: String = "", ev: String = "", fix: String = "",
             refs: [String] = [Refs.apiTop10], cat: FindingCategory = .endpoints) {
        r.add(Finding(id, title, sev, cat, resource: res, evidence: ev, fix: fix, refs: refs))
    }

    var targets: [URL] {
        project.baseURLs.map { $0.trimmed }.filter { !$0.isEmpty }.compactMap { s in
            var t = s.contains("://") ? s : "https://" + s
            while t.hasSuffix("/") { t.removeLast() }
            return URL(string: t)
        }
    }

    func join(_ base: URL, _ path: String) -> URL {
        let p = path.trimmed
        if p.hasPrefix("http") { return URL(string: p) ?? base }
        return URL(string: base.absoluteString + (p.hasPrefix("/") ? p : "/" + p)) ?? base
    }

    func run(from p0: Double, to p1: Double) async {
        let ts = targets
        guard !ts.isEmpty else {
            add("web.setup", "No URLs configured, so endpoint checks were skipped", .info,
                fix: "Add your site / API base URLs to the project (e.g. https://api.example.com).")
            return
        }
        let steps: [(String, (URL) async -> Void)] = [
            ("tls", tls), ("redirect", httpRedirect), ("headers", headersAndPage), ("cors", cors),
            ("exposed files", sensitiveFiles), ("methods", methods), ("auth", authEnforcement),
            ("errors", errorLeakage), ("jwt", jwtChecks), ("rate limit", rateLimit),
        ]
        let total = Double(steps.count * ts.count + (project.dnsChecks ? ts.count : 0))
        var n = 0.0
        for u in ts {
            for (name, step) in steps {
                if r.cancelled { return }
                r.stage("Endpoints · \(u.host ?? "") · \(name)", p0 + (p1 - p0) * n / total)
                await step(u)
                n += 1
            }
        }
        if project.dnsChecks {
            var seen = Set<String>()
            for u in ts {
                guard let host = u.host, seen.insert(host).inserted, !host.matches(#"^[\d.]+$"#), host != "localhost" else { continue }
                r.stage("DNS · \(host)", p0 + (p1 - p0) * n / total)
                await DNSChecks(reporter: r).run(host: host)
                n += 1
            }
        }
    }

    // MARK: TLS

    func tls(_ u: URL) async {
        guard u.scheme == "https", let host = u.host else {
            add("web.tls.none", "Target is plain HTTP", .high, u.absoluteString,
                fix: "Serve everything over HTTPS. iOS App Transport Security and browsers will block or warn.")
            return
        }
        let res = await http.fetch(u, method: "HEAD")
        if let err = res.error {
            if err.contains("[-120") || err.contains("[-1201]") || err.contains("[-1202]") || err.contains("[-1203]") || err.contains("[-1204]") {
                add("web.tls.invalid", "TLS certificate isn't valid for \(host)", .high, host, ev: err,
                    fix: "Install a valid certificate for this exact hostname (Let's Encrypt in Plesk/cPanel, ACM on AWS). Visitors get a warning they learn to click through, which makes interception and look-alike phishing much easier - and apps refuse to connect.")
            } else {
                add("web.reach", "Target isn't reachable", .info, u.absoluteString, ev: err)
            }
            return
        }
        if let trust = http.trust(for: host), let notAfter = certificateExpiry(trust) {
            let days = Int(notAfter.timeIntervalSinceNow / 86400)
            if days < 14 {
                add("web.tls.expiry", "TLS certificate expires in \(days) days", .high, host, ev: "\(notAfter)",
                    fix: "Renew now, or check that auto-renewal (ACM DNS validation, Let's Encrypt, Cloudflare) still works.")
            } else {
                add("web.tls.valid", "Valid TLS certificate (\(days) days left)", .pass, host)
            }
        }
        for (label, flag) in [("TLS 1.0", "-tls1"), ("TLS 1.1", "-tls1_1")] {
            if await acceptsTLS(host: host, port: u.port ?? 443, flag: flag) {
                add("web.tls.legacy", "Server accepts \(label)", .medium, host,
                    fix: "Disable TLS older than 1.2 (CloudFront: TLSv1.2_2021 policy; ALB: TLS13-1-2 policy; nginx: ssl_protocols TLSv1.2 TLSv1.3).")
            }
        }
    }

    func certificateExpiry(_ trust: SecTrust) -> Date? {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first,
              let vals = SecCertificateCopyValues(leaf, [kSecOIDX509V1ValidityNotAfter] as CFArray, nil) as? [String: Any],
              let entry = vals[kSecOIDX509V1ValidityNotAfter as String] as? [String: Any],
              let num = entry[kSecPropertyKeyValue as String] as? NSNumber else { return nil }
        return Date(timeIntervalSinceReferenceDate: num.doubleValue)
    }

    /// Uses LibreSSL's s_client (ships with macOS): Network.framework silently upgrades the protocol, which caused false positives.
    func acceptsTLS(host: String, port: Int, flag: String) async -> Bool {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/openssl") else { return false }
        let r = await Shell.run("/usr/bin/openssl", ["s_client", "-connect", "\(host):\(port)", "-servername", host, flag], timeout: 12)
        let out = r.out + r.stderr
        return out.contains("Cipher is ") && !out.contains("Cipher is (NONE)") && !out.contains("handshake failure")
    }

    func httpRedirect(_ u: URL) async {
        guard u.scheme == "https", var c = URLComponents(url: u, resolvingAgainstBaseURL: false) else { return }
        c.scheme = "http"; c.port = nil
        guard let hu = c.url else { return }
        let res = await http.fetch(hu, timeout: 8)
        guard let st = res.status else { return }  // port 80 closed is fine
        if [301, 302, 307, 308].contains(st), res.headers["location"]?.hasPrefix("https://") == true { return }
        if st < 400 {
            let login = res.text.range(of: #"type\s*=\s*["']?password"#, options: [.regularExpression, .caseInsensitive]) != nil
            add(login ? "web.http.login" : "web.http.no_redirect",
                login ? "Login page is served over plain HTTP" : "Plain HTTP is served without redirecting to HTTPS",
                login ? .high : .medium, u.host ?? "", ev: "http://\(u.host ?? "")/ → HTTP \(st)" + (login ? " with a password field" : ""),
                fix: login ? "Passwords typed on this page travel unencrypted (readable on any shared Wi-Fi). Redirect HTTP to HTTPS and add HSTS."
                           : "Redirect all HTTP to HTTPS (or close port 80).")
        }
    }

    // MARK: Headers & page content

    func headersAndPage(_ u: URL) async {
        let res = await http.fetch(join(u, "/"))
        guard let st = res.status else { return }
        let host = u.host ?? ""
        let h = res.headers
        let isHTML = (h["content-type"] ?? "").contains("text/html")
        if u.scheme == "https" {
            if h["strict-transport-security"] == nil {
                add("web.header.hsts", "Missing Strict-Transport-Security header", .medium, host,
                    fix: "Add `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.", refs: [Refs.headers])
            } else if let age = h["strict-transport-security"]?.firstMatch(#"(?<=max-age=)\d+"#).flatMap(Int.init), age < 15_552_000 {
                add("web.header.hsts_short", "HSTS max-age is only \(age)s", .low, host, ev: h["strict-transport-security"] ?? "",
                    fix: "Use a max-age of at least 6 months (15552000).", refs: [Refs.headers])
            }
        }
        if h["x-content-type-options"]?.lowercased() != "nosniff" {
            add("web.header.nosniff", "Missing X-Content-Type-Options: nosniff", .low, host, fix: "Add `X-Content-Type-Options: nosniff`.", refs: [Refs.headers])
        }
        let csp = h["content-security-policy"] ?? ""
        if isHTML {
            if csp.isEmpty {
                add("web.header.csp", "HTML page has no Content-Security-Policy", .medium, host,
                    fix: "Add a CSP. Start with `default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'` and widen per need. It's the main defence against XSS.",
                    refs: [Refs.headers, "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"])
            } else if csp.contains("'unsafe-inline'") && !csp.contains("nonce-") && !csp.contains("'strict-dynamic'") {
                add("web.header.csp_weak", "CSP allows 'unsafe-inline' scripts", .low, host, ev: String(csp.prefix(300)),
                    fix: "Use nonces or hashes instead of 'unsafe-inline'.")
            }
            if !csp.contains("frame-ancestors") && h["x-frame-options"] == nil {
                add("web.header.clickjacking", "Page can be framed by other sites (clickjacking)", .low, host,
                    fix: "Add `Content-Security-Policy: frame-ancestors 'self'` (or X-Frame-Options: DENY).", refs: [Refs.headers])
            }
            if h["referrer-policy"] == nil {
                add("web.header.referrer", "Missing Referrer-Policy", .info, host, fix: "Add `Referrer-Policy: strict-origin-when-cross-origin`.")
            }
            pageContent(u, res.text)
        }
        for lh in ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"] {
            if let v = h[lh], v.matches(#"\d"#) {
                add("web.banner", "Version disclosed in '\(lh)' header", .low, host, ev: "\(lh): \(v)",
                    fix: "Remove version banners (Express: app.disable('x-powered-by'); nginx: server_tokens off; PHP: expose_php=Off).")
            }
        }
        for c in res.cookies {
            var miss: [String] = []
            if !c.isSecure && u.scheme == "https" { miss.append("Secure") }
            if !c.isHTTPOnly { miss.append("HttpOnly") }
            if c.sameSitePolicy == nil { miss.append("SameSite") }
            if !miss.isEmpty {
                add("web.cookie", "Cookie '\(c.name)' is missing \(miss.joined(separator: ", "))", c.name.lowercased().matches("sess|auth|token|jwt|sid") ? .medium : .low,
                    host, fix: "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.")
            }
        }
        _ = st
    }

    func pageContent(_ u: URL, _ html: String) {
        let host = u.host ?? ""
        if u.scheme == "https" {
            let mixed = html.allMatches(#"(?i)<(script|iframe|link|img|source|form)[^>]+(src|href|action)\s*=\s*["']http://[^"']+"#).map { $0.0 }
            if !mixed.isEmpty {
                add("web.mixed_content", "Page loads \(mixed.count) resource(s) over plain HTTP (mixed content)", mixed.contains { $0.lowercased().hasPrefix("<script") } ? .medium : .low,
                    host, ev: mixed.prefix(5).map { String($0.prefix(140)) }.joined(separator: "\n"), fix: "Load every resource over https://.")
            }
        }
        // Outdated front-end libraries with known XSS issues
        let libs: [(String, String, String, String)] = [
            ("jQuery", #"jquery[.-]?(\d+\.\d+\.\d+)(\.min)?\.js"#, "3.5.0", "CVE-2020-11022/11023 (XSS in htmlPrefilter)"),
            ("jQuery UI", #"jquery-ui[.-]?(\d+\.\d+\.\d+)"#, "1.13.2", "CVE-2022-31160 and related XSS"),
            ("Bootstrap", #"bootstrap[@/.-]?(\d+\.\d+\.\d+)(/dist)?[^"']*\.js"#, "3.4.1", "CVE-2019-8331 (XSS in tooltip/popover)"),
            ("AngularJS", #"angular[.-]?(1\.\d+\.\d+)(\.min)?\.js"#, "9.9.9", "AngularJS 1.x is end-of-life (no security fixes since 2022)"),
            ("Moment.js", #"moment[.-]?(\d+\.\d+\.\d+)"#, "2.29.4", "CVE-2022-31129 (ReDoS)"),
        ]
        for (name, re, minSafe, why) in libs {
            for (m, _) in html.allMatches(re, .caseInsensitive) {
                guard let ver = m.firstMatch(#"\d+\.\d+\.\d+"#), versionLess(ver, minSafe) else { continue }
                add("web.outdated_lib", "Outdated \(name) \(ver) loaded by the page", .medium, host, ev: why,
                    fix: "Upgrade \(name) (or remove it if unused). Old front-end libraries are a common XSS entry point.", refs: [Refs.webTop10])
                break
            }
        }
        if let gen = html.firstMatch(#"(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)"#) {
            add("web.generator", "Site generator disclosed", .info, host, ev: gen,
                fix: "Remove the generator meta tag, and keep the CMS and its plugins patched (WordPress plugins are the #1 compromise vector).")
        }
        if html.contains("sourceMappingURL=") {
            add("web.sourcemap", "Page references JavaScript source maps", .info, host,
                fix: "Source maps expose your original front-end source. Fine if intended; otherwise don't deploy .map files.")
        }
    }

    // MARK: CORS

    func cors(_ u: URL) async {
        let evil = "https://evil-danielsecurity-probe.example"
        for p in (project.authPaths + project.publicPaths + ["/"]).prefix(3) {
            let url = join(u, p)
            let res = await http.fetch(url, headers: ["Origin": evil])
            let acao = res.headers["access-control-allow-origin"] ?? ""
            let creds = res.headers["access-control-allow-credentials"]?.lowercased() == "true"
            if acao == evil && creds {
                add("web.cors.reflect_creds", "CORS reflects any Origin WITH credentials", .high, url.absoluteString, ev: "ACAO: \(acao); ACAC: true",
                    fix: "Any website can make logged-in requests and read the responses. Allow-list exact origins.",
                    refs: ["https://portswigger.net/web-security/cors"])
                return
            }
            if acao == evil {
                add("web.cors.reflect", "CORS reflects any Origin", .medium, url.absoluteString, ev: "ACAO: \(acao)",
                    fix: "Allow-list exact origins (native apps don't need CORS at all).")
                return
            }
            if (await http.fetch(url, headers: ["Origin": "null"])).headers["access-control-allow-origin"] == "null" {
                add("web.cors.null", "CORS allows the 'null' origin", .medium, url.absoluteString,
                    fix: "Never allow the null origin (sandboxed iframes can send it).")
                return
            }
        }
    }

    // MARK: Exposed files

    /// (path, what it means, severity, content markers). Entries whose content is HTML by nature are listed in `htmlPages`.
    static let htmlPages: Set<String> = ["/phpinfo.php", "/info.php", "/server-status", "/phpmyadmin/", "/swagger-ui.html", "/debug",
                                         "/ftp/", "/ftp", "/api-docs", "/api-docs/", "/swagger/", "/encryptionkeys/", "/support/logs", "/backup/", "/backups/",
                                         "/logs/", "/uploads/", "/files/", "/admin/", "/.git/"]
    static let dirListing = ["Index of /", "listing directory", "Directory listing for", "<title>Index of"]
    static let sensitivePaths: [(String, String, Severity, [String])] = [
        ("/.env", "Environment file with secrets", .critical, ["="]),
        ("/.env.production", "Environment file with secrets", .critical, ["="]),
        ("/.git/config", "Git repository exposed (full source download)", .critical, ["[core]"]),
        ("/.git/HEAD", "Git repository exposed", .critical, ["ref:"]),
        ("/.svn/entries", "SVN metadata exposed", .high, ["dir\n", "svn:"]),
        ("/.aws/credentials", "AWS credentials file", .critical, ["aws_access_key_id"]),
        ("/.vscode/sftp.json", "VS Code SFTP config (often holds server passwords)", .critical, ["\"host\""]),
        ("/wp-config.php.bak", "WordPress config backup (database password)", .critical, ["DB_PASSWORD"]),
        ("/wp-config.php~", "WordPress config backup (database password)", .critical, ["DB_PASSWORD"]),
        ("/config.php.bak", "PHP config backup", .high, ["<?php"]),
        ("/.DS_Store", "macOS metadata (leaks file names)", .low, ["Bud1"]),
        ("/backup.zip", "Backup archive", .high, ["PK"]),
        ("/backup.sql", "Database dump", .critical, ["INSERT INTO", "CREATE TABLE"]),
        ("/db.sql", "Database dump", .critical, ["INSERT INTO", "CREATE TABLE"]),
        ("/dump.sql", "Database dump", .critical, ["INSERT INTO", "CREATE TABLE"]),
        ("/phpinfo.php", "phpinfo()", .high, ["PHP Version"]),
        ("/info.php", "phpinfo()", .high, ["PHP Version"]),
        ("/server-status", "Apache server-status", .medium, ["Apache"]),
        ("/phpmyadmin/", "phpMyAdmin reachable", .medium, ["phpMyAdmin"]),
        ("/actuator/env", "Spring actuator env (secrets)", .critical, ["propertySources"]),
        ("/actuator", "Spring actuator exposed", .medium, ["_links"]),
        ("/swagger.json", "OpenAPI spec exposed", .low, ["swagger", "openapi"]),
        ("/openapi.json", "OpenAPI spec exposed", .low, ["openapi"]),
        ("/swagger-ui.html", "Swagger UI exposed", .low, ["swagger"]),
        ("/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D", "GraphQL introspection enabled", .low, ["__schema"]),
        ("/debug", "Debug endpoint", .medium, ["debug", "stack", "trace"]),
        ("/wp-json/wp/v2/users", "WordPress user list exposed (usernames for brute force)", .medium, ["\"slug\""]),
        ("/xmlrpc.php", "WordPress XML-RPC enabled (brute-force amplification)", .low, ["XML-RPC"]),
        ("/.env.local", "Environment file with secrets", .critical, ["="]),
        ("/.env.development", "Environment file with secrets", .critical, ["="]),
        ("/.git/", "Git repository directory listing", .critical, WebScanner.dirListing),
        ("/ftp/", "Directory listing of /ftp (documents, backups)", .high, WebScanner.dirListing),
        ("/backup/", "Directory listing of backups", .high, WebScanner.dirListing),
        ("/backups/", "Directory listing of backups", .high, WebScanner.dirListing),
        ("/logs/", "Directory listing of logs", .high, WebScanner.dirListing),
        ("/support/logs", "Server log files exposed", .high, WebScanner.dirListing + ["access.log", ".log"]),
        ("/encryptionkeys/", "Directory listing of encryption keys", .critical, WebScanner.dirListing),
        ("/uploads/", "Directory listing of uploads", .medium, WebScanner.dirListing),
        ("/files/", "Directory listing of files", .medium, WebScanner.dirListing),
        ("/metrics", "Prometheus metrics exposed (internal state, sometimes secrets)", .medium, ["# HELP", "# TYPE"]),
        ("/api-docs", "API documentation exposed (maps every endpoint for attackers)", .low, ["swagger", "openapi", "redoc"]),
        ("/api-docs/", "API documentation exposed (maps every endpoint for attackers)", .low, ["swagger", "openapi", "redoc"]),
        ("/v2/api-docs", "API documentation exposed", .low, ["swagger", "\"paths\""]),
        ("/v3/api-docs", "API documentation exposed", .low, ["openapi", "\"paths\""]),
        ("/package.json", "package.json exposed (exact dependency versions)", .low, ["\"dependencies\""]),
        ("/composer.json", "composer.json exposed (exact dependency versions)", .low, ["\"require\""]),
        ("/.well-known/apple-app-site-association", "Universal Links (AASA)", .info, ["applinks"]),
        ("/robots.txt", "robots.txt", .info, ["Disallow"]),
        ("/.well-known/security.txt", "security.txt", .pass, ["Contact"]),
    ]

    func sensitiveFiles(_ u: URL) async {
        let nf = await http.fetch(join(u, "/danielsecurity-nonexistent-\(Int(Date().timeIntervalSince1970))"))
        let home = await http.fetch(join(u, "/"))
        let baselines = [nf, home].filter { $0.status == 200 }.map { $0.body.count }
        let results = await withTaskGroup(of: (Int, HTTPResult).self) { g -> [(Int, HTTPResult)] in
            for (i, item) in WebScanner.sensitivePaths.enumerated() {
                g.addTask { [http] in (i, await http.fetch(self.join(u, item.0), timeout: 8)) }
            }
            var out: [(Int, HTTPResult)] = []
            for await x in g { out.append(x) }
            return out
        }
        for (i, res) in results.sorted(by: { $0.0 < $1.0 }) {
            let (path, desc, sev, markers) = WebScanner.sensitivePaths[i]
            let clean = path.components(separatedBy: "?")[0]
            guard res.status == 200 else {
                if path == "/.well-known/security.txt" {
                    add("web.securitytxt", "No security.txt", .info, u.host ?? "",
                        fix: "Publish /.well-known/security.txt so researchers can report issues to you.")
                }
                continue
            }
            let text = res.text
            // Catch-all routes (SPA / Next.js / WordPress) answer 200 with an HTML page for any path.
            let looksHTML = (res.headers["content-type"] ?? "").contains("text/html")
                || text.prefix(300).lowercased().contains("<!doctype html") || text.prefix(300).lowercased().contains("<html")
            if looksHTML && !WebScanner.htmlPages.contains(clean) && !path.contains("graphql") { continue }
            if baselines.contains(where: { abs(res.body.count - $0) < 64 }) { continue }
            if !markers.isEmpty && !markers.contains(where: { text.range(of: $0, options: .caseInsensitive) != nil }) { continue }
            if path.contains("apple-app-site-association") { aasa(u, text); continue }
            if path == "/robots.txt" {
                let interesting = text.components(separatedBy: "\n").filter { $0.lowercased().hasPrefix("disallow") && $0.matches("(?i)admin|backup|private|internal|api|staging|dev") }
                if !interesting.isEmpty {
                    add("web.robots", "robots.txt points at sensitive-looking paths", .info, u.host ?? "", ev: interesting.prefix(8).joined(separator: "\n"),
                        fix: "robots.txt is public. Don't rely on it to hide anything; protect those paths with auth.")
                }
                continue
            }
            add("web.exposed." + clean.trimmingCharacters(in: CharacterSet(charactersIn: "/")).replacingOccurrences(of: "/", with: "."),
                "\(desc): \(clean)", sev, u.absoluteString + clean,
                ev: String(text.prefix(180)).replacingOccurrences(of: "\n", with: " "),
                fix: sev.isActionable ? "Remove it from the deployed site, or block the path at the web server / CloudFront / WAF." : "")
        }
    }

    func aasa(_ u: URL, _ text: String) {
        guard let j = parseJSON(text) as? J else {
            add("web.aasa.invalid", "apple-app-site-association isn't valid JSON", .low, u.host ?? "")
            return
        }
        let details = j.d("applinks").a("details")
        let wild = details.flatMap { d in d.a("components").filter { ["*", "/*"].contains($0.s("/")) }.map { _ in "/*" } + d.strings("paths").filter { ["*", "/*"].contains($0) } }
        add("web.aasa", "Universal Links (AASA) published", .info, u.host ?? "",
            ev: "\(details.count) app entries" + (wild.isEmpty ? "" : "; wildcard paths"),
            fix: "Every universal-link path is a way into the app: validate all parameters deep links handle (MASVS-PLATFORM).",
            refs: ["https://mas.owasp.org/MASVS/09-MASVS-PLATFORM/"])
    }

    func methods(_ u: URL) async {
        let res = await http.fetch(join(u, "/"), method: "TRACE")
        if res.status == 200 && res.text.contains("TRACE") {
            add("web.trace", "HTTP TRACE enabled", .low, u.host ?? "", fix: "Disable TRACE.")
        }
    }

    // MARK: Auth

    func authEnforcement(_ u: URL) async {
        guard !project.authPaths.isEmpty else {
            add("web.auth.unset", "No protected paths listed, so auth enforcement wasn't tested", .info, u.host ?? "",
                fix: "List paths that must require login (e.g. /me, /users/123, /admin). DanielSecurity checks they reject anonymous and forged-token requests.")
            return
        }
        let forged = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJzZW50aW5lbCIsImNvZ25pdG86Z3JvdXBzIjpbImFkbWluIl0sImV4cCI6NDEwMjQ0NDgwMH0."
        for p in project.authPaths {
            let url = join(u, p)
            let a = await http.fetch(url)
            guard let st = a.status else { continue }
            if st < 300 {
                add("web.auth.anon", "Protected endpoint answers WITHOUT authentication", .critical, url.absoluteString,
                    ev: "HTTP \(st); \(a.body.count) bytes: \(a.text.prefix(150))",
                    fix: "Require a valid token (API Gateway authorizer or middleware) and check ownership on every object access (OWASP API1/API2).",
                    refs: ["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"])
            } else if st == 401 || st == 403 {
                add("web.auth.anon_ok", "Rejects anonymous requests (\(st))", .pass, url.absoluteString)
            }
            let f = await http.fetch(url, headers: ["Authorization": "Bearer " + forged])
            if let s2 = f.status, s2 < 300 {
                add("web.auth.alg_none", "Endpoint ACCEPTS an unsigned JWT (alg=none)", .critical, url.absoluteString, ev: "HTTP \(s2)",
                    fix: "JWT verification is broken. Verify the signature against the issuer's JWKS, pin the algorithm, and check iss/aud/exp/token_use (e.g. aws-jwt-verify, jose).",
                    refs: ["https://github.com/awslabs/aws-jwt-verify"])
            }
            let g = await http.fetch(url, headers: ["Authorization": "Bearer not.a.jwt"])
            if let s3 = g.status, s3 >= 500 {
                add("web.auth.500", "Malformed token causes a server error", .low, url.absoluteString, ev: "HTTP \(s3)",
                    fix: "Handle token parse errors with a 401. 5xx on bad input often hides deeper bugs.")
            }
            if !bearer.isEmpty {
                let ok = await http.fetch(url, headers: ["Authorization": "Bearer " + bearer])
                if let s4 = ok.status, s4 < 300 { excessiveData(url, ok.body) }
            }
        }
    }

    func excessiveData(_ url: URL, _ body: Data) {
        guard let data = try? JSONSerialization.jsonObject(with: body) else { return }
        let sensitive: Set<String> = ["password", "passwordhash", "password_hash", "hash", "salt", "secret", "refresh_token", "refreshtoken",
                                      "ssn", "card", "cvv", "stripe_customer_id", "is_admin", "isadmin", "role", "phone", "email", "dob",
                                      "birthdate", "lat", "lng", "latitude", "longitude", "ip", "device_token", "push_token"]
        var found = Set<String>()
        func walk(_ o: Any, _ depth: Int) {
            guard depth < 7 else { return }
            if let d = o as? J {
                for (k, v) in d {
                    if sensitive.contains(k.lowercased().replacingOccurrences(of: "-", with: "_")) { found.insert(k) }
                    walk(v, depth + 1)
                }
            } else if let a = o as? [Any] { for v in a.prefix(50) { walk(v, depth + 1) } }
        }
        walk(data, 0)
        guard !found.isEmpty else { return }
        let critical: Set<String> = ["password", "passwordhash", "password_hash", "hash", "salt", "secret", "refresh_token"]
        let sev: Severity = found.contains { critical.contains($0.lowercased()) } ? .high : .low
        add("web.excessive_data", "Response exposes sensitive-looking fields", sev, url.absoluteString, ev: found.sorted().joined(separator: ", "),
            fix: "Return only the fields the client needs. Endpoints that return OTHER users (feeds, profiles, search) should never include email, phone, precise location or device tokens (OWASP API3).",
            refs: ["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"])
    }

    func jwtChecks(_ u: URL) async {
        guard !jwtDone, bearer.split(separator: ".").count == 3 else { return }
        jwtDone = true
        func decode(_ s: Substring) -> J? {
            var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            while b.count % 4 != 0 { b += "=" }
            return Data(base64Encoded: b).flatMap { try? JSONSerialization.jsonObject(with: $0) as? J }
        }
        let parts = bearer.split(separator: ".")
        guard let hdr = decode(parts[0]), let pl = decode(parts[1]) else { return }
        let life = Double((pl.i("exp") ?? 0) - (pl.i("iat") ?? pl.i("auth_time") ?? 0)) / 3600
        if life > 24 {
            add("web.jwt.lifetime", "Access token lifetime is \(Int(life)) hours", .medium, "JWT",
                fix: "Keep access/ID tokens to 5-60 minutes and use refresh tokens.")
        }
        if hdr.s("alg").uppercased().hasPrefix("HS") {
            add("web.jwt.hs", "Token is signed with a shared secret (HMAC)", .medium, "JWT", ev: jsonString(hdr),
                fix: "Prefer asymmetric tokens (RS256/ES256), like Cognito's.")
        }
        let pii = pl.keys.filter { ["email", "phone_number", "address", "birthdate"].contains($0) }
        if !pii.isEmpty {
            add("web.jwt.pii", "Token carries personal data", .info, "JWT", ev: pii.joined(separator: ", "),
                fix: "ID tokens contain PII by design - make sure clients send the ACCESS token to your API, not the ID token.")
        }
    }

    // MARK: Errors & rate limiting

    static let stackMarkers = ["Traceback (most recent call last)", "at Object.<anonymous>", "Exception in thread", "System.NullReferenceException",
                               "\"stack\":", "SequelizeDatabaseError", "MongoError", "SQLSTATE", "ORA-0", "TypeError:", "ReferenceError:",
                               "/var/task/", "/opt/nodejs/", "node_modules/", "Fatal error</b>:", "Warning</b>:", "on line <b>", "Stack trace:",
                               "Microsoft OLE DB", "ASP.NET is configured to show verbose error messages"]

    func errorLeakage(_ u: URL) async {
        for p in ["/%27%22%3E%3C", "/api/" + String(repeating: "A", count: 300), "/?id[$ne]=1", "/index.php?id=%27", "/danielsecurity-not-found"] {
            let res = await http.fetch(join(u, p))
            let text = res.text
            if let hit = WebScanner.stackMarkers.first(where: { text.contains($0) }) {
                add("web.error_leak", "Error response leaks a stack trace or internals", .medium, join(u, p).absoluteString,
                    ev: "marker '\(hit)': \(text.prefix(200))",
                    fix: "Return generic error pages in production and log details server-side only (PHP: display_errors=Off; OWASP API8).")
                return
            }
        }
    }

    func rateLimit(_ u: URL) async {
        guard project.rateLimitProbe else { return }
        let target = join(u, (project.publicPaths + project.authPaths).first ?? "/")
        let codes = await withTaskGroup(of: Int?.self) { g -> [Int?] in
            for _ in 0..<60 { g.addTask { [http] in await http.fetch(target, timeout: 8).status } }
            var out: [Int?] = []
            for await c in g { out.append(c) }
            return out
        }
        if !codes.contains(429) {
            add("web.ratelimit", "No rate limiting seen (60 rapid requests, no 429)", .medium, target.absoluteString,
                ev: "status codes: \(Set(codes.compactMap { $0 }).sorted())",
                fix: "Add throttling (API Gateway usage plans / stage limits, a WAF rate-based rule, nginx limit_req), especially on login, sign-up, OTP, search and upload (OWASP API4/API6).",
                refs: ["https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"])
        } else {
            add("web.ratelimit", "Rate limiting active (429 seen)", .pass, target.absoluteString)
        }
    }
}

func versionLess(_ a: String, _ b: String) -> Bool {
    let x = a.split(separator: ".").map { Int($0) ?? 0 }, y = b.split(separator: ".").map { Int($0) ?? 0 }
    for i in 0..<max(x.count, y.count) {
        let p = i < x.count ? x[i] : 0, q = i < y.count ? y[i] : 0
        if p != q { return p < q }
    }
    return false
}

// MARK: - DNS / email posture (dig)

struct DNSChecks {
    let r: Reporter
    init(reporter: Reporter) { r = reporter }

    func add(_ id: String, _ title: String, _ sev: Severity, _ res: String, ev: String = "", fix: String = "", refs: [String] = []) {
        r.add(Finding(id, title, sev, .dns, resource: res, evidence: ev, fix: fix, refs: refs))
    }

    func dig(_ args: [String]) async -> String {
        guard let d = Shell.which("dig") else { return "" }
        return await Shell.run(d, ["+time=3", "+tries=2"] + args, timeout: 20).out
    }

    func txt(_ name: String) async -> [String] {
        (await dig(["+short", "TXT", name])).split(separator: "\n").map {
            $0.replacingOccurrences(of: "\" \"", with: "").trimmingCharacters(in: CharacterSet(charactersIn: "\" "))
        }
    }

    /// example.com for www.example.com / api.example.co.uk -> example.co.uk
    static func apex(_ host: String) -> String {
        let parts = host.lowercased().split(separator: ".").map(String.init)
        guard parts.count > 2 else { return host.lowercased() }
        let sld = parts[parts.count - 2], tld = parts[parts.count - 1]
        let n = (tld.count == 2 && ["co", "com", "net", "org", "gov", "ac", "edu"].contains(sld)) ? 3 : 2
        return parts.suffix(n).joined(separator: ".")
    }

    static let takeoverServices = [
        "s3-website", "s3.amazonaws.com", "elasticbeanstalk.com", "cloudapp.net", "azurewebsites.net", "trafficmanager.net",
        "blob.core.windows.net", "herokuapp.com", "herokudns.com", "github.io", "netlify.app", "netlify.com", "ghost.io",
        "myshopify.com", "surge.sh", "bitbucket.io", "pantheonsite.io", "wordpress.com", "fly.dev", "vercel.app", "readme.io",
        "zendesk.com", "helpscoutdocs.com", "webflow.io", "framer.app",
    ]

    /// Dangling CNAMEs to third-party services (subdomain takeover), for many hosts.
    func takeoverOnly(_ hosts: [String]) async {
        for h in hosts { await danglingCNAME(h) }
    }

    func danglingCNAME(_ host: String) async {
        let cname = (await dig(["+short", "CNAME", host])).trimmed.split(separator: "\n").first.map { String($0).trimmingCharacters(in: CharacterSet(charactersIn: ".")) } ?? ""
        if !cname.isEmpty, DNSChecks.takeoverServices.contains(where: { cname.lowercased().hasSuffix($0) || cname.lowercased().contains($0) }) {
            let status = (await dig(["+noall", "+comments", "A", cname])).firstMatch(#"(?<=status: )[A-Z]+"#) ?? ""
            if status == "NXDOMAIN" {
                add("dns.takeover", "Dangling CNAME to a third-party service (subdomain takeover)", .critical, host, ev: "\(host) -> \(cname) (NXDOMAIN)",
                    fix: "Delete the DNS record, or re-create the resource on that service. Someone else could claim it and serve content on your domain.",
                    refs: ["https://github.com/EdOverflow/can-i-take-over-xyz"])
            }
        }
    }

    func run(host: String) async {
        let apex = DNSChecks.apex(host)
        await danglingCNAME(host)
        // Email spoofing protection (applies even if the domain sends no mail)
        let spf = await txt(apex).filter { $0.lowercased().hasPrefix("v=spf1") }
        if spf.isEmpty {
            add("dns.spf.missing", "No SPF record", .low, apex,
                fix: "Publish SPF. If the domain sends no mail: `v=spf1 -all`. Otherwise list your senders (e.g. `v=spf1 include:amazonses.com ~all`).",
                refs: ["https://www.cloudflare.com/learning/dns/dns-records/dns-spf-record/"])
        } else if spf.count > 1 {
            add("dns.spf.multiple", "Multiple SPF records (SPF fails permanently)", .medium, apex, ev: spf.joined(separator: "\n"), fix: "Merge them into one TXT record.")
        } else if spf[0].contains("+all") {
            add("dns.spf.plusall", "SPF ends in +all (anyone may send as this domain)", .high, apex, ev: spf[0], fix: "Use ~all or -all.")
        } else if spf[0].contains("?all") {
            add("dns.spf.neutral", "SPF ends in ?all (no protection)", .low, apex, ev: spf[0], fix: "Use ~all or -all.")
        }
        let dmarc = await txt("_dmarc." + apex).first { $0.lowercased().hasPrefix("v=dmarc1") }
        if let d = dmarc {
            let pol = d.lowercased().firstMatch(#"(?<=p=)[a-z]+"#) ?? ""
            if pol == "none" {
                add("dns.dmarc.none", "DMARC policy is p=none (monitoring only)", .low, apex, ev: d,
                    fix: "Once reports look clean, move to p=quarantine, then p=reject.")
            } else {
                add("dns.dmarc", "DMARC enforced (p=\(pol))", .pass, apex)
            }
        } else {
            add("dns.dmarc.missing", "No DMARC record (domain can be spoofed in email)", .medium, apex,
                fix: "Publish `_dmarc.\(apex)` TXT `v=DMARC1; p=quarantine; rua=mailto:dmarc@\(apex)` (p=reject if the domain sends no mail).",
                refs: ["https://www.cloudflare.com/learning/dns/dns-records/dns-dmarc-record/"])
        }
        let caa = (await dig(["+short", "CAA", apex])).trimmed
        if caa.isEmpty {
            add("dns.caa", "No CAA record", .info, apex,
                fix: "Optional: add CAA records naming the certificate authorities you use (e.g. amazon.com, letsencrypt.org).")
        }
    }
}
