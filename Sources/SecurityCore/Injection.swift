import Foundation

// Injection testing, detection-only (safe for production):
//   - every probe is a GET with a unique, random marker; nothing is POSTed, created, changed or deleted
//   - a flaw is proven only from the response: an unencoded tag, a computed number, a database error,
//     a stable true/false difference, a file signature, or a redirect/header we chose
//   - blind cases (SSRF, blind SQL/command injection) go to Nuclei's DAST templates with out-of-band
//     callbacks, with intrusive and denial-of-service templates excluded (and time-based ones in production)
// Coverage: reflected XSS, SQL injection (error + boolean), NoSQL operator injection, template injection,
// path traversal, open redirect, CRLF / header injection, in-band SSRF to cloud metadata, Host-header poisoning.

extension Attacks {
    struct InjectTarget: Hashable {
        var base: URL               // scheme://host/path, no query
        var params: [String]
        var source: String
        var guessed = false          // parameter names guessed rather than seen in your code
    }

    final class Box: @unchecked Sendable {
        let lock = NSLock()
        var requests = 0
        var tested = Set<String>()
        var hits = 0
        func take(_ n: Int = 1, cap: Int) -> Bool { lock.lock(); defer { lock.unlock() }; if requests + n > cap { return false }; requests += n; return true }
        func mark(_ s: String) { lock.lock(); tested.insert(s); lock.unlock() }
        func hit() { lock.lock(); hits += 1; lock.unlock() }
    }

    static let commonParams = ["q", "s", "search", "query", "id", "page", "sort", "filter", "lang", "category", "type",
                               "redirect", "next", "url", "returnTo", "file", "path", "callback"]

    // MARK: targets

    func injectionTargets() -> [InjectTarget] {
        let params = ctx.locked { ctx.params }
        let generic = Array(params["*"] ?? [])
        var out: [InjectTarget] = []
        let webHosts = ctx.locked { ctx.hosts.values.filter { $0.status == 200 }.map { $0.name } }.sorted()
        let bases = apiBases()
        let parents = ctx.locked { Array(ctx.paths.keys) }.filter { !$0.contains("{") && !$0.contains("$") && $0.split(separator: "/").count >= 2 }.sorted().prefix(12)
        for (key, names) in params where key != "*" {
            // "/search?q=" is often appended to a parent ("/rest/products") - try those joins too
            if key.hasPrefix("/"), key.split(separator: "/").count == 1, let b = (bases + webHosts.map { ctx.origin($0) }).first {
                for parent in parents { if let u = URL(string: b + parent + key) { out.append(InjectTarget(base: u, params: Array(names).sorted(), source: "route pieces joined as your code does")) } }
            }
            if key.hasPrefix("http"), let u = URL(string: key) {
                out.append(InjectTarget(base: u, params: Array(names).sorted(), source: ctx.locked { ctx.paths[u.path] } ?? "your site's code"))
            } else if key.hasPrefix("/") {
                for b in (bases + webHosts.map { ctx.origin($0) }).prefix(4) {
                    if let u = URL(string: b + key) { out.append(InjectTarget(base: u, params: Array(names).sorted(), source: ctx.locked { ctx.paths[key] } ?? "your code")) }
                }
            }
        }
        // Routes that answered without login: try the parameter names your code uses, then common ones.
        for u in openRoutes.prefix(10) {
            out.append(InjectTarget(base: u, params: Array(Set(generic + Attacks.commonParams)).sorted().prefix(8).map { $0 }, source: "a route that answers without login", guessed: true))
        }
        // Site search (WordPress uses ?s=, most sites ?q=)
        for h in webHosts.prefix(4) {
            if let u = URL(string: ctx.origin(h) + "/") { out.append(InjectTarget(base: u, params: ["s", "q", "search", "redirect", "next", "url"], source: "the home page of \(h)", guessed: true)) }
        }
        var seen = Set<String>()
        return out.filter { seen.insert($0.base.absoluteString).inserted }
    }

    // MARK: request helpers

    static func encode(_ s: String) -> String {
        var allowed = CharacterSet.urlQueryAllowed
        allowed.remove(charactersIn: "&=+#?;/:'\"<>{}$%[]\\ ")
        return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }

    /// The target URL with `param` set to `value` (encoded unless `raw`), other known params set to a benign value.
    func injURL(_ t: InjectTarget, _ param: String, _ value: String, raw: Bool = false, nameOverride: String? = nil) -> URL? {
        var parts = ["\(Attacks.encode(nameOverride ?? param))=\(raw ? value : Attacks.encode(value))"]
        for p in t.params where p != param { parts.append("\(Attacks.encode(p))=1") }
        return URL(string: t.base.absoluteString + "?" + parts.prefix(6).joined(separator: "&"))
    }

    /// True only when a Location header really sends the browser to `host` (not just mentions it in a parameter).
    static func redirectsTo(_ loc: String, _ host: String) -> Bool {
        let l = loc.trimmingCharacters(in: .whitespaces).lowercased()
        if l.hasPrefix("//\(host)") || l.hasPrefix("https:\\\\\(host)") || l.hasPrefix("http:\\\\\(host)") || l.hasPrefix("/\\\(host)") { return true }
        guard let u = URL(string: l.hasPrefix("//") ? "https:" + l : l), let h = u.host else { return false }
        return h == host || h.hasSuffix("." + host)
    }

    static func isHTML(_ r: HTTPResult) -> Bool { (r.headers["content-type"] ?? "").lowercased().contains("text/html") }
    static func similar(_ a: HTTPResult, _ b: HTTPResult) -> Bool {
        guard a.status == b.status else { return false }
        let la = Double(a.body.count), lb = Double(b.body.count)
        return a.body == b.body || abs(la - lb) / max(1, max(la, lb)) < 0.02
    }

    static let sqlErrors: [(String, String)] = [
        (#"You have an error in your SQL syntax|mysql_fetch|MySqlException|SQLSTATE\[(42000|HY000)\]|Warning: mysqli?_"#, "MySQL"),
        (#"PG::SyntaxError|unterminated quoted string at or near|syntax error at or near|PSQLException|pg_query\(\)"#, "PostgreSQL"),
        (#"SQLITE_ERROR|SQLite3::SQLException|unrecognized token: |near \"[^\"]*\": syntax error"#, "SQLite"),
        (#"Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|System\.Data\.SqlClient\.SqlException|Incorrect syntax near"#, "SQL Server"),
        (#"ORA-0(0933|1756|0921)|quoted string not properly terminated"#, "Oracle"),
        (#"SequelizeDatabaseError|QueryFailedError|PrismaClientKnownRequestError|knex: |TypeORMError"#, "ORM (SQL)"),
        (#"Statement wasn't well formed|ValidationException: .*PartiQL"#, "DynamoDB PartiQL"),
    ]
    static let nosqlErrors = #"MongoError|MongoServerError|CastError: Cast to|BSONTypeError|\$where|unknown operator: \$"#

    // MARK: run

    func injection() async {
        guard cfg.injection else { r.attempt("inject", "-", .skipped, "Injection testing is off in project settings"); return }
        let targets = injectionTargets()
        guard !targets.isEmpty else {
            r.attempt("inject", "-", .skipped, "No routes with parameters were found to test")
            return
        }
        let box = Box()
        let cap = 1200
        // Highest-value parameters first: redirects, URLs and files, then IDs and search.
        func rank(_ p: String) -> Int {
            let n = p.lowercased()
            if n.range(of: #"^(redirect|next|url|return|to|dest|goto|target|callback|continue)"#, options: .regularExpression) != nil { return 0 }
            if n.range(of: #"url|uri|file|path|template|include|src|fetch|proxy|webhook"#, options: .regularExpression) != nil { return 1 }
            if n.range(of: #"^(q|s|search|query|id|filter|sort|name|email|user)"#, options: .regularExpression) != nil { return 2 }
            return 3
        }
        let ordered = targets.map { t -> InjectTarget in var t = t; t.params.sort { rank($0) < rank($1) }; return t }
            .sorted { ($0.guessed ? 1 : 0, rank($0.params.first ?? "z"), $0.source == "route pieces joined as your code does" ? 1 : 0)
                    < ($1.guessed ? 1 : 0, rank($1.params.first ?? "z"), $1.source == "route pieces joined as your code does" ? 1 : 0) }
        await forEachConcurrently(Array(ordered.prefix(60)), limit: 3) { [self] t in
            for p in t.params.prefix(8) where !r.cancelled {
                guard box.take(cap: cap) else { return }
                box.mark("\(t.base.host ?? "")\(t.base.path)?\(p)")
                await probeParam(t, p, box: box, cap: cap)
            }
        }
        await hostHeaderPoisoning(box: box, cap: cap)
        r.attempt("inject", "\(box.tested.count) parameters on \(Set(targets.compactMap { $0.base.host }).count) hosts",
                  box.hits > 0 ? .worked : .blocked,
                  box.hits > 0 ? "\(box.hits) injection flaw(s) confirmed with \(box.requests) requests"
                               : "No injection flaw in \(box.tested.count) parameters (\(box.requests) detection-only requests: XSS, SQL, NoSQL, template, traversal, redirect, header, SSRF)")
        r.note("Recon: injection - \(box.tested.count) parameters, \(box.requests) requests, \(box.hits) flaws")
        await nucleiDAST(targets)
    }

    func probeParam(_ t: InjectTarget, _ p: String, box: Box, cap: Int) async {
        let where_ = "\(t.base.path.isEmpty ? "/" : t.base.path)?\(p)="
        func get(_ u: URL?) async -> HTTPResult? {
            guard let u, box.take(cap: cap) else { return nil }
            return await http.fetch(u, timeout: 12)
        }
        let benign = "\(Int.random(in: 1000...9999))"
        guard let base1 = await get(injURL(t, p, benign)), let st = base1.status, st < 500 else { return }
        // Guessed or joined routes that don't exist aren't worth probing; routes your code references are, even when
        // they answer 404 for a made-up value (file and lookup endpoints often do).
        if (st == 404 || st == 405) && (t.guessed || t.source == "route pieces joined as your code does") { return }
        let baseText = base1.text
        let steps = [PathStep("Found in", t.source), PathStep("Parameter", "\(t.base.host ?? "")\(where_)")]
        func found(_ id: String, _ title: String, _ sev: Severity, _ ev: String, _ fix: String, _ step: PathStep, refs: [String] = []) {
            box.hit()
            attack(id, title, sev, "\(t.base.absoluteString)?\(p)=", ev: ev, fix: fix, refs: refs, path: steps + [step])
        }
        let name = p.lowercased()

        // 1. Reflected XSS: a random tag that must come back HTML-encoded.
        let tag = "k" + String(UUID().uuidString.lowercased().filter { $0.isLetter }.prefix(6))
        if let x = await get(injURL(t, p, "\"'><\(tag) x=1>")), Attacks.isHTML(x) {
            if x.text.contains("<\(tag) x=1>") {
                found("attack.inject.xss", "Reflected XSS in \(where_)", .high,
                      "The page returned our tag <\(tag) x=1> unencoded in HTML",
                      "HTML-encode everything echoed into a page (use your template engine's escaping, never raw output), and add a Content-Security-Policy as a second layer.",
                      PathStep("Inject a tag", "it renders as HTML - an attacker's link can run script as the victim"), refs: ["https://owasp.org/www-community/attacks/xss/"])
            } else if x.text.contains("\"'>&lt;\(tag)") || x.text.contains("\"'><") && x.text.contains(tag) && !baseText.contains("\"'>") {
                found("attack.inject.xss_attr", "Quotes break out of an HTML attribute in \(where_)", .medium,
                      "Quotes came back unencoded next to our marker", "Encode quotes in attribute context (&quot; / &#39;).",
                      PathStep("Inject quotes", "they aren't encoded - attribute break-out is possible"))
            }
        }

        // 2. Template injection: unique arithmetic that only an engine would compute.
        let a = Int.random(in: 1100...1999), b = Int.random(in: 1100...1999)
        let c = Int.random(in: 2100...2999), d = Int.random(in: 2100...2999)
        let e = Int.random(in: 3100...3999), f = Int.random(in: 3100...3999)
        let ssti = "{{\(a)*\(b)}}|${\(c)*\(d)}|<%= \(e)*\(f) %>"
        if let s = await get(injURL(t, p, ssti)) {
            let hits = [(a * b, "Jinja2 / Twig / Nunjucks / Liquid ({{ }})"), (c * d, "Freemarker / Thymeleaf / JS template literal (${ })"), (e * f, "ERB / EJS (<%= %>)")]
                .filter { s.text.contains("\($0.0)") && !baseText.contains("\($0.0)") }
            if let h = hits.first {
                found("attack.inject.ssti", "Server-side template injection in \(where_)", .critical,
                      "Sent arithmetic in \(h.1) syntax; the server returned the computed result \(h.0)",
                      "Never build templates from user input. Pass input as data to a fixed template, or use a logic-less engine. Template injection usually leads to running code on the server.",
                      PathStep("Send template arithmetic", "the server evaluated it - code execution is usually one step away"),
                      refs: ["https://portswigger.net/web-security/server-side-template-injection"])
            }
        }

        // 3. SQL injection: database errors, then a stable boolean difference.
        var sqlFound = false
        for q in ["'", "\""] {
            guard !sqlFound, let s = await get(injURL(t, p, benign + q)) else { continue }
            if let db = Attacks.sqlErrors.first(where: { s.text.range(of: $0.0, options: .regularExpression) != nil && baseText.range(of: $0.0, options: .regularExpression) == nil }) {
                sqlFound = true
                found("attack.inject.sqli", "SQL injection in \(where_) (\(db.1) error)", .critical,
                      "Adding \(q) produced a \(db.1) syntax error that the normal request doesn't",
                      "Use parameterised queries / prepared statements everywhere (never string-build SQL), and return generic errors to clients.",
                      PathStep("Add a \(q)", "the database's syntax error comes back - the input reaches the query unescaped"),
                      refs: ["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"])
            }
        }
        // AND-only (never OR 1=1: if the input reached an UPDATE/DELETE, OR would touch every row).
        // Anchored on "1", which usually exists, so a false condition visibly removes the record.
        if !sqlFound, let one = await get(injURL(t, p, "1")), let one2 = await get(injURL(t, p, "1")), Attacks.similar(one, one2) {
            let base1 = one
            for (tv, fv, kind) in [("1' AND '1'='1", "1' AND '1'='2", "string"), ("1 AND 1=1", "1 AND 1=2", "number")] {
                guard let tr = await get(injURL(t, p, tv)), let fr = await get(injURL(t, p, fv)) else { break }
                if Attacks.similar(tr, base1) && !Attacks.similar(fr, base1),
                   let tr2 = await get(injURL(t, p, tv)), let fr2 = await get(injURL(t, p, fv)),
                   Attacks.similar(tr2, tr) && Attacks.similar(fr2, fr) && !Attacks.similar(tr2, fr2) {
                    found("attack.inject.sqli_bool", "Boolean-based SQL injection in \(where_)", .critical,
                          "A true condition (\(kind)) returns the normal page; a false one returns a different page (\(fr.status ?? 0), \(fr.body.count) vs \(base1.body.count) bytes) - repeated and stable",
                          "Use parameterised queries / prepared statements; an attacker can extract the whole database one bit at a time this way.",
                          PathStep("Ask true/false questions", "the page changes with the answer - the database can be read out"))
                    break
                }
            }
        }

        // 4. NoSQL operator injection (Express qs / MongoDB / Mongoose)
        if let n = await get(injURL(t, p, "zz\(benign)", nameOverride: "\(p)[$ne]")) {
            let (_, normal) = Attacks.shape(parseJSON(baseText) ?? [String: Any]())
            let (_, injected) = Attacks.shape(parseJSON(n.text) ?? [String: Any]())
            if n.text.range(of: Attacks.nosqlErrors, options: .regularExpression) != nil && baseText.range(of: Attacks.nosqlErrors, options: .regularExpression) == nil {
                found("attack.inject.nosql_err", "Query operators reach the database in \(where_)", .high,
                      "\(p)[$ne] produced a MongoDB/Mongoose error", "Cast query inputs to strings (or validate with a schema) before they reach the database; reject objects in query parameters.",
                      PathStep("Send \(p)[$ne]", "the operator reaches the database"))
            } else if n.status == 200 && injected > max(1, normal) && injected >= 2 {
                found("attack.inject.nosql", "NoSQL operator injection in \(where_)", .critical,
                      "\(p)[$ne]=… returned \(injected) records where the normal request returned \(normal)",
                      "Cast query inputs to strings or validate with a schema (zod/joi) so objects like {\"$ne\": …} never reach MongoDB. Disable qs's nested-object parsing if you don't need it.",
                      PathStep("Send \(p)[$ne]=x", "the filter is bypassed - records for everyone come back"),
                      refs: ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection"])
            }
        }

        // 5. Path traversal - only on parameters that look like files.
        if name.range(of: #"file|path|doc|template|page|include|dir|folder|download|load|view|img|image|attachment|name"#, options: .regularExpression) != nil {
            for (payload, raw) in [("../../../../../../../../etc/passwd", false), ("....//....//....//....//....//etc/passwd", false),
                                   ("..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", true), ("/etc/passwd", false), ("..\\..\\..\\..\\windows\\win.ini", false)] {
                guard let s = await get(injURL(t, p, payload, raw: raw)) else { break }
                if s.text.range(of: #"root:[x*]:0:0:|\[fonts\]|for 16-bit app support"#, options: .regularExpression) != nil {
                    found("attack.inject.traversal", "Path traversal reads server files via \(where_)", .critical,
                          "Requesting \(payload) returned the contents of a system file", "Map the parameter to an allow-list of files (or IDs); never join user input into file paths. Resolve the path and check it stays inside the intended folder.",
                          PathStep("Request ../../etc/passwd", "the server's own files come back - config, keys and source are next"))
                    break
                }
            }
        }

        // 6. Open redirect + CRLF header injection - on redirect-like parameters.
        if name.range(of: #"^(redirect|redirect_?ur[il]|next|url|return|return_?to|returnurl|continue|dest|destination|goto|to|r|u|target|callback|forward|link)$"#, options: .regularExpression) != nil {
            let marker = "ds\(Int.random(in: 10000...99999))"
            // Plain, protocol-relative, backslash, then allow-list bypasses that embed a URL your code already trusts.
            var tries = ["https://example.org/\(marker)", "//example.org/\(marker)", "https:\\\\example.org/\(marker)"]
            let trusted = ctx.locked { (ctx.examples[p] ?? []) + ctx.externals }
            for legit in trusted.prefix(4) { tries += ["https://example.org/\(marker)?\(legit)", "https://example.org/\(marker)#\(legit)"] }
            for v in tries {
                guard let s = await get(injURL(t, p, v)) else { break }
                if let st = s.status, (300...399).contains(st), let loc = s.headers["location"], Attacks.redirectsTo(loc, "example.org") {
                    found("attack.inject.redirect", "Open redirect via \(where_)", .medium,
                          "\(v) → HTTP \(st), Location: \(loc.prefix(80))",
                          "Only redirect to relative paths or an allow-list of your own hosts. On sign-in flows this leaks tokens and codes to attacker sites.",
                          PathStep("Point \(p) at another site", "your domain sends the visitor there - phishing links look like yours"))
                    break
                }
            }
            if let s = await get(injURL(t, p, "/\(marker)%0d%0aX-Ds-Probe:%20\(marker)", raw: true)), s.headers["x-ds-probe"] == marker {
                found("attack.inject.crlf", "Header injection (CRLF) via \(where_)", .high,
                      "Our encoded line break created a response header X-Ds-Probe", "Strip CR/LF from anything placed in headers (Location, Set-Cookie); use your framework's redirect helper.",
                      PathStep("Inject a line break", "new response headers can be added - cookies can be set, caches poisoned"))
            }
        }

        // 7. In-band SSRF to cloud metadata - on URL-like parameters.
        if name.range(of: #"url|uri|link|src|source|image|img|feed|fetch|proxy|target|webhook|endpoint|host|domain|site|load|avatar|preview"#, options: .regularExpression) != nil {
            for v in ["http://169.254.169.254/latest/meta-data/", "http://[::ffff:a9fe:a9fe]/latest/meta-data/", "http://169.254.170.2/v2/metadata"] {
                guard let s = await get(injURL(t, p, v)) else { break }
                if s.text.range(of: #"ami-id|instance-id|iam/|"Cluster"\s*:|TaskARN"#, options: .regularExpression) != nil {
                    found("attack.inject.ssrf", "SSRF: \(where_) fetches internal cloud metadata", .critical,
                          "Asked the server to fetch \(v); its response contained cloud metadata",
                          "Fetch only allow-listed hosts, resolve and block private/link-local IPs (169.254.0.0/16, 10/8, 172.16/12, 192.168/16, ::1, fd00::/8), and require IMDSv2 on EC2. SSRF to metadata usually yields the server's AWS keys.",
                          PathStep("Point \(p) at 169.254.169.254", "the server fetches its own metadata - its AWS credentials are next"),
                          refs: ["https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"])
                    break
                }
            }
        }
    }

    // MARK: Host-header poisoning (password-reset links, cache poisoning)

    func hostHeaderPoisoning(box: Box, cap: Int) async {
        let hosts = ctx.locked { ctx.hosts.values.filter { $0.status == 200 }.map { $0.name } }.sorted().prefix(6)
        for h in hosts {
            guard box.take(cap: cap), let u = URL(string: "\(ctx.origin(h))/?cb=\(Int.random(in: 100000...999999))") else { return }
            let evil = "ds\(Int.random(in: 10000...99999)).example.org"
            let res = await http.fetch(u, headers: ["X-Forwarded-Host": evil, "X-Host": evil, "X-Forwarded-Server": evil], timeout: 10)
            box.mark("\(h) Host header")
            if res.text.contains(evil) {
                box.hit()
                let cached = (res.headers["x-cache"] ?? res.headers["cf-cache-status"] ?? res.headers["age"]).map { " Response looks cacheable (\($0))." } ?? ""
                attack("attack.inject.host", "\(h) builds links from a spoofable Host header", cached.isEmpty ? .medium : .high, "https://\(h)/",
                       ev: "Sending X-Forwarded-Host: \(evil) put that host into the page.\(cached)",
                       fix: "Build absolute URLs from a configured canonical host, never from request headers. If a CDN sits in front, make sure it overwrites X-Forwarded-Host. Otherwise password-reset links and cached pages can point at an attacker's site.",
                       refs: ["https://portswigger.net/web-security/host-header"],
                       path: [PathStep("Request the page with a fake forwarded host", "the fake host appears in links"),
                              PathStep(cached.isEmpty ? "Trigger a password-reset email" : "Get the poisoned page cached", "victims are sent to the attacker's host")])
            }
        }
    }

    // MARK: Nuclei DAST (blind cases, out-of-band callbacks)

    func nucleiDAST(_ targets: [InjectTarget]) async {
        guard let exe = Shell.which("nuclei") else {
            r.attempt("inject.blind", "-", .skipped, "Install Nuclei (brew install nuclei) to also test blind SSRF and blind injection with out-of-band callbacks")
            return
        }
        let help = await Shell.run(exe, ["-h"], timeout: 20)
        guard (help.out + help.stderr).contains("-dast") else {
            r.attempt("inject.blind", "-", .skipped, "Your Nuclei is too old for DAST mode - run: brew upgrade nuclei")
            return
        }
        let urls = targets.prefix(30).compactMap { t -> String? in
            guard !t.params.isEmpty else { return nil }
            return t.base.absoluteString + "?" + t.params.prefix(6).map { "\(Attacks.encode($0))=1" }.joined(separator: "&")
        }
        guard !urls.isEmpty else { return }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ds-dast-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let list = dir.appendingPathComponent("urls.txt"), out = dir.appendingPathComponent("out.jsonl")
        try? urls.joined(separator: "\n").write(to: list, atomically: true, encoding: .utf8)
        var exclude = "dos,intrusive"
        if cfg.environment == .production { exclude += ",time-based" }
        let ua = r.stealth?.ua() ?? HTTPClient.ua
        r.stage("Attacker's view · blind injection with Nuclei DAST", r.progress)
        _ = await Shell.run(exe, ["-update-templates", "-silent"], timeout: 300)
        _ = await Shell.run(exe, ["-l", list.path, "-dast", "-jsonl", "-o", out.path, "-silent", "-rl", "10", "-c", "5",
                                  "-etags", exclude, "-H", "User-Agent: \(ua)"], timeout: 1500)
        var n = 0
        for line in ((try? String(contentsOf: out, encoding: .utf8)) ?? "").split(separator: "\n") {
            guard let it = parseJSON(String(line)) as? J else { continue }
            let info = it.d("info")
            let sevName = info.s("severity").lowercased()
            let sev: Severity = sevName == "critical" ? .critical : sevName == "high" ? .high : sevName == "medium" ? .medium : .low
            n += 1
            attack("attack.inject.nuclei.\(it.s("template-id"))", info.str("name") ?? "Injection found by Nuclei", sev, it.s("matched-at"),
                   ev: [it.s("fuzzing_parameter").isEmpty ? "" : "parameter \(it.s("fuzzing_parameter"))",
                        it.d("interaction").isEmpty ? "" : "out-of-band callback received (\(it.d("interaction").s("protocol")))",
                        String(info.s("description").prefix(240))].filter { !$0.isEmpty }.joined(separator: " · "),
                   fix: String((info.str("remediation") ?? "Validate and encode this input for the context it's used in; see the references.").prefix(400)),
                   refs: info.strings("reference").prefix(3).map { $0 },
                   path: [PathStep("Fuzz the parameter", it.s("matched-at")), PathStep("Response", it.d("interaction").isEmpty ? "matched the template" : "the server called back to an attacker-controlled host")])
        }
        r.attempt("inject.blind", "\(urls.count) URLs", n > 0 ? .worked : .blocked,
                  n > 0 ? "Nuclei DAST confirmed \(n) issue(s)" : "Nuclei DAST found nothing on \(urls.count) URLs (out-of-band callbacks on; \(exclude) templates excluded)")
    }
}
