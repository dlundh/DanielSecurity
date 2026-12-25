import Foundation

// Outside-in discovery: build the map an attacker would build, starting only from your domains
// and your public app build. Nothing here uses your cloud credentials.

/// Something an outsider found. Raw values stay in memory for the scan; reports store them masked.
struct Found: Hashable, Sendable {
    var kind: Kind
    var value: String
    var source: String
    var extra: [String: String] = [:]

    enum Kind: String, Sendable {
        case userPool = "Cognito user pool", appClient = "Cognito app client", identityPool = "Cognito identity pool"
        case apiEndpoint = "API endpoint", graphql = "GraphQL endpoint", appsyncKey = "AppSync API key"
        case bucket = "S3 bucket", firebase = "Firebase project", supabase = "Supabase project"
        case secret = "Secret", googleKey = "Google API key", publicRepo = "Public code mention"
        case oauthDomain = "OAuth sign-in domain"
    }

    var isSecret: Bool { kind == .secret || kind == .appsyncKey }
    var display: String { isSecret ? Secrets.mask(value) : value }
}

struct CapturedRequest: Hashable, Sendable {
    var method: String
    var url: URL
    var contentType: String
    var body: String
    var source: String            // "browser" or "OpenAPI spec …"
}

final class ReconContext: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var hosts: [String: Surface.Host] = [:]
    private(set) var found: [Found] = []
    private(set) var paths: [String: String] = [:]     // API path -> where seen
    private(set) var params: [String: Set<String>] = [:]  // path or absolute URL (no query) -> query parameter names seen
    private(set) var versions: [String: SoftwareVersion] = [:]  // "product|host" -> detected version
    private(set) var components: [WPComponent] = []             // WordPress plugins and themes, per host
    func addComponents(_ c: [WPComponent]) { locked { components += c } }
    private(set) var judged: [Surface.Component] = []           // the same, matched against the advisory feeds
    func addJudged(_ c: [Surface.Component]) { locked { judged += c } }
    private(set) var origins: [String: String] = [:]   // host -> scheme://host[:port] when not plain https
    let domains: [String]

    init(domains: [String]) { self.domains = domains.map { $0.lowercased() } }

    func locked<T>(_ body: () -> T) -> T { lock.lock(); defer { lock.unlock() }; return body() }

    /// How to reach a host: https://host unless a configured URL said otherwise (http, custom port).
    func origin(_ host: String) -> String { locked { origins[host] } ?? "https://\(host)" }
    func setOrigin(_ url: URL) {
        guard let h = url.host?.lowercased(), let scheme = url.scheme, scheme != "https" || url.port != nil else { return }
        locked { origins[h] = "\(scheme)://\(h)" + (url.port.map { ":\($0)" } ?? "") }
    }
    static func origin(of u: URL) -> String { "\(u.scheme ?? "https")://\(u.host ?? "")" + (u.port.map { ":\($0)" } ?? "") }

    func owns(_ host: String) -> Bool {
        let h = host.lowercased()
        return domains.contains { h == $0 || h.hasSuffix("." + $0) }
    }

    @discardableResult
    func addHost(_ name: String, source: String) -> Bool {
        let n = name.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ". "))
        guard !n.isEmpty, !n.contains("*"), n.contains(".") || n == "localhost" else { return false }
        return locked {
            if hosts[n] != nil { return false }
            hosts[n] = Surface.Host(name: n, source: source)
            return true
        }
    }

    func updateHost(_ name: String, _ body: (inout Surface.Host) -> Void) {
        locked { if var h = hosts[name] { body(&h); hosts[name] = h } }
    }

    func add(_ f: Found) {
        locked {
            if let i = found.firstIndex(where: { $0.kind == f.kind && $0.value == f.value }) {
                for (k, v) in f.extra where found[i].extra[k] == nil { found[i].extra[k] = v }
            } else {
                found.append(f)
            }
        }
    }

    func addPath(_ p: String, source: String) { locked { if paths[p] == nil && paths.count < 150 { paths[p] = source } } }
    func addVersion(_ product: String, _ version: String, host: String, source: String) {
        let v = version.trimmingCharacters(in: CharacterSet(charactersIn: " .;,"))
        guard v.range(of: #"^\d+(\.\d+){0,3}"#, options: .regularExpression) != nil else { return }
        locked { versions["\(product)|\(host)"] = SoftwareVersion(product: product, version: v, host: host, source: source) }
    }
    private(set) var requests: [CapturedRequest] = []     // real requests seen in the browser or described by API specs
    private(set) var pageURLs: [String] = []               // URLs with query/hash parameters seen while crawling
    private(set) var spaRoutes: Set<String> = []           // client-side routes ("search", "track-result")
    func addRequest(_ q: CapturedRequest) {
        locked {
            let key = q.method + " " + q.url.path
            if requests.count < 250 && !requests.contains(where: { $0.method + " " + $0.url.path == key }) { requests.append(q) }
        }
    }
    private(set) var apiGETs: [URL] = []                   // full same-origin GET URLs the signed-in app requested
    func addAPIGET(_ u: URL) {
        locked {
            let key = u.path + "?" + (u.query ?? "")
            if apiGETs.count < 200 && !apiGETs.contains(where: { $0.path + "?" + ($0.query ?? "") == key }) { apiGETs.append(u) }
        }
    }
    func addPageURL(_ u: String) { locked { if pageURLs.count < 100 && !pageURLs.contains(u) { pageURLs.append(u) } } }
    func addRoute(_ r: String) { locked { if spaRoutes.count < 120 { spaRoutes.insert(r) } } }
    private(set) var externals: [String] = []
    private(set) var examples: [String: [String]] = [:]     // parameter name -> example URL values the app itself uses
    func addExample(_ name: String, _ v: String) { locked { if (examples[name]?.count ?? 0) < 5, !(examples[name] ?? []).contains(v) { examples[name, default: []].append(v) } } }
    private(set) var fragments: Set<String> = []        // single-segment route pieces ("/search") joined at runtime to parents
    func addFragment(_ f: String) { locked { if fragments.count < 80 { fragments.insert(f) } } }
    func addExternal(_ url: String) { locked { if externals.count < 60 && !externals.contains(url) { externals.append(url) } } }
    func addParams(_ key: String, _ names: [String]) {
        let clean = names.filter { $0.range(of: #"^[A-Za-z_][A-Za-z0-9_\-\[\].]{0,40}$"#, options: .regularExpression) != nil }
        guard !clean.isEmpty else { return }
        locked { if params.count < 300 { params[key, default: []].formUnion(clean) } }
    }

    func all(_ k: Found.Kind) -> [Found] { locked { found.filter { $0.kind == k } } }

    var surface: Surface {
        locked {
            var s = Surface()
            s.hosts = hosts.values.sorted { ($0.status == nil ? 1 : 0, $0.name) < ($1.status == nil ? 1 : 0, $1.name) }
            s.artifacts = found.map { Surface.Artifact(kind: $0.kind.rawValue, value: $0.display, source: $0.source) }
                + paths.sorted { $0.key < $1.key }.prefix(60).map { Surface.Artifact(kind: "API path", value: $0.key, source: $0.value) }
            s.components = judged
            var stack = Set<String>()
            for h in hosts.values {
                if !["", "-", "Other"].contains(h.provider) { stack.insert(h.provider) }
                for sv in h.services { stack.insert(sv) }
            }
            for f in found {
                switch f.kind {
                case .userPool, .identityPool, .appClient: stack.insert("Amazon Cognito")
                case .appsyncKey, .graphql: stack.insert(f.value.contains("appsync") ? "AWS AppSync" : "GraphQL")
                case .firebase: stack.insert("Firebase")
                case .supabase: stack.insert("Supabase")
                case .bucket: stack.insert("Amazon S3")
                case .apiEndpoint:
                    if f.value.contains("execute-api") { stack.insert("API Gateway") }
                    if f.value.contains("lambda-url") { stack.insert("Lambda Function URLs") }
                default: break
                }
            }
            s.stack = stack.sorted()
            return s
        }
    }
}

// MARK: - Extraction (shared by JavaScript, app build and code search)

enum Extract {
    static let region = "(?:us|eu|ap|ca|sa|me|af|il|mx)-[a-z]+-\\d"

    static func run(_ text: String, source: String, into ctx: ReconContext) {
        func each(_ re: String, _ opts: NSRegularExpression.Options = [], group: Int = 0, _ body: (String, Int) -> Void) {
            guard let rx = try? NSRegularExpression(pattern: re, options: opts) else { return }
            for m in rx.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
                let r = m.numberOfRanges > group ? m.range(at: group) : m.range
                if let rr = Range(r, in: text) { body(String(text[rr]), m.range.location) }
            }
        }
        func near(_ loc: Int, _ radius: Int = 600) -> String {
            let ns = text as NSString
            let start = max(0, loc - radius), len = min(ns.length - start, radius * 2)
            return ns.substring(with: NSRange(location: start, length: max(0, len)))
        }

        each("\\b\(region)_[A-Za-z0-9]{9}\\b") { v, loc in
            var f = Found(kind: .userPool, value: v, source: source)
            if let c = near(loc).firstMatch(#"(?i)(client_?id|userPoolWebClientId|appClientId|web_client_id|userPoolClientId)["']?\s*[:=]\s*["'][a-z0-9]{26}["']"#),
               let id = c.firstMatch("[a-z0-9]{26}(?=[\"']$)") {
                f.extra["clientId"] = id
                ctx.add(Found(kind: .appClient, value: id, source: source, extra: ["pool": v]))
            }
            ctx.add(f)
        }
        each(#"(?i)(client_?id|userPoolWebClientId|appClientId|web_client_id|userPoolClientId|AppClientId)["']?\s*[:=]\s*["']([a-z0-9]{26})["']"#, group: 2) { v, _ in
            ctx.add(Found(kind: .appClient, value: v, source: source))
        }
        each("\\b\(region):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b") { v, _ in
            ctx.add(Found(kind: .identityPool, value: v, source: source))
        }
        each(#"https://[a-z0-9]{10}\.execute-api\.[a-z0-9-]+\.amazonaws\.com(/[A-Za-z0-9_\-]+)?"#) { v, _ in
            ctx.add(Found(kind: .apiEndpoint, value: v, source: source))
        }
        each(#"wss://[a-z0-9]{10}\.execute-api\.[a-z0-9-]+\.amazonaws\.com(/[A-Za-z0-9_\-]+)?"#) { v, _ in
            ctx.add(Found(kind: .apiEndpoint, value: v, source: source, extra: ["websocket": "1"]))
        }
        each(#"https://[a-z0-9]{32}\.lambda-url\.[a-z0-9-]+\.on\.aws/?"#) { v, _ in
            ctx.add(Found(kind: .apiEndpoint, value: v.hasSuffix("/") ? String(v.dropLast()) : v, source: source))
        }
        each(#"https://[a-z0-9]{26}\.appsync-api\.[a-z0-9-]+\.amazonaws\.com/graphql"#) { v, loc in
            var f = Found(kind: .graphql, value: v, source: source)
            if let k = near(loc, 2000).firstMatch(#"da2-[a-z0-9]{26}"#) { f.extra["apiKey"] = k }
            ctx.add(f)
        }
        each(#"\bda2-[a-z0-9]{26}\b"#) { v, loc in
            var f = Found(kind: .appsyncKey, value: v, source: source)
            if let e = near(loc, 2000).firstMatch(#"https://[a-z0-9]{26}\.appsync-api\.[a-z0-9-]+\.amazonaws\.com/graphql"#) { f.extra["endpoint"] = e }
            ctx.add(f)
        }
        // S3 buckets
        func addBucket(_ b: String) {
            let n = b.lowercased()
            guard !n.hasPrefix("s3"), !n.contains(".."), n != "amazonaws", !n.hasSuffix(".amazonaws") else { return }
            ctx.add(Found(kind: .bucket, value: n, source: source))
        }
        each(#"([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com"#, group: 1) { v, _ in addBucket(v) }
        each(#"s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])"#, group: 1) { v, _ in addBucket(v) }
        each(#"s3://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])"#, group: 1) { v, _ in addBucket(v) }
        each(#"(?i)["']?(?:bucket|bucketName|aws_user_files_s3_bucket)["']?\s*[:=]\s*["']([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])["']"#, group: 1) { v, _ in addBucket(v) }
        // Firebase
        each(#"([a-z0-9][a-z0-9\-]{2,})\.firebaseio\.com"#, group: 1) { v, loc in
            var f = Found(kind: .firebase, value: v, source: source, extra: ["databaseURL": "https://\(v).firebaseio.com"])
            if let k = near(loc).firstMatch(#"AIza[0-9A-Za-z_\-]{35}"#) { f.extra["apiKey"] = k }
            ctx.add(f)
        }
        each(#"(?i)projectId["']?\s*[:=]\s*["']([a-z0-9][a-z0-9\-]{3,})["']"#, group: 1) { v, loc in
            let around = near(loc)
            guard around.contains("AIza") || around.contains("firebase") else { return }
            var f = Found(kind: .firebase, value: v, source: source)
            if let k = around.firstMatch(#"AIza[0-9A-Za-z_\-]{35}"#) { f.extra["apiKey"] = k }
            if let b = around.firstMatch(#"[a-z0-9\-]+\.(appspot\.com|firebasestorage\.app)"#) { f.extra["storageBucket"] = b }
            ctx.add(f)
        }
        // Supabase
        each(#"https://([a-z0-9]{20})\.supabase\.co"#) { v, loc in
            var f = Found(kind: .supabase, value: v, source: source)
            for (jwt, _) in near(loc, 3000).allMatches(#"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"#) {
                if let p = JWT.payload(jwt), p.s("role") == "anon" { f.extra["anonKey"] = jwt }
            }
            ctx.add(f)
        }
        // Hosts under your domains, and API-looking URLs on them
        each(#"https?://([a-z0-9][a-z0-9.\-]+\.[a-z]{2,})(/[A-Za-z0-9_\-./{}:]*)?"#, .caseInsensitive) { url, _ in
            guard let u = URL(string: url), let h = u.host, ctx.owns(h) else { return }
            ctx.addHost(h, source: "Referenced in \(source)")
            if h.hasPrefix("api.") || h.contains(".api.") || u.path.hasPrefix("/api") || u.path.matches(#"^/v\d"#) {
                ctx.add(Found(kind: .apiEndpoint, value: ReconContext.origin(of: u), source: source))
                if u.path.count > 1 { ctx.addPath(u.path, source: source) }
            }
        }
        // Query parameters: absolute URLs on your hosts, relative paths, and URLSearchParams / form fields
        each(#"https?://([a-z0-9][a-z0-9.\-]+\.[a-z]{2,})(/[A-Za-z0-9_\-./]*)\?([A-Za-z0-9_\-=&%.\[\]]{1,300})"#, .caseInsensitive) { url, _ in
            guard let u = URLComponents(string: url), let h = u.host, ctx.owns(h) else { return }
            ctx.addParams("\(u.scheme ?? "https")://\(h)\(u.port.map { ":\($0)" } ?? "")\(u.path.isEmpty ? "/" : u.path)", (u.queryItems ?? []).map { $0.name })
        }
        each(#"[}"'`]\.?(/[A-Za-z0-9_\-./]{1,100})\?([A-Za-z0-9_\-]+)=([^"'`&\s$]{0,200})"#) { m, _ in
            if let p = m.firstMatch(#"(?<=[}"'`]|["'`]\.)/[A-Za-z0-9_\-./]+"#), let n = m.firstMatch(#"(?<=\?)[A-Za-z0-9_\-]+"#) {
                ctx.addParams(p, [n])
                if p.split(separator: "/").count == 1 { ctx.addFragment(p) }
                // Example values the app itself uses (e.g. its trusted redirect targets)
                if let v = m.firstMatch(#"(?<=\#(n)=)[^"'`&\s$]{4,200}"#), v.hasPrefix("http") { ctx.addExample(n, v) }
            }
        }
        // Parameters glued on in code: +"?report_id="+n  or  `${base}?orderId=${id}`
        each(#"["'`]\?([A-Za-z_][A-Za-z0-9_\-]{1,40})=["'`$]"#, group: 1) { n, _ in ctx.addParams("*", [n]) }
        // Route fragments that code concatenates onto a parent ("/rest/admin" + "/application-configuration")
        var routeAt: [(Int, String)] = []
        each(#"[}"'`]\.?(/(?:api|v\d+|rest|admin|internal|b2b|users?|account|accounts|orders?|payments?)(?:/[A-Za-z0-9_\-]+)*)["'`]"#, group: 1) { p, loc in routeAt.append((loc, p)) }
        each(#"(?:\+\s*["'`]|\}["'`]?)(/[a-z][a-z0-9\-_]{2,40})(?=["'`?])"#, .caseInsensitive, group: 1) { f, loc in
            ctx.addFragment(f)
            if let parent = routeAt.last(where: { $0.0 < loc && loc - $0.0 < 4000 })?.1, !parent.hasSuffix(f) {
                ctx.addPath(parent + f, source: source)
            }
        }
        each(#"(?:searchParams\.(?:set|append|get)|URLSearchParams[^)]{0,40}\.(?:set|append))\(\s*["']([A-Za-z0-9_\-]{1,40})["']"#, group: 1) { n, _ in
            ctx.addParams("*", [n])
        }
        // Other sites' URLs your code trusts (used to test redirect allow-list bypasses)
        each(#"https://([a-z0-9][a-z0-9.\-]+\.[a-z]{2,})(/[A-Za-z0-9_\-./]*)?"#, .caseInsensitive) { url, _ in
            if let h = URL(string: url)?.host, !ctx.owns(h), !h.contains("w3.org"), !h.contains("schema.org") { ctx.addExternal(url) }
        }
        // Client-side routes (Angular/Vue/React router configs): pages a crawler should visit and test
        each(#"\bpath\s*:\s*["'`]/?([a-z][a-z0-9\-/]{1,40})(?:/:[a-z]\w*)?["'`]"#, group: 1) { r, _ in
            if !r.contains("//"), !r.hasSuffix(".js"), !r.hasSuffix("/") { ctx.addRoute(r) }
        }
        // OAuth / Cognito hosted-UI sign-in domains
        each(#"\b([a-z0-9][a-z0-9\-]{1,62}\.auth\.\#(region)\.amazoncognito\.com)\b"#, group: 1) { v, _ in
            ctx.add(Found(kind: .oauthDomain, value: v, source: source))
        }
        each(#"(?i)["']?domain["']?\s*[:=]\s*["']([a-z0-9][a-z0-9.\-]+\.[a-z]{2,})["']"#, group: 1) { v, loc in
            let around = near(loc, 500)
            if around.contains("redirectSignIn") || around.contains("oauth") || around.contains("OAuth") { ctx.add(Found(kind: .oauthDomain, value: v, source: source)) }
        }
        // GET forms on your pages (search boxes, filters): their fields are parameters an attacker will try
        if text.contains("<form") {
            let page = source.hasPrefix("HTML of ") ? ctx.origin(String(source.dropFirst("HTML of ".count))) + "/" : nil
            for (form, _) in text.allMatches(#"(?is)<form\b[^>]*>.*?</form>"#).prefix(20) {
                let method = (form.firstMatch(#"(?i)(?<=method=["'])\w+"#) ?? "get").lowercased()
                guard method == "get" else { continue }
                let names = form.allMatches(#"(?i)(?<=\bname=["'])[A-Za-z0-9_\-\[\]]+"#).map { $0.0 }
                let action = form.firstMatch(#"(?i)(?<=action=["'])[^"']*"#) ?? ""
                if action.hasPrefix("http"), let u = URL(string: action), let h = u.host, ctx.owns(h) {
                    ctx.addParams("\(ReconContext.origin(of: u))\(u.path.isEmpty ? "/" : u.path)", names)
                } else if action.hasPrefix("/") {
                    if let page, let u = URL(string: page), u.host != nil { ctx.addParams("\(ReconContext.origin(of: u))\(action.components(separatedBy: "?")[0])", names) }
                    else { ctx.addParams(action.components(separatedBy: "?")[0], names) }
                } else if let page {
                    ctx.addParams(page, names)
                }
            }
        }
        // Relative API paths
        each(#"[}"'`]\.?(/(?:api|v\d+|graphql|rest|auth|admin|users?|me|account|accounts|profile|internal|private|orders?|payments?|tips?|uploads?|file-upload|b2b|redirect|support|search|webhooks?|callback|oauth|login|logout|register|signup|reset|checkout|basket|cart)(?:/[A-Za-z0-9_\-.{}:$]*)*)(?:\?[A-Za-z0-9_\-=&]*)?["'`]"#, group: 1) { p, _ in
            guard !p.matches(#"\.(js|css|png|jpe?g|svg|gif|webp|woff2?|ico|map|html?)$"#), p.count < 120 else { return }
            ctx.addPath(p, source: source)
        }
        // Route constants with placeholders, e.g. "api/v2/vehicle/<carId>/location" or "/users/:id" (kept as /…/{carId}/…)
        each(#"["'`](/?(?:api|v\d+)/[A-Za-z0-9_\-./]*(?:<[A-Za-z_]\w{0,30}>|\{[A-Za-z_]\w{0,30}\})[A-Za-z0-9_\-./<>{}]*)["'`]"#, group: 1) { p, _ in
            var t = p.replacingOccurrences(of: #"<([A-Za-z_]\w*)>"#, with: "{$1}", options: .regularExpression)
            if !t.hasPrefix("/") { t = "/" + t }
            if t.count < 120 { ctx.addPath(t, source: source) }
        }
        // Secrets
        let range = NSRange(text.startIndex..., in: text)
        for pat in Secrets.patterns where pat.severity != .info {
            for m in pat.regex.matches(in: text, range: range) {
                guard let r = Range(m.range, in: text) else { continue }
                let v = String(text[r])
                if pat.name == "Generic secret assignment" { continue }   // too noisy outside-in
                if pat.name == "JWT" {
                    // Supabase anon keys are public by design; other JWTs (service roles, long-lived tokens) are not
                    if let p = JWT.payload(v), p.s("role") == "anon" { continue }
                }
                if pat.name == "Google API key" {
                    ctx.add(Found(kind: .googleKey, value: v, source: source))
                    continue
                }
                var f = Found(kind: .secret, value: v, source: source, extra: ["type": pat.name])
                if pat.name == "AWS access key ID", let sec = near(m.range.location, 400).firstMatch(#"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])"#) {
                    f.extra["secretKey"] = sec
                }
                ctx.add(f)
            }
        }
    }
}

enum JWT {
    static func payload(_ token: String) -> J? {
        let parts = token.split(separator: ".")
        guard parts.count >= 2 else { return nil }
        var b = parts[1].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b).flatMap { try? JSONSerialization.jsonObject(with: $0) as? J }
    }
}

// MARK: - Discovery

final class Discovery: @unchecked Sendable {
    let r: Reporter
    let ctx: ReconContext
    let cfg: Project.Recon
    let ipaPath: String
    let extraURLs: [String]
    let http: HTTPClient

    init(reporter: Reporter, ctx: ReconContext, config: Project.Recon, ipaPath: String, extraURLs: [String]) {
        r = reporter
        self.ctx = ctx
        cfg = config
        self.ipaPath = ipaPath
        self.extraURLs = extraURLs
        http = HTTPClient(stealth: reporter.stealth, sink: reporter.actionSink)
    }

    func note(_ s: String) { r.note("Recon: " + s) }

    func exposure(_ id: String, _ title: String, _ sev: Severity, _ res: String, ev: String = "", fix: String = "", refs: [String] = [], path: [PathStep]? = nil) {
        r.add(Finding(id, title, sev, .exposure, resource: res, evidence: ev, fix: fix, refs: refs, path: path))
    }

    func run(from p0: Double, to p1: Double) async {
        let span = p1 - p0
        for d in ctx.domains {
            ctx.addHost(d, source: "Your domain")
            ctx.addHost("www." + d, source: "Your domain")
        }
        for u in extraURLs {
            guard let url = URL(string: u.contains("://") ? u : "https://" + u), let h = url.host else { continue }
            ctx.addHost(h, source: "Configured URL")
            ctx.setOrigin(url)
        }

        if cfg.certificateLogs {
            r.stage("Attacker's view · certificate logs", p0)
            for d in ctx.domains where !r.cancelled { await certificateLogs(d) }
        }
        r.stage("Attacker's view · resolving hosts", p0 + span * 0.15)
        let ranges = await CloudRanges.load()
        await resolveAll(ranges)

        r.stage("Attacker's view · fingerprinting web hosts", p0 + span * 0.35)
        await probeAll()

        if cfg.javascript && !r.cancelled {
            r.stage("Attacker's view · mining JavaScript", p0 + span * 0.55)
            await mineJavaScript()
        }
        if cfg.appBuild && !ipaPath.trimmed.isEmpty && !r.cancelled {
            r.stage("Attacker's view · reading the app build", p0 + span * 0.7)
            await mineAppBuild()
        }
        if cfg.codeSearch && !r.cancelled {
            r.stage("Attacker's view · searching public code", p0 + span * 0.8)
            await codeSearch()
        }
        // Newly referenced hosts (from JS / app / code) get resolved and fingerprinted too.
        await resolveAll(ranges)
        await probeAll()
        hostFindings()
        if !r.cancelled {
            r.stage("Attacker's view · WordPress plugins and themes", p0 + span * 0.9)
            await wordPressComponents()
        }
        r.stage("Attacker's view · matching software versions to known exploits", p0 + span * 0.92)
        await Versions.checkAdvisories(ctx: ctx, reporter: r)
        var looked: [String] = []
        if cfg.javascript { looked.append("website JavaScript") }
        if cfg.appBuild && !ipaPath.trimmed.isEmpty { looked.append("the app build") }
        if cfg.codeSearch && Shell.which("gh") != nil { looked.append("public GitHub code") }
        if !looked.isEmpty {
            let keys = ctx.all(.secret)
            r.attempt("secret.search", looked.joined(separator: ", "), keys.isEmpty ? .blocked : .worked,
                      keys.isEmpty ? "No secret keys found in \(looked.joined(separator: ", "))"
                                   : "\(keys.count) key(s) found: " + keys.map { "\($0.extra["type"] ?? "secret") in \($0.source)" }.prefix(4).joined(separator: "; "))
        }
        let s = ctx.surface
        note("\(s.hosts.count) hosts, \(s.artifacts.count) artifacts; stack: \(s.stack.joined(separator: ", "))")
    }

    // Certificate transparency
    func certificateLogs(_ domain: String) async {
        var names = Set<String>()
        if let (d, _) = try? await URLSession.shared.data(for: URLRequest(url: URL(string: "https://crt.sh/?q=%25.\(domain)&output=json")!, timeoutInterval: 45)),
           let arr = (try? JSONSerialization.jsonObject(with: d)) as? [J] {
            for e in arr { for n in e.s("name_value").split(separator: "\n") { names.insert(String(n)) } }
        }
        if names.isEmpty, let (d, _) = try? await URLSession.shared.data(for: URLRequest(
            url: URL(string: "https://api.certspotter.com/v1/issuances?domain=\(domain)&include_subdomains=true&expand=dns_names")!, timeoutInterval: 30)),
           let arr = (try? JSONSerialization.jsonObject(with: d)) as? [J] {
            for e in arr { for n in e.strings("dns_names") { names.insert(n) } }
        }
        var added = 0
        for n in names.map({ $0.lowercased().replacingOccurrences(of: "*.", with: "") }).sorted() where ctx.owns(n) {
            if ctx.locked({ ctx.hosts.count }) >= cfg.maxHosts * 3 { break }
            if ctx.addHost(n, source: "Certificate logs") { added += 1 }
        }
        note("certificate logs: \(names.count) names for \(domain), \(added) new hosts")
    }

    // DNS + IP ownership
    func resolveAll(_ ranges: CloudRanges) async {
        let names = ctx.locked { ctx.hosts.values.filter { $0.addresses.isEmpty && $0.cname.isEmpty && $0.provider.isEmpty }.map { $0.name } }
        // localhost and IP literals don't resolve through DNS; they're reachable as they are.
        for name in names where name == "localhost" || name.range(of: #"^\d+\.\d+\.\d+\.\d+$"#, options: .regularExpression) != nil {
            ctx.updateHost(name) { $0.addresses = [name == "localhost" ? "127.0.0.1" : name] }
        }
        guard let dig = Shell.which("dig") else { return }
        let dnsNames = names.filter { $0 != "localhost" && $0.range(of: #"^\d+\.\d+\.\d+\.\d+$"#, options: .regularExpression) == nil }
        await forEachConcurrently(dnsNames, limit: 8) { [self] name in
            let cname = (await Shell.run(dig, ["+short", "+time=3", "+tries=1", "CNAME", name], timeout: 15)).out
                .split(separator: "\n").first.map { String($0).trimmingCharacters(in: CharacterSet(charactersIn: ".")) } ?? ""
            let ips = (await Shell.run(dig, ["+short", "+time=3", "+tries=1", "A", name], timeout: 15)).out
                .split(separator: "\n").map(String.init).filter { $0.matches(#"^\d+\.\d+\.\d+\.\d+$"#) }
            let provider = Fingerprint.provider(cname: cname, ips: ips, ranges: ranges)
            ctx.updateHost(name) { h in
                h.cname = cname
                h.addresses = ips
                h.provider = provider.0 == "Other" ? "" : provider.0
                if !provider.1.isEmpty && provider.1 != provider.0 && !h.services.contains(provider.1) { h.services.append(provider.1) }
                if ips.isEmpty && cname.isEmpty { h.provider = "-" }   // doesn't resolve
            }
        }
    }

    // HTTP fingerprint
    func probeAll() async {
        let targets = ctx.locked { ctx.hosts.values.filter { !$0.addresses.isEmpty && $0.status == nil && $0.title != "(no web server)" }.map { $0.name } }
            .sorted().prefix(cfg.maxHosts)
        await forEachConcurrently(Array(targets), limit: 6) { [self] name in
            let custom = ctx.locked { ctx.origins[name] } != nil
            var res = await http.fetch(URL(string: ctx.origin(name) + "/")!, timeout: 10)
            if res.status == nil && !custom { res = await http.fetch(URL(string: "http://\(name)/")!, timeout: 8) }
            // Versions go in outside updateHost: addVersion takes the same (non-recursive) lock
            if res.status != nil {
                for (product, version, source) in Versions.fromResponse(headers: res.headers, body: res.text) { ctx.addVersion(product, version, host: name, source: source) }
            }
            ctx.updateHost(name) { h in
                h.status = res.status
                if res.status == nil { h.title = "(no web server)"; return }
                h.title = (res.text.firstMatch(#"(?is)(?<=<title>).{0,120}?(?=</title>)"#)?.trimmed ?? "")
                    .replacingOccurrences(of: "&amp;", with: "&").replacingOccurrences(of: "&#39;", with: "'")
                    .replacingOccurrences(of: "&quot;", with: "\"").replacingOccurrences(of: "&#x27;", with: "'")
                let first = name.split(separator: ".").first.map(String.init) ?? ""
                let pw = res.text.range(of: #"type\s*=\s*["']?password"#, options: [.regularExpression, .caseInsensitive]) != nil
                let loginTitle = h.title.range(of: #"(?i)\b(log ?in|sign ?in|webmail|roundcube|horde|outlook web|plesk|cpanel|wp-login)\b"#, options: .regularExpression) != nil
                h.login = pw || loginTitle || ["webmail", "login", "signin", "auth", "sso", "portal", "admin", "cpanel", "plesk"].contains(first)
                for s in Fingerprint.services(headers: res.headers, body: res.text) where !h.services.contains(s) && s != h.provider { h.services.append(s) }
                if h.services.contains("Cloudflare proxy") { h.services.removeAll { $0 == "Cloudflare" } }
            }
        }
    }

    // JavaScript bundles
    func mineJavaScript() async {
        let web = ctx.locked { ctx.hosts.values.filter { ($0.status ?? 0) == 200 || ($0.status ?? 0) == 304 }.map { $0.name } }.sorted().prefix(12)
        await forEachConcurrently(Array(web), limit: 3) { [self] host in
            let base = URL(string: ctx.origin(host) + "/")!
            let page = await http.fetch(base, timeout: 12)
            guard page.status == 200 else { return }
            let html = page.text
            Extract.run(html, source: "HTML of \(host)", into: ctx)
            var scripts: [URL] = []
            for (m, _) in html.allMatches(#"(?i)<script[^>]+src\s*=\s*["']([^"']+)["']"#) {
                guard let src = m.firstMatch(#"(?i)(?<=src\s{0,3}=\s{0,3}["'])[^"']+"#), let u = URL(string: src, relativeTo: base)?.absoluteURL else { continue }
                if let h = u.host, ctx.owns(h) || h.hasSuffix("cloudfront.net") || h.hasSuffix("amplifyapp.com") || h.hasSuffix("vercel.app") { scripts.append(u) }
            }
            for (m, _) in html.allMatches(#"/_next/static/[A-Za-z0-9_\-./]+\.js"#) {
                if let u = URL(string: m, relativeTo: base)?.absoluteURL { scripts.append(u) }
            }
            var seen = Set<String>(), mapsExposed: [String] = []
            for u in scripts where seen.insert(u.absoluteString).inserted && !u.path.contains("/wp-includes/") {
                if seen.count > 30 { break }
                let js = await http.fetch(u, timeout: 15)
                guard js.status == 200, js.body.count < 6_000_000 else { continue }
                let full = String(decoding: js.body, as: UTF8.self)   // whole bundle: routes often sit past the first few hundred KB
                Extract.run(full, source: "\(u.lastPathComponent) on \(host)", into: ctx)
                for (product, version) in Versions.fromBundle(full) { ctx.addVersion(product, version, host: host, source: "\(u.lastPathComponent) on \(host)") }
                if mapsExposed.count < 3, var c = URLComponents(url: u, resolvingAgainstBaseURL: false) {
                    c.query = nil
                    c.path += ".map"
                    if let mu = c.url {
                        let mres = await http.fetch(mu, timeout: 10)
                        if mres.status == 200, mres.text.prefix(4000).contains("\"mappings\""), mres.text.prefix(4000).contains("\"sources\"") {
                            mapsExposed.append(mu.absoluteString)
                        }
                    }
                }
            }
            if !mapsExposed.isEmpty {
                exposure("recon.sourcemaps", "Front-end source maps are public on \(host)", .low, host, ev: mapsExposed.joined(separator: "\n"),
                         fix: "Source maps give attackers your original front-end source, including comments and internal API routes. Don't deploy .map files (or restrict them).")
            }
            note("JavaScript: \(seen.count) bundles on \(host)")
        }
    }

    // App build
    func mineAppBuild() async {
        let path = (ipaPath as NSString).expandingTildeInPath
        let fm = FileManager.default
        guard fm.fileExists(atPath: path) else { return }
        var root = URL(fileURLWithPath: path)
        var tmp: URL?
        if root.pathExtension.lowercased() == "ipa" {
            let dir = fm.temporaryDirectory.appendingPathComponent("danielsecurity-recon-\(UUID().uuidString)")
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
            _ = await Shell.run("/usr/bin/ditto", ["-x", "-k", path, dir.path], timeout: 300)
            root = dir
            tmp = dir
        }
        defer { if let tmp { try? fm.removeItem(at: tmp) } }
        let files = Discovery.appFiles(root)
        for f in files {
            guard let d = try? Data(contentsOf: f) else { continue }
            let isBinary = f.pathExtension.isEmpty
            // Compiled code stores strings unquoted and NUL-separated: extract them like `strings` and quote each one,
            // so the same patterns that work on JavaScript also find API routes in the binary.
            let text = isBinary ? Discovery.printableStrings(d).map { "\"\($0)\"" }.joined(separator: "\n") : String(decoding: d, as: UTF8.self)
            Extract.run(text, source: "app build (\(f.lastPathComponent))", into: ctx)
        }
        note("app build: read \(files.count) files")
    }

    /// Printable ASCII runs of at least 4 characters (like `strings`).
    static func printableStrings(_ d: Data, min: Int = 4) -> [String] {
        var out: [String] = [], cur: [UInt8] = []
        out.reserveCapacity(20000)
        for b in d {
            if b >= 0x20 && b < 0x7f { cur.append(b) } else {
                if cur.count >= min { out.append(String(decoding: cur, as: UTF8.self)) }
                cur.removeAll(keepingCapacity: true)
            }
        }
        if cur.count >= min { out.append(String(decoding: cur, as: UTF8.self)) }
        return out
    }

    static func appFiles(_ root: URL) -> [URL] {
        var out: [URL] = []
        guard let en = FileManager.default.enumerator(at: root, includingPropertiesForKeys: [.fileSizeKey, .isRegularFileKey]) else { return [] }
        while let u = en.nextObject() as? URL {
            guard (try? u.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
                  let size = try? u.resourceValues(forKeys: [.fileSizeKey]).fileSize, size < 80_000_000 else { continue }
            let ext = u.pathExtension.lowercased()
            let isBinary = ext.isEmpty && u.deletingLastPathComponent().pathExtension == "app"
            if isBinary || ["json", "plist", "js", "jsbundle", "strings", "xcconfig", "config", "txt", "html"].contains(ext) { out.append(u) }
        }
        return out
    }

    // Public code search (GitHub)
    func codeSearch() async {
        guard let gh = Shell.which("gh") else {
            note("gh not installed - public code search skipped")
            return
        }
        // Only distinctive strings: domains, pool IDs, API IDs, and bucket names that can't be ordinary words.
        var raw = ctx.domains
        raw += ctx.all(.userPool).prefix(2).map { $0.value }
        raw += ctx.all(.identityPool).prefix(1).map { $0.value }
        raw += ctx.all(.apiEndpoint).compactMap { URL(string: $0.value.replacingOccurrences(of: "wss://", with: "https://"))?.host }
            .filter { $0.contains(".amazonaws.com") || $0.contains(".on.aws") }.map { String($0.split(separator: ".")[0]) }.prefix(3)
        raw += ctx.all(.bucket).map { $0.value }.filter { ($0.contains("-") || $0.contains(".")) && $0.count >= 10 }.prefix(2)
        var hits = 0
        for (i, term) in Array(NSOrderedSet(array: raw)).compactMap({ $0 as? String }).prefix(8).enumerated() {
            let q = "\"\(term)\""
            if r.cancelled { return }
            if i > 0 { try? await Task.sleep(nanoseconds: 6_500_000_000) }   // code search allows ~10 requests/minute
            let res = await Shell.run(gh, ["api", "-X", "GET", "search/code", "-f", "q=\(q)", "-f", "per_page=30",
                                           "-H", "Accept: application/vnd.github.text-match+json"], timeout: 40)
            guard res.status == 0, let j = (try? JSONSerialization.jsonObject(with: res.stdout)) as? J else {
                note("code search for \(q) failed: \(res.stderr.prefix(120))")
                continue
            }
            for item in j.a("items") {
                let repo = item.d("repository")
                if repo.b("private") { continue }          // attackers only see public code
                let where_ = "\(repo.s("full_name"))/\(item.s("path"))"
                let frags = item.a("text_matches").map { $0.s("fragment") }
                guard frags.contains(where: { $0.contains(term) }) else { continue }   // GitHub search is fuzzy; keep exact matches only
                hits += 1
                ctx.add(Found(kind: .publicRepo, value: where_, source: "GitHub search for \(q)", extra: ["url": item.s("html_url")]))
                for tm in item.a("text_matches") { Extract.run(tm.s("fragment"), source: "public GitHub: \(where_)", into: ctx) }
            }
        }
        note("public code search: \(hits) public files mention your domains/IDs")
    }

    // Host-level exposure findings
    func hostFindings() {
        let hosts = ctx.locked { Array(ctx.hosts.values) }
        let risky = ["staging", "stage", "dev", "test", "qa", "uat", "beta", "old", "legacy", "admin", "internal", "intranet", "jenkins",
                     "grafana", "kibana", "git", "gitlab", "vpn", "ftp", "debug", "preview", "sandbox", "demo", "backup", "phpmyadmin", "cms"]
        for h in hosts where (h.status ?? 0) == 200 {
            let first = h.name.split(separator: ".").first.map(String.init) ?? ""
            if let word = risky.first(where: { first == $0 || first.hasPrefix($0 + "-") || first.hasSuffix("-" + $0) || first.hasPrefix($0) && first.count <= $0.count + 2 }) {
                exposure("recon.nonprod_host", "Non-production or admin host is publicly reachable: \(h.name)", ["admin", "internal", "jenkins", "phpmyadmin", "grafana", "kibana"].contains(word) ? .medium : .low,
                         h.name, ev: "HTTP 200 · title: \(h.title.isEmpty ? "-" : h.title) · \(h.provider)",
                         fix: "Staging, admin and old hosts usually have weaker protection and real data. Put them behind auth (Cognito / SSO / IP allow-list / Cloudflare Access) or take them down.",
                         path: [PathStep("Found via", h.source), PathStep("Reachable", "https://\(h.name)/ returns 200")])
            }
        }
        let live = hosts.filter { $0.status != nil }.count
        let dead = hosts.filter { $0.provider == "-" }.map { $0.name }
        if dead.count > 0 { note("\(dead.count) names in certificate logs no longer resolve") }
        _ = live
    }
}

// MARK: - Fingerprinting

struct CloudRanges: Sendable {
    var aws: [(UInt32, UInt32, String)] = []         // (network, mask, service)
    var cloudflare: [(UInt32, UInt32)] = []

    static func load() async -> CloudRanges {
        var c = CloudRanges()
        if let (d, _) = try? await URLSession.shared.data(from: URL(string: "https://ip-ranges.amazonaws.com/ip-ranges.json")!),
           let j = (try? JSONSerialization.jsonObject(with: d)) as? J {
            for p in j.a("prefixes") where p.s("service") != "AMAZON" {
                if let (n, m) = cidr(p.s("ip_prefix")) { c.aws.append((n, m, p.s("service"))) }
            }
        }
        if let (d, _) = try? await URLSession.shared.data(from: URL(string: "https://www.cloudflare.com/ips-v4")!) {
            for l in String(decoding: d, as: UTF8.self).split(separator: "\n") { if let x = cidr(String(l)) { c.cloudflare.append(x) } }
        }
        return c
    }

    static func ip(_ s: String) -> UInt32? {
        let p = s.split(separator: ".").compactMap { UInt32($0) }
        guard p.count == 4, p.allSatisfy({ $0 < 256 }) else { return nil }
        return p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]
    }

    static func cidr(_ s: String) -> (UInt32, UInt32)? {
        let parts = s.trimmed.split(separator: "/")
        guard parts.count == 2, let n = ip(String(parts[0])), let bits = UInt32(parts[1]), bits <= 32 else { return nil }
        let mask: UInt32 = bits == 0 ? 0 : ~UInt32(0) << (32 - bits)
        return (n & mask, mask)
    }

    func awsService(_ addr: String) -> String? {
        guard let a = CloudRanges.ip(addr) else { return nil }
        var best: String?
        for (n, m, svc) in aws where a & m == n { if best == nil || svc != "EC2" { best = svc } }
        return best
    }

    func isCloudflare(_ addr: String) -> Bool {
        guard let a = CloudRanges.ip(addr) else { return false }
        return cloudflare.contains { a & $0.1 == $0.0 }
    }
}

enum Fingerprint {
    /// (provider, service) from CNAME and IP ranges.
    static func provider(cname: String, ips: [String], ranges: CloudRanges) -> (String, String) {
        let c = cname.lowercased()
        let table: [(String, String, String)] = [
            ("cloudfront.net", "AWS", "CloudFront"), ("elb.amazonaws.com", "AWS", "Load Balancer"), ("execute-api", "AWS", "API Gateway"),
            ("s3-website", "AWS", "S3 website"), ("s3.amazonaws.com", "AWS", "S3"), ("amplifyapp.com", "AWS", "Amplify Hosting"),
            ("elasticbeanstalk.com", "AWS", "Elastic Beanstalk"), ("awsglobalaccelerator.com", "AWS", "Global Accelerator"),
            ("lambda-url", "AWS", "Lambda Function URL"), ("vercel-dns.com", "Vercel", "Vercel"), ("vercel.app", "Vercel", "Vercel"),
            ("netlify", "Netlify", "Netlify"), ("herokudns.com", "Heroku", "Heroku"), ("herokuapp.com", "Heroku", "Heroku"),
            ("azurewebsites.net", "Azure", "App Service"), ("azureedge.net", "Azure", "Azure CDN"), ("azurefd.net", "Azure", "Front Door"),
            ("trafficmanager.net", "Azure", "Traffic Manager"), ("ghs.googlehosted.com", "Google", "Google hosting"),
            ("appspot.com", "Google", "App Engine"), ("run.app", "Google", "Cloud Run"), ("web.app", "Google", "Firebase Hosting"),
            ("firebaseapp.com", "Google", "Firebase Hosting"), ("github.io", "GitHub", "GitHub Pages"), ("fastly.net", "Fastly", "Fastly"),
            ("cdn.cloudflare.net", "Cloudflare", "Cloudflare"), ("myshopify.com", "Shopify", "Shopify"), ("wpengine.com", "WP Engine", "WordPress"),
            ("squarespace.com", "Squarespace", "Squarespace"), ("wixdns.net", "Wix", "Wix"), ("render.com", "Render", "Render"), ("fly.dev", "Fly.io", "Fly.io"),
        ]
        for (suffix, prov, svc) in table where c.contains(suffix) { return (prov, svc) }
        for ip in ips {
            if ranges.isCloudflare(ip) { return ("Cloudflare", "Cloudflare proxy") }
            if let svc = ranges.awsService(ip) {
                let names = ["CLOUDFRONT": "CloudFront", "EC2": "EC2", "S3": "S3", "API_GATEWAY": "API Gateway", "GLOBALACCELERATOR": "Global Accelerator"]
                return ("AWS", names[svc] ?? svc)
            }
        }
        return (ips.isEmpty ? "" : "Other", "")
    }

    static func services(headers h: [String: String], body: String) -> [String] {
        var s: [String] = []
        let server = (h["server"] ?? "").lowercased()
        if h["x-amz-cf-id"] != nil || (h["via"] ?? "").contains("CloudFront") { s.append("CloudFront") }
        if h["x-amzn-requestid"] != nil || h["x-amzn-trace-id"] != nil || h["x-amz-apigw-id"] != nil { s.append("AWS Lambda / API Gateway") }
        if server.contains("amazons3") { s.append("S3") }
        if server.contains("cloudflare") { s.append("Cloudflare") }
        if h["x-vercel-id"] != nil { s.append("Vercel") }
        if h["x-nf-request-id"] != nil { s.append("Netlify") }
        if h["x-opennext"] != nil { s.append("OpenNext") }
        if h["x-github-request-id"] != nil { s.append("GitHub Pages") }
        if server.contains("nginx") { s.append("nginx") }
        if server.contains("apache") { s.append("Apache") }
        if server.contains("microsoft-iis") { s.append("IIS") }
        let powered = (h["x-powered-by"] ?? "").lowercased()
        if powered.contains("next.js") || body.contains("__NEXT_DATA__") || body.contains("/_next/static/") { s.append("Next.js") }
        if powered.contains("express") { s.append("Express") }
        if powered.contains("php") { s.append("PHP") }
        if powered.contains("asp.net") { s.append("ASP.NET") }
        if body.contains("/wp-content/") || body.contains("/wp-includes/") { s.append("WordPress") }
        if body.contains("data-reactroot") || body.contains("react-dom") { s.append("React") }
        if body.contains("ng-version=") { s.append("Angular") }
        if body.contains("__NUXT__") { s.append("Nuxt") }
        return s
    }
}
