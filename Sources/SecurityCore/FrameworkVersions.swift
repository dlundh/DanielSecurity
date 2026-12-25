import Foundation

// Known-vulnerable software versions.
// Versions are fingerprinted passively (headers, generator tags, asset URLs, JavaScript bundles) and matched
// against public feeds: OSV (npm packages such as next, react-dom), WordPress's own stable-check API
// (plugins and themes: see WordPressComponents.swift),
// endoflife.date (PHP, nginx, Apache), and CISA's Known Exploited Vulnerabilities catalogue. Only the feeds
// are contacted here - never your servers. An active, read-only probe covers the Next.js middleware bypass.

public struct SoftwareVersion: Codable, Hashable, Sendable {
    public var product: String
    public var version: String
    public var host: String
    public var source: String
}

enum Versions {
    // MARK: fingerprinting

    /// Core files whose ?ver= is WordPress's own version. Others in wp-includes carry a bundled library's
    /// (jquery.min.js?ver=3.7.1 is jQuery), so they say nothing about WordPress.
    static let wpCoreAsset = #"wp-includes\\?/(?:js\\?/wp-(?:emoji-release|embed)(?:\.min)?\.js|css\\?/dist\\?/[A-Za-z0-9_\-\\/]+(?:\.min)?\.css|css\\?/(?:dashicons|classic-themes|admin-bar)(?:\.min)?\.css)\?ver=\d+\.\d+(?:\.\d+)?"#

    static func fromResponse(headers h: [String: String], body: String) -> [(String, String, String)] {
        var out: [(String, String, String)] = []
        let server = h["server"] ?? ""
        for (product, rx) in [("IIS", #"Microsoft-IIS/([\d.]+)"#), ("nginx", #"nginx/([\d.]+)"#), ("Apache", #"Apache/([\d.]+)"#),
                              ("OpenResty", #"openresty/([\d.]+)"#), ("LiteSpeed", #"LiteSpeed/([\d.]+)"#)] {
            if let v = server.firstMatch(rx).flatMap({ $0.firstMatch(#"[\d.]+$"#) }) { out.append((product, v, "Server header")) }
        }
        let powered = h["x-powered-by"] ?? ""
        if let v = powered.firstMatch(#"PHP/([\d.]+)"#).flatMap({ $0.firstMatch(#"[\d.]+$"#) }) { out.append(("PHP", v, "X-Powered-By header")) }
        if let v = h["x-aspnet-version"] { out.append(("ASP.NET", v, "X-AspNet-Version header")) }
        if let v = body.firstMatch(#"(?i)<meta[^>]+name=["']generator["'][^>]+content=["']WordPress ([\d.]+)"#).flatMap({ $0.firstMatch(#"[\d.]+$"#) }) {
            out.append(("WordPress", v, "generator tag"))
        } else if let v = body.firstMatch(wpCoreAsset).flatMap({ $0.firstMatch(#"[\d.]+$"#) }) {
            out.append(("WordPress", v, "wp-includes asset version"))
        }
        if let v = body.firstMatch(#"(?i)<meta[^>]+name=["']generator["'][^>]+content=["']Drupal (\d+(?:\.\d+)*)"#).flatMap({ $0.firstMatch(#"[\d.]+$"#) }) {
            out.append(("Drupal", v, "generator tag"))
        }
        return out
    }

    /// Next.js and React versions from client bundles.
    static func fromBundle(_ js: String) -> [(String, String)] {
        var out: [(String, String)] = []
        if let v = js.firstMatch(#"reconcilerVersion:"(1[6-9]\.\d+\.\d+[^"]{0,24})""#).flatMap({ $0.firstMatch(#"(?<=")[^"]+"#) }) {
            out.append(("React", v))
        }
        // Next.js sets window.next = { version, appDir }; the literal sits in the same module.
        for anchor in ["window.next=", "window.next =", "appDir:!0"] {
            guard let r = js.range(of: anchor) else { continue }
            let lo = js.index(r.lowerBound, offsetBy: -3000, limitedBy: js.startIndex) ?? js.startIndex
            let hi = js.index(r.upperBound, offsetBy: 600, limitedBy: js.endIndex) ?? js.endIndex
            let near = String(js[lo..<hi])
            if let v = near.allMatches(#""((?:9|1[0-6])\.\d{1,2}\.\d{1,3}(?:-canary\.\d+)?)""#).last?.0.trimmingCharacters(in: CharacterSet(charactersIn: "\"")) {
                out.append(("Next.js", v)); break
            }
        }
        return out
    }

    // MARK: version maths

    static func parts(_ v: String) -> [Int] { v.split(whereSeparator: { !$0.isNumber }).prefix(4).compactMap { Int($0) } }
    static func less(_ a: String, _ b: String) -> Bool {
        let x = parts(a), y = parts(b)
        for i in 0..<max(x.count, y.count) {
            let p = i < x.count ? x[i] : 0, q = i < y.count ? y[i] : 0
            if p != q { return p < q }
        }
        return false
    }

    // MARK: feeds

    static func getJSON(_ url: String, body: J? = nil) async -> Any? {
        guard let u = URL(string: url) else { return nil }
        var req = URLRequest(url: u, timeoutInterval: 25)
        if let body {
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        }
        guard let (d, resp) = try? await URLSession.shared.data(for: req), (resp as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        return try? JSONSerialization.jsonObject(with: d)
    }

    static func kev() async -> [String: J] {
        guard let j = await getJSON("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json") as? J else { return [:] }
        return Dictionary(j.a("vulnerabilities").map { ($0.s("cveID"), $0) }, uniquingKeysWith: { a, _ in a })
    }

    static let npmPackages = ["Next.js": "next", "React": "react-dom"]
    static let eolProducts = ["PHP": "php", "nginx": "nginx", "Apache": "apache-http-server", "Drupal": "drupal"]

    static func checkAdvisories(ctx: ReconContext, reporter r: Reporter) async {
        let found = ctx.locked { Array(ctx.versions.values) }
        let components = ctx.locked { ctx.components }
        let hostsWithNext = ctx.locked { ctx.hosts.values.filter { $0.services.contains("Next.js") }.map { $0.name } }
        for h in hostsWithNext where !found.contains(where: { $0.product == "Next.js" && $0.host == h }) {
            r.add(Finding("recon.version.unknown", "Next.js version on \(h) couldn't be read from outside", .info, .exposure, resource: h,
                          fix: "Next.js has had several critical, actively exploited flaws in 2025-2026. Add this site's repo under Source code so DanielSecurity checks the exact version in package-lock.json, and keep `next` on the latest patch release."))
        }
        guard !found.isEmpty || !components.isEmpty else { return }
        let exploited = await kev()
        ctx.addJudged(await WPScan.check(components, exploited: exploited, r: r))
        // WordPress sites whose core version stayed hidden still get a row
        for h in Set(components.map { $0.host }) where !found.contains(where: { $0.product == "WordPress" && $0.host == h }) {
            ctx.addJudged([Surface.Component(host: h, kind: "core", slug: "wordpress", name: "WordPress", version: nil, exact: false, vulnerabilities: [], note: "version not visible")])
        }
        var unique: [String: SoftwareVersion] = [:]
        for v in found { unique["\(v.product)|\(v.version)"] = unique["\(v.product)|\(v.version)"] ?? v }
        for v in unique.values.sorted(by: { $0.product < $1.product }) {
            let hosts = found.filter { $0.product == v.product && $0.version == v.version }.map { $0.host }.sorted()
            let res = "\(v.product) \(v.version) on \(hosts.joined(separator: ", "))"
            r.add(Finding("recon.version", "\(v.product) \(v.version) is visible to attackers", .info, .exposure, resource: res,
                          evidence: "Read from the \(v.source)",
                          fix: "Attackers scan for exact versions to match public exploits. Hide versions where you can, and above all keep \(v.product) patched."))
            if let pkg = npmPackages[v.product] {
                await npmAdvisories(v, pkg: pkg, res: res, exploited: exploited, r: r)
            } else if v.product == "WordPress" {
                let (latest, status) = await wordpress(v, res: res, r: r)
                ctx.addJudged(hosts.map {
                    Surface.Component(host: $0, kind: "core", slug: "wordpress", name: "WordPress", version: v.version, exact: true, latest: latest,
                                      worst: status == "insecure" ? .high : nil,
                                      vulnerabilities: status == "insecure" ? ["WordPress.org marks \(v.version) as insecure"] : [],
                                      note: ["insecure": "known security holes", "outdated": "out of date", "latest": "up to date"][status] ?? "WordPress.org doesn't know this version")
                })
            } else if let slug = eolProducts[v.product] {
                await endOfLife(v, slug: slug, res: res, r: r)
            }
        }
    }

    static func npmAdvisories(_ v: SoftwareVersion, pkg: String, res: String, exploited: [String: J], r: Reporter) async {
        guard let j = await getJSON("https://api.osv.dev/v1/query", body: ["package": ["name": pkg, "ecosystem": "npm"], "version": v.version]) as? J else { return }
        let vulns = j.a("vulns")
        guard !vulns.isEmpty else {
            r.add(Finding("recon.version.ok", "No known advisories for \(v.product) \(v.version)", .pass, .exposure, resource: res))
            return
        }
        var worst = Severity.low, kevHits: [String] = [], lines: [String] = [], fixes: [String] = []
        for x in vulns {
            let sevName = x.d("database_specific").s("severity").uppercased()
            let sev: Severity = sevName == "CRITICAL" ? .critical : sevName == "HIGH" ? .high : sevName == "MODERATE" || sevName == "MEDIUM" ? .medium : .low
            let cves = (x.strings("aliases") + [x.s("id")]).filter { $0.hasPrefix("CVE-") }
            let inKEV = cves.filter { exploited[$0] != nil }
            kevHits += inKEV
            worst = min(worst, inKEV.isEmpty ? sev : .critical)
            lines.append("\(cves.first ?? x.s("id")) [\(sevName.isEmpty ? "?" : sevName.lowercased())\(inKEV.isEmpty ? "" : ", EXPLOITED IN THE WILD")]: \(x.s("summary").prefix(110))")
            // smallest fixed version above ours, in our major line if possible
            let fixed = x.a("affected").flatMap { $0.a("ranges").flatMap { $0.a("events").compactMap { $0.str("fixed") } } }
                .filter { less(v.version, $0) }.sorted { less($0, $1) }
            if let f = fixed.first(where: { parts($0).first == parts(v.version).first }) ?? fixed.first { fixes.append(f) }
        }
        let target = fixes.max(by: { less($0, $1) })
        r.add(Finding(kevHits.isEmpty ? "recon.version.vuln" : "recon.version.exploited",
                      kevHits.isEmpty ? "\(v.product) \(v.version) has \(vulns.count) known vulnerabilit\(vulns.count == 1 ? "y" : "ies")"
                                      : "\(v.product) \(v.version) has a vulnerability that attackers are actively exploiting",
                      worst, .attack, resource: res,
                      evidence: lines.prefix(8).joined(separator: "\n") + (lines.count > 8 ? "\n…and \(lines.count - 8) more" : ""),
                      fix: "Upgrade `\(pkg)` to \(target.map { "at least \($0)" } ?? "the latest patch release") and redeploy. Patching matters more than any other fix here: attackers scan the internet for these versions within days of disclosure.",
                      refs: kevHits.isEmpty ? ["https://osv.dev/list?ecosystem=npm&q=\(pkg)"] : ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
                      path: [PathStep("Read the version", v.source), PathStep("Match public advisories", "\(vulns.count) affect \(v.version)")]
                        + (kevHits.isEmpty ? [] : [PathStep("Known exploited", kevHits.prefix(3).joined(separator: ", "))])))
    }

    static func wordpress(_ v: SoftwareVersion, res: String, r: Reporter) async -> (latest: String?, status: String) {
        guard let j = await getJSON("https://api.wordpress.org/core/stable-check/1.0/") as? [String: String] else { return (nil, "") }
        let latest = j.first { $0.value == "latest" }?.key ?? "the latest version"
        switch j[v.version] {
        case "insecure":
            r.add(Finding("recon.version.vuln", "WordPress \(v.version) has known security holes", .high, .attack, resource: res,
                          evidence: "WordPress.org marks \(v.version) as insecure; latest is \(latest)",
                          fix: "Update WordPress core to \(latest) and turn on automatic minor/security updates. Also update plugins and themes - most WordPress compromises come through plugins.",
                          refs: ["https://wordpress.org/news/category/security/"],
                          path: [PathStep("Read the version", v.source), PathStep("WordPress.org says", "insecure")]))
        case "outdated":
            r.add(Finding("recon.version.outdated", "WordPress \(v.version) is out of date", .medium, .exposure, resource: res,
                          evidence: "Latest is \(latest)", fix: "Update WordPress core, plugins and themes, and enable automatic security updates."))
        case "latest":
            r.add(Finding("recon.version.ok", "WordPress is up to date (\(v.version))", .pass, .exposure, resource: res))
        default: break
        }
        return (j.first { $0.value == "latest" }?.key, j[v.version] ?? "")
    }

    static func endOfLife(_ v: SoftwareVersion, slug: String, res: String, r: Reporter) async {
        guard let cycles = await getJSON("https://endoflife.date/api/\(slug).json") as? [J] else { return }
        let p = parts(v.version)
        guard let cycle = cycles.first(where: { c in
            let cp = parts(c.s("cycle"))
            return !cp.isEmpty && Array(p.prefix(cp.count)) == cp
        }) else { return }
        let df = DateFormatter(); df.dateFormat = "yyyy-MM-dd"; df.locale = Locale(identifier: "en_US_POSIX")
        let eolDate = cycle.str("eol").flatMap { df.date(from: $0) }
        let eol = (cycle["eol"] as? Bool) == true || (eolDate.map { $0 < Date() } ?? false)
        if eol {
            r.add(Finding("recon.version.eol", "\(v.product) \(cycle.s("cycle")) no longer gets security fixes", .high, .attack, resource: res,
                          evidence: "\(v.product) \(v.version); the \(cycle.s("cycle")) line reached end of life\(cycle.str("eol").map { " on \($0)" } ?? "")",
                          fix: "Move to a supported \(v.product) release. Every vulnerability found from now on stays open on this server.",
                          refs: ["https://endoflife.date/\(slug)"],
                          path: [PathStep("Read the version", v.source), PathStep("Support status", "end of life - unpatched forever")]))
        } else if let latest = cycle.str("latest"), less(v.version, latest) {
            r.add(Finding("recon.version.outdated", "\(v.product) \(v.version) is behind the latest \(cycle.s("cycle")) patch (\(latest))", .low, .exposure, resource: res,
                          fix: "Apply the latest patch release. (Linux distributions sometimes backport fixes without changing the version - check your OS package if so.)"))
        }
    }
}

// MARK: - Active: Next.js middleware authorization bypass (read-only)

extension Attacks {
    func nextMiddlewareBypass() async {
        let hosts = ctx.locked { ctx.hosts.values.filter { $0.services.contains("Next.js") && $0.status != nil }.map { $0.name } }.sorted().prefix(4)
        guard !hosts.isEmpty else { return }
        let paths = Array(Set(ctx.locked { Array(ctx.paths.keys) }.filter { !$0.contains("{") && !$0.contains(":") }
            + ["/admin", "/dashboard", "/account", "/settings", "/profile", "/api/admin", "/api/me"])).sorted().prefix(25)
        var gated = 0, bypassed = 0
        for h in hosts {
            for p in paths where budget() {
                guard let u = URL(string: ctx.origin(h) + p) else { continue }
                let (isGated, hit) = await middlewareProbe(u)
                if isGated { gated += 1 }
                guard let (val, st, s2, loc) = hit else { continue }
                bypassed += 1
                attack("attack.next.middleware_bypass", "Next.js middleware login check bypassed on \(h)\(p)", .critical, u.absoluteString,
                       ev: "Without the header → HTTP \(st)\(loc.map { " to \($0)" } ?? ""); with x-middleware-subrequest: \(val) → HTTP \(s2)",
                       fix: "Upgrade Next.js (fixed in 12.3.5 / 13.5.9 / 14.2.25 / 15.2.3 and later), strip the x-middleware-subrequest header at your CDN or proxy, and check authorization again inside the page/route handler - never only in middleware.",
                       refs: ["https://nvd.nist.gov/vuln/detail/CVE-2025-29927"],
                       path: [PathStep("Request a protected page", "HTTP \(st) - sent to login"), PathStep("Add x-middleware-subrequest", "HTTP \(s2) - middleware skipped")])
            }
        }
        r.attempt("next.middleware", hosts.joined(separator: ", "), gated == 0 ? .skipped : bypassed > 0 ? .worked : .blocked,
                  gated == 0 ? "No Next.js page redirects to a login, so the middleware bypass had nothing to try"
                             : bypassed > 0 ? "\(bypassed) protected page(s) opened with x-middleware-subrequest" : "\(gated) protected page(s) stayed protected with x-middleware-subrequest")
    }

    static let middlewareValues = ["middleware:middleware:middleware:middleware:middleware", "src/middleware:src/middleware:src/middleware:src/middleware:src/middleware",
                                   "pages/_middleware", "middleware", "src/middleware"]

    /// Is this page gated (login redirect / 401 / 403), and does x-middleware-subrequest open it?
    func middlewareProbe(_ u: URL) async -> (Bool, (String, Int, Int, String?)?) {
        let plain = await http.fetch(u, timeout: 10)
        guard let st = plain.status, [301, 302, 303, 307, 308, 401, 403].contains(st) else { return (false, nil) }
        let loc = plain.headers["location"]
        if (300...399).contains(st), let l = loc?.lowercased(), !l.contains("login") && !l.contains("signin") && !l.contains("auth") { return (false, nil) }
        for val in Attacks.middlewareValues where budget() {
            let res = await http.fetch(u, headers: ["x-middleware-subrequest": val], timeout: 10)
            if let s2 = res.status, (200...299).contains(s2), res.body.count > 200 { return (true, (val, st, s2, loc)) }
        }
        return (true, nil)
    }
}
