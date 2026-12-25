import Foundation

// WordPress plugins and themes: which ones a site runs, which versions, and whether those versions are known
// to be vulnerable, out of date, or withdrawn. Everything is read with ordinary GETs of public pages:
//   - asset URLs (/wp-content/plugins/<slug>/…) on the home page and a few linked pages
//   - generator tags and HTML comments that plugins print themselves
//   - REST API namespaces in /wp-json/
//   - each plugin's readme.txt and each theme's style.css, only for slugs the site already gave away
// Versions are matched against WPVulnerability (free, no key) and WordPress.org. Those feeds are sent the
// slug only - never your host name or the version you run.

struct WPComponent: Hashable, Sendable {
    enum Kind: String, Sendable { case plugin, theme }
    var kind: Kind
    var slug: String
    var name: String
    var version: String?
    var exact: Bool                // false: guessed from an asset's ?ver=, which can be a bundled library's version
    var source: String             // where the version (or, without one, the component) was seen
    var host: String

    var label: String { version.map { "\(name) \(exact ? "" : "~")\($0)" } ?? name }
}

enum WPScan {
    /// A component seen in a page, before its readme.txt / style.css has been read.
    struct Lead {
        var kind: WPComponent.Kind
        var slug: String
        var base: URL              // …/wp-content/plugins/<slug>/ on the scanned host
        var sure: Bool             // false: only hinted at, so it must be confirmed by its own files
        var source: String
        var assetVersions: [String] = []
        var printed: (String, String)?   // version the component prints itself, and where
    }

    // MARK: parsing (pure)

    /// Names that plugins print in <meta name="generator"> or in HTML comments, with a version.
    static let printedVersions: [(slug: String, regex: String, source: String)] = [
        ("woocommerce", #"(?i)content=["']WooCommerce v?(\d[\d.]*)"#, "generator tag"),
        ("elementor", #"(?i)content=["']Elementor v?(\d[\d.]*)"#, "generator tag"),
        ("google-site-kit", #"(?i)content=["']Site Kit by Google v?(\d[\d.]*)"#, "generator tag"),
        ("easy-digital-downloads", #"(?i)content=["']Easy Digital Downloads v?(\d[\d.]*)"#, "generator tag"),
        ("sitepress-multilingual-cms", #"(?i)content=["']WPML ver:(\d[\d.]*)"#, "generator tag"),
        ("revslider", #"(?i)content=["']Powered by Slider Revolution (\d[\d.]*)"#, "generator tag"),
        ("wordpress-seo", #"(?i)optimized with the Yoast SEO plugin v(\d[\d.]*)"#, "HTML comment"),
        ("wordpress-seo-premium", #"(?i)optimized with the Yoast SEO Premium plugin v(\d[\d.]*)"#, "HTML comment"),
        ("all-in-one-seo-pack", #"(?i)<!-- All in One SEO (\d[\d.]*)"#, "HTML comment"),
    ]

    /// REST namespaces (the part before the slash) that identify a plugin even when it adds nothing to the page.
    static let namespaces: [String: String] = [
        "contact-form-7": "contact-form-7", "yoast": "wordpress-seo", "wc": "woocommerce", "elementor": "elementor",
        "rankmath": "seo-by-rank-math", "jetpack": "jetpack", "wordfence": "wordfence", "akismet": "akismet",
        "redirection": "redirection", "google-site-kit": "google-site-kit", "litespeed": "litespeed-cache",
        "gf": "gravityforms", "wp-rocket": "wp-rocket", "code-snippets": "code-snippets", "complianz": "complianz-gdpr",
        "tribe": "the-events-calendar", "burst": "burst-statistics", "mailpoet": "mailpoet",
    ]

    static func captures(_ text: String, _ pattern: String) -> [[String]] {
        guard let re = try? NSRegularExpression(pattern: pattern) else { return [] }
        return re.matches(in: text, range: NSRange(text.startIndex..., in: text)).map { m in
            (0..<m.numberOfRanges).map { Range(m.range(at: $0), in: text).map { String(text[$0]) } ?? "" }
        }
    }

    /// A plausible release number, not a cache-buster (timestamp, hash) or a bare "1".
    static func plausible(_ v: String) -> Bool {
        v.matches(#"^\d{1,4}(\.\d{1,4}){1,3}$"#)
    }

    /// Plugins and themes referenced by a page. `owns` says whether a host belongs to the scanned project.
    static func leads(html raw: String, page: URL, coreVersion: String?, owns: (String) -> Bool) -> [Lead] {
        let html = raw.replacingOccurrences(of: "\\/", with: "/").replacingOccurrences(of: "&#038;", with: "&").replacingOccurrences(of: "&amp;", with: "&")
        let origin = ReconContext.origin(of: page)
        var out: [String: Lead] = [:]
        // [1] scheme://host  [2] path before the content folder  [3] content folder  [4] plugins|themes  [5] slug  [6] file and query
        // Bedrock-style sites rename wp-content to "app" or "content".
        let rx = #"((?:https?:)?//[A-Za-z0-9.\-]+(?::\d+)?)?((?:/[A-Za-z0-9._~\-]+)*?)/(wp-content|app|content)/(plugins|themes)/([A-Za-z0-9][A-Za-z0-9._\-]{0,80})/([^"'\s<>()\\,]*)"#
        for c in captures(html, rx) {
            let kind: WPComponent.Kind = c[4] == "plugins" ? .plugin : .theme
            let slug = c[5], file = c[6]
            let assetHost = c[1].isEmpty ? nil : URL(string: c[1].hasPrefix("//") ? "https:" + c[1] : c[1])?.host?.lowercased()
            let own = assetHost == nil || assetHost == page.host?.lowercased() || owns(assetHost!)
            // On a CDN the path before wp-content is the CDN's, so look for the component at the site's own root.
            let prefix = own ? c[2] : ""
            guard let base = URL(string: "\(origin)\(prefix)/\(c[3])/\(c[4])/\(slug)/") else { continue }
            let key = "\(kind.rawValue)|\(slug.lowercased())"
            var lead = out[key] ?? Lead(kind: kind, slug: slug, base: base, sure: false, source: "asset URL on \(page.path.isEmpty ? "/" : page.path)")
            if own && !lead.sure { lead.base = base; lead.sure = true }
            let bundled = file.matches(#"(?i)(^|/)(vendors?|libs?|libraries|node_modules|bower_components|third-?party|packages)/|swiper|font-?awesome|slick|select2|jquery\.|bootstrap"#)
            if !bundled, let v = captures(file, #"[?&]ver=([0-9.]+)"#).first?[1], plausible(v), v != coreVersion { lead.assetVersions.append(v) }
            out[key] = lead
        }
        for p in printedVersions {
            guard let v = captures(html, p.regex).first?[1].trimmingCharacters(in: CharacterSet(charactersIn: ".")), !v.isEmpty,
                  let base = URL(string: "\(origin)/wp-content/plugins/\(p.slug)/") else { continue }
            var lead = out["plugin|\(p.slug)"] ?? Lead(kind: .plugin, slug: p.slug, base: base, sure: true, source: p.source)
            lead.sure = true
            lead.printed = (v, p.source)
            out["plugin|\(p.slug)"] = lead
        }
        return out.values.sorted { ($0.kind.rawValue, $0.slug) < ($1.kind.rawValue, $1.slug) }
    }

    static func feedVersion(_ xml: String) -> String? {
        captures(xml, #"<generator>https?://(?:www\.)?wordpress\.org/\?v=(\d+(?:\.\d+)+)"#).first?[1]
    }

    /// Plugin readme.txt: display name and version. "Stable tag: trunk" falls back to the newest changelog heading.
    static func readme(_ t: String) -> (name: String, version: String?)? {
        guard let title = captures(t, #"(?m)^\s*\x{FEFF}?===\s*(.+?)\s*===\s*$"#).first?[1],
              t.matches(#"(?im)^\s*(Stable tag|Contributors|Requires at least|Tested up to)\s*:"#) else { return nil }
        if let v = captures(t, #"(?im)^\s*Stable tag:\s*v?(\d+(?:\.\d+)*)"#).first?[1] { return (title, v) }
        guard let r = t.range(of: #"==\s*Changelog\s*=="#, options: [.regularExpression, .caseInsensitive]) else { return (title, nil) }
        let heads = captures(String(t[r.upperBound...]), #"(?im)^\s*=+\s*(?:version\s*)?v?(\d+(?:\.\d+)+)"#).map { $0[1] }
        return (title, heads.max { Versions.less($0, $1) })
    }

    /// Theme style.css header: display name, version, and the parent theme's folder for child themes.
    static func stylesheet(_ t: String) -> (name: String, version: String?, parent: String?)? {
        let head = String(t.prefix(8192))
        func field(_ k: String) -> String? { captures(head, #"(?im)^[\s*/@]*"# + k + #":[ \t]*([^\r\n]+)"#).first?[1].replacingOccurrences(of: "*/", with: "").trimmed }
        guard let name = field("Theme Name"), !name.isEmpty else { return nil }
        let v = field("Version").flatMap { captures($0, #"^v?(\d+(?:\.\d+)*)"#).first?[1] }
        return (name, v, field("Template").flatMap { $0.matches(#"^[A-Za-z0-9._\-]+$"#) ? $0 : nil })
    }

    /// Does a WPVulnerability "operator" cover this version? Entries without any bound only count when marked unfixed.
    static func affects(_ version: String, _ op: J) -> Bool {
        func bound(_ k: String) -> String? { op.has(k) && !op.s(k).isEmpty ? op.s(k) : nil }
        let lo = bound("min_version"), hi = bound("max_version")
        if lo == nil && hi == nil { return op.s("unfixed") == "1" }
        if let lo {
            if Versions.less(version, lo) { return false }
            if op.s("min_operator") == "gt" && !Versions.less(lo, version) { return false }
        }
        if let hi {
            switch op.s("max_operator") {
            case "lt": if !Versions.less(version, hi) { return false }
            case "eq": if Versions.less(version, hi) || Versions.less(hi, version) { return false }
            default: if Versions.less(hi, version) { return false }     // le
            }
        }
        return true
    }

    struct Vuln { var name: String; var cves: [String]; var severity: Severity; var fixed: String?; var link: String? }

    /// Vulnerabilities in a WPVulnerability response that affect `version`.
    static func vulnerabilities(_ data: J, version: String) -> [Vuln] {
        data.a("vulnerability").filter { affects(version, $0.d("operator")) }.map { v in
            let op = v.d("operator"), impact = v.d("impact")
            let score = ["cvss4", "cvss3", "cvss"].compactMap { Double(impact.d($0).s("score")) }.first { $0 > 0 }
            let sev: Severity = switch score { case .none: .medium; case .some(9...): .critical; case .some(7..<9): .high; case .some(4..<7): .medium; default: .low }
            let cves = v.a("source").flatMap { s in captures(s.s("id") + " " + s.s("name"), #"CVE-\d{4}-\d{4,}"#).map { $0[0] } }
            return Vuln(name: decodeEntities(v.s("name")), cves: Array(Set(cves)).sorted(), severity: sev,
                        fixed: op.s("max_operator") == "lt" && op.s("unfixed") != "1" ? op.str("max_version") : nil,
                        link: v.a("source").compactMap { $0.str("link") }.first)
        }.sorted { $0.severity < $1.severity }
    }

    static func decodeEntities(_ s: String) -> String {
        [("&#8211;", "–"), ("&#8217;", "’"), ("&#038;", "&"), ("&amp;", "&"), ("&#039;", "'"), ("&quot;", "\""), ("&lt;", "<"), ("&gt;", ">")]
            .reduce(s) { $0.replacingOccurrences(of: $1.0, with: $1.1) }
    }

    // MARK: discovery

    /// Plugins and themes on one WordPress site, with versions where they can be read.
    static func components(site: URL, http: HTTPClient, core knownCore: String? = nil, owns: @escaping (String) -> Bool) async -> [WPComponent] {
        guard let host = site.host?.lowercased() else { return [] }
        func body(_ r: HTTPResult) -> String { String(decoding: r.body.prefix(2_000_000), as: UTF8.self) }
        var home = await http.fetch(site, timeout: 12)
        if let st = home.status, (300...399).contains(st), let loc = home.headers["location"],
           let next = URL(string: loc, relativeTo: site)?.absoluteURL, next.host?.lowercased() == host {
            home = await http.fetch(next, timeout: 12)      // e.g. / -> /en/
        }
        guard home.status == 200 else { return [] }
        let html = body(home)
        let core = knownCore ?? Versions.fromResponse(headers: [:], body: html).first { $0.0 == "WordPress" }?.1

        // Plugins often load only on the pages that use them (contact form, shop), so read a few linked pages too.
        var pages: [URL] = [], seen: Set<String> = [home.url.path, site.path, "", "/"]
        for c in captures(html, #"(?i)<a\s[^>]*?href\s*=\s*["']([^"'#?]+)["']"#) {
            guard let u = URL(string: c[1], relativeTo: home.url)?.absoluteURL, u.host?.lowercased() == host, u.scheme == home.url.scheme,
                  !u.path.matches(#"(?i)/wp-(admin|login|content|includes|json)|/feed/?$|logout|\.[a-z0-9]{2,4}$"#),
                  seen.insert(u.path).inserted else { continue }
            pages.append(u)
        }
        let telling = #"(?i)contact|shop|store|product|cart|book|event|form|blog|news|gallery"#
        pages = Array((pages.filter { $0.path.matches(telling) } + pages.filter { !$0.path.matches(telling) }).prefix(6))

        var merged: [String: Lead] = [:]
        func merge(_ l: Lead) {
            let k = "\(l.kind.rawValue)|\(l.slug.lowercased())"
            guard var have = merged[k] else { merged[k] = l; return }
            if l.sure && !have.sure { have.sure = true; have.base = l.base; have.source = l.source }
            have.assetVersions += l.assetVersions
            have.printed = have.printed ?? l.printed
            merged[k] = have
        }
        leads(html: html, page: home.url, coreVersion: core, owns: owns).forEach(merge)
        for p in pages {
            let res = await http.fetch(p, timeout: 10)
            if res.status == 200 { leads(html: body(res), page: p, coreVersion: core, owns: owns).forEach(merge) }
        }
        let api = await http.fetch(site.appendingPathComponent("wp-json/"), timeout: 12)
        if api.status == 200, let j = try? JSONSerialization.jsonObject(with: api.body) as? J {
            for ns in j.strings("namespaces") {
                guard let slug = namespaces[String(ns.split(separator: "/").first ?? "")] else { continue }
                merge(Lead(kind: .plugin, slug: slug, base: site.appendingPathComponent("wp-content/plugins/\(slug)/"), sure: true, source: "REST API namespace \(ns)"))
            }
        }

        var out: [WPComponent] = [], queue = Array(merged.values).sorted { $0.slug < $1.slug }
        var parents = Set(queue.filter { $0.kind == .theme }.map { $0.slug.lowercased() })
        var budget = 80
        while !queue.isEmpty, budget > 0 {
            let l = queue.removeFirst()
            budget -= 1
            var name = l.slug, version: String?, source = l.source, confirmed = l.sure
            if l.kind == .plugin {
                for f in ["readme.txt", "README.txt"] {
                    let res = await http.fetch(l.base.appendingPathComponent(f), timeout: 10)
                    if res.status == 200, let r = readme(body(res)) {
                        (name, version, source, confirmed) = (r.name, r.version, r.version == nil ? source : f, true)
                        break
                    }
                    if res.status != 404 { break }
                }
            } else {
                let res = await http.fetch(l.base.appendingPathComponent("style.css"), timeout: 10)
                if res.status == 200, let s = stylesheet(body(res)) {
                    (name, version, source, confirmed) = (s.name, s.version, s.version == nil ? source : "style.css", true)
                    if let p = s.parent, parents.insert(p.lowercased()).inserted {
                        queue.append(Lead(kind: .theme, slug: p, base: l.base.deletingLastPathComponent().appendingPathComponent("\(p)/"), sure: true, source: "parent theme of \(s.name)"))
                    }
                }
            }
            guard confirmed else { continue }
            var exact = version != nil
            if let p = l.printed { (version, source, exact) = (p.0, p.1, true) }     // the running code's own word beats its readme
            if version == nil {
                // Most common ?ver= across the component's own assets
                let counts = Dictionary(grouping: l.assetVersions, by: { $0 }).mapValues { $0.count }
                if let best = counts.max(by: { ($0.value, $1.key) < ($1.value, $0.key) }) { (version, source, exact) = (best.key, "asset ?ver= parameter", false) }
            }
            out.append(WPComponent(kind: l.kind, slug: l.slug, name: decodeEntities(name), version: version, exact: exact, source: source, host: host))
        }
        return out.sorted { ($0.kind.rawValue, $0.slug) < ($1.kind.rawValue, $1.slug) }
    }

    // MARK: feeds

    /// WordPress.org answers closed and unknown plugins with an error status and a JSON body, so any status is read.
    static func directory(_ c: WPComponent) async -> J? {
        var u = URLComponents(string: "https://api.wordpress.org/\(c.kind.rawValue)s/info/1.2/")!
        u.queryItems = [URLQueryItem(name: "action", value: "\(c.kind.rawValue)_information"), URLQueryItem(name: "request[slug]", value: c.slug.lowercased())]
        if c.kind == .theme { u.queryItems?.append(URLQueryItem(name: "request[fields][last_updated]", value: "1")) }
        guard let url = u.url, let (d, resp) = try? await URLSession.shared.data(for: URLRequest(url: url, timeoutInterval: 25)),
              let st = (resp as? HTTPURLResponse)?.statusCode, st < 500, st != 429 else { return nil }
        if let j = try? JSONSerialization.jsonObject(with: d) as? J { return j }
        return st == 404 ? ["error": "not found"] : nil
    }

    static func advisories(_ c: WPComponent) async -> J? {
        guard let j = await Versions.getJSON("https://www.wpvulnerability.net/\(c.kind.rawValue)/\(c.slug.lowercased())/") as? J, j.s("error") == "0" else { return nil }
        return j.d("data")
    }

    // MARK: findings

    /// Findings for one component version (same version on several hosts is one finding). Returns a line for the inventory.
    static func judge(_ c: WPComponent, hosts: [String], vulnData: J?, dir: J?, exploited: [String: J], now: Date = Date(), r: Reporter) -> (line: String, bad: Bool, items: [Surface.Component]) {
        let res = "\(c.label) (\(c.kind.rawValue) \(c.slug)) on \(hosts.joined(separator: ", "))"
        let latest = dir?.str("version")
        let closed = dir?.s("error") == "closed" || dir?.b("closed") == true
        var bad = false
        var status: [String] = [], advisoryLines: [String] = [], worst: Severity?

        if let v = c.version, let data = vulnData {
            let hits = vulnerabilities(data, version: v)
            if !hits.isEmpty {
                bad = true
                status.append("\(hits.count) known vulnerabilit\(hits.count == 1 ? "y" : "ies")")
                let kev = Array(Set(hits.flatMap { $0.cves }.filter { exploited[$0] != nil })).sorted()
                var sev: Severity = kev.isEmpty ? hits[0].severity : .critical
                if !c.exact { sev = max(sev, .medium) }        // a guessed version never raises more than medium
                let unfixed = hits.contains { $0.fixed == nil }
                let target = (hits.compactMap { $0.fixed } + [latest].compactMap { $0 }).max { Versions.less($0, $1) }
                let lines = hits.map { h in
                    "\(h.cves.first.map { $0 + " " } ?? "")[\(h.severity.label.lowercased())\(h.cves.contains { exploited[$0] != nil } ? ", EXPLOITED IN THE WILD" : "")]: \(h.name.prefix(120))\(h.fixed.map { " - fixed in \($0)" } ?? "")"
                }
                (advisoryLines, worst) = (lines, sev)
                let title = !c.exact ? "\(c.name) looks like \(v), which has known vulnerabilities"
                    : kev.isEmpty ? "\(c.name) \(v) has \(hits.count) known vulnerabilit\(hits.count == 1 ? "y" : "ies")"
                    : "\(c.name) \(v) has a vulnerability that attackers are actively exploiting"
                r.add(Finding(kev.isEmpty || !c.exact ? "recon.version.vuln" : "recon.version.exploited", title, sev, .attack, resource: res,
                              evidence: (c.exact ? "" : "The version is a guess from asset URLs. Check it under Dashboard → Plugins before acting.\n")
                                + lines.prefix(8).joined(separator: "\n") + (lines.count > 8 ? "\n…and \(lines.count - 8) more" : ""),
                              fix: closed ? "WordPress.org has withdrawn this \(c.kind.rawValue), so no update is coming. Delete it (deactivating leaves its files reachable) and switch to a maintained alternative."
                                : (target.map { "Update the \(c.name) \(c.kind.rawValue) to \($0) or later and turn on auto-updates for it." } ?? "Update the \(c.name) \(c.kind.rawValue), or delete it if its vendor has no fix.")
                                + (unfixed ? " At least one of these has no fixed version listed: check with the vendor, and delete the \(c.kind.rawValue) if it stays unpatched." : ""),
                              refs: kev.isEmpty ? [hits[0].link ?? "https://www.wpvulnerability.com/"] : ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
                              path: [PathStep("Read the version", "\(c.name) \(v) from its \(c.source)"), PathStep("Match public advisories", "\(hits.count) affect \(v)")]
                                + (kev.isEmpty ? [] : [PathStep("Known exploited", kev.prefix(3).joined(separator: ", "))])))
            }
        }

        if closed {
            let reason = dir?.str("reason_text") ?? "", security = (dir?.s("reason") ?? "").contains("security")
            status.append("withdrawn from WordPress.org" + (reason.isEmpty ? "" : " (\(reason))"))
            bad = true
            r.add(Finding("recon.wordpress.closed", "\(c.name) was withdrawn from WordPress.org", security ? .high : .medium, .exposure, resource: res,
                          evidence: [reason.isEmpty ? nil : "Reason: \(reason)", dir?.str("closed_date").map { "Closed on \($0)" }].compactMap { $0 }.joined(separator: "\n"),
                          fix: "A withdrawn \(c.kind.rawValue) gets no more updates, and WordPress doesn't warn you. Delete it and use a maintained alternative.",
                          refs: ["https://wordpress.org/\(c.kind.rawValue)s/\(c.slug.lowercased())/"]))
        } else if let latest {
            if let v = c.version, Versions.less(v, latest) {
                status.append("latest is \(latest)")
                if !bad && c.exact {
                    r.add(Finding("recon.version.outdated", "\(c.name) \(v) is out of date", .low, .exposure, resource: res,
                                  evidence: "Latest is \(latest)", fix: "Update the \(c.name) \(c.kind.rawValue) and turn on auto-updates for it."))
                }
                bad = true
            } else if c.version != nil { status.append("up to date") }
            let df = DateFormatter(); df.dateFormat = "yyyy-MM-dd"; df.locale = Locale(identifier: "en_US_POSIX")
            if let d = dir?.str("last_updated").flatMap({ df.date(from: String($0.prefix(10))) }), now.timeIntervalSince(d) > 2 * 365 * 86400 {
                status.append("last updated \(df.string(from: d))")
                bad = true
                r.add(Finding("recon.wordpress.abandoned", "\(c.name) hasn't been updated in over two years", .low, .exposure, resource: res,
                              evidence: "Last release: \(df.string(from: d))",
                              fix: "Abandoned \(c.kind.rawValue)s don't get security fixes. Plan to replace it."))
            }
        } else if dir != nil {
            status.append("not on WordPress.org (premium or custom)")
        }
        if c.version == nil {
            let known = vulnData?.a("vulnerability").count ?? 0
            status.append("version not visible" + (known > 0 ? "; \(known) vulnerabilit\(known == 1 ? "y" : "ies") on record across all versions" : ""))
        }
        if vulnData == nil { status.append("vulnerability feed unavailable") }
        if dir == nil { status.append("WordPress.org unavailable") }
        let items = hosts.map {
            Surface.Component(host: $0, kind: c.kind.rawValue, slug: c.slug, name: c.name, version: c.version, exact: c.exact, latest: closed ? nil : latest,
                              worst: worst, vulnerabilities: advisoryLines, note: status.filter { !$0.hasSuffix("known vulnerability") && !$0.hasSuffix("known vulnerabilities") && !$0.hasPrefix("latest is") }.joined(separator: "; "))
        }
        return ("\(c.kind == .theme ? "Theme" : "Plugin"): \(c.label) - \(status.joined(separator: "; "))\(c.version == nil ? "" : " [\(c.source)]")", bad, items)
    }

    static func check(_ found: [WPComponent], exploited: [String: J], r: Reporter) async -> [Surface.Component] {
        guard !found.isEmpty else { return [] }
        final class Feeds: @unchecked Sendable {
            let lock = NSLock(); var data: [String: (J?, J?)] = [:]
            func put(_ k: String, _ v: (J?, J?)) { lock.lock(); data[k] = v; lock.unlock() }
        }
        func key(_ c: WPComponent) -> String { "\(c.kind.rawValue)|\(c.slug.lowercased())" }
        let feeds = Feeds()
        let unique = Dictionary(found.map { (key($0), $0) }, uniquingKeysWith: { a, _ in a })
        await forEachConcurrently(Array(unique.values), limit: 4) { c in
            async let v = advisories(c), d = directory(c)
            feeds.put(key(c), (await v, await d))
        }
        var items: [Surface.Component] = []
        var lines: [String: [String]] = [:], bad = Set<String>(), blind = Set<String>()
        let groups = Dictionary(grouping: found) { "\(key($0))|\($0.version ?? "")|\($0.exact)" }
        for (_, g) in groups.sorted(by: { $0.key < $1.key }) {
            let c = g[0], hosts = Array(Set(g.map { $0.host })).sorted(), f = feeds.data[key(c)] ?? (nil, nil)
            let verdict = judge(c, hosts: hosts, vulnData: f.0, dir: f.1, exploited: exploited, r: r)
            items += verdict.items
            for h in hosts {
                lines[h, default: []].append(verdict.line)
                if verdict.bad { bad.insert(h) }
                if c.version == nil || !c.exact || f.0 == nil || f.1 == nil { blind.insert(h) }
            }
        }
        for (h, l) in lines.sorted(by: { $0.key < $1.key }) {
            let plugins = l.filter { $0.hasPrefix("Plugin") }.count, themes = l.count - plugins
            r.add(Finding("recon.wordpress.inventory", "\(plugins) WordPress plugin\(plugins == 1 ? "" : "s") and \(themes) theme\(themes == 1 ? "" : "s") visible on \(h)", .info, .exposure, resource: h,
                          evidence: l.joined(separator: "\n"),
                          fix: "This is what an attacker sees. Delete plugins and themes you don't use. Plugins that leave no trace on public pages aren't listed here, so compare with Dashboard → Plugins."))
            if !bad.contains(h) && !blind.contains(h) {
                r.add(Finding("recon.wordpress.ok", "Visible WordPress plugins and themes on \(h) are up to date with no known vulnerabilities", .pass, .exposure, resource: h))
            }
        }
        return items
    }
}

extension Discovery {
    /// Plugins and themes on every WordPress host found.
    func wordPressComponents() async {
        let hosts = ctx.locked { ctx.hosts.values.filter { $0.services.contains("WordPress") && $0.status != nil }.map { $0.name } }.sorted().prefix(8)
        guard !hosts.isEmpty else { return }
        await forEachConcurrently(Array(hosts), limit: 3) { [self] h in
            guard !r.cancelled, let site = URL(string: ctx.origin(h) + "/") else { return }
            var core = ctx.locked { ctx.versions["WordPress|\(h)"]?.version }
            if core == nil {        // the RSS feed often still names the version when the pages don't
                let feed = await http.fetch(site.appendingPathComponent("feed/"), timeout: 12)
                if feed.status == 200, let v = WPScan.feedVersion(feed.text) { ctx.addVersion("WordPress", v, host: h, source: "RSS feed generator tag"); core = v }
            }
            let found = await WPScan.components(site: site, http: http, core: core, owns: { self.ctx.owns($0) })
            ctx.addComponents(found)
            note("WordPress: \(found.filter { $0.kind == .plugin }.count) plugins and \(found.filter { $0.kind == .theme }.count) themes on \(h)")
        }
    }
}
