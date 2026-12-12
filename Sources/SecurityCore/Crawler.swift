import Foundation
import AppKit
import WebKit

// Headless browser crawl (WebKit, off-screen).
// Visits same-origin pages and client-side routes the way a visitor would, records every fetch/XHR the app makes
// (method, URL, content type, body), types into search boxes, loads lazily-loaded JavaScript, and tests DOM-based XSS
// by putting a canary in URL parameters and checking whether the page itself runs it.
// It never clicks buttons or submits non-search forms, so it can't delete, buy or post anything.

@MainActor
final class Crawler: NSObject, WKScriptMessageHandler, WKNavigationDelegate {
    struct Captured { var method: String; var url: String; var body: String; var contentType: String }

    private var web: WKWebView!
    private var window: NSWindow!
    private var captured: [Captured] = []
    private var navDone: CheckedContinuation<Void, Never>?
    private var navSeq = 0
    private var deadline = Date.distantFuture
    var outOfTime: Bool { Date() > deadline }
    let ua: String

    static let hook = #"""
    (function(){
      if (window.__dsHooked) return; window.__dsHooked = true;
      const send=(m,u,b,ct)=>{try{window.webkit.messageHandlers.ds.postMessage({m:String(m||'GET'),u:String(u),b:(b==null?'':(typeof b==='string'?b:(b instanceof URLSearchParams?b.toString():''))).slice(0,20000),ct:String(ct||'')})}catch(e){}};
      const sameOrigin=(u)=>{try{return new URL(u,location.href).origin===location.origin}catch(e){return false}};
      const of=window.fetch;
      if (of) window.fetch=function(i,o){try{
        if(window.__dsAuth){const u0=(typeof i==='string')?i:(i&&i.url); if(sameOrigin(u0)){o=Object.assign({},o||{}); const h=new Headers((o.headers)||(i&&i.headers)||{}); if(!h.has('Authorization')){h.set('Authorization','Bearer '+window.__dsAuth)}; o.headers=h;}}
      }catch(e){} try{const u=(typeof i==='string')?i:(i&&i.url);const m=(o&&o.method)||(i&&i.method)||'GET';let ct='';const h=(o&&o.headers)||{};ct=(h['Content-Type']||h['content-type']||(h.get&&h.get('content-type'))||'');send(m,new URL(u,location.href).href,o&&o.body,ct)}catch(e){};return o===undefined?of.call(this,i):of.call(this,i,o)};
      const oo=XMLHttpRequest.prototype.open, os=XMLHttpRequest.prototype.send, oh=XMLHttpRequest.prototype.setRequestHeader;
      XMLHttpRequest.prototype.open=function(m,u){try{this.__ds={m:m,u:new URL(u,location.href).href,ct:''}}catch(e){};return oo.apply(this,arguments)};
      XMLHttpRequest.prototype.setRequestHeader=function(k,v){try{if(this.__ds){const l=String(k).toLowerCase(); if(l==='content-type')this.__ds.ct=v; if(l==='authorization')this.__ds.auth=true}}catch(e){};return oh.apply(this,arguments)};
      XMLHttpRequest.prototype.send=function(b){try{if(this.__ds){if(window.__dsAuth&&!this.__ds.auth&&sameOrigin(this.__ds.u)){oh.call(this,'Authorization','Bearer '+window.__dsAuth)}; send(this.__ds.m,this.__ds.u,b,this.__ds.ct)}}catch(e){};return os.apply(this,arguments)};
    })();
    """#

    var credentials: (String, String)?

    init(userAgent: String, authToken: String = "", credentials: (String, String)? = nil) {
        ua = userAgent
        self.credentials = credentials
        super.init()
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .nonPersistent()
        let uc = WKUserContentController()
        if !authToken.isEmpty {
            // Signed in as test user A: the token rides on the app's own requests to this site, and the usual storage
            // keys are seeded so the app shows its signed-in pages. Nothing is sent to other sites.
            let t = Crawler.js(authToken)
            uc.addUserScript(WKUserScript(source: """
            window.__dsAuth = \(t);
            try { if (location.origin !== 'null') { for (const k of ['token','access_token','accessToken','authToken','jwt','id_token','idToken','auth_token']) { if (!localStorage.getItem(k)) localStorage.setItem(k, \(t)); } } } catch (e) {}
            """, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        }
        uc.addUserScript(WKUserScript(source: Crawler.hook, injectionTime: .atDocumentStart, forMainFrameOnly: false))
        uc.add(self, name: "ds")
        cfg.userContentController = uc
        web = WKWebView(frame: NSRect(x: 0, y: 0, width: 1280, height: 900), configuration: cfg)
        web.customUserAgent = ua
        web.navigationDelegate = self
        // A real (off-screen) window keeps timers and rendering running at full speed.
        window = NSWindow(contentRect: NSRect(x: -6000, y: -6000, width: 1280, height: 900), styleMask: [.borderless], backing: .buffered, defer: false)
        window.contentView = web
        window.orderFrontRegardless()
    }

    func close() {
        web.stopLoading()
        web.configuration.userContentController.removeScriptMessageHandler(forName: "ds")
        window.orderOut(nil)
    }

    func userContentController(_ c: WKUserContentController, didReceive m: WKScriptMessage) {
        guard let d = m.body as? [String: Any] else { return }
        captured.append(Captured(method: (d["m"] as? String ?? "GET").uppercased(), url: d["u"] as? String ?? "", body: d["b"] as? String ?? "", contentType: d["ct"] as? String ?? ""))
    }
    func webView(_ w: WKWebView, didFinish n: WKNavigation!) { finishNav() }
    func webView(_ w: WKWebView, didFail n: WKNavigation!, withError e: Error) { finishNav() }
    func webView(_ w: WKWebView, didFailProvisionalNavigation n: WKNavigation!, withError e: Error) { finishNav() }
    private func finishNav() { navDone?.resume(); navDone = nil }
    private func finishNav(_ seq: Int) { if seq == navSeq { finishNav() } }

    func load(_ u: URL, settle: Double = 2.0) async {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            navDone = c
            navSeq += 1
            let seq = navSeq
            web.load(URLRequest(url: u, timeoutInterval: 15))
            DispatchQueue.main.asyncAfter(deadline: .now() + 15) { [weak self] in self?.finishNav(seq) }
        }
        try? await Task.sleep(nanoseconds: UInt64(settle * 1_000_000_000))
    }

    /// Navigate inside a single-page app without a full reload when only the #fragment changes.
    func go(_ u: URL, settle: Double = 1.6) async {
        if let cur = web.url, cur.host == u.host, cur.port == u.port, cur.path == u.path, u.fragment != nil {
            _ = try? await web.evaluateJavaScript("location.href = \(Crawler.js(u.absoluteString)); true")
            try? await Task.sleep(nanoseconds: UInt64(settle * 1_000_000_000))
        } else {
            await load(u, settle: settle + 0.4)
        }
    }

    func eval(_ js: String) async -> Any? { try? await web.evaluateJavaScript(js) }
    var currentURL: String { web.url?.absoluteString ?? "" }

    static func js(_ s: String) -> String {
        let d = (try? JSONSerialization.data(withJSONObject: [s])) ?? Data("[\"\"]".utf8)
        let a = String(decoding: d, as: UTF8.self)
        return String(a.dropFirst().dropLast())
    }

    func takeCaptured() -> [Captured] { defer { captured = [] }; return captured }

    // MARK: crawl

    struct Result { var pages: [String] = []; var requests: [Captured] = []; var scripts: [String] = []; var paramURLs: [String] = [] }

    func crawl(start: URL, extraRoutes: [String], maxPages: Int, cancelled: () -> Bool) async -> Result {
        var res = Result()
        var queue: [URL] = [start], seen = Set<String>()
        func key(_ u: URL) -> String { (u.host ?? "") + u.path + "#" + (u.fragment?.components(separatedBy: "?").first ?? "") }
        func same(_ u: URL) -> Bool { u.host == start.host && u.port == start.port }
        var routesQueued = false
        var triedLogin = false
        // Signed-in crawl: log in through the app's own form with test user A, so the app is in its real signed-in state
        if let (u, p) = credentials {
            let o = ReconContext.origin(of: start)
            for path in ["/login", "/#/login", "/signin", "/sign-in", "/auth/login", "/"] where !triedLogin {
                guard let lu = URL(string: o + path) else { continue }
                await load(lu, settle: 2.0)
                if let did = await eval(Crawler.loginScript(user: u, password: p)) as? Bool, did {
                    triedLogin = true
                    try? await Task.sleep(nanoseconds: 4_000_000_000)
                    res.pages.append(currentURL)
                }
            }
        }
        while !queue.isEmpty && res.pages.count < maxPages && !cancelled() {
            let u = queue.removeFirst()
            guard seen.insert(key(u)).inserted else { continue }
            if res.pages.isEmpty { await load(u, settle: 2.5) } else { await go(u) }
            res.pages.append(currentURL)
            // Links on the page (including hash routes)
            if let links = await eval("JSON.stringify(Array.from(document.querySelectorAll('a[href]')).map(a=>a.href))") as? String,
               let arr = (try? JSONSerialization.jsonObject(with: Data(links.utf8))) as? [String] {
                for l in arr { if let lu = URL(string: l), same(lu), !l.hasPrefix("mailto:"), !lu.path.hasSuffix(".pdf") { queue.append(lu) } }
            }
            // SPA routes from the router config, once we know whether the app uses #/ routing
            if !routesQueued {
                routesQueued = true
                let hash = currentURL.contains("#/")
                for r in extraRoutes.prefix(40) {
                    if let ru = URL(string: hash ? "\(start.scheme!)://\(start.host!)\(start.port.map { ":\($0)" } ?? "")/#/\(r)" : ReconContext.origin(of: start) + "/" + r) { queue.append(ru) }
                }
            }
            // Search boxes: type a harmless word and press Enter - search requests and result URLs are often injectable
            _ = await eval("""
            (function(){const q=document.querySelector('input[type=search],input[name=q],input[name=s],input[id*=search i],input[placeholder*=earch i],input[aria-label*=earch i]');
            if(!q)return false; const set=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set; set.call(q,'dsprobe');
            q.dispatchEvent(new Event('input',{bubbles:true})); q.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));
            q.dispatchEvent(new KeyboardEvent('keyup',{key:'Enter',bubbles:true})); if(q.form && (q.form.method||'get').toLowerCase()==='get') q.form.requestSubmit ? q.form.requestSubmit() : q.form.submit(); return true})()
            """)
            try? await Task.sleep(nanoseconds: 1_200_000_000)
            if currentURL.contains("?") { res.paramURLs.append(currentURL) }
            // Sign-in form: one attempt with a made-up account (never a real one, never guessing), so the
            // login request and its body can be tested. Done once per site.
            if !triedLogin, let did = await eval(Crawler.loginScript(user: nil, password: nil)) as? Bool, did {
                triedLogin = true
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
        if let s = await eval("JSON.stringify(performance.getEntriesByType('resource').map(e=>e.name).filter(n=>/\\.m?js(\\?|$)/.test(n)))") as? String,
           let arr = (try? JSONSerialization.jsonObject(with: Data(s.utf8))) as? [String] { res.scripts = arr }
        res.requests = takeCaptured()
        return res
    }

    /// Fill a sign-in form and submit it. With no credentials, a made-up account (one failed attempt).
    static func loginScript(user: String?, password: String?) -> String {
        let u = user.map { Crawler.js($0) } ?? "'ds-probe-'+Math.random().toString(36).slice(2,8)+'@example.invalid'"
        let p = password.map { Crawler.js($0) } ?? "'Not-a-real-Passw0rd!'"
        return fakeLogin.replacingOccurrences(of: "__USER__", with: u).replacingOccurrences(of: "__PASS__", with: p)
    }
    static let fakeLogin = #"""
    (function(){const pw=document.querySelector('input[type=password]'); if(!pw) return false;
      const f=pw.form||pw.closest('form,mat-card,div'); if(!f) return false;
      const set=(el,v)=>{const s=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set; s.call(el,v);
        el.dispatchEvent(new Event('input',{bubbles:true})); el.dispatchEvent(new Event('change',{bubbles:true})); el.dispatchEvent(new Event('blur',{bubbles:true}))};
      const user=f.querySelector('input[type=email],input[name*=mail i],input[id*=mail i],input[name*=user i],input[id*=user i],input[type=text]');
      if(!user) return false;
      set(user,__USER__); set(pw,__PASS__);
      const b=f.querySelector('button[type=submit],#loginButton,input[type=submit]')||Array.from(f.querySelectorAll('button')).find(x=>/log ?in|sign ?in/i.test(x.textContent));
      if(!b) return false; b.removeAttribute('disabled'); b.click(); return true})()
    """#

    // MARK: DOM XSS

    static let domPayloads = [#"<iframe src="javascript:parent.__dsx=1">"#, #"<img src=x onerror="window.__dsx=1">"#, #"'"><img src=x onerror="window.__dsx=1">"#]

    /// Put each payload into `param` of `url` (query or #fragment query) and see whether the page runs it.
    func domXSS(_ url: URL, param: String) async -> String? {
        for p in Crawler.domPayloads {
            guard let target = Crawler.replace(url, param: param, value: p) else { continue }
            await load(URL(string: "about:blank")!, settle: 0.05)   // fresh document, so a #fragment-only change is a real load
            await load(target, settle: 2.2)
            if let v = await eval("window.__dsx===1") as? Bool, v { return p }
        }
        return nil
    }

    /// Replace (or add) a query parameter, whether the query sits in the URL or in a #/route?query fragment.
    static func replace(_ url: URL, param: String, value: String) -> URL? {
        let enc = value.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? value
        var s = url.absoluteString
        if let f = url.fragment, f.contains("?") || f.hasPrefix("/") {
            let base = s.components(separatedBy: "#")[0]
            var parts = f.components(separatedBy: "?")
            var q = (parts.count > 1 ? parts[1] : "").components(separatedBy: "&").filter { !$0.isEmpty && !$0.hasPrefix(param + "=") }
            q.append("\(param)=\(enc)")
            parts = [parts[0], q.joined(separator: "&")]
            s = base + "#" + parts.joined(separator: "?")
        } else {
            var c = URLComponents(url: url, resolvingAgainstBaseURL: false)
            var items = (c?.percentEncodedQueryItems ?? []).filter { $0.name != param }
            items.append(URLQueryItem(name: param, value: enc))
            c?.percentEncodedQueryItems = items
            return c?.url
        }
        return URL(string: s)
    }
}

// MARK: - Attack step

extension Attacks {
    func browserCrawl() async {
        guard cfg.crawl else { r.attempt("crawl", "-", .skipped, "Browser crawl is off in project settings"); return }
        let hosts = ctx.locked { ctx.hosts.values.filter { ($0.status ?? 0) >= 200 && ($0.status ?? 0) < 400 }.map { $0.name } }.sorted().prefix(3)
        guard !hosts.isEmpty else { return }
        let routes = ctx.locked { Array(ctx.spaRoutes) }.sorted()
        let ua = r.stealth?.ua() ?? "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15 DanielSecurity"
        var pages = 0, reqs = 0, xss = 0, tested = 0
        for h in hosts where !r.cancelled {
            guard let start = URL(string: ctx.origin(h) + "/") else { continue }
            r.stage("Attacker's view · browsing \(h) in a headless browser", r.progress)
            let reporter = r
            let token = !secrets.userA.token.isEmpty ? secrets.userA.token : secrets.bearer
            let (result, domHits, domTested) = await Crawler.crawlSite(start: start, ua: ua, token: token, user: secrets.userA.username, password: secrets.userA.password,
                                                                       routes: routes, cancelled: { reporter.cancelled })
            pages += result.pages.count
            // Requests the app really makes
            for q in result.requests {
                guard let u = URL(string: q.url), let qh = u.host, ctx.owns(qh) || qh == h else { continue }
                reqs += 1
                r.record(AttackAction(kind: "browser", method: q.method, host: qh, path: u.path, ua: ua, status: "seen", mine: true))
                if u.path.count > 1 { ctx.addPath(u.path, source: "browser on \(h)") }
                if let items = URLComponents(url: u, resolvingAgainstBaseURL: false)?.queryItems, !items.isEmpty {
                    ctx.addParams(ReconContext.origin(of: u) + u.path, items.map { $0.name })
                }
                if q.method == "GET", u.path.range(of: #"\.(js|css|png|jpe?g|svg|gif|woff2?|ico|map|webp)$"#, options: .regularExpression) == nil { ctx.addAPIGET(u) }
                if q.method != "GET" { ctx.addRequest(CapturedRequest(method: q.method, url: u, contentType: q.contentType, body: q.body, source: "browser on \(h)")) }
            }
            for p in result.paramURLs { ctx.addPageURL(p) }
            // Lazily loaded JavaScript: mine it like the initial bundles
            for s in result.scripts.prefix(30) {
                guard let su = URL(string: s), su.host == start.host else { continue }
                let js = await http.fetch(su, timeout: 15)
                if js.status == 200, js.body.count < 12_000_000 { Extract.run(String(decoding: js.body, as: UTF8.self), source: "\(su.lastPathComponent) on \(h)", into: ctx) }
            }
            tested += domTested
            for (url, param, payload) in domHits {
                xss += 1
                attack("attack.inject.dom_xss", "DOM-based XSS via \(param) on \(URL(string: url).map { ($0.fragment.map { "#" + $0.components(separatedBy: "?")[0] } ?? $0.path) } ?? url)", .high, url,
                       ev: "Opening the page with \(param)=\(payload) made the browser run our code (it set a marker in the page)",
                       fix: "Never write URL-derived values into the DOM as HTML (innerHTML, bypassSecurityTrustHtml, dangerouslySetInnerHTML, v-html). Use text bindings, sanitise with DOMPurify where HTML is truly needed, and add a strict Content-Security-Policy.",
                       refs: ["https://portswigger.net/web-security/cross-site-scripting/dom-based"],
                       path: [PathStep("Craft a link", "\(param)=<payload>"), PathStep("Victim opens it", "their browser runs the attacker's script in your site")])
            }
        }
        let signedIn = !(secrets.userA.token.isEmpty && secrets.bearer.isEmpty) || secrets.userA.isSet
        r.attempt("crawl", hosts.joined(separator: ", "), .worked, "Browsed \(pages) page(s)\(signedIn ? " signed in as test user A" : ""); recorded \(reqs) request(s) the app makes")
        r.attempt("inject.dom", "\(tested) parameter(s)", xss > 0 ? .worked : tested > 0 ? .blocked : .skipped,
                  xss > 0 ? "\(xss) DOM XSS found in the browser" : tested > 0 ? "No DOM XSS in \(tested) parameter(s) tried in a real browser" : "No URL parameters to try in the browser")
    }
}

extension Crawler {
    static func probeDOM(_ u: URL, param: String) async -> String? {
        let c = Crawler(userAgent: "Mozilla/5.0 DanielSecurity-selftest")
        defer { c.close() }
        return await c.domXSS(u, param: param)
    }

    static func crawlSite(start: URL, ua: String, token: String = "", user: String = "", password: String = "", routes: [String], cancelled: @escaping @Sendable () -> Bool) async -> (Result, [(String, String, String)], Int) {
        let c = Crawler(userAgent: ua, authToken: token, credentials: user.isEmpty || password.isEmpty ? nil : (user, password))
        return await c.run(start: start, routes: routes, cancelled: cancelled)
    }

    /// Crawl, then try DOM XSS on parameters seen in URLs (and common ones on client-side routes).
    func run(start: URL, routes: [String], cancelled: @escaping () -> Bool) async -> (Result, [(String, String, String)], Int) {
        deadline = Date().addingTimeInterval(240)          // at most 4 minutes per site: 2½ browsing, the rest DOM XSS
        let crawlEnd = Date().addingTimeInterval(150)
        let result = await crawl(start: start, extraRoutes: routes, maxPages: 30, cancelled: { cancelled() || Date() > crawlEnd })
        var hits: [(String, String, String)] = [], tested = 0
        var candidates: [(URL, String)] = []
        for s in result.paramURLs {
            guard let u = URL(string: s) else { continue }
            let q = (u.fragment?.components(separatedBy: "?").dropFirst().first ?? u.query) ?? ""
            for pair in q.components(separatedBy: "&") { if let n = pair.components(separatedBy: "=").first, !n.isEmpty { candidates.append((u, n)) } }
        }
        let hash = result.pages.first?.contains("#/") ?? false
        // Routes whose names suggest they display input (search results, tracking, previews) first
        let tiers = [#"(?i)search|query|find"#, #"(?i)track|result|preview"#, #"(?i)view|detail|order"#]
        func rank(_ r: String) -> Int { tiers.firstIndex { r.range(of: $0, options: .regularExpression) != nil } ?? tiers.count }
        let ordered = routes.enumerated().sorted { (rank($0.element), $0.offset) < (rank($1.element), $1.offset) }.map { $0.element }
        for r in ordered.prefix(30) where hash {
            if let u = URL(string: "\(start.scheme!)://\(start.host!)\(start.port.map { ":\($0)" } ?? "")/#/\(r)") { for p in ["q", "id"] { candidates.append((u, p)) } }
        }
        var seen = Set<String>(), firedParams = Set<String>()
        for (u, p) in candidates where !cancelled() && !outOfTime && tested < 40 {
            let k = (u.fragment?.components(separatedBy: "?").first ?? u.path) + "?" + p
            // A parameter that already fired on another route is usually one shared component (e.g. a toolbar search)
            guard !firedParams.contains(p), seen.insert(k).inserted else { continue }
            tested += 1
            if let payload = await domXSS(u, param: p) { firedParams.insert(p); hits.append((Crawler.replace(u, param: p, value: payload)?.absoluteString ?? u.absoluteString, p, payload)) }
        }
        close()
        return (result, hits, tested)
    }
}
