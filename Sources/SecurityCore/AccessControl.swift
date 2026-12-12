import Foundation

// Authorization depth (OWASP API1 BOLA, API3 BOPLA / mass assignment, API5 BFLA):
//   - anonymous: classic 403 bypasses on routes that require login - path variants, HEAD, rewrite headers
//   - two test users: an access matrix (anonymous / A / B) over every route, function-level checks on
//     privileged routes, predictable IDs
//   - mass assignment writes to the test user's own profile, so it runs only against a staging copy

extension Attacks {
    /// Read-only 403/401 bypass attempts against routes that require login.
    func accessBypasses() async {
        let targets = Array(protectedRoutes.prefix(15))
        guard !targets.isEmpty else {
            r.attempt("authz.bypass", "-", .skipped, "No login-protected routes were found to try bypasses on")
            return
        }
        var tried = 0, bypassed = 0
        for u in targets where !r.cancelled {
            guard let host = u.host else { continue }
            let path = u.path.isEmpty ? "/" : u.path
            let scheme = u.scheme ?? "https"
            let root = "\(scheme)://\(host)" + (u.port.map { ":\($0)" } ?? "")
            let denied = await http.fetch(u, timeout: 10)
            guard let dst = denied.status, dst == 401 || dst == 403 else { continue }
            var variants: [(String, URL?, [String: String], String)] = []   // (label, url, headers, method)
            let trimmed = path.hasSuffix("/") ? String(path.dropLast()) : path
            for (label, v) in [("trailing slash", trimmed + "/"), ("upper-case", path.uppercased()), ("semicolon", trimmed + ";"),
                               ("double slash", "/" + path), ("dot segment", "/." + path), ("encoded slash", "/" + String(trimmed.dropFirst()).replacingOccurrences(of: "/", with: "%2f")),
                               ("JSON extension", trimmed + ".json"), ("trailing %20", trimmed + "%20"), ("trailing ..;/", trimmed + "/..;/")] where v != path {
                variants.append((label, URL(string: root + v), [:], "GET"))
            }
            variants.append(("HEAD instead of GET", u, [:], "HEAD"))
            variants.append(("X-Original-URL rewrite", URL(string: root + "/"), ["X-Original-URL": path, "X-Rewrite-URL": path], "GET"))
            variants.append(("internal-IP headers", u, ["X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1", "X-Client-IP": "127.0.0.1"], "GET"))
            for (label, vu, headers, method) in variants {
                guard let vu, budget() else { continue }
                tried += 1
                let res = await http.fetch(vu, method: method, headers: headers, timeout: 10)
                guard let st = res.status, (200...299).contains(st) else { continue }
                // A 200 only counts if it isn't the same generic page the root or a 404 returns.
                if method == "HEAD" {
                    guard (res.headers["content-length"].flatMap(Int.init) ?? 0) > 0 else { continue }
                } else {
                    guard let j = parseJSON(res.text), !(j is NSNull) else { continue }   // a real API payload, not an HTML catch-all
                    let (keys, _) = Attacks.shape(j)
                    if keys.contains(where: { ["message", "error", "errors"].contains($0.lowercased()) }) && keys.count <= 3 { continue }
                }
                bypassed += 1
                attack("attack.authz.bypass", "Login check bypassed on \(path) (\(label))", .critical, vu.absoluteString,
                       ev: "\(path) → HTTP \(dst) without login; the \(label) variant → HTTP \(st) with data",
                       fix: "Authorize in the handler (or a middleware that sees the normalised path), not in a path-matching rule at the edge. Normalise paths once (case, slashes, ;, %2f, ..) before routing and authorization, and treat HEAD like GET.",
                       refs: ["https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"],
                       path: [PathStep("Request \(path) without login", "HTTP \(dst)"), PathStep("Request it as: \(label)", "HTTP \(st) - the check is skipped")])
                break
            }
        }
        r.attempt("authz.bypass", "\(targets.count) protected routes", bypassed > 0 ? .worked : .blocked,
                  bypassed > 0 ? "\(bypassed) protected route(s) answered through a path or header variant"
                               : "\(tried) bypass variants (path tricks, HEAD, rewrite and internal-IP headers) on \(targets.count) protected routes were all refused")
    }
}

extension TestAccounts {
    /// Is `id` present as an actual value? Short or numeric IDs must appear as a JSON value ("id": 27),
    /// so a 7 inside a timestamp or price doesn't count.
    static func hasID(_ text: String, _ id: String) -> Bool {
        guard id.count >= 2 else { return false }
        if id.count >= 6 && id.range(of: #"^\d+$"#, options: .regularExpression) == nil { return text.contains(id) }
        let e = NSRegularExpression.escapedPattern(for: id)
        return text.range(of: #"[:\[,]\s*"?\#(e)"?\s*[,}\]]"#, options: .regularExpression) != nil
    }

    func fetchAs(_ u: URL, _ s: Session?, method: String = "GET", body: Data? = nil) async -> HTTPResult {
        var headers: [String: String] = [:]
        if let s { headers["Authorization"] = "Bearer \(s.idToken.isEmpty ? s.access : s.idToken)" }
        if body != nil { headers["Content-Type"] = "application/json" }
        if let body, method != "GET" {
            var req = URLRequest(url: u, timeoutInterval: 12)
            req.httpMethod = method
            for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
            if let ua = a.r.stealth?.ua() { req.setValue(ua, forHTTPHeaderField: "User-Agent") }
            req.httpBody = body
            a.rec("http", method, u.host ?? "", u.path, "sent")
            guard let (d, resp) = try? await URLSession.shared.data(for: req) else { return HTTPResult(status: nil, headers: [:], body: Data(), error: "failed", url: u) }
            return HTTPResult(status: (resp as? HTTPURLResponse)?.statusCode, headers: [:], body: d, error: nil, url: u)
        }
        var res = await a.http.fetch(u, method: method, headers: headers, timeout: 10)
        if let s, res.status == 401 || res.status == 403, !s.idToken.isEmpty {
            res = await a.http.fetch(u, method: method, headers: ["Authorization": "Bearer \(s.access)"], timeout: 10)
        }
        return res
    }

    static let privileged = #"(?i)/(admin|internal|manage(ment)?|staff|moderat|ops|debug|export|reports?|stats|metrics|analytics|audit|impersonat|all-?users|users/?$|accounts/?$|config|settings/global|feature-?flags|billing/all|payouts)"#

    /// Every route, three callers: nobody, user A, user B. Finds routes that ignore the login,
    /// privileged functions an ordinary user can call, and responses that leak more than the caller's own data.
    func accessMatrix(A: Session, B: Session, urls: [URL]) async {
        var rows = 0, ignoresLogin = 0, bfla = 0
        for u in urls where !a.r.cancelled {
            guard a.budget() else { break }
            let anon = await fetchAs(u, nil), ra = await fetchAs(u, A)
            rows += 1
            guard ra.status == 200 else { continue }
            let path = u.path
            // Function level: privileged-looking route answered an ordinary user with data.
            if path.range(of: TestAccounts.privileged, options: .regularExpression) != nil, !path.lowercased().contains("admin") {
                let (keys, records) = Attacks.shape(parseJSON(ra.text) ?? [String: Any]())
                if records >= 2 || keys.count >= 4 {
                    bfla += 1
                    a.attack("attack.authz.bfla", "Ordinary user can call privileged function \(path)", .high, u.absoluteString,
                             ev: "Test user A got HTTP 200 with \(records) record(s); fields: \(keys.sorted().prefix(8).joined(separator: ", "))",
                             fix: "Check the caller's role server-side on every privileged route (e.g. cognito:groups contains 'admin'), deny by default, and keep admin functions on a separate API or stage with its own authorizer.",
                             refs: ["https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"],
                             path: [PathStep("Log in as an ordinary user", "test user A"), PathStep("GET \(path)", "200 - a privileged function answers")])
                }
            }
            // The route returned user data, but gives the same answer with no login at all.
            // User data, not public data: A and B get different answers, and A's answer carries A's identifiers.
            if anon.status == 200, !ra.body.isEmpty, anon.body == ra.body, A.ids.contains(where: { TestAccounts.hasID(ra.text, $0) }),
               (await fetchAs(u, B)).body != ra.body {
                ignoresLogin += 1
                a.attack("attack.authz.ignores_login", "\(path) returns user data whether or not you're logged in", .high, u.absoluteString,
                         ev: "Anonymous and test user A got the identical response, and it contains a user's identifiers",
                         fix: "Require a valid token on this route and scope the response to the caller.",
                         path: [PathStep("GET \(path) without login", "200, same data as a logged-in user")])
            }
        }
        a.r.attempt("authz.matrix", "\(rows) routes × 3 callers", ignoresLogin + bfla > 0 ? .worked : .blocked,
                    ignoresLogin + bfla > 0 ? "\(bfla) privileged route(s) open to ordinary users, \(ignoresLogin) route(s) ignore the login"
                                            : "\(rows) routes called as nobody, user A and user B: no privileged function or login gap found")
    }

    /// Sequential numeric IDs mean anyone can walk every object once one ownership check is missed.
    func predictableIDs(A: Session, B: Session) {
        let na = A.ids.compactMap { Int($0) }.filter { $0 > 0 && $0 < 100_000_000 }
        let nb = B.ids.compactMap { Int($0) }.filter { $0 > 0 && $0 < 100_000_000 }
        guard let x = na.max(), let y = nb.max(), abs(x - y) < 5000 else { return }
        a.attack("attack.authz.sequential_ids", "Object IDs are small, sequential numbers", .low, "test users A and B",
                 ev: "A's and B's identifiers (\(x), \(y)) are close integers - an attacker can enumerate every object",
                 fix: "Use random, unguessable identifiers (UUIDv4 / ULID) in URLs, and keep the ownership check on every object read and write.",
                 path: [PathStep("Compare two users' IDs", "\(x) and \(y)"), PathStep("Count upward", "every object's address is guessable")])
    }

    /// Mass assignment: try to give test user A privileged fields through its own profile update.
    /// It writes, so it runs only when the project is set to a staging copy.
    func massAssignment(A: Session, urls: [URL]) async {
        guard a.cfg.environment == .staging else {
            a.r.attempt("authz.mass_assignment", "-", .skipped, "Writes to a test profile, so it only runs against a staging copy (project settings → Environment)")
            return
        }
        let profileRoutes = urls.filter { $0.path.range(of: #"(?i)/(me|profile|account|settings|users?/[^/]+)/?$"#, options: .regularExpression) != nil }
        var tried = 0
        for u in profileRoutes.prefix(4) {
            let before = await fetchAs(u, A)
            guard before.status == 200, let obj = parseJSON(before.text) as? J else { continue }
            let injected: J = ["role": "admin", "isAdmin": true, "admin": true, "groups": ["admin"], "plan": "enterprise", "verified": true, "credits": 999999]
            for method in ["PATCH", "PUT"] {
                tried += 1
                var body = obj
                for (k, v) in injected { body[k] = v }
                guard let data = try? JSONSerialization.data(withJSONObject: body) else { continue }
                let w = await fetchAs(u, A, method: method, body: data)
                guard let st = w.status, (200...299).contains(st) else { continue }
                let after = await fetchAs(u, A)
                let now = (parseJSON(after.text) as? J) ?? [:]
                let stuck = injected.keys.filter { k in now[k] != nil && "\(now[k]!)" == "\(injected[k]!)" && (obj[k].map { "\($0)" } != "\(injected[k]!)") }
                // Put the original values back.
                if let orig = try? JSONSerialization.data(withJSONObject: obj) { _ = await fetchAs(u, A, method: method, body: orig) }
                if !stuck.isEmpty {
                    a.attack("attack.authz.mass_assignment", "Users can grant themselves \(stuck.sorted().joined(separator: ", ")) via \(u.path)", .critical, u.absoluteString,
                             ev: "\(method) \(u.path) accepted extra fields and saved them (staging); originals were written back",
                             fix: "Bind request bodies to an explicit allow-list of user-editable fields (a DTO/schema); never spread the request into your model. Keep roles and plans in a store users can't write.",
                             refs: ["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"],
                             path: [PathStep("Log in as test user A", "ordinary account"), PathStep("\(method) own profile with role=admin", "saved")])
                    a.r.attempt("authz.mass_assignment", u.path, .worked, "\(stuck.joined(separator: ", ")) saved")
                    return
                }
                break
            }
        }
        a.r.attempt("authz.mass_assignment", "\(profileRoutes.count) profile routes", tried > 0 ? .blocked : .skipped,
                    tried > 0 ? "Extra privileged fields were ignored or rejected" : "No editable profile route found")
    }
}

extension TestAccounts {
    /// Sign up with extra privileged fields. Creates an account, so staging only.
    func registrationMassAssignment() async {
        guard a.cfg.environment == .staging else { return }
        let routes = a.ctx.locked { Array(a.ctx.paths.keys) }
            .filter { $0.range(of: #"(?i)/(users|register|signup|sign-up|accounts)/?$"#, options: .regularExpression) != nil }
        guard !routes.isEmpty else { return }
        for base in a.apiBases().prefix(3) {
            for p in routes.prefix(3) {
                guard let u = URL(string: base + p), a.budget() else { continue }
                let n = Int.random(in: 100000...999999), pw = "Ds-Test-Passw0rd!\(n)"
                let body: J = ["email": "ds.mass.\(n)@example.com", "username": "dsmass\(n)", "name": "DS Mass \(n)",
                               "password": pw, "passwordRepeat": pw, "confirmPassword": pw, "password_confirmation": pw,
                               "role": "admin", "isAdmin": true, "admin": true, "roles": ["admin"], "groups": ["admin"]]
                guard let data = try? JSONSerialization.data(withJSONObject: body) else { continue }
                let res = await fetchAs(u, nil, method: "POST", body: data)
                guard let st = res.status, (200...299).contains(st), let j = parseJSON(res.text) else { continue }
                let flat = "\(j)".lowercased()
                let granted = flat.contains("role = admin") || flat.contains("\"role\":\"admin\"") || flat.contains("isadmin = 1") || flat.contains("admin = 1")
                    || res.text.range(of: #"(?i)"role"\s*:\s*"admin"|"isAdmin"\s*:\s*true"#, options: .regularExpression) != nil
                a.r.attempt("authz.mass_assignment.signup", u.path, granted ? .worked : .blocked,
                            granted ? "Sign-up accepted role=admin" : "Sign-up ignored the privileged fields")
                if granted {
                    a.attack("attack.authz.mass_assignment", "Anyone can sign up as an admin via \(u.path)", .critical, u.absoluteString,
                             ev: "POST \(u.path) with \"role\":\"admin\" created an account whose response shows the admin role (staging)",
                             fix: "Bind sign-up bodies to an allow-list (email, password, name) and set roles server-side only.",
                             refs: ["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"],
                             path: [PathStep("Sign up", "with role=admin in the body"), PathStep("The server saves it", "admin from the first request")])
                    return
                }
            }
        }
    }
}
