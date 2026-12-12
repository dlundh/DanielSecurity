import Foundation

// Request-body testing. Many real flaws sit in JSON/form bodies (login, search, checkout, GraphQL variables),
// which URL-parameter testing never reaches. Bodies come from:
//   - requests the app really made in the headless browser (Crawler)
//   - OpenAPI/Swagger specs the site publishes (example bodies generated from the schema)
// Safety:
//   - production: only read-like requests (login, search, lookup, validate, verify, GraphQL queries); detection payloads only
//   - staging: also POST/PUT/PATCH that change data, plus an auth-bypass login probe and business-logic checks
//   - DELETE is never sent; no password guessing (the login probe uses a made-up account name)

extension Attacks {
    static let readLike = #"(?i)(login|signin|sign-in|auth|token|session|search|lookup|find|query|filter|validate|verify|check|preview|calculate|quote|estimate|graphql|track|status)"#

    // MARK: OpenAPI

    func loadOpenAPI() async {
        let specPaths = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs/swagger.json", "/api-docs.json",
                         "/swagger/v1/swagger.json", "/api/openapi.json", "/api/swagger.json", "/api/v1/openapi.json", "/docs/openapi.json"]
        var specs = 0
        for base in apiBases().prefix(6) where !r.cancelled {
            for p in specPaths {
                guard let u = URL(string: base + p), budget() else { continue }
                let res = await http.fetch(u, timeout: 10)
                guard res.status == 200, let j = (try? JSONSerialization.jsonObject(with: res.body)) as? J, let paths = j["paths"] as? J else { continue }
                specs += 1
                // Server prefix: OpenAPI 3 "servers" or Swagger 2 "basePath"
                var prefix = (j["basePath"] as? String) ?? ""
                if let srv = (j["servers"] as? [J])?.first?["url"] as? String {
                    prefix = srv.hasPrefix("http") ? (URL(string: srv)?.path ?? "") : srv
                }
                if prefix == "/" { prefix = "" }
                let defs = (j["components"] as? J)?["schemas"] as? J ?? j["definitions"] as? J ?? [:]
                var ops = 0
                for (path, item) in paths {
                    guard let ops0 = item as? J else { continue }
                    let concrete = path.replacingOccurrences(of: #"\{[^}]+\}"#, with: "1", options: .regularExpression)
                    for (method, opAny) in ops0 {
                        let m = method.uppercased()
                        guard ["GET", "POST", "PUT", "PATCH"].contains(m), let op = opAny as? J else { continue }
                        ops += 1
                        let full = prefix + concrete
                        if m == "GET" { ctx.addPath(full, source: "OpenAPI spec \(u.path)") }
                        let qnames = ((op["parameters"] as? [J]) ?? []).filter { ($0["in"] as? String) == "query" }.compactMap { $0["name"] as? String }
                        if !qnames.isEmpty { ctx.addParams(base + full, qnames) }
                        // Request body example
                        var schema: J?
                        if let rb = op["requestBody"] as? J, let content = rb["content"] as? J {
                            schema = ((content["application/json"] as? J) ?? (content.values.first as? J))?["schema"] as? J
                        } else if let bp = ((op["parameters"] as? [J]) ?? []).first(where: { ($0["in"] as? String) == "body" }) {
                            schema = bp["schema"] as? J
                        }
                        guard m != "GET", let s = schema, let target = URL(string: base + full) else { continue }
                        let example = OpenAPIExample.build(s, defs: defs, depth: 0)
                        if let d = try? JSONSerialization.data(withJSONObject: example, options: [.fragmentsAllowed]) {
                            ctx.addRequest(CapturedRequest(method: m, url: target, contentType: "application/json", body: String(decoding: d, as: UTF8.self), source: "OpenAPI spec \(u.path)"))
                        }
                    }
                }
                attack("attack.openapi.public", "API description published at \(u.path)", .info, u.absoluteString,
                       ev: "\(ops) operation(s) described", fix: "Fine if intended. If not, serve the spec only internally - it hands attackers a full map of your API.",
                       path: [PathStep("Download", u.absoluteString)])
                break
            }
        }
        r.attempt("openapi", "\(apiBases().prefix(6).count) base(s)", specs > 0 ? .worked : .blocked, specs > 0 ? "Loaded \(specs) API spec(s)" : "No published OpenAPI/Swagger spec found")
    }

    // MARK: Body fuzzing

    func requestBodies() async {
        guard cfg.injection else { r.attempt("inject.body", "-", .skipped, "Injection tests are off"); return }
        let staging = cfg.environment == .staging
        let reqs = ctx.locked { ctx.requests }
        var tested = 0, skipped = 0, found = 0
        let token = !secrets.userA.token.isEmpty ? secrets.userA.token : secrets.bearer
        for q in reqs where !r.cancelled {
            guard q.method != "DELETE", q.method != "GET" else { continue }
            let readLike = q.url.path.range(of: Attacks.readLike, options: .regularExpression) != nil
                || q.body.range(of: #"^\s*\{\s*"query"\s*:\s*"\s*(query|\{)"#, options: .regularExpression) != nil
            guard staging || (q.method == "POST" && readLike) else { skipped += 1; continue }
            guard let template = BodyTemplate(q) else { continue }
            tested += 1
            var headers = ["Content-Type": template.contentType, "Accept": "application/json, text/plain, */*"]
            if !token.isEmpty { headers["Authorization"] = "Bearer \(token)" }
            let base = await http.fetch(q.url, method: q.method, headers: headers, body: template.render(nil), timeout: 12)
            guard budget(), base.error == nil, let bs = base.status, bs != 404, bs != 405 else { continue }
            let baseText = base.text
            let label = "\(q.method) \(q.url.path)"
            for field in template.fields.prefix(12) where !r.cancelled {
                func send(_ v: Any) async -> HTTPResult? {
                    guard budget() else { return nil }
                    return await http.fetch(q.url, method: q.method, headers: headers, body: template.render((field, v)), timeout: 12)
                }
                // SQL error-based
                if let res = await send(template.original(field) + "'"),
                   let db = Attacks.sqlErrors.first(where: { res.text.range(of: $0.0, options: .regularExpression) != nil && baseText.range(of: $0.0, options: .regularExpression) == nil }) {
                    found += 1
                    attack("attack.inject.body_sqli", "SQL injection in \(field) of \(label)", .critical, q.url.absoluteString,
                           ev: "A single quote in \"\(field)\" produced a \(db.1) error (source: \(q.source))",
                           fix: "Use parameterised queries / your ORM's bind parameters for every value from the request body. Never build SQL with string concatenation.",
                           refs: ["https://owasp.org/www-community/attacks/SQL_Injection"],
                           path: [PathStep("Send", "\(label) with \(field)=…'"), PathStep("Result", "\(db.1) error - attacker can read or bypass the database")])
                    continue
                }
                // NoSQL operator injection: replace a string with {"$ne": null}
                if template.isJSON, let res = await send(["$ne": NSNull()]) {
                    let err = res.text.range(of: Attacks.nosqlErrors, options: .regularExpression) != nil && baseText.range(of: Attacks.nosqlErrors, options: .regularExpression) == nil
                    let flipped = (bs >= 400 && (res.status ?? 0) == 200 && res.body.count > 20)
                    if err || flipped {
                        found += 1
                        attack("attack.inject.body_nosql", "NoSQL operator injection in \(field) of \(label)", flipped ? .critical : .high, q.url.absoluteString,
                               ev: flipped ? "Sending {\"$ne\":null} for \"\(field)\" turned a \(bs) into a 200 with data" : "Sending an operator object produced a database error",
                               fix: "Validate types: reject objects where you expect strings (e.g. with zod/joi), and use mongo-sanitize or strict query builders.",
                               refs: ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection"],
                               path: [PathStep("Send", "\(field)={\"$ne\":null}"), PathStep("Result", flipped ? "check passes without the real value" : "query structure changed")])
                        continue
                    }
                }
                // Template injection
                if let res = await send("ds{{7*191}}ds"), res.text.contains("ds1337ds"), !baseText.contains("ds1337ds") {
                    found += 1
                    attack("attack.inject.body_ssti", "Server-side template injection in \(field) of \(label)", .critical, q.url.absoluteString,
                           ev: "{{7*191}} came back as 1337", fix: "Never render user input as a template; pass it as data to a fixed template.",
                           path: [PathStep("Send", "\(field)={{7*191}}"), PathStep("Result", "server evaluated it → remote code execution is usually next")])
                    continue
                }
                // Path traversal in file-like fields
                if field.range(of: #"(?i)file|path|doc|template|name|image|attachment"#, options: .regularExpression) != nil,
                   let res = await send("../../../../../../etc/passwd"), res.text.contains("root:x:0:0"), !baseText.contains("root:x:0:0") {
                    found += 1
                    attack("attack.inject.body_traversal", "Path traversal in \(field) of \(label)", .critical, q.url.absoluteString,
                           ev: "/etc/passwd contents returned", fix: "Resolve the path and check it stays inside the allowed folder; better, map IDs to files server-side.",
                           path: [PathStep("Send", "\(field)=../../etc/passwd"), PathStep("Result", "server files readable")])
                    continue
                }
                // SSRF: a URL-like field makes the server fetch our own site and echo it back
                if field.range(of: #"(?i)url|uri|link|callback|webhook|endpoint|api|host|feed|src|image"#, options: .regularExpression) != nil,
                   let probe = URL(string: ReconContext.origin(of: q.url) + "/?dsssrf=1"),
                   let res = await send(probe.absoluteString),
                   res.text.range(of: #"(?i)<html|<!doctype"#, options: .regularExpression) != nil,
                   baseText.range(of: #"(?i)<html|<!doctype"#, options: .regularExpression) == nil {
                    found += 1
                    attack("attack.inject.body_ssrf", "Server-side request forgery via \(field) of \(label)", .critical, q.url.absoluteString,
                           ev: "Putting a URL in \"\(field)\" made the server fetch it and return the page",
                           fix: "Don't fetch user-supplied URLs. If you must, allow-list exact hosts, block private/link-local ranges (169.254.169.254!) after DNS resolution, and never return the fetched body.",
                           refs: ["https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/"],
                           path: [PathStep("Send", "\(field)=http://169.254.169.254/latest/meta-data/"), PathStep("Result", "server reaches internal services / cloud credentials")])
                    continue
                }
                // Business logic (staging only): negative numbers in amount/quantity-like fields
                if staging, field.range(of: #"(?i)quantity|qty|amount|count|price|total|units"#, options: .regularExpression) != nil,
                   let res = await send(-100), let s = res.status, s >= 200, s < 300 {
                    found += 1
                    attack("attack.logic.negative", "Negative \(field) accepted by \(label)", .high, q.url.absoluteString,
                           ev: "\(field)=-100 → HTTP \(s)", fix: "Validate ranges server-side (quantities ≥ 1, amounts > 0); recompute totals on the server.",
                           path: [PathStep("Send", "\(field)=-100"), PathStep("Result", "accepted - may credit the attacker or corrupt totals")])
                }
            }
            // Login bypass (staging): classic SQL login bypass on a made-up account - not password guessing
            if staging, q.url.path.range(of: #"(?i)login|signin|auth"#, options: .regularExpression) != nil,
               let userField = template.fields.first(where: { $0.range(of: #"(?i)email|user|login|name"#, options: .regularExpression) != nil }),
               bs >= 400, budget() {
                let res = await http.fetch(q.url, method: q.method, headers: headers, body: template.render((userField, "' OR 1=1--")), timeout: 12)
                if res.status == 200, res.text.range(of: #"(?i)token|session|authenticat"#, options: .regularExpression) != nil {
                    found += 1
                    attack("attack.inject.login_bypass", "Login bypass by SQL injection at \(label)", .critical, q.url.absoluteString,
                           ev: "\(userField)=' OR 1=1-- signed in (usually as the first user, often an admin)",
                           fix: "Parameterised queries in the login lookup; compare password hashes in code, not in SQL.",
                           path: [PathStep("Send", "\(userField)=' OR 1=1--"), PathStep("Result", "signed in without any password")])
                }
            }
        }
        r.attempt("inject.body", "\(reqs.count) request(s)", found > 0 ? .worked : tested > 0 ? .blocked : .skipped,
                  found > 0 ? "\(found) flaw(s) in request bodies" :
                  tested > 0 ? "No injection in \(tested) request body(ies)" + (skipped > 0 ? "; \(skipped) data-changing request(s) left for staging" : "")
                  : skipped > 0 ? "\(skipped) request(s) change data - only tested on staging" : "No request bodies seen (turn on the browser crawl, or publish an OpenAPI spec)")
    }
}

/// A captured JSON or form body with string/number leaves that can be replaced one at a time.
struct BodyTemplate {
    let isJSON: Bool
    let contentType: String
    private var json: Any = [:]
    private var form: [(String, String)] = []
    private(set) var fields: [String] = []          // dotted paths for JSON ("variables.email"), names for forms

    init?(_ q: CapturedRequest) {
        let b = q.body.trimmingCharacters(in: .whitespacesAndNewlines)
        if let d = b.data(using: .utf8), let j = try? JSONSerialization.jsonObject(with: d), j is [String: Any] {
            isJSON = true; contentType = "application/json"; json = j
            var out: [String] = []
            BodyTemplate.leaves(j, "", &out)
            fields = out
        } else if b.contains("="), !b.contains("{") {
            isJSON = false; contentType = "application/x-www-form-urlencoded"
            form = b.components(separatedBy: "&").compactMap { kv in
                let p = kv.components(separatedBy: "=")
                guard let k = p.first?.removingPercentEncoding, !k.isEmpty else { return nil }
                return (k, p.count > 1 ? (p[1].replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? p[1]) : "")
            }
            fields = form.map { $0.0 }
        } else { return nil }
        if fields.isEmpty { return nil }
    }

    static func leaves(_ v: Any, _ prefix: String, _ out: inout [String], depth: Int = 0) {
        guard depth < 5, out.count < 40 else { return }
        if let d = v as? [String: Any] {
            for (k, x) in d.sorted(by: { $0.key < $1.key }) {
                // Never mutate a GraphQL document itself - only its variables
                if prefix.isEmpty && k == "query", x is String, d["variables"] != nil || (x as? String)?.contains("{") == true { continue }
                leaves(x, prefix.isEmpty ? k : prefix + "." + k, &out, depth: depth + 1)
            }
        } else if v is String || v is NSNumber {
            out.append(prefix)
        }
    }

    func original(_ field: String) -> String {
        if isJSON { return BodyTemplate.get(json, field.components(separatedBy: ".")).map { "\($0)" } ?? "" }
        return form.first { $0.0 == field }?.1 ?? ""
    }

    static func get(_ v: Any, _ path: [String]) -> Any? {
        guard let k = path.first else { return v }
        guard let d = v as? [String: Any], let x = d[k] else { return nil }
        return get(x, Array(path.dropFirst()))
    }
    static func set(_ v: Any, _ path: [String], _ nv: Any) -> Any {
        guard let k = path.first, var d = v as? [String: Any] else { return nv }
        d[k] = path.count == 1 ? nv : set(d[k] ?? [:], Array(path.dropFirst()), nv)
        return d
    }

    func render(_ change: (String, Any)?) -> Data {
        if isJSON {
            var j = json
            if let (f, v) = change { j = BodyTemplate.set(j, f.components(separatedBy: "."), v) }
            return (try? JSONSerialization.data(withJSONObject: j)) ?? Data()
        }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
        return Data(form.map { k, v in
            let val = (change?.0 == k ? "\(change!.1)" : v)
            return (k.addingPercentEncoding(withAllowedCharacters: allowed) ?? k) + "=" + (val.addingPercentEncoding(withAllowedCharacters: allowed) ?? val)
        }.joined(separator: "&").utf8)
    }
}

/// Realistic example values from an OpenAPI schema.
enum OpenAPIExample {
    static func build(_ s: J, defs: J, depth: Int) -> Any {
        if depth > 4 { return "test" }
        if let ref = s["$ref"] as? String, let name = ref.components(separatedBy: "/").last, let d = defs[name] as? J { return build(d, defs: defs, depth: depth + 1) }
        if let ex = s["example"], !(ex is NSNull) { return ex }
        if let e = (s["enum"] as? [Any])?.first { return e }
        if let all = s["allOf"] as? [J] {
            var out: [String: Any] = [:]
            for p in all { if let o = build(p, defs: defs, depth: depth + 1) as? [String: Any] { out.merge(o) { a, _ in a } } }
            return out
        }
        if let one = (s["oneOf"] as? [J] ?? s["anyOf"] as? [J])?.first { return build(one, defs: defs, depth: depth + 1) }
        switch s["type"] as? String ?? (s["properties"] != nil ? "object" : "string") {
        case "object":
            var out: [String: Any] = [:]
            for (k, v) in (s["properties"] as? J ?? [:]) { if let vs = v as? J { out[k] = build(vs, defs: defs, depth: depth + 1) } }
            return out
        case "array":
            if let items = s["items"] as? J { return [build(items, defs: defs, depth: depth + 1)] }
            return []
        case "integer", "number": return 1
        case "boolean": return true
        default:
            switch s["format"] as? String ?? "" {
            case "email": return "alice@example.com"
            case "date-time": return "2026-01-01T00:00:00Z"
            case "date": return "2026-01-01"
            case "uuid": return "00000000-0000-4000-8000-000000000001"
            case "uri", "url": return "https://example.com/"
            default: return "test"
            }
        }
    }
}
