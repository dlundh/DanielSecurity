import Foundation
import Security

/// `DanielSecurity --selftest [http://127.0.0.1:PORT]`
/// Proves the detectors on known-vulnerable and known-safe inputs, so a quiet scan means "nothing there",
/// not "the check is broken": the escalation graph on IAM fixtures, the JWT key-confusion encoder, and -
/// against Scripts/vulnerable_server.py on localhost - each injection and bypass detector plus false-positive guards.
public enum SelfTest {
    public struct Result: Sendable { public var name: String; public var ok: Bool; public var detail: String }

    public static func run(server: String?, feeds: Bool = false) async -> [Result] {
        var out: [Result] = []
        out += iamTests()
        out += jwtTests()
        out.append(compatTest())
        out += versionTests()
        out += wordPressTests()
        if feeds { out += await feedTests() }
        out.append(Result(name: "IDs: numeric IDs match only as JSON values (no substring false positives)",
                          ok: TestAccounts.hasID(#"{"UserId":27,"x":1}"#, "27") && !TestAccounts.hasID(#"{"price":1.27,"t":"2026-12-27"}"#, "27")
                            && TestAccounts.hasID(#"{"email":"bob@example.com"}"#, "bob@example.com"), detail: ""))
        out += workflowTests()
        if let server, let base = URL(string: server) { out += await injectionTests(base) }
        return out
    }

    // MARK: IAM graph

    static func role(_ name: String, trust: [J], inline: [J] = [], profile: Bool = false) -> J {
        var r: J = ["Arn": "arn:aws:iam::111122223333:role/\(name)", "RoleName": name,
                    "AssumeRolePolicyDocument": ["Version": "2012-10-17", "Statement": trust],
                    "RolePolicyList": inline.enumerated().map { ["PolicyName": "p\($0.offset)", "PolicyDocument": ["Version": "2012-10-17", "Statement": [$0.element]]] as J },
                    "AttachedManagedPolicies": [J]()]
        if profile { r["InstanceProfileList"] = [["InstanceProfileName": name]] }
        return r
    }
    static func allow(_ actions: [String], _ res: Any = "*") -> J { ["Effect": "Allow", "Action": actions, "Resource": res] }

    static func iamTests() -> [Result] {
        let guestTrust: [J] = [["Effect": "Allow", "Principal": ["Federated": "cognito-identity.amazonaws.com"], "Action": "sts:AssumeRoleWithWebIdentity",
                                "Condition": ["ForAnyValue:StringLike": ["cognito-identity.amazonaws.com:amr": "unauthenticated"]]]]
        let authTrust: [J] = [["Effect": "Allow", "Principal": ["Federated": "cognito-identity.amazonaws.com"], "Action": "sts:AssumeRoleWithWebIdentity",
                               "Condition": ["ForAnyValue:StringLike": ["cognito-identity.amazonaws.com:amr": "authenticated"]]]]
        let lambdaTrust: [J] = [["Effect": "Allow", "Principal": ["Service": "lambda.amazonaws.com"], "Action": "sts:AssumeRole"]]
        let acctTrust: [J] = [["Effect": "Allow", "Principal": ["AWS": "arn:aws:iam::111122223333:root"], "Action": "sts:AssumeRole"]]
        let details: J = [
            "RoleDetailList": [
                // guest -> PassRole + CreateFunction -> AdminLambdaRole (admin)
                role("GuestRole", trust: guestTrust, inline: [allow(["iam:PassRole"], "arn:aws:iam::111122223333:role/AdminLambdaRole"),
                                                               allow(["lambda:CreateFunction", "lambda:InvokeFunction"])]),
                role("AdminLambdaRole", trust: lambdaTrust, inline: [allow(["*"])]),
                // authenticated -> assume DeployRole -> rewrites own inline policy
                role("AuthRole", trust: authTrust, inline: [allow(["sts:AssumeRole"], "arn:aws:iam::111122223333:role/DeployRole")]),
                role("DeployRole", trust: acctTrust, inline: [allow(["iam:PutRolePolicy"], "arn:aws:iam::111122223333:role/DeployRole")]),
                // a harmless app role: reads one bucket, must NOT reach admin
                role("ReaderRole", trust: lambdaTrust, inline: [allow(["s3:GetObject"], "arn:aws:s3:::mybucket/*")]),
                // a role whose escalation is explicitly denied
                role("DeniedRole", trust: lambdaTrust, inline: [allow(["iam:PutRolePolicy"], "arn:aws:iam::111122223333:role/DeniedRole"),
                                                                ["Effect": "Deny", "Action": "iam:*", "Resource": "*"]]),
            ],
            "UserDetailList": [
                ["Arn": "arn:aws:iam::111122223333:user/ci", "UserName": "ci", "GroupList": [String](), "UserPolicyList": [J](),
                 "AttachedManagedPolicies": [["PolicyArn": "arn:aws:iam::111122223333:policy/CiPolicy"]]],
            ],
            "GroupDetailList": [J](),
        ]
        let ciDoc: J = ["Version": "2012-10-17", "Statement": [allow(["iam:CreatePolicyVersion"], "arn:aws:iam::111122223333:policy/CiPolicy")]]
        let fnRoles = [("arn:aws:lambda:us-east-1:111122223333:function:reader", "arn:aws:iam::111122223333:role/ReaderRole"),
                       ("arn:aws:lambda:us-east-1:111122223333:function:denied", "arn:aws:iam::111122223333:role/DeniedRole")]
        let an = IAMAnalysis.analyze(details: details, policyDocs: ["arn:aws:iam::111122223333:policy/CiPolicy": ciDoc], fnRoles: fnRoles)
        func pathFor(_ name: String) -> [(String, IAMEdge)]? { an.paths.first { $0.principal.name == name }?.hops }
        var out: [Result] = []
        let g = pathFor("GuestRole")
        out.append(Result(name: "IAM: guest role → PassRole+Lambda → admin", ok: g?.count == 2 && g?.first?.1.how.contains("PassRole") == true,
                          detail: g.map { $0.map { $0.1.how }.joined(separator: " → ") } ?? "no path"))
        let a = pathFor("AuthRole")
        out.append(Result(name: "IAM: authenticated role → assume → self-edit → admin", ok: a?.count == 2,
                          detail: a.map { $0.map { $0.1.how }.joined(separator: " → ") } ?? "no path"))
        let c = pathFor("ci")
        out.append(Result(name: "IAM: user with CreatePolicyVersion on own policy → admin", ok: c?.count == 1,
                          detail: c.map { $0.map { $0.1.how }.joined(separator: " → ") } ?? "no path"))
        out.append(Result(name: "IAM: narrow role has no path (no false positive)", ok: pathFor("ReaderRole") == nil, detail: pathFor("ReaderRole") == nil ? "none" : "unexpected path"))
        out.append(Result(name: "IAM: explicit Deny blocks escalation", ok: pathFor("DeniedRole") == nil, detail: pathFor("DeniedRole") == nil ? "none" : "unexpected path"))
        return out
    }

    // MARK: version fingerprints

    static func versionTests() -> [Result] {
        let resp = Versions.fromResponse(headers: ["server": "Microsoft-IIS/10.0", "x-powered-by": "PHP/7.4.33"],
                                         body: #"<meta name="generator" content="WordPress 6.4.2" />"#)
        let bundle = Versions.fromBundle(#"var a=1;window.next={version:"15.2.3",appDir:!0};x={reconcilerVersion:"19.1.0"}"#)
        let got = (resp.map { "\($0.0) \($0.1)" } + bundle.map { "\($0.0) \($0.1)" }).sorted()
        let want = ["IIS 10.0", "Next.js 15.2.3", "PHP 7.4.33", "React 19.1.0", "WordPress 6.4.2"]
        return [Result(name: "Versions: fingerprints from headers, generator tag and bundles", ok: got == want, detail: got.joined(separator: ", ")),
                Result(name: "Versions: comparison (15.2.3 < 15.10.0, 16.0 > 15.99)", ok: Versions.less("15.2.3", "15.10.0") && !Versions.less("16.0", "15.99"), detail: "")]
    }

    // MARK: WordPress plugins and themes

    static func wordPressTests() -> [Result] {
        var out: [Result] = []
        let page = URL(string: "https://example.com/")!
        let html = #"""
        <meta name="generator" content="WooCommerce 8.2.1" />
        <link href="/wp-content/themes/shop-child/style.css?ver=6.4.2">
        <script src="https://example.com/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.3.1"></script>
        <script src="/wp-content/plugins/slider/assets/lib/swiper.min.js?ver=8.4.5"></script>
        <script src="/wp-content/plugins/cachey/a.js?ver=1700000000"></script>
        <script>var x={"u":"https:\/\/example.com\/wp-content\/plugins\/ajaxy\/run.php"}</script>
        <img src="https://other.test/wp-content/plugins/not-ours/x.png">
        """#
        let leads = WPScan.leads(html: html, page: page, coreVersion: "6.4.2", owns: { $0 == "example.com" })
        func lead(_ s: String) -> WPScan.Lead? { leads.first { $0.slug == s } }
        out.append(Result(name: "WordPress: plugins and themes read from asset URLs, JSON and generator tags",
                          ok: Set(leads.filter { $0.sure }.map { $0.slug }) == ["shop-child", "contact-form-7", "slider", "cachey", "ajaxy", "woocommerce"]
                            && lead("woocommerce")?.printed?.0 == "8.2.1" && lead("contact-form-7")?.assetVersions == ["5.3.1"],
                          detail: leads.map { $0.slug }.joined(separator: ", ")))
        out.append(Result(name: "WordPress: core version, bundled libraries and cache-busters aren't taken as plugin versions",
                          ok: ["shop-child", "slider", "cachey"].allSatisfy { lead($0)?.assetVersions.isEmpty == true }, detail: ""))
        out.append(Result(name: "WordPress: another site's plugin is not attributed to this one without proof", ok: lead("not-ours")?.sure == false, detail: ""))

        let trunk = WPScan.readme("=== My Plugin ===\nContributors: a\nStable tag: trunk\n\n== Changelog ==\n\n= 2.9.1 =\n* x\n\n= 2.10.0 - 2026-01-01 =\n* y\n")
        let css = WPScan.stylesheet("/*\nTheme Name: Shop Child\nTemplate: shop\nVersion: 1.2.3\n*/")
        out.append(Result(name: "WordPress: versions from readme.txt (incl. changelog) and style.css (incl. parent theme)",
                          ok: trunk?.version == "2.10.0" && css?.version == "1.2.3" && css?.parent == "shop" && WPScan.readme("<html>=== x ===</html>") == nil,
                          detail: "\(trunk?.version ?? "nil"), \(css?.version ?? "nil")"))

        func core(_ b: String) -> String? { Versions.fromResponse(headers: [:], body: b).first { $0.0 == "WordPress" }?.1 }
        out.append(Result(name: "WordPress: bundled jQuery's version isn't taken as the WordPress version",
                          ok: core(#"<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>"#) == nil
                            && core(#"<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script><link href="/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2">"#) == "6.4.2"
                            && core(#"{"concatemoji":"https:\/\/x.test\/wp-includes\/js\/wp-emoji-release.min.js?ver=6.4.2"}"#) == "6.4.2"
                            && WPScan.feedVersion("<generator>https://wordpress.org/?v=6.4.2</generator>") == "6.4.2", detail: ""))

        let null = NSNull()
        func op(_ lo: Any, _ lop: Any, _ hi: Any, _ hop: Any, _ unfixed: String = "0") -> J { ["min_version": lo, "min_operator": lop, "max_version": hi, "max_operator": hop, "unfixed": unfixed] }
        out.append(Result(name: "WordPress: advisory ranges (<, <=, between, unfixed)", ok:
            WPScan.affects("5.3.1", op(null, null, "5.3.2", "lt")) && !WPScan.affects("5.3.2", op(null, null, "5.3.2", "lt"))
            && WPScan.affects("5.3.2", op(null, null, "5.3.2", "le")) && !WPScan.affects("1.9", op("2.0", "ge", "2.5", "le"))
            && WPScan.affects("2.0", op("2.0", "ge", "2.5", "le")) && !WPScan.affects("2.0", op("2.0", "gt", "2.5", "le"))
            && WPScan.affects("9", op(null, null, null, null, "1")) && !WPScan.affects("9", op(null, null, null, null)), detail: ""))

        let feed: J = ["vulnerability": [["name": "Contact Form 7 < 5.3.2", "operator": op(null, null, "5.3.2", "lt"),
                                          "source": [["id": "CVE-2020-35489", "name": "CVE-2020-35489", "link": "https://example.org/cve"]],
                                          "impact": ["cvss3": ["score": "10.0"]]] as J]]
        func judged(_ v: String, exact: Bool = true, kev: [String: J] = [:], dir: J = ["version": "6.0", "last_updated": "2026-11-01 3:04pm GMT"]) -> [Finding] {
            let r = Reporter(scoper: Scoper([]), decisions: DecisionSet(appRules: [], repoFolders: []))
            let c = WPComponent(kind: .plugin, slug: "contact-form-7", name: "Contact Form 7", version: v, exact: exact, source: "readme.txt", host: "example.com")
            _ = WPScan.judge(c, hosts: ["example.com"], vulnData: feed, dir: dir, exploited: kev, now: ISO8601DateFormatter().date(from: "2026-12-24T00:00:00Z")!, r: r)
            return r.findings
        }
        let old = judged("5.3.1"), current = judged("6.0"), behind = judged("5.9"), guess = judged("5.3.1", exact: false), kev = judged("5.3.1", kev: ["CVE-2020-35489": [:]])
        out.append(Result(name: "WordPress: vulnerable plugin is flagged with its CVE and severity",
                          ok: old.count == 1 && old[0].checkID == "recon.version.vuln" && old[0].severity == .critical && old[0].evidence.contains("CVE-2020-35489"), detail: old.map { $0.title }.joined(separator: "; ")))
        out.append(Result(name: "WordPress: patched plugin has no false positive, outdated one is low", ok: current.isEmpty && behind.map { $0.checkID } == ["recon.version.outdated"], detail: ""))
        out.append(Result(name: "WordPress: guessed version is capped at medium; CISA KEV match is marked exploited",
                          ok: guess.first?.severity == .medium && kev.first?.checkID == "recon.version.exploited", detail: ""))
        out.append(Result(name: "WordPress: withdrawn and abandoned plugins are flagged",
                          ok: judged("6.0", dir: ["error": "closed", "reason": "security-issue", "reason_text": "Security Issue"]).first?.severity == .high
                            && judged("6.0", dir: ["version": "6.0", "last_updated": "2021-01-01"]).first?.checkID == "recon.wordpress.abandoned", detail: ""))
        return out
    }

    /// `--feeds`: the live WordPress feeds still answer in the shape the scanner expects.
    static func feedTests() async -> [Result] {
        func c(_ kind: WPComponent.Kind, _ slug: String) -> WPComponent { WPComponent(kind: kind, slug: slug, name: slug, version: nil, exact: false, source: "", host: "") }
        let vulns = await WPScan.advisories(c(.plugin, "contact-form-7")).map { WPScan.vulnerabilities($0, version: "5.3.1") } ?? []
        let hit = vulns.first { $0.cves.contains("CVE-2020-35489") }
        let theme = await WPScan.advisories(c(.theme, "astra")), unknown = await WPScan.advisories(c(.plugin, "zzz-nope-123"))
        let plugin = await WPScan.directory(c(.plugin, "contact-form-7")), themeDir = await WPScan.directory(c(.theme, "astra"))
        let closed = await WPScan.directory(c(.plugin, "test-plugin-3")), missing = await WPScan.directory(c(.plugin, "zzz-nope-123"))
        return [
            Result(name: "Feed: WPVulnerability lists CVE-2020-35489 for Contact Form 7 5.3.1", ok: hit?.fixed == "5.3.2" && hit?.severity == .critical,
                   detail: vulns.map { "\($0.cves.first ?? "?") \($0.severity.label) fixed \($0.fixed ?? "-")" }.joined(separator: "; ")),
            Result(name: "Feed: WPVulnerability answers for themes and unknown slugs", ok: theme?.a("vulnerability").isEmpty == false && unknown != nil && unknown!.a("vulnerability").isEmpty,
                   detail: "astra: \(theme?.a("vulnerability").count ?? -1)"),
            Result(name: "Feed: WordPress.org latest version and release date", ok: [plugin, themeDir].allSatisfy { $0?.str("version") != nil && ($0?.s("last_updated").count ?? 0) >= 10 },
                   detail: [plugin, themeDir].map { "\($0?.s("version") ?? "nil") \($0?.s("last_updated") ?? "nil")" }.joined(separator: "; ")),
            Result(name: "Feed: WordPress.org tells withdrawn plugins from unknown ones", ok: closed?.s("error") == "closed" && missing != nil && missing?.s("error") != "closed" && missing?.str("version") == nil,
                   detail: "\(closed?.s("error") ?? "nil") / \(missing?.s("error") ?? "nil")"),
        ]
    }

    // MARK: GitHub Actions workflow audit

    static func workflowTests() -> [Result] {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ds-wf-\(UUID().uuidString)")
        let wf = dir.appendingPathComponent(".github/workflows")
        try? FileManager.default.createDirectory(at: wf, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let bad = """
        on:
          pull_request_target:
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: ${{ github.event.pull_request.head.sha }}
              - uses: tj-actions/changed-files@v45
              - run: |
                  echo "${{ github.event.pull_request.title }}"
        """
        let good = """
        on: pull_request
        permissions:
          contents: read
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - uses: tj-actions/changed-files@0123456789abcdef0123456789abcdef01234567
              - env:
                  TITLE: ${{ github.event.pull_request.title }}
                run: echo "$TITLE"
        """
        try? bad.write(to: wf.appendingPathComponent("bad.yml"), atomically: true, encoding: .utf8)
        try? good.write(to: wf.appendingPathComponent("good.yml"), atomically: true, encoding: .utf8)
        let r = Reporter(scoper: Scoper([]), decisions: DecisionSet(appRules: [], repoFolders: []))
        AccountsScanner(reporter: r, project: Project(name: "t", kind: .generic)).workflows(dir.path)
        func has(_ id: String, _ file: String) -> Bool { r.findings.contains { $0.checkID == id && $0.resource.contains(file) } }
        let unpinned = r.findings.first { $0.checkID == "supply.unpinned_actions" }
        return [
            Result(name: "Workflows: pwn request (pull_request_target + PR checkout) detected", ok: has("supply.pwn_request", "bad.yml"), detail: ""),
            Result(name: "Workflows: script injection in run: detected", ok: has("supply.script_injection", "bad.yml"), detail: ""),
            Result(name: "Workflows: env-var pattern not flagged (no false positive)", ok: !has("supply.script_injection", "good.yml"), detail: ""),
            Result(name: "Workflows: tag-pinned action flagged, SHA-pinned not", ok: unpinned?.evidence.contains("@v45") == true && unpinned?.evidence.contains("0123456789") == false,
                   detail: unpinned?.evidence ?? "none"),
            Result(name: "Workflows: missing permissions flagged only where missing", ok: has("supply.token_permissions", "bad.yml") && !has("supply.token_permissions", "good.yml"), detail: ""),
        ]
    }

    // MARK: reports from older versions

    static func compatTest() -> Result {
        // A report as saved before attack scenarios and live attacks existed (no recon, stealth or actions keys).
        let old = #"{"id":"20261101-090000","projectID":"5B3C8E2A-1F4D-4C7B-9E21-6A0D3F8B2C11","projectName":"Old","started":"2026-11-01T09:00:00Z","finished":"2026-11-01T09:05:00Z","findings":[{"checkID":"web.header.csp","title":"t","severity":"medium","category":"Endpoints","resource":"x","evidence":"","remediation":"","refs":[],"scope":"project"}],"log":[],"cancelled":false}"#
        let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601
        do {
            let r = try d.decode(ScanReport.self, from: Data(old.utf8))
            return Result(name: "Reports saved by older versions still load", ok: r.findings.count == 1 && r.actions.isEmpty && !r.stealth, detail: "decoded \(r.findings.count) finding")
        } catch {
            return Result(name: "Reports saved by older versions still load", ok: false, detail: "\(error)")
        }
    }

    // MARK: JWT key confusion encoder

    static func jwtTests() -> [Result] {
        // RFC 7517 appendix A.1 RSA public key
        let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
        let e = "AQAB"
        let pems = JWTForge.pems(n: n, e: e)
        guard pems.count == 4 else { return [Result(name: "JWT: RSA key encoding", ok: false, detail: "no PEMs")] }
        let pkcs1Text = String(decoding: pems[2], as: UTF8.self).components(separatedBy: "\n").filter { !$0.hasPrefix("-----") && !$0.isEmpty }.joined()
        var ok = false, detail = "invalid DER"
        if let der = Data(base64Encoded: pkcs1Text) {
            let attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic]
            if let key = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, nil),
               let back = SecKeyCopyExternalRepresentation(key, nil) as Data? {
                ok = back == der
                detail = ok ? "macOS parses the key and round-trips it (\(SecKeyGetBlockSize(key) * 8)-bit)" : "round-trip mismatch"
            }
        }
        let t = Stealth.forgedAdminToken(sub: "x")
        let parts = JWTForge.parts(t)
        return [Result(name: "JWT: RSA public key → PEM/DER for key confusion", ok: ok, detail: detail),
                Result(name: "JWT: forged alg=none token decodes", ok: parts?.0.s("alg") == "none" && parts?.2 == "", detail: parts.map { "alg=\($0.0.s("alg"))" } ?? "unparseable")]
    }

    // MARK: injection detectors against the local vulnerable server

    static func injectionTests(_ base: URL) async -> [Result] {
        _ = try? await URLSession.shared.data(from: base.appendingPathComponent("reset"))
        var cfg = Project.Recon(); cfg.authorized = true; cfg.injection = true
        let r = Reporter(scoper: Scoper([]), decisions: DecisionSet(appRules: [], repoFolders: []))
        let atk = Attacks(reporter: r, ctx: ReconContext(domains: ["127.0.0.1"]), config: cfg, secrets: ScanSecrets())
        let box = Attacks.Box()
        let cases: [(String, String, String?)] = [   // (path, param, expected check or nil = must find nothing)
            ("/xss", "q", "attack.inject.xss"), ("/safe", "q", nil),
            ("/sqli", "id", "attack.inject.sqli"), ("/sqlbool", "id", "attack.inject.sqli_bool"), ("/sqlsafe", "id", nil),
            ("/ssti", "name", "attack.inject.ssti"), ("/nosql", "user", "attack.inject.nosql"),
            ("/file", "file", "attack.inject.traversal"), ("/redirect", "next", "attack.inject.redirect"),
            ("/crlf", "next", "attack.inject.crlf"), ("/safe-redirect", "next", nil), ("/fetch", "url", "attack.inject.ssrf"),
        ]
        var out: [Result] = []
        for (path, param, expect) in cases {
            let before = Set(r.findings.map { $0.id })
            let t = Attacks.InjectTarget(base: base.appendingPathComponent(String(path.dropFirst())), params: [param], source: "selftest")
            await atk.probeParam(t, param, box: box, cap: 10_000)
            let new = r.findings.filter { !before.contains($0.id) }.map { $0.checkID }
            if let expect {
                out.append(Result(name: "Inject: \(path)?\(param)= is detected", ok: new.contains(expect), detail: new.isEmpty ? "nothing found" : new.joined(separator: ", ")))
            } else {
                out.append(Result(name: "Inject: \(path)?\(param)= has no false positive", ok: new.isEmpty, detail: new.isEmpty ? "clean" : new.joined(separator: ", ")))
            }
        }
        // 403 bypass detector
        let before = Set(r.findings.map { $0.id })
        atk.protectedRoutes = [base.appendingPathComponent("admin"), base.appendingPathComponent("locked")]
        await atk.accessBypasses()
        let bypass = r.findings.filter { !before.contains($0.id) }
        out.append(Result(name: "Bypass: /admin reachable via path variant is detected", ok: bypass.contains { $0.resource.contains("/admin") },
                          detail: bypass.map { $0.title }.joined(separator: "; ").isEmpty ? "nothing found" : bypass.map { $0.title }.joined(separator: "; ")))
        out.append(Result(name: "Bypass: /locked (properly protected) has no false positive", ok: !bypass.contains { $0.resource.contains("/locked") },
                          detail: bypass.contains { $0.resource.contains("/locked") } ? "false positive" : "clean"))

        // WordPress plugins and themes on a fake site
        let wp = await WPScan.components(site: base.appendingPathComponent("wp-site/"), http: HTTPClient(), owns: { $0 == "127.0.0.1" })
        let wpGot = wp.map { "\($0.slug) \($0.version ?? "?")\($0.exact ? "" : "~")" }
        out.append(Result(name: "WordPress: plugins (linked page, REST API, hidden readme) and child + parent theme found with versions",
                          ok: wpGot == ["contact-form-7 5.3.1", "hidden-readme 3.1.4~", "redirection 5.4.2", "shop 4.0", "shop-child 1.2.3"], detail: wpGot.joined(separator: ", ")))

        // Next.js middleware bypass
        let (g1, hit1) = await atk.middlewareProbe(base.appendingPathComponent("next-protected"))
        let (g2, hit2) = await atk.middlewareProbe(base.appendingPathComponent("next-safe"))
        out.append(Result(name: "Next.js: middleware bypass via x-middleware-subrequest detected", ok: g1 && hit1 != nil, detail: hit1.map { "opened with \($0.0.prefix(24))…" } ?? "not opened"))
        out.append(Result(name: "Next.js: gate that ignores the header has no false positive", ok: g2 && hit2 == nil, detail: hit2 == nil ? "clean" : "false positive"))

        // Web cache deception (test user A)
        let ta = TestAccounts(attacks: atk)
        let userA = TestAccounts.Session(access: "tokA", ids: ["user-a-123"], label: "A")
        var before2 = Set(r.findings.map { $0.id })
        await ta.cacheDeception(A: userA, urls: [base.appendingPathComponent("account-safe")])
        let safeHit = r.findings.contains { !before2.contains($0.id) && $0.checkID == "attack.cache.deception" }
        before2 = Set(r.findings.map { $0.id })
        await ta.cacheDeception(A: userA, urls: [base.appendingPathComponent("account")])
        let cdHit = r.findings.contains { !before2.contains($0.id) && $0.checkID == "attack.cache.deception" }
        out.append(Result(name: "Cache deception: /account/x.css cached for strangers is detected", ok: cdHit, detail: cdHit ? "found" : "nothing found"))
        out.append(Result(name: "Cache deception: route that 404s unknown suffixes has no false positive", ok: !safeHit, detail: safeHit ? "false positive" : "clean"))

        // Race condition (staging) and AI endpoint
        var stg = Project.Recon(); stg.authorized = true; stg.environment = .staging
        stg.racePaths = ["POST \(base.absoluteString)/redeem {}", "POST \(base.absoluteString)/redeem-safe {}"]
        stg.aiTests = true
        let ctx2 = ReconContext(domains: ["127.0.0.1"])
        ctx2.add(Found(kind: .apiEndpoint, value: base.absoluteString, source: "selftest"))
        ctx2.addPath("/api/chat", source: "selftest")
        let r2 = Reporter(scoper: Scoper([]), decisions: DecisionSet(appRules: [], repoFolders: []))
        let atk2 = Attacks(reporter: r2, ctx: ctx2, config: stg, secrets: ScanSecrets())
        await TestAccounts(attacks: atk2).raceConditions(A: userA)
        let races = r2.findings.filter { $0.checkID == "attack.edge.race" }
        out.append(Result(name: "Race: non-atomic voucher redeemed more than once is detected", ok: races.contains { $0.resource.hasSuffix("/redeem") },
                          detail: races.map { $0.title }.joined(separator: "; ").isEmpty ? "nothing found" : races.map { $0.title }.joined(separator: "; ")))
        out.append(Result(name: "Race: atomic voucher has no false positive", ok: !races.contains { $0.resource.hasSuffix("/redeem-safe") }, detail: ""))
        await atk2.aiEndpoints()
        let ai = r2.findings.map { $0.checkID }
        out.append(Result(name: "AI: open chat endpoint detected", ok: ai.contains("attack.ai.open"), detail: ""))
        out.append(Result(name: "AI: system-prompt leak detected", ok: ai.contains("attack.ai.prompt_leak"), detail: ""))

        // Request bodies (production rules: read-like POST only, detection payloads)
        var prod = Project.Recon(); prod.authorized = true; prod.injection = true
        let ctx3 = ReconContext(domains: ["127.0.0.1"])
        for p in ["login", "login-safe"] {
            ctx3.addRequest(CapturedRequest(method: "POST", url: base.appendingPathComponent(p), contentType: "application/json",
                                            body: #"{"email":"alice@example.com","password":"x"}"#, source: "selftest"))
        }
        let r3 = Reporter(scoper: Scoper([]), decisions: DecisionSet(appRules: [], repoFolders: []))
        await Attacks(reporter: r3, ctx: ctx3, config: prod, secrets: ScanSecrets()).requestBodies()
        let bodies = r3.findings.filter { $0.checkID.hasPrefix("attack.inject.body") }
        out.append(Result(name: "Bodies: SQL injection in a JSON login body is detected", ok: bodies.contains { $0.resource.hasSuffix("/login") },
                          detail: bodies.map { $0.title }.joined(separator: "; ")))
        out.append(Result(name: "Bodies: safe login has no false positive", ok: !bodies.contains { $0.resource.hasSuffix("/login-safe") }, detail: ""))
        var stg3 = prod; stg3.environment = .staging
        let r4 = Reporter(scoper: Scoper([]), decisions: DecisionSet(appRules: [], repoFolders: []))
        await Attacks(reporter: r4, ctx: ctx3, config: stg3, secrets: ScanSecrets()).requestBodies()
        out.append(Result(name: "Bodies: SQL login bypass found on staging", ok: r4.findings.contains { $0.checkID == "attack.inject.login_bypass" && $0.resource.hasSuffix("/login") }, detail: ""))
        let blank = BodyTemplate(CapturedRequest(method: "POST", url: base, contentType: "", body: #"{"query":"{ me { id } }","variables":{"email":"a@b.c"}}"#, source: ""))
        out.append(Result(name: "Bodies: GraphQL document is never mutated, only its variables", ok: blank?.fields == ["variables.email"], detail: blank?.fields.joined(separator: ",") ?? "nil"))

        // Cross-user tests from browser-captured URLs: foreign IDs swapped in, other users' emails as the leak signal
        func fakeJWT(_ email: String) -> String {
            func b(_ s: String) -> String { Data(s.utf8).base64EncodedString().replacingOccurrences(of: "=", with: "").replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_") }
            return b(#"{"alg":"HS256"}"#) + "." + b(#"{"sub":"\#(email)"}"#) + ".c2ln"
        }
        var xs = ScanSecrets(); xs.userA.token = fakeJWT("alice@me.test"); xs.userB.token = fakeJWT("bob@me.test")
        var xcfg = Project.Recon(); xcfg.authorized = true; xcfg.level = .testAccounts
        let ctx5 = ReconContext(domains: ["127.0.0.1"])
        let mine = "aaaaaaaa-2222-4333-8444-555555555555"
        for p in ["api/feed", "api/feed-safe", "api/vehicle/\(mine)/location", "api/safe/vehicle/\(mine)/location"] { ctx5.addAPIGET(URL(string: base.absoluteString + "/" + p)!) }
        let r5 = Reporter(scoper: Scoper([]), decisions: DecisionSet(appRules: [], repoFolders: []))
        let atk5 = Attacks(reporter: r5, ctx: ctx5, config: xcfg, secrets: xs)
        await TestAccounts(attacks: atk5).crossUserFromBrowser()
        let bola5 = r5.findings.filter { $0.checkID == "attack.api.bola" }
        let exp5 = r5.findings.filter { $0.checkID == "attack.api.excessive_data" }
        out.append(Result(name: "Cross-user: another user's object via a swapped ID is detected", ok: bola5.contains { $0.resource.contains("/api/vehicle/") },
                          detail: bola5.map { $0.title }.joined(separator: "; ").isEmpty ? "nothing found" : bola5.map { $0.title }.joined(separator: "; ")))
        out.append(Result(name: "Cross-user: route that checks ownership has no false positive", ok: !bola5.contains { $0.resource.contains("/safe/") }, detail: ""))
        out.append(Result(name: "Cross-user: list exposing other users' emails is detected", ok: exp5.contains { $0.resource.hasSuffix("/api/feed") }, detail: exp5.map { $0.title }.joined(separator: "; ")))
        out.append(Result(name: "Cross-user: list without personal data has no false positive", ok: !exp5.contains { $0.resource.hasSuffix("/api/feed-safe") }, detail: ""))

        // DOM XSS in a real browser (WebKit)
        let domHit = await Crawler.probeDOM(URL(string: base.absoluteString + "/dom#/search?q=x")!, param: "q")
        let domSafe = await Crawler.probeDOM(URL(string: base.absoluteString + "/dom-safe#/search?q=x")!, param: "q")
        out.append(Result(name: "DOM XSS: hash parameter written with innerHTML is detected", ok: domHit != nil, detail: domHit ?? "not triggered"))
        out.append(Result(name: "DOM XSS: textContent sink has no false positive", ok: domSafe == nil, detail: domSafe ?? "clean"))
        return out
    }
}
