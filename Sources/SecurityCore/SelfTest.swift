import Foundation
import Security

/// `DanielSecurity --selftest [http://127.0.0.1:PORT]`
/// Proves the detectors on known-vulnerable and known-safe inputs, so a quiet scan means "nothing there",
/// not "the check is broken": the escalation graph on IAM fixtures, the JWT key-confusion encoder, and -
/// against Scripts/vulnerable_server.py on localhost - each injection and bypass detector plus false-positive guards.
public enum SelfTest {
    public struct Result: Sendable { public var name: String; public var ok: Bool; public var detail: String }

    public static func run(server: String?) async -> [Result] {
        var out: [Result] = []
        out += iamTests()
        out += jwtTests()
        out.append(compatTest())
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
        return out
    }
}
