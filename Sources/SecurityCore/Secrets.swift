import Foundation

/// Shared secret detection: high-confidence key formats plus an entropy test for named settings,
/// tuned so names, ARNs, URLs, timestamps and secret *names* don't count as secret *values*.
public enum Secrets {
    public struct Pattern: Sendable {
        public let name: String
        public let regex: NSRegularExpression
        public let severity: Severity
    }

    static func p(_ name: String, _ re: String, _ sev: Severity) -> Pattern {
        Pattern(name: name, regex: try! NSRegularExpression(pattern: re), severity: sev)
    }

    public static let patterns: [Pattern] = [
        p("AWS access key ID", #"\b(AKIA|ASIA)[0-9A-Z]{16}\b"#, .critical),
        p("AWS secret access key", #"(?i)aws.{0,20}secret.{0,20}['"][0-9a-zA-Z/+]{40}['"]"#, .critical),
        p("Private key", #"-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED |)PRIVATE KEY-----"#, .critical),
        p("Stripe live secret key", #"\bsk_live_[0-9a-zA-Z]{20,}"#, .critical),
        p("Stripe restricted key", #"\brk_live_[0-9a-zA-Z]{20,}"#, .high),
        p("Stripe webhook secret", #"\bwhsec_[0-9a-zA-Z]{24,}"#, .high),
        p("OpenAI API key", #"\bsk-(proj-)?[A-Za-z0-9_\-]{32,}"#, .critical),
        p("Anthropic API key", #"\bsk-ant-[A-Za-z0-9_\-]{32,}"#, .critical),
        p("GitHub token", #"\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{30,}"#, .critical),
        p("Slack token", #"\bxox[baprs]-[0-9A-Za-z\-]{10,}"#, .high),
        p("Slack webhook", #"https://hooks\.slack\.com/services/[A-Z0-9/]+"#, .medium),
        p("SendGrid key", #"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"#, .critical),
        p("Twilio API key", #"\bSK[0-9a-fA-F]{32}\b"#, .high),
        p("Mailgun key", #"\bkey-[0-9a-f]{32}\b"#, .high),
        p("Google API key", #"\bAIza[0-9A-Za-z_\-]{35}\b"#, .low),
        p("Firebase DB URL", #"https://[a-z0-9\-]+\.firebaseio\.com"#, .info),
        p("JWT", #"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"#, .high),
        p("Database URL with password", #"\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis)://[^:\s/'"]+:[^@\s'"]{4,}@"#, .critical),
        p("Generic secret assignment", #"(?i)(client_?secret|api_?secret|secret_?key|private_?key|password|passwd)\s*[:=]\s*['"][^'"\s]{8,}['"]"#, .medium),
    ]

    static let highConfidenceRE = try! NSRegularExpression(pattern:
        #"(AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY|xox[baprs]-|ghp_[0-9A-Za-z]{36}|AIza[0-9A-Za-z_\-]{35}|sk-ant-[A-Za-z0-9_\-]{20,})"#)

    public static func highConfidence(_ v: String) -> Bool {
        highConfidenceRE.firstMatch(in: v, range: NSRange(v.startIndex..., in: v)) != nil
    }

    static let nameRE = try! NSRegularExpression(pattern: #"(secret|passw|pwd|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|signing)"#, options: .caseInsensitive)
    static let referenceSuffixRE = try! NSRegularExpression(pattern:
        #"(_|^)(NAME|NAMES|ARN|TABLE|ID|IDS|URL|URI|ENDPOINT|REGION|BUCKET|QUEUE|TOPIC|PATH|PREFIX|PARAM|PARAMETER|EXPIRY|EXPIRES|EXPIRATION|TTL|TIMESTAMP|TIME|DATE|AT|VERSION|HEADER|LENGTH|TYPE|ENABLED|MODE)$"#,
        options: .caseInsensitive)

    /// A setting name that suggests a secret, but not one that merely *refers* to a secret (…_NAME, …_ARN, …_TABLE).
    public static func isSecretName(_ k: String) -> Bool {
        let r = NSRange(k.startIndex..., in: k)
        return nameRE.firstMatch(in: k, range: r) != nil && referenceSuffixRE.firstMatch(in: k, range: r) == nil
    }

    /// True only for values that look like real keys/passwords: not names, ARNs, URLs, numbers or dates.
    public static func looksSecret(_ raw: String) -> Bool {
        let v = raw.trimmed
        if v.count < 12 || v.contains(" ") { return false }
        for pre in ["arn:", "/", "{{resolve", "http://", "https://", "s3://", "${", "$("] where v.hasPrefix(pre) { return false }
        if ["true", "false", "none", "null"].contains(v.lowercased()) { return false }
        if v.matches(#"^[\d.:TZ+\-]+$"#) { return false }                       // numbers, timestamps
        if v.matches(#"^[A-Za-z]+([-_./:][A-Za-z0-9]+)*$"#) { return false }     // identifiers: myapp-auth-tokens-prod
        let classes = [#"[a-z]"#, #"[A-Z]"#, #"\d"#, #"[^A-Za-z0-9]"#].filter { v.matches($0) }.count
        return classes >= 2 && entropy(v) >= 3.3
    }

    public static func entropy(_ s: String) -> Double {
        var counts: [Character: Int] = [:]
        for c in s { counts[c, default: 0] += 1 }
        let n = Double(s.count)
        return -counts.values.reduce(0) { $0 + Double($1) / n * log2(Double($1) / n) }
    }

    public static func mask(_ v: String) -> String {
        v.count > 16 ? "\(v.prefix(8))…\(v.suffix(4))" : "\(v.prefix(4))…"
    }

    public static func fix(for name: String) -> String {
        switch name {
        case "Google API key":
            "Google keys in apps are expected but MUST be restricted to your bundle ID / domain and the specific APIs in Google Cloud Console."
        case "Firebase DB URL":
            "Make sure Firebase security rules deny unauthenticated reads and writes."
        default:
            "Revoke/rotate this credential NOW, then move it server-side (Secrets Manager / SSM) - anything in an app binary, a website bundle or a git repo should be treated as public."
        }
    }
}
