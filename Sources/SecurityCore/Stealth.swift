import Foundation

// Stealth / live-attack mode: run the same read-only checks, but without announcing DanielSecurity,
// so you can watch your own monitoring (outside this tool) react to realistic attacker traffic.
// It changes only HOW requests look and how fast they go - never WHAT is sent. Still read-only:
// no password guessing, no data creation, only same-value writes to a test account's own attributes.

public struct Stealth: Codable, Sendable {
    public enum Pacing: String, Codable, Sendable, CaseIterable {
        case realistic = "Realistic"   // low and uneven, like a careful attacker - gives you time to react
        case fast = "Fast"             // as quick as the checks allow - a loud, obvious burst
    }
    public var pacing: Pacing
    public var identity: String        // a random handle used in place of anything that says "DanielSecurity"
    public var userAgents: [String]

    public init(pacing: Pacing = .realistic, identity: String? = nil, userAgents: [String]? = nil) {
        self.pacing = pacing
        self.identity = identity ?? Stealth.randomIdentity()
        self.userAgents = userAgents ?? Stealth.defaultUserAgents
    }

    /// A believable client string, chosen fresh per request so the traffic looks varied.
    public func ua() -> String { userAgents.randomElement() ?? Stealth.defaultUserAgents[0] }

    /// Wait a realistic, uneven moment before a request (no-op in fast mode).
    public func pace() async {
        guard pacing == .realistic else { return }
        let ms = UInt64.random(in: 350...1500)
        try? await Task.sleep(nanoseconds: ms * 1_000_000)
    }

    /// A probe email that looks like a real sign-up, at a reserved domain that can't reach anyone.
    public func probeEmail() -> String { "\(identity).\(Int.random(in: 1000...9999))@example.com" }

    /// A forged, unsigned (alg=none) token claiming admin - the same test as always, but the
    /// subject is a random handle instead of "danielsecurity", so it reads like a real forgery.
    public func forgedAdminToken() -> String { Stealth.forgedAdminToken(sub: identity) }

    public static func forgedAdminToken(sub: String) -> String {
        func seg(_ s: String) -> String {
            Data(s.utf8).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        }
        let header = #"{"alg":"none","typ":"JWT"}"#
        let payload = "{\"sub\":\"\(sub)\",\"cognito:groups\":[\"admin\"],\"exp\":4102444800}"
        return seg(header) + "." + seg(payload) + "."
    }

    public static func randomIdentity() -> String {
        let first = ["alex", "sam", "jordan", "casey", "morgan", "taylor", "riley", "jamie", "chris", "pat", "robin", "drew"]
        let last = ["lee", "ramos", "khan", "silva", "novak", "park", "cole", "reyes", "ford", "wells", "diaz", "moss"]
        return "\(first.randomElement()!).\(last.randomElement()!)\(Int.random(in: 10...99))"
    }

    // Current, ordinary-looking clients: desktop browsers, a phone browser, and an iOS app networking stack.
    public static let defaultUserAgents = [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        "okhttp/4.12.0",
        "WeatherNow/3.2.0 CFNetwork/1498.700.2 Darwin/23.6.0",
    ]
}

/// One request made during a run, for the live timeline. Values are never recorded - only where it went.
public struct AttackAction: Codable, Hashable, Sendable, Identifiable {
    public var time: Date
    public var kind: String      // http, ws, aws
    public var method: String    // GET/POST/… , CONNECT (ws), or an AWS service
    public var host: String
    public var path: String      // path only, never the query (keeps keys/tokens out)
    public var ua: String
    public var status: String    // "200", "403", "sent", "err"
    public var mine: Bool        // true when it targets your own infrastructure

    public init(time: Date = Date(), kind: String, method: String, host: String, path: String, ua: String, status: String, mine: Bool) {
        self.time = time; self.kind = kind; self.method = method; self.host = host
        self.path = path; self.ua = ua; self.status = status; self.mine = mine
    }
    public var id: String { "\(time.timeIntervalSince1970)|\(method)|\(host)\(path)|\(status)" }

    /// Hosts that aren't yours, so the timeline can mark them (certificate logs, code search, key-validation).
    static let externalHosts = ["crt.sh", "certspotter", "ip-ranges.amazonaws.com", "cloudflare.com",
                                "github.com", "api.github.com", "api.stripe.com", "api.openai.com",
                                "api.anthropic.com", "api.sendgrid.com", "slack.com"]
    public static func external(_ host: String) -> Bool { externalHosts.contains { host == $0 || host.hasSuffix("." + $0) } }
}
