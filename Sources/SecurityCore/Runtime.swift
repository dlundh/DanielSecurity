import Foundation

// MARK: - Shell

public struct ShellResult: Sendable {
    public var status: Int32
    public var stdout: Data
    public var stderr: String
    public var out: String { String(decoding: stdout, as: UTF8.self) }
}

public enum Shell {
    /// Apps launched from Finder get a minimal PATH, so look in the usual install locations.
    public static let searchPath: [String] = {
        let h = FileManager.default.homeDirectoryForCurrentUser.path
        let env = ProcessInfo.processInfo.environment["PATH"]?.split(separator: ":").map(String.init) ?? []
        return ["/opt/homebrew/bin", "/usr/local/bin", h + "/.local/bin", h + "/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"] + env
    }()

    public static func which(_ tool: String) -> String? {
        for dir in searchPath {
            let p = dir + "/" + tool
            if FileManager.default.isExecutableFile(atPath: p) { return p }
        }
        return nil
    }

    public static var environment: [String: String] {
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = searchPath.joined(separator: ":")
        env["AWS_PAGER"] = ""
        return env
    }

    /// Caps concurrent child processes so a big AWS account doesn't spawn hundreds at once.
    static let limiter = AsyncLimiter(12)

    /// Runs an executable without a shell (no quoting issues). Fully non-blocking: output goes to temp files
    /// and the termination handler resumes the caller, so no threads are parked while processes run.
    /// `env`: if set, the child gets a clean environment WITHOUT any of your AWS credentials/profile,
    /// plus these variables. Used for outsider tests so they never run with your access.
    public static func run(_ exe: String, _ args: [String], timeout: TimeInterval = 120, cwd: String? = nil,
                           env: [String: String]? = nil) async -> ShellResult {
        await limiter.acquire()
        let result = await launch(exe, args, timeout: timeout, cwd: cwd, env: env)
        await limiter.release()
        return result
    }

    static func outsiderEnvironment(_ extra: [String: String]) -> [String: String] {
        var e = environment.filter { !$0.key.hasPrefix("AWS_") }
        e["AWS_CONFIG_FILE"] = "/dev/null"
        e["AWS_SHARED_CREDENTIALS_FILE"] = "/dev/null"
        e["AWS_EC2_METADATA_DISABLED"] = "true"
        e["AWS_PAGER"] = ""
        for (k, v) in extra { e[k] = v }
        return e
    }

    private static func launch(_ exe: String, _ args: [String], timeout: TimeInterval, cwd: String?, env: [String: String]? = nil) async -> ShellResult {
        await withCheckedContinuation { cont in
            let fm = FileManager.default
            let base = fm.temporaryDirectory.appendingPathComponent("ds-\(UUID().uuidString)")
            let outURL = base.appendingPathExtension("out"), errURL = base.appendingPathExtension("err")
            fm.createFile(atPath: outURL.path, contents: nil)
            fm.createFile(atPath: errURL.path, contents: nil)
            guard let outH = try? FileHandle(forWritingTo: outURL), let errH = try? FileHandle(forWritingTo: errURL) else {
                cont.resume(returning: ShellResult(status: -1, stdout: Data(), stderr: "couldn't create temp files"))
                return
            }
            let p = Process()
            p.executableURL = URL(fileURLWithPath: exe)
            p.arguments = args
            p.environment = env.map { outsiderEnvironment($0) } ?? environment
            if let cwd { p.currentDirectoryURL = URL(fileURLWithPath: cwd) }
            p.standardOutput = outH
            p.standardError = errH
            p.standardInput = FileHandle.nullDevice
            p.terminationHandler = { proc in
                try? outH.close(); try? errH.close()
                let out = (try? Data(contentsOf: outURL)) ?? Data()
                let err = (try? Data(contentsOf: errURL)) ?? Data()
                try? FileManager.default.removeItem(at: outURL); try? FileManager.default.removeItem(at: errURL)
                cont.resume(returning: ShellResult(status: proc.terminationStatus, stdout: out, stderr: String(decoding: err, as: UTF8.self)))
            }
            do { try p.run() } catch {
                try? outH.close(); try? errH.close()
                try? fm.removeItem(at: outURL); try? fm.removeItem(at: errURL)
                cont.resume(returning: ShellResult(status: -1, stdout: Data(), stderr: error.localizedDescription))
                return
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { if p.isRunning { p.terminate() } }
        }
    }

    /// Blocking variant for quick, one-off calls from synchronous code (e.g. `git ls-files`).
    public static func runSync(_ exe: String, _ args: [String], timeout: TimeInterval = 120, cwd: String? = nil) -> ShellResult {
        let sema = DispatchSemaphore(value: 0)
        var result = ShellResult(status: -1, stdout: Data(), stderr: "")
        Task.detached {
            result = await launch(exe, args, timeout: timeout, cwd: cwd)
            sema.signal()
        }
        sema.wait()
        return result
    }
}

/// Simple async semaphore.
public actor AsyncLimiter {
    private var available: Int
    private var waiters: [CheckedContinuation<Void, Never>] = []
    public init(_ n: Int) { available = n }
    public func acquire() async {
        if available > 0 { available -= 1; return }
        await withCheckedContinuation { waiters.append($0) }
    }
    public func release() {
        if waiters.isEmpty { available += 1 } else { waiters.removeFirst().resume() }
    }
}

// MARK: - Reporter

/// Thread-safe collector. Scopes and applies decisions as findings arrive.
public final class Reporter: @unchecked Sendable {
    private let lock = NSLock()
    private var _findings: [Finding] = []
    private var _log: [String] = []
    private var _attempts: [Attempt] = []
    private var _actions: [AttackAction] = []
    /// Set before the modules run. Non-nil means this is a stealth / live-attack run.
    public var stealth: Stealth?
    private var _progress = 0.0
    private var _stage = "Starting"
    private var seen = Set<String>()
    public let scoper: Scoper
    public let decisions: DecisionSet
    /// Called (on any thread) whenever something changes. The app throttles UI updates.
    public var onChange: (@Sendable () -> Void)?
    public private(set) var cancelled = false

    public init(scoper: Scoper, decisions: DecisionSet) {
        self.scoper = scoper
        self.decisions = decisions
    }

    public func add(_ f: Finding) {
        var f = f
        f.scope = scoper.classify(f)
        f.decision = decisions.decision(for: f)
        lock.lock()
        let fresh = seen.insert(f.id).inserted
        if fresh { _findings.append(f) }
        lock.unlock()
        if fresh { onChange?() }
    }

    /// Record something the attacker's view tried (worked or not).
    public func attempt(_ area: String, _ target: String, _ outcome: Attempt.Outcome, _ detail: String) {
        lock.lock(); _attempts.append(Attempt(area, target, outcome, detail)); lock.unlock()
    }
    public var attempts: [Attempt] { lock.lock(); defer { lock.unlock() }; return _attempts }

    /// Record one request for the live-attack timeline (only kept during a stealth run).
    public func record(_ a: AttackAction) {
        lock.lock(); _actions.append(a); if _actions.count > 4000 { _actions.removeFirst(_actions.count - 4000) }; lock.unlock()
        onChange?()
    }
    public var actions: [AttackAction] { lock.lock(); defer { lock.unlock() }; return _actions }
    /// A sink HTTPClient can call from any thread, used only when this is a stealth run.
    public var actionSink: (@Sendable (AttackAction) -> Void)? {
        guard stealth != nil else { return nil }
        return { [weak self] a in self?.record(a) }
    }

    public func note(_ msg: String) {
        let ts = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        lock.lock(); _log.append("\(ts)  \(msg)"); if _log.count > 500 { _log.removeFirst(_log.count - 500) }; lock.unlock()
        onChange?()
    }

    public func stage(_ s: String, _ progress: Double) {
        lock.lock(); _stage = s; _progress = min(1, max(0, progress)); lock.unlock()
        onChange?()
    }

    public func cancel() { lock.lock(); cancelled = true; lock.unlock() }

    public var findings: [Finding] { lock.lock(); defer { lock.unlock() }; return _findings }
    public var log: [String] { lock.lock(); defer { lock.unlock() }; return _log }
    public var progress: Double { lock.lock(); defer { lock.unlock() }; return _progress }
    public var currentStage: String { lock.lock(); defer { lock.unlock() }; return _stage }
}

// MARK: - JSON helpers (the AWS CLI returns loosely typed JSON)

public typealias J = [String: Any]

extension Dictionary where Key == String, Value == Any {
    func s(_ k: String) -> String { (self[k] as? String) ?? (self[k].map { "\($0)" } ?? "") }
    func str(_ k: String) -> String? { self[k] as? String }
    func d(_ k: String) -> J { (self[k] as? J) ?? [:] }
    func a(_ k: String) -> [J] { (self[k] as? [J]) ?? [] }
    func strings(_ k: String) -> [String] {
        if let x = self[k] as? [String] { return x }
        if let x = self[k] as? String { return [x] }
        return []
    }
    func b(_ k: String) -> Bool { (self[k] as? Bool) ?? ((self[k] as? NSNumber)?.boolValue ?? false) }
    func i(_ k: String) -> Int? { (self[k] as? NSNumber)?.intValue ?? (self[k] as? Int) }
    func has(_ k: String) -> Bool { self[k] != nil && !(self[k] is NSNull) }
}

func jsonString(_ o: Any, max: Int = 400) -> String {
    guard JSONSerialization.isValidJSONObject(o),
          let d = try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .withoutEscapingSlashes]) else { return "\(o)" }
    return String(String(decoding: d, as: UTF8.self).prefix(max))
}

func parseJSON(_ s: String) -> Any? {
    guard let d = s.data(using: .utf8) else { return nil }
    return try? JSONSerialization.jsonObject(with: d)
}

/// AWS dates come in several ISO-8601 flavours.
func parseDate(_ v: Any?) -> Date? {
    if let n = v as? NSNumber { return Date(timeIntervalSince1970: n.doubleValue) }
    guard let s = v as? String, !s.isEmpty else { return nil }
    let f1 = ISO8601DateFormatter()
    f1.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let d = f1.date(from: s) { return d }
    f1.formatOptions = [.withInternetDateTime]
    if let d = f1.date(from: s) { return d }
    let df = DateFormatter()
    df.locale = Locale(identifier: "en_US_POSIX")
    for fmt in ["yyyy-MM-dd'T'HH:mm:ss.SSSZ", "yyyy-MM-dd'T'HH:mm:ssZ", "yyyy-MM-dd'T'HH:mm:ss.SSSSSSZ"] {
        df.dateFormat = fmt
        if let d = df.date(from: s) { return d }
    }
    return nil
}

func daysSince(_ d: Date) -> Int { Int(Date().timeIntervalSince(d) / 86400) }

extension String {
    func matches(_ pattern: String, _ opts: NSRegularExpression.Options = []) -> Bool {
        (try? NSRegularExpression(pattern: pattern, options: opts))?
            .firstMatch(in: self, range: NSRange(startIndex..., in: self)) != nil
    }
    func firstMatch(_ pattern: String, _ opts: NSRegularExpression.Options = []) -> String? {
        guard let re = try? NSRegularExpression(pattern: pattern, options: opts),
              let m = re.firstMatch(in: self, range: NSRange(startIndex..., in: self)),
              let r = Range(m.range, in: self) else { return nil }
        return String(self[r])
    }
    func allMatches(_ pattern: String, _ opts: NSRegularExpression.Options = []) -> [(String, Int)] {
        guard let re = try? NSRegularExpression(pattern: pattern, options: opts) else { return [] }
        return re.matches(in: self, range: NSRange(startIndex..., in: self)).compactMap { m in
            guard let r = Range(m.range, in: self) else { return nil }
            return (String(self[r]), m.range.location)
        }
    }
    var trimmed: String { trimmingCharacters(in: .whitespacesAndNewlines) }
}

/// Run async work with bounded parallelism.
func forEachConcurrently<T>(_ items: [T], limit: Int, _ body: @escaping (T) async -> Void) async {
    await withTaskGroup(of: Void.self) { g in
        var it = items.makeIterator()
        for _ in 0..<min(limit, items.count) {
            if let x = it.next() { g.addTask { await body(x) } }
        }
        while await g.next() != nil {
            if let x = it.next() { g.addTask { await body(x) } }
        }
    }
}
