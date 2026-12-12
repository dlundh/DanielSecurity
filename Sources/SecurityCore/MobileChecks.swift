import Foundation

// iOS app bundle analysis (.ipa / .xcarchive / .app). OWASP MASVS v2 + Mobile Top 10 (2024).
// App Store downloads are FairPlay-encrypted: analyse an IPA exported from Xcode instead.

final class MobileScanner: @unchecked Sendable {
    let r: Reporter
    let path: String
    var seenSecrets = Set<String>()

    init(reporter: Reporter, path: String) {
        r = reporter
        self.path = (path as NSString).expandingTildeInPath
    }

    func add(_ id: String, _ title: String, _ sev: Severity, _ res: String = "", ev: String = "", fix: String = "",
             refs: [String] = [Refs.masvs, Refs.mobileTop10]) {
        r.add(Finding(id, title, sev, .mobile, resource: res, evidence: ev, fix: fix, refs: refs))
    }

    func run() async {
        let fm = FileManager.default
        guard fm.fileExists(atPath: path) else {
            add("ios.bundle.missing", "IPA / app path not found", .info, path)
            return
        }
        var tmp: URL?
        var apps: [URL] = []
        let url = URL(fileURLWithPath: path)
        if url.pathExtension.lowercased() == "ipa" {
            let dir = fm.temporaryDirectory.appendingPathComponent("danielsecurity-ipa-\(UUID().uuidString)")
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
            tmp = dir
            let res = await Shell.run("/usr/bin/ditto", ["-x", "-k", path, dir.path], timeout: 300)
            if res.status != 0 { add("ios.bundle.error", "Couldn't unpack the IPA", .info, path, ev: res.stderr); return }
            apps = contents(dir.appendingPathComponent("Payload")).filter { $0.pathExtension == "app" }
        } else if url.pathExtension == "xcarchive" {
            apps = contents(url.appendingPathComponent("Products/Applications")).filter { $0.pathExtension == "app" }
        } else if url.pathExtension == "app" {
            apps = [url]
        }
        defer { if let tmp { try? fm.removeItem(at: tmp) } }
        guard let app = apps.first else {
            add("ios.bundle.noapp", "No .app found inside the bundle", .info, path)
            return
        }
        guard let info = plist(app.appendingPathComponent("Info.plist")) else { return }
        infoPlist(info, app)
        binary(app, info)
        bundleFiles(app)
        provisioning(app)
    }

    func contents(_ u: URL) -> [URL] {
        (try? FileManager.default.contentsOfDirectory(at: u, includingPropertiesForKeys: nil)) ?? []
    }

    func plist(_ u: URL) -> J? {
        guard let d = try? Data(contentsOf: u) else { return nil }
        return (try? PropertyListSerialization.propertyList(from: d, format: nil)) as? J
    }

    func infoPlist(_ info: J, _ app: URL) {
        let res = "\(info.s("CFBundleIdentifier")) \(info.s("CFBundleShortVersionString"))"
        add("ios.info", "Analysed \(info.str("CFBundleName") ?? app.deletingPathExtension().lastPathComponent) (\(res))", .info, res,
            ev: "MinimumOSVersion=\(info.s("MinimumOSVersion"))")
        if let mv = Double(info.s("MinimumOSVersion").split(separator: ".").prefix(2).joined(separator: ".")), mv < 16 {
            add("ios.min_os", "Minimum iOS version \(info.s("MinimumOSVersion")) (allows unpatched OS versions)", .low, res,
                fix: "Raise the deployment target to a version that still gets security updates.")
        }
        let ats = info.d("NSAppTransportSecurity")
        if ats.b("NSAllowsArbitraryLoads") {
            add("ios.ats.arbitrary", "App Transport Security disabled (NSAllowsArbitraryLoads = YES)", .high, res,
                fix: "Remove NSAllowsArbitraryLoads and move any http:// endpoints to HTTPS.",
                refs: ["https://mas.owasp.org/MASVS/08-MASVS-NETWORK/", Refs.mobileTop10])
        } else {
            add("ios.ats", "App Transport Security enforced", .pass, res)
        }
        for k in ["NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking"] where ats.b(k) {
            add("ios.ats.partial", "ATS exception \(k) = YES", .low, res)
        }
        for (dom, cfgAny) in ats.d("NSExceptionDomains") {
            let cfg = cfgAny as? J ?? [:]
            if cfg.b("NSExceptionAllowsInsecureHTTPLoads") || cfg.b("NSTemporaryExceptionAllowsInsecureHTTPLoads") {
                add("ios.ats.domain", "ATS allows cleartext HTTP to \(dom)", .medium, res, fix: "Move that host to HTTPS and drop the exception.")
            }
            if ["TLSv1.0", "TLSv1.1"].contains(cfg.s("NSExceptionMinimumTLSVersion")) {
                add("ios.ats.tls", "ATS allows \(cfg.s("NSExceptionMinimumTLSVersion")) for \(dom)", .medium, res)
            }
        }
        for t in info.a("CFBundleURLTypes") {
            for scheme in t.strings("CFBundleURLSchemes") where !(scheme.hasPrefix("fb") || scheme.hasPrefix("com.googleusercontent") || scheme.hasPrefix("amzn")) {
                add("ios.urlscheme", "Custom URL scheme '\(scheme)://' registered", .info, res,
                    fix: "Any app or website can open it. Treat every parameter as hostile; never accept tokens or perform state-changing actions via custom schemes (use Universal Links).",
                    refs: ["https://mas.owasp.org/MASVS/09-MASVS-PLATFORM/"])
            }
        }
        if info.b("UIFileSharingEnabled") || info.b("LSSupportsOpeningDocumentsInPlace") {
            add("ios.filesharing", "Documents folder is visible in the Files app", .medium, res,
                fix: "Turn off UIFileSharingEnabled unless intended - anything in Documents/ becomes user-browsable.")
        }
        let perms = info.keys.filter { $0.hasPrefix("NS") && $0.hasSuffix("UsageDescription") }.sorted()
        if !perms.isEmpty {
            add("ios.permissions", "App declares \(perms.count) privacy permissions", .info, res, ev: perms.joined(separator: ", "),
                fix: "Confirm each is still needed and matches your App Store privacy label (MASVS-PRIVACY).")
        }
        if info.strings("UIBackgroundModes").contains("location") {
            add("ios.bg_location", "Background location mode enabled", .low, res, fix: "Keep it only if a feature truly needs it.")
        }
    }

    func binary(_ app: URL, _ info: J) {
        let exe = app.appendingPathComponent(info.str("CFBundleExecutable") ?? app.deletingPathExtension().lastPathComponent)
        guard let data = try? Data(contentsOf: exe) else { return }
        let name = exe.lastPathComponent
        let mo = MachO.parse(data)
        if mo.encrypted {
            add("ios.binary.encrypted", "Binary is FairPlay-encrypted, so string and symbol analysis is limited", .info, name,
                fix: "Use an IPA exported from Xcode (Ad Hoc / Development) for full analysis.")
        }
        if mo.valid && !mo.pie {
            add("ios.binary.pie", "Binary not built as PIE (no ASLR)", .medium, name, fix: "Enable Position Independent Executable (the Xcode default).")
        }
        func has(_ s: String) -> Bool { data.range(of: Data(s.utf8)) != nil }
        if !has("___stack_chk_guard") && !has("___stack_chk_fail") {
            add("ios.binary.canary", "No stack canary symbols found", .low, name, fix: "Build with -fstack-protector-all (default for Swift/clang).")
        }
        let insecure: [(String, String, Severity, String)] = [
            ("_CC_MD5", "Uses MD5 (CommonCrypto)", .low, "MASVS-CRYPTO-1"), ("_CC_SHA1", "Uses SHA-1 (CommonCrypto)", .low, "MASVS-CRYPTO-1"),
            ("_kCCAlgorithmDES", "Uses DES", .medium, "MASVS-CRYPTO-1"), ("_kCCOptionECBMode", "Uses ECB block mode", .medium, "MASVS-CRYPTO-1"),
            ("_strcpy", "Uses strcpy (buffer overflow risk)", .low, "MASVS-CODE-4"), ("_gets", "Uses gets()", .medium, "MASVS-CODE-4"),
        ]
        for (sym, title, sev, masvs) in insecure where has(sym + "\0") {
            add("ios.api.\(sym.trimmingCharacters(in: CharacterSet(charactersIn: "_")))", title, sev, name, ev: masvs,
                fix: "Swap for CryptoKit (SHA256 / AES-GCM) or safe string APIs.", refs: ["https://mas.owasp.org/MASVS/06-MASVS-CRYPTO/"])
        }
        if has("get-task-allow"), let r = data.range(of: Data("get-task-allow".utf8)),
           String(decoding: data[r.upperBound..<min(data.endIndex, r.upperBound + 80)], as: UTF8.self).contains("<true/>") {
            if path.hasSuffix(".xcarchive") || path.contains(".xcarchive/") {
                add("ios.debuggable.archive", "Archive is development-signed (normal - Xcode re-signs on export)", .info, name,
                    fix: "Expected for .xcarchive files. Check the exported App Store build instead if you want to confirm get-task-allow is false.")
            } else {
                add("ios.debuggable", "Embedded entitlements contain get-task-allow = true (debuggable)", .high, name,
                    fix: "Release builds must be signed with a distribution profile.")
            }
        }
        scanSecrets(data, "binary:\(name)")
        let text = String(decoding: data, as: UTF8.self)
        let urls = Set(text.allMatches(#"http://[A-Za-z0-9.\-]+(/[!-~]{0,80})?"#).map { $0.0 })
            .filter { !$0.matches(#"apple\.com|w3\.org|localhost|127\.0\.0\.1|example\.|xmlsoap|purl\.org|ns\.adobe|schemas\.|openid\.net|xml\.org"#) }
        if !urls.isEmpty {
            add("ios.cleartext_urls", "\(urls.count) cleartext http:// URLs embedded in the binary", .low, name,
                ev: urls.sorted().prefix(15).joined(separator: ", "), fix: "Switch them to https:// (ATS blocks them unless excepted).")
        }
    }

    func bundleFiles(_ app: URL) {
        let fm = FileManager.default
        guard let en = fm.enumerator(at: app, includingPropertiesForKeys: [.fileSizeKey, .isRegularFileKey]) else { return }
        while let f = en.nextObject() as? URL {
            guard (try? f.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
                  let size = try? f.resourceValues(forKeys: [.fileSizeKey]).fileSize, size < 5_000_000 else { continue }
            let rel = String(f.path.dropFirst(app.path.count + 1))
            let ext = f.pathExtension.lowercased()
            if ["amplifyconfiguration.json", "awsconfiguration.json", "amplify_outputs.json", "GoogleService-Info.plist"].contains(f.lastPathComponent) {
                backendConfig(f, rel)
            }
            if ["pem", "p12", "key", "pfx", "cer", "der", "crt"].contains(ext) {
                let priv = ["p12", "key", "pfx"].contains(ext) || ((try? Data(contentsOf: f)).map { $0.range(of: Data("PRIVATE KEY".utf8)) != nil } ?? false)
                add("ios.bundle.keyfile", "Key or certificate file bundled: \(rel)", priv ? .critical : .info, rel,
                    fix: priv ? "Never ship private keys or .p12 files in an app." : "Public cert (pinning?) - fine if intended.")
            }
            if ["sqlite", "db", "realm"].contains(ext) {
                add("ios.bundle.db", "Database bundled in the app: \(rel)", .low, rel, fix: "Make sure it holds no seed credentials or real user data.")
            }
            if f.lastPathComponent == ".env" || ext == "env" || f.lastPathComponent == "secrets.json" {
                add("ios.bundle.envfile", "Environment / secrets file bundled: \(rel)", .high, rel)
            }
            if SourceScanner.textExtensions.contains(ext) || ["js", "jsbundle", "bundle"].contains(ext) {
                if let d = try? Data(contentsOf: f) { scanSecrets(d, rel) }
            }
        }
        if !fm.fileExists(atPath: app.appendingPathComponent("PrivacyInfo.xcprivacy").path) {
            add("ios.privacy_manifest", "No PrivacyInfo.xcprivacy privacy manifest", .low, app.lastPathComponent,
                fix: "Apple requires a privacy manifest declaring required-reason APIs and tracking domains.",
                refs: ["https://developer.apple.com/documentation/bundleresources/privacy-manifest-files"])
        }
    }

    func backendConfig(_ f: URL, _ rel: String) {
        let text = (try? String(contentsOf: f, encoding: .utf8)) ?? ""
        let pools = Set(text.allMatches(#"(us|eu|ap|ca|sa|me|af)-[a-z]+-\d_[A-Za-z0-9]{9}"#).map { $0.0 })
        let ids = text.allMatches(#"(us|eu|ap|ca|sa|me|af)-[a-z]+-\d:[0-9a-f\-]{36}"#).count
        let keys = text.allMatches(#"da2-[a-z0-9]{26}"#).map { $0.0 }
        add("ios.backend_config", "Backend config shipped in the app: \(rel)", .info, rel,
            ev: "user pools=\(pools.sorted()) identity pools=\(ids) AppSync API keys=\(keys.count)",
            fix: "These IDs are public by design. Security has to come from Cognito settings, IAM role scoping and API authorizers - never from hiding them.")
        if let k = keys.first {
            add("ios.appsync_apikey", "AppSync API key embedded in the app", .medium, rel, ev: "\(k.prefix(8))…",
                fix: "API keys are public once shipped. Use them only for truly public read-only data; protect everything else with Cognito.")
        }
        let buckets = Set(text.allMatches(#"(?<="[Bb]ucket"\s{0,3}:\s{0,3}")[^"]+"#).map { $0.0 })
        if !buckets.isEmpty {
            add("ios.s3_bucket", "S3 bucket name(s) in app config: \(buckets.sorted().joined(separator: ", "))", .info, rel,
                fix: "Make sure these buckets are private and uploads go through scoped presigned URLs or per-user prefixes.")
        }
    }

    func provisioning(_ app: URL) {
        guard let raw = try? Data(contentsOf: app.appendingPathComponent("embedded.mobileprovision")),
              let s = raw.range(of: Data("<?xml".utf8)), let e = raw.range(of: Data("</plist>".utf8)),
              let prof = (try? PropertyListSerialization.propertyList(from: raw[s.lowerBound..<e.upperBound], format: nil)) as? J else { return }
        let ent = prof.d("Entitlements")
        if ent.b("get-task-allow") {
            add("ios.prov.debug", "Development provisioning profile (get-task-allow = true)", .info, "embedded.mobileprovision",
                fix: "Expected for dev / ad-hoc builds; App Store builds must use the distribution profile.")
        }
        if prof.b("ProvisionsAllDevices") {
            add("ios.prov.enterprise", "Enterprise profile (runs on any device)", .medium, "embedded.mobileprovision")
        }
    }

    func scanSecrets(_ data: Data, _ whereFound: String) {
        let text = String(decoding: data, as: UTF8.self)
        for f in SourceScanner.secretFindings(in: text, file: whereFound, category: .mobile, seen: &seenSecrets) { r.add(f) }
    }
}

enum MachO {
    struct Info { var valid = false; var pie = false; var encrypted = false }

    static func parse(_ d: Data) -> Info {
        guard d.count > 64 else { return Info() }
        func u32be(_ o: Int) -> UInt32 { d.subdata(in: o..<o + 4).withUnsafeBytes { $0.load(as: UInt32.self) }.bigEndian }
        func u32le(_ o: Int) -> UInt32 { d.subdata(in: o..<o + 4).withUnsafeBytes { $0.load(as: UInt32.self) }.littleEndian }
        var off = 0
        if u32be(0) == 0xCAFEBABE {
            let n = Int(u32be(4))
            off = Int(u32be(16))
            for i in 0..<n where 8 + i * 20 + 20 <= d.count {
                if u32be(8 + i * 20) == 0x0100000C { off = Int(u32be(8 + i * 20 + 8)); break }  // arm64
            }
        }
        guard off + 32 <= d.count, u32le(off) == 0xFEEDFACF else { return Info() }
        let ncmds = Int(u32le(off + 16)), flags = u32le(off + 24)
        var info = Info(valid: true, pie: flags & 0x200000 != 0, encrypted: false)
        var p = off + 32
        for _ in 0..<ncmds where p + 20 <= d.count {
            let cmd = u32le(p), size = Int(u32le(p + 4))
            if cmd == 0x2C { info.encrypted = u32le(p + 16) != 0 }   // LC_ENCRYPTION_INFO_64
            if size == 0 { break }
            p += size
        }
        return info
    }
}
