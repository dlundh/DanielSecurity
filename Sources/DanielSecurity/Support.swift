import SwiftUI
import AppKit
import Security
import UserNotifications
import UniformTypeIdentifiers
import SecurityCore

/// Optional test-user access token per project, kept in the login keychain (never in projects.json).
enum Keychain {
    static let service = "DanielSecurity.testToken"

    static func save(_ id: UUID, _ token: String) {
        delete(id)
        guard !token.isEmpty else { return }
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                kSecAttrAccount as String: id.uuidString, kSecValueData as String: Data(token.utf8)]
        SecItemAdd(q as CFDictionary, nil)
    }

    static func load(_ id: UUID) -> String? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                kSecAttrAccount as String: id.uuidString, kSecReturnData as String: true,
                                kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(decoding: d, as: UTF8.self)
    }

    static func delete(_ id: UUID) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                kSecAttrAccount as String: id.uuidString]
        SecItemDelete(q as CFDictionary)
        for k in ["A-password", "A-token", "B-password", "B-token"] { set(id, k, "") }
    }

    /// Per-project named secrets (test account passwords/tokens).
    static let accountService = "DanielSecurity.testAccounts"

    static func set(_ id: UUID, _ name: String, _ value: String) {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: accountService,
                                   kSecAttrAccount as String: "\(id.uuidString)-\(name)"]
        SecItemDelete(base as CFDictionary)
        guard !value.isEmpty else { return }
        var q = base
        q[kSecValueData as String] = Data(value.utf8)
        SecItemAdd(q as CFDictionary, nil)
    }

    static func get(_ id: UUID, _ name: String) -> String {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: accountService,
                                kSecAttrAccount as String: "\(id.uuidString)-\(name)", kSecReturnData as String: true,
                                kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return "" }
        return String(decoding: d, as: UTF8.self)
    }

    static func scanSecrets(for p: Project) -> ScanSecrets {
        ScanSecrets(bearer: load(p.id) ?? "",
                    userA: .init(username: p.recon.testUserA, password: get(p.id, "A-password"), token: get(p.id, "A-token")),
                    userB: .init(username: p.recon.testUserB, password: get(p.id, "B-password"), token: get(p.id, "B-token")))
    }
}

enum Notifier {
    static func requestAuthorization() {
        guard Bundle.main.bundleIdentifier != nil else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    /// Only notifies when the app isn't frontmost (long scans finish while you do other things).
    static func post(title: String, body: String) {
        guard Bundle.main.bundleIdentifier != nil, !NSApp.isActive else { return }
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = body
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
    }
}

/// Profiles from ~/.aws/config and ~/.aws/credentials.
enum AWSProfiles {
    static func list() -> [String] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var names = Set<String>()
        for (file, prefix) in [("/.aws/config", "profile "), ("/.aws/credentials", "")] {
            let text = (try? String(contentsOfFile: home + file, encoding: .utf8)) ?? ""
            for line in text.split(separator: "\n") {
                let l = line.trimmingCharacters(in: .whitespaces)
                guard l.hasPrefix("["), l.hasSuffix("]") else { continue }
                var n = String(l.dropFirst().dropLast())
                if !prefix.isEmpty, n.hasPrefix(prefix) { n = String(n.dropFirst(prefix.count)) }
                if n.hasPrefix("sso-session ") || n.hasPrefix("services ") { continue }
                names.insert(n)
            }
        }
        return names.sorted()
    }
}

extension Severity {
    var color: Color {
        switch self {
        case .critical: Color(red: 1.0, green: 0.30, blue: 0.43)
        case .high: Color(red: 1.0, green: 0.54, blue: 0.24)
        case .medium: Color(red: 0.96, green: 0.77, blue: 0.26)
        case .low: Color(red: 0.35, green: 0.69, blue: 1.0)
        case .info: .secondary
        case .pass: Color(red: 0.20, green: 0.83, blue: 0.60)
        }
    }
}

extension FindingCategory {
    var symbol: String {
        switch self {
        case .attack: "point.3.filled.connected.trianglepath.dotted"
        case .exposure: "eye"
        case .aws: "cloud"
        case .endpoints: "network"
        case .dns: "envelope.badge.shield.half.filled"
        case .mobile: "iphone"
        case .source: "chevron.left.forwardslash.chevron.right"
        case .dependencies: "shippingbox"
        case .supplyChain: "link"
        case .accounts: "person.badge.key"
        }
    }
}

func scoreColor(_ s: Int) -> Color {
    s >= 80 ? Severity.pass.color : s >= 55 ? .accentColor : s >= 35 ? Severity.medium.color : Severity.critical.color
}

func choosePath(directories: Bool, types: [String] = []) -> String? {
    let p = NSOpenPanel()
    p.canChooseDirectories = directories
    p.canChooseFiles = !directories
    p.allowsMultipleSelection = false
    p.treatsFilePackagesAsDirectories = false
    if !types.isEmpty { p.allowedContentTypes = types.compactMap { UTType(filenameExtension: $0) } }
    guard p.runModal() == .OK, let u = p.url else { return nil }
    return (u.path as NSString).abbreviatingWithTildeInPath
}

func relativeDate(_ d: Date) -> String {
    let f = RelativeDateTimeFormatter()
    f.unitsStyle = .short
    return f.localizedString(for: d, relativeTo: Date())
}


/// Multi-line list editor that keeps the raw text while typing and writes clean lines back.
struct LinesEditor: View {
    @Binding var items: [String]
    var placeholder = ""
    var height: CGFloat = 60
    @State private var text = ""

    var body: some View {
        ZStack(alignment: .topLeading) {
            TextEditor(text: $text)
                .font(.system(.body, design: .monospaced))
                .scrollContentBackground(.hidden)
                .frame(height: height)
            if text.isEmpty {
                Text(placeholder).font(.system(.body, design: .monospaced)).foregroundStyle(.tertiary)
                    .padding(.leading, 5).padding(.top, 1).allowsHitTesting(false)
            }
        }
        .padding(4)
        .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 6))
        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.quaternary))
        .onAppear { text = items.joined(separator: "\n") }
        .onChange(of: text) { _, t in
            items = t.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        }
    }
}

/// Comma-separated single-line list field.
struct ListField: View {
    let title: String
    @Binding var items: [String]
    var prompt = ""
    @State private var text = ""

    var body: some View {
        TextField(title, text: $text, prompt: Text(prompt))
            .onAppear { text = items.joined(separator: ", ") }
            .onChange(of: text) { _, t in
                items = t.split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\n" }).map(String.init).filter { !$0.isEmpty }
            }
    }
}
