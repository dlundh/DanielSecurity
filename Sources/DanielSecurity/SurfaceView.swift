import SwiftUI
import SecurityCore

/// What an outsider can see: detected stack, hosts, and exposed identifiers/keys/endpoints.
struct SurfaceView: View {
    let surface: Surface?
    let scanning: Bool
    @State private var showDead = false

    var body: some View {
        if let s = surface, !s.hosts.isEmpty || !s.artifacts.isEmpty {
            VStack(alignment: .leading, spacing: 22) {
                summary(s)
                if !s.stack.isEmpty {
                    block("Detected stack") {
                        FlowChips {
                            ForEach(s.stack, id: \.self) { t in
                                Text(t).font(.callout)
                                    .padding(.horizontal, 10).padding(.vertical, 5)
                                    .background(Color.accentColor.opacity(0.12), in: Capsule())
                            }
                        }
                    }
                }
                if let c = s.components, !c.isEmpty { ComponentsTable(components: c) }
                hosts(s)
                artifacts(s)
            }
        } else {
            VStack(spacing: 10) {
                Image(systemName: "eye").font(.system(size: 34)).foregroundStyle(.tint)
                Text(scanning ? "Mapping the attack surface…" : "No attack-surface map for this scan")
                    .font(.headline)
                Text(scanning ? "Hosts and exposed identifiers appear here when discovery finishes."
                     : "Turn on \"Attacker's view\" in the project settings and add your domains, then scan again.")
                    .foregroundStyle(.secondary).multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity, minHeight: 260)
        }
    }

    func summary(_ s: Surface) -> some View {
        let live = s.hosts.filter { $0.status != nil }.count
        let ids = s.artifacts.filter { !["API path", "Public code mention", "Secret"].contains($0.kind) }.count
        let secrets = s.artifacts.filter { $0.kind == "Secret" }.count
        let code = s.artifacts.filter { $0.kind == "Public code mention" }.count
        return HStack(spacing: 12) {
            stat("\(live)", "live hosts", "\(s.hosts.count) names found")
            stat("\(ids)", "exposed IDs & endpoints", "visible to anyone")
            stat("\(secrets)", "secrets in public code", secrets > 0 ? "rotate these" : "none found", alert: secrets > 0)
            stat("\(code)", "public code mentions", "GitHub")
        }
    }

    func stat(_ n: String, _ label: String, _ sub: String, alert: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(n).font(.system(size: 26, weight: .bold, design: .rounded)).foregroundStyle(alert ? Severity.critical.color : .primary)
            Text(label).font(.callout.weight(.medium))
            Text(sub).font(.caption).foregroundStyle(.secondary)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.08)))
    }

    func hosts(_ s: Surface) -> some View {
        let live = s.hosts.filter { $0.status != nil }
        let other = s.hosts.filter { $0.status == nil }
        return block("Hosts") {
            VStack(spacing: 0) {
                Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 0) {
                    GridRow {
                        head("Host"); head("Runs on"); head("HTTP"); head("Page title"); head("Found via")
                    }
                    .padding(.bottom, 6)
                    ForEach(live + (showDead ? other : [])) { h in
                        Divider().gridCellUnsizedAxes(.horizontal)
                        GridRow {
                            Text(h.name).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                            Text(([h.provider == "-" ? "" : h.provider] + h.services).filter { !$0.isEmpty }.joined(separator: " · "))
                                .font(.callout).foregroundStyle(.secondary).lineLimit(2)
                            Text(h.status.map(String.init) ?? (h.provider == "-" ? "no DNS" : "-"))
                                .font(.callout.monospacedDigit())
                                .foregroundStyle(h.status == 200 ? Severity.pass.color : .secondary)
                            Text(h.title).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                            Text(h.source).font(.caption).foregroundStyle(.tertiary).lineLimit(1)
                        }
                        .padding(.vertical, 7)
                    }
                }
                if !other.isEmpty {
                    Button(showDead ? "Hide \(other.count) names without a web server" : "Show \(other.count) names without a web server") { showDead.toggle() }
                        .buttonStyle(.link).padding(.top, 8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(14)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
        }
    }

    func artifacts(_ s: Surface) -> some View {
        let kinds = Dictionary(grouping: s.artifacts, by: { $0.kind })
        let order = ["Secret", "Cognito identity pool", "Cognito user pool", "Cognito app client", "AppSync API key", "GraphQL endpoint",
                     "API endpoint", "S3 bucket", "Firebase project", "Supabase project", "Google API key", "Public code mention", "API path"]
        let keys = kinds.keys.sorted { (order.firstIndex(of: $0) ?? 99) < (order.firstIndex(of: $1) ?? 99) }
        return block("Exposed to the public") {
            VStack(alignment: .leading, spacing: 14) {
                ForEach(keys, id: \.self) { k in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(k).font(.callout.weight(.semibold))
                            Text("\(kinds[k]!.count)").foregroundStyle(.secondary)
                        }
                        ForEach(kinds[k]!.prefix(k == "API path" ? 40 : 20)) { a in
                            HStack(alignment: .firstTextBaseline, spacing: 10) {
                                Text(a.value).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                                    .foregroundStyle(k == "Secret" ? Severity.critical.color : .primary)
                                Spacer(minLength: 8)
                                Text(a.source).font(.caption).foregroundStyle(.tertiary).lineLimit(1).truncationMode(.middle)
                                    .frame(maxWidth: 360, alignment: .trailing)
                            }
                        }
                    }
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
                }
            }
        }
    }

    func head(_ s: String) -> some View {
        Text(s.uppercased()).font(.caption.weight(.semibold)).foregroundStyle(.tertiary).tracking(0.6)
    }

    func block<C: View>(_ title: String, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.headline)
            content()
        }
    }
}
