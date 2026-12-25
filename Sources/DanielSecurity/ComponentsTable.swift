import SwiftUI
import SecurityCore

/// WordPress core, plugins and themes with their versions, vulnerable ones first. Independent of the severity filters.
struct ComponentsTable: View {
    let components: [Surface.Component]

    var sorted: [Surface.Component] {
        components.sorted { a, b in
            func key(_ c: Surface.Component) -> (Int, Int, String) {
                (c.worst?.rank ?? 99, ["core": 0, "plugin": 1][c.kind] ?? 2, c.name.lowercased())
            }
            return key(a) < key(b)
        }
    }

    var body: some View {
        let vulnerable = components.filter { !$0.vulnerabilities.isEmpty }.count
        let hidden = components.filter { $0.version == nil }.count
        let manyHosts = Set(components.map { $0.host }).count > 1
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("WordPress plugins & themes").font(.headline)
                Text(vulnerable == 0 ? "no known vulnerabilities in the versions that could be read" : "\(vulnerable) with known vulnerabilities")
                    .font(.callout).foregroundStyle(vulnerable == 0 ? Color.secondary : Severity.high.color)
                if hidden > 0 { Text("· \(hidden) couldn't be checked (version hidden)").font(.callout).foregroundStyle(.secondary) }
            }
            Grid(alignment: .topLeading, horizontalSpacing: 16, verticalSpacing: 0) {
                GridRow {
                    head("Name"); head("Type"); head("Version"); head("Latest"); head("Known vulnerabilities"); head("Notes")
                }
                .padding(.bottom, 6)
                ForEach(sorted) { c in
                    Divider().gridCellUnsizedAxes(.horizontal)
                    GridRow {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(c.name).font(.callout.weight(.medium)).textSelection(.enabled)
                            if manyHosts { Text(c.host).font(.caption).foregroundStyle(.tertiary) }
                        }
                        Text(c.kind.capitalized).font(.callout).foregroundStyle(.secondary)
                        Text(c.version.map { (c.exact ? "" : "~") + $0 } ?? "hidden")
                            .font(.callout.monospacedDigit()).foregroundStyle(c.version == nil ? .tertiary : .primary)
                            .help(c.version != nil && !c.exact ? "A guess from asset URLs. Check it under Dashboard → Plugins." : "")
                        Text(c.latest ?? "-").font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 3) {
                            if c.vulnerabilities.isEmpty {
                                Text(c.version == nil || c.note.contains("feed unavailable") ? "not checked" : "none known").font(.callout).foregroundStyle(.secondary)
                            }
                            ForEach(c.vulnerabilities, id: \.self) { v in
                                Text(v).font(.callout).foregroundStyle((c.worst ?? .medium).color).textSelection(.enabled)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        Text(c.note).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.vertical, 7)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
            if components.contains(where: { $0.version != nil && !$0.exact }) {
                Text("~ means the version is a guess from asset URLs.").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    func head(_ s: String) -> some View {
        Text(s.uppercased()).font(.caption.weight(.semibold)).foregroundStyle(.tertiary).tracking(0.6)
    }
}
