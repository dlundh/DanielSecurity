import SwiftUI
import AppKit
import SecurityCore

struct FindingCard: View {
    @EnvironmentObject var model: AppModel
    let finding: Finding
    let projectID: UUID
    let readOnly: Bool
    @Binding var isExpanded: Bool

    @State private var deciding: Decision.Kind?
    @State private var reason = ""
    @FocusState private var reasonFocused: Bool
    @State private var hover = false

    var f: Finding { finding }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button { withAnimation(.easeOut(duration: 0.15)) { isExpanded.toggle() } } label: { row }
                .buttonStyle(.plain)
            if isExpanded { details }
        }
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(hover ? 0.16 : 0.08)))
        .onHover { hover = $0 }
        .opacity(f.decision != nil ? 0.75 : 1)
    }

    var row: some View {
        HStack(spacing: 12) {
            RoundedRectangle(cornerRadius: 2)
                .fill(f.decision != nil ? Color.secondary : f.severity.color)
                .frame(width: 4, height: 34)
            VStack(alignment: .leading, spacing: 2) {
                Text(f.title).font(.body.weight(.medium)).foregroundStyle(f.decision != nil ? .secondary : .primary)
                    .multilineTextAlignment(.leading)
                if !f.resource.isEmpty {
                    Text(f.resource).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
            }
            Spacer(minLength: 10)
            if let p = f.path, p.count > 1, f.category == .attack { tag("\(p.count)-step path", f.severity == .pass ? .secondary : f.severity.color) }
            if f.scope == .account { tag("Shared account", .purple) }
            if f.scope == .other { tag("Other project", .gray) }
            if let d = f.decision { tag(d.kindLabel, .secondary) }
            Label(f.category.rawValue, systemImage: f.category.symbol)
                .font(.caption).foregroundStyle(.secondary)
                .padding(.horizontal, 8).padding(.vertical, 3)
                .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
                .rotationEffect(.degrees(isExpanded ? 90 : 0))
        }
        .padding(.horizontal, 14).padding(.vertical, 11)
        .contentShape(Rectangle())
    }

    func tag(_ s: String, _ c: Color) -> some View {
        Text(s).font(.caption.weight(.medium))
            .padding(.horizontal, 7).padding(.vertical, 2)
            .foregroundStyle(c)
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(c.opacity(0.5)))
    }

    var details: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let path = f.path, !path.isEmpty { PathView(steps: path) }
            Grid(alignment: .topLeading, horizontalSpacing: 16, verticalSpacing: 10) {
                if !f.resource.isEmpty {
                    GridRow {
                        label("Resource")
                        Text(f.resource).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                    }
                }
                if !f.evidence.isEmpty {
                    GridRow {
                        label("Evidence")
                        Text(f.evidence)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 7))
                    }
                }
                if !f.remediation.isEmpty {
                    GridRow {
                        label("Fix")
                        Text(f.remediation)
                            .textSelection(.enabled)
                            .padding(9)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Severity.pass.color.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
                            .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(Severity.pass.color.opacity(0.25)))
                    }
                }
                if !f.refs.isEmpty {
                    GridRow {
                        label("References")
                        VStack(alignment: .leading, spacing: 3) {
                            ForEach(f.refs, id: \.self) { r in
                                if let u = URL(string: r) {
                                    Link(r.replacingOccurrences(of: "https://", with: "").prefix(70).description, destination: u).font(.callout)
                                }
                            }
                        }
                    }
                }
                GridRow {
                    label("Check")
                    Text(f.checkID).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                }
            }
            decisionArea
        }
        .padding(.leading, 30).padding(.trailing, 16).padding(.bottom, 14)
    }

    func label(_ s: String) -> some View {
        Text(s).font(.callout).foregroundStyle(.secondary).frame(width: 90, alignment: .leading)
    }

    @ViewBuilder var decisionArea: some View {
        if let d = f.decision {
            VStack(alignment: .leading, spacing: 4) {
                Text("\(d.kindLabel): ").bold() + Text(d.reason)
                Text([d.by, d.date, d.source == "app" ? "" : "from \((d.source as NSString).abbreviatingWithTildeInPath)"]
                        .filter { !$0.isEmpty }.joined(separator: " · "))
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
            if d.source == "app" && !readOnly {
                Button("Undo Decision") { model.undo(f, in: projectID) }
            } else if d.source != "app" {
                Text("Recorded in the repo's suppressions file shown above - change it there.").font(.caption).foregroundStyle(.secondary)
            }
        } else if !readOnly && f.severity != .pass {
            if let kind = deciding {
                HStack {
                    TextField(kind == .accepted ? "Why is this intended? e.g. Stripe webhook, verified by signature"
                                                : "Why isn't this real? e.g. the value is a table name, not a secret", text: $reason)
                        .textFieldStyle(.roundedBorder)
                        .focused($reasonFocused)
                        .onSubmit(save)
                    Button(kind == .accepted ? "Save Accepted Risk" : "Save False Positive", action: save)
                        .buttonStyle(.borderedProminent)
                        .disabled(reason.trimmingCharacters(in: .whitespaces).isEmpty)
                    Button("Cancel") { deciding = nil; reason = "" }
                }
                .onAppear { reasonFocused = true }
            } else {
                HStack {
                    Button("False Positive…") { deciding = .falsePositive }
                    Button("Accept Risk…") { deciding = .accepted }
                    Spacer()
                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(Exporter.fixPlanSnippet(f), forType: .string)
                        model.flash("Copied finding")
                    } label: { Label("Copy", systemImage: "doc.on.doc") }
                        .help("Copy this finding as Markdown")
                }
                .controlSize(.regular)
            }
        }
    }

    func save() {
        let r = reason.trimmingCharacters(in: .whitespaces)
        guard let kind = deciding, !r.isEmpty else { return }
        model.decide(f, in: projectID, kind: kind, reason: r)
        deciding = nil
        reason = ""
    }
}


/// Attack path as a chain of steps.
struct PathView: View {
    let steps: [PathStep]

    var body: some View {
        FlowChips {
            ForEach(Array(steps.enumerated()), id: \.offset) { i, st in
                HStack(spacing: 6) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(st.label.uppercased()).font(.system(size: 9, weight: .semibold)).foregroundStyle(.secondary).tracking(0.5)
                        Text(st.detail).font(.callout).lineLimit(2).textSelection(.enabled)
                    }
                    .padding(.horizontal, 9).padding(.vertical, 6)
                    .frame(maxWidth: 300, alignment: .leading)
                    .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
                    if i < steps.count - 1 {
                        Image(systemName: "arrow.right").font(.caption.weight(.bold)).foregroundStyle(.tertiary)
                    }
                }
            }
        }
        .padding(.top, 4)
    }
}
