import SwiftUI
import AppKit
import SecurityCore

/// How an attacker would actually get in: each scenario is a goal, the steps toward it, and where it stops.
struct ScenariosView: View {
    nonisolated(unsafe) static var expandAll = false   // --render --expand-all
    let scenarios: [Scenario]
    let scanning: Bool
    let hasRecon: Bool
    @State private var expanded: Set<String> = []
    @State private var initialised = false
    @State private var showBlocked = false

    var body: some View {
        if scenarios.isEmpty {
            VStack(spacing: 10) {
                Image(systemName: "figure.walk.motion").font(.system(size: 34)).foregroundStyle(.tint)
                Text(scanning ? "Working out how an attacker would get in…" : "No attack scenarios for this scan").font(.headline)
                Text(scanning ? "Scenarios appear when the scan finishes."
                     : hasRecon ? "Nothing an attacker could start from was found." : "Turn on \"Attacker's view\" in the project settings and add your domains, then scan again.")
                    .foregroundStyle(.secondary).multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity, minHeight: 260)
        } else {
            VStack(alignment: .leading, spacing: 14) {
                summary
                Text("Each scenario is what a real attacker would try, step by step, marked from what this scan actually saw. Fix the highlighted step and the whole chain breaks.")
                    .font(.callout).foregroundStyle(.secondary)
                ForEach([Scenario.Verdict.works, .worksIf, .untested], id: \.self) { v in
                    let group = scenarios.filter { $0.verdict == v }
                    if !group.isEmpty {
                        GroupHeader(color: v.color, title: v.title, count: group.count)
                        ForEach(group) { sc in card(sc) }
                    }
                }
                let blocked = scenarios.filter { $0.verdict == .blocked }
                if !blocked.isEmpty {
                    Button { withAnimation { showBlocked.toggle() } } label: {
                        HStack(spacing: 8) {
                            Image(systemName: showBlocked ? "chevron.down" : "chevron.right").font(.caption.weight(.bold))
                            Circle().fill(Scenario.Verdict.blocked.color).frame(width: 9, height: 9)
                            Text(Scenario.Verdict.blocked.title).font(.headline)
                            Text("\(blocked.count)").foregroundStyle(.secondary)
                            Text("· tried and stopped - your defences that held").font(.callout).foregroundStyle(.tertiary)
                        }
                    }
                    .buttonStyle(.plain)
                    .padding(.top, 10)
                    if showBlocked { ForEach(blocked) { sc in card(sc) } }
                }
            }
            .onAppear {
                guard !initialised else { return }
                initialised = true
                if ScenariosView.expandAll { expanded = Set(scenarios.map { $0.id }); showBlocked = true; return }
                expanded = Set(scenarios.filter { $0.verdict == .works }.prefix(3).map { $0.id })
                if expanded.isEmpty, let first = scenarios.first(where: { $0.verdict == .worksIf }) { expanded.insert(first.id) }
            }
        }
    }

    var summary: some View {
        HStack(spacing: 12) {
            ForEach(Scenario.Verdict.allCases, id: \.self) { v in
                let n = scenarios.filter { $0.verdict == v }.count
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(n)").font(.system(size: 26, weight: .bold, design: .rounded))
                        .foregroundStyle(n > 0 && (v == .works || v == .worksIf) ? v.color : .primary)
                    Text(v.title).font(.callout.weight(.medium))
                    Text(v.blurb).font(.caption).foregroundStyle(.secondary)
                }
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.08)))
            }
        }
    }

    func card(_ sc: Scenario) -> some View {
        let open = expanded.contains(sc.id)
        return VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.easeOut(duration: 0.15)) { if open { expanded.remove(sc.id) } else { expanded.insert(sc.id) } }
            } label: {
                HStack(alignment: .center, spacing: 12) {
                    RoundedRectangle(cornerRadius: 2).fill(sc.verdict.color).frame(width: 4, height: 38)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(sc.goal).font(.body.weight(.semibold)).multilineTextAlignment(.leading)
                        Text(sc.summary).font(.callout).foregroundStyle(.secondary).lineLimit(open ? nil : 1).multilineTextAlignment(.leading)
                    }
                    Spacer(minLength: 10)
                    StepDots(steps: sc.steps)
                    pill(sc.verdict.rawValue, sc.verdict.color)
                    Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
                        .rotationEffect(.degrees(open ? 90 : 0))
                }
                .padding(.horizontal, 14).padding(.vertical, 11)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if open { details(sc) }
        }
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.primary.opacity(0.08)))
    }

    func details(_ sc: Scenario) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 18) {
                meta("person.fill.questionmark", "Who", sc.attacker)
                meta("shippingbox", "What they get", sc.impact)
                if sc.verdict == .works || sc.verdict == .worksIf { meta("exclamationmark.triangle", "Severity", sc.effectiveSeverity.label, sc.effectiveSeverity.color) }
            }
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Array(sc.steps.enumerated()), id: \.offset) { i, st in
                    StepRow(index: i, step: st, last: i == sc.steps.count - 1, isBreak: i == sc.breakStep)
                }
            }
            if sc.verdict == .untested && !sc.howToTest.isEmpty {
                Label(sc.howToTest, systemImage: "lightbulb").font(.callout).foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(Exporter.scenarios([sc]).dropFirst(3).joined(separator: "\n"), forType: .string)
                } label: { Label("Copy for Claude", systemImage: "doc.on.doc") }
                    .controlSize(.small)
            }
        }
        .padding(.horizontal, 16).padding(.bottom, 14).padding(.top, 2)
    }

    func meta(_ icon: String, _ label: String, _ value: String, _ color: Color = .primary) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Label(label, systemImage: icon).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.callout).foregroundStyle(color)
        }
    }

    func pill(_ s: String, _ c: Color) -> some View {
        Text(s).font(.caption.weight(.semibold)).foregroundStyle(c)
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background(c.opacity(0.14), in: Capsule())
    }
}

/// A compact row of dots, one per step, coloured by state.
struct StepDots: View {
    let steps: [Scenario.Step]
    var body: some View {
        HStack(spacing: 3) {
            ForEach(Array(steps.enumerated()), id: \.offset) { _, s in
                Circle().fill(s.state.color.opacity(s.state == .unreached ? 0.35 : 1))
                    .frame(width: 7, height: 7)
                    .overlay(Circle().strokeBorder(s.optional ? Color.primary.opacity(0.4) : .clear, lineWidth: 1))
            }
        }
    }
}

struct StepRow: View {
    let index: Int
    let step: Scenario.Step
    let last: Bool
    let isBreak: Bool
    @State private var copied = false

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 0) {
                ZStack {
                    Circle().fill(step.state.color.opacity(step.state == .unreached ? 0.18 : 0.2)).frame(width: 26, height: 26)
                    Image(systemName: step.state.symbol).font(.system(size: 11, weight: .bold)).foregroundStyle(step.state.color)
                }
                if !last {
                    Rectangle().fill(Color.primary.opacity(0.12)).frame(width: 2).frame(maxHeight: .infinity)
                }
            }
            .frame(width: 26)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    Text("\(index + 1). \(step.action)").font(.callout.weight(.semibold))
                        .foregroundStyle(step.state == .unreached ? .secondary : .primary)
                    if step.optional { Text("optional").font(.caption2).foregroundStyle(.secondary)
                        .padding(.horizontal, 5).padding(.vertical, 1).background(Color.primary.opacity(0.07), in: Capsule()) }
                    Text(step.state.label).font(.caption2.weight(.semibold)).foregroundStyle(step.state.color)
                }
                if step.state != .unreached || step.outcome != "-" {
                    Text(step.state == .unreached ? "Not reached" : step.outcome).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if !step.evidence.isEmpty {
                    Text(step.evidence).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                        .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))
                }
                if !step.command.isEmpty {
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: "terminal").font(.caption).foregroundStyle(.secondary)
                        Text(step.command).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 4)
                        Button(copied ? "Copied" : "Copy") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(step.command, forType: .string)
                            copied = true
                        }
                        .controlSize(.mini)
                    }
                    .help("See it yourself - read-only")
                }
                if isBreak && !step.fix.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Label("Break the chain here", systemImage: "scissors").font(.caption.weight(.bold)).foregroundStyle(Severity.pass.color)
                        Text(step.fix).font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                    }
                    .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                    .background(Severity.pass.color.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Severity.pass.color.opacity(0.35)))
                }
            }
            .padding(.bottom, last ? 0 : 14)
            Spacer(minLength: 0)
        }
    }
}

extension Scenario.Verdict {
    var color: Color {
        switch self {
        case .works: Severity.critical.color
        case .worksIf: Severity.high.color
        case .untested: .secondary
        case .blocked: Severity.pass.color
        }
    }
    var title: String {
        switch self {
        case .works: "Works now"
        case .worksIf: "Works if…"
        case .untested: "Not tested"
        case .blocked: "Blocked"
        }
    }
    var blurb: String {
        switch self {
        case .works: "every step succeeded"
        case .worksIf: "needs one thing more"
        case .untested: "a step couldn't be tried"
        case .blocked: "stopped by a defence"
        }
    }
}

extension Scenario.State {
    var color: Color {
        switch self {
        case .works: Severity.critical.color
        case .needs: Severity.high.color
        case .blocked: Severity.pass.color
        case .untested, .unreached: .secondary
        }
    }
    var symbol: String {
        switch self {
        case .works: "bolt.fill"
        case .needs: "questionmark"
        case .blocked: "shield.fill"
        case .untested: "minus"
        case .unreached: "ellipsis"
        }
    }
    var label: String {
        switch self {
        case .works: "WORKS"
        case .needs: "IF"
        case .blocked: "BLOCKED"
        case .untested: "NOT TESTED"
        case .unreached: ""
        }
    }
}

// MARK: - Live attack timeline

private let actionTime: DateFormatter = {
    let f = DateFormatter(); f.dateFormat = "HH:mm:ss"; f.locale = Locale(identifier: "en_US_POSIX"); return f
}()

/// Shown while a live attack runs: every request as it goes out, so you can line it up against
/// whatever you're watching outside DanielSecurity (CloudWatch, WAF, access logs, GuardDuty…).
struct LiveAttackTimeline: View {
    @ObservedObject var scan: LiveScan

    var body: some View {
        let actions = scan.actions
        let mine = actions.filter { $0.mine }.count
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "dot.radiowaves.left.and.right").foregroundStyle(Severity.critical.color)
                Text("Live attack in progress").font(.headline)
                Spacer()
                Text("\(mine) requests to your infrastructure").font(.callout).foregroundStyle(.secondary).monospacedDigit()
            }
            Text("These requests are going out now, without identifying as DanielSecurity. Watch your own monitoring and see what it catches.")
                .font(.callout).foregroundStyle(.secondary)
            VStack(spacing: 0) {
                ForEach(actions.suffix(80).reversed()) { a in ActionRow(a: a) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if actions.isEmpty { Text("Warming up…").font(.callout).foregroundStyle(.tertiary).padding(.vertical, 6) }
        }
        .padding(16)
        .background(Severity.critical.color.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Severity.critical.color.opacity(0.25)))
    }
}

/// After a run: the full timeline, so you can compare it against what your monitoring flagged.
struct AttackActivityLog: View {
    let report: ScanReport
    @State private var open = ScenariosView.expandAll
    @State private var copied = false

    var body: some View {
        let actions = report.actions
        let mine = actions.filter { $0.mine }
        let hosts = Dictionary(grouping: mine, by: { $0.host }).mapValues { $0.count }.sorted { $0.value > $1.value }
        let span = actions.count > 1 ? Int(actions.last!.time.timeIntervalSince(actions.first!.time).rounded()) : 0
        VStack(alignment: .leading, spacing: 10) {
            Button { withAnimation { open.toggle() } } label: {
                HStack(spacing: 8) {
                    Image(systemName: open ? "chevron.down" : "chevron.right").font(.caption.weight(.bold))
                    Image(systemName: "list.bullet.rectangle").foregroundStyle(.secondary)
                    Text("Attack activity").font(.headline)
                    Text("\(mine.count) requests to your infrastructure" + (span > 0 ? " over \(span)s" : "")).font(.callout).foregroundStyle(.secondary)
                    Spacer()
                    if report.stealth { Text("blended in").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        .padding(.horizontal, 7).padding(.vertical, 2).background(Color.primary.opacity(0.07), in: Capsule()) }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if open {
                Text("What your monitoring should have seen. Compare it with what actually alerted.").font(.callout).foregroundStyle(.secondary)
                if !hosts.isEmpty {
                    FlowChips {
                        ForEach(hosts.prefix(8), id: \.key) { h, n in
                            Text("\(h) · \(n)").font(.caption.monospacedDigit())
                                .padding(.horizontal, 8).padding(.vertical, 3)
                                .background(Color.primary.opacity(0.06), in: Capsule())
                        }
                    }
                }
                HStack {
                    Spacer()
                    Button(copied ? "Copied" : "Copy timeline (CSV)") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(csv(actions), forType: .string)
                        copied = true
                    }.controlSize(.small)
                }
                VStack(spacing: 0) {
                    ForEach(actions.suffix(400)) { a in ActionRow(a: a) }
                }
            }
        }
        .padding(16)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
    }

    func csv(_ actions: [AttackAction]) -> String {
        let f = ISO8601DateFormatter()
        return (["time,kind,method,host,path,status,user_agent,yours"] + actions.map {
            "\(f.string(from: $0.time)),\($0.kind),\($0.method),\($0.host),\($0.path),\($0.status),\"\($0.ua)\",\($0.mine)"
        }).joined(separator: "\n")
    }
}

struct ActionRow: View {
    let a: AttackAction
    var statusColor: Color {
        if a.status.hasPrefix("2") || a.status == "ok" || a.status == "open" { return Severity.critical.color }
        if a.status.hasPrefix("4") || a.status.hasPrefix("5") || a.status == "denied" || a.status == "refused" { return Severity.pass.color }
        return .secondary
    }
    var body: some View {
        HStack(spacing: 8) {
            Text(actionTime.string(from: a.time)).font(.system(.caption, design: .monospaced)).foregroundStyle(.tertiary)
            Text(a.method.uppercased()).font(.system(.caption2, design: .monospaced).weight(.bold))
                .foregroundStyle(.secondary).frame(width: 52, alignment: .leading)
            Text(a.host + a.path).font(.system(.caption, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                .foregroundStyle(a.mine ? .primary : .secondary)
            Spacer(minLength: 6)
            if !a.mine { Text("3rd-party").font(.caption2).foregroundStyle(.tertiary) }
            Text(a.status).font(.system(.caption, design: .monospaced).weight(.semibold)).foregroundStyle(statusColor)
                .frame(width: 54, alignment: .trailing)
        }
        .padding(.vertical, 3)
        .help("User-Agent: \(a.ua)")
        .overlay(Divider(), alignment: .bottom)
    }
}
