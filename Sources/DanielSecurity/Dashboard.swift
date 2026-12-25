import SwiftUI
import SecurityCore

struct ProjectDashboard: View {
    @EnvironmentObject var model: AppModel
    let project: Project

    @State private var sevFilter: Set<Severity> = [.critical, .high, .medium, .low]
    @State private var scopeFilter: Set<Scope> = [.project, .account]
    @State private var category: FindingCategory?
    @State private var query = ""
    @State private var showDecided = false
    @State private var expanded = Set<String>()

    var live: LiveScan? { model.live[project.id] }
    var report: ScanReport? { model.currentReport(project.id) }
    var all: [Finding] { live?.findings ?? report?.findings ?? [] }

    func base(_ f: Finding) -> Bool {
        scopeFilter.contains(f.scope) && (category == nil || f.category == category)
            && (query.isEmpty || (f.title + f.resource + f.evidence + f.checkID).localizedCaseInsensitiveContains(query))
    }
    var open: [Finding] { all.filter { base($0) && $0.decision == nil && sevFilter.contains($0.severity) }.sorted { $0.severity < $1.severity } }
    /// Verified ways in - shown first, separately from the severity groups.
    var waysIn: [Finding] { open.filter { $0.category == .attack && $0.severity <= .medium } }
    var rest: [Finding] { open.filter { !($0.category == .attack && $0.severity <= .medium) } }
    var decided: [Finding] { all.filter { base($0) && $0.decision != nil } }
    /// What exports contain: open findings you're looking at + decided ones (as "do not change").
    var exportSet: [Finding] {
        open.filter { $0.scope != .other && $0.severity != .pass } + all.filter { $0.decision != nil && $0.scope != .other }
    }

    var body: some View {
        HStack(spacing: 0) {
            FilterPanel(project: project, all: all, sevFilter: $sevFilter, scopeFilter: $scopeFilter, category: $category)
                .frame(width: 260)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    header
                    if live == nil && project.recon.enabled && !project.recon.active { activeTestsBanner }
                    if let ls = live { ScanProgressCard(scan: ls) }
                    if let ls = live, ls.stealth {
                        LiveAttackTimeline(scan: ls)
                    }
                    if all.isEmpty && live == nil {
                        FirstScan(project: project)
                    } else if model.dashboardTab == .surface {
                        SurfaceView(surface: report?.surface, scanning: live != nil)
                    } else if model.dashboardTab == .scenarios {
                        ScenariosView(scenarios: live != nil || report == nil ? [] : Scenarios.build(report!, project: project),
                                      scanning: live != nil, hasRecon: report?.surface != nil)
                            .id(report?.id ?? "")
                        if live == nil, let r = report, !r.actions.isEmpty {
                            AttackActivityLog(report: r)
                        }
                    } else {
                        findingsList
                    }
                }
                .padding(22)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .searchable(text: $query, placement: .toolbar, prompt: "Filter findings")
        .toolbar { toolbar }
        .navigationTitle(project.name)
    }

    // MARK: header

    var header: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Image(systemName: project.kind.symbol).foregroundStyle(.secondary)
                    Text(project.name).font(.title2.bold())
                }
                Text(subtitle).font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            if model.viewingReportID[project.id] != nil {
                Button("Back to latest") { model.viewingReportID[project.id] = nil }
            }
            Picker("", selection: $model.dashboardTab) {
                ForEach(AppModel.DashboardTab.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
        }
    }

    var subtitle: String {
        var parts = [project.enabledModules.joined(separator: " · ")]
        if live != nil {
            parts.append("Scanning…")
        } else if let r = report {
            let prefix = model.viewingReportID[project.id] != nil ? "Viewing past scan from " : "Last scan "
            parts.append(prefix + DateFormatter.localizedString(from: r.started, dateStyle: .medium, timeStyle: .short))
            if r.cancelled { parts.append("stopped early") }
        }
        return parts.filter { !$0.isEmpty }.joined(separator: "  ·  ")
    }

    // MARK: list

    @ViewBuilder var findingsList: some View {
        if open.isEmpty {
            HStack {
                Image(systemName: "checkmark.seal").foregroundStyle(Severity.pass.color)
                Text(live != nil ? "No findings yet…" : "Nothing open matches the current filters.").foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, minHeight: 80)
            .background(RoundedRectangle(cornerRadius: 12).strokeBorder(.quaternary, style: StrokeStyle(lineWidth: 1, dash: [5])))
        }
        if !waysIn.isEmpty {
            HStack(spacing: 8) {
                Image(systemName: "point.3.filled.connected.trianglepath.dotted").foregroundStyle(Severity.critical.color)
                Text("Ways in").font(.headline)
                Text("\(waysIn.count)").foregroundStyle(.secondary)
                Text("· verified from outside, with the path an attacker takes").font(.callout).foregroundStyle(.tertiary)
            }
            .padding(.top, 10)
            ForEach(waysIn) { f in card(f) }
        }
        if live == nil, let c = report?.surface?.components, !c.isEmpty { ComponentsTable(components: c).padding(.top, 10) }
        ForEach(Severity.allCases, id: \.self) { sev in
            let group = rest.filter { $0.severity == sev }
            if !group.isEmpty {
                GroupHeader(color: sev.color, title: sev.label, count: group.count)
                ForEach(group) { f in card(f) }
            }
        }
        if !decided.isEmpty {
            Button { withAnimation { showDecided.toggle() } } label: {
                HStack(spacing: 8) {
                    Image(systemName: showDecided ? "chevron.down" : "chevron.right").font(.caption.weight(.bold))
                    Text("Decided: accepted risks & false positives").font(.headline)
                    Text("\(decided.count)").foregroundStyle(.secondary)
                    Text("· not scored, listed as exceptions in fix plans").font(.callout).foregroundStyle(.tertiary)
                }
            }
            .buttonStyle(.plain)
            .padding(.top, 18)
            if showDecided { ForEach(decided) { f in card(f) } }
        }
    }

    /// Active tests (injection, bypasses, token attacks, guest credentials…) are off until you confirm ownership.
    var activeTestsBanner: some View {
        HStack(alignment: .center, spacing: 14) {
            Image(systemName: "exclamationmark.shield").font(.title2).foregroundStyle(Severity.high.color)
            VStack(alignment: .leading, spacing: 3) {
                Text(project.recon.authorized ? "Only passive checks run for this project" : "Only passive checks ran - active tests are off")
                    .font(.headline)
                Text(project.recon.authorized
                     ? "\"When something is found\" is set to Only observe. Choose safe verification in the project settings to run injection tests, login-bypass tricks, token attacks and the rest."
                     : "Injection tests, login-bypass tricks, token attacks, guest-credential and API checks only run on targets you confirm you own or may test (\(project.recon.domains.joined(separator: ", ")))."
                ).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 10)
            if project.recon.authorized {
                Button("Open Settings") { model.isNewProject = false; model.editing = project }
            } else {
                Button("I own these - turn on active tests") {
                    var p = project
                    p.recon.authorized = true
                    if p.recon.level == .passive { p.recon.level = .safe }
                    model.save(p)
                    model.flash("Active tests on for \(p.name). Run the scan again to see them.")
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(14)
        .background(Severity.high.color.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Severity.high.color.opacity(0.3)))
    }

    func launchAttack(_ pacing: Stealth.Pacing) {
        guard project.recon.enabled && project.recon.authorized else {
            model.flash("First turn on Attacker's view and tick \"I own these domains…\" in this project's settings.")
            model.isNewProject = false; model.editing = project
            return
        }
        model.attack(project.id, pacing: pacing)
    }

    func card(_ f: Finding) -> some View {
        FindingCard(finding: f, projectID: project.id, readOnly: model.viewingReportID[project.id] != nil || live != nil,
                    isExpanded: Binding(get: { expanded.contains(f.id) },
                                        set: { if $0 { expanded.insert(f.id) } else { expanded.remove(f.id) } }))
    }

    // MARK: toolbar

    @ToolbarContentBuilder var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button { model.isNewProject = false; model.editing = project } label: { Label("Edit Project", systemImage: "slider.horizontal.3") }
                .help("Edit what this project scans")
            Menu {
                let tasks = Exporter.tasks(exportSet).count
                Section("\(tasks) task\(tasks == 1 ? "" : "s") from the findings shown\(decided.isEmpty ? "" : " + \(decided.filter { $0.scope != .other }.count) decided")") {
                    Button { model.copyForClaude(project, findings: exportSet) } label: { Label("Copy for Claude", systemImage: "doc.on.clipboard") }
                        .keyboardShortcut("c", modifiers: [.command, .shift])
                    Button { model.saveExport(.fixPlan, project: project, findings: exportSet) } label: { Label("Save FIX_PLAN.md…", systemImage: "square.and.arrow.down") }
                }
                Section {
                    Button { model.saveExport(.report, project: project, findings: exportSet) } label: { Label("Save Report (Markdown)…", systemImage: "doc.text") }
                    Button { model.saveExport(.json, project: project, findings: exportSet) } label: { Label("Save Task List (JSON)…", systemImage: "curlybraces") }
                }
                if all.contains(where: { $0.scope == .other }) {
                    Text("Other projects' findings are never included")
                }
            } label: {
                Label("Export", systemImage: "square.and.arrow.up")
            }
            .disabled(report == nil || live != nil)
            .help("Export the findings shown as a fix plan for Claude")
            if live != nil {
                Button { model.stop(project.id) } label: { Label("Stop", systemImage: "stop.fill") }
            } else {
                Menu {
                    Button { model.scan(project.id) } label: { Label("Run Scan", systemImage: "play.fill") }
                        .keyboardShortcut("r", modifiers: .command)
                    Section("Live attack — blends in, no DanielSecurity header") {
                        Button { launchAttack(.realistic) } label: { Label("Realistic pace (watch your monitoring)", systemImage: "eye") }
                        Button { launchAttack(.fast) } label: { Label("Fast (loud burst)", systemImage: "bolt") }
                    }
                } label: {
                    Label("Run", systemImage: "play.fill")
                } primaryAction: {
                    model.scan(project.id)
                }
                .help("Run a normal scan, or a live attack you can watch your own monitoring catch")
            }
        }
    }
}

struct GroupHeader: View {
    let color: Color
    let title: String
    let count: Int
    var body: some View {
        HStack(spacing: 8) {
            Circle().fill(color).frame(width: 9, height: 9)
            Text(title).font(.headline)
            Text("\(count)").foregroundStyle(.secondary)
        }
        .padding(.top, 10)
    }
}

// MARK: - Filter panel

struct FilterPanel: View {
    @EnvironmentObject var model: AppModel
    let project: Project
    let all: [Finding]
    @Binding var sevFilter: Set<Severity>
    @Binding var scopeFilter: Set<Scope>
    @Binding var category: FindingCategory?

    var shown: [Finding] { all.filter { scopeFilter.contains($0.scope) && $0.decision == nil } }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                ScoreRing(score: model.live[project.id] == nil ? model.currentReport(project.id)?.score : Scoring.score(all),
                          live: model.live[project.id] != nil)
                    .frame(maxWidth: .infinity)

                section("Severity") {
                    VStack(spacing: 3) {
                        ForEach(Severity.allCases, id: \.self) { s in
                            let n = shown.filter { $0.severity == s && (category == nil || $0.category == category) }.count
                            Button { toggle(&sevFilter, s) } label: {
                                HStack {
                                    Circle().fill(s.color).frame(width: 9, height: 9)
                                    Text(s.label)
                                    Spacer()
                                    Text("\(n)").monospacedDigit().foregroundStyle(.secondary)
                                }
                                .padding(.horizontal, 10).padding(.vertical, 6)
                                .background(sevFilter.contains(s) ? Color.primary.opacity(0.07) : .clear, in: RoundedRectangle(cornerRadius: 8))
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                if all.contains(where: { $0.scope != .project }) {
                    section("Scope") {
                        FlowChips {
                            chip(project.name, count(.project), scopeFilter.contains(.project)) { toggle(&scopeFilter, .project) }
                            chip("Shared account", count(.account), scopeFilter.contains(.account)) { toggle(&scopeFilter, .account) }
                            chip("Other projects", count(.other), scopeFilter.contains(.other)) { toggle(&scopeFilter, .other) }
                        }
                    }
                }

                let cats = FindingCategory.allCases.filter { c in all.contains { $0.category == c } }
                if !cats.isEmpty {
                    section("Area") {
                        FlowChips {
                            chip("All", nil, category == nil) { category = nil }
                            ForEach(cats, id: \.self) { c in chip(c.rawValue, nil, category == c) { category = category == c ? nil : c } }
                        }
                    }
                }

                if let history = model.reports[project.id], !history.isEmpty {
                    section("History") {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(history.prefix(12)) { r in
                                let isCurrent = (model.viewingReportID[project.id] ?? history.first?.id) == r.id
                                Button {
                                    model.viewingReportID[project.id] = r.id == history.first?.id ? nil : r.id
                                } label: {
                                    HStack {
                                        let c = r.counts()
                                        Circle().fill((c[.critical] ?? 0) > 0 ? Severity.critical.color : (c[.high] ?? 0) > 0 ? Severity.high.color : Severity.pass.color)
                                            .frame(width: 7, height: 7)
                                        Text(DateFormatter.localizedString(from: r.started, dateStyle: .short, timeStyle: .short)).font(.callout)
                                        Spacer()
                                        Text("\(r.score)").font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                                    }
                                    .padding(.horizontal, 8).padding(.vertical, 5)
                                    .background(isCurrent ? Color.accentColor.opacity(0.15) : .clear, in: RoundedRectangle(cornerRadius: 7))
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
                Text("Read-only checks. Only scan systems you own.")
                    .font(.caption).foregroundStyle(.tertiary)
            }
            .padding(18)
        }
        .background(.background.secondary)
    }

    func count(_ s: Scope) -> Int { all.filter { $0.scope == s && $0.decision == nil && $0.severity.isActionable }.count }

    func toggle<T: Hashable>(_ set: inout Set<T>, _ v: T) {
        if set.contains(v) { set.remove(v) } else { set.insert(v) }
    }

    func section<C: View>(_ title: String, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title.uppercased()).font(.caption.weight(.semibold)).foregroundStyle(.tertiary).tracking(0.8)
            content()
        }
    }

    func chip(_ label: String, _ n: Int?, _ on: Bool, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 4) {
                Text(label)
                if let n { Text("\(n)").opacity(0.6) }
            }
            .font(.callout)
            .padding(.horizontal, 10).padding(.vertical, 5)
            .background(on ? Color.primary.opacity(0.85) : .clear, in: Capsule())
            .foregroundStyle(on ? Color(nsColor: .windowBackgroundColor) : .secondary)
            .overlay(Capsule().strokeBorder(on ? .clear : Color.secondary.opacity(0.35)))
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
    }
}

/// Wrapping row of chips.
struct FlowChips<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View { FlowLayout().callAsFunction { content } }
}

struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let w = proposal.width ?? 240
        var x: CGFloat = 0, y: CGFloat = 0, row: CGFloat = 0
        for s in subviews {
            let sz = s.sizeThatFits(.unspecified)
            if x + sz.width > w && x > 0 { x = 0; y += row + spacing; row = 0 }
            x += sz.width + spacing
            row = max(row, sz.height)
        }
        return CGSize(width: w, height: y + row)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, row: CGFloat = 0
        for s in subviews {
            let sz = s.sizeThatFits(.unspecified)
            if x + sz.width > bounds.maxX && x > bounds.minX { x = bounds.minX; y += row + spacing; row = 0 }
            s.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(sz))
            x += sz.width + spacing
            row = max(row, sz.height)
        }
    }
}

struct ScoreRing: View {
    let score: Int?
    var live = false

    var body: some View {
        ZStack {
            Circle().stroke(Color.primary.opacity(0.08), lineWidth: 12)
            Circle()
                .trim(from: 0, to: CGFloat(score ?? 0) / 100)
                .stroke(scoreColor(score ?? 0), style: StrokeStyle(lineWidth: 12, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.easeOut(duration: 0.8), value: score)
            VStack(spacing: 2) {
                Text(score.map(String.init) ?? "–").font(.system(size: 42, weight: .bold, design: .rounded)).monospacedDigit()
                Text(live ? "so far" : "security score").font(.caption).foregroundStyle(.secondary)
            }
        }
        .frame(width: 150, height: 150)
        .padding(.top, 6)
    }
}

// MARK: - Progress & first run

struct ScanProgressCard: View {
    @ObservedObject var scan: LiveScan

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(scan.stage).font(.headline).lineLimit(1)
                Spacer()
                Text("\(Int(scan.progress * 100))%").monospacedDigit().foregroundStyle(.secondary)
            }
            ProgressView(value: scan.progress)
            Text(scan.log.suffix(6).joined(separator: "\n"))
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(6)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(16)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
    }
}

struct FirstScan: View {
    @EnvironmentObject var model: AppModel
    let project: Project

    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: project.kind.symbol).font(.system(size: 40)).foregroundStyle(.tint)
            Text("Ready to scan \(project.name)").font(.title3.bold())
            Text(project.enabledModules.isEmpty ? "No checks are turned on yet. Edit the project to choose what to scan."
                 : "Checks: " + project.enabledModules.joined(separator: ", "))
                .foregroundStyle(.secondary)
            HStack {
                Button("Edit Project") { model.isNewProject = false; model.editing = project }
                Button("Run First Scan") { model.scan(project.id) }
                    .buttonStyle(.borderedProminent)
                    .disabled(project.enabledModules.isEmpty)
            }
        }
        .frame(maxWidth: .infinity, minHeight: 320)
        .background(RoundedRectangle(cornerRadius: 14).strokeBorder(.quaternary, style: StrokeStyle(lineWidth: 1, dash: [6])))
    }
}
