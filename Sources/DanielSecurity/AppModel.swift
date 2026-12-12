import SwiftUI
import AppKit
import SecurityCore

/// A scan in progress. Polls the reporter so the UI updates smoothly without flooding the main thread.
@MainActor
final class LiveScan: ObservableObject {
    let reporter: Reporter
    let stealth: Bool
    @Published var findings: [Finding] = []
    @Published var log: [String] = []
    @Published var actions: [AttackAction] = []
    @Published var progress = 0.0
    @Published var stage = "Starting"
    var task: Task<Void, Never>?
    private var poller: Task<Void, Never>?

    init(reporter: Reporter, stealth: Bool = false) {
        self.reporter = reporter
        self.stealth = stealth
        poller = Task { [weak self] in
            while !Task.isCancelled {
                self?.refresh()
                try? await Task.sleep(nanoseconds: 400_000_000)
            }
        }
    }

    func refresh() {
        findings = reporter.findings
        log = reporter.log
        if stealth { actions = reporter.actions }
        progress = reporter.progress
        stage = reporter.currentStage
    }

    func stop() { poller?.cancel() }
}

@MainActor
final class AppModel: ObservableObject {
    @Published var projects: [Project] = []
    @Published var selection: UUID?
    @Published var reports: [UUID: [ScanReport]] = [:]      // newest first
    @Published var viewingReportID: [UUID: String] = [:]    // a past report being viewed
    @Published var live: [UUID: LiveScan] = [:]
    @Published var decisions: [UUID: [DecisionRule]] = [:]
    @Published var editing: Project?
    @Published var isNewProject = false
    @Published var toast: String?
    @Published var dashboardTab: DashboardTab = .scenarios

    enum DashboardTab: String, CaseIterable { case scenarios = "How They Get In", findings = "Findings", surface = "Attack Surface" }

    let store = Store.shared

    init() {
        projects = store.loadProjects()
        for p in projects {
            reports[p.id] = store.reports(for: p.id)
            decisions[p.id] = store.loadDecisions(p.id)
        }
        selection = projects.first?.id
    }

    var selected: Project? { projects.first { $0.id == selection } }

    func project(_ id: UUID) -> Project? { projects.first { $0.id == id } }

    /// The report to show: live scan > chosen past report > latest.
    func currentReport(_ id: UUID) -> ScanReport? {
        if let v = viewingReportID[id], let r = reports[id]?.first(where: { $0.id == v }) { return r }
        return reports[id]?.first
    }

    // MARK: Projects

    func newProject(kind: Project.Kind) {
        editing = Project(name: "", kind: kind)
        isNewProject = true
    }

    func save(_ p: Project) {
        if let i = projects.firstIndex(where: { $0.id == p.id }) {
            projects[i] = p
        } else {
            projects.append(p)
            reports[p.id] = []
            decisions[p.id] = []
        }
        store.saveProjects(projects)
        selection = p.id
        reapplyAll(p.id)
    }

    func duplicate(_ p: Project) {
        var c = p
        c.id = UUID()
        c.name = p.name + " copy"
        save(c)
    }

    func delete(_ p: Project) {
        live[p.id]?.reporter.cancel()
        projects.removeAll { $0.id == p.id }
        store.saveProjects(projects)
        store.deleteReports(for: p.id)
        Keychain.delete(p.id)
        reports[p.id] = nil
        if selection == p.id { selection = projects.first?.id }
    }

    func move(from: IndexSet, to: Int) {
        projects.move(fromOffsets: from, toOffset: to)
        store.saveProjects(projects)
    }

    // MARK: Scanning

    func scan(_ id: UUID, stealth: Stealth? = nil) {
        guard let p = project(id), live[id] == nil else { return }
        let reporter = ScanEngine.makeReporter(for: p, appRules: decisions[id] ?? [])
        let ls = LiveScan(reporter: reporter, stealth: stealth != nil)
        live[id] = ls
        viewingReportID[id] = nil
        if stealth != nil { dashboardTab = .scenarios }
        let secrets = Keychain.scanSecrets(for: p)
        ls.task = Task.detached(priority: .userInitiated) {
            let report = await ScanEngine.run(p, reporter: reporter, secrets: secrets, stealth: stealth)
            await MainActor.run {
                ls.refresh()
                ls.stop()
                Store.shared.saveReport(report)
                self.reports[id, default: []].insert(report, at: 0)
                self.live[id] = nil
                let verb = stealth != nil ? "live attack" : "scan"
                let open = report.findings.filter { $0.isOpen && ($0.severity == .critical || $0.severity == .high) }.count
                Notifier.post(title: "\(p.name) \(verb) \(report.cancelled ? "stopped" : "finished")",
                              body: stealth != nil ? "\(report.actions.count) requests sent" : "Score \(report.score)/100" + (open > 0 ? " · \(open) critical/high" : ""))
            }
        }
    }

    /// A live attack run: the same read-only checks, but blending in (no DanielSecurity identity) so you
    /// can watch your own monitoring react. Requires that you've confirmed you own the target.
    func attack(_ id: UUID, pacing: Stealth.Pacing) {
        scan(id, stealth: Stealth(pacing: pacing))
    }

    func stop(_ id: UUID) { live[id]?.reporter.cancel() }

    // MARK: Decisions

    func decide(_ f: Finding, in id: UUID, kind: Decision.Kind, reason: String) {
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd"
        var rules = decisions[id] ?? []
        rules.removeAll { $0.checkID == f.checkID && $0.resource == f.resource }
        rules.append(DecisionRule(checkID: f.checkID, resource: f.resource.isEmpty ? "*" : f.resource, kind: kind,
                                  reason: reason, by: NSUserName(), date: df.string(from: Date())))
        decisions[id] = rules
        store.saveDecisions(id, rules)
        reapplyAll(id)
        flash(kind == .accepted ? "Marked as accepted risk" : "Marked as false positive")
    }

    func undo(_ f: Finding, in id: UUID) {
        var rules = decisions[id] ?? []
        rules.removeAll { $0.checkID == f.checkID && ($0.resource == f.resource || ($0.resource == "*" && f.resource.isEmpty)) }
        decisions[id] = rules
        store.saveDecisions(id, rules)
        reapplyAll(id)
        flash("Decision removed")
    }

    /// Re-scope and re-check decisions on stored reports after settings or decisions change.
    func reapplyAll(_ id: UUID) {
        guard let p = project(id), var list = reports[id] else { return }
        for i in list.indices {
            list[i] = ScanEngine.reapply(list[i], project: p, appRules: decisions[id] ?? [])
        }
        reports[id] = list
        if let latest = list.first { store.saveReport(latest) }
    }

    // MARK: Export

    enum ExportKind { case claude, fixPlan, json, report }

    func exportText(_ kind: ExportKind, project p: Project, findings: [Finding]) -> String? {
        guard let report = currentReport(p.id) else { return nil }
        switch kind {
        case .claude: return Exporter.claudePrompt(project: p.name, report: report, findings: findings)
        case .fixPlan: return Exporter.fixPlan(project: p.name, report: report, findings: findings)
        case .json: return Exporter.json(project: p.name, report: report, findings: findings)
        case .report: return Exporter.report(project: p.name, report: report)
        }
    }

    func copyForClaude(_ p: Project, findings: [Finding]) {
        guard let text = exportText(.claude, project: p, findings: findings) else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        let n = Exporter.tasks(findings).count
        flash("Copied \(n) task\(n == 1 ? "" : "s") - paste into Claude")
    }

    func saveExport(_ kind: ExportKind, project p: Project, findings: [Finding]) {
        guard let text = exportText(kind, project: p, findings: findings) else { return }
        let panel = NSSavePanel()
        let stamp = String(currentReport(p.id)?.id.prefix(8) ?? "")
        let safe = p.name.replacingOccurrences(of: #"[^A-Za-z0-9 _.-]"#, with: "", options: .regularExpression)
        panel.nameFieldStringValue = switch kind {
        case .fixPlan, .claude: "FIX_PLAN.md"
        case .json: "\(safe) fix plan \(stamp).json"
        case .report: "\(safe) security report \(stamp).md"
        }
        if let folder = p.source.folders.first { panel.directoryURL = URL(fileURLWithPath: (folder as NSString).expandingTildeInPath) }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
            flash("Saved \(url.lastPathComponent)")
        } catch {
            flash("Couldn't save: \(error.localizedDescription)")
        }
    }

    func flash(_ msg: String) {
        toast = msg
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 2_600_000_000)
            if self.toast == msg { self.toast = nil }
        }
    }
}
