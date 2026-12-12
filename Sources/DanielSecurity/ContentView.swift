import SwiftUI
import SecurityCore

struct ContentView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationSplitView {
            Sidebar()
                .navigationSplitViewColumnWidth(min: 220, ideal: 250, max: 320)
        } detail: {
            if let p = model.selected {
                ProjectDashboard(project: p).id(p.id)
            } else {
                Welcome()
            }
        }
        .sheet(item: $model.editing) { p in
            ProjectEditor(project: p, isNew: model.isNewProject)
                .environmentObject(model)
        }
        .overlay(alignment: .bottom) {
            if let t = model.toast {
                Text(t)
                    .font(.callout.weight(.semibold))
                    .padding(.horizontal, 16).padding(.vertical, 10)
                    .background(.regularMaterial, in: Capsule())
                    .shadow(radius: 8, y: 2)
                    .padding(.bottom, 22)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.spring(duration: 0.3), value: model.toast)
    }
}

// MARK: - Sidebar

struct Sidebar: View {
    @EnvironmentObject var model: AppModel
    @State private var confirmDelete: Project?

    var body: some View {
        List(selection: $model.selection) {
            Section("Projects") {
                ForEach(model.projects) { p in
                    ProjectRow(project: p)
                        .tag(p.id)
                        .contextMenu {
                            Button("Run Scan") { model.scan(p.id) }.disabled(model.live[p.id] != nil)
                            Button("Edit…") { model.isNewProject = false; model.editing = p }
                            Button("Duplicate") { model.duplicate(p) }
                            Divider()
                            Button("Delete…", role: .destructive) { confirmDelete = p }
                        }
                }
                .onMove { model.move(from: $0, to: $1) }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            Menu {
                ForEach(Project.Kind.allCases, id: \.self) { k in
                    Button { model.newProject(kind: k) } label: { Label(k.rawValue, systemImage: k.symbol) }
                }
            } label: {
                Label("New Project", systemImage: "plus")
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .confirmationDialog("Delete \(confirmDelete?.name ?? "")?", isPresented: Binding(get: { confirmDelete != nil }, set: { if !$0 { confirmDelete = nil } })) {
            Button("Delete project, history and decisions", role: .destructive) {
                if let p = confirmDelete { model.delete(p) }
                confirmDelete = nil
            }
        } message: {
            Text("This removes the project's settings, scan history and saved decisions from DanielSecurity. Nothing in your repos or cloud accounts is touched.")
        }
    }
}

struct ProjectRow: View {
    @EnvironmentObject var model: AppModel
    let project: Project

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: project.kind.symbol)
                .frame(width: 20)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(project.name.isEmpty ? "Untitled" : project.name).lineLimit(1)
                Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 4)
            if let ls = model.live[project.id] {
                ProgressView(value: ls.progress).progressViewStyle(.circular).controlSize(.small)
            } else if let r = model.reports[project.id]?.first {
                Text("\(r.score)")
                    .font(.caption.monospacedDigit().weight(.bold))
                    .padding(.horizontal, 7).padding(.vertical, 2)
                    .background(scoreColor(r.score).opacity(0.18), in: Capsule())
                    .foregroundStyle(scoreColor(r.score))
            }
        }
        .padding(.vertical, 3)
    }

    var subtitle: String {
        if let r = model.reports[project.id]?.first {
            let c = r.counts()
            let bad = (c[.critical] ?? 0) + (c[.high] ?? 0)
            return (bad > 0 ? "\(bad) critical/high · " : "") + relativeDate(r.started)
        }
        return project.enabledModules.joined(separator: " · ")
    }
}

// MARK: - Welcome

struct Welcome: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(spacing: 18) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.system(size: 56))
                .foregroundStyle(.tint)
            Text("DanielSecurity").font(.largeTitle.bold())
            Text("Security checks for your apps, websites and AWS backends.\nEverything runs on this Mac with read-only checks.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            HStack(spacing: 12) {
                ForEach(Project.Kind.allCases, id: \.self) { k in
                    Button { model.newProject(kind: k) } label: {
                        VStack(spacing: 8) {
                            Image(systemName: k.symbol).font(.title2)
                            Text(k.rawValue).font(.callout)
                        }
                        .frame(width: 120, height: 84)
                    }
                    .buttonStyle(.bordered)
                }
            }
            .padding(.top, 8)
        }
        .padding(40)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
