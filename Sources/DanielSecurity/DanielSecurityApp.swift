import SwiftUI
import AppKit
import SecurityCore

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        Notifier.requestAuthorization()
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

struct DanielSecurityApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup("DanielSecurity") {
            ContentView()
                .environmentObject(model)
                .frame(minWidth: 1080, minHeight: 680)
        }
        .defaultSize(width: 1320, height: 840)
        .commands {
            CommandGroup(replacing: .newItem) {
                Menu("New Project") {
                    ForEach(Project.Kind.allCases, id: \.self) { k in
                        Button(k.rawValue) { model.newProject(kind: k) }
                    }
                }
                Button("New iOS App Project") { model.newProject(kind: .iosApp) }.keyboardShortcut("n")
            }
            CommandMenu("Scan") {
                Button("Run Scan") { if let id = model.selection { model.scan(id) } }
                    .keyboardShortcut("r")
                    .disabled(model.selection == nil || model.live[model.selection!] != nil)
                Button("Stop Scan") { if let id = model.selection { model.stop(id) } }
                    .keyboardShortcut(".")
                    .disabled(model.selection == nil || model.live[model.selection!] == nil)
                Divider()
                Button("Edit Project…") { model.editing = model.selected; model.isNewProject = false }
                    .keyboardShortcut(",", modifiers: [.command, .shift])
                    .disabled(model.selected == nil)
            }
        }
    }
}
