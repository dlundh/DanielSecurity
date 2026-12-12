import AppKit
import SwiftUI
import SecurityCore

/// `DanielSecurity --render <out.png> [project name] [--light] [--editor] [--surface | --findings] [--expand-all] [--height N]`
/// Draws the real window offscreen (used for README screenshots and visual checks).
enum Render {
    @MainActor
    static func main(_ args: [String]) {
        let rest = args.drop { $0 != "--render" }.dropFirst().filter { !$0.hasPrefix("--") }
        let out = rest.first ?? "screenshot.png"
        let projectName = rest.dropFirst().first
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let appearance = NSAppearance(named: args.contains("--light") ? .aqua : .darkAqua)
        app.appearance = appearance

        let model = AppModel()
        if let n = projectName, let p = model.projects.first(where: { $0.name == n }) { model.selection = p.id }
        if args.contains("--surface") { model.dashboardTab = .surface }
        if args.contains("--findings") { model.dashboardTab = .findings }
        if args.contains("--expand-all") { ScenariosView.expandAll = true }
        let height = args.firstIndex(of: "--height").flatMap { Int(args[safe: $0 + 1] ?? "") } ?? 900
        let size = NSSize(width: 1440, height: CGFloat(height))
        let root: AnyView = args.contains("--editor") && model.selected != nil
            ? AnyView(ProjectEditor(project: model.selected!, isNew: false).environmentObject(model))
            : AnyView(ContentView().environmentObject(model).frame(width: size.width, height: size.height))
        let editorSize = NSSize(width: 660, height: 760)
        let s = args.contains("--editor") ? editorSize : size
        let window = NSWindow(contentRect: NSRect(origin: NSPoint(x: -5000, y: -5000), size: s),
                              styleMask: [.borderless], backing: .buffered, defer: false)
        window.appearance = appearance
        let host = NSHostingView(rootView: root.background(Color(nsColor: .windowBackgroundColor)))
        host.frame = NSRect(origin: .zero, size: s)
        window.contentView = host
        window.orderFrontRegardless()
        RunLoop.main.run(until: Date().addingTimeInterval(1.5))
        host.layoutSubtreeIfNeeded()
        host.display()
        RunLoop.main.run(until: Date().addingTimeInterval(0.5))
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(s.width) * 2, pixelsHigh: Int(s.height) * 2,
                                         bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { exit(1) }
        rep.size = s
        host.cacheDisplay(in: host.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: out))
        print("wrote \(out)")
        exit(0)
    }
}

extension Array {
    subscript(safe i: Int) -> Element? { indices.contains(i) ? self[i] : nil }
}
