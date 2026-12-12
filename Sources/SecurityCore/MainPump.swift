import Foundation
import AppKit

/// Command-line runs: keep the main run loop turning while async work finishes, so main-thread work
/// (the WebKit browser crawl) can run. A semaphore wait on the main thread would deadlock it.
public enum MainPump {
    public static func prepare() {
        MainActor.assumeIsolated {
            let app = NSApplication.shared
            app.setActivationPolicy(.prohibited)
        }
    }
    public static func run<T: Sendable>(_ work: @escaping @Sendable () async -> T) -> T {
        let box = PumpBox<T>()
        Task.detached {
            let v = await work()
            box.lock.lock(); box.v = v; box.done = true; box.lock.unlock()
        }
        while true {
            box.lock.lock(); let d = box.done; box.lock.unlock()
            if d { return box.v! }
            _ = RunLoop.main.run(mode: .default, before: Date().addingTimeInterval(0.05))
        }
    }
}

final class PumpBox<T>: @unchecked Sendable { var v: T?; var done = false; let lock = NSLock(); init() {} }
