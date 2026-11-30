import SwiftUI
import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Force the Dock / ⌘-Tab icon from the asset catalog, so it shows even if
        // LaunchServices still has a stale (generic) icon cached for this build.
        if let icon = NSImage(named: "AppIcon") {
            NSApplication.shared.applicationIconImage = icon
        }
    }
}

@main struct MyApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var model = ViewerModel()

    var body: some Scene {
        Window("Archive Viewer", id: "main") {
            ContentView(model: model)
        }
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Open…") { model.presentOpenPanel() }
                    .keyboardShortcut("o")
            }
            CommandGroup(before: .toolbar) {
                Button("Expand All") { model.expandAll() }
                    .keyboardShortcut(.rightArrow, modifiers: [.command, .option])
                    .disabled(model.root == nil)
                Button("Collapse All") { model.collapseAll() }
                    .keyboardShortcut(.leftArrow, modifiers: [.command, .option])
                    .disabled(model.root == nil)
                Divider()
            }
        }
    }
}
