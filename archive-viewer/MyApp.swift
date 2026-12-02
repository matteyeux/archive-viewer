import SwiftUI
import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    /// Owned here so files handed over by Finder ("Open With", double-click, Dock drop)
    /// can be opened even before the window exists (cold launch).
    let model = ViewerModel()

    func application(_ application: NSApplication, open urls: [URL]) {
        guard let url = urls.first else { return }
        model.open(url: url)
    }

    /// Single-window viewer: quit when the window closes, so a later "Open With"
    /// relaunches with a window instead of loading into a closed one.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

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
    private var model: ViewerModel { appDelegate.model }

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
