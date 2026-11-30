import SwiftUI
import AppKit

@Observable
final class ViewerModel {
    struct Row: Identifiable {
        let node: ArchiveNode
        let depth: Int
        let showPath: Bool
        var id: UUID { node.id }
    }

    private(set) var root: ArchiveNode?
    private(set) var rows: [Row] = []
    private(set) var expanded: Set<UUID> = []
    private(set) var loaded: [UUID: [ArchiveNode]] = [:]
    private(set) var loading: [UUID: Double] = [:]
    private(set) var errors: [UUID: String] = [:]
    private(set) var formats: [UUID: String] = [:]
    /// Encrypted archives that need a user-supplied key.
    private(set) var needsKey: Set<UUID> = []
    /// Target of the "Decrypt with Key…" prompt.
    private(set) var keyPromptNode: ArchiveNode?
    var isKeyPromptShown = false
    private(set) var status: String?
    var selection: UUID?
    var alertMessage: String?
    var searchText = "" { didSet { rebuildRows() } }

    private var scopedURL: URL?
    /// Archives being loaded that should keep unfolding once their contents arrive.
    private var autoUnfoldPending: Set<UUID> = []
    /// Nested archives larger than this are not unpacked automatically.
    private let autoUnfoldArchiveLimit: UInt64 = 64 << 20
    /// Safety cap on how many items one open may unfold automatically.
    private let autoUnfoldMaxItems = 2000
    private var autoUnfoldCount = 0
    /// Archives being loaded as part of "Expand All", which continues inside them.
    private var expandAllPending: Set<UUID> = []
    /// Safety cap so "Expand All" on a huge archive cannot freeze the list.
    private let expandAllMaxItems = 50_000

    init() {
        TempStore.cleanup()
    }

    var selectedNode: ArchiveNode? {
        guard let selection else { return nil }
        return rows.first { $0.id == selection }?.node
    }

    // MARK: Opening

    func presentOpenPanel() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true   // bundle-style packages are folders
        panel.allowsMultipleSelection = false
        panel.message = "Choose a package or archive to view"
        if panel.runModal() == .OK, let url = panel.url { open(url: url) }
    }

    func open(url: URL) {
        scopedURL?.stopAccessingSecurityScopedResource()
        scopedURL = url.startAccessingSecurityScopedResource() ? url : nil

        expanded = []
        loaded = [:]
        loading = [:]
        errors = [:]
        formats = [:]
        needsKey = []
        autoUnfoldPending = []
        autoUnfoldCount = 0
        expandAllPending = []
        searchText = ""

        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) else {
            alertMessage = "“\(url.lastPathComponent)” could not be found."
            return
        }
        let node: ArchiveNode
        if isDir.boolValue {
            node = ArchiveNode(name: url.lastPathComponent, kind: .directory)
            node.children = FolderLoader.children(of: url, parent: node)
            node.sortRecursively()
            formats[node.id] = "Folder (bundle package)"
        } else {
            node = ArchiveNode(name: url.lastPathComponent, kind: .file)
            node.size = UInt64((try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0)
            node.dataProvider = { try FileSource(url: url) }
            node.isArchive = true
        }
        root = node
        selection = node.id
        expanded = [node.id]
        if node.isArchive {
            autoUnfoldPending.insert(node.id)
            startLoading(node)
        } else {
            autoUnfold(node)
        }
        rebuildRows()
    }

    // MARK: Automatic unfolding

    /// Unfolds the tree on open: a level keeps unfolding its folders/archives only while
    /// it contains no files (the opened file's top level included).
    private func autoUnfold(_ node: ArchiveNode) {
        let kids = children(of: node)
        if kids.contains(where: { $0.kind != .directory }) { return }
        for child in kids where shouldAutoUnfold(child) {
            guard autoUnfoldCount < autoUnfoldMaxItems else { return }
            autoUnfoldCount += 1
            expanded.insert(child.id)
            if child.kind == .directory || loaded[child.id] != nil {
                autoUnfold(child)
            } else if loading[child.id] == nil {
                autoUnfoldPending.insert(child.id)
                startLoading(child)
            }
        }
    }

    /// Folders always; nested archives only when cheap (small, not encrypted).
    private func shouldAutoUnfold(_ node: ArchiveNode) -> Bool {
        if node.kind == .directory { return !node.children.isEmpty }
        return node.isArchive && node.size <= autoUnfoldArchiveLimit && !isEncrypted(node)
    }

    // MARK: Tree

    func children(of node: ArchiveNode) -> [ArchiveNode] {
        node.kind == .directory ? node.children : (loaded[node.id] ?? [])
    }

    func isExpandable(_ node: ArchiveNode) -> Bool {
        node.kind == .directory ? !node.children.isEmpty : node.isArchive
    }

    func isExpanded(_ node: ArchiveNode) -> Bool { expanded.contains(node.id) }

    func toggle(_ node: ArchiveNode) {
        guard isExpandable(node) else { return }
        if expanded.contains(node.id) {
            expanded.remove(node.id)
            // If the selection is inside the collapsed subtree, move it to the collapsed node.
            if let selected = selectedNode, selected !== node {
                var p = selected.parent
                while let cur = p, cur !== node { p = cur.parent }
                if p != nil { selection = node.id }
            }
        } else {
            expanded.insert(node.id)
            if node.isArchive && loaded[node.id] == nil && loading[node.id] == nil {
                startLoading(node)
            }
        }
        rebuildRows()
    }

    /// Unfolds every folder and unpacks every nested archive (except encrypted ones,
    /// which need a key download), continuing inside archives as they finish loading.
    func expandAll() {
        guard let root else { return }
        expandAllBelow(root)
        rebuildRows()
    }

    private func expandAllBelow(_ start: ArchiveNode) {
        var stack = [start]
        while let node = stack.popLast() {
            guard isExpandable(node), expanded.count < expandAllMaxItems else { continue }
            if node.isArchive && node !== root && isEncrypted(node) && loaded[node.id] == nil { continue }
            expanded.insert(node.id)
            if node.kind == .directory || loaded[node.id] != nil {
                stack.append(contentsOf: children(of: node))
            } else if loading[node.id] == nil, errors[node.id] == nil {
                expandAllPending.insert(node.id)
                startLoading(node)
            } else if loading[node.id] != nil {
                expandAllPending.insert(node.id)   // already loading: continue when done
            }
        }
    }

    /// Folds everything back to the top level of the opened file.
    func collapseAll() {
        guard let root else { return }
        autoUnfoldPending = []   // pending loads must not re-unfold things
        expandAllPending = []
        expanded = [root.id]
        rebuildRows()
        if let selection, !rows.contains(where: { $0.id == selection }) {
            // Move the selection to its top-level ancestor that is still visible.
            var n = selectedNodeAnywhere(selection)
            while let cur = n, !rows.contains(where: { $0.id == cur.id }) { n = cur.parent }
            self.selection = n?.id ?? root.id
        }
    }

    private func selectedNodeAnywhere(_ id: UUID) -> ArchiveNode? {
        guard let root else { return nil }
        func find(_ n: ArchiveNode) -> ArchiveNode? {
            if n.id == id { return n }
            for c in children(of: n) { if let f = find(c) { return f } }
            return nil
        }
        return find(root)
    }

    /// Decrypts an AEA file with a key the user pasted (base64 or hex), then browses it.
    func decrypt(_ node: ArchiveNode, key: String) {
        loaded[node.id] = nil
        expanded.insert(node.id)
        startLoading(node, aeaKey: key)
        rebuildRows()
    }

    func promptForKey(_ node: ArchiveNode) {
        keyPromptNode = node
        isKeyPromptShown = true
    }

    func isEncrypted(_ node: ArchiveNode) -> Bool {
        needsKey.contains(node.id) || (node.kind == .file && node.name.lowercased().hasSuffix(".aea"))
    }

    private func startLoading(_ node: ArchiveNode, aeaKey: String? = nil) {
        let id = node.id
        loading[id] = 0
        errors[id] = nil
        needsKey.remove(id)
        let report: @Sendable (Double) -> Void = { p in
            Task { @MainActor in self.setProgress(p, for: id) }
        }
        Task.detached(priority: .userInitiated) { [weak self] in
            let result = Result { try ArchiveLoader.load(node, aeaKey: aeaKey, progress: report) }
            await self?.finishLoading(node, result)
        }
    }

    private func setProgress(_ p: Double, for id: UUID) {
        if loading[id] != nil { loading[id] = p }
    }

    private func finishLoading(_ node: ArchiveNode, _ result: Result<ArchiveListing, Error>) {
        let id = node.id
        loading[id] = nil
        let continueUnfolding = autoUnfoldPending.remove(id) != nil
        switch result {
        case .success(let listing):
            loaded[id] = listing.nodes
            formats[id] = listing.format
            if continueUnfolding { autoUnfold(node) }
            if expandAllPending.remove(id) != nil { expandAllBelow(node) }
        case .failure(let error):
            errors[id] = error.localizedDescription
            if case ArchiveError.needsKey = error { needsKey.insert(id) }
            expanded.remove(id)
            expandAllPending.remove(id)
        }
        rebuildRows()
    }

    private func rebuildRows() {
        guard let root else { rows = []; return }
        var out: [Row] = []
        let query = searchText.trimmingCharacters(in: .whitespaces)
        if query.isEmpty {
            func walk(_ n: ArchiveNode, _ depth: Int) {
                out.append(Row(node: n, depth: depth, showPath: false))
                guard expanded.contains(n.id) else { return }
                for c in children(of: n) { walk(c, depth + 1) }
            }
            walk(root, 0)
        } else {
            // Search everything that has been loaded so far, expanded or not.
            func walk(_ n: ArchiveNode) {
                if out.count >= 5000 { return }
                if n.name.localizedCaseInsensitiveContains(query) {
                    out.append(Row(node: n, depth: 0, showPath: true))
                }
                for c in children(of: n) { walk(c) }
            }
            walk(root)
        }
        rows = out
    }

    // MARK: Extraction

    func extract(_ node: ArchiveNode) {
        let dest: URL
        if node.kind == .directory {
            guard let dir = chooseFolder(prompt: "Extract “\(node.name)” into:") else { return }
            dest = uniqueURL(dir.appendingPathComponent(node.name.isEmpty ? "Archive" : node.name))
        } else {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = node.name
            panel.canCreateDirectories = true
            guard panel.runModal() == .OK, let url = panel.url else { return }
            dest = url
        }
        runExtraction(name: node.name, dest: dest) { try Extractor.extract(node, to: dest) }
    }

    /// Extracts the browsed contents of a nested archive (e.g. a Payload) into a folder.
    func extractContents(_ node: ArchiveNode) {
        guard let items = loaded[node.id] else { return }
        guard let dir = chooseFolder(prompt: "Extract the contents of “\(node.name)” into:") else { return }
        let base = (node.name as NSString).deletingPathExtension
        let dest = uniqueURL(dir.appendingPathComponent(base.isEmpty ? "Contents" : base + " contents"))
        runExtraction(name: node.name, dest: dest) {
            try FileManager.default.createDirectory(at: dest, withIntermediateDirectories: true)
            for c in items { try Extractor.extract(c, to: dest.appendingPathComponent(c.name)) }
        }
    }

    private func runExtraction(name: String, dest: URL, work: @escaping @Sendable () throws -> Void) {
        status = "Extracting “\(name)”…"
        Task.detached(priority: .userInitiated) { [weak self] in
            let result = Result { try work() }
            await self?.finishExtraction(result, dest: dest)
        }
    }

    private func finishExtraction(_ result: Result<Void, Error>, dest: URL) {
        status = nil
        switch result {
        case .success: NSWorkspace.shared.activateFileViewerSelecting([dest])
        case .failure(let error): alertMessage = "Extraction failed: \(error.localizedDescription)"
        }
    }

    private func chooseFolder(prompt: String) -> URL? {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.prompt = "Extract"
        panel.message = prompt
        return panel.runModal() == .OK ? panel.url : nil
    }

    private func uniqueURL(_ url: URL) -> URL {
        var candidate = url
        var i = 2
        while FileManager.default.fileExists(atPath: candidate.path) {
            candidate = url.deletingLastPathComponent().appendingPathComponent("\(url.lastPathComponent) \(i)")
            i += 1
        }
        return candidate
    }
}
