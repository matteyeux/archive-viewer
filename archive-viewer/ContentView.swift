import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @Bindable var model: ViewerModel
    @State private var isDropTargeted = false
    @State private var keyText = ""

    var body: some View {
        Group {
            if model.root == nil {
                DropZone(model: model, isTargeted: isDropTargeted)
            } else {
                HSplitView {
                    OutlinePane(model: model)
                        .frame(minWidth: 380, idealWidth: 520, maxWidth: .infinity, maxHeight: .infinity)
                    InspectorPane(model: model)
                        .frame(minWidth: 300, idealWidth: 420, maxWidth: .infinity, maxHeight: .infinity)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .searchable(text: $model.searchText, placement: .toolbar, prompt: "Filter loaded items")
            }
        }
        .frame(minWidth: 760, minHeight: 480)
        .overlay {
            if isDropTargeted && model.root != nil {
                RoundedRectangle(cornerRadius: 10)
                    .stroke(Color.accentColor, lineWidth: 3)
                    .padding(4)
                    .allowsHitTesting(false)
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first else { return false }
            model.open(url: url)
            return true
        } isTargeted: { isDropTargeted = $0 }
        .navigationTitle(model.root?.name ?? "Archive Viewer")
        .toolbar {
            ToolbarItemGroup {
                if let status = model.status {
                    ProgressView().controlSize(.small)
                    Text(status).foregroundStyle(.secondary)
                }
                Button {
                    model.presentOpenPanel()
                } label: {
                    Label("Open", systemImage: "folder")
                }
                .help("Open a package (⌘O)")
                Button {
                    model.expandAll()
                } label: {
                    Label("Expand All", systemImage: "rectangle.expand.vertical")
                }
                .help("Expand all folders and nested archives (⌥⌘→)")
                .disabled(model.root == nil)
                Button {
                    model.collapseAll()
                } label: {
                    Label("Collapse All", systemImage: "rectangle.compress.vertical")
                }
                .help("Collapse all folders (⌥⌘←)")
                .disabled(model.root == nil)
                Button {
                    if let node = model.selectedNode { model.extract(node) }
                } label: {
                    Label("Extract", systemImage: "square.and.arrow.down")
                }
                .help("Extract the selected item")
                .disabled(model.selectedNode == nil)
            }
        }
        .alert("Decrypt with Key", isPresented: $model.isKeyPromptShown) {
            TextField("Key (base64 or hex)", text: $keyText)
            Button("Decrypt") {
                if let node = model.keyPromptNode { model.decrypt(node, key: keyText) }
                keyText = ""
            }
            Button("Cancel", role: .cancel) { keyText = "" }
        } message: {
            Text("Paste the 32-byte key of “\(model.keyPromptNode?.name ?? "this archive")” (for OTA updates it is published as ArchiveDecryptionKey).")
        }
        .alert("Archive Viewer", isPresented: Binding(
            get: { model.alertMessage != nil },
            set: { if !$0 { model.alertMessage = nil } }
        )) {
            Button("OK") { model.alertMessage = nil }
        } message: {
            Text(model.alertMessage ?? "")
        }
    }
}

// MARK: - Empty state

private struct DropZone: View {
    let model: ViewerModel
    let isTargeted: Bool

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "shippingbox")
                .font(.system(size: 64, weight: .light))
                .foregroundStyle(isTargeted ? Color.accentColor : .secondary)
            Text("Drop a .pkg, .zip or .ipsw file here")
                .font(.title2.weight(.semibold))
            Text("Flat packages (XAR), nested packages, pbzx/gzip Payloads, cpio and ZIP archives (.zip, .ipsw, .ipa) are supported.")
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button("Open…") { model.presentOpenPanel() }
                .controlSize(.large)
        }
        .padding(40)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background {
            RoundedRectangle(cornerRadius: 16)
                .strokeBorder(style: StrokeStyle(lineWidth: 2, dash: [8, 6]))
                .foregroundStyle(isTargeted ? Color.accentColor : Color.secondary.opacity(0.4))
                .padding(20)
        }
    }
}

// MARK: - Outline

private struct OutlinePane: View {
    @Bindable var model: ViewerModel

    var body: some View {
        List(selection: $model.selection) {
            ForEach(model.rows) { row in
                NodeRow(model: model, row: row)
            }
        }
        .listStyle(.inset)
        .contextMenu(forSelectionType: UUID.self) { ids in
            if let id = ids.first, let node = model.rows.first(where: { $0.id == id })?.node {
                if model.isExpandable(node) {
                    Button(model.isExpanded(node) ? "Collapse" : "Expand") { model.toggle(node) }
                    Divider()
                }
                Button(node.kind == .directory ? "Extract Folder…" : "Extract File…") { model.extract(node) }
                if node.isArchive && model.loaded[node.id] != nil {
                    Button("Extract Contents…") { model.extractContents(node) }
                }
                if model.isEncrypted(node) {
                    Button("Decrypt with Key…") { model.promptForKey(node) }
                }
                Divider()
                Button("Copy Path") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(node.path, forType: .string)
                }
            }
        } primaryAction: { ids in
            if let id = ids.first, let node = model.rows.first(where: { $0.id == id })?.node {
                model.toggle(node)
            }
        }
        .overlay {
            if model.rows.isEmpty && !model.searchText.isEmpty {
                ContentUnavailableView.search(text: model.searchText)
            }
        }
    }
}

private struct NodeRow: View {
    let model: ViewerModel
    let row: ViewerModel.Row

    var body: some View {
        let node = row.node
        HStack(spacing: 4) {
            Color.clear.frame(width: CGFloat(row.depth) * 16, height: 1)
            if model.isExpandable(node) && !row.showPath {
                Button {
                    model.toggle(node)
                } label: {
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .rotationEffect(.degrees(model.isExpanded(node) ? 90 : 0))
                        .frame(width: 14, height: 14)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
            } else {
                Color.clear.frame(width: 14, height: 14)
            }
            NodeIcon(node: node)
            VStack(alignment: .leading, spacing: 1) {
                Text(node.name.isEmpty ? "(unnamed)" : node.name)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if row.showPath {
                    Text(node.path)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.head)
                }
            }
            Spacer(minLength: 8)
            if let progress = model.loading[node.id] {
                ProgressView(value: progress)
                    .frame(width: 70)
                Text("\(Int(progress * 100))%")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .frame(width: 34, alignment: .trailing)
            } else if let error = model.errors[node.id] {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .help(error)
            }
            if node.kind != .directory {
                Text(ByteCountFormatter.string(fromByteCount: Int64(node.size), countStyle: .file))
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
            } else if !node.children.isEmpty {
                Text("\(node.children.count)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.tertiary)
            }
        }
    }
}

private struct NodeIcon: View {
    let node: ArchiveNode

    var body: some View {
        let (symbol, color) = Self.style(for: node)
        Image(systemName: symbol)
            .foregroundStyle(color)
            .frame(width: 18)
    }

    static func style(for node: ArchiveNode) -> (String, Color) {
        if node.isArchive { return ("shippingbox.fill", .brown) }
        switch node.kind {
        case .directory:
            let ext = (node.name as NSString).pathExtension.lowercased()
            if ["pkg", "mpkg"].contains(ext) { return ("shippingbox", .brown) }
            if ["app", "kext", "bundle", "framework", "kdk", "rtfd"].contains(ext) { return ("square.stack.3d.up.fill", .indigo) }
            return ("folder.fill", .blue)
        case .symlink: return ("arrow.turn.up.right", .purple)
        case .other: return ("questionmark.square.dashed", .gray)
        case .file:
            switch (node.name as NSString).pathExtension.lowercased() {
            case "plist", "strings": return ("list.bullet.rectangle", .orange)
            case "html", "htm", "xml": return ("chevron.left.forwardslash.chevron.right", .teal)
            case "rtf", "txt", "md": return ("doc.text", .secondary)
            case "sh", "py", "pl": return ("terminal", .green)
            case "dsym", "dwarf", "dylib", "a": return ("cpu", .gray)
            default: return ("doc", .secondary)
            }
        }
    }
}

// MARK: - Inspector

private struct InspectorPane: View {
    let model: ViewerModel

    var body: some View {
        if let node = model.selectedNode {
            NodeInspector(model: model, node: node)
                .id(node.id)
        } else {
            ContentUnavailableView("No Selection", systemImage: "sidebar.right",
                                   description: Text("Select an item to see its details."))
        }
    }
}

private struct NodeInspector: View {
    let model: ViewerModel
    let node: ArchiveNode
    @State private var preview: FilePreview?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                NodeIcon(node: node).font(.title)
                VStack(alignment: .leading) {
                    Text(node.name).font(.headline).textSelection(.enabled)
                    Text(node.path).font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2).truncationMode(.head).textSelection(.enabled)
                }
                Spacer()
            }
            .padding(12)

            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                ForEach(Array(details.enumerated()), id: \.offset) { _, item in
                    GridRow {
                        Text(item.0).foregroundStyle(.secondary).gridColumnAlignment(.trailing)
                        Text(item.1).textSelection(.enabled)
                    }
                }
            }
            .font(.callout)
            .padding(.horizontal, 12)
            .padding(.bottom, 12)

            if node.isArchive && node.kind != .directory {
                HStack {
                    if model.loaded[node.id] == nil && model.loading[node.id] == nil {
                        Button("Browse Contents") { model.toggle(node) }
                    }
                    if model.loaded[node.id] != nil {
                        Button("Extract Contents…") { model.extractContents(node) }
                    }
                    Button("Extract File…") { model.extract(node) }
                    if model.isEncrypted(node) {
                        Button("Decrypt with Key…") { model.promptForKey(node) }
                    }
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 12)
            }

            Divider()
            previewView
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .task(id: node.id) {
            let node = node
            preview = nil
            preview = await Task.detached(priority: .userInitiated) { PreviewLoader.load(node) }.value
        }
    }

    @ViewBuilder private var previewView: some View {
        switch preview {
        case nil:
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        case .message(let text)?:
            Text(text)
                .foregroundStyle(.secondary)
                .padding(12)
                .textSelection(.enabled)
        case .text(let text, let note)?:
            CodeView(text: text, note: note)
        case .hex(let text, let note)?:
            CodeView(text: text, note: note)
        }
    }

    private var details: [(String, String)] {
        var d: [(String, String)] = []
        let kind: String
        switch node.kind {
        case .directory: kind = "Folder"
        case .file: kind = node.isArchive ? "Archive" : "File"
        case .symlink: kind = "Symbolic link"
        case .other: kind = "Special file"
        }
        d.append(("Kind", kind))
        if let format = model.formats[node.id] { d.append(("Format", format)) }
        if node.kind != .directory {
            d.append(("Size", "\(ByteCountFormatter.string(fromByteCount: Int64(node.size), countStyle: .file)) (\(node.size.formatted()) bytes)"))
        } else {
            d.append(("Items", "\(node.children.count)"))
        }
        if let target = node.linkTarget { d.append(("Target", target)) }
        if let mode = node.mode { d.append(("Permissions", Self.permissions(mode))) }
        if let mtime = node.mtime { d.append(("Modified", mtime.formatted(date: .abbreviated, time: .standard))) }
        if let items = model.loaded[node.id] { d.append(("Top-level items", "\(items.count)")) }
        if let error = model.errors[node.id] { d.append(("Error", error)) }
        d.append(contentsOf: node.info)
        return d
    }

    static func permissions(_ mode: UInt32) -> String {
        let letters: [Character] = ["r", "w", "x"]
        var s = ""
        for i in (0..<9).reversed() {
            s.append((mode >> UInt32(i)) & 1 == 1 ? letters[(8 - i) % 3] : "-")
        }
        return String(format: "%04o  ", mode & 0o7777) + s
    }
}

private struct CodeView: View {
    let text: String
    let note: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let note {
                Text(note)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                Divider()
            }
            PlainTextView(text: text)
        }
    }
}

/// Read-only, selectable, non-wrapping text view backed by NSTextView, which stays
/// fast with multi-megabyte content (e.g. large plists converted to XML).
private struct PlainTextView: NSViewRepresentable {
    let text: String

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView()
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        guard let tv = scroll.documentView as? NSTextView else { return scroll }
        tv.isEditable = false
        tv.isSelectable = true
        tv.isRichText = false
        tv.drawsBackground = false
        tv.font = .monospacedSystemFont(ofSize: NSFont.smallSystemFontSize + 1, weight: .regular)
        tv.textColor = .labelColor
        tv.textContainerInset = NSSize(width: 8, height: 10)
        // No line wrapping: lines extend horizontally.
        tv.isHorizontallyResizable = true
        tv.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        tv.textContainer?.widthTracksTextView = false
        tv.textContainer?.containerSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        tv.layoutManager?.allowsNonContiguousLayout = true
        tv.string = text
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let tv = scroll.documentView as? NSTextView, tv.string != text else { return }
        tv.string = text
        tv.scrollToBeginningOfDocument(nil)
    }
}
