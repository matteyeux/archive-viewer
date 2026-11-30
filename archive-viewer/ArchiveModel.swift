import Foundation
import Compression

// MARK: - Node

/// One entry of an archive tree. Built on a background thread, then only read.
nonisolated final class ArchiveNode: Identifiable, Hashable, @unchecked Sendable {
    nonisolated enum Kind: Sendable { case directory, file, symlink, other }

    let id = UUID()
    var name: String
    var kind: Kind
    var size: UInt64 = 0
    var mode: UInt32?
    var mtime: Date?
    var linkTarget: String?
    var children: [ArchiveNode] = []
    /// Gives access to the (decoded) file contents.
    var dataProvider: (@Sendable () throws -> any ByteSource)?
    /// The content looks like something we can browse into (pkg, Payload, cpio, gzip…).
    var isArchive = false
    /// Extra key/value info shown in the inspector.
    var info: [(String, String)] = []
    weak var parent: ArchiveNode?

    init(name: String, kind: Kind) {
        self.name = name
        self.kind = kind
    }

    var path: String {
        var parts: [String] = []
        var n: ArchiveNode? = self
        while let cur = n {
            if !cur.name.isEmpty { parts.append(cur.name) }
            n = cur.parent
        }
        return parts.reversed().joined(separator: "/")
    }

    static func == (a: ArchiveNode, b: ArchiveNode) -> Bool { a.id == b.id }
    func hash(into h: inout Hasher) { h.combine(id) }

    func sortRecursively() {
        children.sort { a, b in
            if (a.kind == .directory) != (b.kind == .directory) { return a.kind == .directory }
            return a.name.localizedStandardCompare(b.name) == .orderedAscending
        }
        for c in children where c.kind == .directory { c.sortRecursively() }
    }
}

// MARK: - Format sniffing

nonisolated enum ArchiveFormat: Sendable {
    case xar, pbzx, cpio, gzip, xz, bzip2, zstd, zip, ar, tar, appleArchive, aea, im4p, udif, disk, unknown

    /// Bytes needed by `sniff` (disk images keep their magic at offsets 32, 512 and 1024).
    static let sniffLength = 1536

    /// Names that are worth offering as browsable even without reading their content
    /// (a UDIF .dmg is only recognisable by its trailer).
    static func nameHint(_ name: String) -> Bool {
        ["dmg", "im4p", "pkg", "mpkg", "xar", "zip", "ipa", "ipsw", "aea", "aar", "yaa", "cpio", "pax", "gz", "xz", "pbzx",
         "deb", "udeb", "ipk", "tar", "tgz", "txz", "tbz", "tbz2", "bz2", "zst"]
            .contains((name as NSString).pathExtension.lowercased())
    }

    static func sniff(_ d: Data) -> ArchiveFormat {
        let b = [UInt8](d.prefix(8))
        func has(_ s: String) -> Bool { b.starts(with: Array(s.utf8)) }
        if has("xar!") { return .xar }
        if has("pbz") && b.count >= 4 && Array("xe4z".utf8).contains(b[3]) { return .pbzx }
        if has("07070") { return .cpio }
        if b.starts(with: [0x1F, 0x8B]) { return .gzip }
        if b.starts(with: [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) { return .xz }
        if b.count >= 4, has("BZh"), (0x31...0x39).contains(b[3]) { return .bzip2 }
        if b.starts(with: [0x28, 0xB5, 0x2F, 0xFD]) { return .zstd }
        if b.starts(with: ArParser.magic) { return .ar }
        if b.starts(with: [0x50, 0x4B, 0x03, 0x04]) || b.starts(with: [0x50, 0x4B, 0x05, 0x06]) { return .zip }
        if has("AA01") || has("YAA1") { return .appleArchive }
        if has("AEA1") { return .aea }
        if IM4P.isIM4P(d) { return .im4p }
        if DiskLoader.looksLikeDisk(d) { return .disk }
        if TarParser.looksLikeTar(d) { return .tar }
        return .unknown
    }

    var isBrowsable: Bool { self != .unknown }

    var label: String {
        switch self {
        case .xar: return "XAR (flat package)"
        case .pbzx: return "pbz (chunked compression)"
        case .cpio: return "cpio"
        case .gzip: return "gzip"
        case .xz: return "xz"
        case .bzip2: return "bzip2"
        case .zstd: return "zstd"
        case .ar: return "ar"
        case .tar: return "tar"
        case .zip: return "ZIP"
        case .appleArchive: return "Apple Archive"
        case .aea: return "Apple Encrypted Archive"
        case .im4p: return "IMG4 payload"
        case .udif: return "DMG (UDIF)"
        case .disk: return "disk image"
        case .unknown: return "data"
        }
    }
}

// MARK: - Tree builder for path-based archives (cpio)

nonisolated final class TreeBuilder {
    private let root = ArchiveNode(name: "", kind: .directory)
    private var dirs: [String: ArchiveNode] = [:]
    private var files: [String: ArchiveNode] = [:]

    static func components(_ path: String) -> [String] {
        path.split(separator: "/").map(String.init).filter { !$0.isEmpty && $0 != "." && $0 != ".." }
    }

    private func directory(_ comps: ArraySlice<String>) -> ArchiveNode {
        guard let last = comps.last else { return root }
        let key = comps.joined(separator: "/")
        if let d = dirs[key] { return d }
        let parent = directory(comps.dropLast())
        let d = ArchiveNode(name: last, kind: .directory)
        d.parent = parent
        parent.children.append(d)
        dirs[key] = d
        return d
    }

    func add(path: String, node: ArchiveNode) {
        let comps = Self.components(path)
        guard let last = comps.last else { return }
        if node.kind == .directory {
            let d = directory(comps[...])
            d.mode = node.mode ?? d.mode
            d.mtime = node.mtime ?? d.mtime
            return
        }
        // Some formats (segmented Apple Archives) describe one file in several entries,
        // e.g. data in one and ownership/permissions in another: merge them.
        let key = comps.joined(separator: "/")
        if let existing = files[key] {
            if existing.dataProvider == nil, node.dataProvider != nil {
                existing.dataProvider = node.dataProvider
                existing.size = node.size
                existing.isArchive = node.isArchive
            }
            if existing.kind == .other, node.kind != .other { existing.kind = node.kind }
            existing.mode = existing.mode ?? node.mode
            existing.mtime = existing.mtime ?? node.mtime
            existing.linkTarget = existing.linkTarget ?? node.linkTarget
            for item in node.info where !existing.info.contains(where: { $0.0 == item.0 }) { existing.info.append(item) }
            return
        }
        files[key] = node
        let parent = directory(comps.dropLast())
        node.name = last
        node.parent = parent
        parent.children.append(node)
    }

    func finish() -> [ArchiveNode] {
        root.sortRecursively()
        return root.children
    }
}

// MARK: - cpio (odc "070707" and newc "070701"/"070702")

nonisolated enum CpioParser {
    static func parse(_ src: any ByteSource, progress: (Double) -> Void) throws -> [ArchiveNode] {
        let builder = TreeBuilder()
        var pos: UInt64 = 0
        var lastPct = -1
        while pos + 6 <= src.size {
            let head = try src.read(at: pos, count: 110)
            let magic = String(decoding: head.prefix(6), as: UTF8.self)
            let mode, mtime, fileSize, nameSize: UInt64
            let headerLen: UInt64
            let aligned: Bool
            switch magic {
            case "070707":
                guard head.count >= 76 else { throw ArchiveError.truncated("cpio header") }
                mode = try number(head, 18, 6, radix: 8)
                mtime = try number(head, 48, 11, radix: 8)
                nameSize = try number(head, 59, 6, radix: 8)
                fileSize = try number(head, 65, 11, radix: 8)
                headerLen = 76
                aligned = false
            case "070701", "070702":
                guard head.count >= 110 else { throw ArchiveError.truncated("cpio header") }
                mode = try number(head, 14, 8, radix: 16)
                mtime = try number(head, 46, 8, radix: 16)
                fileSize = try number(head, 54, 8, radix: 16)
                nameSize = try number(head, 94, 8, radix: 16)
                headerLen = 110
                aligned = true
            default:
                throw ArchiveError.badFormat("unexpected cpio header at offset \(pos)")
            }

            let nameData = try src.readExactly(at: pos + headerLen, count: Int(nameSize))
            let name = String(decoding: nameData.prefix { $0 != 0 }, as: UTF8.self)
            var dataStart = pos + headerLen + nameSize
            if aligned { dataStart = align4(dataStart) }
            var next = dataStart + fileSize
            if aligned { next = align4(next) }

            if name == "TRAILER!!!" { break }
            guard dataStart + fileSize <= src.size else { throw ArchiveError.truncated("cpio entry \(name)") }

            let type = mode & 0o170000
            let kind: ArchiveNode.Kind
            switch type {
            case 0o040000: kind = .directory
            case 0o100000: kind = .file
            case 0o120000: kind = .symlink
            default: kind = .other
            }
            let node = ArchiveNode(name: name, kind: kind)
            node.mode = UInt32(truncatingIfNeeded: mode)
            node.mtime = Date(timeIntervalSince1970: TimeInterval(mtime))
            if kind != .directory {
                node.size = fileSize
                let start = dataStart, length = fileSize
                node.dataProvider = { SliceSource(base: src, start: start, size: length) }
                if kind == .symlink {
                    let target = try src.readExactly(at: start, count: Int(min(length, 4096)))
                    node.linkTarget = String(decoding: target, as: UTF8.self)
                } else if kind == .file && fileSize >= 4 {
                    node.isArchive = ArchiveFormat.sniff(try src.read(at: start, count: Int(min(fileSize, UInt64(ArchiveFormat.sniffLength))))).isBrowsable
                        || ArchiveFormat.nameHint(name)
                }
            }
            builder.add(path: name, node: node)

            pos = next
            let pct = Int(Double(pos) / Double(max(src.size, 1)) * 100)
            if pct != lastPct { lastPct = pct; progress(Double(pct) / 100) }
        }
        return builder.finish()
    }

    private static func align4(_ v: UInt64) -> UInt64 { (v + 3) & ~3 }

    private static func number(_ d: Data, _ off: Int, _ len: Int, radix: Int) throws -> UInt64 {
        let bytes = d[(d.startIndex + off)..<(d.startIndex + off + len)]
        let s = String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: CharacterSet(charactersIn: " \0"))
        guard let v = UInt64(s, radix: radix) else { throw ArchiveError.badFormat("bad cpio header field '\(s)'") }
        return v
    }
}

// MARK: - XAR (flat .pkg / .xar)

nonisolated enum XarParser {
    nonisolated struct DataInfo: Sendable {
        var offset: UInt64 = 0
        var length: UInt64 = 0
        var size: UInt64 = 0
        var encoding: String?
    }

    nonisolated final class Entry {
        var name = ""
        var type = "file"
        var mode: UInt32?
        var mtime: Date?
        var link: String?
        var data: DataInfo?
        var children: [Entry] = []
    }

    static func parse(_ src: any ByteSource) throws -> [ArchiveNode] {
        let h = try src.readExactly(at: 0, count: 28)
        guard h.starts(with: Array("xar!".utf8)) else { throw ArchiveError.badFormat("missing xar magic") }
        let headerSize = UInt64(h.beInteger(UInt16.self, at: 4))
        let tocCompressed = h.beInteger(UInt64.self, at: 8)
        let tocUncompressed = h.beInteger(UInt64.self, at: 16)
        guard tocCompressed > 0, tocCompressed < 512 << 20, tocUncompressed < 1 << 30 else {
            throw ArchiveError.badFormat("implausible XAR table of contents size")
        }
        let tocData = try src.readExactly(at: headerSize, count: Int(tocCompressed))
        let skip = try Decompress.deflateStart([UInt8](tocData.prefix(16)))
        let xml = try Decompress.buffer(tocData.dropFirst(skip), algorithm: COMPRESSION_ZLIB,
                                        outputSize: Int(tocUncompressed))
        let heap = headerSize + tocCompressed

        let delegate = TOCDelegate()
        let parser = XMLParser(data: xml)
        parser.delegate = delegate
        guard parser.parse() else {
            throw ArchiveError.badFormat("XAR table of contents: \(parser.parserError?.localizedDescription ?? "parse error")")
        }

        func makeNode(_ e: Entry, parent: ArchiveNode?) -> ArchiveNode {
            let kind: ArchiveNode.Kind
            switch e.type {
            case "directory": kind = .directory
            case "symlink": kind = .symlink
            case "file", "hardlink": kind = .file
            default: kind = .other
            }
            let node = ArchiveNode(name: e.name, kind: kind)
            node.parent = parent
            node.mode = e.mode
            node.mtime = e.mtime
            node.linkTarget = e.link
            if let d = e.data, kind != .directory {
                node.size = d.size
                let encoding = d.encoding ?? "application/octet-stream"
                if encoding != "application/octet-stream" {
                    node.info.append(("Encoding", encoding))
                    node.info.append(("Stored size", ByteCountFormatter.string(fromByteCount: Int64(d.length), countStyle: .file)))
                }
                node.dataProvider = { try dataSource(src, heap: heap, data: d) }
                if encoding == "application/octet-stream" {
                    if d.size >= 4, let head = try? src.read(at: heap + d.offset, count: Int(min(d.size, UInt64(ArchiveFormat.sniffLength)))) {
                        node.isArchive = ArchiveFormat.sniff(head).isBrowsable || ArchiveFormat.nameHint(e.name)
                    }
                } else {
                    node.isArchive = ["Payload", "Scripts"].contains(e.name) || ArchiveFormat.nameHint(e.name)
                }
            }
            node.children = e.children.map { makeNode($0, parent: node) }
            return node
        }

        let root = ArchiveNode(name: "", kind: .directory)
        root.children = delegate.roots.map { makeNode($0, parent: nil) }
        root.sortRecursively()
        return root.children
    }

    static func dataSource(_ src: any ByteSource, heap: UInt64, data d: DataInfo) throws -> any ByteSource {
        let slice = SliceSource(base: src, start: heap + d.offset, size: d.length)
        switch d.encoding ?? "application/octet-stream" {
        case "application/octet-stream":
            return slice
        case "application/x-gzip", "application/zlib":
            let skip = try Decompress.deflateStart([UInt8](try slice.read(at: 0, count: 64 << 10)))
            return try Decompress.decodeToSource(slice, offset: UInt64(skip), algorithm: COMPRESSION_ZLIB, expectedSize: d.size)
        case "application/x-lzma", "application/x-xz":
            return try Decompress.decodeToSource(slice, offset: 0, algorithm: COMPRESSION_LZMA, expectedSize: d.size)
        case let other:
            throw ArchiveError.unsupported("XAR entry encoding \(other)")
        }
    }

    private nonisolated final class TOCDelegate: NSObject, XMLParserDelegate {
        var roots: [Entry] = []
        private var stack: [Entry] = []
        private var elements: [String] = []
        private var text = ""
        private var nameIsBase64 = false

        private let isoFull = ISO8601DateFormatter()
        private let isoLocal: ISO8601DateFormatter = {
            let f = ISO8601DateFormatter()
            f.formatOptions = [.withFullDate, .withTime, .withColonSeparatorInTime, .withDashSeparatorInDate]
            return f
        }()

        func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?,
                    qualifiedName: String?, attributes: [String: String] = [:]) {
            let parent = elements.last
            elements.append(name)
            text = ""
            switch name {
            case "file":
                stack.append(Entry())
            case "name" where parent == "file":
                nameIsBase64 = attributes["enctype"] == "base64"
            case "data" where parent == "file":
                stack.last?.data = DataInfo()
            case "encoding" where parent == "data":
                stack.last?.data?.encoding = attributes["style"]
            default:
                break
            }
        }

        func parser(_ parser: XMLParser, foundCharacters string: String) {
            text += string
        }

        func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
            elements.removeLast()
            let parent = elements.last
            let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
            text = ""
            guard let entry = stack.last else { return }
            switch (name, parent) {
            case ("file", _):
                let done = stack.removeLast()
                if let p = stack.last { p.children.append(done) } else { roots.append(done) }
            case ("name", "file"):
                if nameIsBase64, let d = Data(base64Encoded: value) {
                    entry.name = String(decoding: d, as: UTF8.self)
                } else {
                    entry.name = value
                }
            case ("type", "file"): entry.type = value
            case ("link", "file"): entry.link = value
            case ("mode", "file"): entry.mode = UInt32(value, radix: 8)
            case ("mtime", "file"):
                entry.mtime = isoFull.date(from: value) ?? isoLocal.date(from: value)
            case ("offset", "data"): entry.data?.offset = UInt64(value) ?? 0
            case ("length", "data"): entry.data?.length = UInt64(value) ?? 0
            case ("size", "data"): entry.data?.size = UInt64(value) ?? 0
            default: break
            }
        }
    }
}

// MARK: - Folder (bundle-style .pkg directories)

nonisolated enum FolderLoader {
    static func children(of url: URL, parent: ArchiveNode) -> [ArchiveNode] {
        let keys: [URLResourceKey] = [.isDirectoryKey, .isSymbolicLinkKey, .fileSizeKey, .contentModificationDateKey]
        let urls = (try? FileManager.default.contentsOfDirectory(at: url, includingPropertiesForKeys: keys)) ?? []
        var nodes: [ArchiveNode] = []
        for u in urls {
            let v = try? u.resourceValues(forKeys: Set(keys))
            let node: ArchiveNode
            if v?.isSymbolicLink == true {
                node = ArchiveNode(name: u.lastPathComponent, kind: .symlink)
                node.linkTarget = try? FileManager.default.destinationOfSymbolicLink(atPath: u.path)
            } else if v?.isDirectory == true {
                node = ArchiveNode(name: u.lastPathComponent, kind: .directory)
                node.children = children(of: u, parent: node)
            } else {
                node = ArchiveNode(name: u.lastPathComponent, kind: .file)
                node.size = UInt64(v?.fileSize ?? 0)
                node.dataProvider = { try FileSource(url: u) }
                if let src = try? FileSource(url: u), let head = try? src.read(at: 0, count: ArchiveFormat.sniffLength) {
                    node.isArchive = ArchiveFormat.sniff(head).isBrowsable || ArchiveFormat.nameHint(u.lastPathComponent)
                }
            }
            node.mtime = v?.contentModificationDate
            node.parent = parent
            nodes.append(node)
        }
        return nodes
    }
}

// MARK: - Loader: turns a byte source into a list of child nodes

nonisolated struct ArchiveListing: Sendable {
    var format: String
    var nodes: [ArchiveNode]
}

nonisolated enum ArchiveLoader {
    static func load(_ node: ArchiveNode, aeaKey: String? = nil, progress: @escaping @Sendable (Double) -> Void) throws -> ArchiveListing {
        guard let provider = node.dataProvider else { throw ArchiveError.io("no data available") }
        let listing = try load(try provider(), name: node.name, aeaKey: aeaKey, progress: progress)
        for n in listing.nodes { n.parent = node }
        return listing
    }

    static func load(_ src: any ByteSource, name: String, aeaKey: String? = nil,
                     progress: @escaping @Sendable (Double) -> Void) throws -> ArchiveListing {
        var format = ArchiveFormat.sniff(try src.read(at: 0, count: ArchiveFormat.sniffLength))
        if format == .unknown, UDIFSource.isUDIF(src) { format = .udif }
        switch format {
        case .xar:
            return ArchiveListing(format: format.label, nodes: try XarParser.parse(src))
        case .cpio:
            return ArchiveListing(format: format.label, nodes: try CpioParser.parse(src, progress: progress))
        case .pbzx:
            return try unwrap(try PbzxSource(base: src), outer: format, name: name, progress: progress)
        case .gzip:
            let skip = try Decompress.gzipHeaderLength([UInt8](try src.read(at: 0, count: 64 << 10)))
            let inner = try Decompress.decodeToSource(src, offset: UInt64(skip), algorithm: COMPRESSION_ZLIB, progress: progress)
            return try unwrap(inner, outer: format, name: name, progress: progress)
        case .xz:
            let inner = try Decompress.decodeToSource(src, offset: 0, algorithm: COMPRESSION_LZMA, progress: progress)
            return try unwrap(inner, outer: format, name: name, progress: progress)
        case .zip:
            return ArchiveListing(format: format.label, nodes: try ZipParser.parse(src, progress: progress))
        case .bzip2:
            guard src.size < 1 << 30 else { throw ArchiveError.unsupported("bzip2 data larger than 1 GB") }
            let inner = DataSource(try BZip2.decode(try src.readExactly(at: 0, count: Int(src.size))))
            return try unwrap(inner, outer: format, name: name, progress: progress)
        case .zstd:
            throw ArchiveError.unsupported("Zstandard (zstd) compression is not available in macOS")
        case .ar:
            let nodes = try ArParser.parse(src)
            let isDeb = nodes.contains { $0.name == "debian-binary" }
            return ArchiveListing(format: isDeb ? "Debian package (ar)" : "ar", nodes: nodes)
        case .tar:
            return ArchiveListing(format: format.label, nodes: try TarParser.parse(src, progress: progress))
        case .appleArchive:
            return ArchiveListing(format: format.label, nodes: try AppleArchiveParser.parse(src, progress: progress))
        case .im4p:
            let (payload, info) = try IM4P.payload(src)
            var listing = try unwrap(payload, outer: format, name: name, progress: progress)
            listing.format = "IMG4 (\(info.type)\(info.compression.map { ", \($0)" } ?? ""))" + listing.format.dropFirst(format.label.count)
            return listing
        case .udif:
            let disk = try UDIFSource(base: src)
            let compression = disk.compressions.isEmpty ? "" : " (\(disk.compressions.sorted().joined(separator: ", ")))"
            do {
                var listing = try DiskLoader.load(disk, progress: progress)
                listing.format = "DMG\(compression) → \(listing.format)"
                return listing
            } catch {
                // Unknown file system: offer the partitions as raw files.
                let nodes = disk.partitions.filter { $0.length > 0 }.map { p -> ArchiveNode in
                    let n = ArchiveNode(name: p.name, kind: .file)
                    let slice = SliceSource(base: disk, start: p.start, size: p.length)
                    n.size = p.length
                    n.dataProvider = { slice }
                    n.info.append(("Partition", error.localizedDescription))
                    return n
                }
                return ArchiveListing(format: "DMG\(compression)", nodes: nodes)
            }
        case .disk:
            return try DiskLoader.load(src, progress: progress)
        case .aea:
            let header = try AEA.readHeader(src)
            let key = try aeaKey.map(AEA.key(fromBase64:)) ?? AEAKeyCache.shared.key(for: header)
            return try unwrap(try AEA.decrypt(src, key: key), outer: format, name: name, progress: progress)
        case .unknown:
            throw ArchiveError.badFormat("\(name) is not a recognised archive")
        }
    }

    /// For compression wrappers: browse into the decompressed data if it is an
    /// archive, otherwise show it as a single decompressed file.
    private static func unwrap(_ inner: any ByteSource, outer: ArchiveFormat, name: String,
                               progress: @escaping @Sendable (Double) -> Void) throws -> ArchiveListing {
        var innerFormat = ArchiveFormat.sniff(try inner.read(at: 0, count: ArchiveFormat.sniffLength))
        if innerFormat == .unknown, UDIFSource.isUDIF(inner) { innerFormat = .udif }
        if innerFormat.isBrowsable {
            var listing = try load(inner, name: name, progress: progress)
            listing.format = "\(outer.label) → \(listing.format)"
            return listing
        }
        let ext = (name as NSString).pathExtension.lowercased()
        let base = ["gz", "xz", "bz2", "pbzx", "cpgz", "aea", "im4p"].contains(ext) ? (name as NSString).deletingPathExtension : name + ".out"
        let node = ArchiveNode(name: base, kind: .file)
        node.size = inner.size
        node.dataProvider = { inner }
        return ArchiveListing(format: "\(outer.label) → \(innerFormat.label)", nodes: [node])
    }
}

// MARK: - Extraction

nonisolated enum Extractor {
    static func extract(_ node: ArchiveNode, to url: URL) throws {
        let fm = FileManager.default
        switch node.kind {
        case .directory:
            try fm.createDirectory(at: url, withIntermediateDirectories: true)
            for c in node.children { try extract(c, to: url.appendingPathComponent(c.name)) }
        case .symlink:
            try? fm.removeItem(at: url)
            try fm.createSymbolicLink(atPath: url.path, withDestinationPath: node.linkTarget ?? "")
        case .file, .other:
            guard let provider = node.dataProvider else { return }
            let src = try provider()
            try? fm.removeItem(at: url)
            guard fm.createFile(atPath: url.path, contents: nil) else {
                throw ArchiveError.io("cannot create \(url.path)")
            }
            let handle = try FileHandle(forWritingTo: url)
            defer { try? handle.close() }
            var off: UInt64 = 0
            while off < src.size {
                let d = try src.read(at: off, count: 8 << 20)
                if d.isEmpty { break }
                try handle.write(contentsOf: d)
                off += UInt64(d.count)
            }
        }
        if node.kind != .symlink, let mode = node.mode {
            var perms = Int(mode & 0o777)
            if node.kind == .directory { perms |= 0o700 } // keep it writable for us
            try? fm.setAttributes([.posixPermissions: perms], ofItemAtPath: url.path)
        }
    }
}

// MARK: - FilePreview

nonisolated enum FilePreview: Sendable {
    case text(String, note: String?)
    case hex(String, note: String)
    case message(String)
}

nonisolated enum PreviewLoader {
    static let limit = 256 << 10
    /// Property lists (XML or binary) up to this size are always shown in full.
    static let plistLimit: UInt64 = 10 << 20
    /// Safety cap on the XML produced from a binary plist.
    static let plistTextLimit = 64 << 20

    static func load(_ node: ArchiveNode) -> FilePreview {
        switch node.kind {
        case .directory: return .message("\(node.children.count) item(s)")
        case .symlink: return .message("Symbolic link → \(node.linkTarget ?? "?")")
        case .file, .other: break
        }
        do {
            guard let provider = node.dataProvider else { return .message("No data") }
            let src = try provider()
            if src.size == 0 { return .message("Empty file") }
            let data = try src.read(at: 0, count: limit)
            let truncated = src.size > UInt64(data.count)

            if data.starts(with: AEA.magic), let header = try? AEA.readHeader(src) {
                var lines = ["Apple Encrypted Archive", "Profile: \(AEA.profileName(header.profile))",
                             header.canFetchKey ? "Key: downloadable from Apple (expand to decrypt)" : "Key: not embedded — use “Decrypt with Key…”", "", "Auth data:"]
                lines += header.authData.map { "  \($0.0) = \($0.1.count > 200 ? String($0.1.prefix(200)) + "…" : $0.1)" }
                return .text(lines.joined(separator: "\n"), note: nil)
            }
            if data.starts(with: Array("bplist".utf8)) {
                if let preview = binaryPlist(src, head: data) { return preview }
            } else if truncated, src.size <= plistLimit, isXMLPlist(data, name: node.name),
                      let full = try? src.readExactly(at: 0, count: Int(src.size)),
                      let text = String(data: full, encoding: .utf8) {
                return .text(text, note: "Property list (\(ByteCountFormatter.string(fromByteCount: Int64(src.size), countStyle: .file)))")
            }
            if !data.prefix(8192).contains(0) {
                var text = String(data: data, encoding: .utf8)
                if text == nil, truncated {
                    // Cut may have split a multibyte character.
                    for drop in 1...3 where text == nil { text = String(data: data.dropLast(drop), encoding: .utf8) }
                }
                if text == nil { text = String(data: data, encoding: .utf16) }
                if let text { return .text(text, note: truncated ? "Preview limited to the first \(limit / 1024) KB" : nil) }
            }
            let shown = data.prefix(16 << 10)
            var note = knownBinaryFormat(data) ?? "Binary file"
            if src.size > UInt64(shown.count) { note += " — showing the first 16 KB" }
            return .hex(hexDump(shown), note: note)
        } catch {
            return .message(error.localizedDescription)
        }
    }

    /// Converts a binary plist (bplist00, and newer variants when Foundation can read them) to XML.
    private static func binaryPlist(_ src: any ByteSource, head: Data) -> FilePreview? {
        let version = String(decoding: head.prefix(8), as: UTF8.self)
        guard src.size <= plistLimit else {
            return nil // too large to convert interactively; falls back to hex
        }
        guard let data = head.count == src.size ? head : try? src.readExactly(at: 0, count: Int(src.size)),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil),
              let xml = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0) else {
            return nil
        }
        let cut = xml.count > plistTextLimit
        var text = String(decoding: cut ? xml.prefix(plistTextLimit) : xml, as: UTF8.self)
        if cut { text += "\n…" }
        var note = "Binary property list (\(version)) shown as XML"
        if cut { note += " — limited to the first \(plistTextLimit >> 20) MB" }
        return .text(text, note: note)
    }

    /// XML property list: `.plist` name or a `<plist` / plist DOCTYPE near the start.
    private static func isXMLPlist(_ head: Data, name: String) -> Bool {
        let start = String(decoding: head.prefix(1024), as: UTF8.self)
        guard start.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("<") else { return false }
        return name.lowercased().hasSuffix(".plist") || start.contains("<plist") || start.contains("DOCTYPE plist")
    }

    /// Names some common binary formats found in packages and OTA updates.
    private static func knownBinaryFormat(_ d: Data) -> String? {
        let b = [UInt8](d.prefix(8))
        let s = String(decoding: b.map { (0x20..<0x7F).contains($0) ? $0 : 0x2E }, as: UTF8.self)
        if s.hasPrefix("BXDIFF") { return "OTA binary patch (\(s)) — needs the original file to rebuild it" }
        if s.hasPrefix("BXECC") { return "OTA error-correction data (\(s))" }
        if s.hasPrefix("bplist") { return "Binary property list (\(s)) that could not be decoded" }
        if b.starts(with: [0xCF, 0xFA, 0xED, 0xFE]) { return "Mach-O 64-bit binary" }
        if b.starts(with: [0xCE, 0xFA, 0xED, 0xFE]) { return "Mach-O 32-bit binary" }
        if b.starts(with: [0xCA, 0xFE, 0xBA, 0xBE]) { return "Universal (fat) Mach-O binary" }
        if s.hasPrefix("BOMStore") { return "Bill of Materials (BOM)" }
        if b.count >= 8, d.count >= 12, String(decoding: d[(d.startIndex + 8)..<(d.startIndex + 12)], as: UTF8.self) == "IM4P" {
            return "IMG4 payload (IM4P)"
        }
        if s.hasPrefix("bvx") { return "LZFSE-compressed data" }
        return nil
    }

    static func hexDump(_ data: Data) -> String {
        var out = ""
        let bytes = [UInt8](data)
        var i = 0
        while i < bytes.count {
            let line = bytes[i..<min(i + 16, bytes.count)]
            out += String(format: "%08x  ", i)
            for j in 0..<16 {
                if j < line.count { out += String(format: "%02x ", line[line.startIndex + j]) } else { out += "   " }
                if j == 7 { out += " " }
            }
            out += " |"
            for b in line { out.append((0x20..<0x7F).contains(b) ? Character(UnicodeScalar(b)) : ".") }
            out += "|\n"
            i += 16
        }
        return out
    }
}
