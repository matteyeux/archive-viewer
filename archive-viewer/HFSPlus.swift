import Foundation

/// Read-only HFS+ / HFSX volume reader (catalog, extents overflow, attributes
/// for decmpfs compression, file hard links).
nonisolated final class HFSPlusReader {
    private let src: any ByteSource
    private var blockSize: UInt64 = 4096
    /// (fileID, forkType) → overflow extents, in file order.
    private var overflow: [UInt64: [(start: UInt64, count: UInt64)]] = [:]

    init(_ src: any ByteSource) { self.src = src }

    static func isHFS(_ head: Data) -> Bool {
        guard head.count >= 1026 else { return false }
        let sig = head.beInteger(UInt16.self, at: 1024)
        return sig == 0x482B || sig == 0x4858 // "H+" / "HX"
    }

    private struct Fork {
        var logicalSize: UInt64
        var extents: [(start: UInt64, count: UInt64)]
        var totalBlocks: UInt64
    }

    private func parseFork(_ d: Data, at o: Int) -> Fork {
        var ext: [(UInt64, UInt64)] = []
        for i in 0..<8 {
            let s = UInt64(d.beInteger(UInt32.self, at: o + 16 + i * 8))
            let c = UInt64(d.beInteger(UInt32.self, at: o + 20 + i * 8))
            if c > 0 { ext.append((s, c)) }
        }
        return Fork(logicalSize: d.beInteger(UInt64.self, at: o), extents: ext,
                    totalBlocks: UInt64(d.beInteger(UInt32.self, at: o + 12)))
    }

    private func forkSource(_ f: Fork, fileID: UInt32, forkType: UInt8) -> any ByteSource {
        var ext = f.extents
        let have = ext.reduce(0) { $0 + $1.count }
        if have < f.totalBlocks, let more = overflow[(UInt64(fileID) << 8) | UInt64(forkType)] {
            ext += more
        }
        var logical: UInt64 = 0
        var list: [ExtentSource.Extent] = []
        for e in ext {
            list.append(.init(logical: logical, length: e.count * blockSize, physical: e.start * blockSize))
            logical += e.count * blockSize
        }
        return ExtentSource(base: src, extents: list, size: f.logicalSize)
    }

    // MARK: B-tree

    /// Calls `visit` with every leaf record (key + data) of a B-tree file.
    private func leafRecords(_ file: any ByteSource, _ visit: (Data) throws -> Void) throws {
        let header = try file.readExactly(at: 0, count: 512)
        let nodeSize = Int(header.beInteger(UInt16.self, at: 32))
        guard nodeSize >= 512 else { throw ArchiveError.badFormat("HFS+ B-tree node size") }
        var node = UInt64(header.beInteger(UInt32.self, at: 24)) // firstLeafNode
        var count = 0
        while node != 0 {
            count += 1
            guard count < 10_000_000 else { throw ArchiveError.badFormat("HFS+ B-tree loop") }
            let n = try file.readExactly(at: node * UInt64(nodeSize), count: nodeSize)
            guard Int8(bitPattern: n[n.startIndex + 8]) == -1 else { break } // leaf kind
            let records = Int(n.beInteger(UInt16.self, at: 10))
            var offsets: [Int] = []
            for i in 0...records {
                offsets.append(Int(n.beInteger(UInt16.self, at: nodeSize - 2 * (i + 1))))
            }
            for i in 0..<records {
                let a = offsets[i], b = offsets[i + 1]
                guard a >= 14, b > a, b <= nodeSize else { continue }
                try visit(n.subdata(in: a..<b))
            }
            node = UInt64(n.beInteger(UInt32.self, at: 0)) // fLink
        }
    }

    private static func unicodeName(_ d: Data, at o: Int, length: Int) -> String {
        var units: [UInt16] = []
        units.reserveCapacity(length)
        for i in 0..<length where o + i * 2 + 2 <= d.count {
            units.append(d.beInteger(UInt16.self, at: o + i * 2))
        }
        return String(decoding: units, as: UTF16.self).precomposedStringWithCanonicalMapping
    }

    private static func hfsDate(_ v: UInt32) -> Date? {
        v == 0 ? nil : Date(timeIntervalSince1970: TimeInterval(v) - 2_082_844_800)
    }

    // MARK: Load

    private struct Entry {
        var parent: UInt32
        var name: String
        var isFolder: Bool
        var id: UInt32
        var mode: UInt16
        var ownerFlags: UInt8
        var special: UInt32
        var fileType: UInt32
        var creator: UInt32
        var mtime: UInt32
        var data: Fork?
        var rsrc: Fork?
    }

    func load(progress: (Double) -> Void) throws -> [ArchiveNode] {
        let vh = try src.readExactly(at: 1024, count: 512)
        blockSize = UInt64(vh.beInteger(UInt32.self, at: 40))
        guard blockSize >= 512 else { throw ArchiveError.badFormat("HFS+ block size") }
        let extentsFork = parseFork(vh, at: 192)
        let catalogFork = parseFork(vh, at: 272)
        let attributesFork = parseFork(vh, at: 352)

        // Extents overflow file.
        if extentsFork.logicalSize > 0 {
            try leafRecords(forkSource(extentsFork, fileID: 3, forkType: 0)) { r in
                guard r.count >= 12 + 64 else { return }
                let forkType = r[r.startIndex + 2]
                let fileID = UInt64(r.beInteger(UInt32.self, at: 4))
                var list: [(UInt64, UInt64)] = []
                for i in 0..<8 {
                    let c = UInt64(r.beInteger(UInt32.self, at: 12 + i * 8 + 4))
                    if c > 0 { list.append((UInt64(r.beInteger(UInt32.self, at: 12 + i * 8)), c)) }
                }
                self.overflow[(fileID << 8) | UInt64(forkType), default: []] += list
            }
        }
        progress(0.1)

        // Attributes file: decmpfs headers of compressed files.
        var decmpfs: [UInt32: Data] = [:]
        if attributesFork.logicalSize > 0 {
            try leafRecords(forkSource(attributesFork, fileID: 8, forkType: 0)) { r in
                let keyLen = Int(r.beInteger(UInt16.self, at: 0))
                guard r.count >= 14, keyLen >= 12 else { return }
                let fileID = r.beInteger(UInt32.self, at: 4)
                let nameLen = Int(r.beInteger(UInt16.self, at: 12))
                let name = Self.unicodeName(r, at: 14, length: nameLen)
                guard name == Decmpfs.xattrName else { return }
                let rec = 2 + keyLen
                guard rec + 16 <= r.count, r.beInteger(UInt32.self, at: rec) == 0x10 else { return } // inline data
                let size = Int(r.beInteger(UInt32.self, at: rec + 12))
                guard rec + 16 + size <= r.count else { return }
                decmpfs[fileID] = r.subdata(in: (r.startIndex + rec + 16)..<(r.startIndex + rec + 16 + size))
            }
        }
        progress(0.2)

        // Catalog.
        var entries: [Entry] = []
        try leafRecords(forkSource(catalogFork, fileID: 4, forkType: 0)) { r in
            let keyLen = Int(r.beInteger(UInt16.self, at: 0))
            guard keyLen >= 6, r.count >= 2 + keyLen + 2 else { return }
            let parent = r.beInteger(UInt32.self, at: 2)
            let nameLen = Int(r.beInteger(UInt16.self, at: 6))
            let name = Self.unicodeName(r, at: 8, length: nameLen)
            var rec = 2 + keyLen
            if rec % 2 == 1 { rec += 1 }
            guard rec + 2 <= r.count else { return }
            let type = r.beInteger(UInt16.self, at: rec)
            if type == 1, rec + 88 <= r.count { // folder
                entries.append(Entry(parent: parent, name: name, isFolder: true, id: r.beInteger(UInt32.self, at: rec + 8),
                                     mode: r.beInteger(UInt16.self, at: rec + 42), ownerFlags: 0, special: 0,
                                     fileType: 0, creator: 0, mtime: r.beInteger(UInt32.self, at: rec + 16), data: nil, rsrc: nil))
            } else if type == 2, rec + 248 <= r.count { // file
                entries.append(Entry(parent: parent, name: name, isFolder: false, id: r.beInteger(UInt32.self, at: rec + 8),
                                     mode: r.beInteger(UInt16.self, at: rec + 42),
                                     ownerFlags: r[r.startIndex + rec + 41],
                                     special: r.beInteger(UInt32.self, at: rec + 44),
                                     fileType: r.beInteger(UInt32.self, at: rec + 48),
                                     creator: r.beInteger(UInt32.self, at: rec + 52),
                                     mtime: r.beInteger(UInt32.self, at: rec + 16),
                                     data: parseFork(r, at: rec + 88), rsrc: parseFork(r, at: rec + 168)))
            }
        }
        progress(0.7)

        // Private directory holding hard-link targets ("iNode<n>").
        let privateNames: Set<String> = ["\u{0}\u{0}\u{0}\u{0}HFS+ Private Data", ".HFS+ Private Directory Data\r"]
        let privateDirs = Set(entries.filter { $0.isFolder && $0.parent == 2 && privateNames.contains($0.name) }.map(\.id))
        var linkTargets: [String: Entry] = [:]
        for e in entries where !e.isFolder && privateDirs.contains(e.parent) { linkTargets[e.name] = e }

        var children: [UInt32: [Entry]] = [:]
        for e in entries where !(e.isFolder && privateDirs.contains(e.id)) && !privateDirs.contains(e.parent) {
            children[e.parent, default: []].append(e)
        }

        let root = ArchiveNode(name: "", kind: .directory)
        var queue: [(UInt32, ArchiveNode)] = [(2, root)]
        var seen: Set<UInt32> = [2]
        while let (id, dir) = queue.popLast() {
            for var e in children[id] ?? [] {
                let name = e.name.replacingOccurrences(of: "/", with: ":")
                // File hard link: data lives in the private directory as iNode<special>.
                if !e.isFolder, e.fileType == 0x686C_6E6B, e.creator == 0x6866_732B, // 'hlnk' / 'hfs+'
                   let target = linkTargets["iNode\(e.special)"] {
                    e.data = target.data; e.rsrc = target.rsrc; e.mode = target.mode
                    e.ownerFlags = target.ownerFlags; e.id = target.id
                }
                let type = e.mode & 0o170000
                let kind: ArchiveNode.Kind = e.isFolder ? .directory
                    : type == 0o120000 ? .symlink
                    : (type == 0 || type == 0o100000) ? .file : .other
                let node = ArchiveNode(name: name, kind: kind)
                node.parent = dir
                if e.mode != 0 { node.mode = UInt32(e.mode) }
                node.mtime = Self.hfsDate(e.mtime)
                if e.isFolder {
                    if seen.insert(e.id).inserted { queue.append((e.id, node)) }
                } else if let data = e.data {
                    let dataSource = forkSource(data, fileID: e.id, forkType: 0)
                    if kind == .symlink {
                        if let d = try? dataSource.read(at: 0, count: 4096) { node.linkTarget = String(decoding: d, as: UTF8.self) }
                    } else if e.ownerFlags & 0x20 != 0, let hd = decmpfs[e.id], let h = Decmpfs.parseHeader(hd) {
                        node.size = h.uncompressedSize
                        node.info.append(("Compression", "decmpfs \(Decmpfs.typeName(h.type))"))
                        let rsrc = e.rsrc.map { forkSource($0, fileID: e.id, forkType: 0xFF) }
                        node.dataProvider = { try Decmpfs.source(header: h, resourceFork: rsrc.map { r in { r } }) }
                    } else {
                        node.size = data.logicalSize
                        node.dataProvider = { dataSource }
                    }
                    node.isArchive = ArchiveFormat.nameHint(name)
                }
                dir.children.append(node)
            }
        }
        root.sortRecursively()
        progress(1)
        return root.children
    }
}
