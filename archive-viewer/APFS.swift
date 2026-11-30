import Foundation

/// Read-only APFS container reader: lists every (unencrypted) volume and gives
/// access to file data, including decmpfs-compressed files.
nonisolated final class APFSReader {
    private let src: any ByteSource
    private var blockSize = 4096
    private var xid: UInt64 = 0

    // Object types / flags
    private static let typeMask: UInt32 = 0x0000_FFFF
    private static let typeNXSuperblock: UInt32 = 0x01
    private static let objPhysical: UInt32 = 0x4000_0000
    private static let btnRoot: UInt16 = 1, btnLeaf: UInt16 = 2, btnFixed: UInt16 = 4, btnHashed: UInt16 = 8

    init(_ src: any ByteSource) { self.src = src }

    static func isAPFS(_ head: Data) -> Bool {
        head.count >= 36 && head[(head.startIndex + 32)..<(head.startIndex + 36)].elementsEqual("NXSB".utf8)
    }

    private func block(_ paddr: UInt64) throws -> Data {
        try src.readExactly(at: paddr * UInt64(blockSize), count: blockSize)
    }

    // MARK: Container

    func load(progress: (Double) -> Void) throws -> [ArchiveNode] {
        var sb = try src.readExactly(at: 0, count: 4096)
        guard Self.isAPFS(sb) else { throw ArchiveError.badFormat("missing APFS container superblock") }
        blockSize = Int(sb.leInteger(UInt32.self, at: 36))
        guard blockSize >= 4096, blockSize <= 65536 else { throw ArchiveError.badFormat("APFS block size \(blockSize)") }
        if blockSize != 4096 { sb = try block(0) }
        sb = (try? latestSuperblock(sb)) ?? sb
        xid = sb.leInteger(UInt64.self, at: 16)

        let omap = try objectMap(at: sb.leInteger(UInt64.self, at: 160))
        let maxFS = min(Int(sb.leInteger(UInt32.self, at: 180)), 100)
        var volumes: [ArchiveNode] = []
        let oids = (0..<maxFS).map { sb.leInteger(UInt64.self, at: 184 + 8 * $0) }.filter { $0 != 0 }
        for (i, oid) in oids.enumerated() {
            guard let paddr = omap[oid] else { continue }
            let node = try volume(at: paddr) { p in progress((Double(i) + p) / Double(oids.count)) }
            volumes.append(node)
        }
        return volumes
    }

    /// Picks the newest valid container superblock from the checkpoint descriptor area.
    private func latestSuperblock(_ sb0: Data) throws -> Data {
        let descBlocks = sb0.leInteger(UInt32.self, at: 104)
        guard descBlocks & 0x8000_0000 == 0 else { return sb0 } // descriptor area is a tree: keep block 0
        let base = sb0.leInteger(UInt64.self, at: 112)
        var best = sb0
        var bestXid = sb0.leInteger(UInt64.self, at: 16)
        for i in 0..<UInt64(min(descBlocks, 4096)) {
            guard let b = try? block(base + i), Self.isAPFS(b),
                  b.leInteger(UInt32.self, at: 24) & Self.typeMask == Self.typeNXSuperblock,
                  Self.fletcherValid(b) else { continue }
            let x = b.leInteger(UInt64.self, at: 16)
            if x > bestXid { best = b; bestXid = x }
        }
        return best
    }

    static func fletcherValid(_ b: Data) -> Bool {
        var s1: UInt64 = 0, s2: UInt64 = 0
        let m: UInt64 = 0xFFFF_FFFF
        b.withUnsafeBytes { (p: UnsafeRawBufferPointer) in
            var i = 8
            while i + 4 <= p.count {
                s1 = (s1 + UInt64(p.loadUnaligned(fromByteOffset: i, as: UInt32.self).littleEndian)) % m
                s2 = (s2 + s1) % m
                i += 4
            }
        }
        let c1 = m - ((s1 + s2) % m)
        let c2 = m - ((s1 + c1) % m)
        return (c2 << 32) | c1 == b.leInteger(UInt64.self, at: 0)
    }

    /// Reads an object map (physical) into oid → physical address.
    private func objectMap(at paddr: UInt64) throws -> [UInt64: UInt64] {
        let om = try block(paddr)
        let tree = om.leInteger(UInt64.self, at: 48)
        var map: [UInt64: (xid: UInt64, paddr: UInt64)] = [:]
        try walk(root: tree, physical: true, omap: [:]) { key, val in
            guard key.count >= 16, val.count >= 16 else { return }
            let oid = key.leInteger(UInt64.self, at: 0), x = key.leInteger(UInt64.self, at: 8)
            guard x <= self.xid else { return }
            if let cur = map[oid], cur.xid >= x { return }
            if val.leInteger(UInt32.self, at: 0) & 1 != 0 { map[oid] = nil; return } // OMAP_VAL_DELETED
            map[oid] = (x, val.leInteger(UInt64.self, at: 8))
        }
        return map.mapValues(\.paddr)
    }

    // MARK: B-tree walk

    /// Visits every leaf record of a B-tree (depth-first, in key order).
    private func walk(root: UInt64, physical: Bool, omap: [UInt64: UInt64],
                      nodeVisited: () -> Void = {},
                      visit: (Data, Data) throws -> Void) throws {
        var fixedKey = 0, fixedVal = 0
        var stack: [UInt64] = [physical ? root : (omap[root] ?? 0)]
        var guardCount = 0
        while let paddr = stack.popLast() {
            guard paddr != 0 else { throw ArchiveError.badFormat("APFS tree node not found in object map") }
            guardCount += 1
            if guardCount > 50_000_000 { throw ArchiveError.badFormat("APFS tree too large") }
            let n = try block(paddr)
            nodeVisited()
            let flags = n.leInteger(UInt16.self, at: 32)
            let nkeys = Int(n.leInteger(UInt32.self, at: 36))
            let tableOff = Int(n.leInteger(UInt16.self, at: 40))
            let tableLen = Int(n.leInteger(UInt16.self, at: 42))
            let isRoot = flags & Self.btnRoot != 0, isLeaf = flags & Self.btnLeaf != 0, fixed = flags & Self.btnFixed != 0
            if isRoot && fixed {
                fixedKey = Int(n.leInteger(UInt32.self, at: blockSize - 40 + 8))
                fixedVal = Int(n.leInteger(UInt32.self, at: blockSize - 40 + 12))
            }
            let keyStart = 56 + tableOff + tableLen
            let valEnd = isRoot ? blockSize - 40 : blockSize
            var children: [UInt64] = []
            for i in 0..<nkeys {
                let kOff, kLen, vOff, vLen: Int
                if fixed {
                    let t = 56 + tableOff + i * 4
                    guard t + 4 <= blockSize else { break }
                    kOff = Int(n.leInteger(UInt16.self, at: t)); kLen = fixedKey
                    vOff = Int(n.leInteger(UInt16.self, at: t + 2)); vLen = isLeaf ? fixedVal : 8
                } else {
                    let t = 56 + tableOff + i * 8
                    guard t + 8 <= blockSize else { break }
                    kOff = Int(n.leInteger(UInt16.self, at: t)); kLen = Int(n.leInteger(UInt16.self, at: t + 2))
                    vOff = Int(n.leInteger(UInt16.self, at: t + 4)); vLen = Int(n.leInteger(UInt16.self, at: t + 6))
                }
                guard vOff != 0xFFFF else { continue }
                let ks = keyStart + kOff, vs = valEnd - vOff
                guard ks >= 0, ks + kLen <= blockSize, vs >= 0, vs + vLen <= blockSize else { continue }
                let key = n.subdata(in: ks..<(ks + kLen))
                let val = n.subdata(in: vs..<(vs + vLen))
                if isLeaf {
                    try visit(key, val)
                } else {
                    guard val.count >= 8 else { continue }
                    let child = val.leInteger(UInt64.self, at: 0)
                    if physical {
                        children.append(child)
                    } else if flags & Self.btnHashed != 0 {
                        // Hashed trees (sealed volumes) store child oids relative to the root oid.
                        children.append(omap[root &+ child] ?? 0)
                    } else {
                        children.append(omap[child] ?? 0)
                    }
                }
            }
            stack.append(contentsOf: children.reversed())
        }
    }

    // MARK: Volume

    private struct Inode {
        var parent: UInt64 = 0
        var privateID: UInt64 = 0
        var mtime: UInt64 = 0
        var mode: UInt16 = 0
        var bsdFlags: UInt32 = 0
        var size: UInt64 = 0
    }

    private struct XattrRef {
        var embedded: Data?
        var streamID: UInt64 = 0
        var streamSize: UInt64 = 0
    }

    private func volume(at paddr: UInt64, progress: (Double) -> Void) throws -> ArchiveNode {
        let v = try block(paddr)
        guard v[(v.startIndex + 32)..<(v.startIndex + 36)].elementsEqual("APSB".utf8) else {
            throw ArchiveError.badFormat("missing APFS volume superblock")
        }
        let nameData = v[(v.startIndex + 704)..<(v.startIndex + 960)]
        let name = String(decoding: nameData.prefix { $0 != 0 }, as: UTF8.self)
        let role = v.leInteger(UInt16.self, at: 964)
        let fsFlags = v.leInteger(UInt64.self, at: 264)
        let incompat = v.leInteger(UInt64.self, at: 56)
        let hashedNames = incompat & (0x1 | 0x8) != 0
        let sealed = incompat & 0x20 != 0

        let node = ArchiveNode(name: name.isEmpty ? "Volume" : name, kind: .directory)
        node.info.append(("Volume", "APFS\(roleName(role).map { ", role \($0)" } ?? "")\(sealed ? ", sealed" : "")"))
        node.info.append(("Files", "\(v.leInteger(UInt64.self, at: 184))"))
        node.info.append(("Directories", "\(v.leInteger(UInt64.self, at: 192))"))

        if fsFlags & 0x1 == 0 {
            node.info.append(("Encryption", "encrypted volume, contents cannot be listed"))
            return node
        }

        let omap = try objectMap(at: v.leInteger(UInt64.self, at: 128))
        let rootTree = v.leInteger(UInt64.self, at: 136)
        let rootTreePhysical = v.leInteger(UInt32.self, at: 116) & Self.objPhysical != 0

        var inodes: [UInt64: Inode] = [:]
        var drecs: [UInt64: [(name: String, id: UInt64, dtype: UInt16)]] = [:]
        var extents: [UInt64: [ExtentSource.Extent]] = [:]
        var xattrs: [UInt64: [String: XattrRef]] = [:]
        let bs = UInt64(blockSize)

        var visited = 0
        let expected = max(1, Int(v.leInteger(UInt64.self, at: 184) + v.leInteger(UInt64.self, at: 192)) / 30)
        var lastPct = -1
        try walk(root: rootTree, physical: rootTreePhysical, omap: omap, nodeVisited: {
            visited += 1
            let pct = min(99, visited * 100 / expected)
            if pct != lastPct { lastPct = pct; progress(Double(pct) / 100) }
        }) { key, val in
            guard key.count >= 8 else { return }
            let hdr = key.leInteger(UInt64.self, at: 0)
            let oid = hdr & 0x0FFF_FFFF_FFFF_FFFF
            switch hdr >> 60 {
            case 3: // INODE
                guard val.count >= 92 else { return }
                var ino = Inode()
                ino.parent = val.leInteger(UInt64.self, at: 0)
                ino.privateID = val.leInteger(UInt64.self, at: 8)
                ino.mtime = val.leInteger(UInt64.self, at: 24)
                ino.bsdFlags = val.leInteger(UInt32.self, at: 68)
                ino.mode = val.leInteger(UInt16.self, at: 80)
                ino.size = Self.dstreamSize(xfields: val, at: 92) ?? 0
                inodes[oid] = ino
            case 9: // DIR_REC
                let nameStart = hashedNames ? 12 : 10
                guard key.count >= nameStart, val.count >= 18 else { return }
                let len = hashedNames ? Int(key.leInteger(UInt32.self, at: 8) & 0x3FF) : Int(key.leInteger(UInt16.self, at: 8))
                let end = min(key.count, nameStart + len)
                let n = String(decoding: key[(key.startIndex + nameStart)..<(key.startIndex + end)].prefix { $0 != 0 }, as: UTF8.self)
                drecs[oid, default: []].append((n, val.leInteger(UInt64.self, at: 0), val.leInteger(UInt16.self, at: 16) & 0xF))
            case 8: // FILE_EXTENT
                guard key.count >= 16, val.count >= 16 else { return }
                let len = val.leInteger(UInt64.self, at: 0) & 0x00FF_FFFF_FFFF_FFFF
                let phys = val.leInteger(UInt64.self, at: 8)
                extents[oid, default: []].append(.init(logical: key.leInteger(UInt64.self, at: 8), length: len, physical: phys * bs))
            case 4: // XATTR
                guard key.count >= 10, val.count >= 4 else { return }
                let nlen = Int(key.leInteger(UInt16.self, at: 8))
                let xname = String(decoding: key[(key.startIndex + 10)..<(key.startIndex + min(key.count, 10 + nlen))].prefix { $0 != 0 }, as: UTF8.self)
                guard xname == Decmpfs.xattrName || xname == Decmpfs.resourceForkName || xname == "com.apple.fs.symlink" else { return }
                let flags = val.leInteger(UInt16.self, at: 0)
                let dlen = Int(val.leInteger(UInt16.self, at: 2))
                let xdata = val.subdata(in: (val.startIndex + 4)..<(val.startIndex + min(val.count, 4 + dlen)))
                var ref = XattrRef()
                if flags & 1 != 0, xdata.count >= 16 { // XATTR_DATA_STREAM
                    ref.streamID = xdata.leInteger(UInt64.self, at: 0)
                    ref.streamSize = xdata.leInteger(UInt64.self, at: 8)
                } else {
                    ref.embedded = xdata
                }
                xattrs[oid, default: [:]][xname] = ref
            default:
                break
            }
        }

        // Sealed volumes keep file extents in a separate "fext" tree.
        if sealed {
            let fext = v.leInteger(UInt64.self, at: 1032)
            if fext != 0 {
                let physical = v.leInteger(UInt32.self, at: 1040) & Self.objPhysical != 0
                try walk(root: fext, physical: physical, omap: omap) { key, val in
                    guard key.count >= 16, val.count >= 16 else { return }
                    let len = val.leInteger(UInt64.self, at: 0) & 0x00FF_FFFF_FFFF_FFFF
                    extents[key.leInteger(UInt64.self, at: 0), default: []].append(
                        .init(logical: key.leInteger(UInt64.self, at: 8), length: len,
                              physical: val.leInteger(UInt64.self, at: 8) * bs))
                }
            }
        }

        // Build the tree from directory records, starting at the root directory (id 2).
        let device = src
        let allExtents = extents
        let makeStream: @Sendable (UInt64, UInt64) -> any ByteSource = { id, size in
            ExtentSource(base: device, extents: allExtents[id] ?? [], size: size)
        }
        func xattrData(_ ref: XattrRef) throws -> Data {
            if let e = ref.embedded { return e }
            return try makeStream(ref.streamID, ref.streamSize).readExactly(at: 0, count: Int(ref.streamSize))
        }

        var seen: Set<UInt64> = [2]
        var queue: [(id: UInt64, node: ArchiveNode)] = [(2, node)]
        while let (dirID, dirNode) = queue.popLast() {
            for rec in drecs[dirID] ?? [] {
                let ino = inodes[rec.id] ?? Inode()
                let type = ino.mode != 0 ? ino.mode & 0o170000 : UInt16(rec.dtype) << 12
                let kind: ArchiveNode.Kind
                switch type {
                case 0o040000: kind = .directory
                case 0o100000: kind = .file
                case 0o120000: kind = .symlink
                default: kind = .other
                }
                let child = ArchiveNode(name: rec.name, kind: kind)
                child.parent = dirNode
                if ino.mode != 0 { child.mode = UInt32(ino.mode) }
                if ino.mtime != 0 { child.mtime = Date(timeIntervalSince1970: TimeInterval(ino.mtime) / 1e9) }
                let attrs = xattrs[rec.id] ?? [:]
                switch kind {
                case .directory:
                    if seen.insert(rec.id).inserted { queue.append((rec.id, child)) }
                case .symlink:
                    if let ref = attrs["com.apple.fs.symlink"], let d = try? xattrData(ref) {
                        child.linkTarget = String(decoding: d.prefix { $0 != 0 }, as: UTF8.self)
                    }
                case .file, .other:
                    let privateID = ino.privateID != 0 ? ino.privateID : rec.id
                    if ino.bsdFlags & 0x20 != 0, let ref = attrs[Decmpfs.xattrName],
                       let hdrData = try? xattrData(ref), let h = Decmpfs.parseHeader(hdrData) {
                        // Transparently compressed file (UF_COMPRESSED).
                        child.size = h.uncompressedSize
                        child.info.append(("Compression", "decmpfs \(Decmpfs.typeName(h.type))"))
                        let rsrc = attrs[Decmpfs.resourceForkName]
                        child.dataProvider = {
                            try Decmpfs.source(header: h, resourceFork: rsrc.map { r in { r.embedded.map(DataSource.init) ?? makeStream(r.streamID, r.streamSize) } })
                        }
                    } else {
                        child.size = ino.size
                        let size = ino.size
                        child.dataProvider = { makeStream(privateID, size) }
                    }
                    // Decided by name only: sniffing every file of a system volume would be slow.
                    if kind == .file { child.isArchive = ArchiveFormat.nameHint(rec.name) }
                }
                dirNode.children.append(child)
            }
        }
        node.sortRecursively()
        progress(1)
        return node
    }

    /// Finds the data stream size in an inode's extended fields.
    private static func dstreamSize(xfields v: Data, at base: Int) -> UInt64? {
        guard v.count >= base + 4 else { return nil }
        let n = Int(v.leInteger(UInt16.self, at: base))
        var data = base + 4 + n * 4
        for i in 0..<n {
            let h = base + 4 + i * 4
            guard h + 4 <= v.count else { return nil }
            let type = v[v.startIndex + h]
            let size = Int(v.leInteger(UInt16.self, at: h + 2))
            if type == 8, data + 8 <= v.count { return v.leInteger(UInt64.self, at: data) } // INO_EXT_TYPE_DSTREAM
            data += (size + 7) & ~7
        }
        return nil
    }

    private func roleName(_ r: UInt16) -> String? {
        switch r {
        case 0: return nil
        case 1: return "System"
        case 2: return "User"
        case 4: return "Recovery"
        case 8: return "VM"
        case 16: return "Preboot"
        case 32: return "Installer"
        case 64: return "Data"
        case 128: return "Baseband"
        case 192: return "Update"
        case 256: return "xART"
        case 320: return "Hardware"
        case 384: return "Backup"
        case 576: return "Enterprise"
        case 704: return "Prelogin"
        default: return "\(r)"
        }
    }
}
