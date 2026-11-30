import Foundation
import Compression

// MARK: - UDIF (.dmg)

/// Random-access view of the disk inside a UDIF disk image (.dmg).
nonisolated final class UDIFSource: ByteSource, @unchecked Sendable {
    private struct Chunk {
        let type: UInt32
        let start: UInt64       // bytes, in the disk
        let length: UInt64      // bytes, in the disk
        let cOffset: UInt64     // bytes, in the .dmg
        let cLength: UInt64
    }

    let size: UInt64
    private(set) var partitions: [(name: String, start: UInt64, length: UInt64)] = []
    private(set) var compressions: Set<String> = []
    private let base: any ByteSource
    private let chunks: [Chunk]
    private let lock = NSLock()
    private var cache: [Int: Data] = [:]
    private var cacheOrder: [Int] = []

    static func isUDIF(_ src: any ByteSource) -> Bool {
        guard src.size >= 512, let t = try? src.read(at: src.size - 512, count: 4) else { return false }
        return t.elementsEqual("koly".utf8)
    }

    init(base: any ByteSource) throws {
        self.base = base
        let koly = try base.readExactly(at: base.size - 512, count: 512)
        guard koly.prefix(4).elementsEqual("koly".utf8) else { throw ArchiveError.badFormat("missing DMG trailer") }
        let dataForkOffset = koly.beInteger(UInt64.self, at: 24)
        let xmlOffset = koly.beInteger(UInt64.self, at: 216)
        let xmlLength = koly.beInteger(UInt64.self, at: 224)
        let sectorCount = koly.beInteger(UInt64.self, at: 492)
        guard xmlLength > 0, xmlLength < 256 << 20 else {
            throw ArchiveError.unsupported("DMG without an XML resource map (very old format)")
        }
        let xml = try base.readExactly(at: xmlOffset, count: Int(xmlLength))
        guard let plist = try PropertyListSerialization.propertyList(from: xml, format: nil) as? [String: Any],
              let rf = plist["resource-fork"] as? [String: Any],
              let blkx = rf["blkx"] as? [[String: Any]] else {
            throw ArchiveError.badFormat("DMG resource map has no blkx entries")
        }
        var chunks: [Chunk] = []
        var parts: [(String, UInt64, UInt64)] = []
        var comps: Set<String> = []
        for entry in blkx {
            guard let d = entry["Data"] as? Data, d.count >= 204, d.prefix(4).elementsEqual("mish".utf8) else { continue }
            let firstSector = d.beInteger(UInt64.self, at: 8)
            let sectors = d.beInteger(UInt64.self, at: 16)
            let dataOffset = d.beInteger(UInt64.self, at: 24)
            let n = Int(d.beInteger(UInt32.self, at: 200))
            for i in 0..<n {
                let o = 204 + i * 40
                guard o + 40 <= d.count else { break }
                let type = d.beInteger(UInt32.self, at: o)
                if type == 0xFFFF_FFFF || type == 0x7FFF_FFFE { continue } // terminator / comment
                comps.insert(Self.chunkTypeName(type))
                chunks.append(Chunk(type: type,
                                    start: (firstSector + d.beInteger(UInt64.self, at: o + 8)) * 512,
                                    length: d.beInteger(UInt64.self, at: o + 16) * 512,
                                    cOffset: dataForkOffset + dataOffset + d.beInteger(UInt64.self, at: o + 24),
                                    cLength: d.beInteger(UInt64.self, at: o + 32)))
            }
            let name = (entry["Name"] as? String) ?? (entry["CFName"] as? String) ?? "partition \(parts.count)"
            parts.append((name, firstSector * 512, sectors * 512))
        }
        self.chunks = chunks.sorted { $0.start < $1.start }
        self.partitions = parts
        self.compressions = comps.subtracting(["zero", "raw"])
        self.size = max(sectorCount * 512, self.chunks.last.map { $0.start + $0.length } ?? 0)
    }

    static func chunkTypeName(_ t: UInt32) -> String {
        switch t {
        case 0x0000_0000, 0x0000_0002: return "zero"
        case 0x0000_0001: return "raw"
        case 0x8000_0004: return "ADC"
        case 0x8000_0005: return "zlib"
        case 0x8000_0006: return "bzip2"
        case 0x8000_0007: return "LZFSE"
        case 0x8000_0008: return "LZMA"
        default: return String(format: "0x%08x", t)
        }
    }

    func read(at offset: UInt64, count: Int) throws -> Data {
        guard offset < size, count > 0 else { return Data() }
        let end = min(size, offset + UInt64(count))
        var out = Data(capacity: Int(end - offset))
        var pos = offset
        lock.lock()
        defer { lock.unlock() }
        while pos < end {
            var lo = 0, hi = chunks.count - 1, idx = -1
            while lo <= hi {
                let mid = (lo + hi) / 2
                if chunks[mid].start <= pos { idx = mid; lo = mid + 1 } else { hi = mid - 1 }
            }
            guard idx >= 0, pos < chunks[idx].start + chunks[idx].length else {
                let next = idx + 1 < chunks.count ? chunks[idx + 1].start : end
                let n = Int(min(end, max(next, pos + 1)) - pos)
                out.append(Data(count: n))
                pos += UInt64(n)
                continue
            }
            let c = chunks[idx]
            let inChunk = pos - c.start
            let n = Int(min(end, c.start + c.length) - pos)
            switch c.type {
            case 0x0000_0000, 0x0000_0002:
                out.append(Data(count: n))
            case 0x0000_0001:
                out.append(try base.readExactly(at: c.cOffset + inChunk, count: n))
            default:
                let d = try decoded(idx)
                guard Int(inChunk) + n <= d.count else { throw ArchiveError.truncated("DMG chunk") }
                out.append(d[(d.startIndex + Int(inChunk))..<(d.startIndex + Int(inChunk) + n)])
            }
            pos += UInt64(n)
        }
        return out
    }

    private func decoded(_ i: Int) throws -> Data {
        if let d = cache[i] { return d }
        let c = chunks[i]
        guard c.cLength < 512 << 20, c.length < 512 << 20 else { throw ArchiveError.badFormat("DMG chunk too large") }
        let input = try base.readExactly(at: c.cOffset, count: Int(c.cLength))
        let outSize = Int(c.length)
        let d: Data
        switch c.type {
        case 0x8000_0004: d = try ADC.decode(input, outputSize: outSize)
        case 0x8000_0005:
            let skip = try Decompress.deflateStart([UInt8](input.prefix(16)))
            d = try Decompress.buffer(input.dropFirst(skip), algorithm: COMPRESSION_ZLIB, outputSize: outSize)
        case 0x8000_0006: d = try BZip2.decode(input, outputSize: outSize)
        case 0x8000_0007: d = try Decompress.buffer(input, algorithm: COMPRESSION_LZFSE, outputSize: outSize)
        case 0x8000_0008: d = try Decompress.buffer(input, algorithm: COMPRESSION_LZMA, outputSize: outSize)
        default: throw ArchiveError.unsupported("DMG chunk type \(Self.chunkTypeName(c.type))")
        }
        cache[i] = d
        cacheOrder.append(i)
        if cacheOrder.count > 16 { cache[cacheOrder.removeFirst()] = nil }
        return d
    }
}

// MARK: - ADC (Apple Data Compression, old DMGs)

nonisolated enum ADC {
    static func decode(_ input: Data, outputSize: Int) throws -> Data {
        let src = [UInt8](input)
        var out = [UInt8]()
        out.reserveCapacity(outputSize)
        var i = 0
        while i < src.count && out.count < outputSize {
            let b = src[i]
            if b & 0x80 != 0 {
                let len = Int(b & 0x7F) + 1
                guard i + 1 + len <= src.count else { throw ArchiveError.truncated("ADC literal") }
                out.append(contentsOf: src[(i + 1)..<(i + 1 + len)])
                i += 1 + len
            } else {
                let len: Int, dist: Int
                if b & 0x40 != 0 {
                    guard i + 2 < src.count else { throw ArchiveError.truncated("ADC") }
                    len = Int(b & 0x3F) + 4
                    dist = (Int(src[i + 1]) << 8) | Int(src[i + 2])
                    i += 3
                } else {
                    guard i + 1 < src.count else { throw ArchiveError.truncated("ADC") }
                    len = Int((b & 0x3C) >> 2) + 3
                    dist = (Int(b & 0x03) << 8) | Int(src[i + 1])
                    i += 2
                }
                let from = out.count - dist - 1
                guard from >= 0 else { throw ArchiveError.badFormat("ADC back-reference") }
                for k in 0..<len { out.append(out[from + k]) }
            }
        }
        return Data(out.prefix(outputSize))
    }
}

// MARK: - bzip2 (system libbz2, loaded dynamically)

nonisolated enum BZip2 {
    private typealias DecompressFn = @convention(c) (UnsafeMutablePointer<CChar>?, UnsafeMutablePointer<UInt32>?,
                                                     UnsafeMutablePointer<CChar>?, UInt32, Int32, Int32) -> Int32
    private static let fn: DecompressFn? = {
        guard let h = dlopen("/usr/lib/libbz2.1.0.dylib", RTLD_LAZY) ?? dlopen("libbz2.dylib", RTLD_LAZY),
              let s = dlsym(h, "BZ2_bzBuffToBuffDecompress") else { return nil }
        return unsafeBitCast(s, to: DecompressFn.self)
    }()

    static func decode(_ input: Data, outputSize: Int) throws -> Data {
        guard let fn else { throw ArchiveError.unsupported("bzip2 (libbz2 not available)") }
        var out = Data(count: outputSize)
        var outLen = UInt32(outputSize)
        var inCopy = input
        let rc = out.withUnsafeMutableBytes { o in
            inCopy.withUnsafeMutableBytes { i in
                fn(o.bindMemory(to: CChar.self).baseAddress, &outLen,
                   i.bindMemory(to: CChar.self).baseAddress, UInt32(input.count), 0, 0)
            }
        }
        guard rc == 0 else { throw ArchiveError.decompressionFailed("bzip2 error \(rc)") }
        out.count = Int(outLen)
        return out
    }

    /// Decodes a whole .bz2 stream whose decompressed size is unknown, growing the buffer as needed.
    static func decode(_ input: Data) throws -> Data {
        var capacity = max(1 << 20, input.count * 6)
        while true {
            do {
                return try decode(input, outputSize: capacity)
            } catch ArchiveError.decompressionFailed(let msg) where msg == "bzip2 error -8" { // BZ_OUTBUFF_FULL
                guard capacity < 1 << 32 else { throw ArchiveError.unsupported("bzip2 data larger than 4 GB") }
                capacity *= 4
            }
        }
    }
}

// MARK: - IMG4 payload (IM4P)

nonisolated enum IM4P {
    static func isIM4P(_ head: Data) -> Bool {
        guard head.first == 0x30 else { return false }
        return head.prefix(16).range(of: Data("IM4P".utf8)) != nil
    }

    /// DER element header: (tag, content offset, content length).
    private static func element(_ d: Data, _ o: Int) throws -> (tag: UInt8, start: Int, length: Int) {
        guard o + 2 <= d.count else { throw ArchiveError.truncated("IM4P") }
        let tag = d[d.startIndex + o]
        let l0 = d[d.startIndex + o + 1]
        if l0 & 0x80 == 0 { return (tag, o + 2, Int(l0)) }
        let n = Int(l0 & 0x7F)
        guard n >= 1, n <= 8, o + 2 + n <= d.count else { throw ArchiveError.badFormat("IM4P length") }
        var len = 0
        for k in 0..<n { len = (len << 8) | Int(d[d.startIndex + o + 2 + k]) }
        return (tag, o + 2 + n, len)
    }

    struct Info { let type: String; let description: String; let compression: String? }

    /// Returns the (decompressed) payload of an IM4P container.
    static func payload(_ src: any ByteSource) throws -> (any ByteSource, Info) {
        let head = try src.read(at: 0, count: 4096)
        let outer = try element(head, 0)
        guard outer.tag == 0x30 else { throw ArchiveError.badFormat("IM4P is not a DER sequence") }
        var o = outer.start
        var strings: [String] = []
        var payloadStart = 0, payloadLength = 0
        while strings.count < 3 {
            let e = try element(head, o)
            guard e.tag == 0x16, e.start + e.length <= head.count else { throw ArchiveError.badFormat("IM4P header") }
            strings.append(String(decoding: head[(head.startIndex + e.start)..<(head.startIndex + e.start + e.length)], as: UTF8.self))
            o = e.start + e.length
        }
        guard strings[0] == "IM4P" else { throw ArchiveError.badFormat("not an IM4P") }
        let p = try element(head, o)
        guard p.tag == 0x04 else { throw ArchiveError.badFormat("IM4P payload") }
        payloadStart = p.start; payloadLength = p.length
        guard UInt64(payloadStart + payloadLength) <= src.size else { throw ArchiveError.truncated("IM4P payload") }

        // Optional compression info after the payload: SEQUENCE { INTEGER algorithm, INTEGER size }.
        var declaredSize: UInt64?
        let after = UInt64(payloadStart + payloadLength)
        if after + 2 < src.size, let tail = try? src.read(at: after, count: 64), tail.first == 0x30,
           let seq = try? element(tail, 0), let a = try? element(tail, seq.start), a.tag == 0x02,
           let s = try? element(tail, a.start + a.length), s.tag == 0x02, s.length <= 8 {
            var v: UInt64 = 0
            for k in 0..<s.length { v = (v << 8) | UInt64(tail[tail.startIndex + s.start + k]) }
            declaredSize = v
        }

        let slice = SliceSource(base: src, start: UInt64(payloadStart), size: UInt64(payloadLength))
        let magic = try slice.read(at: 0, count: 8)
        if magic.starts(with: Array("bvx".utf8)) {
            let out = try Decompress.decodeToSource(slice, offset: 0, algorithm: COMPRESSION_LZFSE, expectedSize: declaredSize)
            return (out, Info(type: strings[1], description: strings[2], compression: "LZFSE"))
        }
        if magic.elementsEqual("complzss".utf8) {
            let hdr = try slice.readExactly(at: 0, count: 0x180)
            let usize = Int(hdr.beInteger(UInt32.self, at: 12))
            let csize = Int(hdr.beInteger(UInt32.self, at: 16))
            let input = try slice.readExactly(at: 0x180, count: min(csize, Int(slice.size) - 0x180))
            return (DataSource(LZSS.decode(input, outputSize: usize)), Info(type: strings[1], description: strings[2], compression: "LZSS"))
        }
        return (slice, Info(type: strings[1], description: strings[2], compression: nil))
    }
}

nonisolated enum LZSS {
    static func decode(_ input: Data, outputSize: Int) -> Data {
        let src = [UInt8](input)
        let n = 4096, f = 18, threshold = 2
        var text = [UInt8](repeating: 0x20, count: n + f - 1)
        var r = n - f
        var flags: UInt32 = 0
        var out = [UInt8]()
        out.reserveCapacity(outputSize)
        var i = 0
        while out.count < outputSize {
            flags >>= 1
            if flags & 0x100 == 0 {
                guard i < src.count else { break }
                flags = UInt32(src[i]) | 0xFF00; i += 1
            }
            if flags & 1 != 0 {
                guard i < src.count else { break }
                let c = src[i]; i += 1
                out.append(c); text[r] = c; r = (r + 1) & (n - 1)
            } else {
                guard i + 1 < src.count else { break }
                let a = Int(src[i]), b = Int(src[i + 1]); i += 2
                let pos = a | ((b & 0xF0) << 4)
                let len = (b & 0x0F) + threshold
                for k in 0...len {
                    let c = text[(pos + k) & (n - 1)]
                    out.append(c); text[r] = c; r = (r + 1) & (n - 1)
                }
            }
        }
        return Data(out.prefix(outputSize))
    }
}

// MARK: - Disks: partition maps and file systems

nonisolated enum DiskLoader {
    enum Layout { case apfs, hfs, gpt(sector: UInt64), apm, mbr, unknown }

    static func detect(_ src: any ByteSource) -> Layout {
        guard let head = try? src.read(at: 0, count: 8192) else { return .unknown }
        if APFSReader.isAPFS(head) { return .apfs }
        if HFSPlusReader.isHFS(head) { return .hfs }
        func has(_ s: String, at o: Int) -> Bool {
            head.count >= o + s.utf8.count && head[(head.startIndex + o)..<(head.startIndex + o + s.utf8.count)].elementsEqual(s.utf8)
        }
        if has("EFI PART", at: 512) { return .gpt(sector: 512) }
        if has("EFI PART", at: 4096) { return .gpt(sector: 4096) }
        if has("ER", at: 0) && has("PM", at: 512) { return .apm }
        if head.count >= 512, head[head.startIndex + 510] == 0x55, head[head.startIndex + 511] == 0xAA,
           (0..<4).contains(where: { head[head.startIndex + 446 + $0 * 16 + 4] != 0 }) { return .mbr }
        return .unknown
    }

    static func looksLikeDisk(_ head: Data) -> Bool {
        if APFSReader.isAPFS(head) || HFSPlusReader.isHFS(head) { return true }
        return head.count >= 520 && head[(head.startIndex + 512)..<(head.startIndex + 520)].elementsEqual("EFI PART".utf8)
    }

    /// Lists a disk: a bare file system, or a partition map whose partitions are listed in turn.
    static func load(_ src: any ByteSource, progress: (Double) -> Void) throws -> ArchiveListing {
        switch detect(src) {
        case .apfs:
            return ArchiveListing(format: "APFS", nodes: try APFSReader(src).load(progress: progress))
        case .hfs:
            return ArchiveListing(format: "HFS+", nodes: try HFSPlusReader(src).load(progress: progress))
        case .gpt(let sector):
            return try partitions(gpt(src, sector: sector), of: src, map: "GPT", progress: progress)
        case .apm:
            return try partitions(apm(src), of: src, map: "Apple Partition Map", progress: progress)
        case .mbr:
            return try partitions(mbr(src), of: src, map: "MBR", progress: progress)
        case .unknown:
            throw ArchiveError.unsupported("no recognised file system (APFS or HFS+) or partition map")
        }
    }

    private static func partitions(_ parts: [(name: String, start: UInt64, length: UInt64)], of src: any ByteSource,
                                   map: String, progress: (Double) -> Void) throws -> ArchiveListing {
        var nodes: [ArchiveNode] = []
        var formats: Set<String> = []
        for (i, p) in parts.enumerated() where p.length > 0 && p.start + p.length <= src.size {
            let slice = SliceSource(base: src, start: p.start, size: p.length)
            let name = p.name.isEmpty ? "Partition \(i + 1)" : p.name
            let sub: (Double) -> Void = { progress((Double(i) + $0) / Double(parts.count)) }
            switch detect(slice) {
            case .apfs, .hfs:
                do {
                    let listing = try load(slice, progress: sub)
                    formats.insert(listing.format)
                    // For APFS the children are the container's volumes.
                    let dir = ArchiveNode(name: name, kind: .directory)
                    dir.info.append(("Partition", listing.format == "APFS" ? "APFS container" : listing.format))
                    dir.children = listing.nodes
                    for n in listing.nodes { n.parent = dir }
                    nodes.append(dir)
                } catch {
                    nodes.append(rawPartition(name, slice, note: error.localizedDescription))
                }
            default:
                nodes.append(rawPartition(name, slice, note: nil))
            }
        }
        let fs = formats.sorted().joined(separator: ", ")
        return ArchiveListing(format: fs.isEmpty ? map : "\(map) → \(fs)", nodes: nodes)
    }

    private static func rawPartition(_ name: String, _ slice: any ByteSource, note: String?) -> ArchiveNode {
        let n = ArchiveNode(name: name, kind: .file)
        n.size = slice.size
        n.dataProvider = { slice }
        n.info.append(("Partition", note ?? "raw partition (file system not supported)"))
        return n
    }

    private static func gpt(_ src: any ByteSource, sector: UInt64) throws -> [(name: String, start: UInt64, length: UInt64)] {
        let h = try src.readExactly(at: sector, count: 92)
        let entriesLBA = h.leInteger(UInt64.self, at: 72)
        let count = min(Int(h.leInteger(UInt32.self, at: 80)), 512)
        let entrySize = Int(h.leInteger(UInt32.self, at: 84))
        guard entrySize >= 128, entrySize <= 4096 else { throw ArchiveError.badFormat("GPT entry size") }
        let table = try src.readExactly(at: entriesLBA * sector, count: count * entrySize)
        var parts: [(String, UInt64, UInt64)] = []
        for i in 0..<count {
            let o = i * entrySize
            guard table[(table.startIndex + o)..<(table.startIndex + o + 16)].contains(where: { $0 != 0 }) else { continue }
            let first = table.leInteger(UInt64.self, at: o + 32), last = table.leInteger(UInt64.self, at: o + 40)
            guard last >= first else { continue }
            var units: [UInt16] = []
            for k in 0..<36 {
                let u = table.leInteger(UInt16.self, at: o + 56 + k * 2)
                if u == 0 { break }
                units.append(u)
            }
            parts.append((String(decoding: units, as: UTF16.self), first * sector, (last - first + 1) * sector))
        }
        return parts
    }

    private static func apm(_ src: any ByteSource) throws -> [(name: String, start: UInt64, length: UInt64)] {
        let ddm = try src.readExactly(at: 0, count: 512)
        let blockSize = UInt64(max(512, Int(ddm.beInteger(UInt16.self, at: 2))))
        let first = try src.readExactly(at: 512, count: 512)
        let count = min(Int(first.beInteger(UInt32.self, at: 4)), 256)
        var parts: [(String, UInt64, UInt64)] = []
        for i in 1...max(1, count) {
            let e = try src.readExactly(at: UInt64(i) * 512, count: 512)
            guard e.prefix(2).elementsEqual("PM".utf8) else { continue }
            let name = String(decoding: e[(e.startIndex + 16)..<(e.startIndex + 48)].prefix { $0 != 0 }, as: UTF8.self)
            let type = String(decoding: e[(e.startIndex + 48)..<(e.startIndex + 80)].prefix { $0 != 0 }, as: UTF8.self)
            if ["Apple_partition_map", "Apple_Free", "Apple_Void"].contains(type) || type.hasPrefix("Apple_Driver") { continue }
            parts.append((name.isEmpty ? type : "\(name) (\(type))",
                          UInt64(e.beInteger(UInt32.self, at: 8)) * blockSize,
                          UInt64(e.beInteger(UInt32.self, at: 12)) * blockSize))
        }
        return parts
    }

    private static func mbr(_ src: any ByteSource) throws -> [(name: String, start: UInt64, length: UInt64)] {
        let m = try src.readExactly(at: 0, count: 512)
        var parts: [(String, UInt64, UInt64)] = []
        for i in 0..<4 {
            let o = 446 + i * 16
            let type = m[m.startIndex + o + 4]
            guard type != 0, type != 0xEE else { continue }
            parts.append((String(format: "Partition %d (type 0x%02X)", i + 1, type),
                          UInt64(m.leInteger(UInt32.self, at: o + 8)) * 512,
                          UInt64(m.leInteger(UInt32.self, at: o + 12)) * 512))
        }
        return parts
    }
}
