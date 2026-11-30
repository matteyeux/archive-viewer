import Foundation
import Compression

/// ZIP / ZIP64 reader (.zip, .ipsw, .ipa, .jar…). Reads the central directory,
/// supports stored and deflated entries; others are listed but not readable.
nonisolated enum ZipParser {
    struct Entry: Sendable {
        let method: UInt16
        let flags: UInt16
        let compressedSize: UInt64
        let uncompressedSize: UInt64
        let localHeaderOffset: UInt64   // already adjusted by `bias`
    }

    private static let sigLocal: UInt32 = 0x0403_4B50
    private static let sigCentral: UInt32 = 0x0201_4B50
    private static let sigEnd: UInt32 = 0x0605_4B50
    private static let sigEnd64: UInt32 = 0x0606_4B50
    private static let sigLocator64: UInt32 = 0x0706_4B50

    static func parse(_ src: any ByteSource, progress: (Double) -> Void) throws -> [ArchiveNode] {
        // 1. Locate the end-of-central-directory record (EOCD), scanning backwards over a possible comment.
        let tailLen = Int(min(src.size, 22 + 0xFFFF + 20))
        let tailStart = src.size - UInt64(tailLen)
        let tail = [UInt8](try src.readExactly(at: tailStart, count: tailLen))
        var eocd = tail.count - 22
        while eocd >= 0 && !(tail[eocd] == 0x50 && tail[eocd + 1] == 0x4B && tail[eocd + 2] == 5 && tail[eocd + 3] == 6) {
            eocd -= 1
        }
        guard eocd >= 0 else { throw ArchiveError.badFormat("ZIP end of central directory not found") }
        let e = Data(tail[eocd..<tail.count])
        let eocdPos = tailStart + UInt64(eocd)
        var count = UInt64(e.leInteger(UInt16.self, at: 10))
        var cdSize = UInt64(e.leInteger(UInt32.self, at: 12))
        var cdOffset = UInt64(e.leInteger(UInt32.self, at: 16))
        var cdEnd = eocdPos

        // 2. ZIP64: the locator sits just before the EOCD and points at the ZIP64 EOCD record.
        if eocd >= 20 {
            let loc = Data(tail[(eocd - 20)..<eocd])
            if loc.leInteger(UInt32.self, at: 0) == sigLocator64 {
                var rec = loc.leInteger(UInt64.self, at: 8)
                var z = try src.read(at: rec, count: 56)
                if z.count < 56 || z.leInteger(UInt32.self, at: 0) != sigEnd64, eocdPos >= 76 {
                    rec = eocdPos - 20 - 56 // data was prepended; try the expected position
                    z = try src.read(at: rec, count: 56)
                }
                if z.count == 56, z.leInteger(UInt32.self, at: 0) == sigEnd64 {
                    count = z.leInteger(UInt64.self, at: 32)
                    cdSize = z.leInteger(UInt64.self, at: 40)
                    cdOffset = z.leInteger(UInt64.self, at: 48)
                    cdEnd = rec
                }
            }
        }

        // 3. Tolerate data prepended to the archive (self-extractors etc.): compute a bias.
        guard cdEnd >= cdSize else { throw ArchiveError.badFormat("ZIP central directory size is invalid") }
        let actualCD = cdEnd - cdSize
        let bias = Int64(bitPattern: actualCD &- cdOffset)
        guard cdSize < 1 << 30 else { throw ArchiveError.badFormat("ZIP central directory is too large") }
        let cd = try src.readExactly(at: actualCD, count: Int(cdSize))

        // 4. Walk the central directory.
        let builder = TreeBuilder()
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .current
        var p = 0
        var lastPct = -1
        var index: UInt64 = 0
        while index < count {
            guard p + 46 <= cd.count, cd.leInteger(UInt32.self, at: p) == sigCentral else {
                throw ArchiveError.badFormat("corrupt ZIP central directory (entry \(index))")
            }
            let madeBy = cd.leInteger(UInt16.self, at: p + 4)
            let flags = cd.leInteger(UInt16.self, at: p + 8)
            let method = cd.leInteger(UInt16.self, at: p + 10)
            let dosTime = cd.leInteger(UInt16.self, at: p + 12)
            let dosDate = cd.leInteger(UInt16.self, at: p + 14)
            var compSize = UInt64(cd.leInteger(UInt32.self, at: p + 20))
            var uncompSize = UInt64(cd.leInteger(UInt32.self, at: p + 24))
            let nameLen = Int(cd.leInteger(UInt16.self, at: p + 28))
            let extraLen = Int(cd.leInteger(UInt16.self, at: p + 30))
            let commentLen = Int(cd.leInteger(UInt16.self, at: p + 32))
            let externalAttrs = cd.leInteger(UInt32.self, at: p + 38)
            var localOffset = UInt64(cd.leInteger(UInt32.self, at: p + 42))
            guard p + 46 + nameLen + extraLen + commentLen <= cd.count else {
                throw ArchiveError.truncated("ZIP central directory")
            }
            let name = String(decoding: cd[(p + 46)..<(p + 46 + nameLen)], as: UTF8.self)

            // ZIP64 extended information extra field (id 0x0001).
            var q = p + 46 + nameLen
            let extraEnd = q + extraLen
            while q + 4 <= extraEnd {
                let id = cd.leInteger(UInt16.self, at: q)
                let len = Int(cd.leInteger(UInt16.self, at: q + 2))
                if id == 0x0001 {
                    var r = q + 4
                    let end = min(extraEnd, r + len)
                    if uncompSize == 0xFFFF_FFFF, r + 8 <= end { uncompSize = cd.leInteger(UInt64.self, at: r); r += 8 }
                    if compSize == 0xFFFF_FFFF, r + 8 <= end { compSize = cd.leInteger(UInt64.self, at: r); r += 8 }
                    if localOffset == 0xFFFF_FFFF, r + 8 <= end { localOffset = cd.leInteger(UInt64.self, at: r); r += 8 }
                }
                q += 4 + len
            }
            p = extraEnd + commentLen
            index += 1

            // Kind and permissions (Unix hosts store st_mode in the high 16 bits).
            let unixMode: UInt32? = (madeBy >> 8) == 3 ? externalAttrs >> 16 : nil
            var kind: ArchiveNode.Kind = name.hasSuffix("/") ? .directory : .file
            if let m = unixMode, m != 0 {
                switch m & 0o170000 {
                case 0o040000: kind = .directory
                case 0o120000: kind = .symlink
                default: break
                }
            }
            let node = ArchiveNode(name: name, kind: kind)
            if let m = unixMode, m != 0 { node.mode = m }
            node.mtime = dosDateTime(date: dosDate, time: dosTime, calendar: calendar)

            if kind != .directory {
                let entry = Entry(method: method, flags: flags, compressedSize: compSize, uncompressedSize: uncompSize,
                                  localHeaderOffset: UInt64(Int64(bitPattern: localOffset) &+ bias))
                node.size = uncompSize
                node.dataProvider = { try dataSource(src, entry) }
                node.info.append(("Compression", describe(entry)))
                if kind == .symlink {
                    if let d = try? dataSource(src, entry).read(at: 0, count: 4096) {
                        node.linkTarget = String(decoding: d, as: UTF8.self)
                    }
                } else if uncompSize >= 4 {
                    node.isArchive = ((try? sniff(src, entry))?.isBrowsable ?? false) || ArchiveFormat.nameHint(name)
                }
            }
            builder.add(path: name, node: node)

            let pct = Int(Double(index) / Double(max(count, 1)) * 100)
            if pct != lastPct { lastPct = pct; progress(Double(pct) / 100) }
        }
        return builder.finish()
    }

    /// Offset of an entry's data, read from its local header.
    private static func dataStart(_ src: any ByteSource, _ e: Entry) throws -> UInt64 {
        let h = try src.readExactly(at: e.localHeaderOffset, count: 30)
        guard h.leInteger(UInt32.self, at: 0) == sigLocal else {
            throw ArchiveError.badFormat("ZIP local header not found at offset \(e.localHeaderOffset)")
        }
        let nameLen = UInt64(h.leInteger(UInt16.self, at: 26))
        let extraLen = UInt64(h.leInteger(UInt16.self, at: 28))
        return e.localHeaderOffset + 30 + nameLen + extraLen
    }

    static func dataSource(_ src: any ByteSource, _ e: Entry) throws -> any ByteSource {
        if e.flags & 1 != 0 { throw ArchiveError.unsupported("this ZIP entry is encrypted") }
        let slice = SliceSource(base: src, start: try dataStart(src, e), size: e.compressedSize)
        switch e.method {
        case 0:
            return slice
        case 8:
            return try LazyDecodeSource(base: slice, algorithm: COMPRESSION_ZLIB, expectedSize: e.uncompressedSize)
        default:
            throw ArchiveError.unsupported("ZIP compression method \(methodName(e.method))")
        }
    }

    /// Looks at the first decoded bytes of an entry without decoding all of it.
    private static func sniff(_ src: any ByteSource, _ e: Entry) throws -> ArchiveFormat {
        guard e.flags & 1 == 0 else { return .unknown }
        let start = try dataStart(src, e)
        switch e.method {
        case 0:
            return ArchiveFormat.sniff(try src.read(at: start, count: Int(min(e.uncompressedSize, UInt64(ArchiveFormat.sniffLength)))))
        case 8:
            let input = try src.read(at: start, count: Int(min(e.compressedSize, 64 << 10)))
            guard !input.isEmpty else { return .unknown }
            var out = [UInt8](repeating: 0, count: ArchiveFormat.sniffLength)
            let n = input.withUnsafeBytes { inp in
                compression_decode_buffer(&out, out.count, inp.bindMemory(to: UInt8.self).baseAddress!, input.count,
                                          nil, COMPRESSION_ZLIB)
            }
            return n >= 4 ? ArchiveFormat.sniff(Data(out.prefix(n))) : .unknown
        default:
            return .unknown
        }
    }

    private static func describe(_ e: Entry) -> String {
        var s = methodName(e.method)
        if e.method != 0, e.uncompressedSize > 0 {
            let ratio = Double(e.compressedSize) / Double(e.uncompressedSize) * 100
            s += String(format: " (%.0f%% of original)", ratio)
        }
        if e.flags & 1 != 0 { s += ", encrypted" }
        return s
    }

    private static func methodName(_ m: UInt16) -> String {
        switch m {
        case 0: return "Stored"
        case 8: return "Deflate"
        case 9: return "Deflate64"
        case 12: return "bzip2"
        case 14: return "LZMA"
        case 93: return "Zstandard"
        case 95: return "XZ"
        default: return "method \(m)"
        }
    }

    private static func dosDateTime(date: UInt16, time: UInt16, calendar: Calendar) -> Date? {
        guard date != 0 else { return nil }
        var c = DateComponents()
        c.year = Int(date >> 9) + 1980
        c.month = Int((date >> 5) & 0xF)
        c.day = Int(date & 0x1F)
        c.hour = Int(time >> 11)
        c.minute = Int((time >> 5) & 0x3F)
        c.second = Int(time & 0x1F) * 2
        return calendar.date(from: c)
    }
}
