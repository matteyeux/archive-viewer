import Foundation

/// Reader for raw (uncompressed) Apple Archive streams ("AA01" / legacy "YAA1").
/// Each entry is a header of typed fields followed by its blobs (DAT, XAT, ACL…),
/// so entry data can be addressed directly for random access.
nonisolated enum AppleArchiveParser {
    static func parse(_ src: any ByteSource, progress: (Double) -> Void) throws -> [ArchiveNode] {
        let builder = TreeBuilder()
        var lastPct = -1
        try parseEntries(src, base: 0, total: src.size, into: builder, progress: progress, lastPct: &lastPct)
        return builder.finish()
    }

    /// Parses one AA stream. Segmented archives (OTA / rootfs) wrap their real content in
    /// metadata entries whose data is itself an AA stream; those are parsed recursively.
    private static func parseEntries(_ src: any ByteSource, base: UInt64, total: UInt64, into builder: TreeBuilder,
                                     progress: (Double) -> Void, lastPct: inout Int) throws {
        let reader = WindowReader(src)
        var pos: UInt64 = 0
        while pos + 6 <= src.size {
            let pre = try reader.bytes(at: pos, count: 6)
            let magic = String(decoding: pre.prefix(4), as: UTF8.self)
            guard magic == "AA01" || magic == "YAA1" else {
                throw ArchiveError.badFormat("unexpected Apple Archive header at offset \(pos)")
            }
            let headerSize = Int(pre.leInteger(UInt16.self, at: 4))
            guard headerSize >= 6 else { throw ArchiveError.badFormat("bad Apple Archive header size") }
            let h = try reader.bytes(at: pos, count: headerSize)

            var type: UInt8 = 0
            var path = ""
            var link: String?
            var mode: UInt32?
            var mtime: Date?
            var op: UInt8?
            var dataSize: UInt64?
            var dataOffsetInBlobs: UInt64 = 0
            var blobTotal: UInt64 = 0

            var o = 6
            while o + 4 <= headerSize {
                let key = String(decoding: h[(h.startIndex + o)..<(h.startIndex + o + 3)], as: UTF8.self)
                let sub = h[h.startIndex + o + 3]
                o += 4
                func uint(_ n: Int) throws -> UInt64 {
                    guard o + n <= headerSize else { throw ArchiveError.truncated("Apple Archive header") }
                    var v: UInt64 = 0
                    for i in (0..<n).reversed() { v = (v << 8) | UInt64(h[h.startIndex + o + i]) }
                    o += n
                    return v
                }
                switch sub {
                case UInt8(ascii: "*"):
                    break
                case UInt8(ascii: "1"), UInt8(ascii: "2"), UInt8(ascii: "4"), UInt8(ascii: "8"):
                    let v = try uint(Int(sub - UInt8(ascii: "0")))
                    switch key {
                    case "TYP": type = UInt8(truncatingIfNeeded: v)
                    case "MOD": mode = UInt32(truncatingIfNeeded: v)
                    case "YOP": op = UInt8(truncatingIfNeeded: v)
                    default: break
                    }
                case UInt8(ascii: "A"), UInt8(ascii: "B"), UInt8(ascii: "C"):
                    let size = try uint(sub == UInt8(ascii: "A") ? 2 : sub == UInt8(ascii: "B") ? 4 : 8)
                    if key == "DAT" { dataSize = size; dataOffsetInBlobs = blobTotal }
                    blobTotal += size
                case UInt8(ascii: "P"):
                    let len = Int(try uint(2))
                    guard o + len <= headerSize else { throw ArchiveError.truncated("Apple Archive header") }
                    let s = String(decoding: h[(h.startIndex + o)..<(h.startIndex + o + len)], as: UTF8.self)
                    o += len
                    if key == "PAT" { path = s } else if key == "LNK" { link = s }
                case UInt8(ascii: "F"): o += 4    // CRC32
                case UInt8(ascii: "G"): o += 20   // SHA1
                case UInt8(ascii: "H"): o += 32   // SHA256
                case UInt8(ascii: "I"): o += 48   // SHA384
                case UInt8(ascii: "J"): o += 64   // SHA512
                case UInt8(ascii: "S"), UInt8(ascii: "T"):
                    let secs = try uint(8)
                    if sub == UInt8(ascii: "T") { o += 4 } // nanoseconds
                    if key == "MTM" { mtime = Date(timeIntervalSince1970: TimeInterval(Int64(bitPattern: secs))) }
                default:
                    throw ArchiveError.badFormat("unknown Apple Archive field \(key)\(Character(UnicodeScalar(sub)))")
                }
            }

            let dataStart = pos + UInt64(headerSize) + dataOffsetInBlobs
            let next = pos + UInt64(headerSize) + blobTotal
            guard next <= src.size else { throw ArchiveError.truncated("Apple Archive entry \(path)") }

            if type == UInt8(ascii: "M") {
                if let size = dataSize, size >= 6,
                   ["AA01", "YAA1"].contains(String(decoding: try reader.bytes(at: dataStart, count: 4), as: UTF8.self)) {
                    let segment = SliceSource(base: src, start: dataStart, size: size)
                    try parseEntries(segment, base: base + dataStart, total: total, into: builder,
                                     progress: progress, lastPct: &lastPct)
                }
            } else {
                let kind: ArchiveNode.Kind
                switch type {
                case UInt8(ascii: "D"): kind = .directory
                case UInt8(ascii: "L"): kind = .symlink
                case UInt8(ascii: "F"): kind = .file
                default: kind = .other
                }
                let node = ArchiveNode(name: path, kind: kind)
                node.mode = mode
                node.mtime = mtime
                node.linkTarget = link
                if let op, op != UInt8(ascii: "E") {
                    node.info.append(("Operation", opName(op)))
                }
                if kind != .directory, let size = dataSize {
                    node.size = size
                    let start = dataStart
                    node.dataProvider = { SliceSource(base: src, start: start, size: size) }
                    if size >= 4, kind == .file {
                        node.isArchive = ArchiveFormat.sniff(try reader.bytes(at: start, count: Int(min(size, UInt64(ArchiveFormat.sniffLength))))).isBrowsable
                            || ArchiveFormat.nameHint(path)
                    }
                }
                if kind == .other { node.info.append(("Entry type", String(Character(UnicodeScalar(type))))) }
                builder.add(path: path, node: node)
            }

            pos = next
            let pct = Int(Double(base + pos) / Double(max(total, 1)) * 100)
            if pct != lastPct { lastPct = pct; progress(Double(pct) / 100) }
        }
    }

    private static func opName(_ op: UInt8) -> String {
        switch op {
        case UInt8(ascii: "E"): return "extract"
        case UInt8(ascii: "C"): return "copy"
        case UInt8(ascii: "M"): return "manifest"
        case UInt8(ascii: "P"): return "patch"
        case UInt8(ascii: "R"): return "remove"
        case UInt8(ascii: "O"): return "src check"
        default: return String(Character(UnicodeScalar(op)))
        }
    }
}

/// Serves small reads from a 1 MB window, so sequential header parsing does
/// not hit the (possibly expensive) underlying source for every field.
nonisolated final class WindowReader {
    private let src: any ByteSource
    private var windowStart: UInt64 = 0
    private var window = Data()
    private let windowSize = 1 << 20

    init(_ src: any ByteSource) { self.src = src }

    func bytes(at offset: UInt64, count: Int) throws -> Data {
        let end = offset + UInt64(count)
        if offset < windowStart || end > windowStart + UInt64(window.count) {
            if count > windowSize { return try src.readExactly(at: offset, count: count) }
            windowStart = offset
            window = try src.read(at: offset, count: windowSize)
            guard window.count >= count else { throw ArchiveError.truncated("at offset \(offset)") }
        }
        let s = window.startIndex + Int(offset - windowStart)
        return Data(window[s..<(s + count)])
    }
}
