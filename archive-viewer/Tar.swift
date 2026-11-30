import Foundation

// MARK: - ar (.deb, .a)

/// Unix `ar` archives: the container of Debian packages (debian-binary,
/// control.tar.*, data.tar.*) and of static libraries. Supports GNU and BSD long names.
nonisolated enum ArParser {
    static let magic = Array("!<arch>\n".utf8)

    static func parse(_ src: any ByteSource) throws -> [ArchiveNode] {
        guard try src.readExactly(at: 0, count: 8).elementsEqual(magic) else { throw ArchiveError.badFormat("missing ar magic") }
        var pos: UInt64 = 8
        var longNames = Data()
        var nodes: [ArchiveNode] = []
        while pos + 60 <= src.size {
            let h = try src.readExactly(at: pos, count: 60)
            guard h[h.startIndex + 58] == 0x60, h[h.startIndex + 59] == 0x0A else {
                throw ArchiveError.badFormat("bad ar member header at offset \(pos)")
            }
            func field(_ o: Int, _ n: Int) -> String {
                String(decoding: h[(h.startIndex + o)..<(h.startIndex + o + n)], as: UTF8.self).trimmingCharacters(in: .whitespaces)
            }
            var name = field(0, 16)
            guard let size = UInt64(field(48, 10)) else { throw ArchiveError.badFormat("bad ar member size") }
            var dataStart = pos + 60
            var dataSize = size
            let next = pos + 60 + size + (size % 2)
            guard pos + 60 + size <= src.size else { throw ArchiveError.truncated("ar member \(name)") }

            if name == "/" || name == "/SYM64/" || name == "__.SYMDEF" || name == "__.SYMDEF SORTED" {
                pos = next; continue // symbol tables
            }
            if name == "//" { // GNU long-name table
                longNames = try src.readExactly(at: dataStart, count: Int(size))
                pos = next; continue
            }
            if name.hasPrefix("#1/"), let n = Int(name.dropFirst(3)) { // BSD: name stored before the data
                let raw = try src.readExactly(at: dataStart, count: n)
                name = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                dataStart += UInt64(n)
                dataSize -= UInt64(n)
            } else if name.hasPrefix("/"), let off = Int(name.dropFirst()), off < longNames.count { // GNU: index into table
                let rest = longNames[(longNames.startIndex + off)...]
                let end = rest.firstIndex(of: 0x0A) ?? rest.endIndex
                name = String(decoding: rest[..<end], as: UTF8.self)
            }
            if name.hasSuffix("/") { name.removeLast() } // GNU terminator

            let node = ArchiveNode(name: name, kind: .file)
            node.size = dataSize
            node.mode = UInt32(field(40, 8), radix: 8)
            if let t = TimeInterval(field(16, 12)) { node.mtime = Date(timeIntervalSince1970: t) }
            let start = dataStart, length = dataSize
            node.dataProvider = { SliceSource(base: src, start: start, size: length) }
            if length >= 4 {
                let head = try src.read(at: start, count: Int(min(length, UInt64(ArchiveFormat.sniffLength))))
                node.isArchive = ArchiveFormat.sniff(head).isBrowsable || ArchiveFormat.nameHint(name)
            }
            nodes.append(node)
            pos = next
        }
        return nodes
    }
}

// MARK: - tar (ustar, GNU, pax)

nonisolated enum TarParser {
    /// A valid header checksum identifies tar even without the "ustar" magic (old v7 archives).
    static func looksLikeTar(_ head: Data) -> Bool {
        guard head.count >= 512 else { return false }
        let b = [UInt8](head.prefix(512))
        guard b[0] != 0 else { return false }
        let field = String(decoding: b[148..<156].prefix { $0 != 0 && $0 != 0x20 }, as: UTF8.self)
        guard let stored = Int(field, radix: 8) else { return false }
        var sum = 0
        for (i, v) in b.enumerated() { sum += (148..<156).contains(i) ? 0x20 : Int(v) }
        return sum == stored
    }

    static func parse(_ src: any ByteSource, progress: (Double) -> Void) throws -> [ArchiveNode] {
        let reader = WindowReader(src)
        let builder = TreeBuilder()
        var files: [String: ArchiveNode] = [:]     // for hard links
        var pos: UInt64 = 0
        var longName: String?, longLink: String?
        var pax: [String: String] = [:]
        var lastPct = -1
        while pos + 512 <= src.size {
            let h = try reader.bytes(at: pos, count: 512)
            if !h.contains(where: { $0 != 0 }) { break } // end-of-archive block
            guard looksLikeTar(h) else { throw ArchiveError.badFormat("bad tar header checksum at offset \(pos)") }

            func str(_ o: Int, _ n: Int) -> String {
                String(decoding: h[(h.startIndex + o)..<(h.startIndex + o + n)].prefix { $0 != 0 }, as: UTF8.self)
            }
            func num(_ o: Int, _ n: Int) -> UInt64 {
                let f = h[(h.startIndex + o)..<(h.startIndex + o + n)]
                if let first = f.first, first & 0x80 != 0 { // GNU base-256
                    return f.dropFirst().reduce(UInt64(first & 0x7F)) { ($0 << 8) | UInt64($1) }
                }
                let s = String(decoding: f.prefix { $0 != 0 }, as: UTF8.self).trimmingCharacters(in: .whitespaces)
                return UInt64(s, radix: 8) ?? 0
            }

            let type = h[h.startIndex + 156]
            var size = num(124, 12)
            let dataStart = pos + 512
            if let s = pax["size"], let v = UInt64(s) { size = v }
            guard dataStart + size <= src.size else { throw ArchiveError.truncated("tar entry") }
            let next = dataStart + (size + 511) / 512 * 512

            switch type {
            case UInt8(ascii: "L"), UInt8(ascii: "K"): // GNU long name / long link
                let s = String(decoding: try src.readExactly(at: dataStart, count: Int(size)).prefix { $0 != 0 }, as: UTF8.self)
                if type == UInt8(ascii: "L") { longName = s } else { longLink = s }
                pos = next; continue
            case UInt8(ascii: "x"): // pax extended header for the next entry
                pax = parsePax(try src.readExactly(at: dataStart, count: Int(size)))
                pos = next; continue
            case UInt8(ascii: "g"): // pax global header: ignored
                pos = next; continue
            default:
                break
            }

            var path = str(0, 100)
            if str(257, 5) == "ustar" {
                let prefix = str(345, 155)
                if !prefix.isEmpty { path = prefix + "/" + path }
            }
            path = pax["path"] ?? longName ?? path
            let link = pax["linkpath"] ?? longLink ?? str(157, 100)
            let mtime = pax["mtime"].flatMap(Double.init) ?? Double(num(136, 12))
            longName = nil; longLink = nil; pax = [:]

            let kind: ArchiveNode.Kind
            switch type {
            case UInt8(ascii: "5"): kind = .directory
            case UInt8(ascii: "2"): kind = .symlink
            case 0, UInt8(ascii: "0"), UInt8(ascii: "7"), UInt8(ascii: "1"): kind = .file
            default: kind = path.hasSuffix("/") ? .directory : .other
            }
            let node = ArchiveNode(name: path, kind: kind)
            node.mode = UInt32(truncatingIfNeeded: num(100, 8)) & 0o7777
            node.mtime = Date(timeIntervalSince1970: mtime)
            if kind == .symlink { node.linkTarget = link }
            if type == UInt8(ascii: "1") { // hard link: reuse the target's data
                node.info.append(("Hard link to", link))
                if let target = files[TreeBuilder.components(link).joined(separator: "/")] {
                    node.size = target.size
                    node.dataProvider = target.dataProvider
                    node.isArchive = target.isArchive
                }
            } else if kind == .file {
                node.size = size
                let start = dataStart, length = size
                node.dataProvider = { SliceSource(base: src, start: start, size: length) }
                if size >= 4 {
                    let head = try reader.bytes(at: start, count: Int(min(size, UInt64(ArchiveFormat.sniffLength))))
                    node.isArchive = ArchiveFormat.sniff(head).isBrowsable || ArchiveFormat.nameHint(path)
                }
                files[TreeBuilder.components(path).joined(separator: "/")] = node
            }
            builder.add(path: path, node: node)

            pos = next
            let pct = Int(Double(pos) / Double(max(src.size, 1)) * 100)
            if pct != lastPct { lastPct = pct; progress(Double(pct) / 100) }
        }
        return builder.finish()
    }

    /// pax records: "<length> <key>=<value>\n".
    private static func parsePax(_ d: Data) -> [String: String] {
        var out: [String: String] = [:]
        var i = d.startIndex
        while i < d.endIndex {
            guard let space = d[i...].firstIndex(of: 0x20),
                  let len = Int(String(decoding: d[i..<space], as: UTF8.self)), len > 0 else { break }
            let end = min(d.endIndex, i + len)
            let record = String(decoding: d[(space + 1)..<end], as: UTF8.self)
            if let eq = record.firstIndex(of: "=") {
                var value = String(record[record.index(after: eq)...])
                if value.hasSuffix("\n") { value.removeLast() }
                out[String(record[..<eq])] = value
            }
            i = end
        }
        return out
    }
}
