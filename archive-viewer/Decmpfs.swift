import Foundation
import Compression

/// HFS+/APFS transparent file compression ("com.apple.decmpfs" xattr + optional resource fork).
nonisolated enum Decmpfs {
    static let xattrName = "com.apple.decmpfs"
    static let resourceForkName = "com.apple.ResourceFork"
    static let chunkSize = 1 << 16

    struct Header {
        let type: UInt32
        let uncompressedSize: UInt64
        let inlineData: Data
    }

    static func parseHeader(_ d: Data) -> Header? {
        guard d.count >= 16, d.leInteger(UInt32.self, at: 0) == 0x636D_7066 else { return nil } // "fpmc"
        return Header(type: d.leInteger(UInt32.self, at: 4), uncompressedSize: d.leInteger(UInt64.self, at: 8),
                      inlineData: Data(d.dropFirst(16)))
    }

    static func typeName(_ t: UInt32) -> String {
        switch t {
        case 1, 9, 10: return "uncompressed"
        case 3, 4: return "zlib"
        case 7, 8: return "LZVN"
        case 11, 12: return "LZFSE"
        case 13, 14: return "LZBITMAP"
        default: return "type \(t)"
        }
    }

    /// Returns the decompressed contents of a compressed file.
    static func source(header h: Header, resourceFork: (() throws -> any ByteSource)?) throws -> any ByteSource {
        let size = Int(h.uncompressedSize)
        switch h.type {
        case 1, 9:
            return DataSource(try decodeChunk(h.inlineData, algorithm: .none, rawSize: size))
        case 3:
            return DataSource(try decodeChunk(h.inlineData, algorithm: .zlib, rawSize: size))
        case 7:
            return DataSource(try decodeChunk(h.inlineData, algorithm: .lzvn, rawSize: size))
        case 11:
            return DataSource(try decodeChunk(h.inlineData, algorithm: .lzfse, rawSize: size))
        case 13:
            return DataSource(try decodeChunk(h.inlineData, algorithm: .lzbitmap, rawSize: size))
        case 4, 8, 10, 12, 14:
            guard let resourceFork else { throw ArchiveError.badFormat("compressed file without resource fork") }
            let rsrc = try resourceFork()
            let algorithm: Algorithm
            switch h.type {
            case 4: algorithm = .zlib
            case 8: algorithm = .lzvn
            case 12: algorithm = .lzfse
            case 14: algorithm = .lzbitmap
            default: algorithm = .none
            }
            return try ChunkedSource(rsrc: rsrc, zlibLayout: h.type == 4, algorithm: algorithm, size: h.uncompressedSize)
        default:
            throw ArchiveError.unsupported("decmpfs compression type \(h.type)")
        }
    }

    enum Algorithm { case none, zlib, lzvn, lzfse, lzbitmap }

    static func decodeChunk(_ d: Data, algorithm: Algorithm, rawSize: Int) throws -> Data {
        if rawSize == 0 { return Data() }
        guard let first = d.first else { throw ArchiveError.truncated("compressed chunk") }
        switch algorithm {
        case .none:
            // Stored data may carry a one-byte marker in front of it.
            return Data((d.count == rawSize + 1 ? d.dropFirst() : d).prefix(rawSize))
        case .zlib:
            if first & 0x0F == 0x0F { return Data(d.dropFirst().prefix(rawSize)) } // stored
            let skip = try Decompress.deflateStart([UInt8](d.prefix(16)))
            return try Decompress.buffer(d.dropFirst(skip), algorithm: COMPRESSION_ZLIB, outputSize: rawSize)
        case .lzvn:
            if first == 0x06 { return Data(d.dropFirst().prefix(rawSize)) } // stored
            // Wrap the raw LZVN stream in an LZFSE "bvxn" block so Compression can decode it.
            var block = Data("bvxn".utf8)
            withUnsafeBytes(of: UInt32(rawSize).littleEndian) { block.append(contentsOf: $0) }
            withUnsafeBytes(of: UInt32(d.count).littleEndian) { block.append(contentsOf: $0) }
            block.append(d)
            block.append(contentsOf: Array("bvx$".utf8))
            return try Decompress.buffer(block, algorithm: COMPRESSION_LZFSE, outputSize: rawSize)
        case .lzfse:
            if first == 0xFF { return Data(d.dropFirst().prefix(rawSize)) }
            return try Decompress.buffer(d, algorithm: COMPRESSION_LZFSE, outputSize: rawSize)
        case .lzbitmap:
            if first == 0xFF { return Data(d.dropFirst().prefix(rawSize)) }
            return try Decompress.buffer(d, algorithm: COMPRESSION_LZBITMAP, outputSize: rawSize)
        }
    }

    /// Resource-fork-based compression: 64 KiB chunks with a table of offsets.
    nonisolated final class ChunkedSource: ByteSource, @unchecked Sendable {
        let size: UInt64
        private let rsrc: any ByteSource
        private let algorithm: Algorithm
        private var chunks: [(offset: UInt64, length: Int)] = []
        private let lock = NSLock()
        private var cache: [Int: Data] = [:]

        init(rsrc: any ByteSource, zlibLayout: Bool, algorithm: Algorithm, size: UInt64) throws {
            self.rsrc = rsrc
            self.algorithm = algorithm
            self.size = size
            let count = Int((size + UInt64(Decmpfs.chunkSize) - 1) / UInt64(Decmpfs.chunkSize))
            if zlibLayout {
                // Classic resource fork: header (data offset, BE) then a block table at dataOffset + 4.
                let hdr = try rsrc.readExactly(at: 0, count: 16)
                let dataOffset = UInt64(hdr.beInteger(UInt32.self, at: 0))
                let tableBase = dataOffset + 4
                let n = Int(try rsrc.readExactly(at: tableBase, count: 4).leInteger(UInt32.self, at: 0))
                guard n >= count, n < 1 << 24 else { throw ArchiveError.badFormat("decmpfs resource fork table") }
                let table = try rsrc.readExactly(at: tableBase + 4, count: n * 8)
                for i in 0..<n {
                    chunks.append((tableBase + UInt64(table.leInteger(UInt32.self, at: i * 8)),
                                   Int(table.leInteger(UInt32.self, at: i * 8 + 4))))
                }
            } else {
                // LZVN/LZFSE: table of (count + 1) little-endian UInt32 offsets at the start.
                let table = try rsrc.readExactly(at: 0, count: (count + 1) * 4)
                for i in 0..<count {
                    let a = UInt64(table.leInteger(UInt32.self, at: i * 4))
                    let b = UInt64(table.leInteger(UInt32.self, at: (i + 1) * 4))
                    guard b >= a else { throw ArchiveError.badFormat("decmpfs chunk table") }
                    chunks.append((a, Int(b - a)))
                }
            }
        }

        func read(at offset: UInt64, count: Int) throws -> Data {
            guard offset < size, count > 0 else { return Data() }
            let end = min(size, offset + UInt64(count))
            var out = Data(capacity: Int(end - offset))
            lock.lock()
            defer { lock.unlock() }
            var pos = offset
            while pos < end {
                let i = Int(pos / UInt64(Decmpfs.chunkSize))
                guard i < chunks.count else { throw ArchiveError.truncated("compressed file") }
                let chunk = try chunkData(i)
                let start = Int(pos - UInt64(i * Decmpfs.chunkSize))
                let n = min(chunk.count - start, Int(end - pos))
                guard n > 0 else { throw ArchiveError.truncated("compressed file chunk \(i)") }
                out.append(chunk[(chunk.startIndex + start)..<(chunk.startIndex + start + n)])
                pos += UInt64(n)
            }
            return out
        }

        private func chunkData(_ i: Int) throws -> Data {
            if let d = cache[i] { return d }
            let raw = min(Decmpfs.chunkSize, Int(size) - i * Decmpfs.chunkSize)
            let input = try rsrc.readExactly(at: chunks[i].offset, count: chunks[i].length)
            let d = try Decmpfs.decodeChunk(input, algorithm: algorithm, rawSize: raw)
            if cache.count > 16 { cache.removeAll() }
            cache[i] = d
            return d
        }
    }
}

/// File contents described by a list of extents on an underlying device.
nonisolated final class ExtentSource: ByteSource, @unchecked Sendable {
    struct Extent { let logical: UInt64; let length: UInt64; let physical: UInt64 } // bytes; physical 0 = sparse
    let size: UInt64
    private let base: any ByteSource
    private let extents: [Extent]

    init(base: any ByteSource, extents: [Extent], size: UInt64) {
        self.base = base
        self.extents = extents.sorted { $0.logical < $1.logical }
        self.size = size
    }

    func read(at offset: UInt64, count: Int) throws -> Data {
        guard offset < size, count > 0 else { return Data() }
        let end = min(size, offset + UInt64(count))
        var out = Data(capacity: Int(end - offset))
        var pos = offset
        while pos < end {
            // Last extent starting at or before pos.
            var lo = 0, hi = extents.count - 1, idx = -1
            while lo <= hi {
                let mid = (lo + hi) / 2
                if extents[mid].logical <= pos { idx = mid; lo = mid + 1 } else { hi = mid - 1 }
            }
            if idx >= 0, pos < extents[idx].logical + extents[idx].length {
                let e = extents[idx]
                let n = Int(min(end, e.logical + e.length) - pos)
                if e.physical == 0 {
                    out.append(Data(count: n))
                } else {
                    let d = try base.readExactly(at: e.physical + (pos - e.logical), count: n)
                    out.append(d)
                }
                pos += UInt64(n)
            } else {
                // Hole until the next extent (or the end).
                let next = idx + 1 < extents.count ? extents[idx + 1].logical : end
                let n = Int(min(end, max(next, pos + 1)) - pos)
                out.append(Data(count: n))
                pos += UInt64(n)
            }
        }
        return out
    }
}
