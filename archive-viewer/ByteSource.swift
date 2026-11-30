import Foundation
import Compression

// MARK: - Errors

nonisolated enum ArchiveError: LocalizedError, Sendable {
    case truncated(String)
    case badFormat(String)
    case unsupported(String)
    case decompressionFailed(String)
    case io(String)
    case needsKey

    var errorDescription: String? {
        switch self {
        case .needsKey: return "This encrypted archive does not reference a downloadable key. Use “Decrypt with Key…” and paste its key (base64 or hex)."
        case .truncated(let s): return "Truncated data: \(s)"
        case .badFormat(let s): return "Invalid format: \(s)"
        case .unsupported(let s): return "Unsupported: \(s)"
        case .decompressionFailed(let s): return "Decompression failed: \(s)"
        case .io(let s): return "I/O error: \(s)"
        }
    }
}

// MARK: - Byte sources (random-access readable data)

/// Random-access, thread-safe source of bytes. Every archive layer (file on
/// disk, slice of a XAR heap, decompressed pbzx stream…) is exposed as one.
nonisolated protocol ByteSource: AnyObject, Sendable {
    var size: UInt64 { get }
    /// Returns up to `count` bytes starting at `offset` (fewer at end of data).
    func read(at offset: UInt64, count: Int) throws -> Data
}

nonisolated extension ByteSource {
    func readExactly(at offset: UInt64, count: Int) throws -> Data {
        let d = try read(at: offset, count: count)
        guard d.count == count else {
            throw ArchiveError.truncated("wanted \(count) bytes at offset \(offset), got \(d.count)")
        }
        return d
    }
}

/// A file on disk, read with pread(2).
nonisolated final class FileSource: ByteSource, @unchecked Sendable {
    let url: URL
    let size: UInt64
    private let fd: Int32
    private let deleteOnDeinit: Bool

    init(url: URL, deleteOnDeinit: Bool = false) throws {
        self.url = url
        self.deleteOnDeinit = deleteOnDeinit
        let fd = Darwin.open(url.path, O_RDONLY)
        guard fd >= 0 else {
            throw ArchiveError.io("cannot open \(url.lastPathComponent): \(String(cString: strerror(errno)))")
        }
        var st = stat()
        guard fstat(fd, &st) == 0 else {
            Darwin.close(fd)
            throw ArchiveError.io("cannot stat \(url.lastPathComponent)")
        }
        self.fd = fd
        self.size = UInt64(st.st_size)
    }

    deinit {
        Darwin.close(fd)
        if deleteOnDeinit { try? FileManager.default.removeItem(at: url) }
    }

    func read(at offset: UInt64, count: Int) throws -> Data {
        guard offset < size, count > 0 else { return Data() }
        let n = Int(min(UInt64(count), size - offset))
        var data = Data(count: n)
        var total = 0
        try data.withUnsafeMutableBytes { (buf: UnsafeMutableRawBufferPointer) in
            guard let base = buf.baseAddress else { return }
            while total < n {
                let r = pread(fd, base + total, n - total, off_t(offset) + off_t(total))
                if r < 0 {
                    if errno == EINTR { continue }
                    throw ArchiveError.io(String(cString: strerror(errno)))
                }
                if r == 0 { break }
                total += r
            }
        }
        if total < n { data.count = total }
        return data
    }
}

/// A window into another source.
nonisolated final class SliceSource: ByteSource, @unchecked Sendable {
    let base: any ByteSource
    let start: UInt64
    let size: UInt64

    init(base: any ByteSource, start: UInt64, size: UInt64) {
        self.base = base
        self.start = start
        self.size = size
    }

    func read(at offset: UInt64, count: Int) throws -> Data {
        guard offset < size, count > 0 else { return Data() }
        let n = Int(min(UInt64(count), size - offset))
        return try base.read(at: start + offset, count: n)
    }
}

/// Bytes held in memory.
nonisolated final class DataSource: ByteSource, @unchecked Sendable {
    let data: Data
    var size: UInt64 { UInt64(data.count) }

    init(_ data: Data) { self.data = data }

    func read(at offset: UInt64, count: Int) throws -> Data {
        guard offset < size, count > 0 else { return Data() }
        let start = data.startIndex + Int(offset)
        let end = min(data.endIndex, start + count)
        return Data(data[start..<end])
    }
}

// MARK: - pbzx (Apple's chunked XZ container used by modern pkg Payloads)

nonisolated final class PbzxSource: ByteSource, @unchecked Sendable {
    private struct Chunk {
        let uOffset: UInt64   // offset in decompressed stream
        let uSize: Int        // decompressed size
        let cOffset: UInt64   // offset of compressed data in base
        let cSize: Int        // compressed size
    }

    let base: any ByteSource
    let size: UInt64
    private let chunks: [Chunk]
    private let lock = NSLock()
    private var cache: [Int: Data] = [:]
    private let prefetch = max(1, min(ProcessInfo.processInfo.activeProcessorCount, 8))

    init(base: any ByteSource) throws {
        self.base = base
        let header = try base.readExactly(at: 0, count: 12)
        guard header.starts(with: Array("pbz".utf8)) else { throw ArchiveError.badFormat("missing pbz magic") }
        var chunks: [Chunk] = []
        var pos: UInt64 = 12
        var uOffset: UInt64 = 0
        while pos + 16 <= base.size {
            let h = try base.readExactly(at: pos, count: 16)
            let uSize = h.beInteger(UInt64.self, at: 0)
            let cSize = h.beInteger(UInt64.self, at: 8)
            pos += 16
            guard pos + cSize <= base.size else { throw ArchiveError.truncated("pbzx chunk \(chunks.count)") }
            chunks.append(Chunk(uOffset: uOffset, uSize: Int(uSize), cOffset: pos, cSize: Int(cSize)))
            uOffset += uSize
            pos += cSize
        }
        self.chunks = chunks
        self.size = uOffset
    }

    var chunkCount: Int { chunks.count }

    func read(at offset: UInt64, count: Int) throws -> Data {
        guard offset < size, count > 0 else { return Data() }
        let end = min(size, offset + UInt64(count))
        var out = Data(capacity: Int(end - offset))
        lock.lock()
        defer { lock.unlock() }
        var pos = offset
        while pos < end {
            let i = chunkIndex(containing: pos)
            let c = chunks[i]
            let data = try chunkData(i)
            let start = Int(pos - c.uOffset)
            let n = min(c.uSize - start, Int(end - pos))
            out.append(data[(data.startIndex + start)..<(data.startIndex + start + n)])
            pos += UInt64(n)
        }
        return out
    }

    /// Largest index whose start offset is <= pos.
    private func chunkIndex(containing pos: UInt64) -> Int {
        var lo = 0, hi = chunks.count - 1
        while lo < hi {
            let mid = (lo + hi + 1) / 2
            if chunks[mid].uOffset <= pos { lo = mid } else { hi = mid - 1 }
        }
        return lo
    }

    /// Must be called with `lock` held. Decodes a batch of chunks in parallel on a miss.
    private func chunkData(_ i: Int) throws -> Data {
        if let d = cache[i] { return d }
        let batch = Array(i..<min(chunks.count, i + prefetch)).filter { cache[$0] == nil }
        cache = cache.filter { $0.key >= i - 1 && $0.key < i + prefetch }

        nonisolated final class Results: @unchecked Sendable {
            let lock = NSLock()
            var data: [Int: Data] = [:]
            var error: Error?
        }
        let results = Results()
        DispatchQueue.concurrentPerform(iterations: batch.count) { k in
            do {
                let d = try self.decode(batch[k])
                results.lock.withLock { results.data[batch[k]] = d }
            } catch {
                results.lock.withLock { if results.error == nil { results.error = error } }
            }
        }
        for (k, v) in results.data { cache[k] = v }
        if let d = cache[i] { return d }
        throw results.error ?? ArchiveError.decompressionFailed("pbzx chunk \(i)")
    }

    private func decode(_ i: Int) throws -> Data {
        let c = chunks[i]
        if c.uSize == 0 { return Data() }
        let raw = try base.readExactly(at: c.cOffset, count: c.cSize)
        if c.cSize == c.uSize { return raw } // stored uncompressed
        if raw.starts(with: [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
            return try Decompress.buffer(raw, algorithm: COMPRESSION_LZMA, outputSize: c.uSize)
        }
        if raw.starts(with: Array("bvx".utf8)) {
            return try Decompress.buffer(raw, algorithm: COMPRESSION_LZFSE, outputSize: c.uSize)
        }
        if raw.starts(with: Array("bv4".utf8)) {
            return try Decompress.buffer(raw, algorithm: COMPRESSION_LZ4, outputSize: c.uSize)
        }
        if let first = raw.first, first & 0x0F == 8 {
            let skip = try Decompress.deflateStart([UInt8](raw.prefix(16)))
            return try Decompress.buffer(raw.dropFirst(skip), algorithm: COMPRESSION_ZLIB, outputSize: c.uSize)
        }
        throw ArchiveError.unsupported("pbzx chunk \(i) has an unknown compression")
    }
}

// MARK: - Decompression helpers

nonisolated enum Decompress {
    /// One-shot decode when the output size is known.
    static func buffer(_ input: Data, algorithm: compression_algorithm, outputSize: Int) throws -> Data {
        if outputSize == 0 { return Data() }
        guard !input.isEmpty else { throw ArchiveError.decompressionFailed("empty input") }
        var out = Data(count: outputSize)
        let written = out.withUnsafeMutableBytes { (dst: UnsafeMutableRawBufferPointer) -> Int in
            input.withUnsafeBytes { (src: UnsafeRawBufferPointer) -> Int in
                compression_decode_buffer(
                    dst.bindMemory(to: UInt8.self).baseAddress!, outputSize,
                    src.bindMemory(to: UInt8.self).baseAddress!, input.count,
                    nil, algorithm)
            }
        }
        guard written == outputSize else {
            throw ArchiveError.decompressionFailed("expected \(outputSize) bytes, got \(written)")
        }
        return out
    }

    /// Streaming decode of `src` starting at `offset`; output is handed to `sink` piecewise.
    static func stream(from src: any ByteSource, offset: UInt64, algorithm: compression_algorithm,
                       progress: ((Double) -> Void)? = nil,
                       sink: (UnsafeRawBufferPointer) throws -> Void) throws {
        let decoder = try StreamDecoder(source: src, offset: offset, algorithm: algorithm)
        var lastPct = -1
        while true {
            let (chunk, done) = try decoder.next()
            if chunk.count > 0 { try sink(chunk) }
            if done { return }
            if let progress {
                let pct = Int(decoder.inputFraction * 100)
                if pct != lastPct { lastPct = pct; progress(Double(pct) / 100) }
            }
        }
    }

    /// Decodes into memory when small, or into a temporary file when large.
    static func decodeToSource(_ src: any ByteSource, offset: UInt64, algorithm: compression_algorithm,
                               expectedSize: UInt64? = nil,
                               progress: ((Double) -> Void)? = nil) throws -> any ByteSource {
        let memoryLimit: UInt64 = 128 << 20
        if let expectedSize, expectedSize <= memoryLimit, src.size - offset <= memoryLimit {
            let input = try src.read(at: offset, count: Int(src.size - offset))
            return DataSource(try buffer(input, algorithm: algorithm, outputSize: Int(expectedSize)))
        }
        if expectedSize == nil && src.size - offset <= 16 << 20 {
            var out = Data()
            try stream(from: src, offset: offset, algorithm: algorithm, progress: progress) { out.append(contentsOf: $0) }
            return DataSource(out)
        }
        let url = try TempStore.newFile()
        guard FileManager.default.createFile(atPath: url.path, contents: nil) else {
            throw ArchiveError.io("cannot create temporary file")
        }
        let handle = try FileHandle(forWritingTo: url)
        do {
            try stream(from: src, offset: offset, algorithm: algorithm, progress: progress) {
                try handle.write(contentsOf: Data($0))
            }
            try handle.close()
        } catch {
            try? handle.close()
            try? FileManager.default.removeItem(at: url)
            throw error
        }
        return try FileSource(url: url, deleteOnDeinit: true)
    }

    /// Length of the gzip member header, i.e. where the raw deflate stream starts.
    static func gzipHeaderLength(_ d: [UInt8]) throws -> Int {
        guard d.count >= 10, d[0] == 0x1F, d[1] == 0x8B, d[2] == 8 else {
            throw ArchiveError.badFormat("not a gzip stream")
        }
        let flags = d[3]
        var p = 10
        if flags & 0x04 != 0 { // FEXTRA
            guard p + 2 <= d.count else { throw ArchiveError.truncated("gzip header") }
            let xlen = Int(d[p]) | (Int(d[p + 1]) << 8)
            p += 2 + xlen
        }
        if flags & 0x08 != 0 { while p < d.count && d[p] != 0 { p += 1 }; p += 1 } // FNAME
        if flags & 0x10 != 0 { while p < d.count && d[p] != 0 { p += 1 }; p += 1 } // FCOMMENT
        if flags & 0x02 != 0 { p += 2 } // FHCRC
        guard p <= d.count else { throw ArchiveError.truncated("gzip header") }
        return p
    }

    /// Where the raw deflate data begins in a zlib/gzip/raw-deflate buffer.
    static func deflateStart(_ head: [UInt8]) throws -> Int {
        if head.count >= 2, head[0] == 0x1F, head[1] == 0x8B { return try gzipHeaderLength(head) }
        if head.count >= 2, head[0] & 0x0F == 8, ((UInt16(head[0]) << 8) | UInt16(head[1])) % 31 == 0 { return 2 }
        return 0
    }
}

// MARK: - Incremental decoder

/// A compression_stream that pulls its input from a ByteSource and yields
/// output piece by piece. Not thread-safe; callers serialise access.
nonisolated final class StreamDecoder {
    private let src: any ByteSource
    private let stream: UnsafeMutablePointer<compression_stream>
    private let inBuf: UnsafeMutablePointer<UInt8>
    private let outBuf: UnsafeMutablePointer<UInt8>
    private let inCap = 1 << 20, outCap = 1 << 20
    private let startOffset: UInt64
    private var inPos: UInt64
    private var inputDone: Bool
    private var idle = 0
    private(set) var finished = false

    init(source: any ByteSource, offset: UInt64, algorithm: compression_algorithm) throws {
        src = source
        startOffset = offset
        inPos = offset
        inputDone = offset >= source.size
        stream = .allocate(capacity: 1)
        inBuf = .allocate(capacity: inCap)
        outBuf = .allocate(capacity: outCap)
        guard compression_stream_init(stream, COMPRESSION_STREAM_DECODE, algorithm) != COMPRESSION_STATUS_ERROR else {
            stream.deallocate(); inBuf.deallocate(); outBuf.deallocate()
            throw ArchiveError.decompressionFailed("cannot initialise decoder")
        }
        stream.pointee.src_size = 0
    }

    deinit {
        compression_stream_destroy(stream)
        stream.deallocate(); inBuf.deallocate(); outBuf.deallocate()
    }

    var inputFraction: Double {
        let total = src.size - min(startOffset, src.size)
        return total == 0 ? 1 : Double(inPos - startOffset) / Double(total)
    }

    /// Decodes the next piece. The returned buffer is valid until the next call.
    func next() throws -> (UnsafeRawBufferPointer, done: Bool) {
        if finished { return (UnsafeRawBufferPointer(start: nil, count: 0), true) }
        if stream.pointee.src_size == 0 && !inputDone {
            let n = Int(min(UInt64(inCap), src.size - inPos))
            let d = try src.read(at: inPos, count: n)
            d.copyBytes(to: inBuf, count: d.count)
            stream.pointee.src_ptr = UnsafePointer(inBuf)
            stream.pointee.src_size = d.count
            inPos += UInt64(d.count)
            if d.isEmpty || inPos >= src.size { inputDone = true }
        }
        stream.pointee.dst_ptr = outBuf
        stream.pointee.dst_size = outCap
        let flags = inputDone ? Int32(COMPRESSION_STREAM_FINALIZE.rawValue) : 0
        let status = compression_stream_process(stream, flags)
        let produced = outCap - stream.pointee.dst_size
        let out = UnsafeRawBufferPointer(start: outBuf, count: produced)
        switch status {
        case COMPRESSION_STATUS_END:
            finished = true
            return (out, true)
        case COMPRESSION_STATUS_OK:
            if inputDone && stream.pointee.src_size == 0 && produced == 0 {
                idle += 1
                if idle > 2 { throw ArchiveError.truncated("compressed stream ended early") }
            } else {
                idle = 0
            }
            return (out, false)
        default:
            throw ArchiveError.decompressionFailed("corrupt compressed stream")
        }
    }
}

/// Decompresses on demand: only decodes as far as the furthest byte requested,
/// so previewing the start of a huge deflated file is instant. Output is kept
/// in memory for small entries and in a temporary file for large ones.
nonisolated final class LazyDecodeSource: ByteSource, @unchecked Sendable {
    let size: UInt64
    private let decoder: StreamDecoder
    private let lock = NSLock()
    private var decoded: UInt64 = 0
    private var buffer = Data()
    private var fileURL: URL?
    private var writeHandle: FileHandle?
    private var readFD: Int32 = -1

    init(base: any ByteSource, offset: UInt64 = 0, algorithm: compression_algorithm, expectedSize: UInt64) throws {
        size = expectedSize
        decoder = try StreamDecoder(source: base, offset: offset, algorithm: algorithm)
        if expectedSize > 32 << 20 {
            let url = try TempStore.newFile()
            guard FileManager.default.createFile(atPath: url.path, contents: nil) else {
                throw ArchiveError.io("cannot create temporary file")
            }
            fileURL = url
            writeHandle = try FileHandle(forWritingTo: url)
            readFD = Darwin.open(url.path, O_RDONLY)
            guard readFD >= 0 else { throw ArchiveError.io("cannot open temporary file") }
        } else {
            buffer.reserveCapacity(Int(expectedSize))
        }
    }

    deinit {
        try? writeHandle?.close()
        if readFD >= 0 { Darwin.close(readFD) }
        if let fileURL { try? FileManager.default.removeItem(at: fileURL) }
    }

    func read(at offset: UInt64, count: Int) throws -> Data {
        guard offset < size, count > 0 else { return Data() }
        lock.lock()
        defer { lock.unlock() }
        let end = min(size, offset + UInt64(count))
        while decoded < end && !decoder.finished {
            let (chunk, _) = try decoder.next()
            guard chunk.count > 0 else { continue }
            let keep = Int(min(UInt64(chunk.count), size - decoded)) // ignore anything past the declared size
            if keep <= 0 { continue }
            let piece = UnsafeRawBufferPointer(rebasing: chunk[0..<keep])
            if let writeHandle { try writeHandle.write(contentsOf: Data(piece)) } else { buffer.append(contentsOf: piece) }
            decoded += UInt64(keep)
        }
        let available = min(end, decoded)
        guard available > offset else { throw ArchiveError.truncated("compressed data ended at \(decoded) of \(size) bytes") }
        let n = Int(available - offset)
        if writeHandle == nil {
            return Data(buffer[(buffer.startIndex + Int(offset))..<(buffer.startIndex + Int(offset) + n)])
        }
        var data = Data(count: n)
        let got = data.withUnsafeMutableBytes { pread(readFD, $0.baseAddress!, n, off_t(offset)) }
        guard got == n else { throw ArchiveError.io("temporary file read failed") }
        return data
    }
}

// MARK: - Temporary storage

nonisolated enum TempStore {
    static var directory: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("ArchiveViewer", isDirectory: true)
    }

    static func newFile() throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory.appendingPathComponent(UUID().uuidString)
    }

    static func cleanup() {
        try? FileManager.default.removeItem(at: directory)
    }
}

// MARK: - Data helpers

nonisolated extension Data {
    func beInteger<T: FixedWidthInteger & UnsignedInteger>(_ type: T.Type, at offset: Int) -> T {
        var v: T = 0
        for i in 0..<MemoryLayout<T>.size {
            v = (v << 8) | T(self[startIndex + offset + i])
        }
        return v
    }

    func leInteger<T: FixedWidthInteger & UnsignedInteger>(_ type: T.Type, at offset: Int) -> T {
        var v: T = 0
        for i in (0..<MemoryLayout<T>.size).reversed() {
            v = (v << 8) | T(self[startIndex + offset + i])
        }
        return v
    }
}
