import Foundation
import AppleArchive
import CryptoKit
import System

/// Apple Encrypted Archive (AEA1) support: IPSW `.dmg.aea`, OTA / rootfs `.aea`.
///
/// The symmetric key is obtained either
///  - automatically, for archives whose auth data carries `com.apple.wkms.fcs-response`
///    (HPKE-wrapped key) and `com.apple.wkms.fcs-key-url` (where Apple publishes the
///    matching private key), or
///  - from a base64 key supplied by the user (e.g. an OTA's `ArchiveDecryptionKey`).
nonisolated enum AEA {
    static let magic = Array("AEA1".utf8)

    // MARK: Header / auth data

    struct Header: Sendable {
        let profile: UInt32
        let authData: [(String, String)]

        func value(_ key: String) -> String? { authData.first { $0.0 == key }?.1 }
        var keyURL: URL? { value("com.apple.wkms.fcs-key-url").flatMap(URL.init(string:)) }
        var fcsResponse: String? { value("com.apple.wkms.fcs-response") }
        var canFetchKey: Bool { keyURL != nil && fcsResponse != nil }
    }

    static func readHeader(_ src: any ByteSource) throws -> Header {
        let h = try src.readExactly(at: 0, count: 12)
        guard [UInt8](h.prefix(4)) == magic else { throw ArchiveError.badFormat("missing AEA1 magic") }
        let profile = h.leInteger(UInt32.self, at: 4) & 0xFF_FFFF
        let authSize = Int(h.leInteger(UInt32.self, at: 8))
        guard authSize < 16 << 20 else { throw ArchiveError.badFormat("AEA auth data too large") }
        let auth = try src.readExactly(at: 12, count: authSize)
        var fields: [(String, String)] = []
        var o = 0
        while o + 4 <= auth.count {
            let len = Int(auth.leInteger(UInt32.self, at: o))
            guard len >= 4, o + len <= auth.count else { break }
            let kv = auth[(auth.startIndex + o + 4)..<(auth.startIndex + o + len)]
            if let nul = kv.firstIndex(of: 0) {
                fields.append((String(decoding: kv[..<nul], as: UTF8.self),
                               String(decoding: kv[(nul + 1)...], as: UTF8.self)))
            } else {
                fields.append((String(decoding: kv, as: UTF8.self), ""))
            }
            o += len
        }
        return Header(profile: profile, authData: fields)
    }

    static func profileName(_ p: UInt32) -> String {
        switch p {
        case 0: return "signed, not encrypted"
        case 1: return "symmetric key"
        case 2: return "symmetric key, signed"
        case 3: return "ECDHE P-256"
        case 4: return "ECDHE P-256, signed"
        case 5: return "password (scrypt)"
        default: return "profile \(p)"
        }
    }

    // MARK: Key retrieval

    /// Downloads Apple's published private key and unwraps the archive key (HPKE P-256 / AES-GCM-256).
    static func fetchKey(for header: Header) throws -> SymmetricKey {
        guard let url = header.keyURL, let response = header.fcsResponse else {
            throw ArchiveError.unsupported("this AEA file has no embedded key reference; a key must be provided")
        }
        struct FCSResponse: Decodable {
            let encRequest: String
            let wrappedKey: String
            enum CodingKeys: String, CodingKey { case encRequest = "enc-request", wrappedKey = "wrapped-key" }
        }
        let fcs = try JSONDecoder().decode(FCSResponse.self, from: Data(response.utf8))
        guard let enc = Data(base64Encoded: fcs.encRequest), let wrapped = Data(base64Encoded: fcs.wrappedKey) else {
            throw ArchiveError.badFormat("invalid fcs-response in AEA auth data")
        }
        let pemData = try download(url)
        let pem = String(decoding: pemData, as: UTF8.self)
        let privateKey: P256.KeyAgreement.PrivateKey
        do {
            privateKey = try P256.KeyAgreement.PrivateKey(pemRepresentation: pem)
        } catch {
            throw ArchiveError.io("unexpected key returned by \(url.host() ?? "key server")")
        }
        do {
            var recipient = try HPKE.Recipient(privateKey: privateKey, ciphersuite: .P256_SHA256_AES_GCM_256,
                                               info: Data(), encapsulatedKey: enc)
            return SymmetricKey(data: try recipient.open(wrapped))
        } catch {
            throw ArchiveError.decompressionFailed("could not unwrap the AEA key (\(error.localizedDescription))")
        }
    }

    static func key(fromBase64 string: String) throws -> SymmetricKey {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        if let d = Data(base64Encoded: trimmed), d.count == 32 { return SymmetricKey(data: d) }
        // Also accept 64 hex characters.
        if trimmed.count == 64, let d = Data(hex: trimmed) { return SymmetricKey(data: d) }
        throw ArchiveError.badFormat("the key must be 32 bytes, as base64 or hex")
    }

    private static func download(_ url: URL) throws -> Data {
        nonisolated final class Box: @unchecked Sendable { var result: Result<Data, Error> = .failure(URLError(.unknown)) }
        let box = Box()
        let done = DispatchSemaphore(value: 0)
        var request = URLRequest(url: url)
        request.timeoutInterval = 30
        URLSession.shared.dataTask(with: request) { data, response, error in
            if let error {
                box.result = .failure(ArchiveError.io("cannot download AEA key: \(error.localizedDescription)"))
            } else if let http = response as? HTTPURLResponse, http.statusCode != 200 {
                box.result = .failure(ArchiveError.io("cannot download AEA key: HTTP \(http.statusCode)"))
            } else {
                box.result = .success(data ?? Data())
            }
            done.signal()
        }.resume()
        done.wait()
        return try box.result.get()
    }

    // MARK: Decryption

    /// Opens a random-access decrypted view of `src`.
    static func decrypt(_ src: any ByteSource, key: SymmetricKey) throws -> any ByteSource {
        try AEADecryptedSource(encrypted: src, key: key)
    }
}

/// Remembers keys fetched from Apple, so re-opening an archive does not hit the network again.
nonisolated final class AEAKeyCache: @unchecked Sendable {
    static let shared = AEAKeyCache()
    private let lock = NSLock()
    private var keys: [String: SymmetricKey] = [:]

    func key(for header: AEA.Header) throws -> SymmetricKey {
        guard header.canFetchKey, let response = header.fcsResponse else { throw ArchiveError.needsKey }
        if let k = lock.withLock({ keys[response] }) { return k }
        let k = try AEA.fetchKey(for: header)
        lock.withLock { keys[response] = k }
        return k
    }
}

/// Random-access plaintext of an AEA container, via AppleArchive.
nonisolated final class AEADecryptedSource: ByteSource, @unchecked Sendable {
    let size: UInt64
    private let input: ArchiveByteStream
    private let stream: ArchiveByteStream
    private let lock = NSLock()

    init(encrypted src: any ByteSource, key: SymmetricKey) throws {
        guard let headerStream = ArchiveByteStream.customStream(instance: ByteSourceStream(src)),
              let context = ArchiveEncryptionContext(from: headerStream) else {
            throw ArchiveError.badFormat("cannot read AEA header")
        }
        try context.setSymmetricKey(key)
        guard let input = ArchiveByteStream.customStream(instance: ByteSourceStream(src)),
              let stream = ArchiveByteStream.randomAccessDecryptionStream(readingFrom: input, encryptionContext: context) else {
            throw ArchiveError.decompressionFailed("AEA decryption failed (wrong key?)")
        }
        self.input = input
        self.stream = stream
        self.size = UInt64(context.rawSize)
    }

    deinit {
        try? stream.close()
        try? input.close()
    }

    func read(at offset: UInt64, count: Int) throws -> Data {
        guard offset < size, count > 0 else { return Data() }
        let n = Int(min(UInt64(count), size - offset))
        var data = Data(count: n)
        lock.lock()
        defer { lock.unlock() }
        var total = 0
        do {
            try data.withUnsafeMutableBytes { (buf: UnsafeMutableRawBufferPointer) in
                while total < n {
                    let r = try stream.read(into: UnsafeMutableRawBufferPointer(rebasing: buf[total...]),
                                            atOffset: Int64(offset) + Int64(total))
                    if r <= 0 { break }
                    total += r
                }
            }
        } catch {
            throw ArchiveError.decompressionFailed("AEA decryption failed (wrong key or corrupt data)")
        }
        if total < n { data.count = total }
        return data
    }
}

/// Adapts a ByteSource to AppleArchive's custom byte stream protocol (read-only).
nonisolated final class ByteSourceStream: ArchiveByteStreamProtocol, @unchecked Sendable {
    private let src: any ByteSource
    private var position: Int64 = 0
    private let lock = NSLock()

    init(_ src: any ByteSource) { self.src = src }

    func read(into buffer: UnsafeMutableRawBufferPointer) throws -> Int {
        try lock.withLock {
            let n = try read(into: buffer, atOffset: position)
            position += Int64(n)
            return n
        }
    }

    func read(into buffer: UnsafeMutableRawBufferPointer, atOffset offset: Int64) throws -> Int {
        guard offset >= 0, buffer.count > 0 else { return 0 }
        let d = try src.read(at: UInt64(offset), count: buffer.count)
        d.copyBytes(to: buffer)
        return d.count
    }

    func write(from buffer: UnsafeRawBufferPointer) throws -> Int { throw Errno.readOnlyFileSystem }
    func write(from buffer: UnsafeRawBufferPointer, atOffset offset: Int64) throws -> Int { throw Errno.readOnlyFileSystem }

    func seek(toOffset offset: Int64, relativeTo origin: FileDescriptor.SeekOrigin) throws -> Int64 {
        try lock.withLock {
            switch origin {
            case .start: position = offset
            case .current: position += offset
            case .end: position = Int64(src.size) + offset
            default: throw Errno.invalidArgument
            }
            return position
        }
    }

    func cancel() {}
    func close() throws {}
}

nonisolated extension Data {
    init?(hex: String) {
        var bytes: [UInt8] = []
        var it = hex.makeIterator()
        while let a = it.next() {
            guard let b = it.next(), let v = UInt8(String([a, b]), radix: 16) else { return nil }
            bytes.append(v)
        }
        self.init(bytes)
    }
}
