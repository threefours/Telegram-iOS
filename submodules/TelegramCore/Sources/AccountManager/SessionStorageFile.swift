import CryptoKit
import Darwin
import Foundation
import Postbox

public enum SessionStorage {
    public static func migrate(rootPath: String, parameters: EngineValueBoxEncryptionParameters, legacy: EngineValueBoxEncryptionParameters?) throws {
        let metadata = rootPath + "/accounts-metadata"
        try FileManager.default.createDirectory(atPath: metadata, withIntermediateDirectories: true)
        let lock = try SessionStorageFileLock(path: metadata + "/session-storage.lock")
        try lock.lock()
        defer { lock.unlock() }
        let accountPaths = try FileManager.default.contentsOfDirectory(atPath: rootPath)
            .filter { $0.hasPrefix("account-") && UInt64($0.dropFirst("account-".count)) != nil }
            .map { rootPath + "/" + $0 + "/postbox/db" }
        for path in [metadata + "/db", metadata + "/guard_db"] + accountPaths {
            guard SqliteValueBox.migrateSessionDatabase(basePath: path, target: parameters, legacy: legacy) else {
                throw SessionStorageFile.Failure.verificationFailed
            }
        }
        for purpose in ["atomic-state", "login-tokens"] {
            try SessionStorageFile(path: metadata + "/" + purpose, key: parameters.key.data, salt: parameters.salt.data, purpose: purpose).migrate()
        }
        do {
            try FileManager.default.removeItem(atPath: rootPath + "/.tempkey")
        } catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileNoSuchFileError {
        }
    }
}

struct SessionStorageFile {
    enum Failure: Error {
        case keyUnavailable
        case invalidEnvelope
        case verificationFailed
    }

    private static let marker = Data("SGSF1".utf8)
    let url: URL
    let encryptionKey: SymmetricKey?

    init(path: String, key: Data?, salt: Data?, purpose: String) {
        self.url = URL(fileURLWithPath: path)
        if let key, let salt {
            self.encryptionKey = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: key),
                salt: salt,
                info: Data(("app.swiftgram.session-storage.v1/" + purpose).utf8),
                outputByteCount: 32
            )
        } else {
            self.encryptionKey = nil
        }
    }

    private var encryptedURL: URL {
        return self.url.appendingPathExtension("enc")
    }

    private func readIfPresent(_ url: URL) throws -> Data? {
        do {
            return try Data(contentsOf: url)
        } catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileReadNoSuchFileError {
            return nil
        }
    }

    func load() throws -> Data? {
        if let encrypted = try self.readIfPresent(self.encryptedURL) {
            return try self.open(encrypted)
        }
        return try self.readIfPresent(self.url)
    }

    private func open(_ encrypted: Data) throws -> Data {
        guard let encryptionKey = self.encryptionKey else {
            throw Failure.keyUnavailable
        }
        guard encrypted.starts(with: Self.marker) else {
            throw Failure.invalidEnvelope
        }
        let box = try AES.GCM.SealedBox(combined: encrypted.dropFirst(Self.marker.count))
        return try AES.GCM.open(box, using: encryptionKey, authenticating: Self.marker)
    }

    func store(_ data: Data, allowLegacy: Bool = false) throws {
        guard let encryptionKey = self.encryptionKey else {
            if allowLegacy, try self.readIfPresent(self.encryptedURL) == nil {
                try data.write(to: self.url, options: .atomic)
                return
            }
            throw Failure.keyUnavailable
        }
        guard let sealed = try AES.GCM.seal(data, using: encryptionKey, authenticating: Self.marker).combined else {
            throw Failure.invalidEnvelope
        }
        var options: Data.WritingOptions = [.atomic]
        #if os(iOS)
        options.insert(.completeFileProtectionUntilFirstUserAuthentication)
        #endif
        try (Self.marker + sealed).write(to: self.encryptedURL, options: options)
        guard try self.open(Data(contentsOf: self.encryptedURL)) == data else {
            throw Failure.verificationFailed
        }
        try self.removeLegacy()
    }

    func migrate() throws {
        if let encrypted = try self.readIfPresent(self.encryptedURL) {
            _ = try self.open(encrypted)
            try self.removeLegacy()
        } else if let data = try self.readIfPresent(self.url) {
            try self.store(data)
        }
    }

    private func removeLegacy() throws {
        do {
            try FileManager.default.removeItem(at: self.url)
        } catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileNoSuchFileError {
        }
    }
}

final class SessionStorageFileLock {
    private let descriptor: Int32

    init(path: String) throws {
        self.descriptor = Darwin.open(path, O_RDWR | O_CREAT | O_CLOEXEC, S_IRUSR | S_IWUSR)
        guard self.descriptor >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
    }

    deinit {
        Darwin.close(self.descriptor)
    }

    func lock() throws {
        let deadline = DispatchTime.now() + .seconds(2)
        while flock(self.descriptor, LOCK_EX | LOCK_NB) != 0 {
            let error = errno
            guard (error == EWOULDBLOCK || error == EINTR), DispatchTime.now() < deadline else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(error))
            }
            usleep(20_000)
        }
    }

    func unlock() {
        flock(self.descriptor, LOCK_UN)
    }
}
