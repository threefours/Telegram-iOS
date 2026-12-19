import Foundation
import SwiftSignalKit
import XCTest
@testable import TelegramCore

final class SessionStorageFileTests: XCTestCase {
    func testProtectedAccountOpenReportsUnavailableWithoutChangingRecordOrDatabase() throws {
        let fixture = try StateSyncFixture(name: #function)
        let root = URL(fileURLWithPath: fixture.basePath)
        let record = Atomic<AccountRecordId?>(value: nil)
        let created = self.expectation(description: "account record saved")
        let create = fixture.accountManager.transaction { transaction in
            transaction.createRecord([])
        }.start(next: { id in
            let _ = record.swap(id)
            created.fulfill()
        })
        defer { create.dispose() }
        self.wait(for: [created], timeout: 10.0)
        let id = try XCTUnwrap(record.with { $0 })
        let db = root.appendingPathComponent(accountRecordIdPathName(id) + "/postbox/db/db_sqlite")
        try FileManager.default.createDirectory(at: db.deletingLastPathComponent(), withIntermediateDirectories: true)
        let unavailableDatabase = Data(repeating: 0x55, count: 4096)
        try unavailableDatabase.write(to: db)

        let parameters = EngineValueBoxEncryptionParameters(forceEncryptionIfNoSet: true, key: .init(data: Data(count: 32))!, salt: .init(data: Data(count: 16))!, sessionStorage: true)
        let networkArguments = NetworkInitializationArguments(apiId: 1, apiHash: "", languagesCategory: "ios", appVersion: "", voipMaxLayer: 0, voipVersions: [], appData: .never(), externalRequestVerificationStream: .never(), externalRecaptchaRequestVerification: { _, _ in .never() }, autolockDeadine: .never(), encryptionProvider: UnusedEncryptionProvider(), deviceModelName: nil, useBetaFeatures: false, isICloudEnabled: false)
        let index = root.appendingPathComponent("accounts-metadata/atomic-state")
        let originalIndex = try Data(contentsOf: index)

        let result = self.expectation(description: "open reports retryable account storage failure")
        let disposable = accountWithId(accountManager: fixture.accountManager, networkArguments: networkArguments, id: id, encryptionParameters: parameters, supplementary: false, isSupportUser: false, rootPath: root.path, beginWithTestingEnvironment: false, backupData: nil, auxiliaryMethods: StateSyncFixture.makeAuxiliaryMethods()).start(next: { value in
            defer { result.fulfill() }
            guard case .storageUnavailable = value else {
                XCTFail("Expected storageUnavailable, got \(value)")
                return
            }
        })
        defer { disposable.dispose() }
        self.wait(for: [result], timeout: 10.0)
        XCTAssertEqual(try Data(contentsOf: db), unavailableDatabase)
        XCTAssertEqual(try Data(contentsOf: index), originalIndex)
    }

    func testMigrationAndAuthenticatedReadsNeverFallBackToPlaintext() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("atomic-state")
        let encrypted = url.appendingPathExtension("enc")
        let payload = Data("legacy session index".utf8)
        let key = Data(repeating: 42, count: 32)
        let salt = Data(repeating: 83, count: 16)
        let file = SessionStorageFile(path: url.path, key: key, salt: salt, purpose: "atomic-state")
        try payload.write(to: url)
        try file.migrate()
        XCTAssertEqual(try file.load(), payload)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        XCTAssertNotEqual(try Data(contentsOf: encrypted), payload)

        try payload.write(to: url)
        let tokenURL = directory.appendingPathComponent("login-tokens")
        try FileManager.default.copyItem(at: encrypted, to: tokenURL.appendingPathExtension("enc"))
        let tokens = SessionStorageFile(path: tokenURL.path, key: key, salt: salt, purpose: "login-tokens")
        XCTAssertThrowsError(try tokens.load())
        try Data("invalid envelope".utf8).write(to: encrypted)
        XCTAssertThrowsError(try file.load())
        XCTAssertThrowsError(try file.migrate())
        XCTAssertEqual(try Data(contentsOf: url), payload)
    }
}
