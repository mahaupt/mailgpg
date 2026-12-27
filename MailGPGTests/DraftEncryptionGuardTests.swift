import XCTest
@testable import MailGPG

final class DraftEncryptionGuardTests: XCTestCase {
    @MainActor
    func testReopenAndResaveWithNewIdentifiers() throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let first = DraftEncryptionGuard(defaults: defaults)
        let a = UUID()
        first.observe(context: a, headers: ["Message-ID": ["<first@test>"],
                                            "X-Universally-Unique-Identifier": ["stable"]],
                      encrypted: true, saving: true)
        first.end(context: a)
        XCTAssertFalse(first.blocksSend(context: a, shouldEncrypt: false))

        let reopened = DraftEncryptionGuard(defaults: defaults)
        let b = UUID()
        reopened.observe(context: b, headers: ["message-id": [" <first@test> "]],
                         encrypted: false, saving: false)
        XCTAssertTrue(reopened.blocksSend(context: b, shouldEncrypt: false))
        XCTAssertFalse(reopened.blocksSend(context: b, shouldEncrypt: true))
        reopened.observe(context: b, headers: ["Message-Id": ["<second@test>"]],
                         encrypted: false, saving: true)
        reopened.end(context: b)

        for headers in [["message-id": ["<second@test>"]], ["x-universally-unique-identifier": ["stable"]]] {
            let next = DraftEncryptionGuard(defaults: defaults)
            let c = UUID()
            next.observe(context: c, headers: headers, encrypted: false, saving: false)
            XCTAssertTrue(next.blocksSend(context: c, shouldEncrypt: false))
        }
    }

    @MainActor
    func testUnknownDraftAndConcurrentWindows() throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let guardState = DraftEncryptionGuard(defaults: defaults)
        let a = UUID(), b = UUID()
        guardState.observe(context: a, headers: nil, encrypted: true, saving: false)
        guardState.observe(context: a, headers: ["Message-ID": [""]], encrypted: false, saving: true)
        guardState.observe(context: b, headers: ["Message-ID": [""]], encrypted: false, saving: true)
        XCTAssertTrue(guardState.blocksSend(context: a, shouldEncrypt: false))
        XCTAssertFalse(guardState.blocksSend(context: b, shouldEncrypt: false))
    }
}

extension DraftEncryptionGuardTests {
    @MainActor
    func testRawUUIDFallbackOnlyMatchesHeaders() throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let guardState = DraftEncryptionGuard(defaults: defaults)
        let id = UUID().uuidString
        guardState.observe(context: UUID(), headers: ["X-Universally-Unique-Identifier": [id]],
                           encrypted: true, saving: true)
        let header = "X-Universally-Unique-Identifier: \(id.lowercased())"
        let mail = Data(("From: a\r\n" + header + "\r\n\r\nbody").utf8)
        XCTAssertTrue(guardState.blocksSend(context: UUID(), shouldEncrypt: false, rawMessage: mail))
        XCTAssertFalse(guardState.blocksSend(context: UUID(), shouldEncrypt: true, rawMessage: mail))
        let quoted = Data(("From: a\n\n" + header + "\r\n\r\nbody").utf8)
        XCTAssertFalse(guardState.blocksSend(context: UUID(), shouldEncrypt: false, rawMessage: quoted))
    }
}
