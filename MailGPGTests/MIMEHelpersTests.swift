// MIMEHelpersTests.swift
// MailGPGTests

import XCTest
@testable import MailGPG

final class MIMEHelpersTests: XCTestCase {

    let svc = GPGServiceImpl()

    // MARK: - lineEnding

    func testLineEnding_LF() {
        XCTAssertEqual(svc.lineEnding(in: "From: a\nTo: b\n"), "\n")
    }

    func testLineEnding_CRLF() {
        XCTAssertEqual(svc.lineEnding(in: "From: a\r\nTo: b\r\n"), "\r\n")
    }

    func testLineEnding_emptyString() {
        // No line endings → defaults to LF
        XCTAssertEqual(svc.lineEnding(in: ""), "\n")
    }

    // MARK: - splitMessage

    func testSplitMessage_LFSeparator() {
        let msg = "From: a\nTo: b\n\nHello body"
        let (headers, body) = svc.splitMessage(msg.data(using: .utf8)!)
        XCTAssertEqual(headers, "From: a\nTo: b")
        XCTAssertEqual(String(data: body, encoding: .utf8), "Hello body")
    }

    func testSplitMessage_CRLFSeparator() {
        let msg = "From: a\r\nTo: b\r\n\r\nHello body"
        let (headers, body) = svc.splitMessage(msg.data(using: .utf8)!)
        XCTAssertEqual(headers, "From: a\r\nTo: b")
        XCTAssertEqual(String(data: body, encoding: .utf8), "Hello body")
    }

    /// Critical regression: LF headers must split at \n\n even when the body
    /// contains \r\n\r\n (e.g. quoted text inside a decrypted Mailvelope message).
    /// If we searched for \r\n\r\n first we'd split inside the body, causing
    /// lineEnding() to detect CRLF and ultimately crash Mail.app.
    func testSplitMessage_LFHeadersBodyContainsCRLF() {
        let headers = "From: alice@example.com\nContent-Type: text/plain\n"
        let body    = "Hello\r\n\r\nQuoted content\r\n"
        // The real header/body separator is \n\n; the body has \r\n\r\n inside it.
        let data = (headers + "\n" + body).data(using: .utf8)!
        let (parsedHeaders, parsedBody) = svc.splitMessage(data)
        XCTAssertEqual(parsedHeaders, "From: alice@example.com\nContent-Type: text/plain")
        let bodyStr = String(data: parsedBody, encoding: .utf8) ?? ""
        XCTAssert(bodyStr.hasPrefix("Hello"), "Expected body to start with 'Hello', got: \(bodyStr.debugDescription)")
    }

    func testSplitMessage_noSeparator() {
        let msg = "Just a single line with no blank line"
        let data = msg.data(using: .utf8)!
        let (headers, body) = svc.splitMessage(data)
        XCTAssertEqual(headers, msg)
        XCTAssertTrue(body.isEmpty)
    }

    func testSplitMessage_emptyBody() {
        let msg = "From: a\n\n"
        let (headers, body) = svc.splitMessage(msg.data(using: .utf8)!)
        XCTAssertEqual(headers, "From: a")
        XCTAssertTrue(body.isEmpty)
    }

    // MARK: - decodeQuotedPrintable

    func testDecodeQP_softLineBreakCRLF() {
        XCTAssertEqual(svc.decodeQuotedPrintable("Hello=\r\nWorld"), "HelloWorld")
    }

    func testDecodeQP_softLineBreakLF() {
        XCTAssertEqual(svc.decodeQuotedPrintable("Hello=\nWorld"), "HelloWorld")
    }

    func testDecodeQP_hexEncodedASCII() {
        // =41 → 'A', =61 → 'a'
        XCTAssertEqual(svc.decodeQuotedPrintable("=41=61"), "Aa")
    }

    func testDecodeQP_hexEncodedHighByte() {
        // =C3=A9 is UTF-8 for é — must decode the byte pair together, not as separate scalars
        let result = svc.decodeQuotedPrintable("=C3=A9")
        XCTAssertEqual(result, "é")
    }

    func testDecodeQP_passthrough_plainText() {
        let input = "Hello, World! No encoded content here."
        XCTAssertEqual(svc.decodeQuotedPrintable(input), input)
    }

    func testDecodeQP_invalidHexLeftAsIs() {
        // =ZZ is not valid hex → '=' is emitted as-is, 'Z' and 'Z' follow
        let result = svc.decodeQuotedPrintable("A=ZZB")
        XCTAssertEqual(result, "A=ZZB")
    }

    // MARK: - foldedHeaderValue

    func testFoldedHeader_simple() {
        let headers = "From: alice@example.com\nTo: bob@example.com\n"
        XCTAssertEqual(svc.foldedHeaderValue("From", in: headers), "alice@example.com")
        XCTAssertEqual(svc.foldedHeaderValue("To",   in: headers), "bob@example.com")
    }

    func testFoldedHeader_caseInsensitive() {
        let headers = "Content-Type: text/plain; charset=utf-8\n"
        XCTAssertEqual(svc.foldedHeaderValue("content-type",  in: headers), "text/plain; charset=utf-8")
        XCTAssertEqual(svc.foldedHeaderValue("CONTENT-TYPE",  in: headers), "text/plain; charset=utf-8")
    }

    func testFoldedHeader_foldedValue() {
        // Folded (multi-line) header value per RFC 2822 §2.2.3
        let headers = "Content-Type: multipart/signed;\n\tprotocol=\"application/pgp-signature\";\n\tboundary=\"abc123\"\n"
        let val = svc.foldedHeaderValue("Content-Type", in: headers)
        XCTAssertNotNil(val)
        XCTAssert(val!.contains("multipart/signed"),         "val=\(val!)")
        XCTAssert(val!.contains("pgp-signature"),            "val=\(val!)")
        XCTAssert(val!.contains("abc123"),                   "val=\(val!)")
    }

    func testFoldedHeader_missingReturnsNil() {
        let headers = "From: alice@example.com\n"
        XCTAssertNil(svc.foldedHeaderValue("Subject", in: headers))
    }

    func testFoldedHeader_CRLF() {
        let headers = "From: alice@example.com\r\nTo: bob@example.com\r\n"
        XCTAssertEqual(svc.foldedHeaderValue("From", in: headers), "alice@example.com")
    }

    // MARK: - removeHeader

    func testRemoveHeader_simple() {
        let headers = "From: a\nContent-Transfer-Encoding: quoted-printable\nTo: b\n"
        let result  = svc.removeHeader("Content-Transfer-Encoding", from: headers)
        XCTAssertFalse(result.lowercased().contains("content-transfer-encoding"))
        XCTAssert(result.contains("From: a"))
        XCTAssert(result.contains("To: b"))
    }

    func testRemoveHeader_withContinuationLines() {
        let headers = "From: a\nContent-Type: multipart/signed;\n\tprotocol=\"pgp\";\n\tboundary=\"abc\"\nTo: b\n"
        let result  = svc.removeHeader("Content-Type", from: headers)
        XCTAssertFalse(result.lowercased().contains("content-type"))
        XCTAssertFalse(result.contains("protocol"))
        XCTAssertFalse(result.contains("boundary"))
        XCTAssert(result.contains("From: a"))
        XCTAssert(result.contains("To: b"))
    }

    func testRemoveHeader_notPresent_unchanged() {
        let headers = "From: a\nTo: b\n"
        let result  = svc.removeHeader("Subject", from: headers)
        XCTAssert(result.contains("From: a"))
        XCTAssert(result.contains("To: b"))
    }

    func testRemoveHeader_preservesCRLF() {
        let headers = "From: a\r\nContent-Transfer-Encoding: 7bit\r\nTo: b\r\n"
        let result  = svc.removeHeader("Content-Transfer-Encoding", from: headers)
        XCTAssert(result.contains("\r\n"),                                          "should keep CRLF")
        XCTAssertFalse(result.lowercased().contains("content-transfer-encoding"))
    }

    // MARK: - setHeader

    func testSetHeader_replace() {
        let headers = "From: a\nContent-Type: text/plain\nTo: b\n"
        let result  = svc.setHeader("Content-Type", to: "text/html; charset=utf-8", in: headers)
        XCTAssert(result.contains("Content-Type: text/html; charset=utf-8"))
        XCTAssertFalse(result.contains("text/plain"))
    }

    func testSetHeader_append() {
        let headers = "From: a\nTo: b\n"
        let result  = svc.setHeader("Subject", to: "Hello", in: headers)
        XCTAssert(result.contains("Subject: Hello"))
        XCTAssert(result.contains("From: a"))
    }

    func testSetHeader_replaceDropsContinuationLines() {
        let headers = "From: a\nContent-Type: multipart/signed;\n\tprotocol=\"pgp\"\nTo: b\n"
        let result  = svc.setHeader("Content-Type", to: "text/plain", in: headers)
        XCTAssert(result.contains("Content-Type: text/plain"))
        XCTAssertFalse(result.contains("protocol"))
    }

    func testSetHeader_preservesLFStyle() {
        let result = svc.setHeader("Subject", to: "Hi", in: "From: a\nTo: b\n")
        XCTAssertFalse(result.contains("\r\n"))
    }

    func testSetHeader_preservesCRLFStyle() {
        let result = svc.setHeader("Subject", to: "Hi", in: "From: a\r\nTo: b\r\n")
        XCTAssert(result.contains("\r\n"))
    }

    func testPartitionedArmorNeedsAMessageBody() {
        let armor = "-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----"
        let base64 = Data(armor.utf8).base64EncodedString(options: .lineLength64Characters)
        let header = "Content-Type: multipart/mixed;\r\n boundary = \"outer;1\"\r\n\r\n--outer;1\r\n"
        let text = "Content-Type: text/plain\r\nContent-Transfer-Encoding: BASE64\r\n\r\n\(base64)"
        let file = "Content-Type: application/octet-stream; name=PGPexch.htm.pgp\r\n\r\n\(base64)"
        let footer = "\r\n--outer;1--\r\n"
        let message = Data((header + text + "\r\n--outer;1\r\n" + file + footer).utf8)
        XCTAssertEqual(IncomingPGP.classify(message), .encrypted)
        XCTAssertEqual(svc.extractPGPPayload(from: message), Data(armor.utf8))

        for attachment in [file, "Content-Disposition: attachment\r\n" + text,
                           "Content-Disposition: inline; filename*=UTF-8''file.txt\r\n" + text,
                           "Content-Type: text/plain; name=note.txt\r\n\r\n" + armor] {
            let readable = header + "Content-Type: text/plain\r\n\r\nHi\r\n--outer;1\r\n" + attachment + footer
            XCTAssertNil(IncomingPGP.classify(Data(readable.utf8)))
        }
        XCTAssertNil(IncomingPGP.classify(Data("Subject: Hello\n\nOrdinary mail".utf8)))
        XCTAssertNil(IncomingPGP.classify(Data("Subject: Hello\n\n\(base64)".utf8)))
        XCTAssertEqual(IncomingPGP.classify(Data("From: a\n\n\(armor)".utf8)), .encrypted)
    }

    func testSignedMessageQuotingArmorIsVerified() {
        let message = """
            Content-Type: multipart/signed; protocol="application/pgp-signature"; boundary=b

            --b
            Content-Type: text/plain

            -----BEGIN PGP MESSAGE-----
            quoted
            -----END PGP MESSAGE-----
            --b--
            """
        XCTAssertEqual(IncomingPGP.classify(Data(message.utf8)), .signed)
    }

    func testGatewayEncodingsPreserveBinaryCiphertext() {
        let binary = Data([0, 255, 128, 61, 13, 10, 32])
        for (cte, encoded) in [("base64", binary.base64EncodedString()), ("quoted-printable", "=00=FF=\n=80=3D=0D=0A=20")] {
            let body = "--B\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: \(cte)\n\n\(encoded)\n--B\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n--B--"
            for type in ["multipart/encrypted; protocol=\"application/pgp-encrypted\"", "multipart/mixed"] {
                let message = Data("Content-Type: \(type); boundary=B\n\n\(body)".utf8)
                XCTAssertEqual(IncomingPGP.classify(message), .encrypted)
                XCTAssertEqual(svc.extractPGPPayload(from: message), binary)
            }
        }
    }

    func testReorderedCiphertextWithExtraPart() {
        let message = """
            Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="b"

            --b
            Content-Type: application/octet-stream

            ciphertext
            --b
            Content-Type: text/plain

            gateway note
            --b
            Content-Type: application/pgp-encrypted

            Version: 1
            --b--
            """
        XCTAssertEqual(svc.extractPGPPayload(from: Data(message.utf8)), Data("ciphertext".utf8))
    }

    func testAmbiguousCiphertextIsNotSelected() {
        let part = "--b\nContent-Type: application/octet-stream\n\nbytes\n"
        let header = "Content-Type: multipart/encrypted; boundary=b\n\n"
        XCTAssertNil(IncomingPGP.encryptedContent(in: Data((header + part + part + "--b--").utf8)))
    }

    // MARK: - extractPGPPayload

    func testExtractPGPPayload_multipartEncrypted() {
        let ciphertext = "-----BEGIN PGP MESSAGE-----\nhEwDAAAAAAAAAAA\n-----END PGP MESSAGE-----"
        let msg = """
            From: alice@example.com
            Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="BOUND"

            --BOUND
            Content-Type: application/pgp-encrypted
            Content-Disposition: attachment

            Version: 1

            --BOUND
            Content-Type: application/octet-stream; name="encrypted.asc"
            Content-Disposition: inline; filename="encrypted.asc"

            \(ciphertext)
            --BOUND--
            """
        let result = svc.extractPGPPayload(from: msg.data(using: .utf8)!)
        let str = String(data: result, encoding: .utf8) ?? ""
        XCTAssert(str.contains("-----BEGIN PGP MESSAGE-----"), "str=\(str)")
        XCTAssert(str.contains("-----END PGP MESSAGE-----"),   "str=\(str)")
    }

    func testExtractPGPPayload_unquotedBoundary() {
        // boundary= without quotes
        let ciphertext = "-----BEGIN PGP MESSAGE-----\nhEwD\n-----END PGP MESSAGE-----"
        let msg = """
            Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary=BOUND2

            --BOUND2
            Content-Type: application/pgp-encrypted

            Version: 1

            --BOUND2
            Content-Type: application/octet-stream

            \(ciphertext)
            --BOUND2--
            """
        let result = svc.extractPGPPayload(from: msg.data(using: .utf8)!)
        let str = String(data: result, encoding: .utf8) ?? ""
        XCTAssert(str.contains("-----BEGIN PGP MESSAGE-----"), "str=\(str)")
    }

    func testExtractPGPPayload_inlinePGP() {
        let msg = "From: alice@example.com\n\n-----BEGIN PGP MESSAGE-----\nhEwD\n-----END PGP MESSAGE-----\n"
        let result = svc.extractPGPPayload(from: msg.data(using: .utf8)!)
        let str = String(data: result, encoding: .utf8) ?? ""
        XCTAssert(str.hasPrefix("-----BEGIN PGP MESSAGE-----"), "str=\(str)")
        XCTAssert(str.contains("-----END PGP MESSAGE-----"),   "str=\(str)")
    }

    func testExtractPGPPayload_multipartAlternativeQuotedPrintable() {
        let msg = """
            From: sender@example.invalid
            To: recipient@example.invalid
            Subject: Inline QP test
            Content-Type: multipart/alternative; boundary="BOUND"

            --BOUND
            Content-Transfer-Encoding: quoted-printable
            Content-Type: text/plain; charset=utf-8

            Intro text

            -----BEGIN PGP MESSAGE-----

            =
            wV4DTESTPAYLOADONE=
            123
            FINALPAYLOAD=3D=3D
            =3DABCD
            -----END PGP MESSAGE-----

            Outro text
            --BOUND
            Content-Type: text/html; charset=utf-8

            <p>HTML copy</p>
            --BOUND--
            """
        let result = svc.extractPGPPayload(from: msg.data(using: .utf8)!)
        let str = String(data: result, encoding: .utf8) ?? ""
        XCTAssert(str.hasPrefix("-----BEGIN PGP MESSAGE-----"), "str=\(str.prefix(80))")
        XCTAssert(str.contains("-----END PGP MESSAGE-----"), "str=\(str.suffix(80))")
        XCTAssertFalse(str.contains("=3D"), "QP escapes should be decoded; str=\(str)")
        XCTAssertFalse(str.contains("Intro text"), "surrounding prose must not be in payload; str=\(str)")
        XCTAssertFalse(str.contains("Outro text"), "surrounding prose must not be in payload; str=\(str)")
    }

    func testExtractPGPPayload_base64TextPlainPart() {
        let armor = "-----BEGIN PGP MESSAGE-----\nhEwD\n-----END PGP MESSAGE-----\n"
        let encoded = Data(armor.utf8).base64EncodedString()
        let msg = """
            Content-Type: multipart/alternative; boundary="BOUND"

            --BOUND
            Content-Type: text/plain; charset=utf-8
            Content-Transfer-Encoding: base64

            \(encoded)
            --BOUND--
            """
        let result = svc.extractPGPPayload(from: msg.data(using: .utf8)!)
        let str = String(data: result, encoding: .utf8) ?? ""
        XCTAssertTrue(str.contains("-----BEGIN PGP MESSAGE-----"), "str=\(str)")
        XCTAssertTrue(str.contains("-----END PGP MESSAGE-----"), "str=\(str)")
    }

    func testExtractPGPPayload_plainMessage_returnsOriginal() {
        let msg  = "From: alice@example.com\n\nHello, no PGP here."
        let data = msg.data(using: .utf8)!
        XCTAssertEqual(svc.extractPGPPayload(from: data), data)
    }

    // MARK: - buildInnerMIMEEntity

    func testBuildInnerMIMEEntity_basic() {
        let headers = "From: a\nContent-Type: text/plain; charset=utf-8\n"
        let body    = "Hello, World!".data(using: .utf8)!
        let str     = String(data: svc.buildInnerMIMEEntity(rawHeaders: headers, body: body), encoding: .utf8) ?? ""
        XCTAssert(str.hasPrefix("Content-Type: text/plain; charset=utf-8"), "str=\(str)")
        XCTAssert(str.contains("\r\n\r\n"), "inner entity must use CRLF blank line; str=\(str)")
        XCTAssert(str.hasSuffix("Hello, World!"))
    }

    func testBuildInnerMIMEEntity_includesCTE() {
        let headers = "Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n"
        let str     = String(data: svc.buildInnerMIMEEntity(rawHeaders: headers, body: "Hi".data(using: .utf8)!), encoding: .utf8) ?? ""
        XCTAssert(str.contains("Content-Transfer-Encoding: quoted-printable"))
    }

    func testBuildInnerMIMEEntity_defaultsToTextPlain() {
        // No Content-Type in outer headers
        let headers = "From: a\n"
        let str     = String(data: svc.buildInnerMIMEEntity(rawHeaders: headers, body: "Hi".data(using: .utf8)!), encoding: .utf8) ?? ""
        XCTAssert(str.contains("Content-Type: text/plain; charset=utf-8"))
    }

    // MARK: - buildSignedPart

    func testSignedCSVPreservesBytesAcrossSMTP() throws {
        let csv = String(repeating: "1,Gr=C3=BC=C3=9Fe=0D\n", count: 51)
        let payload = "Content-Type: text/csv;\n\tname=\"data.csv\"\nContent-Disposition: inline\nContent-Transfer-Encoding: quoted-printable\n\n" + csv
        let headers = "From: test@example.invalid\nContent-Type: multipart/mixed; boundary=B"
        let part = svc.buildSignedPart(rawHeaders: headers, body: Data(("--B\n" + payload + "\n--B--\n").utf8))
        XCTAssertFalse(part.contains(13))
        for data in [part, SignedMessage.canonical(part)] {
            let file = try XCTUnwrap(MIMEBoundary.parts(in: svc.splitMessage(data).body, boundary: "B").first)
            let (fields, encoded) = svc.splitMessage(file)
            XCTAssertEqual(svc.foldedHeaderValue("content-transfer-encoding", in: fields), "base64")
            XCTAssertTrue(String(decoding: encoded, as: UTF8.self).components(separatedBy: "\n")
                .allSatisfy { $0.trimmingCharacters(in: .newlines).count <= 76 })
            XCTAssertEqual(Data(base64Encoded: encoded, options: .ignoreUnknownCharacters),
                           Data(String(repeating: "1,Grüße\r\n", count: 51).utf8))
        }
    }

    func testSignedNestedTXTWithSoftBreakAndNonUTF8Byte() {
        let headers = "From: test@example.invalid\r\nContent-Type: multipart/mixed; boundary=outer"
        let prefix = "pre\r\n--outer\r\nContent-Type: multipart/mixed; boundary=\"inner\"\r\n\r\n--inner\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=test.txt\r\nContent-Transfer-Encoding: "
        let suffix = "\r\n--inner--\r\n\r\n--outer--\r\npost"
        let body = prefix + "quoted-printable\r\n\r\nA=\r\n=FF\r\nB" + suffix
        let expected = prefix + "base64\r\n\r\n" + Data([65, 255, 13, 10, 66]).base64EncodedString() + suffix
        let part = svc.buildSignedPart(rawHeaders: headers, body: Data(body.utf8))
        XCTAssertEqual(svc.splitMessage(part).body, Data(expected.utf8))
    }

    func testSigningLeavesTextBase64AndExistingSignaturesUntouched() {
        let headers = "Content-Type: multipart/mixed; boundary=B"
        let text = "Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\nBody=0D\n"
        let file = "Content-Disposition: attachment\nContent-Transfer-Encoding: base64\n\nQUJD"
        let signed = "Content-Type: multipart/signed; boundary=S\n\n--S\nContent-Disposition: attachment\n" + text + "\n--S--"
        let body = Data(("--B\n" + text + "\n--B\n" + file + "\n--B\n" + signed + "\n--B--").utf8)
        XCTAssertEqual(svc.splitMessage(svc.buildSignedPart(rawHeaders: headers, body: body)).body, body)
    }

    func testBuildSignedPart_inheritsLFLineEnding() {
        let headers = "From: a\nContent-Type: text/plain\n"
        let result  = String(decoding: svc.buildSignedPart(rawHeaders: headers, body: "Hi".data(using: .utf8)!), as: UTF8.self)
        XCTAssertFalse(result.contains("\r\n"), "LF message must produce LF signed part; result=\(result.debugDescription)")
    }

    func testBuildSignedPart_inheritsCRLFLineEnding() {
        let headers = "From: a\r\nContent-Type: text/plain\r\n"
        let result  = String(decoding: svc.buildSignedPart(rawHeaders: headers, body: "Hi".data(using: .utf8)!), as: UTF8.self)
        XCTAssert(result.contains("\r\n"))
    }

    func testBuildSignedPart_startsWithContentType() {
        // RFC 3156 §5: signed content starts with Content-Type header, not envelope headers
        let headers = "From: a\nContent-Type: text/plain; charset=utf-8\n"
        let result  = String(decoding: svc.buildSignedPart(rawHeaders: headers, body: "Body".data(using: .utf8)!), as: UTF8.self)
        XCTAssert(result.hasPrefix("Content-Type:"), "result=\(result.debugDescription)")
    }

    func testBuildSignedPart_hasBlankLineBeforeBody() {
        let headers = "From: a\nContent-Type: text/plain\n"
        let result  = String(decoding: svc.buildSignedPart(rawHeaders: headers, body: "TheBody".data(using: .utf8)!), as: UTF8.self)
        XCTAssert(result.contains("\n\nTheBody"), "result=\(result.debugDescription)")
    }

    // MARK: - reconstructDecryptedMessage

    func testReconstructDecryptedMessage_bodyOnly() {
        let original  = "From: alice@example.com\nContent-Type: multipart/encrypted; boundary=\"X\"\n\n--X"
        let plaintext = "Plain decrypted body."
        let result    = String(data: svc.reconstructDecryptedMessage(
            original:  original.data(using: .utf8)!,
            plaintext: plaintext.data(using: .utf8)!
        ), encoding: .utf8) ?? ""
        XCTAssert(result.contains("From: alice@example.com"))
        XCTAssert(result.lowercased().contains("content-type: text/plain"), "result=\(result)")
        XCTAssert(result.contains("Plain decrypted body."))
    }

    func testReconstructDecryptedMessage_innerMIMEEntity() {
        // Thunderbird-style: decrypted payload is itself a MIME entity
        let original  = "From: alice@example.com\nContent-Type: multipart/encrypted; boundary=\"X\"\n\n--X"
        let plaintext = "Content-Type: text/html; charset=utf-8\n\n<p>Hello</p>"
        let result    = String(data: svc.reconstructDecryptedMessage(
            original:  original.data(using: .utf8)!,
            plaintext: plaintext.data(using: .utf8)!
        ), encoding: .utf8) ?? ""
        XCTAssert(result.contains("From: alice@example.com"))
        XCTAssert(result.lowercased().contains("content-type: text/html"), "result=\(result)")
        XCTAssert(result.contains("<p>Hello</p>"))
    }

    func testReconstructDecryptedMessage_innerSubjectOverridesOuter() {
        let original  = "From: alice@example.com\nSubject: Outer Subject\nContent-Type: multipart/encrypted; boundary=\"X\"\n\n--X"
        let plaintext = "Content-Type: text/plain\nSubject: Inner Secret Subject\n\nSecret"
        let result    = String(data: svc.reconstructDecryptedMessage(
            original:  original.data(using: .utf8)!,
            plaintext: plaintext.data(using: .utf8)!
        ), encoding: .utf8) ?? ""
        XCTAssert(result.contains("Subject: Inner Secret Subject"),   "result=\(result)")
        XCTAssertFalse(result.contains("Subject: Outer Subject"),     "outer subject must be replaced; result=\(result)")
    }

    func testReconstructDecryptedMessage_normalizesCRLFBodyToLF() {
        // If outer headers use LF but GPG outputs CRLF plaintext, the body should
        // be normalised to LF so splitMessage() doesn't false-split on \r\n\r\n later.
        let original  = "From: a\nContent-Type: multipart/encrypted; boundary=\"X\"\n\n--X"
        let plaintext = "Hello\r\nWorld"
        let result    = String(data: svc.reconstructDecryptedMessage(
            original:  original.data(using: .utf8)!,
            plaintext: plaintext.data(using: .utf8)!
        ), encoding: .utf8) ?? ""
        // Body portion should not contain \r\n since outer headers are LF
        let bodyStart = result.range(of: "\n\n").map { result[$0.upperBound...] }.map(String.init) ?? result
        XCTAssertFalse(bodyStart.contains("\r\n"), "CRLF body not normalised; body=\(bodyStart.debugDescription)")
    }

    // MARK: - reconstructDecryptedMessage (inline PGP)

    func testReconstructDecryptedMessage_inlinePGPPreservesSurroundingText() throws {
        let msg = """
            From: notifications@example.invalid
            To: assigned@example.invalid
            Subject: Re: Inline reply
            Mime-Version: 1.0
            Content-Type: multipart/alternative;
             boundary="--==_mimepart_test"
            Content-Transfer-Encoding: 7bit

            ----==_mimepart_test
            Content-Type: text/plain;
             charset=UTF-8
            Content-Transfer-Encoding: 7bit

            Someone left a comment

            -----BEGIN PGP MESSAGE-----

            wV4DTESTPAYLOADLINEONE123
            FINALPAYLOAD==
            =ABCD
            -----END PGP MESSAGE-----

            Reply to this message
            ----==_mimepart_test
            Content-Type: text/html;
             charset=UTF-8

            <p>HTML part</p>
            ----==_mimepart_test--
            """
        let result = String(data: svc.reconstructDecryptedMessage(
            original: Data(msg.utf8),
            plaintext: Data("Secret replacement".utf8)
        ), encoding: .utf8) ?? ""
        XCTAssert(result.lowercased().contains("content-type: text/html; charset=utf-8"), "result=\(result)")
        XCTAssertFalse(result.lowercased().contains("multipart/alternative"), "result=\(result)")
        let (_, bodyData) = svc.splitMessage(result.data(using: .utf8)!)
        let body = String(data: bodyData, encoding: .utf8) ?? ""
        XCTAssert(body.contains("Someone left a comment"), "body=\(body)")
        XCTAssert(body.contains("Secret replacement"), "body=\(body)")
        XCTAssert(body.contains("Reply to this message"), "body=\(body)")
        XCTAssertFalse(body.contains("-----BEGIN PGP MESSAGE-----"), "PGP block should be replaced; body=\(body)")
    }

    func testReconstructDecryptedMessage_inlinePGPWithQuotedPrintableUnicode() throws {
        let msg = """
            From: sender@example.invalid
            To: recipient@example.invalid
            Subject: Unicode inline
            Content-Type: multipart/alternative; boundary="UB"

            --UB
            Content-Type: text/plain; charset=utf-8
            Content-Transfer-Encoding: quoted-printable

            Gr=C3=BC=C3=9Fe vor dem Block

            -----BEGIN PGP MESSAGE-----

            TESTPAYLOAD=3D=3D
            =3DCRC
            -----END PGP MESSAGE-----

            Tsch=C3=BC=C3=9F nach dem Block
            --UB--
            """
        let result = String(data: svc.reconstructDecryptedMessage(
            original: Data(msg.utf8),
            plaintext: Data("Entschlüsselter Inhalt".utf8)
        ), encoding: .utf8) ?? ""
        let (_, bodyData) = svc.splitMessage(result.data(using: .utf8)!)
        let body = String(data: bodyData, encoding: .utf8) ?? ""
        XCTAssert(body.contains("Grüße vor dem Block"), "body=\(body)")
        XCTAssert(body.contains("Entschlüsselter Inhalt"), "body=\(body)")
        XCTAssert(body.contains("Tschüß nach dem Block"), "body=\(body)")
        XCTAssertFalse(body.contains("=C3=BC"), "QP escapes should be decoded; body=\(body)")
        XCTAssertFalse(body.contains("-----BEGIN PGP MESSAGE-----"), "body=\(body)")
    }
}

final class DecodeCacheTests: XCTestCase {
    func testTimeoutSharesWorkAndKeepsLateResult() throws {
        let cache = DecodeCache<Int>()
        let release = DispatchSemaphore(value: 0)
        XCTAssertThrowsError(try cache.decode(key: "a", timeout: 0.2) { finish in
            DispatchQueue.global().async {
                release.wait()
                finish(42)
            }
        })
        release.signal()
        XCTAssertEqual(try cache.decode(key: "a", timeout: 1) { _ in
            XCTFail("Started duplicate work")
        }, 42)
    }

    func testEvictionAndInvalidation() throws {
        let cache = DecodeCache<Int>(limit: 2)
        cache.store(1, for: "a")
        cache.store(2, for: "b")
        cache.store(3, for: "c")
        XCTAssertNil(cache.value(for: "a"))
        XCTAssertEqual(cache.value(for: "c"), 3)
        XCTAssertEqual(try cache.decode(key: "a", timeout: 1) { $0(4) }, 4)
        cache.removeAll()
        XCTAssertNil(cache.value(for: "c"))
        XCTAssertEqual(try cache.decode(key: "c", timeout: 1) { $0(5) }, 5)
    }

    func testFailedDecodeCanRetryAndFirstCallbackWins() throws {
        let cache = DecodeCache<Int>()
        XCTAssertNil(try cache.decode(key: "a", timeout: 1) { $0(nil) })
        XCTAssertEqual(try cache.decode(key: "a", timeout: 1) { finish in
            finish(7)
            finish(8)
        }, 7)
    }
}

extension MIMEHelpersTests {
    func testReconstructMixedLineEndingsPreservesAttachmentAndFoldedHeaders() {
        let outer = Data("From: a\nSubject: Outer\nContent-Type: multipart/encrypted\n\nwrapper".utf8)
        let body = "--B\r\nContent-Type: text/plain\r\n\r\nHello\r\n--B\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=test.csv\r\nContent-Transfer-Encoding: base64\r\n\r\nYSxiCg==\r\n--B--"
        let inner = Data(("Content-Type: multipart/mixed;\n\tboundary=\"B\"\nSubject: Inner\n Title\n\n" + body).utf8)
        let result = svc.reconstructDecryptedMessage(original: outer, plaintext: inner)
        let (headers, content) = svc.splitMessage(result)
        XCTAssertEqual(svc.foldedHeaderValue("content-type", in: headers), "multipart/mixed; boundary=\"B\"")
        XCTAssertEqual(svc.foldedHeaderValue("subject", in: headers), "Inner Title")
        XCTAssertNil(svc.foldedHeaderValue("content-transfer-encoding", in: headers))
        XCTAssertEqual(content, Data(body.replacingOccurrences(of: "\r\n", with: "\n").utf8))
    }

    func testMixedSeparatorsWithBothOuterLineEndings() {
        for separator in ["\r\n\n", "\n\r\n", "\n\n", "\r\n\r\n"] {
            let (headers, body) = svc.splitMessage(Data(("X: test" + separator + "first\r\n\r\nlast").utf8))
            XCTAssertEqual(headers, "X: test")
            XCTAssertEqual(body, Data("first\r\n\r\nlast".utf8))
        }
    }

    func testExtractArmoredPayloadWithDifferentInnerLineEndings() {
        let armor = "-----BEGIN PGP MESSAGE-----\r\n\r\nYWJj\r\n-----END PGP MESSAGE-----"
        let envelope = "Content-Type: multipart/encrypted;\n boundary=\"B\"\n\n--B\nVersion: 1\n\n--B\nContent-Type: application/octet-stream\n\n"
        XCTAssertEqual(svc.extractPGPPayload(from: Data((envelope + armor + "\n--B--").utf8)), Data(armor.utf8))
    }
}

extension MIMEHelpersTests {
    func testNonUTF8InnerEntityRetainsBytes() {
        let headers = "Content-Type: text/plain; charset=iso-8859-1\nContent-Transfer-Encoding: 8bit"
        let body = Data([0x63, 0x61, 0x66, 0xe9])
        let inner = svc.buildInnerMIMEEntity(rawHeaders: headers, body: body)
        let original = Data("From: a\nContent-Type: multipart/encrypted\n\nwrapper".utf8)
        let message = svc.reconstructDecryptedMessage(original: original, plaintext: inner)
        XCTAssertEqual(svc.splitMessage(message).body, body)
    }
}

extension MIMEHelpersTests {
    private static let inlineArmor = "-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----"

    func testInlineBoundaryAndLiteralText() throws {
        for eol in ["\n", "\r\n"] {
            let input = "Subject: Inline\nContent-Type: text/plain; format=flowed\n\n" +
                "<b>Before & first</b>\n\(Self.inlineArmor)\nAfter &lt;last&gt;"
            let original = Data(input.replacingOccurrences(of: "\n", with: eol).utf8)
            let result = svc.reconstructDecryptedMessage(original: original, plaintext: Data("A < B & C\nÜ > D".utf8))
            let (headers, data) = svc.splitMessage(result)
            XCTAssertTrue(headers.contains("Content-Type: text/html; charset=utf-8"))
            XCTAssertFalse(headers.contains("format=flowed"))
            XCTAssertEqual(svc.lineEnding(in: headers), eol)
            let html = String(decoding: data, as: UTF8.self)
            let parts = html.components(separatedBy: "Outside the PGP block")
            XCTAssertEqual(parts.count, 3)
            let middle = try XCTUnwrap(parts.dropFirst().first)
            XCTAssertFalse(html.contains("<b>"))
            let before = try XCTUnwrap(middle.range(of: "&lt;b&gt;Before &amp; first&lt;/b&gt;"))
            let frame = try XCTUnwrap(middle.range(of: "Decrypted PGP message"))
            let inside = try XCTUnwrap(middle.range(of: "A &lt; B &amp; C\(eol)Ü &gt; D"))
            XCTAssertLessThan(before.upperBound, frame.lowerBound)
            XCTAssertLessThan(frame.upperBound, inside.lowerBound)
            XCTAssertTrue(parts.last?.contains("After &amp;lt;last&amp;gt;") == true)
            XCTAssertFalse(html.contains("BEGIN PGP MESSAGE"))
        }
    }

    func testInlineOnlyStaysPlainWithoutSurroundingWhitespace() {
        let data = Data("Content-Type: text/plain\n\n \n\(Self.inlineArmor)\n\t".utf8)
        XCTAssertEqual(IncomingPGP.classify(data), .encrypted)
        let text = Data("<b>Text only</b> & Grüße".utf8)
        let result = svc.reconstructDecryptedMessage(original: data, plaintext: text)
        let (headers, body) = svc.splitMessage(result)
        XCTAssertTrue(headers.contains("Content-Type: text/plain; charset=utf-8"))
        XCTAssertEqual(body, text)
    }

    func testInlineOneSidedProseAndBase64Alignment() {
        for prefix in ["", "A", "AB", "ABC"] {
            let suffix = prefix.isEmpty ? "Footer" : ""
            let encoded = Data((prefix + Self.inlineArmor + suffix).utf8).base64EncodedString()
            let data = Data("Content-Type: text/plain\nContent-Transfer-Encoding: base64\n\n\(encoded)".utf8)
            XCTAssertEqual(IncomingPGP.classify(data), .mixedInline)
            XCTAssertEqual(svc.extractPGPPayload(from: data), Data(Self.inlineArmor.utf8))
            let result = svc.reconstructDecryptedMessage(original: data, plaintext: Data("Test".utf8))
            let html = String(decoding: svc.splitMessage(result).body, as: UTF8.self)
            XCTAssertEqual(html.components(separatedBy: "Outside the PGP block").count, 2)
            XCTAssertTrue(html.contains("Decrypted PGP message"))
        }
    }
}
