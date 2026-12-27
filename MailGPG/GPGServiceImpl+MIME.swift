// GPGServiceImpl+MIME.swift
// MailGPG (host app only)

import Foundation
import os

extension GPGServiceImpl {

    // MARK: - RFC 2822 / MIME helpers

    /// Decode a quoted-printable encoded string (RFC 2045) into Unicode text.
    func decodeQuotedPrintable(_ s: String) -> String {
        let data = IncomingPGP.quotedPrintable(Data(s.utf8))
        return String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
    }

    /// Split a raw RFC 2822 message into its header block (as String) and body (as Data).
    /// The separator between headers and body is either CRLFCRLF or LFLF.
    func splitMessage(_ data: Data) -> (headers: String, body: Data) {
        if let r = MIMEBoundary.separator(in: data) {
            return (String(data: data[..<r.lowerBound], encoding: .utf8) ?? "",
                    Data(data[r.upperBound...]))
        }
        return (String(data: data, encoding: .utf8) ?? "", Data())
    }

    /// Detect whether a string uses CRLF or LF line endings.
    func lineEnding(in text: String) -> String {
        text.contains("\r\n") ? "\r\n" : "\n"
    }

    /// Split a header block into lines, stripping any trailing CR from each line.
    private func headerLines(from headers: String) -> [String] {
        // Swift treats CRLF as a single Character. Normalize before splitting.
        headers.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n")
    }

    /// Remove a named header (and any folded continuation lines) from a header block.
    /// Preserves the original line ending style.
    func removeHeader(_ name: String, from headers: String) -> String {
        let eol = lineEnding(in: headers)
        let lines = headerLines(from: headers)
        let prefix = name.lowercased() + ":"
        var out: [String] = []
        var skipping = false
        for line in lines {
            if line.lowercased().hasPrefix(prefix) {
                skipping = true
            } else if skipping && (line.hasPrefix(" ") || line.hasPrefix("\t")) {
                // continuation of the removed header — skip
            } else {
                skipping = false
                out.append(line)
            }
        }
        return out.joined(separator: eol)
    }

    /// Replace (or append) a named header in a block of RFC 2822 headers.
    /// Handles folded (multi-line) header values by skipping continuation lines.
    /// Preserves the original line ending style.
    func setHeader(_ name: String, to value: String, in headers: String) -> String {
        let eol = lineEnding(in: headers)
        let lines = headerLines(from: headers)
        let prefix = name.lowercased() + ":"
        var out: [String] = []
        var replaced = false
        var skipContinuation = false

        for line in lines {
            if line.lowercased().hasPrefix(prefix) {
                if !replaced {
                    out.append("\(name): \(value)")
                    replaced = true
                }
                skipContinuation = true
            } else if skipContinuation && (line.hasPrefix(" ") || line.hasPrefix("\t")) {
                // fold continuation of the header we just replaced — drop it
            } else {
                skipContinuation = false
                out.append(line)
            }
        }
        if !replaced { out.append("\(name): \(value)") }
        return out.joined(separator: eol)
    }

    // MARK: - PGP/MIME builders (RFC 3156)

    /// Build a self-contained inner MIME entity from the original message's
    /// Content-Type (+ Content-Transfer-Encoding) and body. This is what gets
    /// encrypted — so when the recipient decrypts, the output starts with MIME
    /// headers and can be parsed correctly. Without this, multipart/alternative
    /// bodies (text + html) lose their Content-Type wrapper and recipients see
    /// raw MIME boundary text.
    func buildInnerMIMEEntity(rawHeaders: String, body: Data) -> Data {
        let origCT  = foldedHeaderValue("content-type", in: rawHeaders)
                   ?? "text/plain; charset=utf-8"
        let origCTE = foldedHeaderValue("content-transfer-encoding", in: rawHeaders)

        var entity = "Content-Type: \(origCT)\r\n"
        if let cte = origCTE {
            entity += "Content-Transfer-Encoding: \(cte)\r\n"
        }
        entity += "\r\n"
        return Data(entity.utf8) + body
    }

    /// Build the first MIME body part for a multipart/signed message — the content
    /// that gets signed with `gpg --detach-sign`. RFC 3156 §5: the signature covers
    /// the complete first MIME part (headers + blank line + body), not just the body.
    func buildSignedPart(rawHeaders: String, body: Data) -> Data {
        let eol = lineEnding(in: rawHeaders)
        let origCT  = foldedHeaderValue("content-type", in: rawHeaders)
                   ?? "text/plain; charset=utf-8"
        let origCTE = foldedHeaderValue("content-transfer-encoding", in: rawHeaders)
        var part = "Content-Type: \(origCT)" + eol
        if let cte = origCTE {
            part += "Content-Transfer-Encoding: \(cte)" + eol
        }
        let safeBody = prepareSignedAttachments(in: body, contentType: origCT)
        return Data((part + eol).utf8) + safeBody
    }

    /// Mail can encode CRLF as "=0D" followed by a local LF. Signing and SMTP
    /// turn that LF into CRLF, so a receiver would decode two CR bytes.
    /// Preserve the original file bytes before canonicalizing the signed part.
    private func prepareSignedAttachments(in body: Data, contentType: String, depth: Int = 0) -> Data {
        let type = contentType.prefix { $0 != ";" }.trimmingCharacters(in: .whitespaces).lowercased()
        guard depth < 16, type.hasPrefix("multipart/"),
              type != "multipart/signed", type != "multipart/encrypted",
              let boundary = IncomingPGP.parameter("boundary", in: contentType) else { return body }

        // Keep delimiters, preamble, epilogue and unchanged siblings byte-for-byte.
        var result = Data()
        var cursor = body.startIndex
        for part in MIMEBoundary.parts(in: body, boundary: boundary) {
            guard let separator = MIMEBoundary.separator(in: part),
                  let headers = String(data: part[..<separator.lowerBound], encoding: .utf8) else { continue }
            let payload = part[separator.upperBound...]
            let partType = foldedHeaderValue("content-type", in: headers) ?? "text/plain"
            let encoding = foldedHeaderValue("content-transfer-encoding", in: headers)?.lowercased()
            let replacement: Data
            if partType.lowercased().hasPrefix("multipart/") {
                let nested = prepareSignedAttachments(in: payload, contentType: partType, depth: depth + 1)
                guard nested != payload else { continue }
                replacement = part[..<separator.upperBound] + nested
            } else {
                guard encoding == "quoted-printable", IncomingPGP.isFileAttachment(headers, contentType: partType),
                      let text = String(data: payload, encoding: .ascii) else { continue }
                let bytes = IncomingPGP.quotedPrintable(Data(text.utf8))
                let eol = lineEnding(in: headers)
                var options: Data.Base64EncodingOptions = [.lineLength76Characters]
                if eol == "\n" { options.insert(.endLineWithLineFeed) }
                let updated = setHeader("Content-Transfer-Encoding", to: "base64", in: headers)
                replacement = Data(updated.utf8) + part[separator] + bytes.base64EncodedData(options: options)
            }
            result.append(body[cursor..<part.startIndex])
            result.append(replacement)
            cursor = part.endIndex
        }
        guard cursor != body.startIndex else { return body }
        result.append(body[cursor...])
        return result
    }

    func buildSignedMessage(original: Data, signedPart: Data, signature: Data, micalg: String) -> Data {
        let boundary = "MailGPGSig_\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
        let (rawHeaders, _) = splitMessage(original)

        // Detect line ending style from the original message — Mail.app uses LF (\n),
        // not CRLF (\r\n). Returning mismatched line endings crashes Mail's MIME parser.
        let eol = lineEnding(in: rawHeaders)
        let origCTE = foldedHeaderValue("content-transfer-encoding", in: rawHeaders)
        let sigStr  = String(data: signature, encoding: .utf8) ?? ""

        // MEEncodedOutgoingMessage.rawData must be a complete RFC 2822 message.
        // Strategy: start with the original envelope headers and:
        //   1. Replace Content-Type with our multipart/signed type (and new boundary).
        //   2. Remove Content-Transfer-Encoding from the top level (it now lives inside
        //      the first signed sub-part).
        //   3. Strip our internal X-Mailgpg-* headers so they don't appear in the wire msg.
        //   4. Ensure MIME-Version: 1.0 is present.
        var headers = setHeader(
            "Content-Type",
            to: "multipart/signed; micalg=\"\(micalg)\";" +
                " protocol=\"application/pgp-signature\"; boundary=\"\(boundary)\"",
            in: rawHeaders)
        if origCTE != nil {
            headers = removeHeader("content-transfer-encoding", from: headers)
        }
        headers = removeHeader("x-mailgpg-sign",      from: headers)
        headers = removeHeader("x-mailgpg-encrypt",   from: headers)
        headers = removeHeader("x-mailgpg-sessionid", from: headers)
        if foldedHeaderValue("mime-version", in: headers) == nil {
            headers += eol + "MIME-Version: 1.0"
        }

        // Assemble the full RFC 2822 message: updated headers + blank line + MIME body.
        // The signedPart is placed byte-for-byte as the first MIME part — this is the
        // exact content the detached signature was computed over.
        var mime = Data((headers + eol + eol + "--\(boundary)" + eol).utf8)
        mime.append(signedPart)
        let trailer = eol + "--\(boundary)" + eol +
            "Content-Type: application/pgp-signature; name=\"signature.asc\"" + eol +
            "Content-Disposition: attachment; filename=\"signature.asc\"" + eol +
            eol +
            sigStr + eol +
            "--\(boundary)--" + eol

        mime.append(contentsOf: trailer.utf8)
        return mime
    }

    /// Wrap original message in a PGP/MIME multipart/encrypted envelope.
    ///
    /// Structure (RFC 3156 §4):
    ///   Content-Type: multipart/encrypted;
    ///                 protocol="application/pgp-encrypted"
    ///   --BOUNDARY
    ///   Content-Type: application/pgp-encrypted
    ///   Version: 1
    ///   --BOUNDARY
    ///   Content-Type: application/octet-stream
    ///   <encrypted payload>
    ///   --BOUNDARY--
    func buildEncryptedMessage(original: Data, encrypted: Data) -> Data {
        let boundary = "MailGPGEnc_\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
        let (rawHeaders, _) = splitMessage(original)
        let eol = lineEnding(in: rawHeaders)
        let origCTE = foldedHeaderValue("content-transfer-encoding", in: rawHeaders)

        // Mail derives SMTP recipients from this envelope. Preserve Bcc here.
        // Mail removes it from the transmitted message after routing.
        var headers = setHeader(
            "Content-Type",
            to: "multipart/encrypted;" +
                " protocol=\"application/pgp-encrypted\"; boundary=\"\(boundary)\"",
            in: rawHeaders)
        if origCTE != nil {
            headers = removeHeader("content-transfer-encoding", from: headers)
        }
        headers = removeHeader("x-mailgpg-sign",      from: headers)
        headers = removeHeader("x-mailgpg-encrypt",   from: headers)
        headers = removeHeader("x-mailgpg-sessionid", from: headers)
        if foldedHeaderValue("mime-version", in: headers) == nil {
            headers += eol + "MIME-Version: 1.0"
        }

        // Build MIME using Data concatenation to avoid creating multi-MB
        // intermediate String copies (String + on large strings is O(n) per op).
        var result = Data()
        let eolBytes = Data(eol.utf8)
        result.append(Data(headers.utf8))
        result.append(eolBytes)
        result.append(eolBytes)
        result.append(Data("--\(boundary)".utf8)); result.append(eolBytes)
        result.append(Data("Content-Type: application/pgp-encrypted".utf8)); result.append(eolBytes)
        result.append(Data("Content-Disposition: attachment".utf8)); result.append(eolBytes)
        result.append(eolBytes)
        result.append(Data("Version: 1".utf8)); result.append(eolBytes)
        result.append(eolBytes)
        result.append(Data("--\(boundary)".utf8)); result.append(eolBytes)
        result.append(Data("Content-Type: application/octet-stream; name=\"encrypted.asc\"".utf8)); result.append(eolBytes)
        result.append(Data("Content-Disposition: inline; filename=\"encrypted.asc\"".utf8)); result.append(eolBytes)
        result.append(eolBytes)
        result.append(encrypted)
        result.append(eolBytes)
        result.append(Data("--\(boundary)--".utf8)); result.append(eolBytes)
        return result
    }

    /// Extract a header value from a block of RFC 2822 headers, collecting
    /// folded (multi-line) continuation lines.
    func foldedHeaderValue(_ name: String, in headers: String) -> String? {
        IncomingPGP.header(name, in: headers)
    }

    /// Normalize all line endings in text to the given style.
    private func normalizeLineEndings(in text: String, to eol: String) -> String {
        let lf = text.replacingOccurrences(of: "\r\n", with: "\n")
        return eol == "\r\n" ? lf.replacingOccurrences(of: "\n", with: "\r\n") : lf
    }

    func extractPGPPayload(from data: Data) -> Data {
        IncomingPGP.encryptedContent(in: data)?.payload ?? data
    }

    /// Only our fixed markup is rendered. Both the surrounding prose and
    /// GPG output are plain text, even when they look like HTML.
    private func inlineHTML(_ block: IncomingPGP.Inline, plaintext: String) -> String {
        func section(_ text: String, decrypted: Bool) -> String {
            if !decrypted && text.allSatisfy(\.isWhitespace) { return "" }
            let escaped = text.replacingOccurrences(of: "&", with: "&amp;", options: .literal)
                .replacingOccurrences(of: "<", with: "&lt;", options: .literal)
                .replacingOccurrences(of: ">", with: "&gt;", options: .literal)
            let label = decrypted ? "Decrypted PGP message" : "Outside the PGP block"
            let border = decrypted ? "border: 3px solid #1683cf;" : ""
            return """
            <div style="\(border) padding: 12px; margin: 8px 0;">
            <strong>\(label)</strong>
            <div dir="auto" style="white-space: pre-wrap; overflow-wrap: anywhere; margin-top: 6px;">\(escaped)</div>
            </div>
            """
        }
        return """
        <!doctype html><html><head><meta charset="utf-8"></head><body>
        \(section(String(block.before), decrypted: false))
        \(section(plaintext, decrypted: true))
        \(section(String(block.after), decrypted: false))
        </body></html>
        """
    }

    /// Reconstruct a complete RFC 2822 message from the outer encrypted envelope
    /// and the decrypted payload. `MEDecodedMessage` requires a full RFC 2822
    /// message, not just the raw decrypted bytes.
    ///
    /// We handle three cases:
    ///  • Inline PGP: the original message contains a PGP block embedded in a
    ///    text/plain body (possibly inside multipart/alternative). The encrypted
    ///    block is displayed separately from any surrounding prose.
    ///  • Full inner MIME entity (RFC 3156-compliant, used by Thunderbird etc.):
    ///    the decrypted bytes start with MIME headers (e.g. Content-Type:) followed
    ///    by a blank line and the body. We extract those headers and use them.
    ///  • Body-only (used by our own outgoing messages):
    ///    the decrypted bytes are the raw body with no headers. We default to
    ///    text/plain and use the raw bytes as the body.
    func reconstructDecryptedMessage(original: Data, plaintext: Data,
                                     content: IncomingPGP.Content? = nil) -> Data {
        if case .inline(let block) = content ?? IncomingPGP.encryptedContent(in: original) {
            let text = String(decoding: plaintext, as: UTF8.self)
            let envHeaders = splitMessage(original).headers
            let eol = lineEnding(in: envHeaders)
            let mixed = block.hasSurroundingText
            let rewrittenBody = mixed ? inlineHTML(block, plaintext: text) : text
            let type = mixed ? "text/html; charset=utf-8" : "text/plain; charset=utf-8"

            var headers = removeHeader("content-type", from: envHeaders)
            headers = removeHeader("content-transfer-encoding", from: headers)
            headers = removeHeader("x-mailgpg-sessionid", from: headers)
            headers = setHeader("Content-Type", to: type, in: headers)
            headers = setHeader("Content-Transfer-Encoding", to: "8bit", in: headers)
            if foldedHeaderValue("mime-version", in: headers) == nil {
                headers += eol + "MIME-Version: 1.0"
            }
            let normalizedBody = normalizeLineEndings(in: rewrittenBody, to: eol)
            return Data((headers + eol + eol + normalizedBody).utf8)
        }

        // ── multipart/encrypted (RFC 3156) ───────────────────────────────────
        let (outerHeaders, _) = splitMessage(original)
        let eol = lineEnding(in: outerHeaders)

        var contentType = "text/plain; charset=utf-8"
        var contentTransferEncoding: String? = nil
        var subject: String? = nil
        var body = plaintext

        // Check whether the decrypted content is itself a complete MIME entity.
        if let separator = MIMEBoundary.separator(in: plaintext),
           let innerHeaders = String(data: plaintext[..<separator.lowerBound], encoding: .utf8),
           let type = foldedHeaderValue("content-type", in: innerHeaders) {
            contentType = type
            contentTransferEncoding = foldedHeaderValue("content-transfer-encoding", in: innerHeaders)
            subject = foldedHeaderValue("subject", in: innerHeaders)
            body = plaintext[separator.upperBound...]
        }

        // Build the reconstructed RFC 2822 message using the outer envelope headers,
        // replacing the multipart/encrypted wrapper with the decrypted content type.
        var headers = removeHeader("content-type", from: outerHeaders)
        headers = removeHeader("content-transfer-encoding", from: headers)
        headers = removeHeader("x-mailgpg-sessionid", from: headers)
        headers = setHeader("Content-Type", to: contentType, in: headers)
        if let cte = contentTransferEncoding {
            headers = setHeader("Content-Transfer-Encoding", to: cte, in: headers)
        }
        if let subject {
            headers = removeHeader("subject", from: headers)
            headers = setHeader("Subject", to: subject, in: headers)
        }
        if foldedHeaderValue("mime-version", in: headers) == nil {
            headers += eol + "MIME-Version: 1.0"
        }

        // Match Mail's line endings for text without transcoding arbitrary bytes.
        var fullMessage = Data((headers + eol + eol).utf8)
        if contentTransferEncoding?.lowercased() != "binary", let text = String(data: body, encoding: .utf8) {
            fullMessage.append(contentsOf: normalizeLineEndings(in: text, to: eol).utf8)
        } else {
            fullMessage.append(body)
        }
        log.info("decrypt: reconstructed \(fullMessage.count) bytes (plaintext was \(plaintext.count) bytes)")
        return fullMessage
    }
}
