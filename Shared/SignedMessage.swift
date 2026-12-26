import Foundation

/// Mail displays the first MIME entity unchanged. Only GPG needs canonical CRLF.
struct SignedMessage {
    let displayData: Data
    let signature: Data
    var verificationData: Data { Self.canonical(displayData) }

    static func canonical(_ bytes: Data) -> Data {
        var result = Data()
        result.reserveCapacity(bytes.count)
        var previous: UInt8?
        for byte in bytes {
            if byte == 10 && previous != 13 { result.append(13) }
            result.append(byte)
            previous = byte
        }
        return result
    }

    /// Convert only header fields to text. Bodies may use arbitrary charsets.
    private static func split(_ data: Data) -> (type: String, body: Data)? {
        let breaks = [Data([10, 10]), Data([13, 10, 13, 10])]
        guard let separator = breaks.compactMap({ data.range(of: $0) })
            .min(by: { $0.lowerBound < $1.lowerBound }) else { return nil }
        let headers = String(decoding: data[..<separator.lowerBound], as: UTF8.self)
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\n\t", with: " ")
            .replacingOccurrences(of: "\n ", with: " ")
        guard let field = headers.split(separator: "\n").first(where: {
            $0.lowercased().hasPrefix("content-type:")
        }) else { return nil }
        return (field.dropFirst("content-type:".count).trimmingCharacters(in: .whitespaces),
                data[separator.upperBound...])
    }

    init?(_ data: Data) {
        guard let outer = Self.split(data),
              outer.type.lowercased().hasPrefix("multipart/signed;"),
              let parameter = outer.type.range(of: #";[ \t]*boundary[ \t]*=[ \t]*"#,
                                               options: [.regularExpression, .caseInsensitive]) else { return nil }
        let value = outer.type[parameter.upperBound...]
        let boundary = value.first == "\"" ? value.dropFirst().prefix { $0 != "\"" }
            : value.prefix { $0 != ";" && !$0.isWhitespace }
        guard !boundary.isEmpty else { return nil }

        let delimiter = Data(("--" + boundary).utf8)
        let closing = delimiter + Data("--".utf8)
        var start: Int?
        var content: Data?
        // The newline immediately before a boundary belongs to that boundary.
        for var line in outer.body.split(separator: 10, omittingEmptySubsequences: false) {
            guard line.starts(with: delimiter) else { continue }
            let next = line.endIndex + 1
            while let byte = line.last, [9, 13, 32].contains(byte) { line = line.dropLast() }
            guard line == delimiter || line == closing else { continue }
            if let start {
                guard line.startIndex > start else { return nil }
                var part = data[start..<(line.startIndex - 1)]
                if part.last == 13 { part = part.dropLast() }
                if line == closing {
                    guard let content, let detached = Self.split(part),
                          detached.type.lowercased().split(separator: ";").first == "application/pgp-signature"
                    else { return nil }
                    var armor = detached.body
                    while let byte = armor.last, [9, 10, 13, 32].contains(byte) { armor = armor.dropLast() }
                    guard !armor.isEmpty else { return nil }
                    displayData = Data(content)
                    signature = Data(armor)
                    return
                }
                guard content == nil else { return nil }
                content = part
            } else if line == closing { return nil }
            start = next
        }
        return nil
    }
}
