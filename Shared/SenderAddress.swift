import Foundation

/// Extract one mailbox from the outer From field. Keep RFC 2047 words opaque:
/// display text must never introduce address delimiters.
nonisolated enum SenderAddress {
    static func extract(from data: Data) -> String? {
        let separators = [Data([10, 10]), Data([13, 10, 13, 10])]
        guard let end = separators.compactMap({ data.range(of: $0)?.lowerBound }).min()
        else { return nil }

        var field: String?
        var continuing = false
        for bytes in data[..<end].split(separator: 10) {
            let line = String(decoding: bytes.last == 13 ? bytes.dropLast() : bytes, as: UTF8.self)
            guard !line.contains("\r"), !line.contains("\0") else { return nil }
            if line.first == " " || line.first == "\t" {
                if continuing { field?.append(line) }
                continue
            }
            continuing = line.lowercased().hasPrefix("from:")
            if continuing {
                guard field == nil else { return nil }
                field = String(line.dropFirst(5))
            } else if let colon = line.firstIndex(of: ":"),
                      line[..<colon].trimmingCharacters(in: .whitespaces).lowercased() == "from" {
                return nil
            }
        }
        guard let field else { return nil }
        return mailbox(field)
    }

    /// Accept a single addr-spec or name-addr. Reject lists, groups, malformed
    /// quoting and additional text after the closing angle bracket.
    static func mailbox(_ field: String) -> String? {
        var text = ""
        var quoted = false
        var textContainsUnquotedAt = false
        var escaped = false
        var depth = 0
        var opened = false
        var closed = false
        for c in field {
            if escaped {
                escaped = false
            } else if c == "\\" && (quoted || depth > 0) {
                escaped = true
            } else if !quoted && c == "(" {
                if depth == 0 { text.append(" ") }
                depth += 1
            } else if !quoted && c == ")" {
                guard depth > 0 else { return nil }
                depth -= 1
                continue
            } else if depth == 0 {
                if closed {
                    guard c.isWhitespace else { return nil }
                    continue
                }
                if c == "\"" {
                    quoted.toggle()
                } else if !quoted {
                    switch c {
                    case "@": textContainsUnquotedAt = true
                    case "<":
                        guard !opened, !textContainsUnquotedAt else { return nil }
                        opened = true
                        text = ""
                        continue
                    case ">":
                        guard opened else { return nil }
                        closed = true
                        continue
                    case ",", ";", ":": return nil
                    default: break
                    }
                }
            }
            if depth == 0 { text.append(c) }
        }
        guard !quoted, depth == 0, !escaped, opened == closed else { return nil }
        let address = text.trimmingCharacters(in: .whitespaces)
        let atom = #"[\p{L}\p{M}\p{N}!#$%&'*+/=?^_`{|}~-]+"#
        let local = #"(?:\#(atom)(?:\.\#(atom))*|"(?:[^"\\\r\n]|\\.)+")"#
        let label = #"[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}-]{0,61}[\p{L}\p{N}])?"#
        let pattern = #"\A\#(local)@\#(label)(?:\.\#(label))*\z"#
        guard address.range(of: pattern, options: .regularExpression) != nil else { return nil }
        return address.lowercased()
    }
}
