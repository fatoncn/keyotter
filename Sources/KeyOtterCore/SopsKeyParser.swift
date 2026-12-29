import Foundation

public enum VaultFormat: String, Sendable {
    case yaml, json, dotenv

    /// Same suffix rules as sops, which would treat anything else as an opaque binary file.
    public init(path: String) throws {
        let name = (path as NSString).lastPathComponent.lowercased()
        if name.hasSuffix(".yaml") || name.hasSuffix(".yml") { self = .yaml }
        else if name.hasSuffix(".json") { self = .json }
        else if name.hasSuffix(".env") { self = .dotenv }
        else { throw KeyOtterError("不支持的保险库格式，请使用 .yaml / .yml / .json / .env：\(name)") }
    }
}

/// Reads what a SOPS file shows without decrypting it: its top-level key names and its age recipients.
public enum SopsKeyParser {
    struct Entry: Equatable {
        let name: String
        let isEncrypted: Bool
        /// From the plain comments right above it.
        var meta = KeyMeta()
        /// Where those are, as indices of `lines`.
        var metaLines: [Int] = []
    }

    /// The comment lines since the last line of any other kind, i.e. those that belong to the next variable.
    private struct CommentBlock {
        private var name: String?
        private var description: String?
        private var lines: [Int] = []
        private static let names: Set<String> = ["名称", "名字", "name"]
        private static let descriptions: Set<String> = ["用途", "描述", "说明", "purpose", "description"]

        /// Takes a line that starts with `#`. Only `# <label>: <text>` with a known label counts, and the last of several wins:
        /// an earlier one was left behind by a variable that is gone.
        mutating func add(_ line: String, at index: Int) {
            // Encrypted by sops.
            guard !line.hasPrefix("#ENC["), let colon = line.firstIndex(where: { $0 == ":" || $0 == "：" }) else { return }
            let label = line[..<colon].dropFirst().trimmingCharacters(in: .whitespaces).lowercased()
            let text = String(line[line.index(after: colon)...])
            if Self.names.contains(label) { name = text } else if Self.descriptions.contains(label) { description = text } else { return }
            lines.append(index)
        }

        mutating func clear() { self = CommentBlock() }

        mutating func take(for name: String, isEncrypted: Bool) -> Entry {
            defer { clear() }
            return Entry(name: name, isEncrypted: isEncrypted, meta: KeyMeta(comment: (self.name, description)), metaLines: lines)
        }
    }

    struct Contents {
        var entries: [Entry] = []
        /// Public keys from the sops metadata only, never from user data. sops does not authenticate this text:
        /// it says which key to ask for, not which key will work.
        var recipients: [String] = []
        fileprivate(set) var hasMetadata = false
        /// Whether these are there and not empty; nothing more is checked.
        fileprivate(set) var hasMAC = false
        fileprivate(set) var hasVersion = false
    }

    public static func keys(in data: Data, format: VaultFormat) throws -> [String] {
        try contents(of: data, format: format).entries.map(\.name)
    }

    static func contents(of data: Data, format: VaultFormat) throws -> Contents {
        let text = try text(data)
        let contents = switch format {
        case .json: try json(text)
        case .yaml: try yaml(text)
        case .dotenv: try dotenv(text)
        }
        guard contents.hasMetadata else { throw KeyOtterError("不是 SOPS 加密文件：缺少 sops 元数据") }
        guard Set(contents.entries.map(\.name)).count == contents.entries.count else { throw KeyOtterError("保险库里有重复的键名") }
        return contents
    }

    /// Whether anything looks as if sops had written it, also in a file that is cut short or in a form that KeyOtter does not
    /// support. Text that merely mentions sops does not count.
    /// - Parameter format: nil when KeyOtter does not know it.
    static func hasTraces(in data: Data, format: VaultFormat?) -> Bool {
        var text = String(decoding: data, as: UTF8.self)
        if text.hasPrefix("\u{FEFF}") { text = String(text.unicodeScalars.dropFirst()) }
        let metadata: String
        switch format {
        case .json:
            if let value = try? JSONSerialization.jsonObject(with: Data(text.utf8), options: .fragmentsAllowed) {
                return (value as? [String: Any])?["sops"] != nil || text.contains(encryptedValue)
            }
            metadata = #""sops"\s*:"#
        case .yaml:
            text = lines(text).map(withoutYAMLComment).joined(separator: "\n")
            metadata = #"(?m)^(sops|"sops"|'sops')[ \t]*:"#
        case .dotenv:
            text = lines(text).filter { !$0.hasPrefix("#") }.joined(separator: "\n")
            metadata = #"(?m)^sops_[A-Za-z0-9_]+[ \t]*="#
        case nil: metadata = #"(?m)^(sops|"sops"|'sops')[ \t]*:|^sops_[A-Za-z0-9_]+[ \t]*=|"sops"\s*:"#
        }
        return text.contains(encryptedValue) || text.range(of: metadata, options: .regularExpression) != nil
    }

    private static let encryptedValue = "ENC[AES256_GCM,"

    /// A `#` starts a comment at the start of a line or after a space, but not between quotes.
    private static func withoutYAMLComment(_ line: String) -> String {
        let bytes = Array(line.utf8)
        var (quote, previous, index) = (UInt8?.none, UInt8(ascii: " "), 0)
        while index < bytes.count {
            let byte = bytes[index]
            if let open = quote {
                if open == UInt8(ascii: "\""), byte == UInt8(ascii: "\\") { index += 1 } else if byte == open { quote = nil }
            } else if byte == UInt8(ascii: "#"), previous == 0x20 || previous == 0x09 {
                return String(decoding: bytes[..<index], as: UTF8.self)
            } else if byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "'"), " \t[{,".utf8.contains(previous) {
                quote = byte  // elsewhere it is a character like any other, as in "it's"
            }
            previous = byte
            index += 1
        }
        return line
    }

    /// The recipients of a file that may just as well have nothing to do with sops. Throws when it cannot be told, or when the
    /// metadata lacks what every file of sops has. Whether the contents are intact shows only when they are decrypted.
    /// - Returns: nil when it is not encrypted.
    static func recipients(in data: Data, format: VaultFormat?) throws -> [String]? {
        if hasTraces(in: data, format: format) {
            guard let format else { throw KeyOtterError("不支持的保险库格式") }
            let contents = try contents(of: data, format: format)
            guard contents.hasMAC, contents.hasVersion else {
                throw KeyOtterError("sops 元数据不完整，缺少 \(contents.hasMAC ? "version" : "mac")")
            }
            guard !contents.recipients.isEmpty else { throw KeyOtterError("sops 元数据里没有 age 收件人") }
            return contents.recipients
        }
        let text = try text(data)
        guard format != .json || text.allSatisfy(\.isWhitespace) || (try? JSONSerialization.jsonObject(with: Data(text.utf8), options: .fragmentsAllowed)) != nil
        else { throw KeyOtterError("不是有效的 JSON") }
        return nil
    }

    /// `data` without the comments that describe `key`. sops leaves comments behind when it deletes a variable, and they
    /// would then seem to describe the next one.
    static func removingMeta(of key: String, from data: Data, format: VaultFormat) throws -> Data {
        let dropped = Set(try contents(of: data, format: format).entries.first { $0.name == key }?.metaLines ?? [])
        guard !dropped.isEmpty else { return data }
        let lines = data.split(separator: 0x0A, omittingEmptySubsequences: false)
        return Data(lines.enumerated().filter { !dropped.contains($0.offset) }.map(\.element).joined(separator: [0x0A]))
    }

    private static let duplicateMetadata = KeyOtterError("sops 元数据里有重复的字段，已拒绝")

    private static func text(_ data: Data) throws -> String {
        guard let text = String(data: data, encoding: .utf8), !text.utf8.contains(0) else { throw KeyOtterError("保险库不是 UTF-8 文本") }
        return text.hasPrefix("\u{FEFF}") ? String(text.unicodeScalars.dropFirst()) : text
    }

    /// Splits at LF only, as sops does. Swift counts U+2028, VT and others as line breaks too, so a plain-text
    /// value could otherwise forge a line of metadata.
    private static func lines(_ text: String) -> [String] {
        text.utf8.split(separator: 0x0A, omittingEmptySubsequences: false).map { String(Substring($0.last == 0x0D ? $0.dropLast() : $0)) }
    }

    private static func isEncrypted(_ value: String) -> Bool {
        value.hasPrefix("ENC[") || value.hasPrefix("\"ENC[") || value.hasPrefix("'ENC[")
    }

    private static func nested(_ name: String) -> KeyOtterError {
        KeyOtterError("只支持顶层键值，「\(DisplayText.plain(name))」是嵌套结构")
    }

    private static func unquoted(_ value: String) -> String {
        guard value.count >= 2, let quote = value.first, quote == "\"" || quote == "'", value.last == quote else { return value }
        return String(value.dropFirst().dropLast())
    }

    // MARK: JSON

    private static func json(_ text: String) throws -> Contents {
        guard let object = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else {
            throw KeyOtterError("保险库不是有效的 JSON 对象")
        }
        var contents = Contents()
        contents.entries = try object.keys.filter { $0 != "sops" }.sorted().map { name in
            if object[name] is [String: Any] || object[name] is [Any] { throw nested(name) }
            return Entry(name: name, isEncrypted: (object[name] as? String).map(isEncrypted) ?? false)
        }
        guard let metadata = object["sops"] as? [String: Any] else { return contents }
        contents.hasMetadata = true
        try rejectDuplicateMetadata(in: Array(text.utf8))
        let isFilled = { (name: String) in (metadata[name] as? String)?.isEmpty == false }
        (contents.hasMAC, contents.hasVersion) = (isFilled("mac"), isFilled("version"))
        let groups = [metadata] + (metadata["key_groups"] as? [[String: Any]] ?? [])
        contents.recipients = groups.flatMap { $0["age"] as? [[String: Any]] ?? [] }.compactMap {
            guard let enc = $0["enc"] as? String, !enc.isEmpty, let recipient = $0["recipient"] as? String, !recipient.isEmpty
            else { return nil }
            return recipient
        }
        return contents
    }

    /// `JSONSerialization` silently picks one of several equal names, not necessarily the one sops would use.
    /// `bytes` must be valid JSON with an object at the top.
    private static func rejectDuplicateMetadata(in bytes: [UInt8]) throws {
        /// The names seen in each open object; nil for an array.
        var open: [Set<String>?] = []
        var isMetadata = false
        var index = 0
        while index < bytes.count {
            switch bytes[index] {
            case UInt8(ascii: "{"): open.append([])
            case UInt8(ascii: "["): open.append(nil)
            case UInt8(ascii: "}"), UInt8(ascii: "]"): open.removeLast()
            case UInt8(ascii: "\""):
                let start = index
                index += 1
                while bytes[index] != UInt8(ascii: "\"") { index += bytes[index] == UInt8(ascii: "\\") ? 2 : 1 }
                let next = bytes[(index + 1)...].first { ![0x20, 0x09, 0x0A, 0x0D].contains($0) }
                // Only a name is followed by a colon.
                guard next == UInt8(ascii: ":"), let names = open.last ?? nil else { break }
                // Decoded, because `"\u0073ops"` is the same name.
                let token = Data(bytes[start...index])
                guard let name = try JSONSerialization.jsonObject(with: token, options: .fragmentsAllowed) as? String else { break }
                if open.count == 1 { isMetadata = name == "sops" }
                if isMetadata, names.contains(name) { throw duplicateMetadata }
                open[open.count - 1]?.insert(name)
            default: break
            }
            index += 1
        }
    }

    // MARK: dotenv

    private static func dotenv(_ text: String) throws -> Contents {
        var contents = Contents()
        var metadata: [(name: String, value: String)] = []
        var comments = CommentBlock()
        for (index, line) in lines(text).enumerated() {
            if line.utf8.first == UInt8(ascii: "#") {
                comments.add(line, at: index)
                continue
            }
            if line.utf8.allSatisfy({ $0 == 0x20 || $0 == 0x09 }) {
                comments.clear()
                continue
            }
            guard let separator = line.utf8.firstIndex(of: UInt8(ascii: "=")) else { throw KeyOtterError("保险库里有无法识别的行") }
            let name = String(line[..<separator])
            let value = String(line[line.utf8.index(after: separator)...])
            if name.utf8.starts(with: "sops_".utf8) {
                metadata.append((name.trimmingCharacters(in: .whitespaces), value.trimmingCharacters(in: .whitespaces)))
                comments.clear()
            } else {
                contents.entries.append(comments.take(for: name, isEncrypted: isEncrypted(value)))
            }
        }
        contents.hasMetadata = !metadata.isEmpty
        let values = try Dictionary(metadata.map { ($0.name, $0.value) }) { _, _ in throw duplicateMetadata }
        let isFilled = { (name: String) in values[name].map(unquoted)?.isEmpty == false }
        (contents.hasMAC, contents.hasVersion) = (isFilled("sops_mac"), isFilled("sops_version"))
        let pattern = #/(sops_(?:key_groups__list_[0-9]+__map_)?age__list_[0-9]+__map_)recipient/#
        contents.recipients = metadata.compactMap { name, value in
            guard let match = name.wholeMatch(of: pattern), values[match.1 + "enc"]?.isEmpty == false else { return nil }
            let recipient = unquoted(value)
            return recipient.isEmpty ? nil : recipient
        }
        return contents
    }

    // MARK: YAML

    /// One `key: value` of a block mapping, after `- ` when it starts a list item, or a `-` alone on its line.
    private struct Node {
        /// Where the dash is, when there is one.
        let item: Int?
        let column: Int
        /// nil after a `-` alone; the lines below it hold the item.
        let key: String?
        let value: String
    }

    /// Accepts the block-style, flat mapping that sops itself writes; everything else is an error.
    private static func yaml(_ text: String) throws -> Contents {
        var contents = Contents()
        var metadata: [Node] = []
        var openKey: String?  // a key without an inline value: whatever is indented below it is nested
        var isLaterDocument = false
        var sawSops = false
        var comments = CommentBlock()
        var rest = lines(text)[...]
        while let index = rest.indices.first, let line = rest.popFirst() {
            if line.utf8.first == UInt8(ascii: "#") {
                comments.add(line, at: index)
                continue
            }
            // Anything else ends the block, whatever it turns out to be.
            defer { comments.clear() }
            let content = line.trimmingCharacters(in: .whitespaces)
            if content.isEmpty || content.hasPrefix("#") || line == "..." { continue }
            if line == "---" {
                // Every document has metadata of its own, and sops decrypts with that of the first.
                if !contents.entries.isEmpty || sawSops { isLaterDocument = true }
                (openKey, sawSops) = (nil, false)
                continue
            }
            if line.first == " " || line.first == "\t" || line.hasPrefix("- ") {
                guard let openKey else { continue }
                guard openKey == "sops" else { throw nested(openKey) }
                guard let node = node(line) else { continue }
                if !isLaterDocument { metadata.append(node) }
                try skipContinuation(of: node.value, column: node.column, in: &rest)
                continue
            }
            let (name, value) = try yamlPair(line)
            openKey = value.isEmpty || value.hasPrefix("#") ? name : nil
            if name == "sops" {
                guard openKey != nil else { throw KeyOtterError("sops 元数据格式无法识别") }
                guard !sawSops else { throw duplicateMetadata }
                (sawSops, contents.hasMetadata) = (true, true)
                continue
            }
            if value.hasPrefix("{") || value.hasPrefix("[") { throw nested(name) }
            contents.entries.append(comments.take(for: name, isEncrypted: isEncrypted(value)))
            try skipContinuation(of: value, column: 0, in: &rest)
        }
        contents.recipients = try recipients(in: metadata)
        // Directly below `sops`, not in one of its lists.
        let top = metadata.filter { $0.item == nil }.map(\.column).min()
        let isFilled = { (name: String) in
            metadata.contains { $0.item == nil && $0.column == top && $0.key == name && !scalar($0.value).isEmpty }
        }
        (contents.hasMAC, contents.hasVersion) = (isFilled("mac"), isFilled("version"))
        return contents
    }

    /// Drops the lines that belong to a value rather than to the structure. They may look like anything, and
    /// a quoted string may even continue in the first column.
    private static func skipContinuation(of value: String, column: Int, in rest: inout ArraySlice<String>) throws {
        var value = Substring(value)
        // A tag or an anchor may come before the value.
        while value.first == "!" || value.first == "&" { value = value.drop { $0 != " " }.drop { $0 == " " } }
        guard let first = value.first, first != "#" else { return }
        if first == "\"" || first == "'" {
            let quote = first == "\"" ? UInt8(ascii: "\"") : UInt8(ascii: "'")
            var isClosed = closes(Array(value.utf8.dropFirst()), quote)
            while !isClosed {
                guard let line = rest.popFirst() else { throw KeyOtterError("保险库里有没有结束的引号") }
                isClosed = closes(Array(line.utf8), quote)
            }
            return
        }
        // Block and plain scalars go on for as long as the lines are indented further than their key.
        while let line = rest.first, line.allSatisfy({ $0 == " " }) || indentation(line) > column { rest.removeFirst() }
    }

    /// Whether a quoted string that is open at the start of `bytes` ends within them.
    private static func closes(_ bytes: [UInt8], _ quote: UInt8) -> Bool {
        var index = 0
        while index < bytes.count {
            if quote == UInt8(ascii: "\""), bytes[index] == UInt8(ascii: "\\") {
                index += 2
            } else if bytes[index] != quote {
                index += 1
            } else if quote == UInt8(ascii: "'"), index + 1 < bytes.count, bytes[index + 1] == quote {
                index += 2  // '' stands for one quote
            } else {
                return true
            }
        }
        return false
    }

    private static func indentation(_ line: String) -> Int { line.utf8.prefix { $0 == 0x20 }.count }

    /// nil for lines inside the metadata that are not needed to find the recipients.
    private static func node(_ line: String) -> Node? {
        var column = indentation(line)
        var body = line.dropFirst(column)
        var item: Int?
        if body == "-" || body.hasPrefix("- ") {
            item = column
            let spaces = body.dropFirst().prefix { $0 == " " }.count
            column += 1 + spaces
            body = body.dropFirst(1 + spaces)
            if body.isEmpty || body.first == "#" { return Node(item: item, column: column, key: nil, value: "") }
        }
        guard let (key, value) = try? yamlPair(String(body)) else { return nil }
        return Node(item: item, column: column, key: key, value: value)
    }

    /// `age[].recipient` and `key_groups[].age[].recipient`, each only next to an `enc`.
    private static func recipients(in metadata: [Node]) throws -> [String] {
        struct Item {
            var encrypted = false
            var recipient: String?
        }
        /// A list item is not a key named "-", and a key may contain any character: never compare these as text.
        enum Step: Equatable { case key(String), item }
        let lists: [[Step]] = [[.key("age"), .item], [.key("key_groups"), .item, .key("age"), .item]]
        var items: [Item] = []
        /// The keys and list items around the current line.
        var path: [(column: Int, step: Step)] = []
        for node in metadata {
            if let item = node.item {
                while let last = path.last, last.column > item || (last.column == item && last.step == .item) { path.removeLast() }
                path.append((item, .item))
                if lists.contains(path.map(\.step)) { items.append(Item()) }
            } else {
                while let last = path.last, last.column >= node.column { path.removeLast() }
            }
            guard let key = node.key else { continue }
            let isInRecipient = lists.contains(path.map(\.step))
            path.append((node.column, .key(key)))
            guard isInRecipient, let last = items.indices.last else { continue }
            let value = scalar(node.value)
            switch key {
            case "enc":
                guard !items[last].encrypted else { throw duplicateMetadata }
                items[last].encrypted = !value.isEmpty
            case "recipient":
                guard items[last].recipient == nil else { throw duplicateMetadata }
                items[last].recipient = value
            default: break
            }
        }
        return items.compactMap { $0.encrypted && $0.recipient?.isEmpty == false ? $0.recipient : nil }
    }

    /// A one-line value without its comment and quotes.
    private static func scalar(_ value: String) -> String {
        if let quote = value.first, quote == "\"" || quote == "'" {
            return String(value.dropFirst().prefix { $0 != quote })
        }
        if value.hasPrefix("#") { return "" }
        return value.range(of: " #").map { value[..<$0.lowerBound].trimmingCharacters(in: .whitespaces) } ?? value
    }

    private static func yamlPair(_ line: String) throws -> (String, String) {
        let unsupported = KeyOtterError("保险库使用了不支持的 YAML 写法，只支持顶层「键: 值」")
        var name: Substring
        var rest: Substring
        if let quote = line.first, quote == "\"" || quote == "'" {
            let body = line.dropFirst()
            guard let end = body.firstIndex(of: quote) else { throw unsupported }
            name = body[..<end]
            rest = body[body.index(after: end)...]
            guard !name.contains("\\"), rest.first == ":" else { throw unsupported }
            rest = rest.dropFirst()
        } else {
            guard let end = line.range(of: ": ")?.lowerBound ?? (line.hasSuffix(":") ? line.index(before: line.endIndex) : nil)
            else { throw unsupported }
            name = line[..<end]
            rest = line[line.index(after: end)...]
            guard let first = name.first, !"{[?&*!|>%@`".contains(first) else { throw unsupported }
        }
        return (String(name), rest.trimmingCharacters(in: .whitespaces))
    }
}
