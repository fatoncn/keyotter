import Foundation

public enum VaultFormat: String, Sendable {
    case yaml, json, dotenv

    /// Same suffix rules as sops, which would treat anything else as an opaque binary file.
    public init(path: String) throws {
        let name = (path as NSString).lastPathComponent.lowercased()
        if name.hasSuffix(".yaml") || name.hasSuffix(".yml") { self = .yaml }
        else if name.hasSuffix(".json") { self = .json }
        else if name.hasSuffix(".env") { self = .dotenv }
        else { throw NanoKeyError("不支持的保险库格式，请使用 .yaml / .yml / .json / .env：\(name)") }
    }
}

/// Lists the top-level key names of a SOPS file without decrypting it.
public enum SopsKeyParser {
    struct Entry: Equatable {
        let name: String
        let isEncrypted: Bool
    }

    public static func keys(in data: Data, format: VaultFormat) throws -> [String] {
        try entries(in: data, format: format).map(\.name)
    }

    static func entries(in data: Data, format: VaultFormat) throws -> [Entry] {
        let (entries, hasMetadata): ([Entry], Bool)
        switch format {
        case .json: (entries, hasMetadata) = try json(data)
        case .yaml: (entries, hasMetadata) = try yaml(try text(data))
        case .dotenv: (entries, hasMetadata) = try dotenv(try text(data))
        }
        guard hasMetadata else { throw NanoKeyError("不是 SOPS 加密文件：缺少 sops 元数据") }
        guard Set(entries.map(\.name)).count == entries.count else { throw NanoKeyError("保险库里有重复的键名") }
        return entries
    }

    private static func text(_ data: Data) throws -> String {
        guard let text = String(data: data, encoding: .utf8) else { throw NanoKeyError("保险库不是 UTF-8 文本") }
        return text.hasPrefix("\u{FEFF}") ? String(text.unicodeScalars.dropFirst()) : text
    }

    private static func isEncrypted(_ value: String) -> Bool {
        value.hasPrefix("ENC[") || value.hasPrefix("\"ENC[") || value.hasPrefix("'ENC[")
    }

    private static func nested(_ name: String) -> NanoKeyError {
        NanoKeyError("只支持顶层键值，「\(DisplayText.plain(name))」是嵌套结构")
    }

    private static func json(_ data: Data) throws -> ([Entry], Bool) {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw NanoKeyError("保险库不是有效的 JSON 对象")
        }
        let entries = try object.keys.filter { $0 != "sops" }.sorted().map { name in
            if object[name] is [String: Any] || object[name] is [Any] { throw nested(name) }
            return Entry(name: name, isEncrypted: (object[name] as? String).map(isEncrypted) ?? false)
        }
        return (entries, object["sops"] is [String: Any])
    }

    private static func dotenv(_ text: String) throws -> ([Entry], Bool) {
        var entries: [Entry] = []
        var hasMetadata = false
        for line in text.split(whereSeparator: \.isNewline) where !line.hasPrefix("#") {
            if line.allSatisfy({ $0 == " " || $0 == "\t" }) { continue }
            guard let separator = line.firstIndex(of: "=") else { throw NanoKeyError("保险库里有无法识别的行") }
            let name = String(line[..<separator])
            if name.hasPrefix("sops_") {
                hasMetadata = true
            } else {
                entries.append(Entry(name: name, isEncrypted: isEncrypted(String(line[line.index(after: separator)...]))))
            }
        }
        return (entries, hasMetadata)
    }

    /// Accepts the block-style, flat mapping that sops itself writes; everything else is an error.
    private static func yaml(_ text: String) throws -> ([Entry], Bool) {
        var entries: [Entry] = []
        var hasMetadata = false
        var openKey: String?  // a key without an inline value: whatever is indented below it is nested
        for line in text.split(whereSeparator: \.isNewline) {
            let content = line.trimmingCharacters(in: .whitespaces)
            if content.isEmpty || content.hasPrefix("#") || line == "---" || line == "..." { continue }
            if line.first == " " || line.first == "\t" || line.hasPrefix("- ") {
                if let openKey, openKey != "sops" { throw nested(openKey) }
                continue
            }
            let (name, value) = try yamlPair(String(line))
            openKey = value.isEmpty ? name : nil
            if name == "sops" {
                guard value.isEmpty else { throw NanoKeyError("sops 元数据格式无法识别") }
                hasMetadata = true
                continue
            }
            if value.hasPrefix("{") || value.hasPrefix("[") { throw nested(name) }
            entries.append(Entry(name: name, isEncrypted: isEncrypted(value)))
        }
        return (entries, hasMetadata)
    }

    private static func yamlPair(_ line: String) throws -> (String, String) {
        let unsupported = NanoKeyError("保险库使用了不支持的 YAML 写法，只支持顶层「键: 值」")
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
