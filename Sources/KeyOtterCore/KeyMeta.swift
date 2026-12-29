import Foundation

/// What a person reads about a variable: a name and what it is for. Never a secret and never verified: like the
/// variable names, it comes from files that anyone who can write to the repository can change.
public struct KeyMeta: Codable, Equatable, Hashable, Sendable {
    public static let maximumNameLength = 60
    public static let maximumDescriptionLength = 200

    public private(set) var name: String?
    public private(set) var description: String?

    public var isEmpty: Bool { name == nil && description == nil }

    public init() {}

    /// Surrounding white space is dropped, and what is empty then counts as missing. Throws for text that is too long
    /// or would not show as it is written.
    public init(name: String? = nil, description: String? = nil) throws {
        self.name = try Self.checked(name, "名称", Self.maximumNameLength)
        self.description = try Self.checked(description, "描述", Self.maximumDescriptionLength)
    }

    private static func checked(_ text: String?, _ what: String, _ limit: Int) throws -> String? {
        guard let text = text?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else { return nil }
        // Scalars, because a single character can carry any number of accents.
        guard text.unicodeScalars.count <= limit else { throw KeyOtterError("\(what)最长 \(limit) 字符") }
        guard DisplayText.plain(text) == text else { throw KeyOtterError("\(what)不能包含换行、控制符或不可见字符") }
        return text
    }

    /// For the comments in a vault, which must never make it unreadable: whatever `init` would refuse is spelled out
    /// or cut off instead.
    init(comment: (name: String?, description: String?)) {
        let tamed = { (text: String?, limit: Int) -> String? in
            guard let text = text?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else { return nil }
            let scalars = DisplayText.plain(text).unicodeScalars
            return scalars.count <= limit ? String(scalars) : String(String.UnicodeScalarView(scalars.prefix(limit - 1))) + "…"
        }
        name = tamed(comment.name, Self.maximumNameLength)
        description = tamed(comment.description, Self.maximumDescriptionLength)
    }

    private struct Field: CodingKey {
        let stringValue: String
        var intValue: Int? { nil }
        init(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { nil }
        static let (name, description) = (Field(stringValue: "name"), Field(stringValue: "description"))
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: Field.self)
        // Would be lost the next time the file is written.
        guard values.allKeys.allSatisfy({ ["name", "description"].contains($0.stringValue) }) else { throw KeyOtterError("meta 里有无法识别的字段") }
        try self.init(
            name: values.decodeIfPresent(String.self, forKey: .name), description: values.decodeIfPresent(String.self, forKey: .description)
        )
    }

    public func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: Field.self)
        try values.encodeIfPresent(name, forKey: .name)
        try values.encodeIfPresent(description, forKey: .description)
    }

    /// Each field by itself: this one's, or else the one in `other`.
    public func filled(from other: KeyMeta?) -> KeyMeta {
        var result = self
        result.name = name ?? other?.name
        result.description = description ?? other?.description
        return result
    }

    func withoutDescription() -> KeyMeta {
        var result = self
        result.description = nil
        return result
    }
}

/// What a write changes about a variable's `KeyMeta`. Whatever is not given stays as it is.
public struct MetaChange: Codable, Equatable, Sendable {
    public let given: KeyMeta
    public let clearsDescription: Bool

    public init(_ given: KeyMeta = KeyMeta(), clearsDescription: Bool = false) {
        self.given = given
        self.clearsDescription = clearsDescription
    }

    public var isEmpty: Bool { given.isEmpty && !clearsDescription }

    func applied(to current: KeyMeta) -> KeyMeta {
        given.filled(from: clearsDescription ? current.withoutDescription() : current)
    }
}
