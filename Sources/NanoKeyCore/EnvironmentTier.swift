import Foundation

/// How much damage a mistake with a vault could do, lowest first. Derived from the vault's own name.
public enum EnvironmentTier: Int, Codable, Comparable, Sendable {
    case general, dev, staging, prod

    private static let names: [String: EnvironmentTier] = [
        "prod": .prod, "production": .prod,
        "staging": .staging, "stage": .staging, "preview": .staging, "pre": .staging, "preprod": .staging, "uat": .staging,
        "dev": .dev, "development": .dev, "local": .dev, "test": .dev
    ]

    public static func < (left: Self, right: Self) -> Bool { left.rawValue < right.rawValue }

    /// Looks at the words in the file name and in its directory's name, so `api-prod.yaml` counts too.
    /// The highest tier wins.
    public init(vaultPath: String) {
        self = Self.highest(in: vaultPath.lowercased().split(separator: "/").suffix(2))
    }

    /// Whether any directory in a vault directory, or the file itself, is named after production. Unlike an absolute
    /// path, `relativePath` has no unrelated directories in it, so every level counts.
    static func isProduction(relativePath: String) -> Bool { highest(in: relativePath.lowercased().split(separator: "/")) == .prod }

    private static func highest(in components: some Sequence<Substring>) -> EnvironmentTier {
        components.flatMap { $0.split { !$0.isLetter && !$0.isNumber } }.compactMap { names[String($0)] }.max() ?? .general
    }
}
