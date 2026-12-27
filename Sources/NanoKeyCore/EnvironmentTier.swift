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
        let words = vaultPath.lowercased().split(separator: "/").suffix(2)
            .flatMap { $0.split { !$0.isLetter && !$0.isNumber } }
        self = words.compactMap { Self.names[String($0)] }.max() ?? .general
    }
}
