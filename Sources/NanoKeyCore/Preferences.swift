import Foundation

/// How long an approval other than a one-time one stays valid.
public enum GrantDuration: Int, CaseIterable, Sendable {
    case halfHour = 1800, twoHours = 7200, eightHours = 28800

    public static let standard = GrantDuration.twoHours
    /// The longest a grant for production secrets may last, whatever the user prefers.
    public static let productionLimit = GrantDuration.twoHours

    public var seconds: TimeInterval { TimeInterval(rawValue) }

    public var title: String {
        switch self {
        case .halfHour: "30 分钟"
        case .twoHours: "2 小时"
        case .eightHours: "8 小时"
        }
    }

    /// For buttons and the command line.
    public var shortName: String {
        switch self {
        case .halfHour: "30m"
        case .twoHours: "2h"
        case .eightHours: "8h"
        }
    }

    public func limited(for tier: EnvironmentTier) -> GrantDuration {
        tier == .prod && rawValue > Self.productionLimit.rawValue ? Self.productionLimit : self
    }

    public init?(shortName: String) {
        guard let match = Self.allCases.first(where: { $0.shortName == shortName }) else { return nil }
        self = match
    }
}

/// User preferences, kept next to the keystore. Holds no secrets.
public struct NanoKeyConfig: Codable, Equatable, Sendable {
    /// Scopes that may be preselected without the caller asking. Wider ones always need a deliberate choice.
    public static let selectableScopes: [GrantScope] = [.once, .session]
    public static let standardScope = GrantScope.session

    public var defaultVaultDir: String?
    /// Use `grantDuration` to read it.
    public var grantDurationSeconds: Int?
    /// Use `preselectedScope` to read it.
    public var defaultScope: GrantScope?
    /// Use `usesQuickFillHotKey` to read it.
    public var quickFillHotKeyEnabled: Bool?

    public init() {}

    /// A preference that is missing, damaged or not on offer falls back to its default instead of making
    /// the whole file unreadable.
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        defaultVaultDir = try values.decodeIfPresent(String.self, forKey: .defaultVaultDir)
        grantDurationSeconds = (try? values.decode(Int.self, forKey: .grantDurationSeconds))
            .flatMap(GrantDuration.init(rawValue:))?.rawValue
        defaultScope = (try? values.decode(GrantScope.self, forKey: .defaultScope))
            .flatMap { Self.selectableScopes.contains($0) ? $0 : nil }
        quickFillHotKeyEnabled = try? values.decode(Bool.self, forKey: .quickFillHotKeyEnabled)
    }

    public var usesQuickFillHotKey: Bool { quickFillHotKeyEnabled ?? true }

    public var grantDuration: GrantDuration { grantDurationSeconds.flatMap(GrantDuration.init(rawValue:)) ?? .standard }

    public var preselectedScope: GrantScope {
        defaultScope.flatMap { Self.selectableScopes.contains($0) ? $0 : nil } ?? Self.standardScope
    }

    func validate() throws {
        if let grantDurationSeconds, GrantDuration(rawValue: grantDurationSeconds) == nil {
            throw NanoKeyError("免弹授权时长只能是 30 分钟、2 小时或 8 小时")
        }
        if let defaultScope, !Self.selectableScopes.contains(defaultScope) {
            throw NanoKeyError("默认预选范围只能是仅本次或当前会话")
        }
    }
}
