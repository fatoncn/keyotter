import Foundation

/// Three plain numbers, optionally after a `v`. Pre-release and build suffixes are not accepted.
public struct SemVer: Comparable, Sendable, CustomStringConvertible {
    public let major, minor, patch: Int
    public var description: String { "\(major).\(minor).\(patch)" }

    public init?(_ text: String) {
        let parts = (text.hasPrefix("v") ? text.dropFirst() : text[...]).split(separator: ".", omittingEmptySubsequences: false)
        let numbers = parts.compactMap { part -> Int? in
            guard part.utf8.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }) else { return nil }
            return part.count > 1 && part.hasPrefix("0") ? nil : Int(part)
        }
        guard parts.count == 3, numbers.count == 3 else { return nil }
        (major, minor, patch) = (numbers[0], numbers[1], numbers[2])
    }

    public static func < (lhs: SemVer, rhs: SemVer) -> Bool {
        (lhs.major, lhs.minor, lhs.patch) < (rhs.major, rhs.minor, rhs.patch)
    }
}

public struct AvailableUpdate: Equatable, Sendable {
    public let version: SemVer
    public let url: URL
}

/// Asks GitHub for the latest release, without credentials, and stays silent about everything that goes wrong.
public enum UpdateChecker {
    public typealias Transport = @Sendable (URLRequest) async throws -> (Data, URLResponse)

    public static let lastPromptKey = "NanoKeyLastUpdatePromptAt"
    public static let promptInterval: TimeInterval = 30 * 24 * 3600
    static let latestRelease = URL(string: "https://api.github.com/repos/fatoncn/nanokey/releases/latest")!
    static let releasePage = "https://github.com/fatoncn/nanokey/releases/tag/"

    /// A pre-release build counts as the version it leads up to. nil without a bundle, as with `swift run`:
    /// a build of unknown age has nothing to compare, so it never asks.
    public static func currentVersion(_ info: [String: Any]?) -> SemVer? {
        ["NanoKeyDisplayVersion", "CFBundleShortVersionString"].lazy.compactMap { (info?[$0] as? String).flatMap(SemVer.init) }.first
    }

    /// Whether the last reminder is at least 30 days ago. When the clock was set back, the 30 days start again now,
    /// instead of lasting until the clock has caught up.
    public static func isDue(at now: Date, defaults: UserDefaults) -> Bool {
        guard let last = (defaults.object(forKey: lastPromptKey) as? NSNumber)?.doubleValue, last.isFinite, last > 0 else { return true }
        let elapsed = now.timeIntervalSince1970 - last
        if elapsed < 0 { recordPrompt(at: now, defaults: defaults) }
        return elapsed >= promptInterval
    }

    public static func recordPrompt(at now: Date, defaults: UserDefaults) {
        defaults.set(now.timeIntervalSince1970, forKey: lastPromptKey)
    }

    static func request(from current: SemVer) -> URLRequest {
        var request = URLRequest(url: latestRelease, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("NanoKey/\(current)", forHTTPHeaderField: "User-Agent")
        return request
    }

    /// nil when offline, rate-limited or up to date, and while the repository has no public release (404).
    public static func fetchUpdate(from current: SemVer, transport: Transport) async -> AvailableUpdate? {
        guard let (data, response) = try? await transport(request(from: current)),
              (response as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        return update(in: data, from: current)
    }

    static func update(in data: Data, from current: SemVer) -> AvailableUpdate? {
        struct Release: Decodable { let tag_name, html_url: String; let draft, prerelease: Bool }
        guard let release = try? JSONDecoder().decode(Release.self, from: data), !release.draft, !release.prerelease,
              let version = SemVer(release.tag_name), version > current,
              // Exactly the page of this tag, which leaves no room for another host, scheme, port or path.
              release.html_url == releasePage + release.tag_name, let url = URL(string: release.html_url) else { return nil }
        return AvailableUpdate(version: version, url: url)
    }

    /// Keeps nothing on disk and knows no cookies or passwords.
    public static let gitHub: Transport = { request in
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.timeoutIntervalForResource = 10
        let session = URLSession(configuration: configuration)
        defer { session.finishTasksAndInvalidate() }
        return try await session.data(for: request)
    }
}
