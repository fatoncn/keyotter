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
    public let tag: String
    public let url: URL
    public let zipURL: URL?
    public let signatureURL: URL?

    public init(
        version: SemVer,
        tag: String? = nil,
        url: URL,
        zipURL: URL? = nil,
        signatureURL: URL? = nil
    ) {
        self.version = version
        self.tag = tag ?? "v\(version)"
        self.url = url
        self.zipURL = zipURL
        self.signatureURL = signatureURL
    }

    public var supportsSelfUpdate: Bool {
        UpdateChecker.isValidReleaseTag(tag) && zipURL != nil && signatureURL != nil
    }
}

public enum UpdateCheckResult: Equatable, Sendable {
    case available(AvailableUpdate)
    case upToDate
    case failed(String)
}

/// Checks GitHub for the latest release via anonymous HTTPS.
public enum UpdateChecker {
    public typealias Transport = @Sendable (URLRequest) async throws -> (Data, URLResponse)

    public static let lastPromptKey = "KeyOtterLastUpdatePromptAt"
    public static let promptInterval: TimeInterval = 30 * 24 * 3600
    public static let allowedDownloadHosts: Set<String> = [
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com"
    ]
    static let latestRelease = URL(string: "https://api.github.com/repos/fatoncn/keyotter/releases/latest")!
    static let releasePage = "https://github.com/fatoncn/keyotter/releases/tag/"
    public static let releasesHomeURL = URL(string: "https://github.com/fatoncn/keyotter/releases")!
    static let maxMetadataBytes = 2 * 1024 * 1024

    /// A pre-release build counts as the version it leads up to. nil without a bundle, as with `swift run`,
    /// or when `CFBundleIdentifier` is present and belongs to another host (such as `xctest`).
    public static func currentVersion(_ info: [String: Any]?) -> SemVer? {
        if let rawID = info?["CFBundleIdentifier"] {
            guard (rawID as? String) == SelfUpdater.expectedBundleIdentifier else { return nil }
        }
        return ["KeyOtterDisplayVersion", "CFBundleShortVersionString"].lazy.compactMap { (info?[$0] as? String).flatMap(SemVer.init) }.first
    }

    /// Strict release tag format `^v[0-9]+\.[0-9]+\.[0-9]+$`, never starting with `-`.
    public static func isValidReleaseTag(_ tag: String) -> Bool {
        guard tag.hasPrefix("v"), !tag.hasPrefix("-") else { return false }
        let body = String(tag.dropFirst())
        guard !body.hasPrefix("v"), let version = SemVer(body) else { return false }
        return "v\(version)" == tag
    }

    /// Validates that a URL uses HTTPS on an official GitHub host without embedded credentials,
    /// explicit ports, or parent path traversal (`..`) segments.
    public static func isAllowedDownloadURL(_ url: URL) -> Bool {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: true),
              let scheme = components.scheme?.lowercased(), scheme == "https",
              let host = components.host?.lowercased(), allowedDownloadHosts.contains(host),
              components.user == nil, components.password == nil,
              components.port == nil, url.port == nil else { return false }
        if url.pathComponents.contains("..") { return false }
        let rawSegments = components.percentEncodedPath.split(separator: "/")
        for segment in rawSegments {
            let lower = segment.lowercased()
            if lower == ".." || lower == "%2e%2e" || lower == ".%2e" || lower == "%2e." {
                return false
            }
            if let decoded = String(segment).removingPercentEncoding, decoded == ".." {
                return false
            }
        }
        return true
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
        request.setValue("KeyOtter/\(current)", forHTTPHeaderField: "User-Agent")
        return request
    }

    /// Silent helper for automatic periodic checks: returns nil when offline, up to date, or on any error.
    public static func fetchUpdate(
        from current: SemVer,
        transport: Transport = gitHub
    ) async -> AvailableUpdate? {
        guard case .available(let update) = await checkForUpdate(from: current, transport: transport) else { return nil }
        return update
    }

    /// Full check returning `.available`, `.upToDate`, or `.failed` for manual update checks.
    public static func checkForUpdate(
        from current: SemVer,
        transport: Transport = gitHub
    ) async -> UpdateCheckResult {
        do {
            let (data, response) = try await transport(request(from: current))
            guard let http = response as? HTTPURLResponse else {
                return .failed("收到无效的网络响应")
            }
            if http.statusCode == 200 {
                return classifyReleasePayload(data, from: current)
            }
            if http.statusCode == 403 || http.statusCode == 429 {
                return .failed("GitHub API 请求受限（HTTP \(http.statusCode)），请稍后再试")
            }
            return .failed("检查更新失败（HTTP \(http.statusCode)）")
        } catch {
            return .failed("无法连接 GitHub：\(error.localizedDescription)")
        }
    }

    static func classifyReleasePayload(_ data: Data, from current: SemVer) -> UpdateCheckResult {
        struct Asset: Decodable {
            let name: String
            let browser_download_url: String
        }
        struct Release: Decodable {
            let tag_name: String
            let html_url: String
            let draft: Bool
            let prerelease: Bool
            let assets: [Asset]?
        }
        guard let release = try? JSONDecoder().decode(Release.self, from: data) else {
            return .failed("无法解析 GitHub Release 数据")
        }
        if release.draft || release.prerelease { return .upToDate }
        guard let version = SemVer(release.tag_name) else { return .upToDate }
        guard version > current else { return .upToDate }
        // Exactly the page of this tag, which leaves no room for another host, scheme, port or path.
        guard release.html_url == releasePage + release.tag_name, let url = URL(string: release.html_url) else {
            return .failed("发布页链接未通过安全校验")
        }
        let zipName = "KeyOtter-v\(version)-macos-universal.zip"
        let sigName = zipName + ".sig"
        let zipURL = release.assets?
            .first(where: { $0.name == zipName })
            .flatMap { URL(string: $0.browser_download_url) }
            .flatMap { isAllowedDownloadURL($0) ? $0 : nil }
        let signatureURL = release.assets?
            .first(where: { $0.name == sigName })
            .flatMap { URL(string: $0.browser_download_url) }
            .flatMap { isAllowedDownloadURL($0) ? $0 : nil }
        return .available(AvailableUpdate(
            version: version,
            tag: release.tag_name,
            url: url,
            zipURL: zipURL,
            signatureURL: signatureURL
        ))
    }

    static func update(in data: Data, from current: SemVer) -> AvailableUpdate? {
        guard case .available(let update) = classifyReleasePayload(data, from: current) else {
            return nil
        }
        return update
    }

    /// Keeps nothing on disk and knows no cookies or passwords, while enforcing HTTPS and the official host allowlist on every redirect.
    public static let gitHub: Transport = { request in
        try await SelfUpdater.downloadResponse(for: request, maxBytes: maxMetadataBytes, timeout: 10)
    }
}
