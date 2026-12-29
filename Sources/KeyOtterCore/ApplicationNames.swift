import Foundation

/// What installed applications call themselves, by bundle identifier. Only for display: any application may claim any
/// identifier, so whatever shows such a name must keep the identifier within reach.
public final class ApplicationNames: @unchecked Sendable {
    private static let invisible = CharacterSet.whitespacesAndNewlines.union(.controlCharacters)
    private let locate: @Sendable (String) -> URL?
    private let lock = NSLock()
    /// Only names that were found: an application may still be installed later.
    private var known: [String: String] = [:]

    /// - Parameter locate: finds the application with this identifier. May be called on any thread.
    public init(locate: @escaping @Sendable (String) -> URL?) { self.locate = locate }

    func name(of identifier: String) -> String? {
        if let name = lock.withLock({ known[identifier] }) { return name }
        guard let bundle = locate(identifier), let name = Self.name(ofBundle: bundle) else { return nil }
        lock.withLock { known[identifier] = name }
        return name
    }

    static func name(ofBundle url: URL) -> String? { name(info: Bundle(url: url)?.infoDictionary ?? [:], fileName: url.lastPathComponent) }

    static func name(info: [String: Any], fileName: String) -> String? {
        let baseName = fileName.lowercased().hasSuffix(".app") ? String(fileName.dropLast(4)) : fileName
        let candidates = [info["CFBundleDisplayName"] as? String, info["CFBundleName"] as? String, baseName]
        // Before `DisplayText.plain`, which makes the invisible visible.
        let name = candidates.lazy.compactMap { $0 }.first { !$0.trimmingCharacters(in: invisible).isEmpty }
        return name.map { DisplayText.plain($0).trimmingCharacters(in: .whitespaces) }
    }
}
