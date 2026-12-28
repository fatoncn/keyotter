import CryptoKit
import Darwin
import Foundation

/// Empty C signal handler used instead of `SIG_IGN`.
/// Unlike `SIG_IGN`, a caught signal handler is reset to `SIG_DFL` by the kernel across `execve`,
/// so child processes spawned by NanoKey (such as `sops` or commands run via `nanokey run`) never ignore `SIGTERM`.
@_cdecl("nanokey_empty_sigterm_handler")
private func nanokeyEmptySigtermHandler(_: Int32) {}

/// Turns `SIGTERM` into a main-queue callback (e.g. `NSApp.terminate(nil)`) without setting `SIG_IGN`.
public final class TerminationSignalHandler {
    private let source: DispatchSourceSignal
    private var previousAction = sigaction()
    private var hasPreviousAction = false
    private var stopped = false

    public init(queue: DispatchQueue = .main, onTerminate: @escaping @Sendable () -> Void) {
        var action = sigaction()
        action.__sigaction_u.__sa_handler = nanokeyEmptySigtermHandler
        sigemptyset(&action.sa_mask)
        action.sa_flags = SA_RESTART
        if sigaction(SIGTERM, &action, &previousAction) == 0 {
            hasPreviousAction = true
        }
        source = DispatchSource.makeSignalSource(signal: SIGTERM, queue: queue)
        source.setEventHandler(handler: onTerminate)
        source.resume()
    }

    public func stop() {
        guard !stopped else { return }
        stopped = true
        source.cancel()
        if hasPreviousAction {
            var old = previousAction
            _ = sigaction(SIGTERM, &old, nil)
            hasPreviousAction = false
        }
    }

    deinit { stop() }
}

public enum SelfUpdateError: LocalizedError, Equatable, Sendable {
    case notRunningFromAppBundle
    case missingCurrentVersion
    case missingReleaseAssets
    case invalidReleaseTag(String)
    case disallowedURL(String)
    case downloadFailed(String)
    case fileTooLarge(String, Int)
    case invalidPublicKey
    case invalidSignature
    case extractionFailed(String)
    case unexpectedArchiveLayout(String)
    case unsafeBundleEntry(String)
    case invalidCodeSignature(String)
    case invalidBundleMetadata(String)
    case versionCheckFailed(String)
    case busy
    case stagingPermissionDenied(String)
    case helperLaunchFailed(String)

    public var errorDescription: String? {
        switch self {
        case .notRunningFromAppBundle:
            return "当前未从 NanoKey.app 应用包运行，请前往发布页下载 .pkg 安装包。"
        case .missingCurrentVersion:
            return "无法读取当前应用版本号，请前往发布页下载 .pkg 安装包。"
        case .missingReleaseAssets:
            return "该版本缺少可验签的安装包或签名文件，请前往发布页手动下载。"
        case .invalidReleaseTag(let tag):
            return "发布标签格式非法：\(tag)"
        case .disallowedURL(let url):
            return "下载地址未通过安全白名单校验：\(url)"
        case .downloadFailed(let detail):
            return "下载更新失败：\(detail)"
        case .fileTooLarge(let name, let limit):
            return "文件 \(name) 超过大小上限（\(limit) 字节）"
        case .invalidPublicKey:
            return "内置发版验证公钥无效"
        case .invalidSignature:
            return "安装包 Ed25519 签名校验失败，已放弃更新。"
        case .extractionFailed(let detail):
            return "解压安装包失败：\(detail)"
        case .unexpectedArchiveLayout(let detail):
            return "安装包目录结构异常：\(detail)"
        case .unsafeBundleEntry(let path):
            return "安装包内包含不安全的符号链接或特殊文件：\(path)"
        case .invalidCodeSignature(let detail):
            return "新版本代码签名校验未通过：\(detail)"
        case .invalidBundleMetadata(let detail):
            return "新版本应用信息校验未通过：\(detail)"
        case .versionCheckFailed(let detail):
            return "新版本校验未通过：\(detail)"
        case .busy:
            return "当前有审批弹窗、快速填密或设置窗口正在处理，请先完成后再更新。"
        case .stagingPermissionDenied(let detail):
            return "无法写入应用目录（\(detail)），当前版本继续运行且内存授权未受影响。可前往发布页下载 .pkg 安装，或在「系统设置 → 隐私与安全性 → App 管理」放行 NanoKey 后重试。"
        case .helperLaunchFailed(let detail):
            return "无法启动更新替换进程：\(detail)"
        }
    }
}

/// Download outcome distinguishing HTTP 404 (eligible for `gh` fallback) from other errors.
public enum AssetDownloadResult: Sendable {
    case success(Data)
    case notFound
}

public struct SelfUpdateDependencies: Sendable {
    public typealias HTTPDownloader = @Sendable (_ url: URL, _ maxBytes: Int) async throws -> AssetDownloadResult
    public typealias GHAssetDownloader = @Sendable (_ tag: String, _ zipName: String, _ sigName: String, _ ghPaths: [String]) async throws -> (zip: Data, sig: Data)

    public var targetAppURL: URL
    public var currentVersion: SemVer?
    public var publicKeyBase64: String
    public var isBusy: @Sendable () -> Bool
    public var httpDownload: HTTPDownloader
    public var ghPaths: [String]
    public var ghDownload: GHAssetDownloader
    public var openExecutable: String
    public var mvExecutable: String
    public var maxWaitTenths: Int
    public var launchHelper: Bool
    public var terminate: @Sendable () -> Void

    public init(
        targetAppURL: URL = Bundle.main.bundleURL,
        currentVersion: SemVer? = UpdateChecker.currentVersion(Bundle.main.infoDictionary),
        publicKeyBase64: String = SelfUpdater.releasePublicKeyBase64,
        isBusy: @escaping @Sendable () -> Bool = { false },
        httpDownload: @escaping HTTPDownloader = { try await SelfUpdater.defaultHTTPDownload(url: $0, maxBytes: $1) },
        ghPaths: [String] = UpdateChecker.defaultGHPaths,
        ghDownload: @escaping GHAssetDownloader = { try await SelfUpdater.defaultGHDownload(tag: $0, zipName: $1, sigName: $2, ghPaths: $3) },
        openExecutable: String = "/usr/bin/open",
        mvExecutable: String = "/bin/mv",
        maxWaitTenths: Int = 150,
        launchHelper: Bool = true,
        terminate: @escaping @Sendable () -> Void
    ) {
        self.targetAppURL = targetAppURL
        self.currentVersion = currentVersion
        self.publicKeyBase64 = publicKeyBase64
        self.isBusy = isBusy
        self.httpDownload = httpDownload
        self.ghPaths = ghPaths
        self.ghDownload = ghDownload
        self.openExecutable = openExecutable
        self.mvExecutable = mvExecutable
        self.maxWaitTenths = maxWaitTenths
        self.launchHelper = launchHelper
        self.terminate = terminate
    }
}

/// Implements NanoKey's Ed25519-verified 9-step in-app self-update and post-launch cleanup.
public enum SelfUpdater {
    public static let releasePublicKeyBase64 = "OAhB1aUMmlnhpLvoGVx50lNarisf/HAM6M3acNC1rOU="
    public static let expectedBundleIdentifier = "com.fatoncn.nanokey"
    public static let maxZipBytes = 50 * 1024 * 1024
    public static let maxSignatureBytes = 4 * 1024

    // MARK: Ed25519

    public static func decodePublicKey(_ base64: String = releasePublicKeyBase64) throws -> Curve25519.Signing.PublicKey {
        let trimmed = base64.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let raw = Data(base64Encoded: trimmed), raw.count == 32, raw.contains(where: { $0 != 0 }) else {
            throw SelfUpdateError.invalidPublicKey
        }
        do {
            return try Curve25519.Signing.PublicKey(rawRepresentation: raw)
        } catch {
            throw SelfUpdateError.invalidPublicKey
        }
    }

    public static func verifySignature(
        zipData: Data,
        signatureBase64Data: Data,
        publicKeyBase64: String = releasePublicKeyBase64
    ) throws {
        let publicKey = try decodePublicKey(publicKeyBase64)
        let text = String(decoding: signatureBase64Data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let signature = Data(base64Encoded: text), signature.count == 64 else {
            throw SelfUpdateError.invalidSignature
        }
        guard publicKey.isValidSignature(signature, for: zipData) else {
            throw SelfUpdateError.invalidSignature
        }
    }

    // MARK: Redirect-guarded Ephemeral HTTPS Download

    static func makeEphemeralConfiguration(timeout: TimeInterval) -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = max(timeout, 60)
        return configuration
    }

    public static func downloadResponse(
        for request: URLRequest,
        maxBytes: Int,
        timeout: TimeInterval = 30,
        configuration: URLSessionConfiguration? = nil
    ) async throws -> (Data, URLResponse) {
        guard let initialURL = request.url, UpdateChecker.isAllowedDownloadURL(initialURL) else {
            throw SelfUpdateError.disallowedURL(request.url?.absoluteString ?? "")
        }
        let sessionConfig = configuration ?? makeEphemeralConfiguration(timeout: timeout)
        let delegate = RedirectGuardSessionDelegate(maxBytes: maxBytes, label: initialURL.lastPathComponent)
        let session = URLSession(configuration: sessionConfig, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        return try await delegate.run(request: request, in: session)
    }

    public static func defaultHTTPDownload(url: URL, maxBytes: Int) async throws -> AssetDownloadResult {
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
        request.setValue("NanoKey-Updater", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await downloadResponse(for: request, maxBytes: maxBytes, timeout: 60)
        guard let http = response as? HTTPURLResponse else {
            throw SelfUpdateError.downloadFailed("无效的 HTTP 响应")
        }
        if http.statusCode == 200 { return .success(data) }
        if http.statusCode == 404 { return .notFound }
        throw SelfUpdateError.downloadFailed("HTTP \(http.statusCode)")
    }

    public static func defaultGHDownload(
        tag: String,
        zipName: String,
        sigName: String,
        ghPaths: [String]
    ) async throws -> (zip: Data, sig: Data) {
        guard UpdateChecker.isValidReleaseTag(tag) else {
            throw SelfUpdateError.invalidReleaseTag(tag)
        }
        guard let gh = UpdateChecker.locateGH(in: ghPaths) else {
            throw SelfUpdateError.downloadFailed("匿名下载返回 404，且未找到已安装的 gh CLI")
        }
        return try await Task.detached(priority: .userInitiated) {
            let dir = try makeSecureTempDirectory(prefix: "nk-gh-")
            defer { try? FileManager.default.removeItem(at: dir) }
            do {
                _ = try Subprocess(
                    gh,
                    [
                        "release", "download", tag,
                        "--repo", UpdateChecker.repositorySlug,
                        "--dir", dir.path,
                        "--pattern", zipName,
                        "--pattern", sigName
                    ],
                    environment: UpdateChecker.ghEnvironment()
                ).run(timeout: 60)
            } catch {
                throw SelfUpdateError.downloadFailed("通过 gh 下载更新失败：\(error.localizedDescription)")
            }
            let zipPath = dir.appendingPathComponent(zipName).path
            let sigPath = dir.appendingPathComponent(sigName).path
            guard let zipFile = try? RegularFile(path: zipPath, maximumSize: maxZipBytes),
                  let sigFile = try? RegularFile(path: sigPath, maximumSize: maxSignatureBytes) else {
                throw SelfUpdateError.downloadFailed("gh 下载的安装包或签名文件缺失或超过大小上限")
            }
            return (zipFile.data, sigFile.data)
        }.value
    }

    // MARK: 9-Step Strict Pre-flight & Safe Replacement

    /// Executes the full 9-step self-update flow.
    /// Guarantees that `dependencies.terminate()` is ONLY called after same-directory staging and re-verification succeed.
    public static func performUpdate(
        _ update: AvailableUpdate,
        dependencies: SelfUpdateDependencies
    ) async throws {
        // Step 0: Busy guard before doing any work.
        guard !dependencies.isBusy() else { throw SelfUpdateError.busy }

        // Step 1: Confirm we are running from an `.app` bundle with a known current version.
        guard let currentVersion = dependencies.currentVersion else {
            throw SelfUpdateError.missingCurrentVersion
        }
        let targetAppURL = dependencies.targetAppURL.standardizedFileURL
        guard targetAppURL.pathExtension == "app",
              FileManager.default.fileExists(atPath: targetAppURL.appendingPathComponent("Contents/Info.plist").path) else {
            throw SelfUpdateError.notRunningFromAppBundle
        }
        guard UpdateChecker.isValidReleaseTag(update.tag) else {
            throw SelfUpdateError.invalidReleaseTag(update.tag)
        }
        guard let zipURL = update.zipURL, let sigURL = update.signatureURL else {
            throw SelfUpdateError.missingReleaseAssets
        }
        guard UpdateChecker.isAllowedDownloadURL(zipURL) else {
            throw SelfUpdateError.disallowedURL(zipURL.absoluteString)
        }
        guard UpdateChecker.isAllowedDownloadURL(sigURL) else {
            throw SelfUpdateError.disallowedURL(sigURL.absoluteString)
        }

        // Step 2: Fetch `.zip` and `.sig` (anonymous HTTPS first; ONLY HTTP 404 falls back to `gh`).
        let (zipData, sigData) = try await fetchReleaseAssets(update: update, zipURL: zipURL, sigURL: sigURL, dependencies: dependencies)

        // Step 3: Verify Ed25519 signature on raw `.zip` bytes BEFORE writing or extracting anything.
        try verifySignature(zipData: zipData, signatureBase64Data: sigData, publicKeyBase64: dependencies.publicKeyBase64)

        // Step 4: Write verified bytes into a `0700` staging directory and extract with `/usr/bin/ditto -x -k`.
        let stagingDir = try makeSecureTempDirectory(prefix: "nk-upd-")
        var keepStagingForHelper = false
        defer {
            if !keepStagingForHelper {
                try? FileManager.default.removeItem(at: stagingDir)
            }
        }

        let stagedZipURL = stagingDir.appendingPathComponent("release.zip")
        try AtomicFile.write(zipData, to: stagedZipURL.path, mode: 0o600, replacing: false)
        let extractedDir = stagingDir.appendingPathComponent("extracted")
        try FileManager.default.createDirectory(at: extractedDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try runCheckedTool("/usr/bin/ditto", ["-x", "-k", stagedZipURL.path, extractedDir.path], timeout: 30) {
            SelfUpdateError.extractionFailed($0)
        }

        // Step 5: Verify top-level has ONLY `NanoKey.app` and recursively verify zero symlinks or special files.
        let topEntries = try FileManager.default.contentsOfDirectory(atPath: extractedDir.path)
        guard topEntries == ["NanoKey.app"] else {
            throw SelfUpdateError.unexpectedArchiveLayout("顶层内容为 \(topEntries.sorted().joined(separator: ", "))")
        }
        let stagedAppURL = extractedDir.appendingPathComponent("NanoKey.app")
        try verifyTreeHasOnlyRegularFilesAndDirectories(at: stagedAppURL.path)

        // Step 6: Verify full code signature + hardened runtime + no `get-task-allow` on both binaries and all slices.
        try verifyBundleCodeSignature(at: stagedAppURL)

        // Step 7: Verify Info.plist metadata (Bundle ID, non-prerelease, version == tag && > current).
        try verifyBundleMetadata(at: stagedAppURL, expectedVersion: update.version, currentVersion: currentVersion)

        // Step 8: Stage sibling `.NanoKey.app.new.<pid>` in the target parent directory and re-verify `codesign`
        // BEFORE terminating the running agent. If write permission or App Management TCC blocks it, keep running!
        let pid = getpid()
        let parentDir = targetAppURL.deletingLastPathComponent()
        let newSiblingURL = parentDir.appendingPathComponent(".NanoKey.app.new.\(pid)")
        let oldBackupURL = parentDir.appendingPathComponent(".NanoKey.app.old.\(pid)")

        if FileManager.default.fileExists(atPath: newSiblingURL.path) {
            try? FileManager.default.removeItem(at: newSiblingURL)
        }
        do {
            try runCheckedTool("/usr/bin/ditto", [stagedAppURL.path, newSiblingURL.path], timeout: 30) {
                SelfUpdateError.stagingPermissionDenied($0)
            }
            try runCheckedTool("/usr/bin/codesign", ["--verify", "--deep", "--strict", "--all-architectures", newSiblingURL.path], timeout: 20) {
                SelfUpdateError.stagingPermissionDenied("暂存副本签名复核失败：\($0)")
            }
        } catch {
            try? FileManager.default.removeItem(at: newSiblingURL)
            if let updateError = error as? SelfUpdateError {
                throw updateError
            }
            throw SelfUpdateError.stagingPermissionDenied(error.localizedDescription)
        }

        // Step 9: Final busy check, then launch detached replacement script with positional args $1..$5 and terminate.
        guard !dependencies.isBusy() else {
            try? FileManager.default.removeItem(at: newSiblingURL)
            throw SelfUpdateError.busy
        }

        if dependencies.launchHelper {
            do {
                try launchReplacementHelper(
                    oldPID: pid,
                    targetAppPath: targetAppURL.path,
                    newSiblingPath: newSiblingURL.path,
                    oldBackupPath: oldBackupURL.path,
                    stagingDirPath: stagingDir.path,
                    openExecutable: dependencies.openExecutable,
                    mvExecutable: dependencies.mvExecutable,
                    maxWaitTenths: dependencies.maxWaitTenths
                )
            } catch {
                try? FileManager.default.removeItem(at: newSiblingURL)
                throw SelfUpdateError.helperLaunchFailed(error.localizedDescription)
            }
            keepStagingForHelper = true
        }

        dependencies.terminate()
    }

    private static func fetchReleaseAssets(
        update: AvailableUpdate,
        zipURL: URL,
        sigURL: URL,
        dependencies: SelfUpdateDependencies
    ) async throws -> (Data, Data) {
        let sigResult = try await dependencies.httpDownload(sigURL, maxSignatureBytes)
        switch sigResult {
        case .notFound:
            return try await dependencies.ghDownload(update.tag, update.zipAssetName, update.signatureAssetName, dependencies.ghPaths)
        case .success(let sigData):
            let zipResult = try await dependencies.httpDownload(zipURL, maxZipBytes)
            switch zipResult {
            case .notFound:
                return try await dependencies.ghDownload(update.tag, update.zipAssetName, update.signatureAssetName, dependencies.ghPaths)
            case .success(let zipData):
                return (zipData, sigData)
            }
        }
    }

    // MARK: Verification Helpers

    static func makeSecureTempDirectory(prefix: String) throws -> URL {
        let base = NSTemporaryDirectory()
        let templateString = (base as NSString).appendingPathComponent("\(prefix)XXXXXX")
        var template = Array(templateString.utf8CString)
        guard let created = mkdtemp(&template) else {
            throw NanoKeyError.posix("创建临时目录")
        }
        let path = String(cString: created)
        guard chmod(path, 0o700) == 0 else {
            try? FileManager.default.removeItem(atPath: path)
            throw NanoKeyError.posix("设置临时目录权限")
        }
        return URL(fileURLWithPath: path, isDirectory: true)
    }

    /// Walks a directory tree with `lstat` so symlinks are never followed and dotfiles/package internals are never skipped.
    static func verifyTreeHasOnlyRegularFilesAndDirectories(at rootPath: String) throws {
        var rootInfo = stat()
        guard lstat(rootPath, &rootInfo) == 0 else {
            throw SelfUpdateError.unexpectedArchiveLayout("无法读取 \(rootPath)")
        }
        guard rootInfo.st_mode & S_IFMT == S_IFDIR else {
            throw SelfUpdateError.unsafeBundleEntry(rootPath)
        }
        var stack = [rootPath]
        while let current = stack.popLast() {
            guard let dir = opendir(current) else {
                throw SelfUpdateError.unexpectedArchiveLayout("无法遍历目录 \(current)")
            }
            defer { closedir(dir) }
            while let entry = readdir(dir) {
                let name = withUnsafePointer(to: entry.pointee.d_name) {
                    $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) { String(cString: $0) }
                }
                if name == "." || name == ".." { continue }
                let child = current + "/" + name
                var info = stat()
                guard lstat(child, &info) == 0 else {
                    throw SelfUpdateError.unsafeBundleEntry(child)
                }
                switch info.st_mode & S_IFMT {
                case S_IFREG:
                    continue
                case S_IFDIR:
                    stack.append(child)
                default:
                    throw SelfUpdateError.unsafeBundleEntry(child)
                }
            }
        }
    }

    static func verifyBundleCodeSignature(at appURL: URL) throws {
        try runCheckedTool("/usr/bin/codesign", ["--verify", "--deep", "--strict", "--all-architectures", appURL.path], timeout: 20) {
            SelfUpdateError.invalidCodeSignature($0)
        }

        let agentPath = appURL.appendingPathComponent("Contents/MacOS/NanoKey").path
        let cliPath = appURL.appendingPathComponent("Contents/Helpers/nanokey").path
        let runtimeRegex = try NSRegularExpression(pattern: #"^CodeDirectory .*flags=.*\([^)]*runtime"#, options: [.anchorsMatchLines])

        for binary in [agentPath, cliPath] {
            var info = stat()
            guard lstat(binary, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
                throw SelfUpdateError.invalidCodeSignature("缺少可执行文件 \((binary as NSString).lastPathComponent)")
            }
            let lipoOut = try runToolCapturingCombinedOutput("/usr/bin/lipo", ["-archs", binary], timeout: 10)
            guard lipoOut.status == 0 else {
                throw SelfUpdateError.invalidCodeSignature("无法读取架构信息：\((binary as NSString).lastPathComponent)")
            }
            let archs = lipoOut.output.split(whereSeparator: \.isWhitespace).map(String.init)
            guard !archs.isEmpty else {
                throw SelfUpdateError.invalidCodeSignature("未检测到有效架构：\((binary as NSString).lastPathComponent)")
            }
            for arch in archs {
                let details = try runToolCapturingCombinedOutput(
                    "/usr/bin/codesign", ["-dv", "--entitlements", "-", "-a", arch, binary], timeout: 10
                )
                guard details.status == 0 else {
                    throw SelfUpdateError.invalidCodeSignature("读取签名详情失败（\(arch)）")
                }
                let text = details.output
                let range = NSRange(text.startIndex..<text.endIndex, in: text)
                let hasRuntime = runtimeRegex.firstMatch(in: text, range: range) != nil
                if !hasRuntime || text.contains("get-task-allow") {
                    throw SelfUpdateError.invalidCodeSignature("二进制缺少 hardened runtime 或包含 get-task-allow（\(arch)）")
                }
            }
        }
    }

    static func verifyBundleMetadata(at appURL: URL, expectedVersion: SemVer, currentVersion: SemVer) throws {
        let plistPath = appURL.appendingPathComponent("Contents/Info.plist").path
        guard let file = try RegularFile(path: plistPath, maximumSize: 256 * 1024),
              let plist = try PropertyListSerialization.propertyList(from: file.data, format: nil) as? [String: Any] else {
            throw SelfUpdateError.invalidBundleMetadata("无法读取 Info.plist")
        }
        guard (plist["CFBundleIdentifier"] as? String) == expectedBundleIdentifier else {
            throw SelfUpdateError.invalidBundleMetadata("Bundle ID 不匹配")
        }
        guard plist["NanoKeyDisplayVersion"] == nil else {
            throw SelfUpdateError.versionCheckFailed("拒绝安装预发布构建（含 NanoKeyDisplayVersion）")
        }
        guard let shortVersionString = plist["CFBundleShortVersionString"] as? String,
              let bundleVersion = SemVer(shortVersionString) else {
            throw SelfUpdateError.invalidBundleMetadata("无效的 CFBundleShortVersionString")
        }
        guard bundleVersion == expectedVersion else {
            throw SelfUpdateError.versionCheckFailed("包内版本 v\(bundleVersion) 与发布标签 v\(expectedVersion) 不一致")
        }
        guard bundleVersion > currentVersion else {
            throw SelfUpdateError.versionCheckFailed("包内版本 v\(bundleVersion) 不高于当前版本 v\(currentVersion)")
        }
    }

    // MARK: Detached Replacement Script

    static func replacementScript(maxWaitTenths: Int = 150) -> String {
        return """
        pid="$1"
        target="$2"
        new_app="$3"
        old_app="$4"
        staging="$5"
        open_cmd="${6:-/usr/bin/open}"
        mv_cmd="${7:-/bin/mv}"

        i=0
        while [ "$i" -lt \(max(1, maxWaitTenths)) ]; do
          if ! /bin/kill -0 "$pid" 2>/dev/null; then
            break
          fi
          /bin/sleep 0.1
          i=$((i + 1))
        done

        if /bin/kill -0 "$pid" 2>/dev/null; then
          /bin/rm -rf "$new_app" "$staging" 2>/dev/null || true
          exit 1
        fi

        /bin/rm -rf "$staging" 2>/dev/null || true

        if [ ! -d "$new_app" ]; then
          exit 1
        fi

        if ! "$mv_cmd" "$target" "$old_app"; then
          /bin/rm -rf "$new_app" 2>/dev/null || true
          "$open_cmd" -g "$target" 2>/dev/null || true
          exit 1
        fi

        if ! "$mv_cmd" "$new_app" "$target"; then
          "$mv_cmd" "$old_app" "$target" 2>/dev/null || true
          /bin/rm -rf "$new_app" 2>/dev/null || true
          "$open_cmd" -g "$target" 2>/dev/null || true
          exit 1
        fi

        opened=0
        attempt=0
        while [ "$attempt" -lt 3 ]; do
          if "$open_cmd" -g "$target" 2>/dev/null; then
            opened=1
            break
          fi
          /bin/sleep 0.5
          attempt=$((attempt + 1))
        done

        if [ "$opened" -eq 1 ]; then
          exit 0
        fi

        /usr/bin/logger -t NanoKey.updater "relaunch failed after 3 attempts; backup retained" 2>/dev/null || true
        printf 'NanoKey.updater: relaunch failed after 3 attempts; backup retained\\n' >&2
        exit 1
        """
    }

    @discardableResult
    static func launchReplacementHelper(
        oldPID: pid_t,
        targetAppPath: String,
        newSiblingPath: String,
        oldBackupPath: String,
        stagingDirPath: String,
        openExecutable: String = "/usr/bin/open",
        mvExecutable: String = "/bin/mv",
        maxWaitTenths: Int = 150,
        standardError: Any? = nil
    ) throws -> Process {
        let script = replacementScript(maxWaitTenths: maxWaitTenths)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = [
            "-c", script, "sh",
            String(oldPID), targetAppPath, newSiblingPath, oldBackupPath, stagingDirPath,
            openExecutable, mvExecutable
        ]
        process.environment = [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": userHomeDirectory()
        ]
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = standardError ?? FileHandle.nullDevice
        try process.run()
        return process
    }

    // MARK: Startup Cleanup

    /// Parses a canonical positive ASCII integer PID (digits only, no leading zero, > 0).
    static func parseCanonicalPID(_ suffix: String) -> pid_t? {
        guard !suffix.isEmpty, !suffix.hasPrefix("0"),
              suffix.utf8.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }),
              let pid = pid_t(suffix), pid > 0 else { return nil }
        return pid
    }

    private static func isRealDirectory(atPath path: String) -> Bool {
        var info = stat()
        return lstat(path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFDIR
    }

    private static func bundleIdentifierIfValidRegularPlist(atPath plistPath: String) -> String? {
        guard let file = try? RegularFile(path: plistPath, maximumSize: 256 * 1024),
              let plist = try? PropertyListSerialization.propertyList(from: file.data, format: nil) as? [String: Any],
              let bundleID = plist["CFBundleIdentifier"] as? String else { return nil }
        return bundleID
    }

    private static func isOwnedUpdateArtifact(at candidateURL: URL, isOld: Bool) -> Bool {
        guard isRealDirectory(atPath: candidateURL.path) else { return false }
        let contentsPath = candidateURL.appendingPathComponent("Contents").path
        guard isRealDirectory(atPath: contentsPath) else { return false }
        let plistPath = candidateURL.appendingPathComponent("Contents/Info.plist").path
        if isOld {
            return bundleIdentifierIfValidRegularPlist(atPath: plistPath) == expectedBundleIdentifier
        }
        var plistInfo = stat()
        if lstat(plistPath, &plistInfo) == 0 || errno != ENOENT {
            return bundleIdentifierIfValidRegularPlist(atPath: plistPath) == expectedBundleIdentifier
        }
        guard let topEntries = try? FileManager.default.contentsOfDirectory(atPath: candidateURL.path),
              topEntries == ["Contents"] else { return false }
        return true
    }

    /// Moves leftover `.NanoKey.app.old.<pid>` and stale `.NanoKey.app.new.<dead-pid>` NanoKey bundles
    /// next to the app into Trash (falling back to direct removal if Trash is unavailable).
    /// Any entry whose NanoKey ownership cannot be verified is skipped untouched.
    public static func cleanupStaleArtifacts(
        beside appURL: URL,
        trash: (URL) throws -> Void = { try FileManager.default.trashItem(at: $0, resultingItemURL: nil) },
        isProcessAlive: (pid_t) -> Bool = { pid in kill(pid, 0) == 0 || errno == EPERM },
        currentPID: pid_t = getpid()
    ) {
        let parent = appURL.standardizedFileURL.deletingLastPathComponent()
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: parent.path) else { return }
        let oldPrefix = ".NanoKey.app.old."
        let newPrefix = ".NanoKey.app.new."

        for name in entries {
            let isOld: Bool
            let suffix: String
            if name.hasPrefix(oldPrefix) {
                isOld = true
                suffix = String(name.dropFirst(oldPrefix.count))
            } else if name.hasPrefix(newPrefix) {
                isOld = false
                suffix = String(name.dropFirst(newPrefix.count))
            } else {
                continue
            }

            guard let pid = parseCanonicalPID(suffix), pid != currentPID else { continue }
            if !isOld && isProcessAlive(pid) { continue }

            let target = parent.appendingPathComponent(name)
            guard isOwnedUpdateArtifact(at: target, isOld: isOld) else { continue }
            do {
                try trash(target)
            } catch {
                try? FileManager.default.removeItem(at: target)
            }
        }
    }

    // MARK: Local Subprocess Helpers

    private static func runCheckedTool(
        _ executable: String,
        _ arguments: [String],
        timeout: TimeInterval,
        mapError: (String) -> SelfUpdateError
    ) throws {
        let result = try runToolCapturingCombinedOutput(executable, arguments, timeout: timeout)
        guard result.status == 0 else {
            let summary = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
            throw mapError(summary.isEmpty ? "退出码 \(result.status)" : summary)
        }
    }

    private static func runToolCapturingCombinedOutput(
        _ executable: String,
        _ arguments: [String],
        timeout: TimeInterval
    ) throws -> (status: Int32, output: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/var/empty"]
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        let pipe = Pipe()
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe
        process.standardError = pipe

        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        try process.run()
        try? pipe.fileHandleForWriting.close()

        let box = LockedDataBox()
        let drained = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            let data = (try? pipe.fileHandleForReading.readToEnd()) ?? Data()
            box.set(data)
            drained.signal()
        }

        let deadline = DispatchTime.now() + timeout
        guard drained.wait(timeout: deadline) == .success, exited.wait(timeout: deadline) == .success else {
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            return (124, "执行超时")
        }
        return (process.terminationStatus, String(decoding: box.get(), as: UTF8.self))
    }
}

private final class LockedDataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    func set(_ value: Data) { lock.withLock { data = value } }
    func get() -> Data { lock.withLock { data } }
}

/// Enforces HTTPS + official GitHub host allowlist on every redirect (capped at `maxRedirects`) and on the
/// final response URL, while capping response bytes as they stream in.
private final class RedirectGuardSessionDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    static let maxRedirects = 10

    private let lock = NSLock()
    private let maxBytes: Int
    private let label: String
    private var redirectCount = 0
    private var buffer = Data()
    private var response: URLResponse?
    private var overrideError: Error?
    private var continuation: CheckedContinuation<(Data, URLResponse), Error>?

    init(maxBytes: Int, label: String) {
        self.maxBytes = maxBytes
        self.label = label
    }

    func run(request: URLRequest, in session: URLSession) async throws -> (Data, URLResponse) {
        try await withCheckedThrowingContinuation { continuation in
            lock.withLock { self.continuation = continuation }
            let task = session.dataTask(with: request)
            task.resume()
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        let exceededRedirects: Bool = lock.withLock {
            redirectCount += 1
            if redirectCount > Self.maxRedirects {
                if overrideError == nil {
                    overrideError = SelfUpdateError.downloadFailed("重定向次数超过上限（\(Self.maxRedirects)）")
                }
                return true
            }
            return false
        }
        if exceededRedirects {
            task.cancel()
            completionHandler(nil)
            return
        }
        guard let url = request.url, UpdateChecker.isAllowedDownloadURL(url) else {
            lock.withLock {
                if overrideError == nil {
                    overrideError = SelfUpdateError.disallowedURL(request.url?.absoluteString ?? "")
                }
            }
            task.cancel()
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        let disallowedFinalURL = response.url.map { !UpdateChecker.isAllowedDownloadURL($0) } ?? true
        let tooLarge = response.expectedContentLength > 0 && response.expectedContentLength > Int64(maxBytes)
        lock.withLock {
            self.response = response
            if disallowedFinalURL && overrideError == nil {
                overrideError = SelfUpdateError.disallowedURL(response.url?.absoluteString ?? "")
            } else if tooLarge && overrideError == nil {
                overrideError = SelfUpdateError.fileTooLarge(label, maxBytes)
            }
        }
        if disallowedFinalURL || tooLarge {
            completionHandler(.cancel)
        } else {
            completionHandler(.allow)
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let exceeded: Bool = lock.withLock {
            if overrideError != nil { return true }
            if buffer.count + data.count > maxBytes {
                overrideError = SelfUpdateError.fileTooLarge(label, maxBytes)
                buffer.removeAll()
                return true
            }
            buffer.append(data)
            return false
        }
        if exceeded {
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let (cont, customError, data, resp): (CheckedContinuation<(Data, URLResponse), Error>?, Error?, Data, URLResponse?) = lock.withLock {
            let c = continuation
            continuation = nil
            return (c, overrideError, buffer, response)
        }
        guard let cont else { return }
        if let customError {
            cont.resume(throwing: customError)
        } else if let error {
            cont.resume(throwing: error)
        } else if let resp {
            cont.resume(returning: (data, resp))
        } else {
            cont.resume(throwing: SelfUpdateError.downloadFailed("未收到响应"))
        }
    }
}
