import CryptoKit
import Darwin
import Foundation
import MachO
import XCTest
@testable import KeyOtterCore

/// Custom URLProtocol to exercise the real `RedirectGuardSessionDelegate` and `URLSession` without network access.
private final class MockURLProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (response, data) = try handler(request)
            if (300...399).contains(response.statusCode),
               let location = response.value(forHTTPHeaderField: "Location"),
               let redirectURL = URL(string: location, relativeTo: request.url)?.absoluteURL {
                var newReq = URLRequest(url: redirectURL)
                newReq.httpMethod = request.httpMethod
                client?.urlProtocol(self, wasRedirectedTo: newReq, redirectResponse: response)
                return
            }
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            if !data.isEmpty {
                client?.urlProtocol(self, didLoad: data)
            }
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class SelfUpdaterTests: TemporaryDirectoryTestCase {

    // MARK: - Helpers

    private struct BundleOptions {
        var bundleIdentifier = "com.fatoncn.keyotter"
        var shortVersion = "0.8.0"
        var displayVersion: String? = nil
        var includeRuntime = true
        var includeGetTaskAllow = false
        var tamperAfterSigning = false
        var extraTopLevelFile = false
        var includeInternalSymlink = false
        var topLevelAppName = "KeyOtter.app"
    }

    private func runTool(_ path: String, _ arguments: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = arguments
        p.standardOutput = FileHandle.nullDevice
        let err = Pipe()
        p.standardError = err
        try p.run()
        p.waitUntilExit()
        if p.terminationStatus != 0 {
            let msg = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            XCTFail("\(path) \(arguments.joined(separator: " ")) failed (\(p.terminationStatus)): \(msg)")
        }
    }

    private func buildTestApp(at appURL: URL, options: BundleOptions = BundleOptions()) throws {
        let contents = appURL.appendingPathComponent("Contents")
        let macOS = contents.appendingPathComponent("MacOS")
        let helpers = contents.appendingPathComponent("Helpers")
        try FileManager.default.createDirectory(at: macOS, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: helpers, withIntermediateDirectories: true)

        let agentURL = macOS.appendingPathComponent("KeyOtter")
        let cliURL = helpers.appendingPathComponent("keyotter")
        try FileManager.default.copyItem(atPath: Self.cliBinary, toPath: agentURL.path)
        try FileManager.default.copyItem(atPath: Self.cliBinary, toPath: cliURL.path)
        XCTAssertEqual(chmod(agentURL.path, 0o755), 0)
        XCTAssertEqual(chmod(cliURL.path, 0o755), 0)

        let displayEntry = options.displayVersion.map { "<key>KeyOtterDisplayVersion</key><string>\($0)</string>" } ?? ""
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>CFBundleName</key><string>KeyOtter</string>
            <key>CFBundleIdentifier</key><string>\(options.bundleIdentifier)</string>
            <key>CFBundleExecutable</key><string>KeyOtter</string>
            <key>CFBundlePackageType</key><string>APPL</string>
            <key>CFBundleShortVersionString</key><string>\(options.shortVersion)</string>
            <key>CFBundleVersion</key><string>\(options.shortVersion)</string>
            \(displayEntry)
        </dict>
        </plist>
        """
        try Data(plist.utf8).write(to: contents.appendingPathComponent("Info.plist"))

        var entitlementsPath: String?
        if options.includeGetTaskAllow {
            let entURL = URL(fileURLWithPath: directory).appendingPathComponent("ent-\(UUID().uuidString).plist")
            let entPlist = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>
            """
            try Data(entPlist.utf8).write(to: entURL)
            entitlementsPath = entURL.path
        }

        func sign(_ target: String, identifier: String? = nil) throws {
            var args = ["--force"]
            if options.includeRuntime { args += ["--options", "runtime"] }
            if let identifier { args += ["--identifier", identifier] }
            if let entitlementsPath { args += ["--entitlements", entitlementsPath] }
            args += ["-s", "-", target]
            try runTool("/usr/bin/codesign", args)
        }

        try sign(cliURL.path, identifier: "com.fatoncn.keyotter.cli")
        try sign(agentURL.path, identifier: "com.fatoncn.keyotter")
        try sign(appURL.path)

        if options.includeInternalSymlink {
            let linkPath = contents.appendingPathComponent("evil-link").path
            XCTAssertEqual(symlink("/etc/passwd", linkPath), 0)
        }
        if options.tamperAfterSigning {
            let infoURL = contents.appendingPathComponent("Info.plist")
            var data = try Data(contentsOf: infoURL)
            data.append(Data("<!-- tampered -->".utf8))
            try data.write(to: infoURL)
        }
    }

    private func buildSignedArchive(
        key: Curve25519.Signing.PrivateKey,
        options: BundleOptions = BundleOptions()
    ) throws -> (zip: Data, sig: Data) {
        let stage = URL(fileURLWithPath: directory).appendingPathComponent("pkg-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: stage, withIntermediateDirectories: true)
        let appURL = stage.appendingPathComponent(options.topLevelAppName)
        try buildTestApp(at: appURL, options: options)

        if options.extraTopLevelFile {
            try Data("extra".utf8).write(to: stage.appendingPathComponent("README.txt"))
        }

        let zipURL = URL(fileURLWithPath: directory).appendingPathComponent("archive-\(UUID().uuidString).zip")
        if options.extraTopLevelFile {
            try runTool("/usr/bin/ditto", ["-c", "-k", stage.path, zipURL.path])
        } else {
            try runTool("/usr/bin/ditto", ["-c", "-k", "--keepParent", appURL.path, zipURL.path])
        }
        let zipData = try Data(contentsOf: zipURL)
        let signature = try key.signature(for: zipData)
        let sigData = Data((signature.base64EncodedString() + "\n").utf8)
        return (zipData, sigData)
    }

    private func makeUpdate(tag: String = "v0.8.0", version: String = "0.8.0") -> AvailableUpdate {
        let ver = SemVer(version)!
        return AvailableUpdate(
            version: ver,
            tag: tag,
            url: URL(string: "https://github.com/fatoncn/keyotter/releases/tag/\(tag)")!,
            zipURL: URL(string: "https://github.com/fatoncn/keyotter/releases/download/\(tag)/KeyOtter-v\(ver)-macos-universal.zip")!,
            signatureURL: URL(string: "https://github.com/fatoncn/keyotter/releases/download/\(tag)/KeyOtter-v\(ver)-macos-universal.zip.sig")!
        )
    }

    private func makeInstalledTarget(version: String = "0.7.0", inside parentDir: URL? = nil) throws -> URL {
        let parent = parentDir ?? URL(fileURLWithPath: directory).appendingPathComponent("Apps-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        let target = parent.appendingPathComponent("KeyOtter.app")
        try buildTestApp(at: target, options: BundleOptions(shortVersion: version))
        return target
    }

    private func makeMockConfig() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockURLProtocol.self]
        return config
    }

    // MARK: - 1. Built-in Public Key & Ed25519 Verification

    func testBuiltInPublicKeyIsValidAndNonZero() throws {
        XCTAssertEqual(SelfUpdater.releasePublicKeyBase64, "OAhB1aUMmlnhpLvoGVx50lNarisf/HAM6M3acNC1rOU=")
        let raw = try XCTUnwrap(Data(base64Encoded: SelfUpdater.releasePublicKeyBase64))
        XCTAssertEqual(raw.count, 32)
        XCTAssertTrue(raw.contains(where: { $0 != 0 }))
        let key = try SelfUpdater.decodePublicKey(SelfUpdater.releasePublicKeyBase64)
        XCTAssertEqual(key.rawRepresentation, raw)

        // All-zero key must be rejected.
        let allZero = Data(repeating: 0, count: 32).base64EncodedString()
        XCTAssertThrowsError(try SelfUpdater.decodePublicKey(allZero)) { error in
            XCTAssertEqual(error as? SelfUpdateError, .invalidPublicKey)
        }
    }

    func testSignatureRejectsTamperedZipTamperedSigWrongKeyAndMalformedSig() throws {
        let key = Curve25519.Signing.PrivateKey()
        let otherKey = Curve25519.Signing.PrivateKey()
        let pub = key.publicKey.rawRepresentation.base64EncodedString()
        let otherPub = otherKey.publicKey.rawRepresentation.base64EncodedString()
        let zip = Data("authentic archive bytes".utf8)
        let sigRaw = try key.signature(for: zip)
        let sig = Data((sigRaw.base64EncodedString() + "\n").utf8)

        XCTAssertNoThrow(try SelfUpdater.verifySignature(zipData: zip, signatureBase64Data: sig, publicKeyBase64: pub))

        // Tampered zip
        var badZip = zip
        badZip[0] ^= 0xFF
        XCTAssertThrowsError(try SelfUpdater.verifySignature(zipData: badZip, signatureBase64Data: sig, publicKeyBase64: pub)) {
            XCTAssertEqual($0 as? SelfUpdateError, .invalidSignature)
        }

        // Tampered signature
        var badSigRaw = sigRaw
        badSigRaw[10] ^= 0x01
        let badSig = Data(badSigRaw.base64EncodedString().utf8)
        XCTAssertThrowsError(try SelfUpdater.verifySignature(zipData: zip, signatureBase64Data: badSig, publicKeyBase64: pub)) {
            XCTAssertEqual($0 as? SelfUpdateError, .invalidSignature)
        }

        // Wrong public key
        XCTAssertThrowsError(try SelfUpdater.verifySignature(zipData: zip, signatureBase64Data: sig, publicKeyBase64: otherPub)) {
            XCTAssertEqual($0 as? SelfUpdateError, .invalidSignature)
        }

        // Malformed / truncated / empty signature
        for bad in ["", "not-base64!!!", Data(repeating: 1, count: 32).base64EncodedString()] {
            XCTAssertThrowsError(try SelfUpdater.verifySignature(zipData: zip, signatureBase64Data: Data(bad.utf8), publicKeyBase64: pub)) {
                XCTAssertEqual($0 as? SelfUpdateError, .invalidSignature)
            }
        }
    }

    // MARK: - 2. Redirect Allowlist, HTTP Downgrade & Size Limit

    func testDownloadRejectsDisallowedRedirectHTTPDowngradeAndOversizedBody() async throws {
        defer { MockURLProtocol.handler = nil }

        // Direct HTTP downgrade
        let httpReq = URLRequest(url: URL(string: "http://github.com/fatoncn/keyotter/releases/latest")!)
        do {
            _ = try await SelfUpdater.downloadResponse(for: httpReq, maxBytes: 1024, configuration: makeMockConfig())
            XCTFail("Expected HTTP downgrade rejection")
        } catch let error as SelfUpdateError {
            guard case .disallowedURL = error else { return XCTFail("Unexpected error: \(error)") }
        }

        // Redirect from github.com to evil host
        MockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 302,
                httpVersion: nil,
                headerFields: ["Location": "https://evil.example.com/payload.zip"]
            )!
            return (resp, Data())
        }
        do {
            let req = URLRequest(url: URL(string: "https://github.com/fatoncn/keyotter/releases/download/v0.8.0/a.zip")!)
            _ = try await SelfUpdater.downloadResponse(for: req, maxBytes: 1024, configuration: makeMockConfig())
            XCTFail("Expected disallowed redirect host rejection")
        } catch let error as SelfUpdateError {
            guard case .disallowedURL(let url) = error else { return XCTFail("Unexpected error: \(error)") }
            XCTAssertTrue(url.contains("evil.example.com"))
        }

        // Redirect from HTTPS to HTTP downgrade on github.com
        MockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 302,
                httpVersion: nil,
                headerFields: ["Location": "http://release-assets.githubusercontent.com/payload.zip"]
            )!
            return (resp, Data())
        }
        do {
            let req = URLRequest(url: URL(string: "https://github.com/fatoncn/keyotter/releases/download/v0.8.0/a.zip")!)
            _ = try await SelfUpdater.downloadResponse(for: req, maxBytes: 1024, configuration: makeMockConfig())
            XCTFail("Expected HTTPS->HTTP downgrade redirect rejection")
        } catch let error as SelfUpdateError {
            guard case .disallowedURL(let url) = error else { return XCTFail("Unexpected error: \(error)") }
            XCTAssertTrue(url.hasPrefix("http://"))
        }

        // Allowed redirect to release-assets.githubusercontent.com succeeds
        MockURLProtocol.handler = { req in
            if req.url?.host == "github.com" {
                let resp = HTTPURLResponse(
                    url: req.url!,
                    statusCode: 302,
                    httpVersion: nil,
                    headerFields: ["Location": "https://release-assets.githubusercontent.com/file.sig"]
                )!
                return (resp, Data())
            }
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, Data("ok".utf8))
        }
        let okReq = URLRequest(url: URL(string: "https://github.com/fatoncn/keyotter/releases/download/v0.8.0/file.sig")!)
        let (data, _) = try await SelfUpdater.downloadResponse(for: okReq, maxBytes: 1024, configuration: makeMockConfig())
        XCTAssertEqual(String(decoding: data, as: UTF8.self), "ok")

        // Oversized response rejected
        MockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, Data(repeating: 0x41, count: 5000))
        }
        do {
            let req = URLRequest(url: URL(string: "https://release-assets.githubusercontent.com/big.sig")!)
            _ = try await SelfUpdater.downloadResponse(for: req, maxBytes: 4096, configuration: makeMockConfig())
            XCTFail("Expected size limit rejection")
        } catch let error as SelfUpdateError {
            guard case .fileTooLarge = error else { return XCTFail("Unexpected error: \(error)") }
        }

        // Explicit port and parent traversal paths rejected
        for badURLString in [
            "https://github.com:443/fatoncn/keyotter/releases/download/v0.8.0/a.zip",
            "https://github.com:8443/fatoncn/keyotter/releases/download/v0.8.0/a.zip",
            "https://github.com/fatoncn/keyotter/../other/a.zip",
            "https://github.com/fatoncn/keyotter/%2e%2e/other/a.zip",
            "https://github.com/fatoncn/keyotter/%2E./other/a.zip"
        ] {
            let badURL = try XCTUnwrap(URL(string: badURLString))
            XCTAssertFalse(UpdateChecker.isAllowedDownloadURL(badURL), badURLString)
            do {
                _ = try await SelfUpdater.downloadResponse(for: URLRequest(url: badURL), maxBytes: 1024, configuration: makeMockConfig())
                XCTFail("Expected rejection for \(badURLString)")
            } catch let error as SelfUpdateError {
                guard case .disallowedURL = error else { return XCTFail("Unexpected error: \(error)") }
            }
        }

        // Redirect count exceeding maxRedirects (10) rejected
        let redirectCounter = Recorder<Int>()
        MockURLProtocol.handler = { req in
            let step = redirectCounter.values.count + 1
            redirectCounter.append(step)
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 302,
                httpVersion: nil,
                headerFields: ["Location": "https://objects.githubusercontent.com/hop/\(step)"]
            )!
            return (resp, Data())
        }
        do {
            let req = URLRequest(url: URL(string: "https://github.com/fatoncn/keyotter/releases/download/v0.8.0/a.zip")!)
            _ = try await SelfUpdater.downloadResponse(for: req, maxBytes: 1024, configuration: makeMockConfig())
            XCTFail("Expected maxRedirects rejection")
        } catch let error as SelfUpdateError {
            guard case .downloadFailed(let detail) = error else { return XCTFail("Unexpected error: \(error)") }
            XCTAssertTrue(detail.contains("重定向次数超过上限"))
            XCTAssertEqual(redirectCounter.values.count, 11)
        }

        // Disallowed final response.url rejected in didReceive response
        MockURLProtocol.handler = { _ in
            let evilRespURL = URL(string: "https://evil.example.com/spoofed.zip")!
            let resp = HTTPURLResponse(url: evilRespURL, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, Data("evil".utf8))
        }
        do {
            let req = URLRequest(url: URL(string: "https://github.com/fatoncn/keyotter/releases/download/v0.8.0/a.zip")!)
            _ = try await SelfUpdater.downloadResponse(for: req, maxBytes: 1024, configuration: makeMockConfig())
            XCTFail("Expected final response.url rejection")
        } catch let error as SelfUpdateError {
            guard case .disallowedURL(let url) = error else { return XCTFail("Unexpected error: \(error)") }
            XCTAssertTrue(url.contains("evil.example.com"))
        }
    }

    // MARK: - 3. Release Query & Tag Validation

    func testReleaseQueryTakesOneAnonymousRequest() async throws {
        let download = "https://github.com/fatoncn/keyotter/releases/download/v0.8.0/KeyOtter-v0.8.0-macos-universal.zip"
        let releaseJSON = Data("""
        {
          "tag_name": "v0.8.0",
          "html_url": "https://github.com/fatoncn/keyotter/releases/tag/v0.8.0",
          "draft": false,
          "prerelease": false,
          "assets": [
            {"name": "KeyOtter-v0.8.0-macos-universal.zip", "browser_download_url": "\(download)"},
            {"name": "KeyOtter-v0.8.0-macos-universal.zip.sig", "browser_download_url": "\(download).sig"}
          ]
        }
        """.utf8)
        for status in [200, 404, 500] {
            let requests = Recorder<URLRequest>()
            let result = await UpdateChecker.checkForUpdate(from: SemVer("0.7.0")!) { request in
                requests.append(request)
                return (releaseJSON, HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
            }
            XCTAssertEqual(requests.values.count, 1)
            XCTAssertNil(requests.values[0].value(forHTTPHeaderField: "Authorization"))
            if status == 200 {
                guard case .available(let update) = result else { return XCTFail("Expected available: \(result)") }
                XCTAssertEqual(update.zipURL?.absoluteString, download)
                XCTAssertTrue(update.supportsSelfUpdate)
            } else {
                XCTAssertEqual(result, .failed("检查更新失败（HTTP \(status)）"))
            }
        }
    }

    func testOnlyPlainVersionTagsAreAccepted() {
        for badTag in ["", "0.8.0", "-v0.8.0", "--help", "v0.8.0-beta.1", "v01.0.0", "vv0.8.0", "v0.8.0;rm"] {
            XCTAssertFalse(UpdateChecker.isValidReleaseTag(badTag), badTag)
        }
        XCTAssertTrue(UpdateChecker.isValidReleaseTag("v0.8.0"))
    }

    // MARK: - 4. Pre-Flight Rejection Matrix

    func testPreflightRejectsInvalidBundles() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let pub = key.publicKey.rawRepresentation.base64EncodedString()
        let target = try makeInstalledTarget(version: "0.7.0")
        let terminated = Recorder<Bool>()

        func attempt(
            current: String = "0.7.0",
            announcedTag: String = "v0.8.0",
            announcedVersion: String = "0.8.0",
            options: BundleOptions
        ) async -> SelfUpdateError? {
            do {
                let (zip, sig) = try buildSignedArchive(key: key, options: options)
                let update = makeUpdate(tag: announcedTag, version: announcedVersion)
                let deps = SelfUpdateDependencies(
                    targetAppURL: target,
                    currentVersion: SemVer(current),
                    publicKeyBase64: pub,
                    httpDownload: { url, _ in
                        url.pathExtension == "sig" ? sig : zip
                    },
                    launchHelper: false,
                    terminate: { terminated.append(true) }
                )
                try await SelfUpdater.performUpdate(update, dependencies: deps)
                return nil
            } catch let error as SelfUpdateError {
                return error
            } catch {
                XCTFail("Unexpected non-SelfUpdateError: \(error)")
                return nil
            }
        }

        // Downgrade
        if let err = await attempt(current: "0.9.0", announcedTag: "v0.8.0", announcedVersion: "0.8.0", options: BundleOptions(shortVersion: "0.8.0")) {
            guard case .versionCheckFailed = err else { return XCTFail("Wrong error for downgrade: \(err)") }
        } else { XCTFail("Expected downgrade rejection") }

        // Same version
        if let err = await attempt(current: "0.8.0", announcedTag: "v0.8.0", announcedVersion: "0.8.0", options: BundleOptions(shortVersion: "0.8.0")) {
            guard case .versionCheckFailed = err else { return XCTFail("Wrong error for same version: \(err)") }
        } else { XCTFail("Expected same-version rejection") }

        // Tag / Info.plist version mismatch
        if let err = await attempt(current: "0.7.0", announcedTag: "v0.9.0", announcedVersion: "0.9.0", options: BundleOptions(shortVersion: "0.8.0")) {
            guard case .versionCheckFailed = err else { return XCTFail("Wrong error for tag mismatch: \(err)") }
        } else { XCTFail("Expected tag mismatch rejection") }

        // Pre-release build (KeyOtterDisplayVersion present)
        if let err = await attempt(options: BundleOptions(shortVersion: "0.8.0", displayVersion: "0.8.0-beta.1")) {
            guard case .versionCheckFailed = err else { return XCTFail("Wrong error for prerelease: \(err)") }
        } else { XCTFail("Expected prerelease rejection") }

        // Wrong Bundle ID
        if let err = await attempt(options: BundleOptions(bundleIdentifier: "com.evil.other")) {
            guard case .invalidBundleMetadata = err else { return XCTFail("Wrong error for bundle ID: \(err)") }
        } else { XCTFail("Expected wrong Bundle ID rejection") }

        // Extra top-level file
        if let err = await attempt(options: BundleOptions(extraTopLevelFile: true)) {
            guard case .unexpectedArchiveLayout = err else { return XCTFail("Wrong error for extra top-level file: \(err)") }
        } else { XCTFail("Expected extra top-level file rejection") }

        // Symlink inside .app
        if let err = await attempt(options: BundleOptions(includeInternalSymlink: true)) {
            guard case .unsafeBundleEntry = err else { return XCTFail("Wrong error for internal symlink: \(err)") }
        } else { XCTFail("Expected internal symlink rejection") }

        // Broken code signature
        if let err = await attempt(options: BundleOptions(tamperAfterSigning: true)) {
            guard case .invalidCodeSignature = err else { return XCTFail("Wrong error for broken signature: \(err)") }
        } else { XCTFail("Expected broken signature rejection") }

        // Missing hardened runtime
        if let err = await attempt(options: BundleOptions(includeRuntime: false)) {
            guard case .invalidCodeSignature = err else { return XCTFail("Wrong error for missing runtime: \(err)") }
        } else { XCTFail("Expected missing runtime rejection") }

        // get-task-allow present
        if let err = await attempt(options: BundleOptions(includeRuntime: true, includeGetTaskAllow: true)) {
            guard case .invalidCodeSignature = err else { return XCTFail("Wrong error for get-task-allow: \(err)") }
        } else { XCTFail("Expected get-task-allow rejection") }

        XCTAssertTrue(terminated.values.isEmpty, "No failed pre-flight may terminate the app")
    }

    // MARK: - 5. Busy Guard & Read-Only Target Directory (0555)

    func testBusyGuardBlocksUpdateBeforeTerminate() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let pub = key.publicKey.rawRepresentation.base64EncodedString()
        let (zip, sig) = try buildSignedArchive(key: key)
        let target = try makeInstalledTarget(version: "0.7.0")
        let terminated = Recorder<Bool>()

        // Busy before start
        let depsBefore = SelfUpdateDependencies(
            targetAppURL: target,
            currentVersion: SemVer("0.7.0"),
            publicKeyBase64: pub,
            isBusy: { true },
            httpDownload: { url, _ in url.pathExtension == "sig" ? sig : zip },
            launchHelper: false,
            terminate: { terminated.append(true) }
        )
        do {
            try await SelfUpdater.performUpdate(makeUpdate(), dependencies: depsBefore)
            XCTFail("Expected busy error")
        } catch let error as SelfUpdateError {
            XCTAssertEqual(error, .busy)
        }

        // Becomes busy mid-flight (after download/staging, before launch & terminate)
        let busyState = Recorder<Bool>()
        let depsMid = SelfUpdateDependencies(
            targetAppURL: target,
            currentVersion: SemVer("0.7.0"),
            publicKeyBase64: pub,
            isBusy: { !busyState.values.isEmpty },
            httpDownload: { url, _ in
                if url.pathExtension != "sig" { busyState.append(true) }
                return url.pathExtension == "sig" ? sig : zip
            },
            launchHelper: false,
            terminate: { terminated.append(true) }
        )
        do {
            try await SelfUpdater.performUpdate(makeUpdate(), dependencies: depsMid)
            XCTFail("Expected busy error before terminate")
        } catch let error as SelfUpdateError {
            XCTAssertEqual(error, .busy)
        }
        XCTAssertTrue(terminated.values.isEmpty)
        let siblings = try FileManager.default.contentsOfDirectory(atPath: target.deletingLastPathComponent().path)
        XCTAssertEqual(siblings, ["KeyOtter.app"], "staged .new must be cleaned up when aborted for busy")
    }

    func testReadOnlyParentDirectoryFailsSafelyWithoutTerminating() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let pub = key.publicKey.rawRepresentation.base64EncodedString()
        let (zip, sig) = try buildSignedArchive(key: key)

        let readOnlyDir = URL(fileURLWithPath: directory).appendingPathComponent("ReadOnlyApps")
        let target = try makeInstalledTarget(version: "0.7.0", inside: readOnlyDir)
        XCTAssertEqual(chmod(readOnlyDir.path, 0o555), 0)
        defer { _ = chmod(readOnlyDir.path, 0o755) }

        let terminated = Recorder<Bool>()
        let deps = SelfUpdateDependencies(
            targetAppURL: target,
            currentVersion: SemVer("0.7.0"),
            publicKeyBase64: pub,
            httpDownload: { url, _ in url.pathExtension == "sig" ? sig : zip },
            launchHelper: false,
            terminate: { terminated.append(true) }
        )
        do {
            try await SelfUpdater.performUpdate(makeUpdate(), dependencies: deps)
            XCTFail("Expected stagingPermissionDenied")
        } catch let error as SelfUpdateError {
            guard case .stagingPermissionDenied = error else {
                return XCTFail("Unexpected error: \(error)")
            }
        }
        XCTAssertTrue(terminated.values.isEmpty, "Must NOT terminate when parent directory is unwritable")
        XCTAssertTrue(FileManager.default.fileExists(atPath: target.path), "Original app must remain intact")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: readOnlyDir.path), ["KeyOtter.app"])
    }

    // MARK: - 6. Replacement Script: Normal Replace, Rollback, Live-PID Guard

    func testReplacementScriptNormalSwapRollbackAndAlivePIDProtection() throws {
        // Fake open executable that records the launched target instead of calling LaunchServices.
        let openLog = URL(fileURLWithPath: directory).appendingPathComponent("open.log")
        let fakeOpen = URL(fileURLWithPath: directory).appendingPathComponent("fake-open")
        try Data("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '\(openLog.path)'\nexit 0\n".utf8).write(to: fakeOpen)
        XCTAssertEqual(chmod(fakeOpen.path, 0o755), 0)

        // (A) Normal replacement after a short-lived process exits
        let dirA = URL(fileURLWithPath: directory).appendingPathComponent("swap-ok")
        try FileManager.default.createDirectory(at: dirA, withIntermediateDirectories: true)
        let targetA = dirA.appendingPathComponent("KeyOtter.app")
        let newA = dirA.appendingPathComponent(".KeyOtter.app.new.123")
        let oldA = dirA.appendingPathComponent(".KeyOtter.app.old.123")
        let stagingA = dirA.appendingPathComponent("staging")
        try FileManager.default.createDirectory(at: targetA, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: newA, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: stagingA, withIntermediateDirectories: true)
        try Data("v0.7.0".utf8).write(to: targetA.appendingPathComponent("ver"))
        try Data("v0.8.0".utf8).write(to: newA.appendingPathComponent("ver"))

        let shortChild = Process()
        shortChild.executableURL = URL(fileURLWithPath: "/bin/sleep")
        shortChild.arguments = ["0.2"]
        try shortChild.run()

        let helperA = try SelfUpdater.launchReplacementHelper(
            oldPID: shortChild.processIdentifier,
            targetAppPath: targetA.path,
            newSiblingPath: newA.path,
            oldBackupPath: oldA.path,
            stagingDirPath: stagingA.path,
            openExecutable: fakeOpen.path,
            maxWaitTenths: 50
        )
        shortChild.waitUntilExit()
        helperA.waitUntilExit()
        XCTAssertEqual(helperA.terminationStatus, 0)
        XCTAssertEqual(try String(contentsOf: targetA.appendingPathComponent("ver"), encoding: .utf8), "v0.8.0")
        XCTAssertEqual(try String(contentsOf: oldA.appendingPathComponent("ver"), encoding: .utf8), "v0.7.0")
        XCTAssertFalse(FileManager.default.fileExists(atPath: newA.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: stagingA.path))
        let openOutputA = try String(contentsOf: openLog, encoding: .utf8)
        XCTAssertTrue(openOutputA.contains("-g \(targetA.path)"))

        // (B) Rollback when moving new -> target fails
        let dirB = URL(fileURLWithPath: directory).appendingPathComponent("swap-rollback")
        try FileManager.default.createDirectory(at: dirB, withIntermediateDirectories: true)
        let targetB = dirB.appendingPathComponent("KeyOtter.app")
        let newB = dirB.appendingPathComponent(".KeyOtter.app.new.456")
        let oldB = dirB.appendingPathComponent(".KeyOtter.app.old.456")
        let stagingB = dirB.appendingPathComponent("staging")
        try FileManager.default.createDirectory(at: targetB, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: newB, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: stagingB, withIntermediateDirectories: true)
        try Data("v0.7.0".utf8).write(to: targetB.appendingPathComponent("ver"))
        try Data("v0.8.0".utf8).write(to: newB.appendingPathComponent("ver"))

        // Fake mv: fails specifically when moving newB -> targetB, passes all other moves
        let fakeMV = URL(fileURLWithPath: directory).appendingPathComponent("fake-mv")
        let mvScript = """
        #!/bin/sh
        if [ "$1" = '\(newB.path)' ] && [ "$2" = '\(targetB.path)' ]; then
          exit 1
        fi
        exec /bin/mv "$@"
        """
        try Data(mvScript.utf8).write(to: fakeMV)
        XCTAssertEqual(chmod(fakeMV.path, 0o755), 0)

        let helperB = try SelfUpdater.launchReplacementHelper(
            oldPID: shortChild.processIdentifier, // already exited
            targetAppPath: targetB.path,
            newSiblingPath: newB.path,
            oldBackupPath: oldB.path,
            stagingDirPath: stagingB.path,
            openExecutable: fakeOpen.path,
            mvExecutable: fakeMV.path,
            maxWaitTenths: 10
        )
        helperB.waitUntilExit()
        XCTAssertNotEqual(helperB.terminationStatus, 0)
        XCTAssertEqual(try String(contentsOf: targetB.appendingPathComponent("ver"), encoding: .utf8), "v0.7.0", "Old app must be rolled back")
        XCTAssertFalse(FileManager.default.fileExists(atPath: newB.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: oldB.path))
        let openOutputB = try String(contentsOf: openLog, encoding: .utf8)
        XCTAssertTrue(openOutputB.contains("-g \(targetB.path)"), "Old app must be relaunched on rollback")

        // (C) Old process still alive past timeout: target must NOT be touched, new & staging removed
        let dirC = URL(fileURLWithPath: directory).appendingPathComponent("swap-alive")
        try FileManager.default.createDirectory(at: dirC, withIntermediateDirectories: true)
        let targetC = dirC.appendingPathComponent("KeyOtter.app")
        let newC = dirC.appendingPathComponent(".KeyOtter.app.new.789")
        let oldC = dirC.appendingPathComponent(".KeyOtter.app.old.789")
        let stagingC = dirC.appendingPathComponent("staging")
        try FileManager.default.createDirectory(at: targetC, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: newC, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: stagingC, withIntermediateDirectories: true)
        try Data("v0.7.0".utf8).write(to: targetC.appendingPathComponent("ver"))
        try Data("v0.8.0".utf8).write(to: newC.appendingPathComponent("ver"))

        let stubbornChild = Process()
        stubbornChild.executableURL = URL(fileURLWithPath: "/bin/sleep")
        stubbornChild.arguments = ["30"]
        try stubbornChild.run()
        defer {
            if stubbornChild.isRunning { kill(stubbornChild.processIdentifier, SIGKILL) }
            stubbornChild.waitUntilExit()
        }

        let helperC = try SelfUpdater.launchReplacementHelper(
            oldPID: stubbornChild.processIdentifier,
            targetAppPath: targetC.path,
            newSiblingPath: newC.path,
            oldBackupPath: oldC.path,
            stagingDirPath: stagingC.path,
            openExecutable: fakeOpen.path,
            maxWaitTenths: 3
        )
        helperC.waitUntilExit()
        XCTAssertNotEqual(helperC.terminationStatus, 0)
        XCTAssertEqual(try String(contentsOf: targetC.appendingPathComponent("ver"), encoding: .utf8), "v0.7.0")
        XCTAssertFalse(FileManager.default.fileExists(atPath: newC.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: stagingC.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: oldC.path))

        // (D) Relaunch succeeds on 3rd attempt -> exit 0
        let dirD = URL(fileURLWithPath: directory).appendingPathComponent("swap retry ok")
        try FileManager.default.createDirectory(at: dirD, withIntermediateDirectories: true)
        let targetD = dirD.appendingPathComponent("KeyOtter.app")
        let newD = dirD.appendingPathComponent(".KeyOtter.app.new.901")
        let oldD = dirD.appendingPathComponent(".KeyOtter.app.old.901")
        let stagingD = dirD.appendingPathComponent("staging")
        try FileManager.default.createDirectory(at: targetD, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: newD, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: stagingD, withIntermediateDirectories: true)
        try Data("v0.7.0".utf8).write(to: targetD.appendingPathComponent("ver"))
        try Data("v0.8.0".utf8).write(to: newD.appendingPathComponent("ver"))

        let countFileD = dirD.appendingPathComponent("count")
        let retryOpen = dirD.appendingPathComponent("retry open")
        let retryScript = """
        #!/bin/sh
        c=0
        if [ -f "\(countFileD.path)" ]; then c=$(cat "\(countFileD.path)"); fi
        c=$((c + 1))
        printf '%s' "$c" > "\(countFileD.path)"
        [ "$c" -ge 3 ]
        """
        try Data(retryScript.utf8).write(to: retryOpen)
        XCTAssertEqual(chmod(retryOpen.path, 0o755), 0)

        let helperD = try SelfUpdater.launchReplacementHelper(
            oldPID: shortChild.processIdentifier,
            targetAppPath: targetD.path,
            newSiblingPath: newD.path,
            oldBackupPath: oldD.path,
            stagingDirPath: stagingD.path,
            openExecutable: retryOpen.path,
            maxWaitTenths: 10
        )
        helperD.waitUntilExit()
        XCTAssertEqual(helperD.terminationStatus, 0)
        XCTAssertEqual(try String(contentsOf: countFileD, encoding: .utf8), "3")
        XCTAssertEqual(try String(contentsOf: targetD.appendingPathComponent("ver"), encoding: .utf8), "v0.8.0")

        // (E) Relaunch fails all 3 attempts -> exit 1, .old.<pid> backup retained, clean stderr without paths
        let dirE = URL(fileURLWithPath: directory).appendingPathComponent("swap relaunch fail")
        try FileManager.default.createDirectory(at: dirE, withIntermediateDirectories: true)
        let targetE = dirE.appendingPathComponent("KeyOtter.app")
        let newE = dirE.appendingPathComponent(".KeyOtter.app.new.902")
        let oldE = dirE.appendingPathComponent(".KeyOtter.app.old.902")
        let stagingE = dirE.appendingPathComponent("staging")
        try FileManager.default.createDirectory(at: targetE, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: newE, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: stagingE, withIntermediateDirectories: true)
        try Data("v0.7.0".utf8).write(to: targetE.appendingPathComponent("ver"))
        try Data("v0.8.0".utf8).write(to: newE.appendingPathComponent("ver"))

        let countFileE = dirE.appendingPathComponent("count")
        let failOpen = dirE.appendingPathComponent("fail open")
        let failScript = """
        #!/bin/sh
        c=0
        if [ -f "\(countFileE.path)" ]; then c=$(cat "\(countFileE.path)"); fi
        c=$((c + 1))
        printf '%s' "$c" > "\(countFileE.path)"
        exit 1
        """
        try Data(failScript.utf8).write(to: failOpen)
        XCTAssertEqual(chmod(failOpen.path, 0o755), 0)

        let errPipe = Pipe()
        let helperE = try SelfUpdater.launchReplacementHelper(
            oldPID: shortChild.processIdentifier,
            targetAppPath: targetE.path,
            newSiblingPath: newE.path,
            oldBackupPath: oldE.path,
            stagingDirPath: stagingE.path,
            openExecutable: failOpen.path,
            maxWaitTenths: 10,
            standardError: errPipe
        )
        helperE.waitUntilExit()
        let errText = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        XCTAssertEqual(helperE.terminationStatus, 1)
        XCTAssertEqual(try String(contentsOf: countFileE, encoding: .utf8), "3")
        XCTAssertTrue(FileManager.default.fileExists(atPath: oldE.path), "Backup .old.<pid> must be retained on relaunch failure")
        XCTAssertEqual(try String(contentsOf: oldE.appendingPathComponent("ver"), encoding: .utf8), "v0.7.0")
        XCTAssertTrue(errText.contains("KeyOtter.updater: relaunch failed after 3 attempts; backup retained"))
        XCTAssertFalse(errText.contains(directory), "Error log must not leak local paths")
    }

    private func makeSwap(_ name: String) throws -> (target: URL, new: URL, old: URL, staging: URL) {
        let dir = URL(fileURLWithPath: directory).appendingPathComponent(name)
        let swap = (
            target: dir.appendingPathComponent("KeyOtter.app"), new: dir.appendingPathComponent(".KeyOtter.app.new.5"),
            old: dir.appendingPathComponent(".KeyOtter.app.old.5"), staging: dir.appendingPathComponent("staging")
        )
        for url in [swap.target, swap.new, swap.staging] {
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        }
        try Data("current".utf8).write(to: swap.target.appendingPathComponent("ver"))
        try Data("new".utf8).write(to: swap.new.appendingPathComponent("ver"))
        return swap
    }

    private func version(of app: URL) -> String? { try? String(contentsOf: app.appendingPathComponent("ver"), encoding: .utf8) }

    private func finishedPID() throws -> pid_t {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        try child.run()
        child.waitUntilExit()
        return child.processIdentifier
    }

    func testReplacementDoesNotNestIntoALeftoverBackup() throws {
        let pid = try finishedPID()
        let elsewhere = URL(fileURLWithPath: directory).appendingPathComponent("elsewhere")
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: true)
        let sentinel = elsewhere.appendingPathComponent("keep.txt")
        try Data("untouched".utf8).write(to: sentinel)
        for isLink in [false, true] {
            let swap = try makeSwap("leftover-\(isLink)")
            if isLink {
                XCTAssertEqual(symlink(elsewhere.path, swap.old.path), 0)
            } else {
                try FileManager.default.createDirectory(at: swap.old, withIntermediateDirectories: true)
                try Data("older".utf8).write(to: swap.old.appendingPathComponent("ver"))
            }
            let helper = try SelfUpdater.launchReplacementHelper(
                oldPID: pid, targetAppPath: swap.target.path, newSiblingPath: swap.new.path, oldBackupPath: swap.old.path,
                stagingDirPath: swap.staging.path, openExecutable: "/usr/bin/true", maxWaitTenths: 10
            )
            helper.waitUntilExit()
            XCTAssertEqual(helper.terminationStatus, 0)
            XCTAssertEqual(version(of: swap.target), "new")
            XCTAssertEqual(version(of: swap.old), "current")
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: swap.old.path), ["ver"], "not nested")
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: elsewhere.path), ["keep.txt"], "a link is replaced, not followed")
        XCTAssertEqual(try String(contentsOf: sentinel, encoding: .utf8), "untouched")
    }

    func testReplacementSaysWhyItGaveUp() throws {
        let run = { (swap: (target: URL, new: URL, old: URL, staging: URL), pid: pid_t, open: String) throws -> String in
            let pipe = Pipe()
            let helper = try SelfUpdater.launchReplacementHelper(
                oldPID: pid, targetAppPath: swap.target.path, newSiblingPath: swap.new.path, oldBackupPath: swap.old.path,
                stagingDirPath: swap.staging.path, openExecutable: open, maxWaitTenths: 2, standardError: pipe
            )
            let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            helper.waitUntilExit()
            XCTAssertEqual(helper.terminationStatus, 1)
            XCTAssertFalse(text.contains(self.directory), "no local paths")
            XCTAssertEqual(self.version(of: swap.target), "current")
            return text
        }
        XCTAssertEqual(
            try run(makeSwap("alive"), getpid(), "/usr/bin/false"),
            "KeyOtter.updater: previous process did not exit in time; update abandoned\n"
        )

        // KeyOtter has quit by then, so it has to come back even though there is nothing to install.
        let opened = URL(fileURLWithPath: directory).appendingPathComponent("opened")
        let open = URL(fileURLWithPath: directory).appendingPathComponent("open")
        try Data("#!/bin/sh\nprintf '%s' \"$*\" > '\(opened.path)'\n".utf8).write(to: open)
        XCTAssertEqual(chmod(open.path, 0o755), 0)
        let swap = try makeSwap("no-new")
        try FileManager.default.removeItem(at: swap.new)
        XCTAssertTrue(try run(swap, finishedPID(), open.path).contains("staged app is missing"))
        XCTAssertEqual(try String(contentsOf: opened, encoding: .utf8), "-g \(swap.target.path)")
    }

    // MARK: - 7. Non-Poisoning SIGTERM Signal Handling

    func testTerminationSignalDoesNotPoisonChildProcesses() throws {
        let fired = expectation(description: "SIGTERM delivered to DispatchSource")
        let handler = TerminationSignalHandler(queue: .main) {
            fired.fulfill()
        }
        defer { handler.stop() }

        // Sending SIGTERM to self triggers our callback instead of terminating the test runner.
        XCTAssertEqual(kill(getpid(), SIGTERM), 0)
        wait(for: [fired], timeout: 3)

        // Child process spawned while handler is active MUST receive default SIGTERM behavior (NOT SIG_IGN).
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        // Wait briefly so execve completes and resets signal disposition to SIG_DFL.
        usleep(100_000)
        XCTAssertEqual(kill(child.processIdentifier, SIGTERM), 0)

        let exited = expectation(description: "child exited on SIGTERM")
        DispatchQueue.global().async {
            child.waitUntilExit()
            exited.fulfill()
        }
        wait(for: [exited], timeout: 3)
        XCTAssertEqual(child.terminationReason, .uncaughtSignal)
        XCTAssertEqual(child.terminationStatus, SIGTERM)
    }

    // MARK: - 8. Startup Cleanup of Stale `.old.<pid>` and `.new.<pid>`

    private func makeMinimalBundle(at url: URL, bundleID: String?) throws {
        let contents = url.appendingPathComponent("Contents")
        try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
        if let bundleID {
            let plist = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict><key>CFBundleIdentifier</key><string>\(bundleID)</string></dict></plist>
            """
            try Data(plist.utf8).write(to: contents.appendingPathComponent("Info.plist"))
        }
    }

    func testStartupCleanupRemovesOnlyVerifiedKeyOtterArtifacts() throws {
        let appsDir = URL(fileURLWithPath: directory).appendingPathComponent("CleanupApps")
        let appURL = appsDir.appendingPathComponent("KeyOtter.app")
        let currentPID = getpid()

        // Should be cleaned
        let oldValid = appsDir.appendingPathComponent(".KeyOtter.app.old.111")
        let staleNewValid = appsDir.appendingPathComponent(".KeyOtter.app.new.222")
        let halfCopiedNew = appsDir.appendingPathComponent(".KeyOtter.app.new.888")

        // Must be preserved
        let liveNew = appsDir.appendingPathComponent(".KeyOtter.app.new.333")
        let unrelated = appsDir.appendingPathComponent("Other.app")
        let regularFile = appsDir.appendingPathComponent(".KeyOtter.app.old.401")
        let symlinkEntry = appsDir.appendingPathComponent(".KeyOtter.app.old.402")
        let manualBackup = appsDir.appendingPathComponent(".KeyOtter.app.old.backup")
        let leadingZeroOld = appsDir.appendingPathComponent(".KeyOtter.app.old.0123")
        let leadingZeroNew = appsDir.appendingPathComponent(".KeyOtter.app.new.0456")
        let currentPIDOld = appsDir.appendingPathComponent(".KeyOtter.app.old.\(currentPID)")
        let currentPIDNew = appsDir.appendingPathComponent(".KeyOtter.app.new.\(currentPID)")
        let foreignOld = appsDir.appendingPathComponent(".KeyOtter.app.old.444")
        let foreignNew = appsDir.appendingPathComponent(".KeyOtter.app.new.555")
        let oldWithoutPlist = appsDir.appendingPathComponent(".KeyOtter.app.old.666")
        let newWithoutPlistExtra = appsDir.appendingPathComponent(".KeyOtter.app.new.777")

        try makeMinimalBundle(at: appURL, bundleID: SelfUpdater.expectedBundleIdentifier)
        try makeMinimalBundle(at: oldValid, bundleID: SelfUpdater.expectedBundleIdentifier)
        try makeMinimalBundle(at: staleNewValid, bundleID: SelfUpdater.expectedBundleIdentifier)
        try makeMinimalBundle(at: halfCopiedNew, bundleID: nil) // only Contents subdir, no Info.plist

        try makeMinimalBundle(at: liveNew, bundleID: SelfUpdater.expectedBundleIdentifier)
        try makeMinimalBundle(at: unrelated, bundleID: "com.example.other")
        try Data("user notes".utf8).write(to: regularFile)
        XCTAssertEqual(symlink(appURL.path, symlinkEntry.path), 0)
        try makeMinimalBundle(at: manualBackup, bundleID: SelfUpdater.expectedBundleIdentifier)
        try makeMinimalBundle(at: leadingZeroOld, bundleID: SelfUpdater.expectedBundleIdentifier)
        try makeMinimalBundle(at: leadingZeroNew, bundleID: SelfUpdater.expectedBundleIdentifier)
        try makeMinimalBundle(at: currentPIDOld, bundleID: SelfUpdater.expectedBundleIdentifier)
        try makeMinimalBundle(at: currentPIDNew, bundleID: SelfUpdater.expectedBundleIdentifier)
        try makeMinimalBundle(at: foreignOld, bundleID: "com.example.other")
        try makeMinimalBundle(at: foreignNew, bundleID: "com.example.other")
        try makeMinimalBundle(at: oldWithoutPlist, bundleID: nil)
        try makeMinimalBundle(at: newWithoutPlistExtra, bundleID: nil)
        try Data("user file".utf8).write(to: newWithoutPlistExtra.appendingPathComponent("keep.txt"))

        let trashed = Recorder<String>()
        SelfUpdater.cleanupStaleArtifacts(
            beside: appURL,
            trash: { url in
                trashed.append(url.lastPathComponent)
                try FileManager.default.removeItem(at: url)
            },
            isProcessAlive: { pid in pid == 333 },
            currentPID: currentPID
        )

        XCTAssertEqual(
            Set(trashed.values),
            [".KeyOtter.app.old.111", ".KeyOtter.app.new.222", ".KeyOtter.app.new.888"]
        )
        for removed in [oldValid, staleNewValid, halfCopiedNew] {
            XCTAssertFalse(FileManager.default.fileExists(atPath: removed.path), removed.lastPathComponent)
        }
        for preserved in [
            appURL, liveNew, unrelated, regularFile, symlinkEntry, manualBackup,
            leadingZeroOld, leadingZeroNew, currentPIDOld, currentPIDNew,
            foreignOld, foreignNew, oldWithoutPlist, newWithoutPlistExtra
        ] {
            var info = stat()
            XCTAssertEqual(lstat(preserved.path, &info), 0, "Must preserve \(preserved.lastPathComponent)")
        }

        // Test fallback to removeItem when trash fails (only for verified KeyOtter bundle; unowned files stay safe)
        let oldFallback = appsDir.appendingPathComponent(".KeyOtter.app.old.999")
        try makeMinimalBundle(at: oldFallback, bundleID: SelfUpdater.expectedBundleIdentifier)
        SelfUpdater.cleanupStaleArtifacts(
            beside: appURL,
            trash: { _ in throw KeyOtterError("trash unavailable") },
            isProcessAlive: { pid in pid == 333 },
            currentPID: currentPID
        )
        XCTAssertFalse(FileManager.default.fileExists(atPath: oldFallback.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: regularFile.path), "Fallback removeItem must never delete unowned user files")
        XCTAssertTrue(FileManager.default.fileExists(atPath: manualBackup.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: foreignOld.path))
    }

    func testStartupCleanupRemovesOnlyAbandonedStagingDirectories() throws {
        let base = directory + "/tmp"
        let now = Date()
        let make = { (name: String, content: [String], age: TimeInterval) in
            let path = base + "/" + name
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
            for item in content { try Data("x".utf8).write(to: URL(fileURLWithPath: path + "/" + item)) }
            try FileManager.default.setAttributes([.modificationDate: now - age], ofItemAtPath: path)
        }
        try make("ko-upd-aB3dE6", [], 3700)
        try make("ko-upd-full00", ["release.zip", "extracted"], 7200)

        try make("ko-upd-recent", [], 3500)
        try make("ko-upd-future", [], -7200)
        try make("ko-upd-foreig", ["release.zip", "notes.txt"], 7200)
        try make("ko-upd-toolong", [], 7200)
        try make("ko-upd-a.b-c_", [], 7200)
        try make("ko-other00", [], 7200)
        try make("target", [], 7200)
        try Data("x".utf8).write(to: URL(fileURLWithPath: base + "/ko-upd-file00"))
        try FileManager.default.setAttributes([.modificationDate: now - 7200], ofItemAtPath: base + "/ko-upd-file00")
        XCTAssertEqual(symlink(base + "/target", base + "/ko-upd-link00"), 0)
        // The link itself is old enough as well, so only its type protects it.
        var times = [timeval(tv_sec: Int(now.timeIntervalSince1970) - 7200, tv_usec: 0), timeval(tv_sec: Int(now.timeIntervalSince1970) - 7200, tv_usec: 0)]
        XCTAssertEqual(lutimes(base + "/ko-upd-link00", &times), 0)

        SelfUpdater.cleanupStaleStagingDirectories(in: base, now: now)
        XCTAssertEqual(Set(try FileManager.default.contentsOfDirectory(atPath: base)), [
            "ko-upd-recent", "ko-upd-future", "ko-upd-foreig", "ko-upd-toolong", "ko-upd-a.b-c_", "ko-other00", "target",
            "ko-upd-file00", "ko-upd-link00"
        ])
        SelfUpdater.cleanupStaleStagingDirectories(in: base + "/missing", now: now)
    }

    // MARK: - 9. C Interoperability

    func testSecureTempDirectoryIsUsable() throws {
        for _ in 0..<100 {
            let url = try SelfUpdater.makeSecureTempDirectory(prefix: "ko-upd-", in: directory)
            XCTAssertEqual(url.deletingLastPathComponent().path, URL(fileURLWithPath: directory).path)
            XCTAssertTrue(url.lastPathComponent.hasPrefix("ko-upd-"))
            XCTAssertFalse(url.lastPathComponent.contains("X" + "XXXXX"))
            var info = stat()
            XCTAssertEqual(lstat(url.path, &info), 0)
            XCTAssertEqual(info.st_mode & 0o7777, 0o700)
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory).count, 100)
        XCTAssertThrowsError(try SelfUpdater.makeSecureTempDirectory(prefix: "ko-upd-", in: directory + "/missing")) {
            XCTAssertEqual($0.localizedDescription, "创建临时目录失败：\(String(cString: strerror(ENOENT)))")
        }
    }

    func testSecureTempDirectoryReportsTheChmodErrorAndLeavesNothing() throws {
        for isAlreadyGone in [false, true] {
            XCTAssertThrowsError(try SelfUpdater.makeSecureTempDirectory(prefix: "ko-upd-", in: directory) { path, mode in
                XCTAssertEqual(mode, 0o700)
                XCTAssertTrue(FileManager.default.fileExists(atPath: path))
                // Makes the cleanup fail too, with an `errno` of its own.
                if isAlreadyGone { XCTAssertEqual(rmdir(path), 0) }
                errno = EPERM
                return -1
            }) {
                XCTAssertEqual($0.localizedDescription, "设置临时目录权限失败：\(String(cString: strerror(EPERM)))")
            }
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory), [])
        }
    }

    /// Enough entries for several `readdir` buffers; run with `--sanitize=address` it also proves that no read leaves them.
    func testTreeCheckReadsLargeDirectoriesCompletely() throws {
        let root = directory + "/tree"
        try FileManager.default.createDirectory(atPath: root + "/sub", withIntermediateDirectories: true)
        for index in 0..<1600 {
            let name = index % 100 == 0 ? String(repeating: "n", count: 240) + "\(index)" : "f\(index)"
            XCTAssertTrue(FileManager.default.createFile(atPath: root + "/sub/" + name, contents: nil))
        }
        var seen = 0
        try SelfUpdater.verifyTreeHasOnlyRegularFilesAndDirectories(at: root) {
            let entry = readdir($0)
            if entry != nil { seen += 1 }
            return entry
        }
        XCTAssertEqual(seen, 1600 + 1 + 4, "all files, sub, and . and .. twice")

        XCTAssertEqual(symlink("/etc/passwd", root + "/sub/link"), 0)
        XCTAssertThrowsError(try SelfUpdater.verifyTreeHasOnlyRegularFilesAndDirectories(at: root)) {
            XCTAssertEqual($0 as? SelfUpdateError, .unsafeBundleEntry(root + "/sub/link"))
        }
    }

    func testTreeCheckRejectsADirectoryItCannotReadToTheEnd() throws {
        let root = directory + "/tree"
        try FileManager.default.createDirectory(atPath: root, withIntermediateDirectories: true)
        for index in 0..<5 { XCTAssertTrue(FileManager.default.createFile(atPath: root + "/f\(index)", contents: nil)) }
        var calls = 0
        XCTAssertThrowsError(try SelfUpdater.verifyTreeHasOnlyRegularFilesAndDirectories(at: root) {
            calls += 1
            if calls < 4 { return readdir($0) }
            errno = EIO
            return nil
        }) {
            guard case .unexpectedArchiveLayout(let detail) = $0 as? SelfUpdateError else { return XCTFail("\($0)") }
            XCTAssertTrue(detail.contains(String(cString: strerror(EIO))), detail)
        }
        XCTAssertEqual(calls, 4)
    }

    /// Given an array with `&`, `mkdtemp` returns a pointer that is dangling as soon as the call is over. Whether an optimized build then reads
    /// garbage depends on the compiler version, so the source is checked as well.
    func testNoSourceKeepsAPointerFromMkdtemp() throws {
        let pattern = try NSRegularExpression(pattern: #"mkdtemp\s*\(\s*&"#)
        let matches = { (text: String) in pattern.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil }
        XCTAssertTrue(matches("String(cString: mkdtemp" + "(&template))"))
        XCTAssertTrue(matches("let created = mkdtemp" + "( &template )"))
        XCTAssertFalse(matches("mkdtemp" + "(start)"))

        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        var users: Set<String> = []
        for folder in ["Sources", "Tests"] {
            let files = try XCTUnwrap(FileManager.default.enumerator(at: root.appendingPathComponent(folder), includingPropertiesForKeys: nil))
            for case let file as URL in files where file.pathExtension == "swift" {
                let text = try String(contentsOf: file, encoding: .utf8)
                if text.contains("mkdtemp" + "(start)") { users.insert(file.lastPathComponent) }
                XCTAssertFalse(matches(text), "\(file.lastPathComponent): use withUnsafeMutableBufferPointer and copy the path inside")
            }
        }
        XCTAssertTrue(users.isSuperset(of: ["SelfUpdater.swift", "Support.swift"]), "the scan found the sources")
    }

    // MARK: - 10. Mach-O Architectures

    private typealias Slice = (type: cpu_type_t, subtype: UInt32, offset: UInt64, size: UInt64)

    private let arm64: Slice = (CPU_TYPE_ARM64, UInt32(CPU_SUBTYPE_ARM64_ALL), 4096, 100)
    /// With the capability bit that real executables carry.
    private let x86: Slice = (CPU_TYPE_X86_64, UInt32(CPU_SUBTYPE_X86_64_ALL) | 0x8000_0000, 8192, 100)

    private func bytes<T: FixedWidthInteger>(_ value: T, bigEndian: Bool) -> Data {
        withUnsafeBytes(of: bigEndian ? value.bigEndian : value.littleEndian) { Data($0) }
    }

    private func thin(_ type: cpu_type_t, _ subtype: UInt32, commands: UInt32 = 8, bigEndian: Bool = false) -> Data {
        [MH_MAGIC_64, UInt32(bitPattern: type), subtype, UInt32(MH_EXECUTE), 1, commands, 0, 0, 0, 0]
            .reduce(into: Data()) { $0 += bytes($1, bigEndian: bigEndian) }
    }

    private func fat(_ slices: [Slice], is64: Bool = false, bigEndian: Bool = true, count: UInt32? = nil, fileSize: Int = 10_000) -> Data {
        var data = bytes(is64 ? FAT_MAGIC_64 : FAT_MAGIC, bigEndian: bigEndian) + bytes(count ?? UInt32(slices.count), bigEndian: bigEndian)
        for slice in slices {
            data += bytes(slice.type, bigEndian: bigEndian) + bytes(slice.subtype, bigEndian: bigEndian)
            if is64 {
                data += bytes(slice.offset, bigEndian: bigEndian) + bytes(slice.size, bigEndian: bigEndian) + bytes(UInt64(12), bigEndian: bigEndian)
            } else {
                data += bytes(UInt32(slice.offset), bigEndian: bigEndian) + bytes(UInt32(slice.size), bigEndian: bigEndian)
                data += bytes(UInt32(12), bigEndian: bigEndian)
            }
        }
        return data + Data(count: max(0, fileSize - data.count))
    }

    private func architectures(_ data: Data) throws -> [String] {
        let path = directory + "/macho"
        try data.write(to: URL(fileURLWithPath: path))
        return try SelfUpdater.machOArchitectures(atPath: path)
    }

    private func assertRejected(_ data: Data, _ message: String, line: UInt = #line) {
        XCTAssertThrowsError(try architectures(data), message, line: line) {
            XCTAssertEqual($0 as? SelfUpdateError, .invalidCodeSignature("无法读取架构信息：macho"), message, line: line)
        }
    }

    func testArchitecturesOfThinFiles() throws {
        XCTAssertEqual(try architectures(thin(CPU_TYPE_ARM64, 0)), ["arm64"])
        XCTAssertEqual(try architectures(thin(CPU_TYPE_ARM64, UInt32(CPU_SUBTYPE_ARM64_V8))), ["arm64"])
        XCTAssertEqual(try architectures(thin(CPU_TYPE_ARM64, UInt32(CPU_SUBTYPE_ARM64E) | 0x8000_0000)), ["arm64e"])
        XCTAssertEqual(try architectures(thin(CPU_TYPE_X86_64, x86.subtype)), ["x86_64"])
        XCTAssertEqual(try architectures(thin(CPU_TYPE_X86_64, UInt32(CPU_SUBTYPE_X86_64_H))), ["x86_64h"])
        XCTAssertEqual(try architectures(thin(CPU_TYPE_ARM64, 0, bigEndian: true)), ["arm64"])
    }

    func testArchitecturesOfUniversalFiles() throws {
        for is64 in [false, true] {
            for bigEndian in [false, true] {
                XCTAssertEqual(try architectures(fat([x86, arm64], is64: is64, bigEndian: bigEndian)), ["x86_64", "arm64"])
            }
        }
        // Up to the last byte of the file.
        XCTAssertEqual(try architectures(fat([x86], fileSize: 8292)), ["x86_64"])
    }

    func testArchitecturesOfRealBinaries() throws {
        #if arch(arm64)
        XCTAssertEqual(try SelfUpdater.machOArchitectures(atPath: Self.cliBinary), ["arm64"])
        #else
        XCTAssertEqual(try SelfUpdater.machOArchitectures(atPath: Self.cliBinary), ["x86_64"])
        #endif
        XCTAssertEqual(try SelfUpdater.machOArchitectures(atPath: "/bin/ls"), ["x86_64", "arm64e"])
    }

    func testArchitecturesRejectTruncatedAndForeignFiles() throws {
        assertRejected(Data(), "empty")
        assertRejected(Data("#!/bin/sh\nexit 0\n".utf8), "script")
        assertRejected(Data([0xCF, 0xFA]), "part of a magic number")
        assertRejected(thin(CPU_TYPE_ARM64, 0).prefix(16), "part of a header")
        assertRejected(thin(CPU_TYPE_ARM64, 0, commands: 9), "load commands beyond the end")
        assertRejected(fat([x86, arm64]).prefix(40), "part of the table")
        assertRejected(fat([x86, arm64], fileSize: 8291), "slice beyond the end")

        let path = directory + "/link"
        XCTAssertEqual(symlink("/bin/ls", path), 0)
        for path in [path, directory, directory + "/missing"] {
            XCTAssertThrowsError(try SelfUpdater.machOArchitectures(atPath: path)) {
                guard case .invalidCodeSignature = $0 as? SelfUpdateError else { return XCTFail("\($0)") }
            }
        }
    }

    func testArchitecturesRejectUnknownRepeatedAndExcessiveSlices() {
        assertRejected(thin(CPU_TYPE_ARM, 0), "32-bit")
        assertRejected(thin(CPU_TYPE_ARM64, 77), "unknown subtype")
        assertRejected(fat([arm64, (CPU_TYPE_POWERPC, 0, 8192, 100)]), "one unknown slice")
        assertRejected(fat([arm64, arm64]), "repeated")
        assertRejected(fat([]), "no slices")
        assertRejected(fat([arm64], count: 17), "too many")
        assertRejected(fat([arm64], count: .max), "far too many")
        for is64 in [false, true] {
            assertRejected(fat([(arm64.type, 0, 4096, 0)], is64: is64), "empty slice")
            assertRejected(fat([(arm64.type, 0, 8, 100)], is64: is64), "slice over the table")
            assertRejected(fat([(arm64.type, 0, 10_001, 1)], is64: is64), "offset beyond the end")
        }
        assertRejected(fat([(arm64.type, 0, 4096, .max)], is64: true), "size that would overflow")
        assertRejected(fat([(arm64.type, 0, .max, 100)], is64: true), "offset that would overflow")
    }

    // MARK: - 11. End-to-End Successful Pre-Flight + Staging

    func testPerformUpdateSucceedsEndToEndAndStopsWhenADownloadFails() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let pub = key.publicKey.rawRepresentation.base64EncodedString()
        let (zip, sig) = try buildSignedArchive(key: key, options: BundleOptions(shortVersion: "0.8.0"))
        let target = try makeInstalledTarget(version: "0.7.0")
        let stagedSibling = target.deletingLastPathComponent().appendingPathComponent(".KeyOtter.app.new.\(getpid())")
        let terminated = Recorder<Bool>()
        let update = { (missing: String?) in
            try await SelfUpdater.performUpdate(self.makeUpdate(), dependencies: SelfUpdateDependencies(
                targetAppURL: target,
                currentVersion: SemVer("0.7.0"),
                publicKeyBase64: pub,
                httpDownload: { url, _ in
                    if url.pathExtension == missing { throw SelfUpdateError.downloadFailed("HTTP 404") }
                    return url.pathExtension == "sig" ? sig : zip
                },
                launchHelper: false,
                terminate: { terminated.append(true) }
            ))
        }
        for missing in ["sig", "zip"] {
            do {
                try await update(missing)
                XCTFail("Expected failure without .\(missing)")
            } catch let error as SelfUpdateError {
                XCTAssertEqual(error, .downloadFailed("HTTP 404"))
            }
            XCTAssertFalse(FileManager.default.fileExists(atPath: stagedSibling.path))
        }
        XCTAssertEqual(terminated.values, [])

        try await update(nil)
        XCTAssertEqual(terminated.values, [true])
        XCTAssertTrue(FileManager.default.fileExists(atPath: stagedSibling.path))
    }
}
