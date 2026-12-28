import XCTest
@testable import NanoKeyCore

final class SystemProxyTests: XCTestCase {
    private func settings(_ kind: String, _ host: Any = "127.0.0.1", _ port: Any = 8080, enabled: Any = 1) -> [String: Any] {
        [kind + "Enable": enabled, kind + "Proxy": host, kind + "Port": port]
    }

    func testEachKindHasItsVariables() {
        let local = ["NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"]
        for (kind, variable, address) in [
            ("HTTP", "HTTP_PROXY", "http://127.0.0.1:8080"), ("HTTPS", "HTTPS_PROXY", "http://127.0.0.1:8080"),
            ("SOCKS", "ALL_PROXY", "socks5h://127.0.0.1:8080")
        ] {
            let expected = local.merging([variable: address, variable.lowercased(): address]) { $1 }
            XCTAssertEqual(SystemProxy.environment(settings(kind)), expected, kind)
            XCTAssertEqual(SystemProxy.environment(settings(kind, enabled: 0)), [:], kind)
        }
        let all = settings("HTTP", "proxy.example.com", 80).merging(settings("HTTPS", "::1", 65535)) { $1 }.merging(settings("SOCKS", "bad host")) { $1 }
        let environment = SystemProxy.environment(all)
        XCTAssertEqual(environment["HTTP_PROXY"], "http://proxy.example.com:80")
        XCTAssertEqual(environment["https_proxy"], "http://[::1]:65535")
        XCTAssertNil(environment["ALL_PROXY"], "one that is unusable does not spoil the others")
    }

    func testUnusableSettingsAreIgnored() {
        XCTAssertEqual(SystemProxy.environment([:]), [:])
        XCTAssertEqual(SystemProxy.environment(["HTTPSEnable": 1]), [:])
        for host: Any in ["", " ", "a b", "a\n", "user:secret@proxy", "user@proxy", "http://proxy", "proxy/path", "proxy:80", "-x", ".x", "代理", "a\0", String(repeating: "a", count: 254), 7] {
            XCTAssertEqual(SystemProxy.environment(settings("HTTPS", host)), [:], "\(host)")
        }
        for port: Any in [0, -1, 65536, "8080", 80.5] { XCTAssertEqual(SystemProxy.environment(settings("HTTPS", "proxy", port)), [:], "\(port)") }
    }

    func testExceptions() {
        var all = settings("HTTPS")
        all["ExceptionsList"] = [
            "127.0.0.1", "192.168.0.0/16", "localhost", "*.local", "<local>", "::1", "fe80::/10", "a,b", "x y", "10.*", "*", "10.0.0.0/129", "intranet.example.com", ""
        ]
        let expected = "127.0.0.1,localhost,192.168.0.0/16,.local,::1,fe80::/10,intranet.example.com"
        XCTAssertEqual(SystemProxy.environment(all)["NO_PROXY"], expected)
        XCTAssertEqual(SystemProxy.environment(all)["no_proxy"], expected)
    }

    func testToolsGetTheProxyAndNothingElseChanges() {
        let proxy = SystemProxy.environment(settings("HTTPS"))
        let gh = UpdateChecker.ghEnvironment(proxy: proxy)
        XCTAssertEqual(gh["HTTPS_PROXY"], "http://127.0.0.1:8080")
        XCTAssertEqual(gh.filter { proxy[$0.key] == nil }, UpdateChecker.ghEnvironment(proxy: [:]))
        XCTAssertEqual(UpdateChecker.ghEnvironment(), UpdateChecker.ghEnvironment(proxy: SystemProxy.environment()), "of this Mac")

        let source = [
            "HOME": "/h", "USER": "u", "LOGNAME": "u", "SSH_AUTH_SOCK": "/s", "PATH": "/evil", "GIT_DIR": "/x", "GIT_SSH_COMMAND": "x",
            "HTTPS_PROXY": "http://user:secret@other", "SECRET": "x"
        ]
        let git = GitCommand(source, proxy: proxy).environment
        XCTAssertEqual(git, proxy.merging([
            "HOME": "/h", "USER": "u", "LOGNAME": "u", "SSH_AUTH_SOCK": "/s", "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
            "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "LC_ALL": "C"
        ]) { $1 })
        XCTAssertNil(GitCommand(source).environment["HTTPS_PROXY"])
    }
}
