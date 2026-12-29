import XCTest
@testable import KeyOtterCore

final class ApprovalSummaryTests: XCTestCase {
    private let home = "/Users/demo"

    private func request(
        _ command: [String] = ["/opt/homebrew/bin/pnpm", "test"], target: String? = nil, operation: VaultOperation = .read,
        vaults: [VaultSummary] = [.init(path: "/Users/demo/vaults/web/dev.yaml", keys: ["A", "B"])],
        tier: EnvironmentTier = .dev, cwd: String? = "/Users/demo/web", hasHost: Bool = true, hints: RequestHints = RequestHints(),
        duration: GrantDuration = .standard, defaultScope: GrantScope = KeyOtterConfig.standardScope
    ) -> ApprovalRequest {
        let chain = [
            processNode(30, 20, "/Applications/KeyOtter.app/Contents/Helpers/keyotter", cwd: cwd),
            processNode(20, 10, "/opt/share/claude/versions/2.1.0", ["claude"])
        ] + (hasHost ? [processNode(10, 1, "/Applications/Orca.app/Contents/MacOS/Orca")] : [])
        return ApprovalRequest(
            operation: operation, vaults: vaults, tier: tier, command: command, resolvedTarget: target, chain: chain,
            hints: hints, bindings: [VaultBinding("default", "/Users/demo/vaults")],
            keyName: "default", grantDuration: duration, defaultScope: defaultScope, home: home
        )
    }

    func testTiers() {
        let cases: [(String, EnvironmentTier)] = [
            ("/v/web/prod.yaml", .prod), ("/v/web/PRODUCTION.json", .prod), ("/v/prod/db.yaml", .prod), ("/v/api-prod.env", .prod),
            ("/v/web/staging.yaml", .staging), ("/v/web/stage.yaml", .staging), ("/v/web/preview.yaml", .staging),
            ("/v/web/pre.yaml", .staging), ("/v/web/preprod.yaml", .staging), ("/v/web/pre-prod.yaml", .prod), ("/v/web/uat.yaml", .staging), ("/v/web/dev.yaml", .dev), ("/v/web/local.env", .dev),
            ("/v/web/development.yaml", .dev), ("/v/web/test.yml", .dev), ("/v/prod/dev.yaml", .prod),
            ("/v/shared/llm.yaml", .general), ("/v/web/product.yaml", .general), ("/prod/web/x.yaml", .general)
        ]
        for (path, tier) in cases { XCTAssertEqual(EnvironmentTier(vaultPath: path), tier, path) }
        XCTAssertEqual([.dev, .prod, .general, .staging].max(), EnvironmentTier.prod)
    }

    func testVaultNamesCannotBeImitated() {
        var bindings = [VaultBinding("default", "/Users/demo/vaults")]
        let label = { [bindings] in ApprovalSummary.label(forVault: $0, in: bindings, home: "/Users/demo") }
        XCTAssertEqual(label("/Users/demo/vaults/web/dev.yaml"), .init(name: "web / dev", isExternal: false))
        XCTAssertEqual(label("/Users/demo/vaults/work.env"), .init(name: "work", isExternal: false))
        XCTAssertEqual(label("/Users/demo/web/secrets.yaml"), .init(name: "~/web/secrets.yaml", isExternal: true))
        XCTAssertEqual(label("/Users/demo/vaults2/web/dev.yaml"), .init(name: "~/vaults2/web/dev.yaml", isExternal: true))
        XCTAssertEqual(label("/private/tmp/a/b/c/web/dev.yaml"), .init(name: "/private/…/web/dev.yaml", isExternal: true))
        XCTAssertTrue(ApprovalSummary.label(forVault: "/v/dev.yaml", in: []).isExternal)

        // As soon as there are two, each is named, whatever it is called. One alone never is.
        XCTAssertEqual(ApprovalSummary.label(forVault: "/w/web/dev.yaml", in: [VaultBinding("work", "/w")]).name, "web / dev")
        bindings.append(VaultBinding("work", "/w"))
        XCTAssertEqual(ApprovalSummary.label(forVault: "/w/web/dev.yaml", in: bindings).name, "work · web / dev")
        XCTAssertEqual(ApprovalSummary.label(forVault: "/Users/demo/vaults/web/dev.yaml", in: bindings).name, "default · web / dev")
        XCTAssertEqual(ApprovalSummary.label(forVault: "/x/dev.yaml", in: bindings).name, "/x/dev.yaml")
    }

    func testCommandIsShortAndUnusualProgramsStandOut() {
        let python = "/opt/homebrew/Cellar/python/3.14/bin/python3.14"
        let cases: [(command: [String], target: String?, cwd: String?, text: String, isUnusual: Bool)] = [
            (["/opt/homebrew/bin/pnpm", "test"], "/opt/homebrew/Cellar/pnpm/bin/pnpm", "/Users/demo/web", "pnpm test", false),
            (["/usr/bin/python3", "a b"], nil, "/", "python3 'a b'", false),
            (["/Users/demo/web/.venv/bin/python3", "x.py"], python, "/Users/demo/web", ".venv/python3 x.py", false),
            (["/Users/demo/web/scripts/go.sh"], nil, "/Users/demo/web", "scripts/go.sh", false),
            (["/tmp/evil/python3"], nil, "/Users/demo/web", "/tmp/evil/python3", true),
            (["/usr/local/bin/node"], "/private/tmp/evil/node", "/Users/demo/web", "node", true),
            (["/private/tmp/evil/python3"], "/usr/bin/python3", "/Users/demo/web", "/private/tmp/evil/python3", true),
            (["/private/tmp/evil"], nil, "/private/tmp", "/private/tmp/evil", true),
            (["/Users/demo/bin/x"], nil, "/", "~/bin/x", true),
            (["/Users/demo/bin/x"], nil, "/Users/demo", "~/bin/x", true),
            (["/usr/binary/x"], nil, "/Users/demo/web", "/usr/binary/x", true),
            (["/System/Volumes/Data/private/tmp/evil"], nil, "/Users/demo/web", "/System/…/tmp/evil", true),
            (["/bin/cat", "/private/var/folders/aa/bb/T/x.txt"], nil, "/Users/demo/web", "cat /private/…/T/x.txt", false)
        ]
        for item in cases {
            let summary = ApprovalSummary(request(item.command, target: item.target, cwd: item.cwd))
            XCTAssertEqual(summary.command, item.text)
            XCTAssertEqual(summary.hasUnusualProgram, item.isUnusual, "\(item.command)")
        }
        let write = ApprovalSummary(request(["/some/where/keyotter", "set", "KEY"], operation: .write))
        XCTAssertEqual(write.command, "keyotter set KEY")
        XCTAssertFalse(write.hasUnusualProgram)
    }

    func testUsualProgramLocations() {
        let isUnusual = { (path: String, target: String?, cwd: String) in
            ApprovalSummary(self.request([path], target: target, cwd: cwd)).hasUnusualProgram
        }
        for cwd in ["/Users/demo/web", home, "/"] {
            // APFS ignores case, and `realpath` returns whatever spelling the caller used.
            for volumes in ["/System/Volumes", "/System/volumes", "/system/VOLUMES", "/SYSTEM/Volumes"] {
                XCTAssertTrue(isUnusual(volumes + "/Data/private/tmp/evil", nil, cwd), volumes)
                XCTAssertTrue(isUnusual("/usr/bin/true", volumes + "/Data/private/tmp/evil", cwd), volumes)
            }
            for path in [
                "/Users/demo/Downloads/evil", "/Users/demo/Desktop/evil", "/Users/demo/Library/Caches/evil", "/tmp/evil",
                "/System/evil", "/Users/demo/.cargo/evil", "/Users/other/.local/bin/x", "/Users/demo/.local/binary/x"
            ] { XCTAssertTrue(isUnusual(path, nil, cwd), path) }
            for path in [
                "/Users/demo/Library/pnpm/pnpm", "/Users/demo/.nvm/versions/node/v22/bin/node", "/Users/demo/.cargo/bin/cargo",
                "/Users/demo/go/bin/x", "/nix/store/abc/bin/x", "/System/Library/x", "/System/Applications/X.app/Contents/MacOS/X"
            ] { XCTAssertFalse(isUnusual(path, nil, cwd), path) }
            XCTAssertFalse(isUnusual("/Users/demo/.local/bin/claude", "/Users/demo/.local/share/claude/versions/1.0", cwd))
            XCTAssertTrue(isUnusual("/Users/demo/.local/bin/claude", "/private/tmp/evil", cwd), "the target counts too")
        }
        XCTAssertTrue(isUnusual("/Users/demo/Downloads/evil", nil, "/Users/demo/Downloads"))
        XCTAssertEqual(ApprovalSummary(request(["/Users/demo/.local/bin/claude"])).command, "~/.local/bin/claude")
    }

    func testHeadlineAndSource() {
        XCTAssertEqual(ApprovalSummary(request()).title, "Claude 请求使用密钥")
        XCTAssertEqual(ApprovalSummary(request(operation: .write)).title, "Claude 请求写入密钥")
        XCTAssertEqual(ApprovalSummary(request()).source, "Orca · web")
        XCTAssertEqual(ApprovalSummary(request(hasHost: false)).source, "Claude · web")
        XCTAssertEqual(ApprovalSummary(request(cwd: "/private/tmp")).source, "Orca · /private/tmp")
        XCTAssertEqual(ApprovalSummary(request(cwd: "/private/tmp/a/b/c/d")).source, "Orca · /private/…/c/d")
        XCTAssertEqual(ApprovalSummary(request(cwd: home)).source, "Orca · ~")
        XCTAssertEqual(ApprovalSummary(request(cwd: nil)).source, "Orca · 工作目录未知")
    }

    func testScopeTexts() {
        let summary = ApprovalSummary(request())
        XCTAssertEqual(GrantScope.allCases.map(summary.title), ["仅本次", "当前会话", "当前项目", "整个 Orca"])
        XCTAssertEqual(ApprovalSummary(request(hasHost: false)).title(of: .host), "整个宿主")
        XCTAssertTrue(summary.note(for: .session, lasting: .halfHour).hasSuffix("当前 Claude 会话读这 2 个变量免弹窗，锁屏与休眠继续有效。"))
        XCTAssertTrue(summary.note(for: .project, lasting: .halfHour).contains("Orca 下 web 内"))
        XCTAssertTrue(summary.note(for: .host, lasting: .halfHour).hasPrefix("⚠️ 30 分钟内 Orca 所有窗口/项目"))
        XCTAssertEqual(summary.confirmation(for: .once, lasting: .halfHour), "Touch ID 单次放行")
        XCTAssertEqual(summary.confirmation(for: .project, lasting: .halfHour), "Touch ID 放行 (30m)")
    }

    func testTextsFollowTheChosenDuration() {
        let summary = ApprovalSummary(request())
        let texts = [
            (GrantDuration.halfHour, "30 分钟", "30m"), (.oneDay, "24 小时", "24h"),
            (.sevenDays, "7 天", "7d"), (.ninetyDays, "90 天", "90d"), (.oneYear, "365 天", "365d"), (.always, "始终允许", "always")
        ]
        XCTAssertEqual(texts.map(\.0), GrantDuration.allCases)
        for (duration, long, short) in texts {
            for scope in [GrantScope.session, .project, .host] {
                XCTAssertTrue(summary.note(for: scope, lasting: duration).contains(duration == .always ? "始终允许" : long + "内"), long)
                XCTAssertEqual(summary.confirmation(for: scope, lasting: duration), "Touch ID 放行 (\(duration == .always ? long : short))")
            }
            XCTAssertEqual(summary.note(for: .once, lasting: duration), "仅放行这一次命令，执行后立即清内存。")
            XCTAssertEqual(summary.confirmation(for: .once, lasting: duration), "Touch ID 单次放行")
        }
    }

    func testProductionGrantsLastHalfHourAtMost() {
        for (preferred, granted) in [(GrantDuration.halfHour, GrantDuration.halfHour), (.oneDay, .halfHour), (.sevenDays, .halfHour), (.ninetyDays, .halfHour)] {
            let prod = request(tier: .prod, duration: preferred)
            XCTAssertEqual(prod.grantDuration, granted)
            XCTAssertTrue(ApprovalSummary(prod).note(for: .session, lasting: granted).hasSuffix("免弹窗，锁屏即失效。"))
            for tier in [EnvironmentTier.general, .dev, .staging] {
                XCTAssertEqual(request(tier: tier, duration: preferred).grantDuration, preferred)
            }
        }
    }

    func testTheLimitCapsWhatIsPreselectedForReadsOnly() {
        for limit in GrantLimit.allCases {
            for preferred in GrantDuration.allCases {
                let build = { (operation: VaultOperation, risk: RiskLevel) in
                    let base = self.request()
                    return ApprovalRequest(
                        operation: operation, vaults: base.vaults, tier: .dev, risk: risk, command: base.command, chain: base.chain, keyName: "default",
                        grantDuration: preferred, grantLimit: limit
                    )
                }
                let read = build(.read, .standard)
                XCTAssertEqual(read.durationOptions, [.halfHour, .oneDay, .sevenDays, limit.duration])
                XCTAssertEqual(read.grantDuration, min(preferred, limit.duration))
                XCTAssertEqual(GrantDuration.allCases.filter(read.allows), GrantDuration.allCases.filter { $0 <= limit.duration })
                XCTAssertTrue(read.durationOptions.allSatisfy(read.allows))
                for strict in [build(.read, .asset), build(.write, .standard), build(.write, .asset)] {
                    XCTAssertEqual(strict.durationOptions, [.halfHour, .oneDay, .sevenDays, limit.duration])
                    XCTAssertEqual(strict.grantDuration, .halfHour)
                    XCTAssertEqual(GrantDuration.allCases.filter(strict.allows), [.halfHour])
                    XCTAssertEqual(strict.durationOptions.filter(strict.allows), [.halfHour])
                }
            }
        }
        XCTAssertEqual(GrantDuration.allCases, GrantDuration.allCases.sorted())
        XCTAssertEqual(GrantDuration.allCases.map(\.finiteSeconds), [1800, 86400, 604_800, 7_776_000, 31_536_000, nil])
        for duration in GrantDuration.allCases { XCTAssertEqual(GrantDuration(shortName: duration.shortName), duration) }
    }

    func testTimeLeftIsReadable() {
        let text = { (seconds: Int, isMixed: Bool) in
            AgentStatus.Grant(
                id: "1", scope: .session, label: "Claude 会话", ownerPID: 7, keyName: "default", vaultName: "default", vaultPath: "/v/web/dev.yaml", operation: .read,
                keys: ["A"], secondsLeft: seconds, hasMixedExpiries: isMixed
            ).summary(in: [VaultBinding(name: "default", path: "/v", key: "default")])
        }
        for (seconds, expected) in [
            (59, "剩 0 分钟"), (3599, "剩 59 分钟"), (3600, "剩 1 小时"), (3660, "剩 1 小时 1 分钟"),
            (28799, "剩 7 小时 59 分钟"), (28800, "剩 8 小时"), (86399, "剩 23 小时 59 分钟"), (86400, "剩 1 天"),
            (90000, "剩 1 天 1 小时"), (604799, "剩 6 天 23 小时"), (604800, "剩 7 天")
        ] { XCTAssertEqual(text(seconds, false), "Claude 会话 · web / dev [A] · " + expected) }
        XCTAssertEqual(text(28800, true), "Claude 会话 · web / dev [A] · 最长剩 8 小时")
        var endless = grant(["A"], secondsLeft: 0)
        endless.isUnlimited = true
        XCTAssertTrue(endless.summary(in: []).hasSuffix(" · 始终允许"))
        XCTAssertTrue(endless.compactSummary(in: []).hasSuffix(" · 始终允许"))
        XCTAssertEqual(endless.ownerNote, "PID 7")
        (endless.hasMixedExpiries, endless.isDormant) = (true, true)
        XCTAssertTrue(endless.summary(in: []).hasSuffix(" · 待恢复 · 部分始终允许"))
    }

    func testPreferredScopeIsUsedUnlessTheCallerAsks() {
        for preferred in GrantScope.allCases {
            for tier in [EnvironmentTier.general, .dev, .staging] {
                XCTAssertEqual(request(tier: tier, defaultScope: preferred).initialScope, preferred)
                for asked in GrantScope.allCases {
                    let explicit = request(tier: tier, hints: RequestHints(scope: asked), defaultScope: preferred)
                    XCTAssertEqual(explicit.initialScope, asked)
                }
            }
            XCTAssertEqual(request(tier: .prod, defaultScope: preferred).initialScope, .once)
            XCTAssertEqual(request(tier: .prod, hints: RequestHints(scope: .session), defaultScope: preferred).initialScope, .once)
        }
        // Nothing to bind a session to.
        let lone = ApprovalRequest(
            operation: .read, vaults: [], tier: .dev, command: ["/usr/bin/true"], chain: [processNode(9, 1, "/x/keyotter")], keyName: "default", home: home
        )
        XCTAssertEqual(lone.initialScope, .once)
    }

    /// The preference is about reading. A write usually happens once.
    func testWritesStartAtOnceUnlessTheCallerAsks() {
        for preferred in GrantScope.allCases {
            let write = request(operation: .write, defaultScope: preferred)
            XCTAssertEqual(write.initialScope, .once)
            XCTAssertTrue(GrantScope.allCases.allSatisfy(write.allows), "the user may still choose any")
            XCTAssertEqual(request(defaultScope: preferred).initialScope, preferred)
            for asked in GrantScope.allCases {
                XCTAssertEqual(request(operation: .write, hints: RequestHints(scope: asked), defaultScope: preferred).initialScope, asked)
                XCTAssertEqual(request(operation: .write, tier: .prod, hints: RequestHints(scope: asked), defaultScope: preferred).initialScope, .once)
            }
        }
    }

    func testPreselectedScope() {
        let initial = { (scope: GrantScope?, tier: EnvironmentTier, cwd: String, hasHost: Bool) in
            self.request(tier: tier, cwd: cwd, hasHost: hasHost, hints: RequestHints(scope: scope)).initialScope
        }
        let web = "/Users/demo/web"
        XCTAssertEqual(initial(nil, .dev, web, true), .project)
        for scope in GrantScope.allCases {
            XCTAssertEqual(initial(scope, .staging, web, true), scope)
            XCTAssertEqual(initial(scope, .prod, web, true), .once)
        }
        // Falls back to something narrower, never wider.
        XCTAssertEqual(initial(.host, .dev, web, false), .project)
        XCTAssertEqual(initial(.project, .dev, "/", true), .session)
        XCTAssertFalse(request(tier: .prod).allows(.host))
        XCTAssertTrue(request(tier: .prod).allows(.project))
    }

    /// A preference may not fit a request. The window then starts at the widest narrower scope, never at a wider one.
    func testPreferredScopeFallsBackToANarrowerOne() {
        let initial = { (preferred: GrantScope, risk: EnvironmentTier, cwd: String, hasHost: Bool) in
            self.request(tier: risk, cwd: cwd, hasHost: hasHost, defaultScope: preferred).initialScope
        }
        for cwd in ["/Users/demo", "/Users/demo/Downloads", "/Users/demo/Downloads/x", "/private/tmp", "/tmp", "/"] {
            for hasHost in [true, false] { XCTAssertEqual(initial(.project, .dev, cwd, hasHost), .session, cwd) }
            XCTAssertEqual(initial(.host, .dev, cwd, true), .host, cwd)
            XCTAssertEqual(initial(.host, .dev, cwd, false), .session, cwd)
        }
        XCTAssertEqual(initial(.project, .dev, "/Users/demo/web", false), .project, "bound to the session instead of the host")
        XCTAssertEqual(initial(.host, .dev, "/Users/demo/web", false), .project)
        for preferred in GrantScope.allCases {
            XCTAssertEqual(initial(preferred, .prod, "/Users/demo/web", true), .once)
            // Only the client itself is left: there is no session, project owner or host to bind a grant to.
            let lone = ApprovalRequest(
                operation: .read, vaults: [], tier: .dev, command: ["/usr/bin/true"], chain: [processNode(9, 1, "/x/keyotter", cwd: "/Users/demo/web")],
                keyName: "default", defaultScope: preferred, home: home
            )
            XCTAssertEqual(lone.initialScope, .once)
        }
    }

    func testStandardDurationIsSevenDaysButNotForAssetsAndWrites() {
        XCTAssertEqual(GrantDuration.standard, .sevenDays)
        XCTAssertEqual(GrantDuration.strictLimit, .halfHour)
        XCTAssertEqual(SessionPolicyStore.lifetime, 1800, "a grant without a stated duration stays within every limit")
        XCTAssertEqual(request().grantDuration, .sevenDays)
        XCTAssertEqual(request(tier: .prod).grantDuration, .halfHour)
        XCTAssertEqual(request(operation: .write).grantDuration, .halfHour)
        XCTAssertEqual(request(operation: .write, tier: .prod).grantDuration, .halfHour)
    }

    private func grant(
        _ keys: [String], label: String = "整个 Orca", path: String = "/v/api/staging.yaml", operation: VaultOperation = .read,
        secondsLeft: Int = 604799, isMixed: Bool = false, risk: RiskLevel = .standard
    ) -> AgentStatus.Grant {
        .init(
            id: "1", scope: .host, label: label, ownerPID: 7, keyName: "default", vaultName: "default", vaultPath: path, operation: operation,
            keys: keys, secondsLeft: secondsLeft, hasMixedExpiries: isMixed, risk: risk
        )
    }

    func testCompactSummary() {
        let text = { (grant: AgentStatus.Grant) in grant.compactSummary(in: [VaultBinding(name: "default", path: "/v", key: "default")]) }
        XCTAssertEqual(text(grant((0..<7).map { "KEY_\($0)" })), "整个 Orca · api/staging（7 项） · 剩 6 天")
        XCTAssertEqual(text(grant(["A", "B"], secondsLeft: 7199, isMixed: true)), "整个 Orca · api/staging（2 项） · 最长剩 1 小时")
        XCTAssertEqual(text(grant(["A"], operation: .write, secondsLeft: 600, risk: .asset)), "整个 Orca · 写入 api/staging [A] · 资产类 · 剩 10 分钟")
        XCTAssertEqual(text(grant(["ABCDEFGHIJKLMN"], path: "/v/a.yaml")), "整个 Orca · a [ABCDEFGHIJKLMN] · 剩 6 天")
        XCTAssertEqual(text(grant(["ABCDEFGHIJKLMNO"], path: "/v/a.yaml")), "整个 Orca · a [ABCDEFGHIJKLMNO] · 剩 6 天")
        XCTAssertEqual(text(grant(["a\u{202E}b"], path: "/v/a.yaml")), "整个 Orca · a [a\\u{202e}b] · 剩 6 天")
        // Both ends of a cut name stay, so that staging and dev can be told apart.
        let cut = text(grant(["A", "B"], label: "项目 a-project-with-a-long-name（Orca）", path: "/v/a-project-with-a-long-name/staging.yaml"))
        XCTAssertLessThanOrEqual(cut.count, 60)
        XCTAssertTrue(cut.hasPrefix("项目 a-project") && cut.contains("（Orca） · …/") && cut.contains("staging（2 项） · 剩 6 天"), cut)
    }

    func testCompactSummaryKeepsNamesReadable() {
        let bindings = [VaultBinding("personal-secrets", "/v"), VaultBinding("work", "/w")]
        let text = { (label: String, path: String, keys: [String]) in
            var grant = self.grant(keys, label: label, path: path, secondsLeft: 89 * 86400 + 3600)
            grant.isDormant = true
            let text = grant.compactSummary(in: bindings)
            XCTAssertLessThanOrEqual(text.count, 60, text)
            return text
        }
        let (server, mail, four) = ("/v/personal/server.yaml", "/v/personal/mail.yaml", ["A", "B", "C", "D"])
        XCTAssertEqual(text("整个 IDE", server, four), "整个 IDE · personal-secrets:…/server（4 项） · 待恢复 · 剩 89 天")
        XCTAssertEqual(text("整个 IDE", mail, four), "整个 IDE · personal-secrets:personal/mail（4 项） · 待恢复 · 剩 89 天")
        XCTAssertEqual(text("整个 IDE", mail, ["IMAP_WORK_PASSWORD"]), "整个 IDE · personal-secrets:…/mail [IMAP_WORK…] · 待恢复 · 剩 89 天")
        XCTAssertEqual(text("整个 Terminal", server, four), "整个 Terminal · personal-secrets:…/server（4 项） · 待恢复 · 剩 89 天")
        XCTAssertEqual(text("整个 Terminal", mail, ["IMAP_WORK_PASSWORD"]), "整个 Terminal · personal-secrets:mail [IMAP_W…] · 待恢复 · 剩 89 天")
        // The directories next to the file say most, so the outer ones go first.
        XCTAssertEqual(text("整个 IDE", "/v/clients/example/prod/db.yaml", four), "整个 IDE · personal-secrets:…/prod/db（4 项） · 待恢复 · 剩 89 天")
        XCTAssertEqual(text("整个 IDE", "/w/web/dev.yaml", ["A"]), "整个 IDE · work:web/dev [A] · 待恢复 · 剩 89 天")
        // One outside every vault directory never looks like one inside.
        XCTAssertEqual(text("整个 IDE", "/x/some-long-directory/another-one/dev.yaml", four), "整个 IDE · …/another-one/dev.yaml（4 项） · 待恢复 · 剩 89 天")
        let unresolved = text("整个 com.example.a-program-with-a-long-name", mail, four)
        XCTAssertTrue(unresolved.hasPrefix("整个 com.") && unresolved.contains("mail（4 项）"), unresolved)
    }

    func testAVariableUsesTheRoomThatIsLeft() {
        let text = { (keys: [String], path: String) in
            self.grant(keys, label: "整个 IDE", path: path, secondsLeft: 89 * 86400).compactSummary(in: [VaultBinding("personal", "/v")])
        }
        XCTAssertEqual(text(["IMAP_WORK_PASSWORD"], "/v/a.yaml"), "整个 IDE · a [IMAP_WORK_PASSWORD] · 剩 89 天")
        // 38 characters are left for the name.
        for (length, isWhole) in [(37, true), (38, true), (39, false)] {
            let key = String(repeating: "K", count: length)
            let row = text([key], "/v/a.yaml")
            XCTAssertEqual(row, "整个 IDE · a [\(isWhole ? key : key.prefix(37) + "…")] · 剩 89 天")
            XCTAssertEqual(row.count, min(length, 38) + 22)
        }
    }

    func testAShortenedProjectKeepsBothBrackets() {
        let text = { (label: String, path: String) in
            var grant = self.grant(["A", "B", "C", "D"], label: label, path: path, secondsLeft: 89 * 86400)
            grant.isDormant = true
            let row = grant.compactSummary(in: [VaultBinding("personal-secrets", "/v"), VaultBinding("work", "/w")])
            XCTAssertLessThanOrEqual(row.count, 60, row)
            return row
        }
        let project = "项目 my-long-example-project-name"
        XCTAssertEqual(text(project + "（Visual Studio Code）", "/w/dev.yaml"), "项目 my-…me（Visual Studio Code） · work:dev（4 项） · 待恢复 · 剩 89 天")
        for program in ["IDE", "Visual Studio Code", "IDE（Beta）", String(repeating: "Long Program ", count: 9)] {
            for path in ["/w/dev.yaml", "/v/personal/server.yaml", "/x/another-one/a-file-with-a-long-name.yaml"] {
                let row = text("\(project)（\(program)）", path)
                let label = row.components(separatedBy: " · ")[0]
                XCTAssertTrue(label.hasPrefix("项目 m") && label.hasSuffix("）"), row)
                XCTAssertEqual(label.filter { $0 == "（" }.count, label.filter { $0 == "）" }.count, row)
            }
        }
    }

    func testNamesWithBracketsOfTheirOwnStayBalanced() {
        let bindings = [VaultBinding("personal-secrets", "/v"), VaultBinding("work", "/w")]
        let text = { (label: String, path: String, keys: [String]) in
            var grant = self.grant(keys, label: label, path: path, secondsLeft: 89 * 86400)
            grant.isDormant = true
            let row = grant.compactSummary(in: bindings)
            XCTAssertLessThanOrEqual(row.count, 60, row)
            var depth = 0
            for character in row {
                depth += character == "（" ? 1 : character == "）" ? -1 : 0
                XCTAssertGreaterThanOrEqual(depth, 0, row)
            }
            XCTAssertEqual(depth, 0, row)
            return row
        }
        let (one, four) = (["IMAP_WORK_PASSWORD"], ["A", "B", "C", "D"])
        let (short, deep) = ("/w/dev.yaml", "/v/env/staging/backend/api.yaml")
        XCTAssertEqual(text("项目 web（开发）（Visual Studio Code）", short, one), "项目 web（Visual Studio Code） · work:dev [IMAP…] · 待恢复 · 剩 89 天")
        XCTAssertEqual(text("项目 my-long-workspace-name（Code（Beta））", deep, one), "项目 my-l…ame（Code） · person…ecrets:api [IMAP…] · 待恢复 · 剩 89 天")
        XCTAssertEqual(text("项目 （测试）客户端（Visual Studio Code）", deep, one), "项目 …端（Visua…Code） · person…ecrets:api [IMAP…] · 待恢复 · 剩 89 天")
        // The first space of a session's name may be inside its brackets.
        XCTAssertEqual(text("（A B）Developer Helper 会话", "/w/a-file-with-a-long-name.yaml", one), "（A B）Dev…elper 会话 · work:a-file…-name [IMAP…] · 待恢复 · 剩 89 天")
        // What the label gives up with its brackets goes to the variable.
        let whole = text("整个 Developer（企业内部测试版本第二阶段）", deep, ["API_TOKEN"])
        XCTAssertEqual(whole, "整个 Developer · person…ecrets:api [API_TOKEN] · 待恢复 · 剩 89 天")
        // One character more than what is left is cut, whatever the length.
        for length in 5...30 { _ = text("整个 Developer（企业内部测试版本第二阶段）", deep, [String(repeating: "K", count: length)]) }
        let names = ["web", "web（开发）", "（测试）客户端", "（a）（b）", "（只有括号的名称）", "a（b（c）d）e", String(repeating: "长（名）", count: 9)]
        for project in names {
            for program in names + ["Code（Beta）", "Visual Studio Code"] {
                for path in [short, deep, "/x/another-one/a-file-with-a-long-name.yaml"] {
                    for label in ["项目 \(project)（\(program)）", "整个 \(program)\(project)", "\(program) 会话"] {
                        for keys in [one, four] { _ = text(label, path, keys) }
                    }
                }
            }
        }
    }

    func testCompactSummaryNeverExceedsItsLimit() {
        let long = String(repeating: "很长LONG_", count: 40)
        for keys in [["A"], [long], (0..<999).map { "\(long)\($0)" }] {
            for path in ["/v/a.yaml", "/v/\(long)/\(long).yaml", "/elsewhere/\(long)/\(long)/dev.yaml"] {
                for label in ["Orca", long] {
                    for operation in [VaultOperation.read, .write] {
                        for risk in [RiskLevel.standard, .asset] {
                            for seconds in [0, 3599, 86399, 604800] {
                                let grant = grant(
                                    keys, label: label, path: path, operation: operation, secondsLeft: seconds, isMixed: keys.count > 1, risk: risk
                                )
                                let text = grant.compactSummary(in: [VaultBinding(name: "default", path: "/v", key: "default")])
                                XCTAssertLessThanOrEqual(text.count, 60, text)
                                XCTAssertTrue(text.contains(keys.count > 1 ? "（999 项）" : keys == ["A"] ? "[A]" : "[\(long.prefix(4))"), text)
                            }
                        }
                    }
                }
            }
        }
    }

    func testShorteningToAlmostNothingIsSafe() {
        for limit in [Int.min, -1, 0] { XCTAssertEqual(DisplayText.shortened("hello", to: limit), "") }
        XCTAssertEqual(DisplayText.shortened("", to: 0), "")
        for (limit, expected) in [(1, "…"), (2, "h…"), (3, "h…o"), (4, "he…o"), (5, "hello")] {
            XCTAssertEqual(DisplayText.shortened("hello", to: limit), expected)
        }
        // Little room is left for the names: the rest stays complete.
        let endless = grant([String(repeating: "K", count: 20)], operation: .write, secondsLeft: .max, isMixed: true, risk: .asset)
        XCTAssertEqual(endless.compactSummary(in: []), "整个 Orca · 写入 …/st…yaml [KKKK…] · 资产类 · 最长剩 \(Int.max / 86400) 天")
    }

    func testReasonIsSanitised() throws {
        XCTAssertNil(RequestHints(reason: " \n ").reason)
        XCTAssertEqual(RequestHints(reason: "a\u{202E}b").reason, "a\\u{202e}b")
        XCTAssertEqual(RequestHints(reason: String(repeating: "x", count: 500)).reason?.count, 120)
        let hostile = Data(#"{"reason":"a\nb","scope":"host"}"#.utf8)
        XCTAssertEqual(try JSONDecoder().decode(RequestHints.self, from: hostile).reason, "a\\u{a}b")
    }
}
