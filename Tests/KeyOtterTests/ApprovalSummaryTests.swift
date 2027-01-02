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
        XCTAssertTrue(endless.rowSummary(in: []).hasSuffix(" · 始终允许"))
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
        secondsLeft: Int = 604799, isMixed: Bool = false, risk: RiskLevel = .standard, names: [String: String] = [:], isDormant: Bool? = nil, id: String = "1"
    ) -> AgentStatus.Grant {
        .init(
            id: id, scope: .host, label: label, ownerPID: 7, keyName: "default", vaultName: "default", vaultPath: path, operation: operation,
            keys: keys, secondsLeft: secondsLeft, hasMixedExpiries: isMixed, risk: risk, isDormant: isDormant, keyNames: names
        )
    }

    func testRows() {
        let text = { (grant: AgentStatus.Grant) in grant.rowSummary(in: [VaultBinding("default", "/v")]) }
        XCTAssertEqual(text(grant((0..<7).map { "KEY_\($0)" })), "api/staging · [KEY_0] 等 7 项 · 整个 Orca · 剩 6 天")
        XCTAssertEqual(text(grant(["A", "B"], secondsLeft: 7199, isMixed: true)), "api/staging · [A] 等 2 项 · 整个 Orca · 最长剩 1 小时")
        XCTAssertEqual(
            text(grant(["A"], operation: .write, secondsLeft: 600, risk: .asset)), "写入 api/staging · [A] · 整个 Orca · 资产类 · 剩 10 分钟"
        )
        XCTAssertEqual(text(grant([])), "api/staging · （0 项） · 整个 Orca · 剩 6 天")
        XCTAssertEqual(text(grant(["A"], isDormant: true)), "api/staging · [A] · 整个 Orca · 待恢复 · 剩 6 天")
        XCTAssertEqual(text(grant(["a\u{202E}b"], label: "c\u{202E}d", path: "/v/a.yaml")), "a · [a\\u{202e}b] · c\\u{202e}d · 剩 6 天")
        // A name never appears without its variable.
        XCTAssertEqual(text(grant(["A"], names: ["A": "接口令牌"])), "api/staging · 接口令牌 [A] · 整个 Orca · 剩 6 天")
        XCTAssertEqual(text(grant(["A", "B"], names: ["A": "接口令牌"])), "api/staging · 接口令牌 [A] 等 2 项 · 整个 Orca · 剩 6 天")
        XCTAssertEqual(text(grant(["A", "B"], names: ["B": "接口令牌"])), "api/staging · 接口令牌 [B] 等 2 项 · 整个 Orca · 剩 6 天")
        let long = String(repeating: "长", count: 60)
        XCTAssertEqual(text(grant(["A"], names: ["A": long])), "api/staging · \(long.prefix(57))… [A] · 整个 Orca · 剩 6 天")
        XCTAssertEqual(text(grant(["A", "B"], names: ["A": long, "B": "短名"])), "api/staging · 短名 [B] 等 2 项 · 整个 Orca · 剩 6 天")
        XCTAssertEqual(text(grant(["A", "B"], names: ["A": long])), "api/staging · \(long.prefix(51))… [A] 等 2 项 · 整个 Orca · 剩 6 天")
    }

    /// Several programs, projects and jobs may be allowed to read the same file.
    func testRowsForTheSameFileSayWhoIsCovered() {
        let key = String(repeating: "K", count: 60)
        let labels = [
            ("整个 IDE", "整个 IDE"), ("Claude 会话", "Claude 会话"), ("项目 example-shop（IDE）", "项目 example-shop（IDE）"),
            ("项目 example-webshop（IDE）", "项目 example…shop（IDE）"), ("任务 com.example.daily-report", "任务 com.exa…ly-report"),
            ("任务 com.example.daily-backup", "任务 com.exa…ly-backup")
        ]
        for keys in [[key], ["A", "B"]] {
            let rows = labels.map { grant(keys, label: $0.0).rowSummary(in: [VaultBinding("default", "/v")]) }
            XCTAssertEqual(Set(rows).count, labels.count)
            for (row, (_, target)) in zip(rows, labels) {
                XCTAssertLessThanOrEqual(target.count, 20, target)
                XCTAssertLessThanOrEqual(row.count, 94, row)
                XCTAssertTrue(row.hasPrefix("api/staging · ") && row.hasSuffix(" · \(target) · 剩 6 天"), row)
            }
        }
    }

    func testNamesAreCutBeforeTheyAreLeftOut() {
        // 62 characters are left for the names and the variables.
        let text = { (keys: [String], names: [String: String]) in
            let row = self.grant(keys, names: names).rowSummary(in: [VaultBinding("default", "/v")])
            XCTAssertLessThanOrEqual(row.count, 94, row)
            return row.dropFirst("api/staging · ".count).dropLast(" · 整个 Orca · 剩 6 天".count)
        }
        let key = { (length: Int) in "VARIABLE" + String(repeating: "K", count: length - 8) }
        let name = "一二三四五六七八九十"
        // The variable stays whole as long as seven characters of the name do.
        XCTAssertEqual(text([key(49)], [key(49): name]), "\(name) [\(key(49))]")
        XCTAssertEqual(text([key(51)], [key(51): name]), "一二三四五六七… [\(key(51))]")
        XCTAssertEqual(text([key(52)], [key(52): name]), "\(name) [\(key(52).prefix(48))…]")
        // With several, the one that leaves the most room for its name.
        let (long, short) = (key(40), key(36))
        XCTAssertEqual(text([long, short], [long: name + name, short: name + name]), "\((name + name).prefix(16))… [\(short)] 等 2 项")
        XCTAssertEqual(text([key(45), "X"], [key(45): name]), "一二三四五六七… [\(key(45))] 等 2 项")
        // Two long ones share the room.
        let endless = String(repeating: "名", count: 60)
        XCTAssertEqual(text([key(60)], [key(60): endless]), "\(endless.prefix(35))… [\(key(60).prefix(22))…]")
        // Nothing to cut in a name that is this short.
        XCTAssertEqual(text([key(60)], [key(60): "短名"]), "短名 [\(key(60).prefix(56))…]")
    }

    /// The path gives way, even when everything else in the row is as long as it gets.
    func testANameAndItsVariableAreNeverLeftOut() {
        let path = "/v/\(String(repeating: "d", count: 37))/live.yaml"
        let (one, two) = (["VARIABLE_ONE"], ["VARIABLE_ONE", "VARIABLE_TWO"])
        let cases: [(keys: [String], name: String?, expected: String)] = [
            (one, "示例名称", "示例名称 [VARIAB…]"),
            (one, "很长的示例名称", "很长的示… [VARIAB…]"),
            (two, "很长的示例名称", "很长的示… [VARIAB…] 等 2 项"),
            (one, nil, "[VARIAB…]"),
            (two, nil, "[VARIAB…] 等 2 项")
        ]
        for (keys, name, expected) in cases {
            let grant = grant(
                keys, label: "项目 example-shop（IDE）", path: path, operation: .write, secondsLeft: 1799, isMixed: true, risk: .asset,
                names: name.map { ["VARIABLE_ONE": $0] } ?? [:]
            )
            let row = grant.rowSummary(in: [VaultBinding("default", "/v")])
            XCTAssertEqual(row.count, 94, row)
            XCTAssertTrue(row.hasPrefix("写入 ddd"), row)
            XCTAssertTrue(row.hasSuffix("/live · \(expected) · 项目 example-shop（IDE） · 资产类 · 最长剩 29 分钟"), row)
        }
        // Only the second one has a name.
        let row = grant(two, path: path, names: ["VARIABLE_TWO": "示例"]).rowSummary(in: [VaultBinding("default", "/v")])
        XCTAssertTrue(row.contains(" · 示例 [VARIABLE_TWO] 等 2 项 · "), row)
    }

    /// Files are often called the same in every project, so the directory is what tells the rows apart.
    func testTheDirectoryOfAFileStaysInItsRow() {
        let bindings = [VaultBinding("team-secrets", "/v"), VaultBinding("work", "/w")]
        let text = { (path: String, keys: [String]) in
            let row = self.grant(keys, path: path, secondsLeft: 87 * 86400, isMixed: true).rowSummary(in: bindings)
            XCTAssertLessThanOrEqual(row.count, 94, row)
            return row
        }
        let key = "A_VARIABLE_WITH_QUITE_A_LONG_NAME_DATABASE_URL"
        let projects = ["warehouse", "infra", "alert-webhook", "example-agent-eval", "example-monorepo", "example-web"]
        for keys in [[key], ["A", "B"]] {
            let rows = projects.map { text("/v/\($0)/live.yaml", keys) }
            XCTAssertEqual(Set(rows).count, projects.count)
            for (project, row) in zip(projects, rows) { XCTAssertTrue(row.hasPrefix("team-secrets:\(project)/live · "), row) }
        }
        // 42 characters with the vault's name are still shown in full.
        let directory = String(repeating: "d", count: 24)
        XCTAssertTrue(text("/v/\(directory)/live.yaml", [key]).hasPrefix("team-secrets:\(directory)/live · [A_VAR"))
        // The outer directories go first.
        XCTAssertTrue(text("/v/clients/an-example-customer/production/db.yaml", ["A"]).hasPrefix("team-secrets:…/production/db · [A]"))
        XCTAssertTrue(text("/x/some-long-directory/another-long-directory/dev.yaml", ["A"]).hasPrefix("…/another-long-directory/dev.yaml · [A]"), "not in a vault")
        // Names that fit nowhere lose their middle, never the whole directory.
        let ends = ["one", "two"].map { text("/v/\(String(repeating: "project-", count: 12))\($0)/live.yaml", [key]) }
        XCTAssertEqual(Set(ends).count, 2)
        XCTAssertTrue(ends[0].hasPrefix("team-secrets:project-") && ends[0].contains("one/live · [A_VARI…]"), ends[0])
    }

    func testALongPathOutsideEveryVaultStaysAbsolute() {
        let long = String(repeating: "directory-", count: 20)
        for bindings in [[VaultBinding("default", "/v")], [VaultBinding("default", "/v"), VaultBinding("work", "/w")]] {
            let row = { (path: String) in
                let row = self.grant([String(repeating: "K", count: 60)], path: path).rowSummary(in: bindings)
                XCTAssertEqual(row.count, 94, "uses all of the room: \(row)")
                return row
            }
            let (two, one) = (row("/\(long)/dev.yaml"), row("/\(long).yaml"))
            XCTAssertTrue(two.hasPrefix("/directory-") && two.contains("-/dev.yaml · [KKKKKK…]"), two)
            XCTAssertTrue(one.hasPrefix("/directory-") && one.contains("-.yaml · [KKKKKK…]"), one)
            XCTAssertTrue(row("/x/\(long)/dev.yaml").hasPrefix("…/directory-"))
            XCTAssertTrue(row("/v/\(long)/dev.yaml").hasPrefix(bindings.count > 1 ? "default:directory-" : "directory-"))
        }
    }

    func testRowsNeverExceedTheirLimit() {
        let long = String(repeating: "很长LONG_", count: 40)
        let paths = ["/v/a.yaml", "/v/\(long)/\(long).yaml", "/v/\(long)/\(long)/\(long).yaml", "/elsewhere/\(long)/\(long)/dev.yaml"]
        let many = (0..<999).map { "\(long)\($0)" }
        for keys in [["A"], [long], many] {
            for path in paths {
                for operation in [VaultOperation.read, .write] {
                    for risk in [RiskLevel.standard, .asset] {
                        for seconds in [0, 3599, 604800, .max] {
                            let grant = grant(
                                keys, label: "项目 \(long)（\(long)）", path: path, operation: operation, secondsLeft: seconds, isMixed: true, risk: risk,
                                names: [keys[0]: "名称"], isDormant: true
                            )
                            for bindings in [[VaultBinding("default", "/v")], [VaultBinding(long, "/v"), VaultBinding("work", "/w")]] {
                                let text = grant.rowSummary(in: bindings)
                                XCTAssertLessThanOrEqual(text.count, 94, text)
                                XCTAssertTrue(text.contains(" · 名称 [\(keys == ["A"] ? "A]" : long.prefix(6))"), text)
                                XCTAssertEqual(text.contains("] 等 999 项 · "), keys.count > 1, text)
                            }
                        }
                    }
                }
            }
        }
    }

    func testAVariableUsesTheRoomThatIsLeft() {
        // 71 characters are left for the variable and its brackets.
        for (length, isWhole) in [(68, true), (69, true), (70, false)] {
            let key = String(repeating: "K", count: length)
            let row = grant([key], path: "/v/a.yaml", secondsLeft: 89 * 86400).rowSummary(in: [VaultBinding("default", "/v")])
            XCTAssertEqual(row, "a · [\(isWhole ? key : key.prefix(68) + "…")] · 整个 Orca · 剩 89 天")
        }
    }

    func testTheOrderOfTheRows() {
        let build = { (id: String, vault: String?, file: String, label: String, isDormant: Bool) in
            AgentStatus.Grant(
                id: id, scope: .host, label: label, ownerPID: 7, keyName: "default", vaultName: vault, vaultPath: "/v/\(file).yaml", operation: .read,
                keys: ["A"], secondsLeft: 60, isDormant: isDormant ? true : nil
            )
        }
        // Active ones first, then by the name of the vault, the path, who is covered and the identifier.
        let sorted = [
            build("9", nil, "z", "整个 IDE", false), build("8", "a", "b", "整个 IDE", false), build("7", "b", "a", "任务 com.example.job", false),
            build("5", "b", "a", "整个 IDE", false), build("6", "b", "a", "整个 IDE", false), build("4", "b", "c", "Claude 会话", false),
            build("1", "a", "a", "整个 IDE", true), build("5", "b", "a", "整个 IDE", true)
        ]
        for order in [sorted, sorted.reversed(), Array(sorted[3...] + sorted[..<3])] {
            XCTAssertEqual(AgentStatus(state: .locked, keys: [], grants: order).orderedGrants, sorted)
        }
    }

    func testStatusListsEveryVariableWithItsName() {
        let keys = ["A", "B", "C", "D", "E\u{202E}"]
        let named = grant(keys, names: ["A": "接口令牌", "D": "数据库\n地址", "E\u{202E}": "  \n "])
        let list = "[接口令牌 (A), B, C, 数据库\\u{a}地址 (D), E\\u{202e}]"
        XCTAssertEqual(named.summary(in: [VaultBinding("default", "/v")]), "整个 Orca · api / staging \(list) · 剩 6 天 23 小时")
    }

    func testNamesAreCleanedAndOptionalInMessages() throws {
        let original = grant(["A", "B"], names: ["A": " a\u{202E}b\n", "B": " \t"])
        XCTAssertEqual(original.keyNames, ["A": "a\\u{202e}b"])
        let data = try JSONEncoder().encode(original)
        XCTAssertEqual(try JSONDecoder().decode(AgentStatus.Grant.self, from: data), original)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        object["keyNames"] = ["A": "x\u{1B}[31m", "B": " "]
        let hostile = try JSONSerialization.data(withJSONObject: object)
        XCTAssertEqual(try JSONDecoder().decode(AgentStatus.Grant.self, from: hostile).keyNames, ["A": "x\\u{1b}[31m"])
        object["keyNames"] = nil
        let old = try JSONSerialization.data(withJSONObject: object)
        let decoded = try JSONDecoder().decode(AgentStatus.Grant.self, from: old)
        XCTAssertEqual(decoded.keyNames, [:], "an older app does not send it")
        XCTAssertEqual(decoded, grant(["A", "B"]))
    }

    func testShorteningToAlmostNothingIsSafe() {
        for limit in [Int.min, -1, 0] { XCTAssertEqual(DisplayText.shortened("hello", to: limit), "") }
        XCTAssertEqual(DisplayText.shortened("", to: 0), "")
        for (limit, expected) in [(1, "…"), (2, "h…"), (3, "h…o"), (4, "he…o"), (5, "hello")] {
            XCTAssertEqual(DisplayText.shortened("hello", to: limit), expected)
        }
    }

    func testReasonIsSanitised() throws {
        XCTAssertNil(RequestHints(reason: " \n ").reason)
        XCTAssertEqual(RequestHints(reason: "a\u{202E}b").reason, "a\\u{202e}b")
        XCTAssertEqual(RequestHints(reason: String(repeating: "x", count: 500)).reason?.count, 120)
        let hostile = Data(#"{"reason":"a\nb","scope":"host"}"#.utf8)
        XCTAssertEqual(try JSONDecoder().decode(RequestHints.self, from: hostile).reason, "a\\u{a}b")
    }
}
