import Foundation
import Network

@main
struct RulesTests {
    static func main() throws {
        let grants = [
            LabPolicy.Rule(client: "codex-ao", host: "example.org", via: "xray", port: 443, transport: "tcp"),
            LabPolicy.Rule(client: "desktop-node", host: "192.0.2.2", via: "direct", port: 9443, transport: "tcp"),
            LabPolicy.Rule(client: "codex", host: "2001:db8::1", via: "direct", port: 5300, transport: "udp"),
            LabPolicy.Rule(client: "tool-git", host: "::1", via: "local", port: 9850, transport: "tcp")
        ]
        let plan = LabPolicy(uid: 59001, binaries: [:], rules: grants, proxyPort: 10808, generation: "test")
        let data = try JSONEncoder().encode(plan)
        let roundTrip = try JSONDecoder().decode(LabPolicy.self, from: data)
        precondition(plan == roundTrip)
        func allowed(_ role: String?, _ ip: String, _ port: UInt16, _ proto: String = "tcp") -> Bool {
            plan.permits(profile: role, address: ip, port: port, transport: proto)
        }
        precondition(allowed("codex-ao", "127.0.0.1", 10808))
        precondition(!allowed("codex", "127.0.0.1", 10808))
        precondition(!allowed("codex-ao", "127.0.0.1", 10808, "udp"))
        precondition(!allowed("codex-ao", "192.0.2.2", 443))
        precondition(!allowed(nil, "127.0.0.1", 10808))
        precondition(allowed("desktop-node", "192.0.2.2", 9443))
        precondition(!allowed("desktop", "192.0.2.2", 9443))
        precondition(!allowed("desktop-node", "192.0.2.2", 9444))
        precondition(!allowed("desktop-node", "192.0.2.2", 9443, "udp"))
        precondition(allowed("codex", "2001:db8::1", 5300, "udp"))
        precondition(!allowed("codex", "2001:db8::2", 5300, "udp"))
        precondition(allowed("tool-git", "::1", 9850))
        precondition(!allowed("tool-gh", "::1", 9850))

        let clients = ["chromium", "desktop-node", "desktop", "codex-ao", "codex", "codex-ide", "tool-sandbox", "ao"]
        for client in clients {
            for host in ["192.0.2.2", "2001:db8::1"] {
                for proto in ["tcp", "udp"] {
                    let rule = LabPolicy.Rule(client: client, host: host, via: "direct", port: 9443, transport: proto)
                    let policy = LabPolicy(uid: plan.uid, binaries: [:], rules: [rule],
                                           proxyPort: plan.proxyPort, generation: plan.generation)
                    let reloaded = try JSONDecoder().decode(LabPolicy.self, from: JSONEncoder().encode(policy))
                    for role in clients {
                        precondition(reloaded.permits(profile: role, address: host, port: 9443,
                                                      transport: proto) == (role == client))
                    }
                }
            }
        }

        func role(_ binary: String, _ flags: Set<String> = [], _ parents: [String] = []) -> String? {
            ProcessRole.profile([ProcessRole(binary: binary, flags: flags)]
                + parents.map { ProcessRole(binary: $0, flags: []) })
        }
        precondition(role("codex", ["app-server"], ["codex", "unknown", "ao"]) == "codex-ao-server")
        precondition(role("codex", ["app-server"]) == "codex-server")
        precondition(role("codex", ["app-server", "daemon"], ["ao"]) == "codex-ao-daemon")
        precondition(role("codex", ["exec-server"], ["ao"]) == "codex-ao-exec")
        precondition(role("desktop", ["exec-server"]) == "desktop-exec")
        precondition(role("desktop-helpers", ["--utility-sub-type=node.mojom.NodeService"]) == "desktop-node")
        precondition(role("desktop-helpers", ["--utility-sub-type=network.mojom.NetworkService"]) == "chromium")
        precondition(role("desktop-helpers", ["--type=renderer", "--type=gpu-process"]) == nil)
        precondition(role("unknown", [], ["codex", "ao"]) == nil)
        precondition(role("tool-git", [], ["codex"]) == "tool-git")
        // Аудит: `sandbox` у Rust-бинарника и у codex-ide — отдельная роль, не разрешения desktop.
        precondition(role("desktop", ["sandbox"]) == "tool-sandbox")
        precondition(role("codex-ide", ["sandbox"]) == "tool-sandbox")
        precondition(role("codex-ide") == "codex-ide")
        // Сам AO без профиля терял все исходящие потоки: сценарий AO на стенде был невоспроизводим.
        precondition(role("ao") == "ao")
        let own = LabPolicy.Rule(client: "ao", host: "example.org", via: "xray", port: 443, transport: "tcp")
        let orchestrator = LabPolicy(uid: plan.uid, binaries: [:], rules: [own], proxyPort: 10808, generation: "test")
        precondition(orchestrator.permits(profile: "ao", address: "127.0.0.1", port: 10808, transport: "tcp"))
        precondition(!orchestrator.permits(profile: "codex", address: "127.0.0.1", port: 10808, transport: "tcp"))

        // Парсер argv: двухтокенная форма --listen unix:// — тот же daemon, что и --listen=unix://.
        precondition(ProcessRole.flags(["app-server", "--listen=unix:/x"]) == ["app-server", "daemon"])
        precondition(ProcessRole.flags(["app-server", "--listen", "unix:///x"]) == ["app-server", "daemon"])
        precondition(ProcessRole.flags(["app-server", "--listen", "tcp://127.0.0.1:1"]) == ["app-server"])
        precondition(role("codex", ProcessRole.flags(["app-server", "--listen", "unix:///x"])) == "codex-daemon")
        precondition(ProcessRole.flags(["app-server", "exec", "sandbox", "daemon"]) == ["app-server"])
        precondition(ProcessRole.flags(["resume", "app-server"]).isEmpty)
        precondition(ProcessRole.flags(["--", "app-server"]).isEmpty)

        // Dual-stack: ::ffff:a.b.c.d сопоставляется с IPv4-правилом, остальной IPv6 — как пишется.
        precondition(LabPolicy.text(.ipv6(IPv6Address("::ffff:192.0.2.2")!)) == "192.0.2.2")
        precondition(LabPolicy.text(.ipv6(IPv6Address("::ffff:127.0.0.1")!)) == "127.0.0.1")
        precondition(LabPolicy.text(.ipv6(IPv6Address("2001:DB8::1")!)) == "2001:db8::1")
        precondition(LabPolicy.text(.ipv4(IPv4Address("192.0.2.2")!)) == "192.0.2.2")
        let ipv4 = LabPolicy.Rule(client: "desktop-node", host: "192.0.2.2", via: "direct", port: 9443, transport: "tcp")
        let dual = LabPolicy(uid: plan.uid, binaries: [:], rules: [ipv4], proxyPort: 10808, generation: "test")
        precondition(dual.permits(profile: "desktop-node", address: "192.0.2.2", port: 9443, transport: "tcp"))
        precondition(!dual.permits(profile: "desktop-node", address: "::ffff:192.0.2.2", port: 9443, transport: "tcp"))
        let proxy = LabPolicy.text(.ipv6(IPv6Address("::ffff:127.0.0.1")!))!
        precondition(plan.permits(profile: "codex-ao", address: proxy, port: 10808, transport: "tcp"))
        precondition(role("codex", ["exec-server"]) == nil)
        precondition(role("codex-ao") == nil)
        precondition(role("codex", ["app-server", "sandbox"], ["ao"]) == nil)
        precondition(role("tool-fake") == nil)
        precondition(role("tool-node_repl", [], ["desktop"]) == "tool-node_repl")
        // Аудит и фильтр сходятся: app-server, запущенный инструментом из cua_node, не подтверждает
        // роль ни Rust-бинарника, ни IDE. Обычный codex app-server и запуск без этого флага — подтверждает.
        let cua = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node"
        precondition(ProcessRole.toolLaunch(kind: "desktop", flags: ["app-server"], parent: cua))
        precondition(ProcessRole.toolLaunch(kind: "codex-ide", flags: ["app-server"], parent: cua))
        precondition(ProcessRole.toolLaunch(kind: "codex-ide", flags: ["app-server"], parent: nil))
        precondition(!ProcessRole.toolLaunch(kind: "desktop", flags: ["app-server"],
                                             parent: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"))
        precondition(!ProcessRole.toolLaunch(kind: "codex-ide", flags: ["exec-server"], parent: cua))
        precondition(!ProcessRole.toolLaunch(kind: "codex", flags: ["app-server"], parent: cua))
        for (kind, modes) in profileCatalog {
            for (flags, client) in modes {
                let arguments = flags.split(separator: " ").map(String.init)
                let binary = kind == "codex-ao" ? "codex" : kind
                let parents = kind == "codex-ao" ? ["ao"] : []
                precondition(role(binary, ProcessRole.flags(arguments), parents) == client)
            }
        }
        var stale = plan
        stale.catalog = "old"
        precondition(!stale.isValid)
        precondition(!stale.permits(profile: "desktop-node", address: "192.0.2.2", port: 9443, transport: "tcp"))
        // Снимок без версии каталога старше самого каталога: действующим он быть не может.
        var unversioned = try JSONSerialization.jsonObject(with: JSONEncoder().encode(plan)) as! [String: Any]
        unversioned.removeValue(forKey: "catalog")
        let legacy = try JSONDecoder().decode(LabPolicy.self, from: JSONSerialization.data(withJSONObject: unversioned))
        precondition(!legacy.isValid)
        precondition(!legacy.permits(profile: "codex-ao", address: "127.0.0.1", port: 10808, transport: "tcp"))
        let pins = ["/lab/node_repl": "tool-node_repl", "/lab/codex": "codex"]
        func valid(_ rules: [LabPolicy.Rule], _ binaries: [String: String]) -> Bool {
            LabPolicy(uid: plan.uid, binaries: binaries, rules: rules, proxyPort: plan.proxyPort,
                      generation: plan.generation).isValid
        }
        precondition(valid(grants, pins))
        precondition(valid([], pins))
        precondition(!valid(grants, ["/lab/codex": "codex-ao"]))
        precondition(!valid(grants, ["/lab/other": "unknown"]))
        precondition(!valid(grants, ["relative-path": "codex"]))
        let reserved = LabPolicy.Rule(client: "codex", host: "192.0.2.1", via: "direct", port: 10990, transport: "tcp")
        precondition(!valid(grants + [reserved], pins))
        let invalid = LabPolicy.Rule(client: "codex", host: "example.org", via: "direct", port: 443, transport: "tcp")
        precondition(!valid(grants + [invalid], pins))
        let invalidProxy = LabPolicy.Rule(client: "tool-node_repl", host: "example.org", via: "xray", port: 443,
                                          transport: "udp")
        precondition(!valid(grants + [invalidProxy], pins))
        for profile in ["tool-node_repl", "desktop-node", "chromium", "codex-daemon", "codex-ao-daemon"] {
            let grant = LabPolicy.Rule(client: profile, host: "example.org", via: "xray", port: 443, transport: "tcp")
            let isolated = LabPolicy(uid: plan.uid, binaries: pins, rules: [grant],
                                     proxyPort: plan.proxyPort, generation: plan.generation)
            precondition(isolated.isValid)
            for other in ["tool-node_repl", "desktop-node", "chromium", "codex-daemon", "codex-ao-daemon"] {
                precondition(isolated.permits(profile: other, address: "127.0.0.1",
                                               port: plan.proxyPort, transport: "tcp") == (profile == other))
            }
            for ip in ["192.0.2.1", "2001:db8::1"] {
                for proto in ["tcp", "udp"] {
                    precondition(!isolated.permits(profile: profile, address: ip, port: 443, transport: proto))
                }
            }
        }
        try setup()
        print("PolicyLab rules, role boundaries, rollback and serialization OK")
    }

    /// Контроллер: сохранённая конфигурация не перезаписывается, включение и откат подтверждаются чтением.
    static func setup() throws {
        let grants = [
            LabPolicy.Rule(client: "tool-node_repl", host: "example.org", via: "xray", port: 443, transport: "tcp")
        ]
        let pins = ["/lab/node_repl": "tool-node_repl"]
        func snapshot(catalog: String = catalogVersion, uid: uid_t = 59001) throws -> Data {
            var plan = LabPolicy(uid: uid, binaries: pins, rules: grants, proxyPort: 10808, generation: "test")
            plan.catalog = catalog
            return try JSONEncoder().encode(plan)
        }
        let input = try snapshot()
        let own = FilterRecord(extensionID: "lab.filter", sockets: true, policy: input)
        // Одна попытка включения даёт ровно один исход.
        func attempt(_ store: MemoryStore, _ plan: Data = input) -> FilterSetup.Outcome {
            var outcomes = [FilterSetup.Outcome]()
            FilterSetup.enable(read: { plan }, extensionID: own.extensionID, operatorUID: getuid(), in: store) {
                outcomes.append($0)
            }
            precondition(outcomes.count == 1)
            return outcomes[0]
        }
        func occupied(_ record: FilterRecord?, enabled: Bool = false) -> MemoryStore {
            let store = MemoryStore()
            store.record = record
            store.enabled = enabled
            store.save { _ in }
            return store
        }
        let foreign = FilterRecord(extensionID: "other.filter", sockets: true, policy: input)

        // Любая сохранённая конфигурация — своя выключенная, своя включённая, чужая — остаётся без изменений.
        let busy = FilterSetup.Outcome(false, "Перед заменой снимите прежний фильтр.")
        for store in [occupied(own), occupied(own, enabled: true), occupied(foreign)] {
            let before = store.bytes
            precondition(attempt(store) == busy)
            precondition(store.saves == 1 && store.removals == 0 && store.bytes == before)
        }
        // Отказ по занятой конфигурации не ждёт stdin.
        var reads = 0
        var outcomes = [FilterSetup.Outcome]()
        FilterSetup.enable(read: { reads += 1; return input }, extensionID: own.extensionID, operatorUID: getuid(),
                           in: occupied(own)) { outcomes.append($0) }
        precondition(reads == 0 && outcomes.count == 1 && outcomes[0] == busy)
        // Непригодный план: устаревший каталог, служебный UID, UID самого оператора. Записи нет.
        let rejected = FilterSetup.Outcome(false, "Нужен проверенный план для отдельного тестового пользователя.")
        for plan in try [snapshot(catalog: "old"), snapshot(uid: 500), snapshot(uid: getuid())] {
            let empty = MemoryStore()
            precondition(attempt(empty, plan) == rejected && empty.saves == 0 && empty.bytes.isEmpty)
        }
        // Подтверждённое включение: обратно прочитаны те же байты снимка.
        let confirmed = MemoryStore()
        let success = FilterSetup.Outcome(true, "Настройки сохранены и прочитаны обратно. Проверьте трафик на стенде.")
        precondition(attempt(confirmed) == success)
        precondition(confirmed.enabled && confirmed.record == own && confirmed.saves == 1 && confirmed.removals == 0)

        // Неподтверждённое включение: своя запись снята, настройки вернулись к исходным байтам.
        let rolledBack = FilterSetup.Outcome(false, "Включение не подтверждено. Новая запись удалена.")
        let off = MemoryStore()
        let original = off.bytes
        off.enableSticks = false
        precondition(attempt(off) == rolledBack)
        precondition(off.saves == 1 && off.removals == 1 && off.bytes == original && !off.enabled && off.record == nil)
        let noSockets = MemoryStore()
        noSockets.written = { state in
            MemoryStore.State(enabled: state.enabled,
                              record: FilterRecord(extensionID: own.extensionID, sockets: false, policy: own.policy))
        }
        precondition(attempt(noSockets) == rolledBack && noSockets.bytes == original)
        // Система не сняла запись: оператор получает «не подтверждён», а не «удалена».
        let stuck = MemoryStore()
        stuck.enableSticks = false
        stuck.removeSticks = false
        precondition(attempt(stuck) == (false, "Откат не подтверждён. Проверьте status."))
        precondition(stuck.removals == 1 && stuck.record == own)
        let broken = MemoryStore()
        broken.enableSticks = false
        broken.removeError = NSError(domain: "test", code: 1, userInfo: [NSLocalizedDescriptionKey: "система отказала"])
        precondition(attempt(broken) == (false, "Откат не подтверждён: система отказала"))
        // Прочитана другая запись — чужой снимок или чужое расширение: она не изменяется.
        let kept = FilterSetup.Outcome(false, "Прочитана другая конфигурация. Не перезаписываем её. Проверьте status.")
        let replaced = FilterRecord(extensionID: own.extensionID, sockets: true, policy: try snapshot(uid: 59002))
        for other in [replaced, foreign] {
            let store = MemoryStore()
            store.written = { _ in MemoryStore.State(enabled: true, record: other) }
            precondition(attempt(store) == kept && store.removals == 0 && store.record == other)
        }
        // Снятие фильтра — той же проверкой чтением.
        let cleared = "Снятие фильтра не подтверждено"
        let disabled = occupied(own, enabled: true)
        var reasons = [String?]()
        FilterSetup.restore(disabled, to: (false, nil), unconfirmed: cleared) { reasons.append($0) }
        precondition(reasons == [nil] && disabled.bytes.isEmpty && !disabled.enabled)
        let live = occupied(own, enabled: true)
        live.removeSticks = false
        reasons = []
        FilterSetup.restore(live, to: (false, nil), unconfirmed: cleared) { reasons.append($0) }
        precondition(reasons == ["\(cleared). Проверьте status."] && live.record == own)
    }
}

/// Настройки в проверке — байты: сохранение кодирует состояние, чтение декодирует, как у системы.
final class MemoryStore: FilterStore {
    struct State: Codable {
        var enabled: Bool
        var record: FilterRecord?
    }

    var bytes = Data()  // пустые настройки
    var enabled = false
    var record: FilterRecord?
    private(set) var saves = 0
    private(set) var removals = 0
    /// Поведение системы: включение не подтверждено, снятие записи не действует.
    var enableSticks = true, removeSticks = true
    var written: ((State) -> State)?
    var removeError: Error?

    func load(_ done: @escaping (Error?) -> Void) {
        enabled = false
        record = nil
        if let state = try? JSONDecoder().decode(State.self, from: bytes) {
            enabled = state.enabled
            record = state.record
        }
        done(nil)
    }

    func save(_ done: @escaping (Error?) -> Void) {
        saves += 1
        var state = State(enabled: enabled && enableSticks, record: record)
        if let written { state = written(state) }
        bytes = try! JSONEncoder().encode(state)
        done(nil)
    }

    func remove(_ done: @escaping (Error?) -> Void) {
        removals += 1
        if let removeError { return done(removeError) }
        if removeSticks { bytes = Data() }
        done(nil)
    }
}
