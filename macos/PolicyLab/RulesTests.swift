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
        precondition(ProcessRole.flags(["app-server", "--listen=unix:/x"]) == ["app-server", "--listen=unix:"])
        precondition(ProcessRole.flags(["app-server", "--listen", "unix:///x"]) == ["app-server", "--listen=unix:"])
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
        print("PolicyLab rules, role boundaries and serialization OK")
    }
}
