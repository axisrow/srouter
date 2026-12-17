import Foundation
import Darwin
import Network

/// Только скомпилированный снимок из proxy_policy, без секретов остального state.
struct LabPolicy: Codable, Equatable {
    struct Rule: Codable, Equatable {
        let client, host, via: String
        let port: UInt16
        let transport: String
    }
    let uid: uid_t
    let binaries: [String: String]
    let rules: [Rule]
    let proxyPort: UInt16
    let generation: String
    var catalog: String = catalogVersion

    var isValid: Bool {
        guard uid >= 501, proxyPort == 10808, catalog == catalogVersion,
              !generation.isEmpty, !binaries.isEmpty else { return false }
        let known = Set(profileCatalog.values.flatMap { $0.values })
        return binaries.allSatisfy { path, kind in
            path.hasPrefix("/") && kind != "codex-ao" && profileCatalog[kind] != nil
        } && rules.allSatisfy { rule in
            guard known.contains(rule.client), rule.port > 0, !rule.host.isEmpty else { return false }
            switch rule.via {
            case "direct":
                return rule.port != 10990 && ["tcp", "udp"].contains(rule.transport)
                    && LabPolicy.text(NWEndpoint.Host(rule.host)) == rule.host
            case "local":
                return rule.transport == "tcp" && ["127.0.0.1", "::1"].contains(rule.host)
                    && rule.port != proxyPort && rule.port != 8118
            case "xray":
                return rule.transport == "tcp" && LabPolicy.text(NWEndpoint.Host(rule.host)) == nil
            default:
                return false
            }
        }
    }

    // Ни адрес прокси, ни разрешение другой роли не открывают прямой выход.
    func permits(profile: String?, address: String, port: UInt16, transport: String) -> Bool {
        guard catalog == catalogVersion, let profile, port > 0 else { return false }
        let proxy = address == "127.0.0.1" && port == proxyPort
        let local = address == "127.0.0.1" || address == "::1"
        return rules.contains { rule in
            guard rule.client == profile && rule.transport == transport else { return false }
            if proxy { return rule.via == "xray" && transport == "tcp" }
            return rule.via == (local ? "local" : "direct") && rule.host == address && rule.port == port
        }
    }

    // Dual-stack сокет приходит как ::ffff:a.b.c.d: правило написано для IPv4.
    static func text(_ host: NWEndpoint.Host) -> String? {
        switch host {
        case .ipv4(let address): return address.debugDescription
        case .ipv6(let address):
            guard address.isIPv4Mapped else { return address.debugDescription }
            return IPv4Address(Data(address.rawValue.suffix(4)))?.debugDescription
        default: return nil
        }
    }
}

extension LabPolicy {
    /// Снимок без версии каталога старше каталога. Он читается недействующим: фильтр стартует
    /// с пустыми правилами, а не падает, оставляя потоки тестового пользователя без фильтра.
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        uid = try values.decode(uid_t.self, forKey: .uid)
        binaries = try values.decode([String: String].self, forKey: .binaries)
        rules = try values.decode([Rule].self, forKey: .rules)
        proxyPort = try values.decode(UInt16.self, forKey: .proxyPort)
        generation = try values.decode(String.self, forKey: .generation)
        catalog = try values.decodeIfPresent(String.self, forKey: .catalog) ?? ""
    }
}

struct ProcessRole {
    let binary: String
    let flags: Set<String>

    /// Флаги роли по argv без argv[0]. Текст после `--`, `exec`, `resume` роль не определяет.
    static func flags(_ arguments: [String]) -> Set<String> {
        var flags = Set<String>()
        var listen = false
        for arg in arguments {
            if arg == "--" || arg == "exec" || arg == "resume" { break }
            // Аудит считает daemon и по форме через пробел: --listen unix://…
            if listen && arg.hasPrefix("unix://") { flags.insert("daemon") }
            listen = arg == "--listen"
            if arg.hasPrefix("--listen=unix:") { flags.insert("daemon") }
            if profileCatalog["desktop-helpers"]?[arg] != nil
                || ["app-server", "exec-server", "sandbox", "daemon"].contains(arg) { flags.insert(arg) }
        }
        return flags
    }

    /// `app-server`, запущенный инструментом из cua_node, — не сервер desktop и не IDE: аудит даёт unknown.
    /// Непрочитанный родитель роль тоже не подтверждает.
    static func toolLaunch(kind: String, flags: Set<String>, parent: String?) -> Bool {
        guard ["desktop", "codex-ide"].contains(kind), flags.contains("app-server") else { return false }
        return parent?.contains("/cua_node/bin/") != false
    }

    // leaf первым. Доверяем только закреплённым исполняемым файлам.
    static func profile(_ lineage: [ProcessRole]) -> String? {
        guard let leaf = lineage.first else { return nil }
        guard leaf.binary != "codex-ao" else { return nil }
        let ao = lineage.dropFirst().contains { $0.binary == "ao" }
        let kind = leaf.binary == "codex" && ao ? "codex-ao" : leaf.binary
        return profileCatalog[kind]?[leaf.flags.sorted().joined(separator: " ")]
    }
}
