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

    // Ни адрес прокси, ни разрешение другой роли не открывают прямой выход.
    func permits(profile: String?, address: String, port: UInt16, transport: String) -> Bool {
        guard let profile, port > 0 else { return false }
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
            if listen && arg.hasPrefix("unix://") { flags.insert("--listen=unix:") }
            listen = arg == "--listen"
            if arg.hasPrefix("--listen=unix:") { flags.insert("--listen=unix:") }
            if arg.hasPrefix("--utility-sub-type=") || arg.hasPrefix("--type=")
                || ["app-server", "exec-server", "sandbox", "daemon"].contains(arg) { flags.insert(arg) }
        }
        return flags
    }

    // leaf первым. Доверяем только закреплённым исполняемым файлам.
    static func profile(_ lineage: [ProcessRole]) -> String? {
        guard let leaf = lineage.first else { return nil }
        let parents = lineage.dropFirst().map(\.binary)
        switch leaf.binary {
        case "desktop":
            // Аудит: `sandbox macos` у Rust-бинарника — отдельная роль, не разрешения desktop.
            if leaf.flags.contains("sandbox") { return "tool-sandbox" }
            return leaf.flags.contains("exec-server") ? "desktop-exec" : "desktop"
        case "desktop-helpers":
            let choices = [
                "--utility-sub-type=network.mojom.NetworkService": "chromium",
                "--utility-sub-type=node.mojom.NodeService": "desktop-node",
                "--utility-sub-type=storage.mojom.StorageService": "desktop-storage",
                "--type=gpu-process": "desktop-gpu", "--type=renderer": "desktop-renderer"
            ]
            let matches = choices.filter { leaf.flags.contains($0.key) }
            if matches.count == 1 { return matches.first?.value }
            return nil
        case "codex-ide":
            return leaf.flags.contains("sandbox") ? "tool-sandbox" : leaf.binary
        case "codex":
            let ao = parents.contains("ao")
            if leaf.flags.contains("sandbox") { return "tool-sandbox" }
            if leaf.flags.contains("exec-server") {
                // Строже аудита, который даёт здесь codex: вне AO профиль не подтверждён.
                return ao ? "codex-ao-exec" : nil
            }
            if leaf.flags.contains("app-server") {
                if leaf.flags.contains("daemon") || leaf.flags.contains("--listen=unix:") {
                    return ao ? "codex-ao-daemon" : "codex-daemon"
                }
                return ao ? "codex-ao-server" : "codex-server"
            }
            return ao ? "codex-ao" : "codex"
        case "ao": return "ao"
        case "unknown": return nil
        default:
            if leaf.binary == "browser" { return "desktop-helpers" }
            if leaf.binary.hasPrefix("tool-") { return leaf.binary }
            return nil
        }
    }
}
