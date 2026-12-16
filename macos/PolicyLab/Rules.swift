import Foundation
import Darwin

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
}

struct ProcessRole {
    let binary: String
    let flags: Set<String>

    // leaf первым. Доверяем только закреплённым исполняемым файлам.
    static func profile(_ lineage: [ProcessRole]) -> String? {
        guard let leaf = lineage.first else { return nil }
        let parents = lineage.dropFirst().map(\.binary)
        switch leaf.binary {
        case "desktop": return leaf.flags.contains("exec-server") ? "desktop-exec" : "desktop"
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
        case "codex":
            let ao = parents.contains("ao")
            if leaf.flags.contains("sandbox") { return "tool-sandbox" }
            if leaf.flags.contains("exec-server") {
                return ao ? "codex-ao-exec" : nil
            }
            if leaf.flags.contains("app-server") {
                if leaf.flags.contains("daemon") || leaf.flags.contains("--listen=unix:") {
                    return ao ? "codex-ao-daemon" : "codex-daemon"
                }
                return ao ? "codex-ao-server" : "codex-server"
            }
            return ao ? "codex-ao" : "codex"
        case "unknown": return nil
        default:
            if leaf.binary == "browser" { return "desktop-helpers" }
            if leaf.binary == "codex-ide" || leaf.binary.hasPrefix("tool-") { return leaf.binary }
            return nil
        }
    }
}
