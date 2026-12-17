import Foundation
import Darwin

struct Origin {
    let pid: pid_t
    let uid: uid_t
    let path: String

    init?(_ data: Data?) {
        guard let data else { return nil }
        var buf = [CChar](repeating: 0, count: 4096)
        var pid: pid_t = -1
        var uid: uid_t = 0
        guard data.withUnsafeBytes({ raw in
            labToken(raw.baseAddress, raw.count, &pid, &uid, &buf, 4096)
        }), pid > 0 else { return nil }
        self.pid = pid
        self.uid = uid
        self.path = String(cString: buf)
    }
}

private func roleFlags(_ pid: pid_t) -> Set<String>? {
    var bytes = [UInt8](repeating: 0, count: 262144)
    let length = Int(labArguments(pid, &bytes, 262144))
    guard length > 4 else { return nil }
    let argc = Int(bytes.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) })
    guard argc > 0, argc <= 4096, let end = bytes[4..<length].firstIndex(of: 0) else { return nil }
    var cursor = end + 1
    while cursor < length && bytes[cursor] == 0 { cursor += 1 }
    var arguments = [String]()
    // KERN_PROCARGS2 содержит также env. Останавливаемся после argc.
    for index in 0..<argc {
        guard cursor < length, let next = bytes[cursor..<length].firstIndex(of: 0) else { return nil }
        if index > 0 { arguments.append(String(decoding: bytes[cursor..<next], as: UTF8.self)) }
        cursor = next + 1
    }
    return ProcessRole.flags(arguments)
}

func classify(_ pid: pid_t, policy: LabPolicy, expectedPath: String? = nil) -> String? {
    var lineage = [ProcessRole]()
    var current = pid
    var checks = [(pid_t, proc_bsdinfo, String)]()
    func path(_ p: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 4096)
        guard labPath(p, &buf, 4096) > 0 else { return nil }
        return String(cString: buf)
    }
    while current > 1 {
        var info = proc_bsdinfo()
        guard lineage.count < 64, labInfo(current, &info), let binary = path(current) else { return nil }
        if current == pid {
            guard info.pbi_uid == policy.uid, expectedPath == nil || expectedPath == binary else { return nil }
        }
        let kind = policy.binaries[binary] ?? "unknown"
        if current != pid && binary.hasSuffix("/ao") && kind != "ao" { return nil }
        if kind == "ao" && info.pbi_uid != policy.uid { return nil }
        if current != pid && kind.hasPrefix("tool-") { break }
        var flags = Set<String>()
        if current == pid && ["codex", "codex-ide", "desktop", "desktop-helpers", "browser"].contains(kind) {
            guard let arguments = roleFlags(current) else { return nil }
            flags = arguments
            if kind == "desktop" && arguments.contains("app-server") {
                guard let parent = path(pid_t(info.pbi_ppid)), !parent.contains("/cua_node/bin/") else { return nil }
            }
        }
        lineage.append(ProcessRole(binary: kind, flags: flags))
        checks.append((current, info, binary))
        if current == pid && kind != "codex" { break }
        if kind == "ao" { break }
        current = pid_t(info.pbi_ppid)
    }
    for (p, before, binary) in checks {
        var after = proc_bsdinfo()
        guard labInfo(p, &after), before.pbi_start_tvsec == after.pbi_start_tvsec,
              before.pbi_start_tvusec == after.pbi_start_tvusec,
              before.pbi_ppid == after.pbi_ppid, path(p) == binary else { return nil }
    }
    if lineage.first?.binary == "codex", checks.first?.2.contains("/.ao/") == true,
       !lineage.contains(where: { $0.binary == "ao" }) { return nil }
    return ProcessRole.profile(lineage)
}

func tokenUID(_ data: Data?) -> uid_t? {
    guard let data else { return nil }
    var uid: uid_t = 0
    return data.withUnsafeBytes { labUID($0.baseAddress, $0.count, &uid) } ? uid : nil
}
