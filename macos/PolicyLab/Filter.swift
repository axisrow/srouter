import Foundation
import Network
import NetworkExtension
import OSLog

@objc(SrouterLabFilter)
final class SrouterLabFilter: NEFilterDataProvider {
    private var policy: LabPolicy?
    private let log = Logger(subsystem: "srouter.policy.lab", category: "flow")

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        guard labIsVM(),
              let bytes = filterConfiguration.vendorConfiguration?["policy"] as? Data,
              let decoded = try? JSONDecoder().decode(LabPolicy.self, from: bytes),
              decoded.uid >= 501, decoded.proxyPort == 10808 else {
            completionHandler(NSError(domain: "srouter.policy.lab", code: 1))
            return
        }
        // Оператор остаётся доступен, а старый или некорректный снимок не выдаёт разрешений.
        policy = decoded.isValid ? decoded : LabPolicy(uid: decoded.uid, binaries: [:], rules: [],
                                                       proxyPort: decoded.proxyPort, generation: "")
        apply(NEFilterSettings(rules: [], defaultAction: .filterData), completionHandler: completionHandler)
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        if flow.direction == .inbound { return .allow() }
        guard let policy, flow.direction == .outbound else { return .drop() }
        // UID читается из системного токена до попытки читать путь чужого бинарника.
        guard let processUID = tokenUID(flow.sourceProcessAuditToken) else { return .drop() }
        if processUID != policy.uid {
            return tokenUID(flow.sourceAppAuditToken) == policy.uid ? .drop() : .allow()
        }
        guard let origin = Origin(flow.sourceProcessAuditToken), origin.uid == policy.uid else {
            return .drop()
        }
        guard let socket = flow as? NEFilterSocketFlow,
              case let .hostPort(host, port) = socket.remoteFlowEndpoint,
              let profile = classify(origin.pid, policy: policy, expectedPath: origin.path),
              let confirmed = Origin(flow.sourceProcessAuditToken),
              confirmed.path == origin.path, confirmed.pid == origin.pid else {
            log.notice("deny: unverified origin or destination")
            return .drop()
        }
        // Адрес сокета тем же текстом, что и правило: dual-stack ::ffff:a.b.c.d приводится к IPv4.
        guard let ip = LabPolicy.text(host) else { return .drop() }
        let transport: String
        switch socket.socketProtocol {
        case IPPROTO_TCP: transport = "tcp"
        case IPPROTO_UDP: transport = "udp"
        default: return .drop()
        }
        if policy.permits(profile: profile, address: ip, port: port.rawValue, transport: transport) {
            return .allow()
        }
        log.notice("deny: no rule for \(profile, privacy: .public) \(transport, privacy: .public)")
        return .drop()
    }
}
