import Foundation
import NetworkExtension
import SystemExtensions

private func fail(_ reason: String) -> Never {
    FileHandle.standardError.write(Data((reason + "\n").utf8))
    exit(1)
}

private final class Activation: NSObject, OSSystemExtensionRequestDelegate {
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        return .cancel
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        print("Подтвердите расширение в настройках гостевой macOS.")
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        guard result == .completed else { fail("Требуется перезагрузка гостевой macOS.") }
        print("Регистрация системного расширения обновлена.")
        exit(0)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        fail(error.localizedDescription)
    }
}

/// Настоящие настройки фильтра для логики включения.
private final class SystemStore: FilterStore {
    private let manager = NEFilterManager.shared()

    var enabled: Bool {
        get { manager.isEnabled }
        set { manager.isEnabled = newValue }
    }

    var record: FilterRecord? {
        get {
            guard let config = manager.providerConfiguration else { return nil }
            return FilterRecord(extensionID: config.filterDataProviderBundleIdentifier ?? "",
                                sockets: config.filterSockets,
                                policy: config.vendorConfiguration?["policy"] as? Data ?? Data())
        }
        set {
            guard let newValue else {
                manager.providerConfiguration = nil
                return
            }
            let config = NEFilterProviderConfiguration()
            config.filterSockets = newValue.sockets
            config.filterPackets = false
            config.filterDataProviderBundleIdentifier = newValue.extensionID
            config.vendorConfiguration = ["policy": newValue.policy]
            manager.providerConfiguration = config
            manager.localizedDescription = "srouter PolicyLab"
        }
    }

    func load(_ done: @escaping (Error?) -> Void) { manager.loadFromPreferences { done($0) } }
    func save(_ done: @escaping (Error?) -> Void) { manager.saveToPreferences { done($0) } }
    func remove(_ done: @escaping (Error?) -> Void) { manager.removeFromPreferences { done($0) } }
}

@main
struct Controller {
    private static let delegate = Activation()

    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        guard labIsVM(), ProcessInfo.processInfo.environment["SROUTER_VM_ACCEPTANCE"] == "1"
        else { fail("PolicyLab разрешён только в тестовой macOS VM.") }
        guard let command = args.first, let appID = Bundle.main.bundleIdentifier else { fail("Запустите из .app.") }
        let extensionID = appID + ".filter"
        if command == "install" || command == "remove" {
            let req = command == "install"
                ? OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: extensionID, queue: .main)
                : OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: extensionID, queue: .main)
            req.delegate = delegate
            OSSystemExtensionManager.shared.submitRequest(req)
            dispatchMain()
        }
        let store = SystemStore()
        store.load { error in
            if let error { fail(error.localizedDescription) }
            let saved = store.record
            if let saved, saved.extensionID != extensionID {
                fail("Обнаружена чужая конфигурация. Изменения отменены.")
            }
            if command == "status" {
                let current = try? JSONDecoder().decode(LabPolicy.self, from: saved?.policy ?? Data())
                let generation = current.flatMap { $0.isValid ? $0.generation : nil }
                print("configured=\(store.enabled) generation=\(generation ?? "-")")
                exit(0)
            }
            if command == "profile" {
                guard args.count == 3, let pid = pid_t(args[1]), pid > 1, store.enabled,
                      let active = try? JSONDecoder().decode(LabPolicy.self, from: saved?.policy ?? Data()),
                      active.isValid, active.generation == args[2],
                      let role = classify(pid, policy: active)
                else { fail("Не подтверждены источник или версия политики.") }
                print(role)
                exit(0)
            }
            if command == "disable" {
                guard saved != nil else { exit(0) }
                FilterSetup.restore(store, to: (false, nil), unconfirmed: "Снятие фильтра не подтверждено") { reason in
                    if let reason { fail(reason) }
                    print("Конфигурация фильтра снята.")
                    exit(0)
                }
                return
            }
            guard command == "enable" else { fail("Укажите install, enable, status, disable или remove.") }
            FilterSetup.enable(read: { FileHandle.standardInput.readDataToEndOfFile() }, extensionID: extensionID,
                               operatorUID: getuid(), in: store) { outcome in
                if !outcome.ok { fail(outcome.message) }
                print(outcome.message)
                exit(0)
            }
        }
        dispatchMain()
    }
}
