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
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { error in
            if let error { fail(error.localizedDescription) }
            let saved = manager.providerConfiguration
            if let saved, saved.filterDataProviderBundleIdentifier != extensionID {
                fail("Обнаружена чужая конфигурация. Изменения отменены.")
            }
            if command == "status" {
                let snapshot = saved?.vendorConfiguration?["policy"] as? Data
                let current = snapshot.flatMap { try? JSONDecoder().decode(LabPolicy.self, from: $0) }
                let generation = current.flatMap { $0.isValid ? $0.generation : nil }
                print("configured=\(manager.isEnabled) generation=\(generation ?? "-")")
                exit(0)
            }
            if command == "profile" {
                guard args.count == 3, let pid = pid_t(args[1]), pid > 1, manager.isEnabled,
                      let bytes = saved?.vendorConfiguration?["policy"] as? Data,
                      let active = try? JSONDecoder().decode(LabPolicy.self, from: bytes),
                      active.isValid, active.generation == args[2],
                      let role = classify(pid, policy: active)
                else { fail("Не подтверждены источник или версия политики.") }
                print(role)
                exit(0)
            }
            if command == "disable" {
                guard saved != nil else { exit(0) }
                manager.removeFromPreferences { error in
                    if let error { fail(error.localizedDescription) }
                    manager.loadFromPreferences { error in
                        if let error { fail(error.localizedDescription) }
                        guard !manager.isEnabled, manager.providerConfiguration == nil else {
                            fail("Снятие фильтра не подтверждено. Проверьте status.")
                        }
                        print("Конфигурация фильтра снята.")
                        exit(0)
                    }
                }
                return
            }
            guard command == "enable", !manager.isEnabled, saved == nil else {
                fail("Укажите install, enable, status, disable или remove. Перед заменой снимите прежний фильтр.")
            }
            let data = FileHandle.standardInput.readDataToEndOfFile()
            guard let plan = try? JSONDecoder().decode(LabPolicy.self, from: data),
                  plan.uid >= 501, plan.uid != getuid(), plan.proxyPort == 10808,
                  plan.isValid else {
                fail("Нужен проверенный план для отдельного тестового пользователя.")
            }
            let config = NEFilterProviderConfiguration()
            config.filterSockets = true
            config.filterPackets = false
            config.filterDataProviderBundleIdentifier = extensionID
            config.vendorConfiguration = ["policy": data]
            manager.providerConfiguration = config
            manager.localizedDescription = "srouter PolicyLab"
            manager.isEnabled = true
            manager.saveToPreferences { error in
                if let error { fail(error.localizedDescription) }
                manager.loadFromPreferences { error in
                    if let error { fail("Не удалось проверить сохранение: " + error.localizedDescription) }
                    guard let readback = manager.providerConfiguration,
                          readback.filterDataProviderBundleIdentifier == extensionID,
                          let bytes = readback.vendorConfiguration?["policy"] as? Data, bytes == data else {
                        fail("Прочитана другая конфигурация. Не перезаписываем её. Проверьте status.")
                    }
                    guard manager.isEnabled && readback.filterSockets else {
                        manager.removeFromPreferences { error in
                            if let error { fail("Откат не подтверждён: " + error.localizedDescription) }
                            fail("Включение не подтверждено. Новая запись удалена.")
                        }
                        return
                    }
                    print("Настройки сохранены и прочитаны обратно. Проверьте трафик на стенде.")
                    exit(0)
                }
            }
        }
        dispatchMain()
    }
}
