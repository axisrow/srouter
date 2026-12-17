import Foundation

/// Одна запись фильтра в настройках: то, что контроллер читает и пишет. Снимок сверяется побайтно.
struct FilterRecord: Equatable, Codable {
    let extensionID: String
    let sockets: Bool
    let policy: Data
}

/// Настройки фильтра. Система отвечает позже, проверки — подменой хранилища.
protocol FilterStore: AnyObject {
    var enabled: Bool { get set }
    var record: FilterRecord? { get set }
    func load(_ done: @escaping (Error?) -> Void)
    func save(_ done: @escaping (Error?) -> Void)
    func remove(_ done: @escaping (Error?) -> Void)
}

/// Включение фильтра с подтверждением чтением. Исход — успех и сообщение, контроллер его только печатает.
enum FilterSetup {
    typealias Outcome = (ok: Bool, message: String)

    static func enable(read: () -> Data, extensionID: String, operatorUID: uid_t, in store: FilterStore,
                       _ done: @escaping (Outcome) -> Void) {
        let original = (enabled: store.enabled, record: store.record)
        guard !original.enabled, original.record == nil else {
            return done((false, "Перед заменой снимите прежний фильтр."))
        }
        let input = read()
        guard let plan = try? JSONDecoder().decode(LabPolicy.self, from: input), plan.uid >= 501, plan.uid != operatorUID,
              plan.proxyPort == 10808, plan.isValid else {
            return done((false, "Нужен проверенный план для отдельного тестового пользователя."))
        }
        let own = FilterRecord(extensionID: extensionID, sockets: true, policy: input)
        store.record = own
        store.enabled = true
        store.save { error in
            if let error { return done((false, error.localizedDescription)) }
            store.load { error in
                if let error { return done((false, "Не удалось проверить сохранение: " + error.localizedDescription)) }
                guard let readback = store.record, readback.extensionID == own.extensionID,
                      readback.policy == own.policy else {
                    return done((false, "Прочитана другая конфигурация. Не перезаписываем её. Проверьте status."))
                }
                if store.enabled, readback.sockets {
                    return done((true, "Настройки сохранены и прочитаны обратно. Проверьте трафик на стенде."))
                }
                // Включение не подтверждено: снимается только своя запись, возврат к исходному — чтением.
                restore(store, to: original, unconfirmed: "Откат не подтверждён") { reason in
                    done((false, reason ?? "Включение не подтверждено. Новая запись удалена."))
                }
            }
        }
    }

    /// Убирает запись и подтверждает чтением, что настройки вернулись к `original`.
    /// `reason` — nil, когда исходное состояние прочитано; иначе причина для оператора.
    static func restore(_ store: FilterStore, to original: (enabled: Bool, record: FilterRecord?),
                        unconfirmed: String, _ done: @escaping (String?) -> Void) {
        store.remove { error in
            if let error { return done("\(unconfirmed): " + error.localizedDescription) }
            store.load { error in
                if let error { return done("\(unconfirmed): " + error.localizedDescription) }
                done(store.enabled == original.enabled && store.record == original.record ? nil
                     : "\(unconfirmed). Проверьте status.")
            }
        }
    }
}
