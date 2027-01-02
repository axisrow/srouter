"""Explicit repair/restore для системного macOS SOCKS-прокси активного network service.

Зачем этот модуль отдельно от `system_proxy.py`. `system_proxy.py` — намеренно READ-ONLY
(канон: смена системного прокси меняет поведение ВСЕЙ ОС для всех приложений сразу, выходит
за границу «дашборд управляет своим стеком»). Живая регрессия показала, что этой границы
недостаточно: у Wi-Fi адрес был сохранён верно (`127.0.0.1:10808`), но канал SOCKS был
выключен — Chromium network-service процесс ChatGPT.app (обычный запуск из Dock, БЕЗ
`--proxy-server`) уходил напрямую, пока Rust app-server уже работал через launchd-env
(codenv). doctor не мог это ни увидеть, ни починить — единственным «фиксом» оставался ручной
`~/bin/codex-app-proxy`, что и было неверным контрактом (issue-обсуждение зафиксировало: normal
Dock-launch обязан снова работать сам по себе).

Этот модуль — explicit, отдельно вызываемая операция (`srouter system-proxy repair|restore`),
НЕ скрытая часть install/start/watchdog. Мутации транзакции исполняются ОДНОЙ партией
(`_mutate_batch`): батч-раннер (`make_privileged_runner`, не-root) получает один
admin-диалог на весь repair/restore вместо диалога на каждую networksetup-команду (#454);
whitelist привилегированных команд при этом проверяется per-cmd, как прежде. Она:
  - определяет активный network service по default route (`route -n get default` → interface →
    `networksetup -listnetworkserviceorder` → сервис для этого device); default route через
    VPN-интерфейс (ipsecN/utunN/pppN) Device-матчем не резолвится — фан-аут на ВСЕ network
    service, физические и VPN (какой держит туннель и какой станет primary после toggle,
    networksetup не показывает; #439 + конвергенция), status называет это явно;
  - читает текущий SOCKS endpoint этого сервиса (`networksetup -getsocksfirewallproxy`);
  - если endpoint уже наш (127.0.0.1:10808) — просто включает канал (state=on), если выключен;
  - если endpoint чужой и ВЫКЛЮЧЕН — бэкапит его в srouter.local.json (runtime.system_proxy),
    затем выставляет наш endpoint и включает;
  - если endpoint чужой и УЖЕ ВКЛЮЧЁН (или authenticated) — отказывает без мутации: это чей-то
    реальный прокси, перезаписывать нельзя (канон privileged-boundary-fail-closed).
  - `restore()` возвращает сохранённый endpoint, но ТОЛЬКО если текущее состояние совпадает с
    тем, что мы применили (никакого внешнего дрейфа) — иначе отказ (conflict), без мутации.

============================== lease-машина (issue #316) ==============================

State: `runtime.system_proxy.leases` — словарь per-service (находка 3): один слот не переживал
Wi-Fi↔Ethernet и перезаписывал чужой backup при повторном repair. Формат записи:

    {"phase": "repairing"|"active"|"restoring", "service": <name>, "previous": {socks}}

Фазы — двухшаговая запись (write-preflight, находка 1): durable-состояние пишется ДО мутаций,
которые оно описывает; подтверждение — после. SIGKILL/ENOSPC в любой точке оставляет на диске
промежуточную фазу с previous, а не «система изменена, backup нигде»:

  repairing  — previous сохранён, networksetup-мутации repair в процессе или оборвались crash'ем.
               Reconcile при следующем запуске: наш endpoint+enabled → подтверждаем active;
               наш endpoint+disabled → repair оборвался посередине (не leak: канал выключен);
               чужой endpoint → мутации не применились, stale-lease сбрасывается.
  active     — repair подтверждён: наш endpoint стоит и включён, restore имеет право разворачивать.
  restoring  — restore в процессе (фаза пишется ДО его мутаций по тому же preflight-принципу).
               Reconcile: наш endpoint → дочитываем с начала; endpoint уже previous → дочитываем
               остаток; endpoint previous + state уже как previous → restore фактически завершён
               (crash перед расчисткой) — чистим lease без мутаций; иначе — внешний drift во
               время restore, отказ с сохранением lease.

Порядок мутаций restore — off-first (находка 2, вариант 2): state off → endpoint → финальный
state по previous.enabled. Выключенный канал с ЛЮБЫМ endpoint не может направить трафик ОС на
чужой прокси (канон fail-closed-proxy-down: лучше сломать, чем утечь). Фаза restoring при этом
закрывает и «залипание в conflict» (вариант 3): crash после записи endpoint оставлял
previous+disabled с вечным «conflict: изменилось извне» при retry — теперь это распознаваемая
resume-ветка, а не тупик.

Вариант 3 находки 2 взят в этот же PR (а не follow-up), т.к. machinery фаз и так нужна находке 1
(repairing + reconcile) — отдельная полумашину для restore писать дороже, чем доиспользовать ту
же; залипание доказуемо: crash между endpoint-записью и финальным state оставляет
previous+enabled=False навсегда с диагностированием «внешний drift».

Миграция формата (обратная совместимость, прецедент #326): legacy `{"active": {...}}` с дисков
уже установленных машин нормализуется в leases при первом чтении и переписывается при первой
записи. Старые версии кода, читающие новый формат, видят отсутствие `active` → безопасное
«нет сохранённого состояния», без crash.

============================== межпроцессная блокировка (находка 4) ==============================

repair()/restore() — транзакция read(state)→несколько networksetup→write(state); атомарность
одиночного rename в save_state не сериализует ПОСЛЕДОВАТЕЛЬНОСТЬ. Вся транзакция берёт
эксклюзивный flock (LOCK_NB-poll с bounded-ожиданием) на `<state>.system_proxy.lock` рядом с
state-файлом — паттерн git_proxy._mutation_lock / local_state._routing_config_lock / watchdog
лок (#326), не новый примитив. Таймаут по умолчанию 120 с (networksetup-команды по 20 с ×
несколько штук; интерактивный admin-диалог может держать дольше), override
SROUTER_SYSTEM_PROXY_LOCK_TIMEOUT_SEC (0 = ждать вечно, как blocking-flock в git_proxy). Занято
→ явный busy-отказ с нулём мутаций; лок недоступен физически → fail-closed отказ (мутация без
сериализации = сам баг находки 4, канон: явный отказ лучше тихой потери данных). Лок — ЛИСТ в
графе локов (#159): внутри транзакции не берётся ни один threading.Lock (только subprocess +
json I/O), вложенности нет, DAG не нарушается.
"""
import contextlib
import fcntl
import logging
import os
import time

import local_state
import privileged_ops
import sys_probe
import system_proxy
from install_lib import NETWORKSETUP, ROUTE

try:
    from dashboard_common import XRAY_SOCKS_ADDR as _XRAY_SOCKS_ADDR  # noqa: F401 (canonical-fallback-port)
except SystemExit:  # без srouter_config.py (install-путь) — тот же fallback, что в других модулях
    _XRAY_SOCKS_ADDR = ("127.0.0.1", 10808)  # canonical-fallback-port

_log = logging.getLogger("srouter.system_proxy_control")

# Канонический endpoint — единый источник dashboard_common.XRAY_SOCKS_ADDR (issue #155).
TARGET_SERVER, TARGET_PORT = _XRAY_SOCKS_ADDR

# --- фазы lease (см. докстринг модуля) ---
_PHASE_REPAIRING = "repairing"
_PHASE_ACTIVE = "active"
_PHASE_RESTORING = "restoring"

# --- межпроцессный lock (находка 4) ---
_LOCK_SUFFIX = ".system_proxy.lock"
_LOCK_POLL_SEC = 0.05
_LOCK_TIMEOUT_DEFAULT_SEC = 120.0
# Статусы захвата транзакционного лока (cycle-review PR #334: busy = чужой flock удерживает;
# unavailable = сам lock-файл недоступен — РАЗНЫЕ диагностики, маскировать I/O-сбой под busy
# нельзя: пользователь пошёл бы искать «параллельный repair», которого нет).
_LOCK_ACQUIRED = "acquired"
_LOCK_BUSY = "busy"
_LOCK_UNAVAILABLE = "unavailable"


def _run(cmd, timeout, runner):
    return runner(cmd, timeout)


def _mutate(cmd, runner, *, timeout=20):
    """Выполнить привилегированную networksetup-мутацию. (result, err) — err=None при успехе.

    Единая точка rc/timeout-проверки для repair()/restore() (мутирующие вызовы используют
    один и тот же fail-closed паттерн — timeout ИЛИ rc не в {0, None} = сбой).
    """
    r = _run(cmd, timeout, runner)
    if r.get("timeout") or r.get("rc") not in (0, None):
        return None, r.get("err", "")
    return r, None


_STOP_ERR = "не выполнена — транзакция остановлена на предыдущей команде"


def _mutate_batch(cmds, runner):
    """Выполнить список мутаций одной партией; возвращает список err по порядку cmds
    (None = успех, строка = сбой или skip).

    Батч-раннер (make_privileged_runner, не-root: флаг batch_capable) получает ВСЕ команды
    одним osascript-вызовом — один admin-диалог на транзакцию (#454); остальные раннеры
    (тестовые fake, root) — прежний per-cmd путь. stop-on-failure в обоих путях: после
    первого сбоя остальные команды не исполняются (включать канал после упавшего
    endpoint нельзя — off-first/безопасность мутаций важнее «дожать остаток»).
    """
    cmds = list(cmds)
    if len(cmds) > 1 and getattr(runner, "batch_capable", False):
        results = privileged_ops.run_privileged_batch(cmds, run=runner)
        return [None if r["ok"] else
                ("отменено пользователем (admin-диалог)" if r.get("cancelled")
                 else (r.get("err") or f"rc={r.get('rc')}"))
                for r in results]
    errs = []
    for cmd in cmds:
        if errs and errs[-1] is not None:
            errs.append(_STOP_ERR)
            continue
        _, err = _mutate(cmd, runner)
        errs.append(err)
    return errs


def _default_interface(runner):
    """Интерфейс default route. Не переиспользует health_probes._route_default_interface —
    та жёстко привязана к sys_probe.run (без инъекции runner), а этот модуль тестируется
    fake-runner'ом; кроме того health_probes/health_codenv образуют цикл импортов с этим модулем
    (health_codenv импортирует system_proxy_control на уровне модуля). Тот же формат `route -n
    get default` → строка 'interface:' (см. health_probes.py канон), парсинг сознательно локальный.
    """
    r = _run([ROUTE, "-n", "get", "default"], 3, runner)
    if r.get("timeout") or r.get("rc") not in (0, None):
        return ""
    for line in (r.get("out") or "").splitlines():
        line = line.strip()
        if line.startswith("interface:"):
            return line.split(":", 1)[1].strip()
    return ""


def _service_for_interface(iface, runner):
    """(compat) первый network service для iface или ''. См. _services_for_interface."""
    services = _services_for_interface(iface, runner)
    return services[0] if services else ""


def _parse_service_order(out):
    """[(имя сервиса, device)] из вывода `networksetup -listnetworkserviceorder`.

    Печатает пары строк:
        (1) Wi-Fi
        (Hardware Port: Wi-Fi, Device: en0)
    VPN-сервисы своё устройство НЕ отдают — device='' (живой захват #439):
        (2) HitVPN
        (Hardware Port: production.hitvpn, Device: )
    """
    pairs = []
    pending_name = ""
    for raw in (out or "").splitlines():
        line = raw.strip()
        if line.startswith("(") and "Hardware Port" not in line and ")" in line:
            # "(1) Wi-Fi" -> "Wi-Fi"
            pending_name = line.split(")", 1)[1].strip()
            continue
        if line.startswith("(Hardware Port"):
            # codex-review (PR #314): "Device: {iface}" as substring матчил "en1" внутри "en10" —
            # точное имя устройства кончается либо на ')' (последний в строке), либо на ', ' (перед
            # следующим полем, напр. "Ethernet Address: ..."). Парсим значение целиком и сравниваем
            # точным равенством, не подстрокой.
            device = ""
            marker = "Device: "
            idx = line.find(marker)
            if idx != -1:
                rest = line[idx + len(marker):]
                device = rest.split(")", 1)[0].split(",", 1)[0].strip()
            pairs.append((pending_name, device))
    return pairs


# issue #439: default route через VPN-интерфейс (ipsec0/utunN/pppN). Сам туннель держит
# ephemeral-сервис, которого в networksetup нет вовсе (живая диагностика #439: primary GUID
# присутствует только в State-store), а setup-VPN-сервисы Device не отдают. Какой сервис
# держит туннель и какой станет primary после toggle VPN — из networksetup не определить,
# поэтому фан-аут на ВСЕ network service (конвергенция, follow-up #439): прокси-эндпоинт
# локальный (127.0.0.1:10808), от дефолтного интерфейса не зависит; узкий фан-аут #439
# (только пусто-Device) оставлял физический сервис вне посева — снапшот снова зависел
# от того, кто primary.
_VPN_IFACE_PREFIXES = ("ipsec", "utun", "ppp")


def _is_vpn_iface(iface):
    return any(iface.startswith(prefix) and iface[len(prefix):].isdigit()
               for prefix in _VPN_IFACE_PREFIXES)


def _resolve_services(iface, runner):
    """-> (services, vpn_fallback). Точный Device-матч → один сервис; VPN-интерфейс без
    матча → ВСЕ network service (конвергенция: физические + VPN, follow-up #439)
    с vpn_fallback=True; прочее → ([], False)."""
    r = _run([NETWORKSETUP, "-listnetworkserviceorder"], 4, runner)
    if r.get("timeout") or r.get("rc") not in (0, None):
        return [], False
    pairs = _parse_service_order(r.get("out"))
    exact = [name for name, device in pairs if device and device == iface]
    if exact:
        return exact, False
    if _is_vpn_iface(iface):
        return [name for name, device in pairs if name], True
    return [], False


def _services_for_interface(iface, runner):
    """Network services, на которых должен стоять системный SOCKS для default-интерфейса.

    До #439 возвращался ОДИН сервис по точному Device-матчу; VPN-интерфейс в default route
    не матчился вовсе → repair/status падали «не найден network service», системный SOCKS
    никто не включал, приложения оставались direct (401 от OpenAI как «сбой из ниоткуда»).
    """
    return _resolve_services(iface, runner)[0]


def _read_socks(service, runner):
    r = _run([NETWORKSETUP, "-getsocksfirewallproxy", service], 4, runner)
    if r.get("timeout") or r.get("rc") not in (0, None):
        return None
    fields = {}
    for line in (r.get("out") or "").splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key.strip()] = value.strip()
    return {
        "enabled": fields.get("Enabled", "No").strip().lower() == "yes",
        "server": fields.get("Server", ""),
        "port": int(fields["Port"]) if fields.get("Port", "").isdigit() else None,
        "authenticated": fields.get("Authenticated Proxy Enabled", "0").strip() == "1",
    }


def status(*, runner=sys_probe.run):
    """Текущее состояние системного SOCKS активного network service. Не бросает.

    {status: ok|unknown, interface, service, socks: {...}, target: bool}
    target=True когда endpoint уже наш (127.0.0.1:10808) И канал включён.

    #439: default route через VPN-интерфейс резолвится фан-аутом на ВСЕ network service —
    service тогда содержит имена через запятую, services — per-service детали
    ({service, socks}), а target=True требует наш включённый endpoint на каждом:
    какой сервис primary (сейчас и после toggle VPN), из networksetup не видно,
    частичная настройка гарантии не даёт. detail называет механизм fallback явно
    (issue: «не молча»).
    """
    iface = _default_interface(runner)
    if not iface:
        return {"status": "unknown", "interface": "", "service": "", "socks": None, "target": False,
                "detail": "нет активного default route — network service не определён"}
    services, vpn_fallback = _resolve_services(iface, runner)
    if not services:
        return {"status": "unknown", "interface": iface, "service": "", "socks": None, "target": False,
                "detail": f"не найден network service для интерфейса {iface}"}
    per_service = []
    for service in services:
        socks = _read_socks(service, runner)
        if socks is None:
            return {"status": "unknown", "interface": iface, "service": service, "socks": None,
                    "target": False,
                    "detail": f"networksetup -getsocksfirewallproxy {service} не отвечает"}
        per_service.append({"service": service, "socks": socks})
    is_target = all(e["socks"]["enabled"] and _is_target_endpoint(e["socks"])
                    for e in per_service)
    result = {"status": "ok", "interface": iface,
              "service": ", ".join(e["service"] for e in per_service),
              "services": per_service,
              # сводный SOCKS для отображения: первый НЕ наш (ему нужен ремонт), иначе первый
              "socks": next((e["socks"] for e in per_service
                             if not (e["socks"]["enabled"] and _is_target_endpoint(e["socks"]))),
                            per_service[0]["socks"]),
              "target": is_target}
    if vpn_fallback:
        result["detail"] = (f"default route через VPN-интерфейс {iface}: network service не "
                            f"резолвится по Device, SOCKS применяется ко всем network service "
                            f"({result['service']})")
    return result


def vpn_socks_note(configured, *, runner=None):
    """Сохранённые настройки networksetup и действующий снимок scutil могут расходиться (#470)."""
    iface = configured.get("interface") or ""
    if configured.get("status") != "ok" or not _is_vpn_iface(iface):
        return ""
    enabled = [item["service"] for item in configured.get("services", ())
               if item["socks"]["enabled"] and _is_target_endpoint(item["socks"])]
    if not enabled:
        return ""
    effective = system_proxy.status(runner=runner)
    if effective["status"] != "ok":
        return f"VPN {iface}. Не удалось проверить эффективный SOCKS через scutil."
    socks = effective["socks"]
    if socks["enabled"] and _is_target_endpoint(socks):
        return ""
    observed = "указывает на другой SOCKS" if socks["enabled"] else "не показывает активного SOCKS"
    return (f"VPN {iface}. Xray настроен для {', '.join(enabled)}, но scutil --proxy {observed}. "
            "Проверь соединения Chromium отдельно. Перезаписывать эти службы не нужно.")


# ============================== lease-хранилище (issue #316) ==============================


def _lease_key():
    return "system_proxy"


def _normalize_leases(sp):
    """runtime.system_proxy-секция → leases-словарь. Миграция legacy {active: ...} на чтении
    (прецедент миграции state #326): старые установки хранят единственный слот `active`;
    переезжает в leases[service] с фазой active. Чего-то иного (битая секция) → {} — lease
    невалиден, восстановление честно говорит «нет сохранённого состояния»."""
    if not isinstance(sp, dict):
        return {}
    raw = sp.get("leases")
    if isinstance(raw, dict):
        return {svc: dict(lease) for svc, lease in raw.items() if isinstance(lease, dict)}
    legacy = sp.get("active")
    if isinstance(legacy, dict) and legacy.get("service"):
        return {legacy["service"]: {"phase": _PHASE_ACTIVE, "service": legacy["service"],
                                    "previous": dict(legacy.get("previous") or {})}}
    return {}


def _load_leases(path):
    state = local_state.load_state(path)
    return _normalize_leases((state.get("runtime") or {}).get(_lease_key()))


def _save_leases(path, leases):
    """Записать leases в state. False = state не читаем/не пишем — вызывающий обязан отреагировать
    (issue #316 находка 1: молчаливое проглатывание сбоя записи делало backup фиктивным)."""
    state, readable = local_state.load_state_checked(path)
    if not readable:
        return False
    runtime = state.setdefault("runtime", {})
    runtime[_lease_key()] = {"leases": leases}
    return local_state.save_state(state, path) is not None


def _drop_lease_best_effort(path, leases, service):
    """Убрать lease сервиса и записать; неудача записи не фатальна — reconcile при следующем
    запуске распознаёт stale-фазу и дочистит (все ветки reconcile безопасны при повторном входе)."""
    leases.pop(service, None)
    if not _save_leases(path, leases):
        _log.warning("system_proxy_control: lease %s не расчищен (state не записался) — "
                     "дочистится reconcile'ом при следующем repair/restore", service)


def _is_target_endpoint(socks):
    return socks["server"] == TARGET_SERVER and socks["port"] == TARGET_PORT


def _same_endpoint(socks, server, port):
    return socks["server"] == server and socks["port"] == port


def _aggregate(results):
    """Сводный результат по per-service операциям (формат restore; repair — многосервисный
    при default route через VPN, #439). Per-service warning'и всплывают наверх (канон
    noisy-log-better-than-no-log)."""
    ok = all(r["ok"] for r in results)
    warnings = [r["warning"] for r in results if r.get("warning")]
    return {"ok": ok,
            "conflict": any(r.get("conflict") for r in results),
            "err": None if ok else "; ".join(
                r["err"] for r in results if not r["ok"] and r.get("err")),
            "changed": any(r.get("changed") for r in results),
            **({"warning": "; ".join(warnings)} if warnings else {}),
            "results": results}


# ============================== межпроцессный lock (находка 4) ==============================


def _lock_timeout_sec(lock_timeout):
    """Bounded-ожидание flock. lock_timeout (сек) > env SROUTER_SYSTEM_PROXY_LOCK_TIMEOUT_SEC >
    дефолт 120. 0 = ждать вечно (семантика blocking-flock git_proxy). Отрицательное/мусор →
    дефолт (cycle-review PR #334: отрицательный дедлайн = мгновенный busy с нулевым ожиданием;
    эталон нормализации — lock_hierarchy._default_timeout_sec)."""
    def _coerce(value):
        try:
            v = float(value)
        except (TypeError, ValueError):
            return _LOCK_TIMEOUT_DEFAULT_SEC
        return v if v >= 0 else _LOCK_TIMEOUT_DEFAULT_SEC

    if lock_timeout is not None:
        return _coerce(lock_timeout)
    raw = os.environ.get("SROUTER_SYSTEM_PROXY_LOCK_TIMEOUT_SEC")
    if raw is None:
        return _LOCK_TIMEOUT_DEFAULT_SEC
    return _coerce(raw)


@contextlib.contextmanager
def _transaction_lock(path, lock_timeout):
    """Эксклюзивный flock на ВСЮ транзакцию read→networksetup→save (issue #316 находка 4).

    Паттерн — git_proxy._mutation_lock / local_state._routing_config_lock: адаптивный lockfile
    РЯДОМ с управляемым ресурсом (нельзя flock сам srouter.local.json — он rewrite'ится через
    tmp+rename, fd остался бы на пере-созданный inode), файл-пустышка только под flock.
    Отличие от эталонов: bounded-ожидание (watchdog-паттерн #326 LOCK_NB) — CLI не должен висеть
    вечно, пока конкурент завис на интерактивном admin-диалоге networksetup. Занято дольше
    таймаута → yield (_LOCK_BUSY, None); lock-файл недоступен физически → (_LOCK_UNAVAILABLE,
    str(exc)) — РАЗНЫЕ статусы: I/O-сбой не маскируется под «чужую операцию» (cycle-review
    PR #334). Оба варианта — fail-closed отказ caller'а: мутация без сериализации — и есть баг
    находки 4.

    flock конфликтует между file descriptions даже в одном процессе — гонки тестируемы без
    subprocess (поток/второй open в тесте).
    """
    state_p = local_state.state_path(path)
    lock_p = state_p.with_name(state_p.name + _LOCK_SUFFIX)
    try:
        lock_p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_p, os.O_CREAT | os.O_RDWR, 0o600)
    except OSError as exc:
        _log.warning("system_proxy_control: lock-файл недоступен (%s) — отказ без мутации", exc)
        yield _LOCK_UNAVAILABLE, str(exc)
        return
    deadline = time.monotonic() + lock_timeout if lock_timeout and lock_timeout > 0 else None
    acquired = False
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired = True
            break
        except OSError:
            if deadline is not None and time.monotonic() >= deadline:
                break
            time.sleep(_LOCK_POLL_SEC)
    if not acquired:
        os.close(fd)
        yield _LOCK_BUSY, None
        return
    try:
        yield _LOCK_ACQUIRED, None
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _lock_refusal(path, lock_timeout, status, detail):
    """Явный отказ при не захваченном локе: busy (чужой flock) и unavailable (I/O) — разные
    диагностики при одном и том же fail-closed исходе (ноль мутаций)."""
    lock_name = f"{local_state.state_path(path).name}{_LOCK_SUFFIX}"
    if status == _LOCK_BUSY:
        return {"ok": False, "conflict": False, "busy": True,
                "err": f"другая операция system-proxy держит {lock_name} дольше "
                       f"{lock_timeout:g} с (параллельный repair/restore? зависший "
                       f"admin-диалог?) — повторите команду позже"}
    return {"ok": False, "conflict": False, "busy": False,
            "err": f"lock-файл {lock_name} недоступен ({detail}) — сериализация невозможна, "
                   f"отказываюсь без мутаций (fail-closed)"}


# ============================== repair ==============================


def _canary(config, targets):
    """Only prove generated domain rules. Unknown earlier matches may route direct."""
    from urllib.parse import urlsplit

    for url in targets:
        host = urlsplit(url).hostname
        for rule in config["routing"]["rules"]:
            tags = rule.get("inboundTag")
            if isinstance(tags, list) and tags and "srouter-socks" not in tags:
                continue
            if (rule.get("type") != "field" or not rule.get("domain")
                    or set(rule) - {"type", "inboundTag", "domain", "outboundTag"}):
                break
            domains = rule["domain"]
            if not all(d.startswith(("domain:", "full:")) for d in domains):
                break
            if any(d == "full:" + host or d == "domain:" + host or
                   (d.startswith("domain:") and host.endswith("." + d[7:])) for d in domains):
                if rule.get("outboundTag") == "active":
                    return url
                break
    return None


def _route_error(path, runner, *, start=False):
    """Check a registered Homebrew Xray job, then the actual system SOCKS port."""
    import json
    import plistlib
    from pathlib import Path
    import health
    import health_probes
    import install_config
    import local_state_xray
    import proxy_routes
    from urllib.parse import urlsplit

    config_path = Path(local_state_xray.XRAY_CONFIG_PATH)
    try:
        config_text = config_path.read_text(encoding="utf-8")
        config = json.loads(config_text)
        if not install_config._json_has_marker(config_path):
            return "xray: нет маркера srouter"
        inlets = [i for i in config["inbounds"] if i.get("port") == TARGET_PORT]
        if (len(inlets) != 1 or inlets[0].get("tag") != "srouter-socks"
                or inlets[0].get("protocol") != "socks" or inlets[0].get("listen") != TARGET_SERVER):
            return "xray: управляемый SOCKS отсутствует или неоднозначен"
        active = [o for o in config["outbounds"] if o.get("tag") == "active"]
        endpoint = local_state.compare_endpoint_with_xray(state_path=path, xray_config_path=config_path)
        if (not endpoint["synced"] or not endpoint["local"] or endpoint["placeholder"]
                or local_state_xray._routing_outbound_tag(path) != "active"
                or len(active) != 1 or active[0].get("protocol") != "vless"):
            return "xray: активный upstream не подтверждён"
        url = _canary(config, health.TUNNEL_TARGETS)
        if not url:
            return "xray: ни одна контрольная цель не направлена через active"
        target = urlsplit(url)
        if (target.scheme != "https" or not target.hostname or target.port not in (None, 443)
                or target.username is not None or target.password is not None):
            return "xray: контрольная HTTPS-цель не подтверждена"
        access = config.get("log", {}).get("access")
        if not isinstance(access, str) or not access or not Path(access).is_absolute() or Path(access).is_symlink():
            return "xray: журнал access недоступен, выход active не подтверждён"
    except (OSError, ValueError, AttributeError, KeyError, TypeError, IndexError):
        return "xray: конфиг недоступен или повреждён"

    label = health._xray_service_target()
    domain = f"gui/{os.getuid()}"
    job = f"{domain}/{label}"
    try:
        plist = plistlib.loads(health._user_launchagent_plist(label).read_bytes())
        args = plist["ProgramArguments"]
        if (not isinstance(args, list) or not isinstance(plist, dict) or plist.get("Label") != label or plist.get("KeepAlive") is not True
                or str(config_path) not in args or args[0] not in
                ("/opt/homebrew/opt/xray/bin/xray", "/opt/homebrew/bin/xray")
                or health_probes._launchd_disabled_status(label, domain) != "enabled"):
            return "xray: автозапуск KeepAlive не подтверждён"
    except (OSError, ValueError, TypeError, KeyError, IndexError, plistlib.InvalidFileException):
        return "xray: недоступен plist launchd"
    info = runner(["/bin/launchctl", "print", job], 3)
    output = info.get("out") or ""
    if (info.get("rc") != 0 or info.get("timeout")
            or health._launchd_field(output, "program") != args[0]
            or str(config_path) not in output.split()):
        return "xray: не подтверждена регистрация launchd с управляемым конфигом"
    pid = health._launchd_field(output, "pid")
    listener = health._listener_pid(TARGET_PORT)
    if start and pid is None and listener is None:
        launched = runner(["/bin/launchctl", "kickstart", job], 5)
        if launched.get("rc") != 0 or launched.get("timeout"):
            return "xray: launchd не запустил сервис"
    if start and listener is None:
        health._zombie_recheck_delay()
        pid = health._launchd_pid(label, domain)
        listener = health._listener_pid(TARGET_PORT)
    if not pid or not pid.isdigit() or listener != pid:
        return "xray: нет слушателя SOCKS или PID не совпадает с launchd"
    if health._xray_config_freshness_check()["status"] != "ok":
        return "xray: загрузка текущего конфига не подтверждена"
    # No curlrc, no NO_PROXY bypass, DNS through SOCKS, TLS verification enabled.
    started = time.time()
    response = runner(["/usr/bin/curl", "-q", "--noproxy", "", "--proxy",
                       f"socks5h://{TARGET_SERVER}:{TARGET_PORT}", "--max-time", "6",
                       "-sS", "-o", "/dev/null", "-w", "%{http_code} %{local_port}", url], 8)
    tokens = (response.get("out") or "").split()
    if (response.get("timeout") or response.get("rc") != 0 or len(tokens) != 2
            or not tokens[0].isdecimal() or len(tokens[0]) != 3 or not 200 <= int(tokens[0]) < 500):
        return f"xray: HTTPS через SOCKS недоступен (curl rc={response.get('rc')})"
    source = proxy_routes._endpoint(f"{TARGET_SERVER}:{tokens[1]}")
    recent = proxy_routes._xray_destinations(config=config, inlet_port=TARGET_PORT,
                                            since=started, include_tag=True)
    if not source or recent.get(source) != (f"{target.hostname}:443", "tunnel", "active"):
        return "xray: выход active не подтверждён уникальной свежей записью access"
    if health._launchd_pid(label, domain) != pid or health._listener_pid(TARGET_PORT) != pid:
        return "xray: владелец порта изменился во время проверки"
    try:
        if (config_path.read_text(encoding="utf-8") != config_text
                or health._xray_config_freshness_check()["status"] != "ok"):
            return "xray: конфиг изменился во время проверки"
    except (OSError, ValueError, TypeError, KeyError):
        return "xray: конфиг недоступен после проверки"
    return ""


def owned_route_check(path=None, runner=sys_probe.run):
    """Watchdog/doctor observe leases. Never disable a privacy control on failure."""
    try:
        leases = _load_leases(path)
    except (OSError, ValueError, TypeError, AttributeError):
        return {"name": "system SOCKS", "ok": False, "detail": "Недоступна история восстановления SOCKS"}
    if not leases:
        return None
    error = ""
    for service, lease in leases.items():
        current = _read_socks(service, runner)
        if (lease.get("phase") != _PHASE_ACTIVE or not current or not current["enabled"]
                or current["authenticated"] or not _is_target_endpoint(current)):
            error = f"{service}: SOCKS изменён или откат не завершён"
            break
    error = error or _route_error(path, runner)
    return {"name": "system SOCKS", "ok": not error,
            "detail": (error + ". Настройки сохранены. Проверьте srouter system-proxy status, "
                       "затем repair или restore.") if error else "launchd → SOCKS → active"}


def repair(*, path=None, runner=sys_probe.run, lock_timeout=None):
    """Включить/выставить наш системный SOCKS endpoint на активном network service.

    #439: default route через VPN-интерфейс → сервисов несколько (фан-аут на все
    network service, конвергенция follow-up #439),
    repair применяется к каждому с per-service lease/конфликт-семантикой, результат агрегирован
    (ok/conflict/err/changed/results — как restore).

    Идемпотентно: уже настроено и включено -> ok без мутации. Выключен наш endpoint ->
    только `-setsocksfirewallproxystate on` (существующий lease НЕ перезаписывается — чужой
    backup неприкосновенен, #316-3). Чужой ВЫКЛЮЧЕННЫЙ endpoint -> preflight-запись previous в
    repairing-фазу ДО мутаций (#316-1), затем перезапись и включение, затем подтверждение в
    active. Чужой ВКЛЮЧЁННЫЙ/authenticated endpoint -> отказ БЕЗ мутации (conflict=True) — это
    может быть настоящий рабочий прокси пользователя, перезаписывать нельзя (fail-closed).
    Исключение из идемпотентности: незавершённый restore (restoring-lease) — отказ с указанием
    сначала дочинить restore.
    """
    timeout = _lock_timeout_sec(lock_timeout)
    with _transaction_lock(path, timeout) as (lock_status, detail):
        if lock_status != _LOCK_ACQUIRED:
            return _lock_refusal(path, timeout, lock_status, detail)
        return _repair_locked(path, runner)


def _repair_locked(path, runner):
    """Repair-транзакция plan → execute → finalize (#454): ветвь per-service определяется
    из уже прочитанного status() (ветвление прежнего _repair_service без изменений),
    ВСЕ networksetup-мутации всех сервисов исполняются одной партией — батч-раннер
    (make_privileged_runner, не-root) показывает ОДИН admin-диалог вместо 2N.

    #439: под VPN-default сервисов несколько (фан-аут) — чинятся все, per-service
    lease/конфликт-семантика (#316) сохранена; write-preflight расширен до батча —
    ВСЕ repairing-leases на диске ДО первой мутации.
    """
    leases = _load_leases(path)
    st = status(runner=runner)
    if st["status"] != "ok":
        return {"ok": False, "conflict": False, "err": st.get("detail", "система не определена")}

    # --- PLAN: команды всех сервисов собираются в общий список (#439 конвергенция:
    # st["services"] — ВСЕ network service, чинится каждый, агрегация _aggregate) ---
    plan = []        # {"service", "kind": promote|enable|endpoint-enable, "cmds", "previous", "lease"}
    by_service = {}  # svc -> результат без мутаций (refuse/conflict) — сразу известен

    for e in st["services"]:
        svc, socks = e["service"], e["socks"]
        lease = leases.get(svc)
        if lease and lease.get("phase") == _PHASE_RESTORING:
            # Незавершённый restore (crash между шагами): repair поверх него создал бы lease-запись,
            # противоречащую полу-применённому restore. Явный отказ — сначала `restore` дочитывает.
            by_service[svc] = {"service": svc, "ok": False, "conflict": False,
                               "err": f"{svc}: не завершён предыдущий restore (crash между шагами?) — "
                                      f"выполните `srouter system-proxy restore`, затем повторите repair"}
            continue
        if _is_target_endpoint(socks) and not socks["authenticated"]:
            # Наш endpoint уже стоит — просто включаем канал, если выключен.
            if socks["enabled"]:
                # previous = текущее состояние (AO-review 5110061682): restore из идемпотентного
                # repair обязан быть no-op, а не обнуление SOCKS (см. докстринг _promote_repairing).
                plan.append({"service": svc, "kind": "promote", "cmds": [],
                             "previous": dict(socks), "lease": lease})
            else:
                plan.append({"service": svc, "kind": "enable",
                             "cmds": [[NETWORKSETUP, "-setsocksfirewallproxystate", svc, "on"]],
                             "previous": dict(socks), "lease": lease})
            continue
        if socks["enabled"] or socks["authenticated"]:
            # Чужой прокси уже активен — не трогаем (может быть реальный рабочий прокси пользователя).
            _log.warning("system_proxy_control: %s уже настроен на чужой SOCKS (%s:%s), repair отказал",
                         svc, socks["server"], socks["port"])
            by_service[svc] = {"service": svc, "ok": False, "conflict": True,
                               "err": f"{svc}: уже настроен чужой SOCKS-прокси "
                                      f"({socks['server']}:{socks['port']}), не перезаписываю"}
            continue
        # Чужой endpoint, выключен — бэкапим ДО мутаций (write-preflight, #316-1), потом подменяем.
        previous = dict(socks)
        leases[svc] = {"phase": _PHASE_REPAIRING, "service": svc, "previous": previous}
        plan.append({"service": svc, "kind": "endpoint-enable",
                     "cmds": [[NETWORKSETUP, "-setsocksfirewallproxy", svc,
                               TARGET_SERVER, str(TARGET_PORT)],
                              [NETWORKSETUP, "-setsocksfirewallproxystate", svc, "on"]],
                     "previous": previous})

    if plan:
        error = _route_error(path, runner, start=True)
        if error:
            return {"ok": False, "conflict": False,
                    "err": error + ". SOCKS не изменён. Проверьте srouter doctor и system-proxy status."}

        # A VPN or user may change the endpoint while the TLS probe is in flight.
        if any(_read_socks(p["service"], runner) != p["previous"] for p in plan):
            return {"ok": False, "conflict": True, "err": "SOCKS изменён во время проверки"}

    # --- PREFLIGHT: все repairing-leases на диске ДО первой мутации (#316-1, батч-версия) ---
    if any(p["kind"] == "endpoint-enable" for p in plan):
        if not _save_leases(path, leases):
            # На диске остался прежний lease (запись не прошла целиком) — ничего не потеряно.
            return {"ok": False, "conflict": False,
                    "err": "state не читается/не записывается — backup предыдущего endpoint "
                           "невозможен, мутация отменена (fail-closed)"}

    # --- EXECUTE: одна партия мутаций (stop-on-failure внутри _mutate_batch) ---
    all_errs = _mutate_batch([cmd for p in plan for cmd in p["cmds"]], runner)

    # --- FINALIZE per-service по rc-срезам ---
    rollbacks = []  # (plan-entry, enable_err) — откат endpoint вторым батчем
    offset = 0
    for p in plan:
        svc = p["service"]
        errs = all_errs[offset:offset + len(p["cmds"])]
        offset += len(p["cmds"])
        if p["kind"] == "promote":
            by_service[svc] = {"service": svc, **_promote_repairing(
                path, leases, svc, p["lease"], changed=False, previous=p["previous"])}
        elif p["kind"] == "enable":
            if errs[0] is None:
                by_service[svc] = {"service": svc, **_promote_repairing(
                    path, leases, svc, p["lease"], changed=True, previous=p["previous"])}
            else:
                by_service[svc] = {"service": svc, "ok": False, "conflict": False,
                                   "err": f"{svc}: {errs[0]}"}
        else:  # endpoint-enable
            ep_err, en_err = errs[0], errs[1]
            if ep_err is not None:
                # Endpoint не применился (или батч остановлен до него) — система не тронута,
                # pending не нужен (не расчищается — reconcile сбросит при следующем запуске).
                _drop_lease_best_effort(path, leases, svc)
                by_service[svc] = {"service": svc, "ok": False, "conflict": False,
                                   "err": f"{svc}: {ep_err}"}
            elif en_err is not None:
                rollbacks.append((p, en_err))
                by_service[svc] = None  # слот — заполнится после rollback-батча
            else:
                leases[svc] = {"phase": _PHASE_ACTIVE, "service": svc, "previous": p["previous"]}
                res = {"service": svc, "ok": True, "conflict": False, "changed": True}
                if not _save_leases(path, leases):
                    # previous уже durably записан preflight'ом; не хватает только подтверждения
                    # фазы — следующий repair/restore сам поднимет repairing→active по reconcile.
                    _log.warning("system_proxy_control: repair применён, но promote lease "
                                 "в state не записался")
                    res["warning"] = ("repair применён, но подтверждение lease не записалось — "
                                      "доподтвердится при следующем repair/restore")
                by_service[svc] = res

    if rollbacks:
        # Rollback endpoint (state ещё не тронут — networksetup default state = off не зависит
        # от endpoint, поэтому endpoint-write назад достаточен для prior state). Своя партия:
        # второй admin-диалог только на failure-пути.
        rb_errs = _mutate_batch(
            [[NETWORKSETUP, "-setsocksfirewallproxy", p["service"],
              p["previous"]["server"] or "", str(p["previous"]["port"] or 0)]
             for p, _ in rollbacks], runner)
        for (p, en_err), rb_err in zip(rollbacks, rb_errs):
            svc = p["service"]
            if rb_err is None:
                _drop_lease_best_effort(path, leases, svc)
                by_service[svc] = {"service": svc, "ok": False, "conflict": False,
                                   "err": f"{svc}: {en_err}"}
            else:
                # rollback не удался: система осталась с нашим endpoint (выключен — не leak),
                # а pending — единственная копия previous; ОСТАВЛЯЕМ его (issue #316-1).
                by_service[svc] = {"service": svc, "ok": False, "conflict": False,
                                   "err": f"{svc}: {en_err}; откат endpoint тоже не удался "
                                          f"({rb_err}) — lease оставлен для докрутки"}

    return _aggregate([by_service[e["service"]] for e in st["services"]])


def _promote_repairing(path, leases, service, lease, *, changed, previous=None):
    """Ветка «наш endpoint уже стоит» (#316-3): существующий lease НЕ перезаписывается —
    перезапись previous=target-disabled уничтожала бы backup чужого прокси навсегда. Лишь
    repairing-фаза (crash посреди repair) подтверждается в active; lease отсутствует — создаётся
    с честным previous (что реально было до включения канала)."""
    warning = None
    if lease and lease.get("phase") == _PHASE_REPAIRING:
        leases[service] = {"phase": _PHASE_ACTIVE, "service": service,
                           "previous": dict(lease.get("previous") or {})}
        if not _save_leases(path, leases):
            warning = "repair применён, но подтверждение lease не записалось — " \
                      "доподтвердится при следующем repair/restore"
    elif not lease:
        leases[service] = {"phase": _PHASE_ACTIVE, "service": service,
                           "previous": previous or {}}
        if not _save_leases(path, leases):
            warning = "repair применён, но lease не записался в state"
    result = {"ok": True, "conflict": False, "changed": changed}
    if warning:
        result["warning"] = warning
    return result


# ============================== restore ==============================


def restore(*, path=None, runner=sys_probe.run, service=None, lock_timeout=None):
    """Вернуть сохранённый endpoint, только если текущее состояние совпадает с тем, что мы
    применили (repair). Внешний дрейф (кто-то сам поменял прокси после repair) -> отказ,
    без мутации — иначе можно затереть чужое намеренное изменение.

    Восстанавливает все известные leases (Wi-Fi↔Ethernet переключения оставляют по lease на
    сервис, #316-3) или один — параметр service. Порядок мутаций off-first (#316-2), фаза
    restoring пишется ДО мутаций (#316-1) — crash на любом шаге дочитывается следующим вызовом.
    """
    timeout = _lock_timeout_sec(lock_timeout)
    with _transaction_lock(path, timeout) as (lock_status, detail):
        if lock_status != _LOCK_ACQUIRED:
            return _lock_refusal(path, timeout, lock_status, detail)
        return _restore_locked(path, runner, service)


def _restore_locked(path, runner, service):
    leases = _load_leases(path)
    if service is not None:
        if service not in leases:
            return {"ok": False, "conflict": False, "results": [],
                    "err": f"нет сохранённого состояния для сервиса {service!r}"}
        names = [service]
    else:
        names = sorted(leases)
    if not names:
        return {"ok": False, "conflict": False, "results": [],
                "err": "нет сохранённого состояния для восстановления"}

    results = []
    for svc in names:
        results.append({"service": svc,
                        **_restore_one(path, leases, svc, runner)})
    return _aggregate(results)


def _restore_one(path, leases, service, runner):
    """Restore одного сервиса. leases мутируется (pop при успехе), каждая фазовая запись —
    через _save_leases с проверкой возврата. Все отказные ветки оставляют lease в состоянии,
    из которого повторный вызов корректно продолжает (reconcile-инвариант докстринга модуля)."""
    lease = leases.get(service)
    if not lease:
        return {"ok": False, "err": f"{service}: lease исчез (конкурентное изменение?)"}
    phase = lease.get("phase")
    previous = dict(lease.get("previous") or {})

    current = _read_socks(service, runner)
    if current is None:
        return {"ok": False, "err": f"{service}: не удалось прочитать текущее состояние"}

    if phase == _PHASE_REPAIRING:
        # Repair не был подтверждён (crash до promote). Наш endpoint на сервисе значит, что
        # мутации применились — разворачиваем их по previous; чужой endpoint — мутаций не было
        # (или внешний откат), восстанавливать нечего, stale-lease сбрасывается.
        if _is_target_endpoint(current):
            # Симметричный preflight repairing → restoring (AO-review 5110061682): без него
            # сбой после endpoint-шага оставлял lease в repairing, и retry уходил в stale-сброс
            # «восстанавливать нечего» вместо докрутки. Спасал лишь неявный инвариант
            # previous.enabled=False (repair пишет repairing только для выключенного чужого
            # endpoint) — нигде не защищённый от будущих источников enabled-previous.
            leases[service] = {"phase": _PHASE_RESTORING, "service": service, "previous": previous}
            if not _save_leases(path, leases):
                return {"ok": False, "err": "state не записывается — фаза restoring не "
                                            "сохранена, мутации отменены (fail-closed)"}
            return _restore_apply(path, leases, service, previous, current, runner)
        leases.pop(service, None)
        if _save_leases(path, leases):
            return {"ok": False,
                    "err": f"{service}: repair не был завершён, система уже настроена иначе — "
                           f"stale lease сброшен, восстанавливать нечего"}
        return {"ok": False, "err": f"{service}: repair не был завершён; сброс stale lease не "
                                    f"удался (state не записывается)"}

    if phase == _PHASE_RESTORING:
        if _is_target_endpoint(current):
            # Restore оборвался до/на записи endpoint — дочитываем с начала (off-first: если
            # канал включён, первый же шаг его выключит).
            return _restore_apply(path, leases, service, previous, current, runner)
        if _same_endpoint(current, previous.get("server"), previous.get("port")):
            if current["enabled"] == bool(previous.get("enabled")):
                # Restore фактически завершён (crash между последней мутацией и расчисткой
                # lease) — чистим без единой мутации.
                leases.pop(service, None)
                if _save_leases(path, leases):
                    return {"ok": True}
                return {"ok": False, "err": f"{service}: restore уже завершён, но расчистить "
                                            f"lease не удалось (state не записывается)"}
            # Endpoint уже вернули (off-first), остался финальный state.
            _, err = _mutate([NETWORKSETUP, "-setsocksfirewallproxystate", service,
                              "on" if previous.get("enabled") else "off"], runner)
            if err is not None:
                return {"ok": False, "err": err}  # lease остаётся — retry дочитает
            leases.pop(service, None)
            if _save_leases(path, leases):
                return {"ok": True}
            return {"ok": True, "warning": "restore завершён, но lease не расчищен — "
                                           "дочистится при следующем restore"}
        return {"ok": False, "conflict": True,
                "err": f"{service}: внешний drift во время незавершённого restore — lease "
                       f"сохранён, повторите, когда сервис вернётся в известное состояние"}

    # phase == active: restore имеет право разворачивать только ровно то, что применили.
    if not (current["enabled"] and _is_target_endpoint(current)):
        return {"ok": False, "conflict": True,
                "err": f"{service}: состояние изменилось извне с момента repair, restore отменён"}

    # Write-preflight фазы restoring (#316-1 для restore): без durable-маркера на диске
    # crash посреди мутаций оставлял бы lease в active (вечный conflict при retry).
    leases[service] = {"phase": _PHASE_RESTORING, "service": service, "previous": previous}
    if not _save_leases(path, leases):
        return {"ok": False, "err": "state не записывается — фаза restoring не сохранена, "
                                    "мутации отменены (fail-closed)"}
    return _restore_apply(path, leases, service, previous, current, runner)


def _restore_apply(path, leases, service, previous, current, runner):
    """Мутации restore в off-first порядке (#316-2): выключенный канал с любым endpoint не может
    направить трафик ОС на чужой прокси. Любой сбой оставляет lease в текущей фазе — повторный
    restore продолжает с того же места (см. reconcile-ветки _restore_one). Команды (off →
    endpoint → on) исполняются одной партией: батч-раннер = один admin-диалог (#454);
    stop-on-failure сохраняет off-first гарантию — после сбоя последующие не исполняются."""
    cmds = []
    if current["enabled"]:
        cmds.append([NETWORKSETUP, "-setsocksfirewallproxystate", service, "off"])
    cmds.append([NETWORKSETUP, "-setsocksfirewallproxy", service,
                 previous.get("server") or "", str(previous.get("port") or 0)])
    cmds.append([NETWORKSETUP, "-setsocksfirewallproxystate", service,
                 "on" if previous.get("enabled") else "off"])
    errs = _mutate_batch(cmds, runner)
    err = next((e for e in errs if e is not None), None)
    if err is not None:
        return {"ok": False, "err": err}
    leases.pop(service, None)
    if _save_leases(path, leases):
        return {"ok": True}
    # Система уже полностью восстановлена; lease (restoring) дочистится reconcile-веткой
    # «endpoint previous + state как previous» при следующем restore.
    _log.warning("system_proxy_control: restore %s применён, но lease не расчистился", service)
    return {"ok": True, "warning": "restore применён, но расчистить lease не удалось — "
                                   "дочистится при следующем restore"}
