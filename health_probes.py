"""Health-пробы низкого уровня: порты, локальный прокси, туннель, сеть/DNS, upstream VPS, GFW.

Извлечено из health.py (issue #158 — разбиение крупного файла на модули по обязанностям).
health.py остаётся тонким фасадом: `from health_probes import *` ре-экспортирует все публичные
имена (канон star-import-reexport-contract) — существующие `health.<name>` и monkeypatch на
`health` module продолжают работать без изменений (check_all/_print_report остаются в health.py
и резолвят имена через модуль health в момент вызова).

Не бросает: все чеки здесь возвращают dict/tuple со status, probe-канон (см. health.py docstring).
"""
import json
import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import subprocess
import time

import local_state
import local_state_routing
import local_state_xray
import privoxy_system
import sys_probe

import health as _health_facade  # noqa: E402 — резолвит intra-module вызовы через health для monkeypatch (канон #158)

_log = logging.getLogger("srouter.health")

# star-import re-export (канон star-import-reexport-contract): `from health_probes import *` в
# health.py по умолчанию НЕ подхватывает имена с ведущим '_' — тесты monkeypatch'ают их напрямую
# на модуле health (`monkeypatch.setattr(health, "_port_up", ...)`), поэтому __all__ обязан
# перечислить ВСЕ публичные для health.py имена, включая приватные (health.py — единственный
# consumer этого __all__; внешний код импортирует health, не health_probes напрямую).
__all__ = [
    "_launchd_field", "_port_up", "PRIVOXY_SYSTEM_LABEL", "PRIVOXY_BREW_LABEL", "XRAY_BREW_LABEL",
    "PRIVOXY_BREW_LABELS", "_privoxy_brew_label",
    "_XRAY_CONFIG_PATH",
    "XRAY_BREW_LABELS", "_privoxy_service_target", "_xray_service_target", "_privoxy_registrations",
    "_launchd_pid", "_listener_pid",
    "_service_running", "_local_proxy_up",
    "_zombie_recheck_delay", "_ZOMBIE_RECHECK_DELAY_SEC", "_launchd_loaded_status",
    "_user_launchagent_plist", "_local_proxy_boot_persistence",
    "GFW_PROBE_DOMAINS", "GFW_CONTROL_DOMAIN", "_direct_domain_probe", "_gfw_domain_check",
    "_direct_first_check", "TUNNEL_TARGETS", "VENDOR_OUTAGE_MARKER",
    "_tunnel_target_up", "_tunnel_up", "_tunnel_delivery_check", "_tunnel_passengers",
    "_github_direct_split_check",
    # #456 socks5h-фоллбек при GFW-окнах
    "_github_socks_probe", "_github_fallback_check",
    # #396 классы проб: direct (мимо прокси) + bulk (объёмная передача)
    "_no_proxy_env", "DIRECT_PROBE_URLS", "_direct_up", "_bulk_probe", "_bulk_status",
    "_BULK_DEFAULT_URL", "_url_host",
    "_route_default_interface", "_inet_interface", "_network_interface_up",
    "DNS_PROBE_HOST", "_resolve_host", "_dns_up",
    "VPS_TCP_PROBE_TIMEOUT", "VPS_TCP_PROBE_INSTANT_MAX", "_vps_endpoint", "_upstream_vps_reachable",
    "_parse_route_get", "_route_gateway_out_of_subnet", "_stale_route_cause",
    # Инцидент 2026-10-08: годность exit'а для Anthropic (401 vs 403-регион vs cf-challenge)
    # и свежесть конфига xray vs процесса (рестарт не применён — процесс по старым маршрутам).
    "_anthropic_exit_check", "_xray_config_freshness_check",
]

# Абсолютные пути: launchd/GUI PATH их не содержит (канон проекта).
LSOF = "/usr/sbin/lsof"
LAUNCHCTL = "/bin/launchctl"
CURL = "/usr/bin/curl"
ROUTE = "/sbin/route"      # route -n get default — есть ли default route (issue #203)
IFCONFIG = "/sbin/ifconfig"  # активный iface с inet — второй эшелон (issue #203)
IPCONFIG = "/usr/sbin/ipconfig"  # адрес iface для различения протухшего host-маршрута (2026-10-19)

# Порты компонентов стека — единый источник dashboard_common (issue #155). health.py уже сделал
# import-guard fallback (canonical-fallback-port) — health_probes читает готовые константы оттуда,
# чтобы не дублировать fallback-логику (единый источник правды в одном месте).
from health_constants import _PROXY, PRIVOXY_PORT, XRAY_PORT

# Эндпоинты туннеля для проверки — ДВА таргета, как probe_tunnel (dashboard_network): origin-5xx
# одного вендора (Anthropic лежит, но канал жив) не должен читаться как «туннель упал».
TUNNEL_TARGETS = ("https://api.anthropic.com/", "https://api.openai.com/")

# #207: маркер vendor outage в detail _tunnel_up — единый источник правды для человекочитаемого
# префикса (канон issue #155: константа, не разбросанные подстроки). Программный дискриминатор
# едёт структурно (check["category"]=="vendor-outage" в check_all, см. _tunnel_up return-кортеж),
# а НЕ парсом этой строки — канон loose-validator-recurring-leak. Маркер — только display-текст.
VENDOR_OUTAGE_MARKER = "vendor outage"


def _launchd_field(output, key):
    """Первое scalar-поле из `launchctl print`; nested endpoint state не перетирает root state."""
    import re
    match = re.search(rf"^\s*{re.escape(key)}\s*=\s*(.*?)\s*;?\s*$", output or "", re.MULTILINE)
    return match.group(1) if match else None


def _port_up(port):
    """Слушает ли кто-то TCP порт (быстро, без сети). True/False.

    #309 (1.4): единый путь для ВСЕХ портов — раньше connect-обход lsof-слепоты был
    спец-случаем только для 8118 при protection_present. macOS скрывает fd system-daemon
    (nobody/root) от обычного `lsof` (#122), поэтому lsof-пусто (и timeout) НЕ доказывает
    «не слушает»: арбитр — loopback connect, проверяющий доступность порта без sudo
    (канон detector-must-be-function-not-constant: lsof-слепота ≠ down). lsof-попадание —
    up без connect (лишний сокет в пробы демонов не нужен)."""
    r = sys_probe.run([LSOF, "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"], timeout=3)
    if not r.get("timeout") and (r.get("out") or "").strip():
        return True
    return sys_probe.port_open("127.0.0.1", port, timeout=0.5)


# ============================ #204: локальный прокси service-status ============================
# Ситуация #3 эпика #201: различать «локальный прокси упал» (privoxy/xray краш/зомби) от «VPS мёртв»
# (#194 — есть) и «туннель сломан». _port_up (TCP-listen) сам по себе не различает «демон слушает»
# от «порт занят orphan'ом» → зомби даёт ложный ok. Service-status (launchd state=running) = ЯВНЫЙ
# сигнал. НЕ используем `brew services info` (issue #201 предлагает): protected-mode privoxy = system
# daemon com.srouter.privoxy, brew его НЕ видит → ложный зомби на нормальной protected-установке.
# Единый источник launchctl print для protected (system) И brew-mode (gui), как _collect_launchd_lifecycle.

# Re-export privoxy system label — тесты (test_health #204) и единый источник для _local_proxy_up.
PRIVOXY_SYSTEM_LABEL = privoxy_system.SYSTEM_LABEL  # com.srouter.privoxy
PRIVOXY_BREW_LABEL = privoxy_system.USER_LABEL      # homebrew.mxcl.privoxy (legacy alias)
# 2026-10-29 (privoxy-сестра #368): свежие brew services регистрируют privoxy как sh.brew.privoxy
# (plist sh.brew.privoxy.plist), legacy — homebrew.mxcl.privoxy. Порядок кортежа = приоритет
# резолва; фактический label — _privoxy_brew_label(). Захардкоженный legacy на sh.brew-машине
# даёт ложного зомби + ложный «plist отсутствует» (стенограмма: рестарт вылечил туннель,
# launchd registration sh.brew.privoxy state=running — doctor продолжил warning'ить).
PRIVOXY_BREW_LABELS = ("sh.brew.privoxy", privoxy_system.USER_LABEL)
# #368: свежие brew services регистрируют xray как sh.brew.xray (plist sh.brew.xray.plist),
# старые — homebrew.mxcl.xray. Порядок кортежа = приоритет резолва; фактический label —
# _xray_service_target(). XRAY_BREW_LABEL — legacy alias для экспорт-контракта star-import.
XRAY_BREW_LABELS = ("sh.brew.xray", "homebrew.mxcl.xray")
XRAY_BREW_LABEL = XRAY_BREW_LABELS[-1]

# Живой конфиг xray (для warn-фасета персиста лога). Тесты патчат ЗДЕСЬ (caller-модуль,
# канон moving-caller-inverts-mock-ownership), не в local_state_xray.
_XRAY_CONFIG_PATH = local_state_xray.XRAY_CONFIG_PATH


def _privoxy_brew_label():
    """Актуальный brew-label privoxy (mirror _xray_service_target): резолв по существованию
    plist-файла (stat БЕЗ subprocess, канон #368), приоритет sh.brew (обе plist — миграция
    завершена). Ни одной → legacy fallback: вердикты «нет регистрации» (зомби при живом
    порте, warn персистентности) ведут себя как раньше."""
    for label in PRIVOXY_BREW_LABELS:
        if _health_facade._user_launchagent_plist(label).is_file():
            return label
    return PRIVOXY_BREW_LABEL


def _privoxy_service_target():
    """(label, domain) для launchctl print privoxy в ТЕКУЩЕМ режиме. protected → system-daemon,
    brew-mode → user-agent с резолвом поколения лейблов (2026-10-29, mirror #368). Тот же
    выбор, что _collect_launchd_lifecycle (health.py)."""
    if privoxy_system.protection_present():
        return PRIVOXY_SYSTEM_LABEL, "system"
    return _privoxy_brew_label(), f"gui/{os.getuid()}"


def _privoxy_registrations():
    """(selected, alternate) — ОБЕ легитимные регистрации privoxy (#341): protected
    system-daemon И brew user-LaunchAgent каноничны (канон #329: детектор обязан знать
    легитимные альтернативные конфигурации). selected — по protection_present (как раньше),
    alternate — вторая. ЕДИНЫЙ источник пар (label, domain) для этого выбора: не размножать
    захардкоженные (label, domain)-литералы по пробам (канон REUSE — иначе правка в одном
    месте тихо десинхронизирует альтернативный probe и #341 регрессирует)."""
    selected = _privoxy_service_target()
    if selected == (PRIVOXY_SYSTEM_LABEL, "system"):
        return selected, (_privoxy_brew_label(), f"gui/{os.getuid()}")
    return selected, (PRIVOXY_SYSTEM_LABEL, "system")


def _launchd_pid(label, domain=None):
    """PID job'а из `launchctl print` (поле pid) — #341 ownership-доказательство.
      "N"       — pid из вывода (job загружен и имеет живой процесс);
      None      — launchctl ответил, pid-поля нет (job не загружен / waiting без процесса);
      "unknown" — timeout: fail-closed, владение не доказано и не опровергнуто.
    state=running сам по себе НЕ доказывает, что именно этот процесс держит listener:
    crash-loop с потерянным bind тоже бывает state=running до следующего спавна."""
    r = sys_probe.run([LAUNCHCTL, "print", f"{domain}/{label}"], timeout=3)
    if r.get("timeout"):
        return "unknown"
    if r.get("rc") != 0:
        return None
    return _launchd_field(r.get("out") or "", "pid")


def _listener_pid(port):
    """PID слушателя TCP-порта (lsof -t) — "N" | None | "unknown".
      ровно один pid — однозначный владелец;
      None — lsof никого не видит; НЕ доказывает отсутствие владельца: fd system-daemon
            (nobody) скрыт от user-lsof (#122) — как в _port_up;
      "unknown" — timeout ИЛИ несколько слушателей (унаследованный fd при spawn-передаче,
            SO_REUSEPORT): выбор первого дал бы не-владельческий pid → ложный pid-мисматч
            → ложный зомби (cycle-review PR #346) — неоднозначность = недоказанность.
    """
    r = sys_probe.run([LSOF, "-t", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"], timeout=3)
    if r.get("timeout"):
        return "unknown"
    pids = (r.get("out") or "").split()
    if not pids:
        return None
    return pids[0] if len(pids) == 1 else "unknown"


# #330: короткий backoff перед re-check'ом вердиктов, чувствительных к mid-start (зомби,
# «plist не загружен»): первый срез launchctl print ловил bootstrap в полёте и клеймил зомби
# на running-сервисе (стенограмма инцидента #330: второй прогон после `brew services start`
# показал ⚠ зомби на running-сервисе).
_ZOMBIE_RECHECK_DELAY_SEC = 1.5


def _zombie_recheck_delay():
    """Backoff перед повторным срезом launchctl (anti-mid-start, #330). Отдельная функция —
    тесты гасят sleep (monkeypatch health._zombie_recheck_delay), не теряя логики re-check'а."""
    time.sleep(max(0.0, _ZOMBIE_RECHECK_DELAY_SEC))


def _launchd_loaded_status(label, domain=None):
    """Загружен ли job в launchd — tri-state #204-канон (#330 persists-across-boot).
      "loaded"     — launchctl print ответил rc=0 (job в launchd);
      "not_loaded" — launchctl ОТВЕТИЛ ошибкой (job не загружен) — подтверждённый сигнал;
      "unknown"    — timeout: fail-closed, НЕ утверждаем «не загружен» (как _service_running).
    Отличие от _service_running: это ЗАГРУЖЕННОСТЬ (регистрация), не Running-состояние —
    job бывает загружен и waiting/exiting, регистрация при этом валидна (свойство персистентности).
    """
    domain = domain or f"gui/{os.getuid()}"
    r = sys_probe.run([LAUNCHCTL, "print", f"{domain}/{label}"], timeout=3)
    if r.get("timeout"):
        return "unknown"
    return "loaded" if r.get("rc") == 0 else "not_loaded"


def _user_launchagent_plist(label):
    """Путь brew-plist'а в пользовательских LaunchAgents (тот же конвеншн, что
    _launchd_job_snapshot в health.py: plist_path=None → ~/Library/LaunchAgents/<label>.plist)."""
    return Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"


def _xray_service_target():
    """Актуальный brew-label xray для launchctl (#368): свежие brew services регистрируют
    sh.brew.xray (plist sh.brew.xray.plist, Label совпадает с именем файла), старые —
    homebrew.mxcl.xray. Резолв по существованию plist-файла: stat БЕЗ subprocess (пробы
    дергаются в бюджете 12с; кэша нет — 2 stat() дешевле риска протухнуть между brew
    services start/stop). Приоритет sh.brew: обе plist — считаем миграцию завершённой.
    Ни одной → legacy fallback: вердикты «нет регистрации» (зомби при живом порте, warn
    персистентности) ведут себя как раньше. Возврат только label — домен xray всегда
    gui/<uid> (не пара, как _privoxy_service_target)."""
    for label in XRAY_BREW_LABELS:
        if _health_facade._user_launchagent_plist(label).is_file():
            return label
    return XRAY_BREW_LABELS[-1]


def _launchd_disabled_status(label, domain):
    """Персистентно ли выключен сервис (launchctl print-disabled) — tri-state (#330 P2).

    bootout — RUNTIME-операция: после ребута launchd заново сканирует LaunchDaemons/
    LaunchAgents и поднимет job (RunAtLoad — man launchd.plist). Персистентный «не поднимется»
    даёт только disabled-статус (launchctl disable / Disabled=true). Формат вывода print-disabled
    (эмпирика launchctl, macOS 25): 'disabled services = {' и строки '"<label>" => enabled|disabled'.
      "disabled" — launchctl ответил, label помечен disabled;
      "enabled"  — label в списке enabled ИЛИ отсутствует в выводе (не выключен);
      "unknown"  — timeout/rc!=0: fail-closed, НЕ утверждаем disabled (канон #204).
    """
    import re
    r = sys_probe.run([LAUNCHCTL, "print-disabled", domain], timeout=3)
    if r.get("timeout") or r.get("rc") != 0:
        return "unknown"
    match = re.search(rf'^\s*"{re.escape(label)}"\s*=>\s*(disabled|enabled)\s*$',
                      r.get("out") or "", re.MULTILINE)
    if not match:
        return "enabled"  # label нет в выводе — не выключен
    return match.group(1)


def _service_running(label, domain=None):
    """Состояние launchd-сервена по `launchctl print <domain>/<label>` — tri-state (#204 cycle-review P1).

    Возвращает ОДНО из:
      "running"     — job загружен (rc=0) AND state="running";
      "not_running" — launchctl ОТВЕТИЛ, но сервис не Running: rc!=0 (job не загружен) ИЛИ state!=running
                      (waiting/exiting/etc). Подтверждённый сигнал — doctor может диагностировать зомби/крах.
      "unknown"     — НЕ ответил: launchctl timeout. Не различимо «не работает» от «не спросили» →
                      fail-closed: НЕ трактуем как not_running (cycle-review P1: иначе port-open+timeout
                      давало ложный зомби с советом restart на живом прокси).

    Единый источник правды: работает и для system-daemon (protected privoxy), и для user-agent (brew).
    НЕ brew services info — он слеп к protected privoxy (#204). Канон verify-don't-guess: state-поле,
    не pid (KeepAlive-restart может держать pid при state=exiting).
    """
    domain = domain or f"gui/{os.getuid()}"
    r = sys_probe.run([LAUNCHCTL, "print", f"{domain}/{label}"], timeout=3)
    if r.get("timeout"):
        return "unknown"  # fail-closed: не утверждаем not_running без ответа launchctl
    if r.get("rc") != 0:
        # launchctl ответил ошибкой (job не загружен) — это подтверждённый not_running (сервис снят).
        return "not_running"
    state = _launchd_field(r.get("out") or "", "state")
    return "running" if state == "running" else "not_running"


def _xray_log_persistence_facet(config_path=None):
    """Facet-строка, если error-лог xray не настроен в живом конфиге; None если ок.
    Конфиг отсутствует (fresh install) → None (нечего персистить, шум не плодим).
    Кампания 09-2026: stdout launchd терялся — форензика TLS-таймаутов была вслепую.
    Не бросает."""
    path = Path(config_path or _health_facade._XRAY_CONFIG_PATH)
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        # UnicodeDecodeError ⊂ ValueError — бинарный/битый UTF-8 конфиг не роняет пробу
        # (probe-канон «не бросает», review #381 P2)
        return "xray: конфиг не читается — персист лога не проверить"
    try:
        parsed = json.loads(raw)
    except ValueError:
        return "xray: конфиг не парсится — персист лога не проверить"
    log_sec = parsed.get("log") if isinstance(parsed, dict) else None
    if isinstance(log_sec, dict) and isinstance(log_sec.get("error"), str) and log_sec.get("error"):
        return None
    return ("xray: логи не персистятся (log.error не задан) — отказы видит только stdout "
            "launchd, форензика вслепую; см. gen_xray_config log-секцию")


def _local_proxy_up():
    """Локальный прокси жив? privoxy + xray port-open AND service-running (#204).

    Различение #201/#204 ситуаций (verify-don't-guess — service-status, не догадка по порту):
      - port closed → КРАХ (демон не слушает — упал/не стартовал);
      - port open + service not_running → ЗОМБИ (orphan держит порт, launchd-сервис не Running);
      - port open + service unknown → НЕ зомби (fail-closed: launchctl не ответил — вердикт по port-open,
        с пометкой «service-status не верифицирован»). cycle-review P1: иначе timeout давал ложный зомби;
      - оба компонента port-up + running → ok.
    #341: для privoxy «зомби» требует не-Running ОБЕИХ легитимных регистраций (protected system
    И brew user-agent): порт может держать вторая легитимная регистрация — это НЕ зомби, а грань
    режима (facets, info-only). Возвращает {status, detail, facets}: ok / down (с причиной
    крах vs зомби + какой компонент). Не бросает.
    unknown по service-status НЕ роняет ok (port-open = прокси принимает соединения), но помечается
    в detail (observability — noisy-log-better-than-no-log).
    """
    privoxy_label, privoxy_domain = _privoxy_service_target()
    components = [
        ("privoxy", PRIVOXY_PORT, privoxy_label, privoxy_domain),
        ("xray", XRAY_PORT, _xray_service_target(), f"gui/{os.getuid()}"),
    ]
    problems = []
    facets = []  # #341: грани режима (info/warn), НЕ роняющие вердикт — отдельная от «зомби»
    unverified = []
    xray_hint = "brew services restart xray"
    for name, port, label, domain in components:
        port_open = _health_facade._port_up(port)
        svc = _health_facade._service_running(label, domain)
        if not port_open:
            if name == "xray":
                progress = local_state_routing.routing_restart_status(_health_facade._XRAY_CONFIG_PATH)
                if progress == "busy":
                    problems.append("xray — выполняется routing apply")
                    xray_hint = "дождитесь завершения routing apply"
                    continue
                if progress == "pending":
                    problems.append("xray — перезапуск routing не завершён")
                if svc == "not_running" and _health_facade._user_launchagent_plist(label).is_file():
                    job = _health_facade._launchd_job_snapshot(label)
                    if (not job["loaded"] and job["plist"]["exists"]
                            and "could not find service" in job["error"].lower()):
                        problems.append("xray выгружен из launchd, plist на диске")
                        xray_hint = "brew services start xray"
                        continue
            if svc == "running":
                # launchd считает Running, но порт не слушается → bind упал под живым job'ом (крах процесса).
                problems.append(f"{name} крах (port {port} closed, но сервис Running — bind упал)")
            else:
                hint = "сервис не Running" if svc == "not_running" else "service-status unknown"
                problems.append(f"{name} крах (port {port} closed, {hint} — restart)")
        elif svc == "not_running":
            # #330: re-check с коротким backoff перед вердиктом — одиночный срез ловил mid-start
            # (bootstrap в полёте: job ещё не загружен / state ещё не running) и клеймил зомби
            # на running-сервисе (стенограмма инцидента #330). Зомби = подтверждённый ДВАЖДЫ:
            # порт жив на обоих срезах + not_running на обоих; любой другой исход re-check'а
            # читается по его собственному значению (крах / mid-start ok / timeout fail-closed).
            _health_facade._zombie_recheck_delay()
            svc_recheck = _health_facade._service_running(label, domain)
            port_open_recheck = _health_facade._port_up(port)
            if not port_open_recheck:
                # Порт закрылся между срезами: зомби-формулировка «порт слушается» была бы ложью
                # о повторной пробе — это крах.
                problems.append(f"{name} крах (port {port} закрылся при повторной пробе)")
            elif svc_recheck == "running":
                # mid-start рассосался: сервис уже Running — НЕ зомби (verify-dont-guess).
                continue
            elif svc_recheck == "unknown":
                # timeout даже на re-check'е — fail-closed, НЕ зомби (тот же канон, что первый срез).
                unverified.append(name)
            else:
                # #341: прежде чем клеймить «зомби», спросить launchd про ВТОРУЮ легитимную
                # регистрацию privoxy (канон #329 — детектор знает легитимные альтернативы).
                # Эмпирика #341: protected job loaded, но crash-loop (state=spawn scheduled,
                # EX_CONFIG), порт 8118 держит живой brew homebrew.mxcl.privoxy — зомби был
                # false positive, а совет protected-restart создал бы вторую регистрацию за порт.
                alt_label, alt_domain = None, None
                if name == "privoxy":
                    _, (alt_label, alt_domain) = _privoxy_registrations()
                if alt_label is not None:
                    alt_state = _health_facade._service_running(alt_label, alt_domain)
                    if alt_state == "unknown":
                        # fail-closed (#204-канон): timeout на альтернативе НЕ доказывает
                        # not_running — НЕ зомби, помечаем не верифицированное.
                        unverified.append(name)
                        continue
                    if alt_state == "running":
                        # state=running ≠ владение портом: crash-loop с потерянным bind тоже
                        # бывает running (verify-dont-guess). Доказательство — pid-матч:
                        alt_pid = _health_facade._launchd_pid(alt_label, alt_domain)
                        lst_pid = _health_facade._listener_pid(port)
                        if alt_pid not in (None, "unknown") and alt_pid == lst_pid:
                            facets.append(
                                f"{name} жив через альтернативную регистрацию {alt_label} "
                                f"(домен {alt_domain}, pid {alt_pid}); порт {port} обслуживается "
                                f"ею, выбранная по режиму {label} — не Running. Рестарт выбранного "
                                f"режима поверх живой альтернативы создал бы конфликт за порт")
                            continue
                        if alt_pid in (None, "unknown") or lst_pid in (None, "unknown"):
                            # pid-доказательство недоступно (hidden-fd system-daemon #122 /
                            # timeout): зомби — destructive вердикт, требует доказательства →
                            # НЕ зомби, фасет честно говорит о недоказанности.
                            facets.append(
                                f"{name}: порт {port} открыт, выбранная {label} не Running, "
                                f"альтернативная {alt_label} Running, но владение портом не "
                                f"доказано pid-матчем (lsof/launchctl скрыты или не ответили) — "
                                f"НЕ зомби (fail-closed), владельца смотреть lsof вручную")
                            continue
                        # оба pid известны и РАЗЛИЧАЮТСЯ: порт держит посторонний процесс,
                        # альтернатива Running, но bind не взяла → настоящий зомби/orphan.
                problems.append(f"{name} зомби (port {port} слушается, но сервис не Running — orphan/launchd)")
        elif svc == "unknown":
            # port open, но launchctl не ответил → НЕ зомби (fail-closed), помечаем для observability.
            unverified.append(name)
    if problems:
        broken = [name for name in ("privoxy", "xray")
                  if any(problem.startswith(name + " ") for problem in problems)]
        restart_hint = "; ".join(
            "srouter privoxy restart (protected-mode)" if name == "privoxy" and privoxy_system.protection_present()
            else xray_hint if name == "xray" else f"brew services restart {name}" for name in broken)
        if facets:
            # #341 (cycle-review): mixed-failure (например xray крах при живой brew-privoxy) —
            # facets вычислены, но не должны теряться, а restart-подсказка не должна вести к
            # рестарту privoxy поверх живой альтернативной регистрации.
            restart_hint += f"; privoxy НЕ рестартить — {'; '.join(facets)}"
        result: dict = {"status": "down",  # разнотипные значения: str-поля + facets-список (#341)
                        "detail": f"локальный прокси упал: {'; '.join(problems)}. Restart: {restart_hint}"}
        if xray_hint != "brew services restart xray":
            result["xray_hint"] = xray_hint
        if facets:
            result["facets"] = facets
        return result
    detail = "локальный прокси жив: privoxy 8118 + xray 10808 port-up + service-running"
    if facets:
        # #341 (cycle-review): «service-running» выбранной регистрации в facet-пути ложь —
        # жива альтернативная. Честная формулировка, детали в грани режима.
        detail = ("локальный прокси жив: port-up; service-running через альтернативную "
                  "регистрацию (выбранный по режиму сервис не Running — см. грань режима)")
    if unverified:
        detail += f" (⚠ service-status не верифицирован для {', '.join(unverified)} — launchctl timeout)"
    # Персист лога xray — грань конфигурации, не сбой (#341-канон): warn-фасет на ok-пути
    # (down-путь и так знает свою причину, шум не плодим).
    log_facet = _xray_log_persistence_facet()
    if log_facet:
        facets.append(log_facet)
    # #341: facets — отдельные грани (режим регистрации), НЕ зомби; check_all показывает их
    # отдельным warn-чеком (info-only, не driver).
    return {"status": "ok", "detail": detail, "facets": facets}


# ============================ #330: persists-across-boot (launchd-регистрация) ==================
# Дыра #330 (инцидент 2026-09-03): probe локального прокси видел только «порт слушается + сервис
# Running» в момент пробы — orphan (порт жив, launchd-регистрации нет: plist отсутствует, job не
# загружен) выглядел healthy до ближайшего ребута. После ребута privoxy не поднялся, туннель лёг
# (fail-closed), а doctor перед ребутом был зелёный. Опорный паттерн семантики — codex-isolation
# probe («PF kill-switch не установлен (lease отсутствует) — по выбору»): грань персистентности —
# это warn (⚠, info-only), не error.

def _local_proxy_boot_persistence():
    """Переживёт ли локальный прокси перезагрузку? (#330 — грань persists-across-boot)

    На компонент (канон probe-semantics-from-primary-source — man launchd.plist):
      - plist ОТСУТСТВУЕТ (protected privoxy — по managed-маркеру; brew/xray — по факту файла)
        → job при буте не загрузится НИКАК → warn «после перезагрузки не поднимется» (это класс
        инцидента #330: orphan с живым портом, doctor зелёный до ребута);
      - plist на диске + job не загружен (после anti-mid-start re-check) → bootout — RUNTIME-
        операция, при буте launchd поднимет сервис (RunAtLoad; KeepAlive=true implicitly implies
        RunAtLoad) → «не поднимется» говорить НЕЛЬЗЯ (P2 cycle-review). Warn только когда это
        anomaly ЗДЕСЬ И СЕЙЧАС: персистентный disabled (print-disabled) → честное «не поднимется»;
        порт жив без launchd-job → orphan-конфликт (посторонний процесс держит порт); порт
        закрыт + plist цел → осознанный stop → НЕ warn (факт — в detail, noisy-log).
      - launchctl timeout → fail-closed (unknown ≠ not_loaded), пометка в detail, не warn.

    Info-only ВСЕГДА: warn не роняет вердикт (канал в моменте работает). Все machine-dependent
    вызовы — через _health_facade (канон #158, гвард test_boot_persistence_plist_path_resolved_
    through_facade). Возвращает {status, detail}: "ok" | "warn". Не бросает.
    """
    privoxy_label, privoxy_domain = _privoxy_service_target()
    xray_label = _xray_service_target()  # #368: один резолв на вызов пробы
    protected = privoxy_system.protection_present()
    components = [
        ("privoxy", PRIVOXY_PORT, privoxy_label, privoxy_domain,
         privoxy_system.DEFAULT_LAYOUT.launchdaemon_path if protected
         else _health_facade._user_launchagent_plist(privoxy_label),
         privoxy_system.PROTECTED_MARKER if protected else None),
        ("xray", XRAY_PORT, xray_label, f"gui/{os.getuid()}",
         _health_facade._user_launchagent_plist(xray_label), None),
    ]
    problems = []
    notes = []
    unverified = []
    for name, port, label, domain, plist_path, managed_marker in components:
        port_open = _health_facade._port_up(port)
        if managed_marker is not None:
            plist_ok = privoxy_system._managed_file(plist_path, managed_marker)
        else:
            plist_ok = plist_path.is_file()
        if not plist_ok:
            # Плоскость инцидента #330: без plist'а launchd при буте ничего не загрузит.
            why = f"plist отсутствует ({plist_path})"
            remedy = ("srouter privoxy protect --strict (пересоздаёт managed-plist)"
                      if name == "privoxy" and protected
                      else f"brew services start {name} (создаёт plist)")
            if port_open:
                problems.append(f"{name}: порт {port} жив, но launchd-регистрации нет ({why}) — "
                                f"после перезагрузки не поднимется; регистрация: {remedy}")
            else:
                problems.append(f"{name}: не запущен и не зарегистрирован ({why}) — после "
                                f"перезагрузки сам не поднимется; регистрация: {remedy}")
            continue
        loaded = _health_facade._launchd_loaded_status(label, domain)
        if loaded == "unknown":
            # fail-closed: не утверждаем «не зарегистрирован» без ответа launchctl.
            unverified.append(name)
            continue
        if loaded == "loaded":
            continue
        # anti-mid-start: bootstrap в полёте даёт not_loaded на первом срезе.
        _health_facade._zombie_recheck_delay()
        if _health_facade._launchd_loaded_status(label, domain) == "loaded":
            continue
        # plist на диске + job не загружен: bootout не персистентен — при буте launchd поднимет
        # сервис (RunAtLoad). «Не поднимется» персистентен только disabled (print-disabled).
        if _launchd_disabled_status(label, domain) == "disabled":
            problems.append(f"{name}: {'порт ' + str(port) + ' жив, но ' if port_open else ''}"
                            f"сервис выключен в launchd (print-disabled: disabled, job не загружен) — "
                            f"после перезагрузки не поднимется")
            continue
        if port_open:
            problems.append(f"{name}: порт {port} жив, но launchd-job не запущен (plist на диске, "
                            f"disabled нет) — порт держит посторонний процесс; после перезагрузки "
                            f"launchd поднимет сервис, но он не займёт порт, пока orphan держит его")
            continue
        # порт закрыт + plist цел = осознанный stop (protected: control_as_root stop = bootout,
        # plist остаётся): после ребута поднимется — персистентность ок, факт остаём в detail.
        notes.append(f"{name}: остановлен (job не загружен), plist на диске — "
                     f"после перезагрузки launchd поднимет")
    if problems:
        detail = "; ".join(problems)
        if notes:
            detail += f" (прочее: {'; '.join(notes)})"
        return {"status": "warn", "detail": detail}
    detail = "регистрация launchd подтверждена: privoxy + xray (plist на месте + job загружен)"
    if notes:
        detail += f" ({'; '.join(notes)})"
    if unverified:
        detail += f" (⚠ launchctl не верифицирован для {', '.join(unverified)} — timeout)"
    return {"status": "ok", "detail": detail}


# ============================ #206: GFW per-domain (github режется vs нет сети/VPS) ============================
# Эпик #201 ситуация 5: GFW избирателен — режет конкретные домены (github) по TLS-fingerprint, а
# другие (z.ai) пропускает. Doctor сваливал это в «туннель fail» / «VPS мёртв». _gfw_domain_check =
# ПРЯМОЙ curl к доменам БЕЗ прокси (env -u): timeout/reset/connection-failed = режется; HTTP < 500 =
# не режется (даже 404 = живой ответ, канал работает — та же семантика, что sys_probe.tunnel_code_up).
# Канон: verify-dont-guess (прямая причина — прямой curl минуя прокси), zai-direct-no-proxy (z.ai —
# канонически НЕ GFW-target, moonbridge ходит напрямую → эталон «домен не режется»), noisy-log.

# Домены для per-domain GFW-теста. github — типичный GFW-target (issue #199: TLS-блокировка системного
# curl/LibreSSL). api.z.ai — контрольный: канонически НЕ режется (zai-direct-no-proxy, memory). Если
# github режется, а z.ai нет → GFW избирателен; если ОБА режутся → не GFW (нет сети/VPS, первичная
# причина выше в каскаде #203/#196). Список — упорядоченный ([target..., control]): первый режущийся
# при живом контроле = диагноз. НЕ endpoint_host узла: GFW-блокировка доменная, не по IP-маршруту VPS.
GFW_PROBE_DOMAINS = ("github.com",)
GFW_CONTROL_DOMAIN = "api.z.ai"  # канонически не GFW-target (zai-direct-no-proxy)


def _direct_domain_probe(host):
    """Прямой curl к host МИНУЯ прокси (env -u) — достигается ли домен без туннеля?

    #206 per-domain GFW-тест. Тонкая обёртка над sys_probe.direct_probe: #197 cycle-review вынес
    тело в базовый слой sys_probe (как tunnel_code_up) — делят health.py (GFW per-domain) и
    direct_first.py (NO_PROXY reachability). Канон verify-dont-guess: один probe, не дублировать.
    Контракт неизменен: {"reachable": bool, "kind": "ok"|"upstream-error"|"timeout"|"connection-failed"}.
    Не бросает (probe-канон).
    """
    return sys_probe.direct_probe(host)


def _gfw_domain_check(domains=GFW_PROBE_DOMAINS, control=GFW_CONTROL_DOMAIN):
    """Per-domain GFW-тест: режется ли конкретный домен избирательно (github vs z.ai)?

    #206. Прямой curl к каждому домену из `domains` + контрольному `control`. Вердикт:
      gfw  — SOME домен из `domains` НЕ reachable И контрольный reachable → GFW режет избирательно;
      ok   — все домены reachable (ничто не режется);
      info — контрольный тоже НЕ reachable → НЕ GFW (нет сети/VPS — первичная причина выше в каскаде
             #203 сеть/#196 VPS; GFW избирателен, «всё режется» = не GFW-блокировка), или нет доменов.
    Каскад #201: ...→сеть(#203)→DNS(#205)→VPS(#196)→прокси(#204)→GFW per-domain(этот). GFW-чек
    info-only ВСЕГДА (картина для конкретного домена, не сбой стека — как endpoint-override/
    _github_direct_check): режется → подсказка «нужен прокси/VPS для домена», не роняет вердикт.
    Канон: verify-dont-guess (прямая причина — прямой curl), zai-direct-no-proxy (control = z.ai).

    Возвращает {status, detail}: status = gfw | ok | info. Не бросает (probe-канон).
    """
    if not domains:
        return {"status": "info", "detail": "нет доменов для GFW-теста (check пропущен)"}
    ctrl = _health_facade._direct_domain_probe(control)
    if not ctrl["reachable"]:
        # контрольный домен (z.ai, канонически не GFW-target) тоже режется → НЕ GFW: более общая
        # причина (нет сети/VPS/нет маршрута), которая уже ловится выше в каскаде. Не обвиняем GFW.
        return {"status": "info",
                "detail": f"контрольный домен {control} тоже не отвечает напрямую ({ctrl['kind']}) — "
                          f"это НЕ GFW (нет сети/VPS, первичная причина выше в каскаде)"}
    cut = []
    for host in domains:
        r = _health_facade._direct_domain_probe(host)
        if not r["reachable"]:
            cut.append((host, r["kind"]))
    if not cut:
        targets = ", ".join(domains)
        return {"status": "ok",
                "detail": f"домены напрямую reachable: {targets} + контрольный {control} "
                          f"(GFW не режет избирательно)"}
    names = ", ".join(h for h, _ in cut)
    return {"status": "gfw",
            "detail": f"домен(ы) {names} режется GFW ({'; '.join(f'{h}: {k}' for h, k in cut)}) — "
                      f"контрольный {control} отвечает напрямую (zai-direct-no-proxy). Нужен "
                      f"прокси/VPS для {names}: github/gh через прокси (env -u снимает scoped git-proxy)"}


def _direct_first_check():
    """#197: какие candidate-домены (z.ai BUILTIN + user direct_domains) идут напрямую (NO_PROXY),
    какие через прокси. info-only ВСЕГДА (как _gfw_domain_check) — картина для диагностики
    (какие домены переживут смерть VPS), НЕ driver: доступность прокси-стека не зависит от
    direct-first детекции. Doctor-only (active_claude gate, как GFW-чек) — direct_first.detect()
    делает прямой curl per-domain = сетевой overhead, не для лёгкого /health/watchdog.

    Возвращает {status, detail}: status = ok (все candidate reachable) | info (часть/все через
    прокси, картина) | unknown (direct_first недоступен — import упал). Не бросает.
    Канон: verify-dont-guess (честный TLS-test, переиспользует sys_probe.direct_probe — не
    дублирует #206), srouter-critical-infra-24-7 (direct-домены переживают смерть VPS),
    more-options-better (user direct_domains конфигурируем), zai-direct-no-proxy (z.ai всегда candidate).
    """
    try:
        import direct_first
        det = direct_first.detect()
    except (ImportError, RuntimeError, OSError, ValueError) as exc:
        # ImportError — модуль недоступен; RuntimeError/OSError — сбой detect() (fail-soft).
        _log.info("direct_first недоступен/сбой: %s — check пропущен", exc)
        return {"status": "unknown", "detail": "direct-first detect недоступен — check пропущен"}
    reach = det.get("reachable", [])
    blocked = det.get("blocked", [])
    if reach and not blocked:
        return {"status": "ok", "detail": f"direct-first: {', '.join(reach)} → напрямую (NO_PROXY)"}
    if reach:
        return {"status": "info",
                "detail": f"direct: {', '.join(reach)}; через прокси: {', '.join(blocked)}"}
    if blocked:
        return {"status": "info", "detail": f"direct-first: все candidate через прокси ({', '.join(blocked)})"}
    return {"status": "info", "detail": "direct-first: нет candidate-доменов"}


# Разложение времени того же curl-запроса (observe-only, ноль доп. трафика): код +
# time_connect (TCP до локального прокси) + time_appconnect (TLS через туннель — весь
# путь до таргета) + time_starttransfer (первый байт ответа) + time_total. Watchdog
# пишет это в metrics_store; рост connect_ms = затор локального прокси, рост
# tls_ms = потери/DPI на канале, рост total_ms при стабильном handshake = троттлинг полосы.
_TIMING_WRITE_FORMAT = (
    "%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}"
)


def _timing_from_tokens(tokens, url, kind, rc=None, err=None):
    """timing-dict из токенов curl -w (код уже исключён из tokens[1:]). None-мс за мусор.

    tls_ms = appconnect − connect, ttfb_ms = starttransfer − appconnect; всё в мс,
    кламп ≥ 0. Каждое поле None, если curl его не выдал (частичный провал).
    rc/err (#315 п.5) — exit-код и stderr ЭТОЙ же пробы (ProbeManager.run их уже
    возвращал, но до #315 отбрасывались): сигнатуры отказов #301 (exit 56/35/28 ↔
    xray-мёртв/узел-отказал/узел-висит) протекают в metrics_store без нового запроса.
    """
    def _ms(index):
        try:
            return round(float(tokens[index]) * 1000)
        except (IndexError, TypeError, ValueError):
            return None

    connect_ms, appconnect_ms, starttransfer_ms, total_ms = (
        _ms(1), _ms(2), _ms(3), _ms(4))
    tls_ms = ttfb_ms = None
    if connect_ms is not None and appconnect_ms is not None:
        tls_ms = max(0, appconnect_ms - connect_ms)
    if appconnect_ms is not None and starttransfer_ms is not None:
        ttfb_ms = max(0, starttransfer_ms - appconnect_ms)
    host = None
    try:
        from urllib.parse import urlsplit
        host = urlsplit(url).hostname
    except ValueError:
        host = None
    return {
        "target": host,
        "code": tokens[0] if tokens else None,
        "status": kind,
        "connect_ms": connect_ms,
        "tls_ms": tls_ms,
        "ttfb_ms": ttfb_ms,
        "total_ms": total_ms,
        "rc": rc,
        "err": err,
    }


def _no_proxy_env():
    """env БЕЗ proxy-переменных (паттерн probe_manager.direct_probe, оба регистра) —
    для прямых проб #396: обычные сайты меряются БЕЗ прокси-стека."""
    env = os.environ.copy()
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        env.pop(key, None)
    return env


def _tunnel_target_up(url, head=False, via_proxy=True):
    """Один таргет через прокси (via_proxy=True, дефолт) или МИМО прокси (#396 direct):
    (ok, detail, kind, timing). Живой = сервер ответил HTTP < 500 (sys_probe.tunnel_code_up).
    000/timeout/5xx — не жив. Не бросает.

    kind — структурный дискриминатор провала (канон loose-validator-recurring-leak: не парсим
    его из detail-строки). Один из: ok | timeout | no-response | connection-failed | bad-code |
    upstream-error. #207: upstream-error = HTTP 5xx (сервер ответил через туннель → канал жив,
    но сам вендор лежит); прочие = curl не достучался (сеть/VPS).

    via_proxy=False (#396): curl без `-x` и с env без proxy-переменных (_no_proxy_env) —
    прямой ход: класс «локальный интернет» обязан меряться без прокси-стека, иначе
    деградация туннеля/VPS читалась бы как «сеть плохая».

    head=True (-I) — для измерительных целей мульти-таргетной пробы: тело ответа не качаем
    (корни github/netflix — сотни КБ каждую минуту), фазы connect/tls/ttfb сохраняют смысл
    (TCP+TLS+первый байт идут одинаково). Канарейки решения ходят GET — метод существующей
    серии не меняется.

    timing — dict разложения времени ЭТОГО ЖЕ curl-запроса (connect_ms/tls_ms/ttfb_ms/
    total_ms + target/code/status=kind): watcher пишет его в metrics_store, не делая
    ни одного дополнительного сетевого запроса. None только при sys_probe timeout
    (процесс убит до вывода -w)."""
    cmd = [CURL, "-sS", "-o", "/dev/null"]
    if head:
        cmd.append("-I")
    if via_proxy:
        cmd.extend(["--noproxy", "", "-x", _PROXY])
    cmd += ["--connect-timeout", "4", "--max-time", "8",
            "-w", _TIMING_WRITE_FORMAT, url]
    if via_proxy:
        r = sys_probe.run(cmd, timeout=10)
    else:
        r = sys_probe.run(cmd, timeout=10, env=_no_proxy_env())
    if r.get("timeout"):
        # timing-минимум, не None (#315 round 2 / Codex P2-4): rc/err причины доступны
        # даже когда процесс убит до вывода -w — timeout-класс не терял бы err в metrics.
        # target — hostname по контракту metrics (urlsplit), не полный URL (Codex F2 r3).
        try:
            from urllib.parse import urlsplit
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        return False, "timeout", "timeout", {
            "target": host, "code": "000", "status": "timeout",
            "connect_ms": None, "tls_ms": None, "ttfb_ms": None, "total_ms": None,
            "rc": r.get("rc"), "err": r.get("err"),
        }
    tokens = (r.get("out") or "").strip().split()
    code = tokens[0] if tokens else ""
    # Сначала классифицируем (ok, detail, kind), timing собираем ОДИН раз в конце:
    # иначе kind дублировался бы литералом на каждом выходе и мог разъехаться с
    # timing["status"] незамеченным (metrics_store молча перепишет его в "down").
    if not code:
        ok, detail, kind = False, "no-response", "no-response"
    elif code == "000":
        ok, detail, kind = False, "connection-failed", "connection-failed"
    else:
        try:
            code_int = int(code)
        except ValueError:
            ok, detail, kind = False, f"bad-code {code}", "bad-code"
        else:
            if sys_probe.tunnel_code_up(code_int):
                ok, detail, kind = True, f"HTTP {code}", "ok"
            else:
                ok, detail, kind = False, f"upstream-error HTTP {code}", "upstream-error"
    return ok, detail, kind, _timing_from_tokens(
        tokens, url, kind, rc=r.get("rc"), err=r.get("err"))


def _url_host(url):
    """hostname URL'а для дедупа целей (None если не распарсился — фейл-софт)."""
    try:
        from urllib.parse import urlsplit
        return urlsplit(url).hostname
    except ValueError:
        return None


_ANTHROPIC_EXIT_URL = "https://api.anthropic.com/v1/models"
PGREP = "/usr/bin/pgrep"
PS = "/bin/ps"
# валидный статус-формат: отсеивает мусор «HTTP/200 …» в теле ответа
_HTTP_STATUS_RE = re.compile(r"^HTTP/\d+(?:\.\d)?\s+\d{3}(?: |$)")


def _anthropic_exit_check():
    """Годность exit-выхода для Anthropic (инцидент 2026-10-08) — НЕ живость канала.

    `tunnel_code_up` сознательно считает 403 «живым каналом» (канарейка), из-за чего
    регион-блок читался как «туннель ok», а диагноз увёл на VPS. Здесь наоборот:
    401 authentication_error (без ключа) = exit обслуживается API; 403 без cf-challenge =
    Anthropic не обслуживает этот выход (регион/бан); заголовок `cf-mitigated: challenge` =
    Cloudflare бот-челлендж — проба недостоверна (не регион, канал мог быть годен);
    no-response/timeout/rc≠0 = unknown (живость канала скажут соседние чеки). rc-гейт
    обязателен: CONNECT прокси успевает попасть в stdout и при мёртвом транспорте —
    без гейта «200 established» читался бы как «exit годен» (401/403/5xx при полном
    ответе дают rc=0, значит rc≠0 строго транспортный). Тело/заголовки
    читаются (в отличие от `_tunnel_target_up`, у которого `-o /dev/null`). Не бросает.
    """
    cmd = [CURL, "-sS", "-i", "--connect-timeout", "4", "--max-time", "10",
           "-x", _PROXY, _ANTHROPIC_EXIT_URL]
    r = sys_probe.run(cmd, timeout=12)
    if r.get("timeout"):
        return {"status": "unknown", "detail": "probe timeout"}
    if r.get("rc") not in (0, None):
        return {"status": "unknown",
                "detail": f"no-response (rc={r.get('rc')}, {(r.get('err') or '')[:60]})"}
    out = r.get("out") or ""
    # curl через http-прокси с -i выдаёт СНАЧАЛА ответ CONNECT самого прокси
    # («HTTP/1.1 200 Connection established»), целевой ответ — последним блоком
    # (живой захват 2026-10-08). Берём последний блок с ВАЛИДНЫМ статус-форматом,
    # мусорные «HTTP/200 …» в теле не статусные.
    lines = out.splitlines()
    status_idx = [i for i, ln in enumerate(lines)
                  if _HTTP_STATUS_RE.match(ln.upper())]
    if not status_idx:
        return {"status": "unknown",
                "detail": f"no-response ({(r.get('err') or '')[:60]})"}
    status_line = lines[status_idx[-1]]
    code = next((t for t in status_line.split()[1:]
                 if t.isdigit() and len(t) == 3), "")
    after = lines[status_idx[-1] + 1:]
    try:
        blank = after.index("")
    except ValueError:
        blank = len(after)
    headers_lf = "\n".join(after[:blank]).lower()
    body = "\n".join(after[blank + 1:])
    if not code:
        return {"status": "unknown",
                "detail": f"no-response ({(r.get('err') or '')[:60]})"}
    if "cf-mitigated: challenge" in headers_lf:
        return {"status": "warn",
                "detail": "Cloudflare bot-challenge — проба недостоверна (не регион)"}
    if code == "401":
        return {"status": "ok",
                "detail": "exit годен (401 authentication_error — API обслуживает выход)"}
    if code == "403":
        return {"status": "warn",
                "detail": f"Anthropic не обслуживает exit (регион/бан): HTTP 403 {body[:80]}"}
    if code.startswith("5"):
        return {"status": "warn",
                "detail": f"upstream 5xx (HTTP {code}) — вендор, не маршрут"}
    return {"status": "ok", "detail": f"exit годен (HTTP {code})"}


def _etime_to_seconds(text):
    """ps -o etime= → секунды (формат [[dd-]hh:]mm:ss); None если не распознано. Не бросает.

    etime выбран вместо lstart= осознанно: lstart локале-зависим («ср 7 окт 13:45»),
    etime — фиксированный цифровой формат.
    """
    try:
        raw = (text or "").strip()
        if not raw:
            return None
        days = 0
        if "-" in raw:
            days_part, _, raw = raw.partition("-")
            days = int(days_part)
        parts = [int(p) for p in raw.split(":")]
        if len(parts) == 2:
            hours, minutes, seconds = 0, parts[0], parts[1]
        elif len(parts) == 3:
            hours, minutes, seconds = parts
        else:
            return None
        return days * 86400 + hours * 3600 + minutes * 60 + seconds
    except (ValueError, AttributeError):
        return None


def _xray_config_freshness_check():
    """Конфиг xray новее процесса = рестарт не применён (инцидент 2026-10-08: whitelist
    с claude.ai лежал на диске, боевой процесс гонял всё по старому конфигу в direct;
    никто этого не видел). mtime config vs возраст процесса (etime, не lstart — локаль).
    warn-чек, не driver: живость канала — пробы портов/туннеля. Не бросает.
    """
    try:
        # NB: sync-чек читает замороженную health._XRAY_CONFIG_PATH, здесь — живой
        # local_state_xray.XRAY_CONFIG_PATH; в проде равны, но патч-поинты разные
        cfg_mtime = Path(local_state_xray.XRAY_CONFIG_PATH).stat().st_mtime
    except OSError as exc:
        return {"status": "unknown", "detail": f"конфиг недоступен: {exc}"}
    r = sys_probe.run([PGREP, "-x", "xray"], timeout=5)
    pids = [p for p in (r.get("out") or "").split() if p.isdigit()]
    if not pids:
        return {"status": "unknown", "detail": "процесс xray не найден"}
    now = time.time()
    worst_secs = None  # самый СТАРЫЙ процесс: если конфиг новее даже его — точно не применён
    for pid in pids:
        rp = sys_probe.run([PS, "-p", pid, "-o", "etime="], timeout=5)
        secs = _etime_to_seconds(rp.get("out"))
        if secs is not None and (worst_secs is None or secs > worst_secs):
            worst_secs = secs
    if worst_secs is None:
        return {"status": "unknown", "detail": "etime не распознан"}
    if cfg_mtime > now - worst_secs:
        delta_min = max(1, int((cfg_mtime - (now - worst_secs)) // 60))
        return {"status": "warn",
                "detail": f"конфиг xray новее процесса (~{delta_min} мин) — рестарт не применён: "
                          "маршруты на диске ≠ маршруты в работающем процессе"}
    return {"status": "ok", "detail": "конфиг не новее процесса (рестарт применён)"}


def _tunnel_up(extra_targets=None):
    """Реальный туннель жив? curl через прокси к TUNNEL_TARGETS (ровно как probe_tunnel).

    Бьём ДВА таргета (Anthropic + OpenAI), up = первый OR второй — та же избыточность, что у
    probe_tunnel: origin-5xx одного вендора (сам вендор лежит, но канал жив) НЕ читается как
    «туннель упал», иначе watchdog поднимет ложную тревогу (issue #82). Единая семантика 5xx=down
    сохраняется, но применяется per-target, а решение — по обоим.
    НЕ блокируется PF — прокси-трафик через loopback, PF режет только en*/ppp*.
    #207: если ВСЕ таргеты дали HTTP 5xx (kind=="upstream-error" — сервер ответил через туннель,
    значит канал жив, но сами вендоры лежат) → detail = «vendor outage», is_vendor_outage=True.
    Это различает HTTP-level vendor-down от network/VPS-death (timeout/connection-failed/...).

    extra_targets — измерительные цели мульти-таргетной пробы (probes.metrics_targets):
    зондируются ВМЕСТЕ с канарейками (параллельно, ThreadPool — 9 последовательных curl
    по ≤10с не влезают в 20-с тик), пишутся в metrics-серию (timings), но на РЕШЕНИЕ не
    влияют: лежащий netflix — вендор, не «туннель упал». Канарейки ходят GET, extras —
    HEAD (тело ответа не качаем).

    Возвращает (ok, detail, is_vendor_outage, timings). is_vendor_outage — структурный
    сигнал (не parse detail-строки), consumer'ы (check_all → _print_report) читают его, а не
    подстроку. timings — список timing-диктов по ВСЕМ прозондированным целям в порядке
    (канарейки, затем extras без дублей); timings[0] — стабильная канареечная серия для
    тренда metrics_store (замер всегда по одному и тому же таргету). Список/None/дикт —
    consumer'ы (_record_watchdog_metrics) принимают все три формы (обратная совместимость
    моков/старых вызовов).
    """
    canaries = [str(u) for u in _health_facade.TUNNEL_TARGETS]
    if not canaries:
        return False, "no tunnel targets", False, None
    extras = []
    # дедуп по ХОСТУ, не по строке URL: "https://api.anthropic.com" (без слэша) — та же
    # цель, что канарейка; строковый дедуп пропустил бы HEAD-дубль в канареечную серию (PR #378)
    seen = {h for h in (_url_host(u) for u in canaries) if h}
    for url in extra_targets or []:
        if isinstance(url, str):
            host = _url_host(url)
            if host and host not in seen:
                seen.add(host)
                extras.append(url)
    urls = canaries + extras
    head_set = set(extras)
    with ThreadPoolExecutor(max_workers=min(len(urls), 8)) as pool:
        results = list(pool.map(lambda u: _tunnel_target_up(u, head=u in head_set), urls))
    timings = [timing for (_, _, _, timing) in results]

    details, kinds = [], []
    for ok, detail, kind, _timing in results[:len(canaries)]:
        if ok:
            return True, detail, False, timings  # любой живой канарейк = туннель жив
        details.append(detail)
        kinds.append(kind)
    # ни одна канарейка не ответила живым HTTP < 500 → туннель/прокси down.
    # #207: vendor outage = ВСЕ kind'и upstream-error (HTTP 5xx, канал жив). Структурный
    # дискриминатор по kind, не parse detail-строки (канон loose-validator-recurring-leak).
    is_vendor_outage = all(k == "upstream-error" for k in kinds)
    if is_vendor_outage:
        return False, f"{VENDOR_OUTAGE_MARKER} — оба вендора лежат, канал жив ({'; '.join(details)})", True, timings
    # #362 п.2: одинаковый отказ обеих канареек не дублируется — «connection-failed;
    # connection-failed» в пуше читается как шум; цифры окна добавляет check_all (гейт #362).
    if len(details) > 1 and len(set(details)) == 1:
        return False, f"{details[0]} (оба таргета)", False, timings
    return False, "; ".join(details), False, timings


# ============================ #418: туннель-доставка (GFW-канарейка через прокси) ============================
# Инцидент 2026-10-11: adopted-конфиг xray терял whitelist→reality-out, всё уходило direct,
# а доктор зеленел: канарейки _tunnel_up (api.anthropic.com) доступны и НАПРЯМУЮ — их 403
# region-блок читался tunnel_code_up как «живой канал» (туннель ok 18/64 за 10м). Дискриминатор
# класса «туннель не используется»: домен, гарантированно мёртвый напрямую (github.com — резку
# подтверждает GFW per-domain), через прокси. Жив → туннель доставляет. Мёртв при подтверждённой
# резке и живых канарейках → «туннель не доставляет» (обход whitelist/смерть Reality) — driver.
_TUNNEL_DELIVERY_URL = "https://github.com/"

# Пассажиры туннеля в detail доставки (2026-10-29, ChatGPT-инцидент): приложение-пробы
# зелёные (локальная нога «app → 10808» жива), а лежат ВСЕ whitelist-домены за reality-out —
# красная канарейка github не называет, КТО ещё лег, и в шумном выводе доктор-строка не
# связывается с «ChatGPT.app сломался». Показываем пассажиров routing.active.
_TUNNEL_PASSENGERS_MAX = 5


def _tunnel_passengers(path=None):
    """Домены-пассажиры туннеля из routing.active (без канарейки github.com). Не бросает.

    local_state.load_state fail-soft; берём только «domain:»-записи (ip: — не домены),
    дедуп в порядке объявления; битый state / мусор → [].
    """
    state = local_state.load_state(path)
    entries = (state.get("routing") or {}).get("active")
    if not isinstance(entries, list):
        return []
    domains = []
    for entry in entries:
        if not isinstance(entry, str) or not entry.startswith("domain:"):
            continue
        domain = entry[len("domain:"):].strip()
        if domain and domain != "github.com" and domain not in domains:
            domains.append(domain)
    return domains


def _tunnel_delivery_check(gfw_status):
    """GFW-канарейка github через прокси — доказательство, что туннель ДЕЙСТВИТЕЛЬНО доставляет.

    Канарейки _tunnel_up ходят на домены, доступные и напрямую (anthropic/openai) — их ответ
    не различает «выход через VPS» от «xray шлёт direct» (#418). github.com напрямую резан
    GFW (подтверждение — _gfw_domain_check, статус "gfw") → его живость ЧЕРЕЗ прокси возможна
    только через туннель. Вызов _tunnel_target_up через фасад — канон
    moving-caller-inverts-mock-ownership.

    gfw_status — статус GFW per-domain пробы ("gfw" = github режется напрямую; прочее — резка
    не подтверждена, дискриминатор несостоятелен).

    Возвращает {status, detail}:
      ok   — github через прокси жив (туннель доставляет);
      down — github через прокси мёртв ПРИ подтверждённой GFW-резке (туннель не доставляет);
      info — резка не подтверждена (github напрямую открыт / контроль недоступен — не различить)
             или github-direct on (github через прокси = тот же direct — туннель не проверяется).
    Не бросает (probe-канон).
    """
    if _health_facade._github_direct_split_check().get("direct"):
        # github-direct on: правило _srouter_github шлёт github в direct ВЫШЕ managed — канарейка
        # «через прокси» ходит тем же direct (инцидент 2026-11-22: «смерть Reality» при живом туннеле).
        return {"status": "info",
                "detail": "github-direct on: github через прокси идёт напрямую — канарейка туннель не "
                          "проверяет (вернуть github в туннель: `srouter github-direct off`)"}
    ok, detail, kind, _timing = _health_facade._tunnel_target_up(_TUNNEL_DELIVERY_URL, head=True)
    if ok:
        return {"status": "ok",
                "detail": "туннель доставляет: github.com через прокси жив "
                          "(напрямую резан GFW — жив только через туннель)"}
    if gfw_status == "gfw":
        detail = (f"туннель не доставляет: github.com через прокси мёртв ({kind}), "
                  f"при этом напрямую резан GFW — трафик туннеля не идёт "
                  f"(обход whitelist/смерть Reality); канарейкам на direct-доступных "
                  f"доменах верить нельзя")
        # Пассажиры: их смерть здесь доказана (driver-down при подтверждённой резке) —
        # перечисляем, чтобы сразу было видно, какие приложения легли тем же рейсом.
        passengers = _health_facade._tunnel_passengers()
        if passengers:
            shown = passengers[:_TUNNEL_PASSENGERS_MAX]
            extra = len(passengers) - len(shown)
            detail += (f"; пассажиры туннеля легли: {', '.join(shown)}"
                       + (f" …+{extra} ещё" if extra > 0 else ""))
        return {"status": "down", "detail": detail}
    return {"status": "info",
            "detail": f"github.com через прокси недоступен ({kind}), но GFW-резка напрямую "
                      f"не подтверждена — не дискриминирует (github сам лежит / direct открыт)"}


# ============================ #396: классы проб direct/bulk ============================
def _github_direct_split_check():
    """Куда сейчас ходит github (github-direct on/off) — картина для doctor, info-only.

    Имя с суффиксом _split_ (#427): в health.py два star-import'а (health_probes, потом
    health_devworkflow) — прежнее имя _github_direct_check было и здесь, и в
    health_devworkflow, и последний импорт перетирал ЭТУ функцию: строка doctor
    «github-direct (путь github)» печатала текст чужого чека (#199), а не путь github.

    Read-only чтение рабочего конфига (github_direct_status). unknown = конфиг не читается
    или разделение ещё не выполнено (команда `srouter github-direct on` не звалась).
    Не бросает (probe-канон).
    """
    st = local_state_routing.github_direct_status()
    if not st.get("ok"):
        return {"status": "unknown", "detail": "github-direct: конфиг не читается"}
    if not st.get("split"):
        return {"status": "unknown",
                "detail": "github-direct: разделение не выполнено (запусти `srouter github-direct on`)"}
    path = "напрямую (режим on)" if st.get("direct") else "через туннель (режим off)"
    return {"status": "info", "direct": bool(st.get("direct")),
            "detail": f"github ходит {path}"}


# ============================ #456: github при GFW-окнах — socks5h-фоллбек ============================
# Инцидент 2026-11-05: direct TLS github мёртв (окно), ретрай socks5h умер в ту же минуту
# («Empty reply»), через минуты тот же путь — 200 за 2.6s. Окна флапают: из одной неудачи
# нельзя выводить «socks тоже мёртв». Проверяем ОБА пути явно и отдаём готовую команду ретрая —
# предсказуемый фоллбек-протокол вместо слепых direct-проб. Автодеградацию НЕ делаем (фаза 2
# #422 — только после ручной валидации, roadmap-политика).

try:
    from dashboard_common import SOCKS_PROXY_URL as _SOCKS_PROXY  # socks5h://127.0.0.1:10808
except (ImportError, SystemExit) as exc:  # noqa: BLE001 — канон git_proxy/health_constants guard
    _log.info("dashboard_common недоступен (%s: %s) — github-фоллбек на fallback-константе",
              type(exc).__name__, exc)
    _SOCKS_PROXY = "socks5h://127.0.0.1:10808"  # canonical-fallback-port


def _github_socks_probe(host):
    """Проба github через xray SOCKS5 (_SOCKS_PROXY) — та же дверь, что git -c http.proxy=… (#456).

    Обёртка над sys_probe.socks_probe по образцу _direct_domain_probe (базовый слой в
    probe_manager — один curl-парсер, не дублировать). Дверь пробы = дверь ретрая: privoxy 8118
    НЕ подходит (может лежать при живом socks — независимые службы). Контракт тот же:
    {"reachable": bool, "kind": str}. Не бросает (probe-канон).
    """
    return sys_probe.socks_probe(host, proxy_url=_SOCKS_PROXY)


def _github_fallback_check():
    """Живой вердикт «какой путь до github работает СЕЙЧАС» + готовая команда ретрая (#456).

    Матрица direct × socks5h (обе пробы всегда — живой путь помечается рабочим):
      ok      — direct отвечает: git clone/push/fetch напрямую (путь рабочий); socks мёртв →
                пометка «туннель деградировал» (FYI — туннель-стек, зона doctor);
      warn    — direct мёртв (GFW-окно), socks5h жив → готовая команда ретрая + совет
                мгновенного ретрая (окна флапают, ретраи дёшевы);
      down    — оба пути мёртвы → подождать минуты; ретрай той же команды дёшев (окна короткие);
      unknown — мусор от проб (не dict).
    Обе пробы — на один хост: путь пробы = путь git-ретрая (канарейка #418, github.com).
    github-direct on: socks5h 10808 для github — тот же direct (правило _srouter_github выше
    managed), второго пути нет → socks-пробу не зовём; direct мёртв → down + `srouter github-direct off`.
    Ретрай — urlmatch-ключом: generic http.proxy перекрыт managed http.https://github.com.proxy.
    Не бросает (probe-канон).
    """
    host = "github.com"
    direct = _health_facade._direct_domain_probe(host)
    split_direct = bool(_health_facade._github_direct_split_check().get("direct"))
    socks = {} if split_direct else _health_facade._github_socks_probe(host)
    if not isinstance(direct, dict) or not isinstance(socks, dict):
        return {"status": "unknown", "detail": "github-fallback: пробы вернули мусор (не dict)"}
    d_kind, s_kind = direct.get("kind"), socks.get("kind")
    if split_direct:
        if direct.get("reachable"):
            return {"status": "ok",
                    "detail": f"direct github.com жив ({d_kind}) — git работай как есть "
                              f"(github-direct on: socks5h 10808 для github — тот же direct)"}
        return {"status": "down", "retry_cmd": "srouter github-direct off",
                "detail": f"direct мёртв ({d_kind} — GFW-окно); github-direct on: socks5h 10808 для "
                          f"github — тот же direct, ретрай через него бесполезен — верни github в туннель"}
    retry_cmd = f"git -c http.https://github.com.proxy={_SOCKS_PROXY} clone|push|fetch"
    if direct.get("reachable"):
        if socks.get("reachable"):
            return {"status": "ok",
                    "detail": f"оба пути живы (direct {d_kind}; socks5h {s_kind}) — git "
                              f"clone/push/fetch работай напрямую (путь рабочий)"}
        return {"status": "ok",
                "detail": f"direct github.com жив ({d_kind}) — git работай напрямую (путь рабочий); "
                          f"socks5h-туннель сейчас мёртв ({s_kind}) — туннель-стек деградировал "
                          f"(картина: `srouter doctor`)"}
    if socks.get("reachable"):
        return {"status": "warn", "retry_cmd": retry_cmd,
                "detail": f"direct мёртв ({d_kind} — GFW-окно), socks5h жив ({s_kind}) — git ретрай "
                          f"через туннель СЕЙЧАС: окна флапают, ретраи дёшевы; из одной неудачи "
                          f"не выводи «socks тоже мёртв» (#456)"}
    return {"status": "down", "retry_cmd": retry_cmd,
            "detail": f"оба пути мёртвы (direct {d_kind}; socks5h {s_kind}) — окно накрыло direct и "
                      f"туннель; подожди 5–10 мин и повтори `srouter github-direct check`, ретрай "
                      f"команды ниже тоже дёшев — окна короткие"}



# Дыра #396: все события metrics.jsonl шли через прокси-стек — «локальный интернет» не
# измерялся, а обрывы/залипания посреди ПЕРЕДАЧИ (gh весь день, Forge на скачивании
# компоненты: TLS-reset; privoxy 8118 принял, апстрим молчит без таймаута) не видел ни
# один класс: handshake-проба 4с обрыва передачи не видит в принципе.

DIRECT_PROBE_URLS = ("https://www.baidu.com/", "https://github.com/")

# Объёмная проба: 256 КиБ с cloudflare speed (тот же проверенный эндпоинт, что
# probes.throughput_targets в local_state — не заводим новый). --speed-limit/--speed-time —
# нативная ловушка stall: <2 КиБ/с в течение 8с → curl сам рвёт с rc 28 (bytes_dl > 0).
_BULK_DEFAULT_URL = "https://speed.cloudflare.com/__down?bytes=262144"
_BULK_EXPECTED_BYTES = 262144
_BULK_WRITE_FORMAT = _TIMING_WRITE_FORMAT + " %{size_download} %{speed_download} %{time_namelookup}"
_BULK_RESET_RCS = (56, 35, 52, 18)  # #301: 56=recv-reset посреди передачи, 18=partial


def _bulk_status(rc, code, bytes_dl, expected_bytes):
    """Чистый маппинг исхода bulk-пробы → статус события (не бросает).

    ok = rc 0 + HTTP < 500 + скачано ≥90% ожидаемого (недокачанное «ok» — обрыв без
    явного rc, не здоровье). upstream-error = 5xx (вендор/CDN ответил — канал жив).
    reset = rc 56/35/52/18 (обрыв передачи — класс Forge/gh). stalled = rc 28 при
    bytes_dl > 0 (байты перестали течь при живом сокете). timeout = rc 28 при 0 байт
    (не стартовало — в т.ч. залипший privoxy, класс «принял и молчит»).
    """
    try:
        rc = int(rc)
    except (TypeError, ValueError):
        return "connection-failed"
    if rc == 0:
        try:
            code_int = int(code)
        except (TypeError, ValueError):
            return "connection-failed"
        if not sys_probe.tunnel_code_up(code_int):
            return "upstream-error"
        try:
            if expected_bytes and isinstance(bytes_dl, int) and bytes_dl < 0.9 * expected_bytes:
                return "connection-failed"
        except (TypeError, ValueError):
            pass
        return "ok"
    if rc in _BULK_RESET_RCS:
        return "reset"
    if rc == 28:
        return "stalled" if isinstance(bytes_dl, int) and bytes_dl > 0 else "timeout"
    return "connection-failed"


def _bulk_probe(url=None, expected_bytes=None, *, proxy=_PROXY):
    """Объёмная проба туннеля (#396): скачать ~256 КиБ через прокси, поймать обрыв/залипание.

    Отвечает на класс отказов, невидимый handshake-пробам: reset посреди передачи
    (rc 56, Forge/gh) и stall (байты перестали течь — privoxy принял, апстрим молчит).
    Ловушка stall нативная (curl --speed-limit/--speed-time), без своего reader-цикла.

    timing-dict с kind="bulk", bytes_dl, kibs (KB/s, speed_download/1024). Не бросает.
    """
    url = url or _BULK_DEFAULT_URL
    expected = expected_bytes or _BULK_EXPECTED_BYTES
    cmd = [CURL, "-q", "-g", "-sS", "-o", "/dev/null",
           "-x", proxy, "--noproxy", "" if proxy else "*",
           "--max-filesize", str(expected), "--range", f"0-{expected - 1}",
           "--connect-timeout", "4", "--max-time", "15",
           "--speed-limit", "2048", "--speed-time", "8",
           "-w", _BULK_WRITE_FORMAT, url]
    r = sys_probe.run(cmd, timeout=17)
    host = _url_host(url)
    if r.get("timeout"):
        # убит sys_probe до вывода -w: bytes не знает никто → фиксируем сам факт
        return {"target": host, "code": "000", "status": "timeout", "kind": "bulk",
                "connect_ms": None, "tls_ms": None, "ttfb_ms": None, "total_ms": None,
                "bytes_dl": None, "kibs": None, "rc": r.get("rc"), "err": r.get("err")}
    tokens = (r.get("out") or "").strip().split()
    code = tokens[0] if tokens else "000"
    try:
        bytes_dl = int(tokens[5])
    except (IndexError, TypeError, ValueError):
        bytes_dl = None
    try:
        speed = float(tokens[6])
    except (IndexError, TypeError, ValueError):
        speed = None
    raw_rc = r.get("rc")  # None = процесс не создан (OSError-ветка run()) → connection-failed ниже
    try:
        rc = int(raw_rc) if raw_rc is not None else None
    except (TypeError, ValueError):
        rc = None
    status = _bulk_status(rc, code, bytes_dl, expected)
    timing = _timing_from_tokens(tokens, url, status, rc=r.get("rc"), err=r.get("err"))
    for key, index in (("first_ms", 3), ("dns_ms", 7)):
        try:
            timing[key] = round(float(tokens[index]) * 1000)
        except (IndexError, ValueError, OverflowError):
            timing[key] = None
    if url.lower().startswith("http://"):
        # No appconnect for plain HTTP. Count from TCP connect instead.
        timing["tls_ms"] = None
        if timing["first_ms"] and timing["connect_ms"] is not None:
            timing["ttfb_ms"] = max(0, timing["first_ms"] - timing["connect_ms"])
    if not timing["first_ms"]:
        timing["ttfb_ms"] = None
    timing["kind"] = "bulk"
    timing["bytes_dl"] = bytes_dl
    timing["kibs"] = round(speed / 1024.0, 1) if speed is not None else None
    return timing


def _direct_up(extra_targets=None):
    """Локальный интернет жив? curl МИМО прокси (env без proxy-vars, #396) к DIRECT_PROBE_URLS.

    ok = ЛЮБАЯ цель ответила HTTP < 500 (OR-семантика канареек _tunnel_up: провал одной
    GFW-нервной цели не читается «интернета нет» — это видно per-target в таблице).
    extra_targets — замена дефолта (probes.metrics_direct_targets из local.json).
    Возвращает (ok, detail, timings); каждый timing с kind="direct" (метка класса —
    единственный дискриминатор для consumer'ов, не хост). Не бросает.
    """
    urls = [str(u) for u in (extra_targets or DIRECT_PROBE_URLS)]
    if not urls:
        return False, "no direct targets", None
    with ThreadPoolExecutor(max_workers=min(len(urls), 8)) as pool:
        results = list(pool.map(
            lambda u: _tunnel_target_up(u, head=True, via_proxy=False), urls))
    timings = []
    for (_, _, _, timing) in results:
        if isinstance(timing, dict):
            timing["kind"] = "direct"
        timings.append(timing)
    oks = [(ok, detail) for (ok, detail, _, _) in results]
    if any(ok for ok, _ in oks):
        return True, next(detail for ok, detail in oks if ok), timings
    return False, "; ".join(detail for _, detail in oks), timings


# ============================ #203: активный сетевой интерфейс/маршрут (нет сети vs VPS мёртв) ============================
# Эпик #201 ситуация 1: doctor не различал «нет сети вообще» (Wi-Fi/eth выкл, нет default route)
# от «VPS мёртв». _upstream_vps_reachable (#196) делает TCP-probe до VPS → при отсутствии сети
# TCP тоже timeout → ложно «VPS мёртв». Этот чек — ПЕРВЫЙ в каскаде (нет сети → VPS → локальный
# прокси → ...), перехватывает «нет сети» ДО VPS-probe, чтобы doctor сказал точную причину.
# Канон: verify-dont-guess (прямая причина — маршрут/интерфейс), probe-semantics-from-primary-source
# (man route + эмпирика: rc!=0 + "not in table" = нет default route), sys_probe #35 (no-hidden-magic).

# IPv4 loopback-префикс — inet 127.x.x.x отбрасываем (это не внешний путь). Не urlsplit/ipaddress:
# ifconfig отдаёт CIDR-суффиксом ('inet 127.0.0.1'), host-часть сравниваем как строку (как
# node_selector._route_iface_from_output — раздел ':', первый токен). Маркер primary-source-loopback.
_LOOPBACK_INET_PREFIX = "127."


def _route_default_interface():
    """Имя интерфейса default route из `route -n get default`, или '' если default route'а нет.

    Переиспользует парсинг 'interface:' канона node_selector._route_iface_from_output (один формат
    macOS `route get`, один источник). Эмпирика (verify): default route есть → rc=0 + 'interface: en0';
    нет → rc!=0 (man route: 'not in table'). timeout/сбой запуска route — не таймаут сети (как
    sys_probe.run контракт), трактуется как «default route неприменим» → ''. Не бросает.
    """
    try:
        raw = sys_probe.run([ROUTE, "-n", "get", "default"], timeout=3) or {}
    except (OSError, subprocess.SubprocessError) as exc:
        _log.debug("route -n get default: сбой запуска (%s) — default route неприменим", exc)
        return ""
    if raw.get("timeout") or raw.get("rc") != 0:
        return ""
    out = raw.get("out") or ""
    for line in out.splitlines():
        key, sep, value = line.strip().partition(":")
        if sep and key.strip().lower() == "interface":
            return (value.strip().split() or [""])[0]
    return ""


def _inet_interface():
    """Имя первого интерфейса с inet (не loopback) из `ifconfig`, или '' если такого нет.

    Второй эшелон детекта: route сброшен/кэш протух, но физический iface ещё держит inet → сеть
    активна. Парсим ifconfig построчно: блок интерфейса = 'name: flags=...', затем '\tinet <ip>'.
    Отбрасываем loopback (127.x — _LOOPBACK_INET_PREFIX) — он есть всегда, не доказывает внешний
    путь. Эмпирика (verify, ifconfig на macOS): en0 + 'inet 192.168.1.17' → внешний; lo0 + inet
    127.0.0.1 → loopback (отбрасываем); awdl0 active без inet → не считает (нет IPv4). Не бросает.
    """
    try:
        raw = sys_probe.run([IFCONFIG], timeout=3) or {}
    except (OSError, subprocess.SubprocessError) as exc:
        _log.debug("ifconfig: сбой запуска (%s) — inet-интерфейс неприменим", exc)
        return ""
    if raw.get("timeout"):
        return ""
    cur_iface = ""
    for line in (raw.get("out") or "").splitlines():
        stripped = line.strip()
        # Заголовок блока интерфейса: 'en0: flags=...' — имя до ':' в начале непустой строки без \t.
        if stripped and not line.startswith("\t") and ":" in stripped:
            cur_iface = stripped.split(":", 1)[0].strip()
            continue
        # '\tinet <ip> netmask ...' — IPv4-адрес текущего iface.
        if stripped.startswith("inet ") and cur_iface:
            ip = stripped.split()[1] if len(stripped.split()) > 1 else ""
            if ip and not ip.startswith(_LOOPBACK_INET_PREFIX):
                return cur_iface
    return ""


def _network_interface_up():
    """Есть ли активный сетевой путь наружу (default route ИЛИ iface с inet не-loopback).

    Каскад эпика #201, ситуация 1: «нет сети» vs «VPS мёртв». Проверяется ПЕРВЫМ (до
    _upstream_vps_reachable #196), чтобы отсутствие интернета не читалось как «VPS мёртв»
    (TCP-probe до VPS при мёртвой сети тоже timeout → ложный диагноз).

    Два эшелона (канон verify-dont-guess — прямая причина):
      1. route -n get default → interface: есть default route (как node_selector._route_iface_from_output);
      2. ifconfig → iface с inet (не loopback) — маршрут сброшен, но iface ещё держит адрес.
    up = ЭШЕЛОН 1 ИЛИ ЭШЕЛОН 2. Оба пусты → нет сети.

    Возвращает {up: bool, detail}:
      up=True   — сеть активна (detail: через какой iface/route);
      up=False  — нет сети (detail: «нет активного интерфейса/маршрута — подключи интернет»).
    Не бросает (probe-канон, как _upstream_vps_reachable/_port_up).
    """
    iface = _health_facade._route_default_interface()
    if iface:
        return {"up": True, "iface": iface, "detail": f"сеть активна: default route через {iface}"}
    inet_iface = _inet_interface()
    if inet_iface:
        return {"up": True, "detail": f"сеть активна: интерфейс {inet_iface} с IP (default route отсутствует)"}
    return {"up": False,
            "detail": "нет активного сетевого интерфейса/маршрута — подключи интернет (Wi-Fi/eth)"}


# #205: тестовый домен для DNS-резолва. Стабильный, widely-resolved, не GFW-target (как
# TUNNEL_TARGETS). НЕ endpoint_host узла: endpoint может быть IP (Reality), и резолв IP не
# проверит DNS-стек — нужен именно домен. Канон: verify-dont-guess (прямая причина — resolve).
DNS_PROBE_HOST = "github.com"


def _resolve_host(host):
    """socket.getaddrinfo обёртка для тестируемости (mock по имени на модуле health).

    Возвращает True если резолв дал хотя бы один адрес, False при gaierror/OSError. Не бросает.
    getaddrinfo не принимает timeout kwarg — резолв bounded системным resolver timeout (на macOS
    через mDNSResponder обычно <1с). Обёртка (а не socket напрямую) даёт детерминированный mock в
    тестах, как _mock_vps_tcp подменяет sys_probe.port_open (канон no-hidden-magic).
    """
    try:
        socket.getaddrinfo(host, 443)
        return True
    except OSError as exc:
        # socket.gaierror (NXDOMAIN/резолвер недоступен) — подкласс OSError (verify).
        _log.debug("resolve %s: %s — DNS не резолвит", host, exc)
        return False


def _dns_up():
    """DNS-стек резолвит домены? Каскад эпика #201 ситуация #4, МЕЖДУ #203 (нет сети) и #196 (VPS).

    _upstream_vps_reachable (#196) зовёт sys_probe.port_open → socket.create_connection, которая
    САМА резолвит hostname endpoint'а. При сломанном DNS (упал dnsmasq/resolver) resolve падает с
    gaierror → port_open=False → ложно «VPS мёртв». Этот чек = socket.getaddrinfo тестового домена
    (НЕ endpoint: Reality-IP резолв не проверит DNS). Проверяется ПОСЛЕ #203 (сеть есть) и ДО #196
    (VPS), чтобы сломанный резолв не маскировался в «VPS мёртв»: gaierror ≠ VPS-смерть. Канон:
    verify-dont-guess (прямая причина — resolve-ошибка), probe-semantics-from-primary-source
    (getaddrinfo NXDOMAIN → socket.gaierror, подкласс OSError — подтверждено эмпирически).

    Возвращает {up: bool, detail}:
      up=True   — домен отрезолвился (DNS работает);
      up=False  — getaddrinfo gaierror/timeout — DNS не резолвит (проверь dnsmasq/resolver).
    Не бросает (probe-канон, как _network_interface_up/_upstream_vps_reachable).
    """
    if _health_facade._resolve_host(DNS_PROBE_HOST):
        return {"up": True, "detail": f"DNS резолвит: {DNS_PROBE_HOST} (резолвер работает)"}
    return {"up": False,
            "detail": f"DNS не резолвит {DNS_PROBE_HOST} — проверь dnsmasq/resolver "
                      f"(домены не разрешаются)"}


# #194: прямой TCP-probe до upstream VPS endpoint (минуя прокси). socket.create_connection
# НЕ знает про HTTP_PROXY/HTTPS_PROXY env — это голый TCP до host:port, в обход privoxy/xray.
# timeout подобран > connect-timeout curl-туннеля (4с) — probe должен ответить быстрее, чем
# _tunnel_up сдаться, чтобы различение «VPS мёртв» vs «локальный прокси упал» было осмысленным.
VPS_TCP_PROBE_TIMEOUT = 3.0

# Инцидент 2026-10-19: статический host-маршрут 85.136.181.198 → 192.168.1.1 пережил смену сети
# (gw исчез, Mac переехал на хотспот) → connect() падал МГНОВЕННО (EADDRNOTAVAIL), весь голый путь
# к VPS был чёрной дырой (включая socks5-прокси Telegram-клиента), а generic-вердикт «VPS мёртв?
# заплачен/запущен?» уводил не туда. Отказ быстрее instant-порога = локальный стек (маршрут),
# не сеть → probe спрашивает route get и называет маршрут с рецептом.
VPS_TCP_PROBE_INSTANT_MAX = 0.5

# TEST-NET 203.0.113.0/24 (RFC 5737) placeholder-детектор = canonical local_state._is_testnet_placeholder
# (единый источник правды, #200). PR #196 ввёл здесь собственный inline-предикат без octet-валидации
# → drift с canonical на 203.0.113.300/abc/-1 (post-review #198, cycle-review high-confirmed, канон
# loose-validator-recurring-leak). Делегируем canonical: doctor и apply/compare судят об endpoint-плейсхолдере
# одинаково. Прямой TCP-probe до 203.0.113.x ничего не доказывает (пакеты уходят в никуда) — детект ДО пробы.


def _vps_endpoint(node):
    """(host, port) VPS-endpoint из узла. port из node['port'], default 443 (Reality на TLS).

    Источник порта = тот же, что gen_xray_config._safe_port(node.get('port'), default=443): единый
    контракт порта узла (канон — единый источник). host = endpoint_host (не route_ip: route_ip —
    рабочий IP из xray/resolve, может расходиться; endpoint_host = то, что пользователь настроил).
    Возвращает (host, port) или (None, None) если узла/хоста нет / хост невалиден. Не бросает.
    """
    if not isinstance(node, dict):
        return None, None
    host = node.get("endpoint_host")
    if not isinstance(host, str) or not host or not local_state._is_valid_host(host):
        return None, None
    raw_port = node.get("port")  # ключа port у узла может не быть — дефолт как у _safe_port
    try:
        port = int(raw_port) if raw_port is not None else 443
    except (TypeError, ValueError):
        port = 443  # как gen_xray_config._safe_port default — Reality на TLS 443
    if not (1 <= port <= 65535):
        port = 443
    return host, port


def _parse_route_get(text):
    """(gateway, interface) из вывода `route -n get <ip>`. (None, None) если поля нет/не строка."""
    if not isinstance(text, str):
        return None, None
    gw_m = re.search(r"gateway:\s*(\S+)", text)
    if_m = re.search(r"interface:\s*(\S+)", text)
    return (gw_m.group(1) if gw_m else None, if_m.group(1) if if_m else None)


def _route_gateway_out_of_subnet(gateway, iface_addr):
    """True = шлюз маршрута вне /24 адреса интерфейса (протухший после смены сети).

    /24-эвристика (хотспот /28 и ppp /32 укладываются: шлюз той же сети) — потолок: при ложном
    негативе на нестандартной маске заменить на разбор ifconfig netmask. Пустой адрес интерфейса
    = маршруту некуда ходить. IPv6-шлюз для IPv4-эндпоинта не флагаем (link-local норма).
    """
    if not gateway or not isinstance(gateway, str) or ":" in gateway:
        return False
    if not iface_addr:
        return True
    return gateway.split(".")[:3] != iface_addr.split(".")[:3]


def _stale_route_cause(host):
    """Причина «мгновенного отказа» — протухший host-маршрут: строка-рецепт или None. Не бросает.

    sys_probe.run (список аргументов, абсолютные пути) → route get парсим, адрес iface смотрим
    ipconfig'ом; расхождение /24 (или iface без адреса) = маршрут из мёртвой сети.
    """
    route = sys_probe.run([ROUTE, "-n", "get", str(host)], 5)
    if route.get("rc") != 0:
        return None
    gateway, iface = _parse_route_get(route.get("out") or "")
    if not gateway or not iface:
        return None
    addr = sys_probe.run([IPCONFIG, "getifaddr", iface], 5)
    iface_addr = (addr.get("out") or "").strip() if addr.get("rc") == 0 else ""
    if _route_gateway_out_of_subnet(gateway, iface_addr):
        return (f"VPS недоступен: мгновенный отказ — протухший host-маршрут {host} → {gateway} "
                f"({iface}: адрес {iface_addr or 'нет IPv4'}); почини: "
                f"sudo route -n delete {host} (или перезапинь на шлюз текущей сети)")
    return None


def _upstream_vps_reachable(node=None, *, instant_max=VPS_TCP_PROBE_INSTANT_MAX):
    """Прямой TCP-probe до upstream VPS endpoint (БЕЗ прокси) — различение #194.

    _tunnel_up() бьёт через прокси к API-таргетам → connection-failed без различения «VPS мёртв»
    vs «локальный прокси (privoxy/xray) упал». Этот чек = socket.create_connection (TCP) до
    endpoint:port напрямую, минуя прокси (sys_probe.port_open). Канон:
    verify-don't-guess — прямая причина, не догадка (эталон sys_probe #35).

    #416: target = address активного outbound'а РАБОЧЕГО xray config (настройки движка — то,
    что xray реально использует), local.json active_node — fallback (config absent/unreadable/
    no_active). При рассинхроне (#200) probe по local.json-endpoint доказывал не то: туннель
    ходит по config-address (инцидент 2026-10-11). Явный node = target вызывающего — config
    его не перекрывает. Порт берётся из node (default 443): reader config'а port не отдаёт.

    instant_max — потолок «мгновенного» отказа (сек): быстрее = локальный стек, не сеть
    (инцидент 2026-10-19: протухший host-маршрут) → проба спрашивает route get и называет
    маршрут. Тесты фиксируют порог аргументом (канон wall-clock-assert-is-not-the-invariant).

    Возвращает {status, detail}:
      ok   — TCP-connect успешен (VPS жив);
      down — TCP недоступен: timeout/refused (сеть/VPS) либо instant-fail с протухшим
             host-маршрутом (detail называет шлюз и рецепт route delete);
      warn — placeholder TEST-NET 203.0.113.x (нельзя реально зондировать test-IP);
      info — нет активного узла / нет endpoint_host.
    Не бросает (probe-канон).
    """
    explicit = node is not None
    if not explicit:
        try:
            node = local_state.active_node() or {}
        except (OSError, ValueError, TypeError, KeyError) as exc:
            _log.debug("active_node() недоступен (%s) — VPS-probe неприменим", exc)
            node = {}
    host, port = _vps_endpoint(node)
    src = "local.json"
    if not explicit:
        # compare_endpoint_with_xray сам резолвит тег активного outbound'а (adopt #136), fail-soft.
        try:
            cmp = local_state.compare_endpoint_with_xray()
        except (OSError, ValueError, TypeError, KeyError) as exc:
            _log.debug("compare_endpoint_with_xray недоступен (%s) — endpoint из local.json", exc)
            cmp = {}
        if cmp.get("xray_status") == "ok" and cmp.get("xray"):
            host = cmp["xray"]
            src = "рабочий xray config"
            if not isinstance(port, int) or not (1 <= port <= 65535):
                port = 443  # ponytail: port из node (config-reader не отдаёт port), рассинхрон порта не доказан
    # _vps_endpoint возвращает пары (None, None) — host и port опустошаются вместе, сужаем оба.
    if host is None or port is None:
        return {"status": "info",
                "detail": "нет активного узла / endpoint_host (VPS-probe неприменим)"}
    # Placeholder TEST-NET — детект ДО пробы: TCP до 203.0.113.x ничего не доказывает.
    # #198: делегируем canonical local_state._is_testnet_placeholder (валидация octet 0..255),
    # не собственный «prefix + count==3» (drift на 203.0.113.300/abc/-1).
    if local_state._is_testnet_placeholder(host):
        return {"status": "warn",
                "detail": f"endpoint {host}:{port} — placeholder TEST-NET 203.0.113.x (RFC 5737), "
                          f"не маршрутизируется; замени на реальный VPS-адрес"}
    try:
        probe_t0 = time.monotonic()
        reachable = sys_probe.port_open(host, port, timeout=VPS_TCP_PROBE_TIMEOUT)
        probe_elapsed = time.monotonic() - probe_t0
    except OSError as exc:
        _log.debug("TCP-probe %s:%s: %s — считаем VPS недоступным", host, port, exc)
        reachable, probe_elapsed = False, 0.0
    if reachable:
        return {"status": "ok",
                "detail": f"VPS reachable: TCP-коннект до {host}:{port} "
                          f"(endpoint из {src}; VPS жив)"}
    if probe_elapsed < instant_max:
        # мгновенный отказ = не сетевой таймаут, а локальный стек: различаем протухший
        # host-маршрут (инцидент 2026-10-19), иначе generic вводит в сторону «VPS мёртв».
        stale = _stale_route_cause(host)
        if stale:
            return {"status": "down", "detail": stale}
    return {"status": "down",
            "detail": f"VPS недоступен: TCP timeout/refused до {host}:{port} "
                      f"(endpoint из {src}; VPS мёртв? заплачен/запущен?)"}
