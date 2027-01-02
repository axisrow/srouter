#!/usr/bin/env python3
"""Config-логика install: InstallEnv, discovery, build_plan/apply_install (issue #229, экстракция
из install_lib.py).

InstallEnv (env-переменные → runtime paths), маркер-детекция конфигов, discovery компонентов
(xray/privoxy/dnsmasq), plan/apply install-потока. LaunchAgent-специфика (рендер/загрузка plist) —
в install_plist.py, uninstall-логика — в install_cleanup.py. Публичные функции возвращают dict/result
и не бросают наружу (тот же контракт, что был у install_lib.py).
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import sys
import time
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import backup_lib  # канон-примитивы бэкапов (PR-1 #339): create_backup/discover/stamp
import gen_xray_config
import local_state
import install_restore
import privoxy_system
from sys_probe import BREW_COMPONENTS
from sys_probe import parse_brew_services as _parse_brew_services
from sys_probe import port_open, run

from install_plist import (
    LAUNCHCTL,
    LAUNCHAGENT_LABEL,
    LAUNCHAGENT_FILE,
    _has_launchagent_marker,
    _install_launchagent,
    _launchagent_template_path,
    _write_text_atomic,
    _LAUNCHCTL_SERVICE_NOT_FOUND,
)


MARKER = "srouter-managed"
TEXT_MARKER = "srouter-managed-config-v1"
ROOT = Path(__file__).resolve().parent

_log = logging.getLogger("srouter.install_config")

# Whitelist директив privoxy 4.2.0, гарантированно распознаваемых базовой сборкой. Строгий
# первоисточник — privoxy 4.2.0 user-manual (https://www.privoxy.org/user-manual/config.html),
# разделы 7.1-7.6 (Local Set-up / Locations / Debugging / Access Control / Forwarding /
# Miscellaneous). Намеренно НЕ включаем раздел 7.7 «HTTPS Inspection» (elliptic-curve-keys,
# ca-directory, ca-cert-file, ca-key-file, ca-password, certificate-directory, cipher-list,
# trusted-cas-file) — эти директивы валидны ТОЛЬКО при FEATURE_HTTPS_INSPECTION; без неё privoxy
# 4.2.0 логирует "Ignoring unrecognized directive" и launchd KeepAlive может молотить рестарты
# на error-выхлопе (issue #115 симптом 1). Инвариант-тест ловит будущий regression: если в
# templates/privoxy.config попадёт feature-gated директива. Канон: семантика probe — по
# первоисточнику, не аналогия.
PRIVOXY_KNOWN_DIRECTIVES = frozenset({
    # 7.1 Local Set-up Documentation
    "user-manual", "trust-info-url", "admin-address", "proxy-info-url",
    # 7.2 Configuration and Log File Locations
    # (#309 1.6: temporary-directory НЕ существует в privoxy 4.2.0 — убран по --config-test)
    "confdir", "templdir", "logdir", "actionsfile",
    "filterfile", "logfile", "trustfile",
    # 7.3 Debugging
    "debug", "single-threaded", "hostname",
    # 7.4 Access Control and Security
    "listen-address", "toggle", "enable-remote-toggle", "enable-remote-http-toggle",
    "enable-edit-actions", "enforce-blocks", "permit-access", "deny-access",
    "buffer-limit", "enable-proxy-authentication-forwarding", "trusted-cgi-referer",
    "cors-allowed-origin",
    # 7.5 Forwarding
    "forward", "forward-socks4", "forward-socks4a", "forward-socks5", "forward-socks5t",
    "forwarded-connect-retries",
    # 7.6 Miscellaneous
    # (#309 1.6: enable-accept-filter / enable-compression / compression-level НЕ существуют
    #  в privoxy 4.2.0 (brew) — --config-test даёт "unrecognized directive"; убраны.
    #  Синхронизация whitelist ↔ реальный privoxy гвардится живым тестом
    #  test_privoxy_whitelist_matches_live_config_test.)
    "accept-intercepted-requests", "allow-cgi-request-crunching", "split-large-forms",
    "keep-alive-timeout", "tolerate-pipelining", "default-server-timeout", "connection-sharing",
    "socket-timeout", "max-client-connections", "listen-backlog",
    "handle-as-empty-doc-returns-ok",
    "client-header-order", "client-specific-tag", "client-tag-lifetime", "trust-x-forwarded-for",
    "receive-buffer-size",
})

BREW = "/opt/homebrew/bin/brew"
CURL = "/usr/bin/curl"
ROUTE = "/sbin/route"
LSOF = "/usr/sbin/lsof"
NETWORKSETUP = "/usr/sbin/networksetup"
SUDO = "/usr/bin/sudo"

COMPONENTS = BREW_COMPONENTS
CHOICES = ("adopt", "overwrite", "skip")

# Прокси-порты (8118/10808) — единый источник dashboard_common (issue #155/#165), НЕ локальные
# литералы: при смене канонического порта installer должен целить в тот же порт, иначе privoxy/xray
# стартуют на одном порту, а install-проверки и рестарты смотрят на другой → полный отказ прокси.
# install_config обязан работать в среде без srouter_config (install-путь): dashboard_common при
# отсутствии конфига поднимает SystemExit (BaseException, не Exception) — ловим именно SystemExit,
# чтобы не маскировать РЕАЛЬНЫЕ ошибки источника (SyntaxError/ImportError). Fallback = то же
# каноническое значение; строки помечены canonical-fallback-port (гвард test_proxy_constants.py
# разрешает их как осознанный fallback, не свежий дубликат). dnsmasq UDP 53 — НЕ прокси-порт,
# остаётся локальным литералом (вне scope централизации прокси).
try:
    from dashboard_common import PRIVOXY_PORT as _PRIVOXY_PORT  # noqa: F401  (canonical-fallback-port)
    from dashboard_common import XRAY_SOCKS_PORT as _XRAY_SOCKS_PORT  # noqa: F401  (canonical-fallback-port)
except SystemExit:  # dashboard_common без srouter_config поднимает SystemExit (install-путь)
    _PRIVOXY_PORT = 8118  # canonical-fallback-port
    _XRAY_SOCKS_PORT = 10808  # canonical-fallback-port
PORTS = {
    "xray": ("tcp", _XRAY_SOCKS_PORT),
    "privoxy": ("tcp", _PRIVOXY_PORT),
    "dnsmasq": ("udp", 53),
}

# Надёжный рестарт brew-сервиса: `brew services restart` атомарно убивает старый и поднимает новый
# процесс, но старый может ещё держать порт (TIME_WAIT / медленный shutdown) → новый падает
# `Fatal: can't bind to 127.0.0.1:8118` → launchd молотит рестарты (issue #115 симптом 2). Лечится
# разнесением на stop → poll освобождения порта → start → poll поднятия порта. Симметрично канонному
# эталону _launchd_reload (bootout→poll→bootstrap-retry). Константы уровня модуля → тесты зануляют.
_PORT_SETTLE_POLL_INTERVAL = 0.5  # шаг poll «порт освободился/поднялся?» (сек)
_PORT_SETTLE_MAX_WAIT = 3.0       # потолок ожидания освобождения порта после stop (сек)
_PORT_UP_MAX_WAIT = 5.0           # потолок ожидания поднятия порта после start (сек)


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class InstallEnv:
    root: Path = ROOT
    prefix: Path = Path("/opt/homebrew")
    state_path: Path = ROOT / "srouter.local.json"
    launchagent_dir: Path = Path.home() / "Library" / "LaunchAgents"
    # python_bin — питон, которым демон будет запущен launchd: в нём обязаны быть
    # зависимости пакета (flask). Голый InstallEnv() в проде не конструируется — все
    # пути через from_env (дефолт sys.executable, инцидент 2026-10-08: CrashLoop
    # ModuleNotFoundError, когда apply отрендерил plist Apple-python'ом без flask).
    python_bin: str = sys.executable
    log_out: Path = Path.home() / "Library/Logs/srouter-dashboard.out.log"
    log_err: Path = Path.home() / "Library/Logs/srouter-dashboard.err.log"
    now: str = ""

    @classmethod
    def from_env(cls, *, state_path=None, prefix=None):
        log_dir = Path(os.environ.get("SROUTER_LOG_DIR", Path.home() / "Library/Logs"))
        return cls(
            root=ROOT,
            prefix=Path(prefix or os.environ.get("SROUTER_PREFIX", "/opt/homebrew")),
            state_path=Path(state_path or os.environ.get("SROUTER_STATE_PATH", ROOT / "srouter.local.json")),
            launchagent_dir=Path(os.environ.get("SROUTER_LAUNCHAGENTS_DIR", Path.home() / "Library" / "LaunchAgents")),
            # Приоритет как в srouter_privileged._env_from_args: SROUTER_PYTHON →
            # sys.executable. /usr/bin/python3 (Apple, без flask) запрещён как дефолт —
            # инцидент 2026-10-08: plist им рендерился → демон CrashLoop ModuleNotFoundError.
            python_bin=os.environ.get("SROUTER_PYTHON") or sys.executable,
            log_out=log_dir / "srouter-dashboard.out.log",
            log_err=log_dir / "srouter-dashboard.err.log",
            now=os.environ.get("SROUTER_NOW", "") or _now(),
        )

    def component_paths(self, name):
        etc = self.prefix / "etc"
        paths = {
            "xray": {
                "config": etc / "xray" / "config.json",
                "brew_binary": self.prefix / "bin" / "xray",
                "non_brew": [Path("/usr/local/bin/xray"), Path("/usr/bin/xray")],
            },
            "privoxy": {
                "config": etc / "privoxy" / "config",
                "brew_binary": self.prefix / "sbin" / "privoxy",
                "non_brew": [Path("/usr/local/sbin/privoxy"), Path("/usr/sbin/privoxy")],
            },
            "dnsmasq": {
                "config": etc / "dnsmasq.conf",
                "brew_binary": self.prefix / "sbin" / "dnsmasq",
                "non_brew": [Path("/usr/local/sbin/dnsmasq"), Path("/usr/sbin/dnsmasq")],
            },
        }
        return paths[name]

    def launchagent_path(self):
        return self.launchagent_dir / LAUNCHAGENT_FILE


def _read_head(path, limit=4096):
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore")[:limit]
    except OSError:
        return ""


def _json_has_marker(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return False
    marker = data.get("srouter", {}).get("marker") if isinstance(data, dict) else None
    return marker == MARKER


def _has_marker(path):
    head = _read_head(path)
    if not head:
        return False
    if head.lstrip().startswith("{"):
        return _json_has_marker(path)
    first_line = head.splitlines()[0].strip() if head.splitlines() else ""
    if first_line.startswith("#"):
        first_line = first_line[1:].strip()
    return first_line == TEXT_MARKER


# ============================ known_markers migration table (issue #112 Часть 4) ============================
# State-based migration: detected_environment.known_markers = {surface: [marker, ...]}.
# install распознаёт ЛЮБОЙ маркер из таблицы как «свой» → мигрирует old→current. unmarked (нет ни current,
# ни legacy) → WARN, не adopt (канон fail-closed «никогда молча не adopt»). State может опережать код
# (новая версия маркера) или отставать — current всегда валиден.
def load_known_markers(state_path, surface, current_markers):
    """Union(current_markers, state.known_markers[surface]) без дубликатов.

    srouter.py (wrappers/zshrc/codenv) и configs-side переиспользуют: current из кода (всегда валиден) +
    legacy из state (migration). Без state/таблицы → только current (безопасный fallback, не угадываем).
    """
    state = local_state.load_state(path=state_path)
    detected = state.get("detected_environment")
    detected = detected if isinstance(detected, dict) else {}
    table = detected.get("known_markers")
    table = table if isinstance(table, dict) else {}
    known = list(table.get(surface) or [])
    for m in current_markers:
        if m not in known:
            known.append(m)
    return known


def populate_known_markers(state_path, surface, markers):
    """CLI-слой (srouter.py) регистрирует markers wrappers/zshrc/codenv в state (issue #112 Часть 4).

    lib НЕ знает о wrappers (layers: CLI зависит от lib, не наоборот) — данные передаются сверху.
    Idempotent: дубликаты не накапливаются. При install с новой версией маркера — old остаётся в таблице
    как legacy → следующий install мигрирует.
    """
    state, readable = local_state.load_state_checked(path=state_path)
    if not readable:
        return "state_unreadable"
    detected = state.get("detected_environment")
    detected = detected if isinstance(detected, dict) else {}
    table = detected.get("known_markers")
    table = table if isinstance(table, dict) else {}
    existing = list(table.get(surface) or [])
    for m in markers:
        if m not in existing:
            existing.append(m)
    table[surface] = existing
    detected["known_markers"] = table
    state["detected_environment"] = detected
    if local_state.save_state(state, path=state_path) is None:
        return "state_write_failed"
    return ""


def _port_owner(name, runner):
    proto, port = PORTS[name]
    if proto == "udp":
        cmd = [LSOF, "-nP", f"-iUDP:{port}"]
    else:
        cmd = [LSOF, "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"]
    result = runner(cmd, 5)
    out = result.get("out") or ""
    if result.get("timeout") or not out:
        return {}
    for line in out.splitlines():
        if line.upper().startswith("COMMAND"):
            continue
        fields = line.split()
        if len(fields) >= 2:
            return {"command": fields[0], "pid": fields[1], "user": fields[2] if len(fields) > 2 else "", "raw": line}
    return {}


# Конфликты, которые install авторазрешает ДЕФОЛТНЫМ путём (backup → перегенерация → рестарт, #416):
# foreign_config (чужой/маркер потерян конфиг по нашему пути) и foreign_port (порт занят — рестарт
# остаётся fail-closed: порт не освободился → restart_failed). non_brew_binary — отдельная угроза
# (чужой бинарник рядом), перезапись конфига её НЕ решает → требует явного флага --<name>
# adopt|overwrite|skip (cycle-review #111 cycle 1 finding 2 — граница сохранена #416).
AUTO_RESOLVES = frozenset({"foreign_config", "foreign_port"})


def _conflicts_auto_resolved(item):
    """True если ВСЕ конфликты компонента покрываются дефолтным путём install (#416).

    Любой конфликт вне AUTO_RESOLVES (non_brew_binary или будущий тип) → False: компонент
    блокируется без явного флага. Раньше эту роль играл reclaimable-гейт (#110/#111) — с #416
    авто-путь распространяется и на истинно foreign конфиги (с обязательным backup).
    """
    conflicts = item.get("conflicts") or []
    return all(c in AUTO_RESOLVES for c in conflicts)


def _inspect_component(name, env, runner, port_checker, prior_detected=None):
    """Инспекция одного компонента для build_plan (discovery, ничего не пишет).

    `managed` определяется ДВУМЯ арбитрами (issue #110 Дефект 2):
      - marker_managed: srouter-маркер в самом конфиге («живой» арбитр, но теряется при смене версии/правке).
      - state_managed:  detected_environment[name].management из srouter.local.json («память» — install сам
        пишет её через _write_state_after_apply). До #110 install её игнорировал → «свой старый» конфиг
        (state.managed=True, маркер пропал) считался foreign → конфликт → non-TTY install падал rc=2 сразу
        после uninstall. Корень #110: двойное определение managed (uninstall верил state, install — файлу).

    reclaimable = state_managed AND NOT marker_managed AND NOT state_restored — «свой старый»: install
    ставил, маркер пропал. Авторазрешается с backup (apply_install), НЕ требует adopt/overwrite/skip.
    state_restored (mode='restored') — легально возвращённый uninstall'ом чужой конфиг → НЕ reclaimable,
    остаётся foreign_config (install не должен молча перезаписать чужое).
    """
    prior_detected = prior_detected or {}
    paths = env.component_paths(name)
    config_path = paths["config"]
    marker_managed = config_path.exists() and _has_marker(config_path)
    prior = prior_detected.get(name)
    prior = prior if isinstance(prior, dict) else {}
    state_managed = _is_managed_entry(prior)
    state_restored = _is_restored_entry(prior)
    # Привязка ownership к пути (cycle-review #111 cycle 1 finding 1): state.managed авторизует только
    # конфиг по ТОМУ ЖЕ пути, что записан в state. Смена --prefix (/opt/homebrew → /usr/local) или любое
    # другое перемещение → state от старого расположения НЕ делает чужой markerless-конфиг по новому пути
    # reclaimable (иначе install молча перезаписал бы его + рестарт сервиса без adopt/overwrite/skip).
    prior_path = prior.get("config_path")
    prior_path = prior_path if isinstance(prior_path, str) else ""
    state_owns_path = bool(prior_path) and str(Path(prior_path)) == str(config_path)
    managed = marker_managed or (state_managed and state_owns_path)
    stale_managed = state_managed and state_owns_path and not marker_managed
    owner = _port_owner(name, runner)
    _proto, port = PORTS[name]
    try:
        listening = bool(port_checker("127.0.0.1", port, timeout=0.5))
    except (OSError, TimeoutError, ValueError, TypeError, OverflowError) as exc:
        listening = False

    non_brew = [str(p) for p in paths["non_brew"] if p.exists()]
    config_present = config_path.exists()
    # reclaimable: «свой старый» (state помнит install по этому пути, маркер пропал), НЕ restored-чужой.
    # config_present обязан быть True — иначе восстанавливать нечего (install создаст новый конфиг).
    reclaimable = stale_managed and config_present and not state_restored
    conflicts = []
    if config_present and not managed:
        conflicts.append("foreign_config")
    # foreign_port: порт занят И слушатель НЕ подтверждён наш. Для marker_managed (маркер на месте) — слушатель
    # это наш brew-сервис (мы им владеем), конфликта нет. Для stale-managed (state managed, маркер пропал) —
    # слушатель МОЖЕТ быть чужим (cycle-review #111 cycle 2 finding D): brew restart поверх чужого процесса =
    # конкуренция/падение. Гасим foreign_port только по marker_managed (живой арбитр), не по state.
    if owner and not marker_managed:
        conflicts.append("foreign_port")
    if non_brew:
        conflicts.append("non_brew_binary")

    return {
        "name": name,
        "port": port,
        "protocol": PORTS[name][0],
        "config_path": str(config_path),
        "config_present": config_present,
        "config_managed": managed,
        "reclaimable": reclaimable,
        "brew_binary_present": paths["brew_binary"].exists(),
        "non_brew_binaries": non_brew,
        "service": "unknown",
        "listening": listening,
        "port_owner": owner,
        "conflicts": conflicts,
        "conflict": bool(conflicts),
    }


def _discover_network(runner):
    gateway = ""
    route = runner([ROUTE, "-n", "get", "default"], 3)
    for line in (route.get("out") or "").splitlines():
        line = line.strip()
        if line.startswith("gateway:"):
            gateway = line.split(":", 1)[1].strip()
            break

    wifi_service = ""
    usb_service = ""
    services = runner([NETWORKSETUP, "-listallnetworkservices"], 4)
    for raw in (services.get("out") or "").splitlines():
        name = raw.strip().lstrip("*").strip()
        low = name.lower()
        if not wifi_service and ("wi-fi" in low or "wifi" in low):
            wifi_service = name
        if not usb_service and ("usb" in low or "iphone" in low or "tether" in low):
            usb_service = name

    # cycle-review PR #295 (Codex): вызывающий код (_restore_dns) обязан отличать "сервисов
    # реально нет" от "сам запрос -listallnetworkservices провалился/протаймаутил" — иначе
    # transient-сбой discovery молча трактуется как легитимно-пустой список. Пробрасываем
    # rc/timeout самого probe-вызова отдельным полем, не трогая существующую форму channels.
    probe_ok = not services.get("timeout") and services.get("rc") == 0
    return {
        "gateway": gateway,
        "channels": {"wifi_service": wifi_service, "usb_tether_service": usb_service},
        "services_probe": {"ok": probe_ok, "rc": services.get("rc"), "timeout": services.get("timeout")},
    }


def _discover_probe_readiness(state_path, port_checker):
    readiness = {}
    for node in local_state.load_nodes(path=state_path):
        probe = node.get("probe")
        probe = probe if isinstance(probe, dict) else {}
        port = probe.get("socks_port")  # None/мусор → TypeError ниже, port остаётся сырым значением
        try:
            if port is None:
                raise TypeError
            port = int(port)
            ready = bool(port_checker("127.0.0.1", port, timeout=0.25))
        except (OSError, TimeoutError, ValueError, TypeError, OverflowError):
            ready = False
        readiness[node.get("name") or ""] = {"socks_port": port, "ready": ready}
    return readiness


def _homebrew_available(runner):
    if Path(BREW).exists():
        return True
    result = runner([BREW, "--version"], 5)
    return result.get("rc") == 0


def _privoxy_protected_for_env(env):
    """State — главный контракт; physical fallback только для канонического production state.

    Иначе unit/acceptance с временным --state начали бы зависеть от живого /Library на host после
    активации защиты (#122) и скрывали бы legacy install-ветки.
    """
    if privoxy_system.state_protected(env.state_path):
        return True
    try:
        canonical = (ROOT / "srouter.local.json").resolve()
        requested = Path(env.state_path).resolve()
    except OSError:
        return False
    return requested == canonical and privoxy_system.protection_present()


def build_plan(env=None, runner=run, port_checker=port_open):
    """Discovery-only: ничего не пишет."""
    env = env or InstallEnv.from_env()
    # State грузим ОДИН раз ВВЕРХ (issue #110 Дефект 2): detected_environment нужен в _inspect_component
    # как второй арбитр managed (stateManaged) — без него «свой старый» конфиг = foreign. Раньше state
    # грузился после цикла inspect и читал только probes; теперь пробрасываем detected_env в inspect.
    state = local_state.load_state(path=env.state_path)
    detected_env = state.get("detected_environment")
    detected_env = detected_env if isinstance(detected_env, dict) else {}
    brew_services = runner([BREW, "services", "list"], 8)
    service_states = _parse_brew_services(brew_services.get("out") or "")
    components = {}
    for name in COMPONENTS:
        item = _inspect_component(name, env, runner, port_checker, prior_detected=detected_env)
        if name == "privoxy" and _privoxy_protected_for_env(env):
            # Protected mode — отдельная system-domain ownership boundary. Legacy install обязан
            # сохранить её и НЕ создавать конкурирующий user LaunchAgent через brew services.
            item.update({
                "protected": True,
                "config_path": str(privoxy_system.DEFAULT_LAYOUT.config_path),
                "config_present": privoxy_system.DEFAULT_LAYOUT.config_path.exists(),
                "config_managed": True,
                "reclaimable": False,
                "conflicts": [],
                "conflict": False,
                "service": "protected-system",
            })
        else:
            item["service"] = service_states.get(name, "none" if brew_services.get("rc") == 0 else "unknown")
        components[name] = item

    probes = state.get("probes")
    probes = probes if isinstance(probes, dict) else {}
    return {
        "mode": "plan",
        "state_path": str(env.state_path),
        "homebrew": {"available": _homebrew_available(runner), "path": BREW},
        "components": components,
        "network": _discover_network(runner),
        "probes": {
            "reachability_targets": probes.get("reachability_targets", []),
            "throughput_targets": probes.get("throughput_targets", []),
            "connect_timeout_sec": probes.get("connect_timeout_sec"),
            "max_time_sec": probes.get("max_time_sec"),
            "per_node_socks": _discover_probe_readiness(env.state_path, port_checker),
        },
        "launchagent": {
            "label": LAUNCHAGENT_LABEL,
            "template_path": str(_launchagent_template_path(env)),
            "plist_path": str(env.launchagent_path()),
            "dashboard_path": str(env.root / "dashboard.py"),
            "python_bin": env.python_bin,
            "loopback_only": True,
            "managed": env.launchagent_path().exists() and _has_launchagent_marker(env.launchagent_path()),
        },
        "state_sections_to_write": ["detected_environment", "network", "runtime"],
        "backup_suffix": ".srouter-backup-<timestamp>",
    }


def format_plan(plan):
    lines = [
        "srouter install plan",
        f"- state: {plan.get('state_path')}",
        f"- Homebrew: {'ok' if plan.get('homebrew', {}).get('available') else 'missing'} ({BREW})",
        "- apply запишет секции local-state: " + ", ".join(plan.get("state_sections_to_write", [])),
        "- Стандартная установка настраивает службы, DNS, автозапуск и отдельные приложения.",
        "- Туннель используется по правилам маршрутизации. При конфликте с VPN или ручным прокси отмените установку.",
        "- Если от службы зависит текущая сессия ассистента, отложите её перезапуск и установку.",
        "- root/system действия: brew services restart dnsmasq; networksetup DNS для найденного Wi-Fi",
        "- backup при overwrite: <config>" + plan.get("backup_suffix", ""),
        "",
        "Компоненты:",
    ]
    for name, item in plan.get("components", {}).items():
        conflict = "CONFLICT" if item.get("conflict") else "ok"
        if item.get("protected"):
            conflict = "PROTECTED"
        lines.append(
            f"- {name}: {conflict}; config={item.get('config_path')}; "
            f"managed={item.get('config_managed')}; service={item.get('service')}; "
            f"port_owner={item.get('port_owner') or '-'}"
        )
        if name == "xray":
            if "foreign_port" in (item.get("conflicts") or []):
                lines.append("  Не продолжайте до проверки владельца порта Xray. Не запускайте второй процесс.")
            elif item.get("listening") is False:
                port = item.get("port", PORTS["xray"][1])
                lines.append(f"  Xray не отвечает на 127.0.0.1:{port}. Проверьте конфиг и план srouter install.")
                lines.append("  Оставьте системный SOCKS без изменений до проверки владельца и маршрута. Начните с srouter doctor.")
        if item.get("conflicts"):
            # #416: авто-конфликты идут дефолтным путём (backup → перегенерация → рестарт) под общее
            # y/N; остальное (non_brew_binary) — только явным флагом, интерактивного квиза больше нет.
            # План — поверхность согласия y/N: текст обязан совпадать с тем, что реально сделает
            # apply (review PR #442). Без config_present backup НЕ создаётся (needs_backup требует
            # существующий файл) — обещать его нельзя; единственный авто-конфликт без конфига —
            # foreign_port: перегенерация + рестарт, который может не пройти (fail-closed, порт занят).
            if not _conflicts_auto_resolved(item):
                lines.append(f"  требуется флаг --{name} adopt|overwrite|skip; причины: {', '.join(item['conflicts'])}")
            elif item.get("config_present"):
                lines.append(f"  apply перезапишет с backup {item.get('config_path')}"
                             + plan.get("backup_suffix", "")
                             + f"; причины: {', '.join(item['conflicts'])}")
            else:
                lines.append(f"  apply создаст конфиг и рестартует сервис; порт занят чужим процессом "
                             f"— рестарт может не пройти (fail-closed); причины: {', '.join(item['conflicts'])}")
    lines.append("")
    launchagent = plan.get("launchagent") or {}
    lines.append(
        f"- LaunchAgent: {launchagent.get('label')} -> {launchagent.get('plist_path')} "
        f"(dashboard loopback-only 127.0.0.1)"
    )
    lines.append("")
    lines.append("plan ничего не пишет. Для применения: ./install.sh apply --yes [--xray ... --privoxy ... --dnsmasq ...]")
    return "\n".join(lines)


_BACKUP_INFIX = backup_lib.BACKUP_INFIX


def _backup(path, env):
    """Делегирует канон-примитив backup_lib.create_backup (PR-1 #339, контракт v2).

    Изменение против прежней локальной copy2: копия АТОМАРНА (tmp + os.replace + fsync) —
    обрыв посреди копии не оставляет частичный файл под валидным backup-именем, который
    discover_backups засчитала бы как поколение. Сигнатура/возврат прежние (API-гвард #229)."""
    return backup_lib.create_backup(path, env)


def _record_state_effect(env, mutate):
    """Единый примитив effect-time записи state (issue #293, структурный фикс).

    Канон two-phase (AGENTS.md) в форме write-близко-к-side-effect: каждый side-effect apply_install
    фиксирует свой УЖЕ СВЕРШИВШИЙСЯ результат в state сразу (load → mutate → save), а не батчит его
    в финальную _write_state_after_apply. Три раунда cycle-review PR #290 находили по одному полю за
    раунд в одной модели («финальная запись как proof of recency для фактов, случившихся раньше») —
    список полей открытый, поэтому закрыт СЛОЙ, а не поле.

    FAIL-CLOSED: не удалось прочитать/записать state → вызывающий обязан прервать apply; продолжать
    side-effect'ы, чья rollback-история не фиксируется, нельзя (та же граница, что _record_backup_intent).

    Возвращает "" при успехе, иначе код ошибки ("state_unreadable" | "state_write_failed").
    """
    state, readable = local_state.load_state_checked(path=env.state_path)
    if not readable:
        return "state_unreadable"
    try:
        mutate(state)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        _log.warning("state update failed: %s", exc)
        return "state_update_failed"
    if local_state.save_state(state, path=env.state_path) is None:
        return "state_write_failed"
    return ""


def _record_backup_intent(env, name, config_path, backup):
    """State-first (issue #124, часть 2/2): зафиксировать ссылку на backup ДО мутации target.

    ПОЧЕМУ. backup-файл на диске и entry в state — два независимо-атомарных артефакта. До этой
    функции state писался ОДИН раз, в самом конце apply_install (_write_state_after_apply), а между
    созданием backup и этой записью лежат МИНУТЫ: до трёх `brew install` (timeout 180s), три
    _restart_component (stop+poll+start+poll), _apply_dns, _install_launchagent. Любой ранний return
    внутри цикла по COMPONENTS или обрыв процесса минуют финальную запись — и ссылка на уже созданный
    backup испаряется вместе с локальным dict. Дефект эксплуатируется БЕЗ всякого crash: достаточно
    штатного сбоя `brew install` на ВТОРОМ компоненте после успешного overwrite первого.

    ПОЧЕМУ ГОЛЫЙ ENTRY, БЕЗ management. Владение файлом арбитрируется маркером на диске
    (component_facts, часть 1/2), а не памятью state — entry здесь несёт ТОЛЬКО config_path и backup.
    Managed-запись ДО мутации target объявила бы владение файлом, который ещё не тронут: обрыв в
    зазоре между этой функцией и _write_component_config оставил бы target = чистый оригинал
    пользователя, а state утверждал бы managed/overwrote → uninstall докладывал бы leftover rc=2 на
    абсолютно чистой системе (issue #110 Дефект 1 — ложь оператору). Голый entry инертен для всех
    предикатов (_is_managed_entry/_is_adopted_entry/_is_restored_entry/_provenance_of → False/None) и
    классифицируется component_facts верно на ОБОИХ концах окна: target нетронут → 'none', target
    перезаписан → 'orphaned_backup' (restore). Окончательную форму владения (mode/managed/provenance)
    дописывает _write_state_after_apply при успешном завершении apply.

    ПОЧЕМУ НЕ pending/promote. Канон two-phase (AGENTS.md) требует pending intent → apply → promote.
    Здесь он не применим буквально: pending — заявка о том, что ЕЩЁ НЕ случилось, и ей нужен promote,
    а promote заводит собственное окно, требующее своего патча (так в PR #119 родился F1). Здесь же
    фиксируется факт, который УЖЕ случился и подтверждён на диске (shutil.copy2 отработал) — факт не
    нуждается в промоушене, только в том, чтобы быть записанным раньше, чем станет незаменимым.
    С issue #293 это не отдельный приём, а первый экземпляр общего слоя _record_state_effect:
    каждый side-effect пишет свой результат сам, финальная запись — сверка.

    FAIL-CLOSED: не удалось прочитать/записать state → вызывающий обязан прервать apply ДО мутации
    target — иначе конфиг пользователя был бы перезаписан, а ссылку на его копию восстановить неоткуда.

    Возвращает "" при успехе, иначе код ошибки ("state_unreadable" | "state_write_failed").
    """
    def mutate(state):
        detected = state.get("detected_environment")
        detected = detected if isinstance(detected, dict) else {}
        prev = detected.get(name)
        prev = prev if isinstance(prev, dict) else {}
        entry = dict(prev)  # merge: если prev уже нёс management (idempotent/reclaimable) — не сносим его
        entry["config_path"] = str(config_path)
        entry["backup"] = str(backup)
        entry["backup_metadata"] = install_restore.file_metadata(Path(config_path))
        detected[name] = entry
        state["detected_environment"] = detected

    return _record_state_effect(env, mutate)


def _parse_backup_stamp(name):
    """'2026-06-29T000000Z' → datetime, иначе None. Делегирует backup_lib.parse_stamp (PR-1 #339):
    разбор обратной операцией к формату имени — не парсится, значит файл создан не нами."""
    return backup_lib.parse_stamp(name)


def _parse_backup_stamp_or_none(value):
    """entry['created_at'] (необрезанный ISO-8601) → datetime, иначе None. Делегирует
    backup_lib.parse_iso_utc (PR-1 #339): state-поля хранят полный ISO, обрезка — только
    в имени файла; не парсится — границу не применяем (fail-closed в сторону «не сужать»)."""
    return backup_lib.parse_iso_utc(value)


def discover_backups(config_path):
    """Валидные srouter-backup'ы рядом с config_path, от старых к новым (issue #124).

    Делегирует backup_lib.discover (PR-1 #339, контракт v2) — семантика перенесена без
    изменений: disk-доказательство («какие бэкапы существуют»), а не память install'а;
    fullmatch-парс stamp, только regular file (симлинк — вектор подмены), сортировка
    old→new для сообщений оператору, НЕ для автовыбора «самого свежего» (при обрыве
    второго install свежий бэкап — копия srouter-конфига; канон _resolve_backup)."""
    return backup_lib.discover(config_path)


def _state_backup_pointers(env):
    """Все backup-поинтеры state → protected для ротации (контракт #339 §3, PR-2).

    Поинтер — единственный адрес несмёрженного пользовательского оригинала (цикл
    install→…без restore). Ротация не имеет права его удалить: включаем ВСЕ записи
    detected_environment (backup + restored_from_backup) — фильтр по target ротация
    делает сама (discover видит только поколения своего target, чужие поинтеры
    просто не совпадут). State unreadable → protected пуст НЕ бывает: возвращаем
    маркер «не ротировать» (None), чтобы не удалять вслепую без знания о поинтерах."""
    state, readable = local_state.load_state_checked(path=env.state_path)
    if not readable:
        return None
    detected = state.get("detected_environment")
    detected = detected if isinstance(detected, dict) else {}
    pointers = []
    for entry in detected.values():
        if not isinstance(entry, dict):
            continue
        for key in ("backup", "restored_from_backup"):
            value = entry.get(key)
            if value:
                pointers.append(value)
    return pointers


def _rotate_component_backups(env, config_path):
    """Ротация поколений компонента после успешной фиксации его effect-записи (PR-2 #339).

    Best-effort: сбой ротации не блокирует install (install-critical-24/7 — скорость
    восстановления важнее чистки). FAIL-CLOSED внутри backup_lib.rotate_backups:
    окно ⩾1, state-поинтеры неприкосновенны. State unreadable → НЕ ротируем (лучше
    лишнее поколение, чем удалённый вслепую поинтер — тот же fail-closed §3)."""
    pointers = _state_backup_pointers(env)
    if pointers is None:
        return {"deleted": [], "failed": [], "skipped": "state_unreadable"}
    return backup_lib.rotate_backups(config_path, protected=pointers)


def _write_component_config(name, env):
    path = env.component_paths(name)["config"]
    if name == "xray":
        return gen_xray_config.write_config(path, state_path=env.state_path)
    template = env.root / "templates" / ("privoxy.config" if name == "privoxy" else "dnsmasq.conf")
    try:
        text = template.read_text(encoding="utf-8")
    except OSError:
        return False
    return _write_text_atomic(path, text)


def _traffic_guard_preflight_error(env):
    errors = gen_xray_config.traffic_guard_validation_errors(state_path=env.state_path)
    if not errors:
        return ""
    return "traffic_guard невалиден: " + "; ".join(errors)


def _ensure_package(name, runner):
    listed = runner([BREW, "list", "--versions", name], 12)
    if listed.get("rc") == 0 and listed.get("out"):
        return True
    installed = runner([BREW, "install", name], 180)
    return installed.get("rc") == 0


def _package_names(result):
    if result.get("timeout") or result.get("rc") != 0:
        return None
    names = (result.get("out") or "").split()
    if not all(re.fullmatch(r"[a-z0-9][a-z0-9@+_.-]*(?:/[a-z0-9][a-z0-9@+_.-]*){0,2}", name) for name in names):
        return None
    return names


def _record_package_intent(env, name, runner):
    error = _recover_package_inventory(env, runner)
    if error:
        return error
    before = _package_names(runner([BREW, "list", "--formula"], 30))
    if before is None:
        return "package_inventory_failed"
    def mutate(state):
        packages = state.setdefault("detected_environment", {}).setdefault("packages", {"owned": []})
        packages["pending"] = {"name": name, "before": before}
    return _record_state_effect(env, mutate)


def _record_package_result(env, name, runner):
    state, readable = local_state.load_state_checked(path=env.state_path)
    if not readable:
        return "state_unreadable"
    packages = state.get("detected_environment", {}).get("packages", {})
    if not isinstance(packages, dict):
        return "package_ownership_invalid"
    pending = packages.get("pending") or {}
    if (not isinstance(pending, dict) or pending.get("name") != name
            or not isinstance(pending.get("before"), list)
            or any(not isinstance(value, str) for value in pending["before"])
            or _package_names({"rc": 0, "out": "\n".join(pending["before"])}) is None):
        return "package_intent_missing"
    after = _package_names(runner([BREW, "list", "--formula"], 30))
    dependencies = _package_names(runner([BREW, "deps", "--installed", name], 30))
    if after is None or dependencies is None:
        return "package_inventory_failed"
    added = set(after) - set(pending["before"])
    owned = packages.get("owned", [])
    if (not isinstance(owned, list) or any(not isinstance(value, str) for value in owned)
            or _package_names({"rc": 0, "out": "\n".join(owned)}) is None):
        return "package_ownership_invalid"
    owned = list(owned)
    for dependency in [*dependencies, name]:
        if dependency in added and dependency not in owned:
            owned.append(dependency)
    packages["owned"] = owned
    packages.pop("pending", None)
    return "" if local_state.save_state(state, path=env.state_path) is not None else "state_write_failed"


def _recover_package_inventory(env, runner):
    state, readable = local_state.load_state_checked(path=env.state_path)
    if not readable:
        return "state_unreadable"
    packages = state.get("detected_environment", {}).get("packages", {})
    if not isinstance(packages, dict):
        return "package_ownership_invalid"
    intent = packages.get("pending")
    if intent is None:
        return ""
    if not isinstance(intent, dict) or intent.get("name") not in COMPONENTS:
        return "package_intent_invalid"
    return _record_package_result(env, intent["name"], runner)


def owned_packages(env, runner):
    """Вернуть доказанное владение пакетами, включая результат прерванного brew install."""
    error = _recover_package_inventory(env, runner)
    if error:
        return {"ok": False, "err": error}
    state, readable = local_state.load_state_checked(path=env.state_path)
    if not readable:
        return {"ok": False, "err": "state_unreadable"}
    owned = state.get("detected_environment", {}).get("packages", {}).get("owned", [])
    if (not isinstance(owned, list) or any(not isinstance(name, str) for name in owned)
            or _package_names({"rc": 0, "out": "\n".join(owned)}) is None):
        return {"ok": False, "err": "package_ownership_invalid"}
    return {"ok": True, "owned": owned}


def _restart_component(name, runner, *, port_checker=port_open):
    """Рестарт brew-сервиса без гонки за порт: stop → poll освобождения порта → start → poll поднятия.

    Раньше был слепой `brew services restart` — он атомарно убивает старый и поднимает новый процесс,
    но старый может ещё держать порт (TIME_WAIT / медленный shutdown) → новый падает `Fatal: can't
    bind to 127.0.0.1:8118` → launchd KeepAlive молотит рестарты (issue #115 симптом 2). Гонка
    исключена СТРУКТУРНО: новый процесс стартует ТОЛЬКО после подтверждённого освобождения порта, а
    успех подтверждается поднятием порта. Симметрично канонному эталону _launchd_reload
    (bootout→poll выгрузки→bootstrap-retry).

    poll доказывает состояние порта через port_checker (verify-dont-guess: не фиксированный sleep).
    Константы _PORT_SETTLE_* / _PORT_UP_MAX_WAIT уровня модуля → тесты зануляют для мгновенных прогонов.

    dnsmasq (UDP 53) идёт под sudo, как и прежде. Возвращает dict как runner (rc/out/err/timeout);
    при провале stop/start/poll — ненулевой rc с причиной в err, не бросает.
    """
    _proto, port = PORTS[name]
    host = "127.0.0.1"

    def _port_busy():
        return bool(port_checker(host, port, 0.5))

    # 1. stop (игнорируем rc — «уже остановлен» = не ошибка, симметрично bootout в _launchd_unload).
    if name == "dnsmasq":
        runner([SUDO, BREW, "services", "stop", "dnsmasq"], 60)
        start_cmd = [SUDO, BREW, "services", "start", "dnsmasq"]
    else:
        runner([BREW, "services", "stop", name], 40)
        start_cmd = [BREW, "services", "start", name]

    # 2. poll освобождения порта: ждём, пока старый процесс реально отпустит порт. deadline по часам
    #    (как _launchd_unload), иначе при interval=0 (тесты) цикл был бы бесконечным. Один poll-loop
    #    проверяет каждое состояние ОДИН раз — повторный вызов port_checker между while и if дал бы
    #    расхождение с эмулированной последовательностью состояний в тестах.
    deadline = time.monotonic() + _PORT_SETTLE_MAX_WAIT
    busy = _port_busy()
    while busy and time.monotonic() < deadline:
        time.sleep(_PORT_SETTLE_POLL_INTERVAL)
        busy = _port_busy()
    if busy:
        # fail-closed: порт не освободился → НЕ поднимаем новый поверх (петля рестартов / конкуренция).
        return {"rc": 1, "out": "", "err": f"{name}_port_still_busy", "timeout": False}

    # 3. start.
    started = runner(start_cmd, 60 if name == "dnsmasq" else 40)
    if started.get("timeout") or started.get("rc") != 0:
        return started

    # 4. poll поднятия порта: brew services start асинхронен, порт поднимается с задержкой.
    deadline = time.monotonic() + _PORT_UP_MAX_WAIT
    up = _port_busy()
    while not up and time.monotonic() < deadline:
        time.sleep(_PORT_SETTLE_POLL_INTERVAL)
        up = _port_busy()
    if not up:
        return {"rc": 1, "out": "", "err": f"{name}_port_not_up", "timeout": False}
    return {"rc": 0, "out": "", "err": "", "timeout": False}


def _read_dns_servers(service, runner):
    result = runner([NETWORKSETUP, "-getdnsservers", service], 10)
    if result.get("timeout") or result.get("rc") != 0:
        return None
    text = (result.get("out") or "").strip()
    if text.startswith("There aren't any DNS Servers set on "):
        return []
    servers = text.splitlines()
    try:
        if not servers:
            return None
        for index, server in enumerate(servers):
            # networksetup may print a single terminal dot on an IPv4 address.
            if server.endswith("."):
                servers[index] = str(ipaddress.IPv4Address(server[:-1]))
            else:
                ipaddress.ip_address(server)
    except ValueError:
        return None
    return servers


def _dns_restore_preflight(state, service, current):
    """Check the same restorable baseline before install effects and before DNS write."""
    if current is None:
        return "dns_read_failed"
    network = state.get("network", {})
    if not isinstance(network, dict):
        return "dns_backup_invalid"
    leases = network.get("dns_restore", {})
    if not isinstance(leases, dict):
        return "dns_backup_invalid"
    if service not in leases:
        # A sole loopback DNS without a lease cannot be safely restored.
        return "dns_original_unknown" if current == ["127.0.0.1"] else None
    previous = leases[service]
    if not isinstance(previous, dict) or not isinstance(previous.get("servers"), list):
        return "dns_backup_invalid"
    try:
        for server in previous["servers"]:
            if not isinstance(server, str):
                return "dns_backup_invalid"
            ipaddress.ip_address(server)
    except ValueError:
        return "dns_backup_invalid"
    # This lease could never have been captured as a restorable original.
    if previous["servers"] == ["127.0.0.1"]:
        return "dns_backup_invalid"
    if current not in (previous["servers"], ["127.0.0.1"]):
        return "dns_changed_externally"
    return None


def _apply_dns(env, plan, runner):
    service = plan.get("network", {}).get("channels", {}).get("wifi_service") or ""
    if not service:
        return {"rc": 0, "out": "", "err": "wifi service not found", "timeout": False}
    current = _read_dns_servers(service, runner)
    if current is None:
        return {"rc": 1, "out": "", "err": "dns_read_failed", "timeout": False}
    state, readable = local_state.load_state_checked(path=env.state_path)
    if not readable:
        return {"rc": 1, "out": "", "err": "state_unreadable", "timeout": False}
    error = _dns_restore_preflight(state, service, current)
    if error:
        if error == "dns_original_unknown":
            error += ": сохраните DNS вручную"
        return {"rc": 1, "out": "", "err": error, "timeout": False}
    network = state.setdefault("network", {})
    leases = network.setdefault("dns_restore", {})
    if service in leases:
        if current == ["127.0.0.1"]:
            return {"rc": 0, "out": "", "err": "", "timeout": False}
    else:
        leases[service] = {"servers": current}
    # Original DNS must be durable before networksetup, including an interrupted install.
    if local_state.save_state(state, path=env.state_path) is None:
        return {"rc": 1, "out": "", "err": "state_write_failed", "timeout": False}
    applied = runner([NETWORKSETUP, "-setdnsservers", service, "127.0.0.1"], 20)
    if not applied.get("timeout") and applied.get("rc") == 0 and _read_dns_servers(service, runner) != ["127.0.0.1"]:
        return {"rc": 1, "out": "", "err": "dns_verify_failed", "timeout": False}
    return applied


def _management_for(mode, item, *, provenance=None):
    # provenance (issue #112 Часть 1): 'created' | 'overwrote' | None. Только для mode=='managed':
    # created = config_path НЕ существовал до install (нет backup), overwrote = существовал (есть backup).
    # Uninstall (Часть 2) различает: created → удалить, overwrote → restore. None — adopted/skipped/restored
    # (srouter не перезаписывал, semantics не применима). Опускается, если None (обратная совместимость state).
    management = {"mode": mode, "managed": mode == "managed"}
    if provenance is not None:
        management["provenance"] = provenance
    return {
        "config_path": item.get("config_path"),
        "port": item.get("port"),
        "service": item.get("service"),
        "port_owner": item.get("port_owner"),
        "management": management,
    }


def _applied_component_entry(prev, item, mode, backup, *, now):
    """Единственный редьюсер entry компонента в detected_environment после его apply-эффекта.

    ОБЩИЙ СЛОЙ (issue #293, структурный фикс): эту форму раньше вычисляла ТОЛЬКО финальная
    _write_state_after_apply — теперь её же вычисляет effect-time _record_component_applied сразу
    после config-write+restart. Одна реализация для обоих писателей — иначе расхождение двух
    реализаций одной истины (корневой класс #110/#124) воспроизвелось бы на новом уровне.

    provenance (issue #112 Часть 1): только для managed. backup truthy ⟺ config существовал до
    install (needs_backup): created = свежий с нуля, overwrote = перезаписан чужой.
    """
    provenance = None
    if mode == "managed":
        provenance = "overwrote" if backup else "created"
    # cycle-review cloud (@bbc356a) P1: idempotent reinstall НЕ должен терять существующий backup/provenance.
    # Если этот apply не создавал/не перезаписывал файл (backup пуст — target уже marker-managed,
    # не конфликт) НО prev уже managed с backup — preserve prev.backup/provenance. Иначе _management_for
    # перезаписывал entry → provenance='created' + backup утерян → следующий uninstall УДАЛЯЛ srouter-config
    # вместо restore пользовательского оригинала (потеря в цикле install→reinstall→uninstall).
    # cycle-review cloud round 2 (@307bb34) P1: path-ownership guard. Preserve ТОЛЬКО когда prev.config_path
    # совпадает с текущим item.config_path. Смена --prefix (A→B): prev под путём A, текущий B → backup A НЕ
    # переносится на B (иначе uninstall restore'ит A's foreign-конфиг в B, обход path-ownership, cycle-review
    # #111 finding 1). Привязка ownership к пути — тот же канон, что _inspect_component state_owns_path.
    prev_same_path = (str(Path(prev.get("config_path") or "")) == str(item.get("config_path"))
                      if prev.get("config_path") else False)
    # issue #124 (F3/P1-2), часть 2/2: backup — свойство ПРОШЛОГО (файл .srouter-backup-* лежит
    # на диске и не исчезает от смены режима), provenance — свойство ТЕКУЩЕГО apply (создали/
    # перезаписали именно сейчас). Поэтому carried_backup вычисляется по одному-единственному
    # ограничителю (prev_same_path — path-ownership guard, cycle-review #111 finding 1) и НЕ
    # гейтится mode=='managed': раньше обе ветки preserve гейтились managed, и повторный apply со
    # skip/adopt после оборванного overwrite перезаписывал entry БЕЗ backup — оригинал пользователя
    # осиротевал, хотя его копия лежала рядом с target (_record_backup_intent пишет голый entry
    # без management, поэтому _is_managed_entry(prev) на нём ложен — гейтить backup-ветку им нельзя).
    # provenance-ветка гейт managed СОХРАНЯЕТ: при skip/adopt действия «создали/перезаписали» не
    # было, поле неприменимо (test_install_skipped_has_no_provenance) и не влияет на классификацию
    # component_facts для не-managed entry — писать его значило бы плодить противоречивый мусор.
    carried_backup = prev.get("backup") if prev_same_path else None
    if mode == "managed" and not backup and _is_managed_entry(prev) and carried_backup:
        provenance = _provenance_of(prev) or "overwrote"
    entry = _management_for(mode, item, provenance=provenance)
    if isinstance(prev.get("service_restore"), dict) and prev["service_restore"].get("config_path") == item.get("config_path"):
        entry["service_restore"] = prev["service_restore"]
        if "brew_paths_restore" in prev:
            entry["brew_paths_restore"] = prev["brew_paths_restore"]
    backup_ref = backup or carried_backup
    if backup_ref:
        entry["backup"] = backup_ref
        if prev_same_path and isinstance(prev.get("backup_metadata"), dict):
            entry["backup_metadata"] = prev["backup_metadata"]
    # cycle-review PR #290 (Codex + /review, независимо): created_at — нижняя граница возраста
    # backup'а, который discover_backups вправе засчитать за «доказательство overwrite ЭТОГО
    # install». Без неё retained backup (сохраняется НАМЕРЕННО, user_data_retained) от давно
    # завершённого install→uninstall цикла неотличим от backup'а текущего цикла: пользователь
    # вручную удаляет восстановленный файл, следующий install создаёт конфиг с нуля
    # (provenance='created', backup не пишется), а uninstall всё ещё находит СТАРЫЙ backup рядом
    # и восстанавливает устаревший чужой контент вместо удаления свежесозданного конфига.
    # Пишем только при 'created' — тем самым фиксируя момент, раньше которого валидных backup'ов
    # для ЭТОГО конфига быть не может; 'overwrote' в этой границе не нуждается (backup уже
    # известен по имени). Idempotent reinstall (той же строкой provenance) обязан СОХРАНИТЬ
    # исходный created_at, а не обновлять его на новый now — иначе повторный install молча
    # расширял бы окно доверия и снова впускал тот же старый backup.
    if provenance == "created":
        entry["created_at"] = (
            prev.get("created_at")
            if mode == "managed" and _is_managed_entry(prev) and prev_same_path and prev.get("created_at")
            else now
        )
    return entry


def _launchagent_entry(launchagent, now):
    """Форма detected_environment.launchagent (общий слой effect-time записи и финальной сверки)."""
    return {
        "label": launchagent.get("label"),
        "plist_path": launchagent.get("plist_path"),
        "dashboard_path": launchagent.get("dashboard_path"),
        "python_bin": launchagent.get("python_bin"),
        "management": {"mode": "managed", "managed": True},
        "last_loaded_at": now,
    }


def _record_network_channels(env, network):
    """Effect-time запись discovery-факта (network.channels) — ДО любых side-effect'ов apply.

    Каналы открываются в build_plan (discovery), и это факт о мире независимо от того, докатится ли
    apply до финальной записи. Раньше channels писались ТОЛЬКО в конце: холодный старт (state-файла
    ещё нет) + обрыв после _apply_dns = DNS реально указан на 127.0.0.1, а state не знает канала —
    rollback молча no-op'ился (issue #293 P1b, точечно закрыт #295 live-discovery; здесь закрыт
    СЛОЙ: знание пишется там же, где открыто). Fail-closed: отказ записи прерывает apply.
    """
    def mutate(state):
        merged = state.get("network")
        merged = merged if isinstance(merged, dict) else {}
        merged.update(network or {})
        state["network"] = merged
        runtime = state.setdefault("runtime", {})
        if "split_routes" not in runtime:
            detected = state.get("detected_environment") or {}
            runtime["split_routes_legacy"] = any(_is_managed_entry(entry) for entry in detected.values() if isinstance(entry, dict))
            runtime["split_routes"] = {}

    return _record_state_effect(env, mutate)


def _record_component_applied(env, name, item, mode, backup):
    """Effect-time запись формы владения компонента сразу после config-write+restart.

    mode/provenance/created_at существовали только в локальных переменных apply_install до финальной
    записи — обрыв испарял их, и каждое новое поле того же класса требовало очередного раунда
    cycle-review (issue #293 диагноз). Теперь эффект дописывает свою форму сам через ОБЩИЙ редьюсер
    _applied_component_entry — та же форма, которую сверит финальная запись.
    """
    def mutate(state):
        detected = state.get("detected_environment")
        detected = detected if isinstance(detected, dict) else {}
        prev = detected.get(name)
        prev = prev if isinstance(prev, dict) else {}
        detected[name] = _applied_component_entry(prev, item, mode, backup, now=env.now)
        state["detected_environment"] = detected

    return _record_state_effect(env, mutate)


def _dnsmasq_service_status(runner):
    for prefix in ("sh.brew.", "homebrew.mxcl."):
        result = runner([LAUNCHCTL, "print", "system/" + prefix + "dnsmasq"], 5)
        if not result.get("timeout") and result.get("rc") == 0:
            return "started" if re.search(r"^\s*state = running\s*$", result.get("out") or "", re.M) else "unknown"
        if result.get("timeout") or result.get("rc") != _LAUNCHCTL_SERVICE_NOT_FOUND:
            return "unknown"
    return "none"


def _record_service_original(env, name, item, runner=run):
    def mutate(state):
        detected = state.setdefault("detected_environment", {})
        entry = detected.get(name)
        entry = entry if isinstance(entry, dict) else {}
        detected[name] = entry
        original = entry.get("service_restore")
        if original and original.get("config_path") == item["config_path"]:
            return
        # A managed legacy install cannot tell us what ran before its first installation.
        same_path = entry.get("config_path") == item["config_path"]
        status = "unknown" if same_path and _is_managed_entry(entry) else item.get("service", "unknown")
        if name == "dnsmasq" and status != "unknown":
            status = _dnsmasq_service_status(runner)
        entry["service_restore"] = {"status": status, "config_path": item["config_path"], "phase": "pending",
                                    "config_existed": Path(item["config_path"]).exists(), "captured_at": env.now}
    return _record_state_effect(env, mutate)


def _brew_service_path_allowed(env, path):
    if not isinstance(path, (str, Path)) or not str(path):
        return False
    try:
        relative = Path(path).absolute().relative_to(env.prefix.absolute())
    except ValueError:
        return False
    return ".." not in relative.parts and (relative.parts[:2] == ("Cellar", "dnsmasq") or
            relative.parts in (("opt", "dnsmasq"), ("var", "homebrew", "linked", "dnsmasq")))


def _record_brew_service_paths(env, name):
    if name != "dnsmasq":
        return ""
    def mutate(state):
        entry = state["detected_environment"][name]
        if "brew_paths_restore" in entry:
            if (not isinstance(entry["brew_paths_restore"], list)
                    or any(not isinstance(record, dict) or not _brew_service_path_allowed(env, record.get("path"))
                           for record in entry["brew_paths_restore"])):
                raise ValueError("brew_paths_invalid")
            return
        cellar = env.prefix / "Cellar" / name
        paths = [cellar, *cellar.rglob("*"), env.prefix / "opt" / name,
                 env.prefix / "var/homebrew/linked" / name]
        original = []
        for path in paths:
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            original.append({"path": str(path.absolute()), "uid": info.st_uid, "gid": info.st_gid,
                             "mode": info.st_mode & 0o7777, "inode": info.st_ino})
        entry["brew_paths_restore"] = original
    return _record_state_effect(env, mutate)


def _record_launchagent_applied(env, plan):
    """Effect-time запись факта установки LaunchAgent (симметрично _record_component_applied)."""
    launchagent = plan.get("launchagent") or {}

    def mutate(state):
        detected = state.get("detected_environment")
        detected = detected if isinstance(detected, dict) else {}
        detected["launchagent"] = _launchagent_entry(launchagent, env.now)
        state["detected_environment"] = detected

    return _record_state_effect(env, mutate)


def _write_state_after_apply(env, plan, modes, backups, launchagent_action=None):
    """Финальная СВЕРКА state (reconciliation), не единственный источник фактов (issue #293).

    После структурного фикса каждый side-effect уже записал свой результат (_record_backup_intent,
    _record_network_channels, _record_component_applied, _record_launchagent_applied); здесь те же
    значения пересчитываются теми же редьюсерами (_applied_component_entry/_launchagent_entry) —
    запись идемпотентна и не изобретает новых фактов. Единственное содержательно новое здесь —
    bookkeeping без side-effect-семантики: brew/last_checked_at/runtime.last_apply.
    """
    state, readable = local_state.load_state_checked(path=env.state_path)
    if not readable:
        return "state_unreadable"
    detected = state.get("detected_environment")
    detected = detected if isinstance(detected, dict) else {}
    for name, item in plan["components"].items():
        mode = modes.get(name, "skipped")
        prev = detected.get(name)
        prev = prev if isinstance(prev, dict) else {}
        if mode == "protected":
            # Не переписываем protection/previous/backup, которые создала двухфазная root-транзакция.
            # Reinstall лишь подтверждает, что защищённый компонент намеренно оставлен как есть.
            detected[name] = dict(prev)
            detected[name]["service"] = "protected-system"
            continue
        detected[name] = _applied_component_entry(prev, item, mode, backups.get(name), now=env.now)
    if launchagent_action:
        detected["launchagent"] = _launchagent_entry(plan.get("launchagent") or {}, env.now)
    detected["brew"] = plan.get("homebrew")
    detected["last_checked_at"] = env.now
    state["detected_environment"] = detected

    network = state.get("network")
    network = network if isinstance(network, dict) else {}
    network.update(plan.get("network") or {})
    state["network"] = network

    runtime = state.get("runtime")
    runtime = runtime if isinstance(runtime, dict) else {}
    runtime["last_apply"] = env.now
    runtime["last_error"] = None
    state["runtime"] = runtime
    if local_state.save_state(state, path=env.state_path) is None:
        return "state_write_failed"
    return ""


def apply_install(env=None, *, confirm=False, choices=None, runner=run, port_checker=port_open, install_launchagent=True, force_endpoint_overwrite=False):
    """Применить план. Без confirm или без выбора по конфликту ничего не пишет."""
    env = env or InstallEnv.from_env()
    choices = choices or {}
    if not confirm:
        return {"ok": False, "blocked": ["confirmation_required"], "actions": []}

    plan = build_plan(env=env, runner=runner, port_checker=port_checker)
    unresolved = []
    for name, item in plan["components"].items():
        choice = choices.get(name)
        # #416: квиз adopt/overwrite/skip упразднён. foreign_config/foreign_port авторазрешаются
        # дефолтным путём — backup → перегенерация → рестарт (ниже, needs_backup гарантирует копию
        # оригинала). Блокируют ТОЛЬКО конфликты вне AUTO_RESOLVES (non_brew_binary и будущие типы)
        # без явного флага: перезапись конфига чужой бинарник не решает (cycle-review #111 c1 f2).
        if item.get("conflict") and not _conflicts_auto_resolved(item) and choice not in CHOICES:
            unresolved.append(name)
    if unresolved:
        return {"ok": False, "blocked": unresolved, "actions": [], "plan": plan}

    _state, state_readable = local_state.load_state_checked(path=env.state_path)
    if not state_readable:
        return {"ok": False, "blocked": ["state_unreadable"], "actions": [], "plan": plan}

    modes = {}
    for name, item in plan["components"].items():
        if item.get("protected"):
            modes[name] = "protected"
        elif choices.get(name) == "adopt":
            modes[name] = "adopted"
        elif choices.get(name) == "skip":
            modes[name] = "skipped"
        else:
            modes[name] = "managed"

    if modes.get("xray") == "managed":
        guard_error = _traffic_guard_preflight_error(env)
        if guard_error:
            return {"ok": False, "blocked": ["traffic_guard_invalid"], "error": guard_error, "actions": [], "plan": plan}

    needs_brew = any(mode == "managed" for mode in modes.values())
    if needs_brew and not plan.get("homebrew", {}).get("available"):
        return {"ok": False, "blocked": ["homebrew_missing"], "actions": [], "plan": plan}

    service = plan.get("network", {}).get("channels", {}).get("wifi_service")
    if service and modes.get("dnsmasq") == "managed":
        current = _read_dns_servers(service, runner)
        dns_error = _dns_restore_preflight(_state, service, current)
        if dns_error:
            return {"ok": False, "blocked": [dns_error], "actions": [], "plan": plan}

    # issue #293 (структурный фикс): discovery-факт (network.channels) фиксируется ПЕРВЫМ — до любых
    # мутаций. Все preflight-гейты выше уже прошли: дальше apply собирается мутировать мир, и знание,
    # нужное rollback'у (канал DNS), обязано быть в state раньше первого side-effect'а.
    channels_error = _record_network_channels(env, plan.get("network"))
    if channels_error:
        return {"ok": False, "blocked": [channels_error], "actions": [], "plan": plan}

    actions = []
    backups = {}
    for name in COMPONENTS:
        mode = modes.get(name)
        item = plan["components"][name]
        if mode in ("adopted", "skipped", "protected"):
            actions.append({"component": name, "mode": mode, "changed": False})
            continue

        # The recovery keeper must not race an intentional config/service transaction.
        lock = (local_state._routing_config_lock(Path(item["config_path"]))
                if name == "xray" else nullcontext())
        with lock:
            original_error = _record_service_original(env, name, item, runner)
            if original_error:
                return {"ok": False, "blocked": [original_error], "actions": actions, "plan": plan}
            package_error = _record_package_intent(env, name, runner)
            if package_error:
                return {"ok": False, "blocked": [package_error], "actions": actions, "plan": plan}
            installed = _ensure_package(name, runner)
            package_error = _record_package_result(env, name, runner)
            if not installed or package_error:
                return {"ok": False, "blocked": ([f"{name}_install_failed"] if not installed else [])
                        + ([package_error] if package_error else []), "actions": actions, "plan": plan}
            ownership_error = _record_brew_service_paths(env, name)
            if ownership_error:
                return {"ok": False, "blocked": [ownership_error], "actions": actions, "plan": plan}
            config_path = Path(item["config_path"])
            # #416: backup ЛЮБОГО существующего конфига без нашего маркера — единое правило для авто-пути
            # (foreign/reclaimable), явного overwrite и краёв между ними. Маркерный конфиг — наш
            # (генератор его писал), его перегенерация не теряет пользовательских данных → без backup.
            # Прежняя формула (overwrite-ИЛИ-reclaimable) различала «свой старый» и «чужой»; с авторазрешением
            # #416 различие исчезло, а backup при перезаписи чужого стал обязательным дефолтом.
            needs_backup = config_path.exists() and not _has_marker(config_path)
            if needs_backup:
                backup = _backup(config_path, env)
                if not backup:
                    return {"ok": False, "blocked": [f"{name}_backup_failed"], "actions": actions, "plan": plan}
                # state-first (issue #124): порядок «backup на диск → state знает → мутация target»
                # обязателен без исключений. Между _backup и следующим оператором, способным завершить
                # функцию (включая xray endpoint-guard ниже — он бэкапится ДО этой проверки), ничего
                # не должно быть, иначе окно остаётся, просто уже. Fail-closed: не смогли зафиксировать —
                # не продолжаем, target не мутирован.
                intent_error = _record_backup_intent(env, name, config_path, backup)
                if intent_error:
                    return {"ok": False, "blocked": [f"{name}_backup_state_write_failed"],
                            "error": intent_error, "actions": actions, "plan": plan}
                backups[name] = backup
            # #200: защита от перезаписи рабочего xray config placeholder'ом. gen_xray_config генерит из
            # local_state.active_node() — если state держит placeholder test-IP 203.0.113.x, а существующий
            # РАБОЧИЙ xray config — реальный VPS-address (вписан руками / старая генерация), apply перезаписал
            # бы рабочий config placeholder'ом и сломал прокси (когда VPS оживёт). srouter-critical-infra-24-7:
            # лучше заблокировать apply, чем затереть рабочий конфиг. force_endpoint_overwrite — осознанный
            # escape-hatch (как adopt для foreign-config): пользователь подтверждает перезапись.
            # cycle-review Codex critical 0.94: блокируем и когда СУЩЕСТВУЮЩИЙ xray config unreadable/no_active
            # (битый JSON / без active) при placeholder local — это НЕ fresh install (config существует),
            # перезапись + restart превратит recoverable on-disk corruption в outage. xray_status=absent
            # (= fresh install, файла нет) — единственный случай, где apply свободен.
            if name == "xray" and mode == "managed" and not force_endpoint_overwrite:
                cmp = local_state.compare_endpoint_with_xray(
                    state_path=env.state_path, xray_config_path=config_path
                )
                if cmp["placeholder"] and not cmp["synced"]:
                    xray_status = cmp.get("xray_status", "absent")
                    if xray_status == "absent":
                        pass  # fresh install — нечего ломать, apply свободен
                    elif xray_status in ("unreadable", "no_active"):
                        return {"ok": False, "blocked": ["xray_endpoint_overwrite_blocked"],
                                "error": (f"active_node endpoint_host={cmp['local']!r} — placeholder, а "
                                          f"СУЩЕСТВУЮЩИЙ xray config {config_path} — {xray_status} (битый/без "
                                          f"active). xray ещё может крутить ранее загруженный реальный endpoint; "
                                          f"apply перезапишет config placeholder'ом + restart → outage. "
                                          f"Почини xray config или --force-endpoint-overwrite для осознанной "
                                          f"перезаписи."),
                                "actions": actions, "plan": plan}
                    else:  # ok + drift: рабочий xray держит реальный address, отличающийся от placeholder local
                        return {"ok": False, "blocked": ["xray_endpoint_overwrite_blocked"],
                                "error": (f"active_node endpoint_host={cmp['local']!r} — placeholder, а рабочий "
                                          f"xray config держит реальный address {cmp['xray']!r}. apply перезапишет "
                                          f"рабочий xray placeholder'ом и сломает прокси. "
                                          f"Запусти `srouter sync` (импорт address из xray в local.json) "
                                          f"или --force-endpoint-overwrite для осознанной перезаписи."),
                                "actions": actions, "plan": plan}
            if not _write_component_config(name, env):
                return {"ok": False, "blocked": [f"{name}_config_write_failed"], "actions": actions, "plan": plan}
            restart = _restart_component(name, runner, port_checker=port_checker)
            if restart.get("timeout") or restart.get("rc") != 0:
                return {"ok": False, "blocked": [f"{name}_restart_failed"], "actions": actions, "plan": plan}
            # issue #293 (структурный фикс): полный эффект компонента (config+restart) фиксирует форму
            # владения (mode/provenance/created_at/backup) СРАЗУ — до _apply_dns и до следующих
            # компонентов, не дожидаясь финальной сверки. Записано ровно то, что уже произошло:
            # маркер на диске подтверждает владение, значит claim managed честен (#110 Дефект 1 не
            # воспроизводится). Fail-closed: не зафиксировано — не продолжаем.
            effect_error = _record_component_applied(env, name, item, mode, backups.get(name))
            if effect_error:
                return {"ok": False, "blocked": [f"{name}_state_write_failed"], "error": effect_error,
                        "actions": actions, "plan": plan}
            # Ротация поколений (PR-2 #339, контракт §3): effect уже зафиксирован, свежее
            # поколение названо в state — старые сверх окна можно чистить. Поинтеры
            # неприкосновенны (fail-closed), сбой чистки install не роняет (best-effort).
            rotation = _rotate_component_backups(env, config_path)
            if name == "dnsmasq":
                dns = _apply_dns(env, plan, runner)
                if dns.get("timeout") or dns.get("rc") != 0:
                    return {"ok": False, "blocked": ["dns_apply_failed"], "error": dns.get("err"),
                            "actions": actions, "plan": plan}
            action = {"component": name, "mode": mode, "changed": True}
            if backups.get(name):
                # #416: однострочный отчёт «что перезаписано, где backup» — ссылка в action для CLI/скриптов.
                action["backup"] = backups[name]
            # noisy-log-better-than-no-log (review #350): best-effort-ротация не роняет install,
            # но её сбой/пропуск обязан быть виден СРАЗУ — в actions и логе, а не только спустя
            # циклы в doctor-грани «накопление» (PR-3) без причины.
            if rotation.get("failed"):
                _log.warning("%s: ротация бэкапов не удалила %d поколение(й): %s",
                             name, len(rotation["failed"]),
                             ", ".join(str(p) for p in rotation["failed"]))
                action["rotation"] = {"status": "rotation_failed",
                                      "failed": [str(p) for p in rotation["failed"]]}
            elif rotation.get("skipped"):
                _log.warning("%s: ротация бэкапов пропущена (%s) — поколения не тронуты",
                             name, rotation["skipped"])
                action["rotation"] = {"status": "rotation_skipped", "reason": rotation["skipped"]}
            actions.append(action)

    launchagent_action = None
    if install_launchagent:
        launchagent_ok, launchagent_error = _install_launchagent(env, runner)
        if not launchagent_ok:
            return {"ok": False, "blocked": [launchagent_error], "actions": actions, "plan": plan}
        # Префикс стадии — симметрично {name}_state_write_failed у компонентов: blocked-код обязан
        # быть самодостаточным (отказ effect-записи launchagent ≠ отказ финальной сверки в логе).
        la_state_error = _record_launchagent_applied(env, plan)
        if la_state_error:
            return {"ok": False, "blocked": [f"launchagent_{la_state_error}"],
                    "error": la_state_error, "actions": actions, "plan": plan}
        launchagent_action = {"component": "launchagent", "mode": "managed", "changed": True}
        actions.append(launchagent_action)

    state_error = _write_state_after_apply(env, plan, modes, backups, launchagent_action=launchagent_action)
    if state_error:
        return {"ok": False, "blocked": [state_error], "actions": actions, "plan": plan}
    return {"ok": True, "blocked": [], "actions": actions, "plan": plan}


def _is_managed_entry(entry):
    if not isinstance(entry, dict):
        return False
    management = entry.get("management")
    management = management if isinstance(management, dict) else {}
    return management.get("managed") is True or management.get("mode") == "managed"


def _is_adopted_entry(entry):
    if not isinstance(entry, dict):
        return False
    management = entry.get("management")
    management = management if isinstance(management, dict) else {}
    return management.get("mode") == "adopted"


def _is_restored_entry(entry):
    if not isinstance(entry, dict):
        return False
    management = entry.get("management")
    management = management if isinstance(management, dict) else {}
    return management.get("mode") == "restored"


def _provenance_of(entry):
    """provenance компонента: 'created' | 'overwrote' | None (issue #112 Часть 2).

    None = legacy state (до #112, нет поля) или non-managed (adopted/skipped/restored — semantics
    не применима). created = srouter создал конфиг с нуля (нет backup). overwrote = перезаписал чужой.
    Симметрично по стилю _is_managed_entry/_is_adopted_entry/_is_restored_entry.
    """
    if not isinstance(entry, dict):
        return None
    management = entry.get("management")
    management = management if isinstance(management, dict) else {}
    return management.get("provenance")


def _is_created_entry(entry):
    return _provenance_of(entry) == "created"


def _resolve_backup(entry, discovered, *, not_before=None, config_path=None):
    """Какой backup считать оригиналом пользователя: (path|None, ambiguous: bool).

    ПРИОРИТЕТ: названное state — сильнее найденного на диске. Discovery восполняет МОЛЧАНИЕ state
    (обрыв до записи), но не переспаривает его: подменить названный backup «похожим» соседом значит
    тихо восстановить чужой контент, выдав это за успешный откат.
      state назвал backup, файл жив   → (он, False)  — даже вне parent-директории target;
      state назвал backup, файл мёртв → (None, False) — НЕ подставляем найденное; component_facts
                                        даст leftover по state_backup_missing (оператор узнает);
      state молчит, 0 кандидатов (после фильтра not_before) → (None, False) — восстанавливать нечего;
      state молчит, ровно 1 (после фильтра)                 → (он, False)  — ради этого случая и
                                                                затевалась disk-discovery;
      state молчит, >1 (после фильтра)                      → (None, True) — ambiguous: оператору
                                                                список, fail-closed.

    Политика при НЕСКОЛЬКИХ кандидатах — не угадывать. Цикл install→uninstall→install штатно
    оставляет несколько .srouter-backup-*, и «взять самый свежий» — ловушка: при обрыве ВТОРОГО
    install самый свежий backup является копией srouter-конфига, а оригинал пользователя лежит в
    самом СТАРОМ. Молчаливый автовыбор потерял бы его — ровно тот класс последствий, что мы чиним.

    ФИЛЬТР not_before (cycle-review этого PR, Codex + /review независимо, оба нашли один P1): backup,
    ОСТАВШИЙСЯ от давно завершённого install→uninstall цикла (retained НАМЕРЕННО, user_data_retained),
    физически неотличим от backup'а ЭТОГО цикла — оба лежат рядом с config_path и парсятся как валидный
    timestamp. Без фильтра: install перезаписал foreign A (backup создан) → uninstall восстановил A,
    backup остался на диске → пользователь вручную удалил A → новый install создал конфиг с нуля
    (provenance='created', backup не пишется — нечего было бэкапить) → uninstall снова находит СТАРЫЙ
    backup как единственного кандидата → component_facts классифицирует как restore вместо remove →
    восстанавливается устаревший чужой контент поверх только что созданного конфига. not_before —
    момент создания ТЕКУЩЕГО конфига (entry['created_at'], пишут _record_component_applied /
    _write_state_after_apply через общий редьюсер — только для provenance='created'); кандидаты со
    stamp строго раньше этого момента доказанно принадлежат
    ПРЕДЫДУЩЕМУ install-циклу и отбрасываются ДО подсчёта len(discovered) — иначе retained-relic мог бы
    выдать себя за «единственного» и обойти даже политику ambiguous.
    """
    stated = entry.get("backup") if isinstance(entry, dict) else None
    if stated:
        # state НАЗВАЛ конкретный backup — это сильнейшее из доступных утверждений о том, где лежит
        # оригинал. Discovery существует, чтобы восполнить МОЛЧАНИЕ state (обрыв до записи), а не
        # чтобы переспорить его: подмена названного файла найденным «похожим» тихо восстановила бы
        # чужой контент. Поэтому:
        #   - названный файл жив → берём его (даже вне parent-директории target: legacy/ручной путь);
        #   - названный файл мёртв → НЕ подставляем найденное молча (cycle-review #124 P1: ровно один
        #     случайный сосед подменял названный backup, и apply_uninstall докладывал ok без leftover).
        #     Возвращаем «нечего восстанавливать» — дальше component_facts даст leftover по
        #     state_backup_missing, и оператор увидит, что откат НЕ состоялся.
        #
        # ИСКЛЮЧЕНИЕ (найдено при слиянии части 1/2 с частью 2/2, до открытия PR): not_before обязан
        # применяться и здесь, не только к discovered ниже. preserve-логика _write_state_after_apply
        # (carried_backup) переносит backup НЕЗАВИСИМО от provenance — значит entry с
        # provenance='created' (target пересоздан с нуля, needs_backup=False в ЭТОМ apply) теперь
        # может нести stated backup из ПРЕДЫДУЩЕГО managed/restored-цикла того же пути. Раньше эта
        # комбинация была недостижима (created гарантированно означал backup=None), поэтому проверка
        # здесь отсутствовала — но once carried_backup стал не гейтиться managed, гарантия исчезла.
        # not_before (created_at) — тот же сигнал, которым мы уже отсекаем retained-relic в discovered;
        # применяем его симметрично и к stated, иначе устаревший pointer обходит защиту через «сильный»
        # приоритет над discovery.
        #
        # cycle-review PR #294 (Codex): непарсимое имя — НЕ доказательство recency, а её ОТСУТСТВИЕ.
        # Названный backup вправе иметь произвольное (legacy/ручное) имя — _parse_backup_stamp вернёт
        # None не только для retained-relic, но и для ЛЮБОГО non-canonical имени. Раньше stated_stamp
        # is None пропускал ветку not_before целиком (конъюнкция требовала stated_stamp is not None) и
        # падал в безусловный accept ниже — устаревший legacy-pointer, унесённый carried_backup из
        # mode='restored'/'adopted' prev-entry (гейт по нему снят, только prev_same_path), обходил
        # not_before и восстанавливался поверх свежесозданного (provenance='created') конфига (issue
        # #124 P1: silent data loss, воспроизведено end-to-end). Fail-closed: когда recency вообще
        # нельзя подтвердить (not_before задан, а имя не парсится), не доверяем — так же, как мёртвому
        # named backup ниже.
        stated_stamp = _parse_backup_stamp(Path(stated).name[len(Path(config_path).name + _BACKUP_INFIX):]) \
            if config_path and Path(stated).name.startswith(Path(config_path).name + _BACKUP_INFIX) else None
        if not_before is not None and stated_stamp is None:
            stated = None
        elif not_before is not None and stated_stamp < not_before:
            stated = None
        elif Path(stated).is_file():
            return Path(stated), False
        else:
            return None, False
    if not_before is not None:
        # Suffix вычисляем ТЕМ ЖЕ способом, что и discover_backups (slice от длины конкретного
        # config_path.name + INFIX), а не split(INFIX, 1) по первому вхождению: если бы имя самого
        # target когда-нибудь содержало ".srouter-backup-" как подстроку (сейчас невозможно — три
        # компонента с фиксированными именами config/config.json/dnsmasq.conf, но это внутренний
        # инвариант _resolve_backup не обязан предполагать), split молча срезал бы suffix неверно и
        # фильтр давал бы неправильный результат вместо явного None → fail-open (не сужать).
        prefix = (Path(config_path).name + _BACKUP_INFIX) if config_path else _BACKUP_INFIX
        discovered = [candidate for candidate in discovered
                      if (_parse_backup_stamp(candidate.name[len(prefix):]) or not_before)
                      >= not_before]
    if not discovered:
        return None, False
    if len(discovered) == 1:
        # state молчит (обрыв до записи) — единственный кандидат однозначен: это ровно тот случай,
        # ради которого затевалась disk-discovery (P1-3/F1).
        return discovered[0], False
    return None, True


def component_facts(name, env, entry, *, config_path=None):
    """Единый редьюсер состояния компонента: три факта о мире → безопасное действие (issue #124).

    ЗАЧЕМ ОДНА ФУНКЦИЯ НА ДВА ПОТОКА. До неё вывод «что это за компонент» существовал в двух
    независимых реализациях — _inspect_component (install) и _component_uninstall_item (uninstall).
    Корень issue #110 был сформулирован ровно так: «install верил файлу, uninstall верил state».
    issue #124 — рецидив того же на третьем факте (backup): install знал про backup, uninstall не мог
    узнать. Общий редьюсер закрывает класс, а не очередной экземпляр.

    ТРИ ИСТОЧНИКА (ничего не пишет, subprocess не зовёт — чистая функция от диска и state):
      1. target на диске: существует ли, есть ли srouter-маркер («живой арбитр», _has_marker);
      2. backup'ы на диске: discover_backups рядом с config_path (доказательство);
      3. state-entry: management.mode/managed/provenance + backup (память) + created_at (нижняя
         граница возраста backup'а, которую cycle-review этого PR добавил вместе с фиксом P1 ниже).

    КЛЮЧЕВОЕ СВОЙСТВО: функция НЕ ЗНАЕТ, был ли crash. Она не различает «install завершился» и
    «install оборвался» — смотрит на три факта и выводит, что безопасно сделать. Поэтому crash
    перестаёт быть отдельным случаем, требующим отдельной ветки кода; шесть P1 issue #124 — это шесть
    комбинаций тех же трёх фактов, и все шесть попадают в одну таблицу ниже.

    recovery:
      none            — трогать нечего (конфига нет / он чужой без нашей истории);
      restore         — вернуть оригинал пользователя из backup;
      remove          — удалить конфиг, созданный srouter'ом с нуля (provenance='created', backup нет);
      orphaned_backup — наш конфиг + backup на диске, но state молчит (обрыв ДО записи state):
                        восстановимо, отличается от restore только происхождением знания;
      ambiguous       — несколько backup'ов, state не разрешает → оператору (fail-closed);
      leftover        — состояние определённо небезопасное для записи → сообщить, ничего не трогать.

    Таблица (маркер | state.managed | state.backup | disk backups → recovery):
      нет маркера, файла нет            → none              ничего не делали
      маркер, managed, backup жив       → restore           штатный overwrite
      маркер, managed, backup мёртв, 0  → leftover          state лжёт — не удалять вслепую
      маркер, managed created, 0        → remove            штатный created
      маркер, managed created, >=1      → restore           F2/P1-1: диск бьёт деградировавший state,
                                                              НО только backup ⩾ created_at (cycle-review
                                                              этого PR: retained-relic прошлого цикла
                                                              не считается — см. _resolve_backup not_before)
      маркер, entry НЕТ, ровно 1        → orphaned_backup   P1-3/F1: обрыв до записи state
      маркер, entry НЕТ, 0              → remove            #416: наш created-конфиг — маркер решает,
                                                              state — ускоритель, не доказательство
      маркер, legacy managed, 0         → remove            #416: создан srouter (adopts маркер не несут)
      маркер, >1 backup, state молчит   → ambiguous         не выбираем «свежий»
      БЕЗ маркера, managed              → leftover          stale-managed (#110 Дефект 1)
      БЕЗ маркера, не managed           → none              true-foreign: чужое рядом легитимно (#110)
      adopted/restored (любые факты)    → none              srouter намеренно не владеет файлом

    Порядок ветвления — часть контракта: adopted/restored → «не наш файл» (маркер) → ambiguous →
    действия. Каждая следующая проверка имеет смысл только если предыдущая подтвердила право писать.
    """
    path = Path(config_path or (entry.get("config_path") if isinstance(entry, dict) else None)
                or env.component_paths(name)["config"])
    entry = entry if isinstance(entry, dict) else {}
    marker_present = path.exists() and _has_marker(path)
    managed = _is_managed_entry(entry)
    adopted = _is_adopted_entry(entry)
    restored = _is_restored_entry(entry)
    provenance = _provenance_of(entry)
    original = entry.get("service_restore")
    original = original if isinstance(original, dict) else {}
    created_before_write = (original.get("config_path") == str(path) and original.get("config_existed") is False)
    if created_before_write and provenance is None:
        provenance = "created"
    discovered = discover_backups(path)
    # not_before (cycle-review этого PR): для created-конфига entry несёт created_at — момент, раньше
    # которого валидных backup'ов для ЭТОГО config_path быть не может. Отсекает retained-relic от
    # предыдущего install→uninstall цикла, не давая ему выдать себя за «единственного» кандидата.
    not_before = (_parse_backup_stamp_or_none(entry.get("created_at") or original.get("captured_at"))
                  if provenance == "created" else None)
    backup, ambiguous = _resolve_backup(entry, discovered, not_before=not_before, config_path=path)

    facts = {
        "name": name,
        "config_path": str(path),
        "config_present": path.exists(),
        "marker_present": marker_present,
        "managed": managed,
        "adopted": adopted,
        "restored": restored,
        "provenance": provenance,
        "backup": str(backup) if backup else "",
        "discovered_backups": [str(p) for p in discovered],
        "state_backup_missing": bool(entry.get("backup")) and not Path(entry["backup"]).is_file(),
    }

    # adopted/restored — srouter намеренно не владеет файлом; чужая история не даёт прав (канон
    # «никогда молча не adopt» в обратную сторону: и не откатывать чужое молча).
    #
    # cycle-review этого PR (Codex, round 2): доверяем adopted/restored ТОЛЬКО когда маркер на target
    # отсутствует. Сценарий-нарушитель: компонент adopted → пользователь ЯВНО выбирает overwrite в
    # следующем apply (modes строится из choices.get(name), prev-state НЕ проверяется — adopted не
    # блокирует выбор overwrite) → target реально перезаписан srouter'ом, backup adopted-оригинала
    # создан → crash ДО финальной _write_state_after_apply → entry в state ВСЁ ЕЩЁ несёт mode='adopted'
    # (запись, которая заменила бы его, не состоялась). Без этой проверки component_facts короткое
    # замыкание на устаревшем adopted=True игнорировало бы живой маркер и новый backup — uninstall
    # репортил бы «adopted — left untouched», оставляя srouter-конфиг на месте и осиротив backup
    # истинного adopted-оригинала НАВСЕГДА (тот же класс потери, что и P1-3, просто через adopted/
    # restored вместо managed). Живой маркер — то же самое доказательство «install реально произошёл
    # ПОСЛЕ adopt/restore», что уже используется для managed-веток ниже (state деградировал, диск
    # бьёт); симметрия здесь обязательна, а не опция.
    if (adopted or restored) and not marker_present:
        facts["recovery"] = "none"
        return facts
    if not marker_present:
        # Живой арбитр говорит «файл не наш». Проверяется РАНЬШЕ ambiguous: неоднозначность backup'ов
        # имеет смысл только для файла, который мы вправе трогать. Иначе чужой конфиг, рядом с которым
        # случайно лежат похожие по имени файлы (остатки давнего install по этому пути), попадал бы в
        # ambiguous → leftover → rc=2, нарушая границу #110: «true-foreign (srouter не ставил) → НЕ
        # leftover, чужое рядом легитимно» (cycle-review #111 cycle 2 finding B).
        # Единственное, что требует внимания, — след в state о том, что srouter сюда ставил
        # (stale-managed, #110 Дефект 1) → leftover, но по-прежнему без записи на диск.
        facts["recovery"] = "leftover" if managed else "none"
        return facts
    if ambiguous:
        # Файл наш (маркер), но какой из backup'ов оригинал пользователя — неизвестно. Любое действие
        # рискует записать не тот контент, поэтому раньше remove/restore и без записи на диск.
        facts["recovery"] = "ambiguous"
        return facts
    # Дальше: маркер на месте — файл ДОКАЗАННО наш, писать по нему безопасно.
    if backup:
        # backup есть — значит был overwrite, и у пользователя есть что вернуть. Работает и когда
        # state деградировал до provenance='created' (F2/P1-1), и когда entry потерян целиком
        # (P1-3/F1): диск — доказательство, state — лишь память о нём.
        facts["recovery"] = "restore" if managed else "orphaned_backup"
        return facts
    if (managed or created_before_write) and provenance == "created":
        facts["recovery"] = "remove"
        return facts
    if facts["state_backup_missing"]:
        # state обещает backup, которого на диске нет — fail-closed #124 (не гейтим на managed:
        # обещание оригинала есть — удалять нельзя, вдруг оригинал ещё вернётся; восстановить нечем).
        facts["recovery"] = "leftover"
        return facts
    # #416: provenance из файлового маркера. Сюда доходим только с живым маркером — файл писал наш
    # генератор (adopt-конфиги маркера не несут: adopt не переписывает файл), а backup нет ни на
    # диске, ни в обещаниях state → восстанавливать нечего → это наш created-конфиг, удалить.
    # До #416 ветка была leftover/«left untouched»: потеря state навсегда выводила компонент из-под
    # контроля uninstall (несимметрия из #416: «xray остался висеть», инцидент 2026-10-10).
    facts["recovery"] = "remove"
    return facts
