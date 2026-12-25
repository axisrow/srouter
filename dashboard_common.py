import importlib.util
import ipaddress
import logging
import re
from pathlib import Path

import local_state

_log = logging.getLogger("srouter.dashboard_common")

# --- захардкоженные факты окружения (проверены) ---
BREW = "/opt/homebrew/bin/brew"          # абсолютный путь: launchd/GUI PATH его не содержит
CURL = "/usr/bin/curl"
ROUTE = "/sbin/route"
IFCONFIG = "/sbin/ifconfig"
OSASCRIPT = "/usr/bin/osascript"
PING = "/sbin/ping"
SCUTIL = "/usr/sbin/scutil"
NETWORKSETUP = "/usr/sbin/networksetup"
CHANNEL_TARGETS = ("wifi", "usb")
CHANNEL_SERVICE_KEYS = {"wifi": "wifi_service", "usb": "usb_tether_service"}

# Адреса инфраструктуры — из локального srouter_config.py (не в репозитории).
# Скопируй шаблон: cp srouter_config.example.py srouter_config.py
# Загружаем файл рядом с модулем (не из cwd), чтобы работало под launchd и при запуске
# команды `srouter` из произвольного каталога — тот же паттерн, что в local_state/hot_routes.
_CFG_PATH = Path(__file__).resolve().parent / "srouter_config.py"
try:
    _spec = importlib.util.spec_from_file_location("_srouter_config", _CFG_PATH)
    if _spec is None or _spec.loader is None:
        # spec/loader None — путь не файл/недоступен: та же каноническая ошибка, что для FileNotFoundError ниже
        raise SystemExit("Нет srouter_config.py — скопируй: cp srouter_config.example.py srouter_config.py")
    _cfg = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_cfg)
    GATEWAY = _cfg.GATEWAY
    VPN_SERVER = _cfg.VPN_SERVER
    VPN_EXIT_IP = _cfg.VPN_EXIT_IP
    # Опциональное поле: префиксы имён физических интерфейсов (split-route идёт через
    # физический канал, не через VPN/utun). Источник истины — config, а не baked-in литерал
    # 'en' в probe-коде: у пользователя физический канал может называться иначе (см. issue #82).
    # Дефолт ("en",) сохраняет поведение macOS Wi-Fi/USB-tether (en0/en1/en5…).
    _raw_prefixes = getattr(_cfg, "PHYSICAL_IFACE_PREFIXES", ("en",))
except FileNotFoundError:
    raise SystemExit("Нет srouter_config.py — скопируй: cp srouter_config.example.py srouter_config.py")
except Exception as _exc:  # noqa: BLE001 — намеренно широкий guard: exec_module выполняет
    # произвольный код srouter_config.py, ошибка там может быть любого типа (SyntaxError,
    # AttributeError, ValueError...). Любая из них должна остановить старт с понятным
    # сообщением, а не тихо провалиться в трудноотлаживаемый AttributeError ниже по коду.
    raise SystemExit(f"srouter_config.py повреждён или неполон: {_exc}")

# Нормализуем: только непустые строки-префиксы; битое значение → безопасный дефолт.
if isinstance(_raw_prefixes, (list, tuple)):
    PHYSICAL_IFACE_PREFIXES = tuple(p for p in _raw_prefixes if isinstance(p, str) and p)
else:
    PHYSICAL_IFACE_PREFIXES = ("en",)

# === Единый источник констант прокси (issue #155) ===
# Порты privoxy (8118) и xray SOCKS (10808) раньше дублировались по health.py,
# gen_xray_config.py, dashboard_common.py → при смене порта легко забыть копию →
# рассинхронизация и трудноотлаживаемые баги маршрутизации. Теперь литералы живут
# ТОЛЬКО здесь (канон more-options-better: единый модуль констант), все производные
# имена выражены через них. Гвард против re-дублирования — tests/test_proxy_constants.py.
PRIVOXY_PORT = 8118
XRAY_SOCKS_PORT = 10808
PRIVOXY_ADDR = ("127.0.0.1", PRIVOXY_PORT)
XRAY_SOCKS_ADDR = ("127.0.0.1", XRAY_SOCKS_PORT)
# Обратная совместимость: короткие имена, на которые уже завязан код (dashboard_*.py).
PRIVOXY = PRIVOXY_ADDR
XRAY_SOCKS = XRAY_SOCKS_ADDR
HTTP_PROXY_URL = f"http://{PRIVOXY_ADDR[0]}:{PRIVOXY_ADDR[1]}"
# SOCKS5 напрямую в xray (минуя privoxy) — для клиентов, умеющих SOCKS нативно (Codex — в ALL_PROXY;
# HTTP(S)_PROXY Codex получает HTTP-плечо того же входа, #499).
# socks5h:// = DNS резолвится прокси (важно за GFW); socks5:// — для Chromium --proxy-server (не понимает socks5h).
SOCKS_PROXY_URL = f"socks5h://{XRAY_SOCKS_ADDR[0]}:{XRAY_SOCKS_ADDR[1]}"
SOCKS_PROXY_URL_CHROMIUM = f"socks5://{XRAY_SOCKS_ADDR[0]}:{XRAY_SOCKS_ADDR[1]}"
# NO_PROXY gui-wrapper'ов (codex GUI launchctl-канон zai-direct-no-proxy + claude-app):
# loopback + z.ai,.z.ai — единый источник (канон #155; ревью #404: дубликат в двух
# wrapper-модулях тихо разошёлся бы при эволюции z.ai-политики).
GUI_NO_PROXY = "localhost,127.0.0.1,::1,z.ai,.z.ai"
PROBE_SOCKS_HOST = "127.0.0.1"
NODE_PROBE_TTL_SEC = 300

__all__ = [
    "BREW",
    "CURL",
    "ROUTE",
    "IFCONFIG",
    "OSASCRIPT",
    "PING",
    "SCUTIL",
    "NETWORKSETUP",
    "CHANNEL_TARGETS",
    "CHANNEL_SERVICE_KEYS",
    "GATEWAY",
    "VPN_SERVER",
    "VPN_EXIT_IP",
    "PHYSICAL_IFACE_PREFIXES",
    "PRIVOXY_ADDR",
    "PRIVOXY_PORT",
    "XRAY_SOCKS_ADDR",
    "XRAY_SOCKS_PORT",
    "PRIVOXY",
    "XRAY_SOCKS",
    "HTTP_PROXY_URL",
    "SOCKS_PROXY_URL",
    "SOCKS_PROXY_URL_CHROMIUM",
    "GUI_NO_PROXY",
    "PROBE_SOCKS_HOST",
    "NODE_PROBE_TTL_SEC",
    "_first",
    "_http_url",
    "_safe_seconds",
    "_seconds_arg",
    "_safe_port",
    "_probe_defaults",
    "_normalize_reachability_targets",
    "_normalize_throughput_targets",
    "_probe_options",
    "_ip_literal",
    "_iface_is_physical",
    "_active_route_context",
    "_active_route_ip",
    "_applescript_text",
]


def _applescript_text(text):
    """Экранировать shell-строку для вставки в `do shell script "..."`.

    ЕДИНСТВЕННАЯ каноническая реализация (issue #154, эпик #107 задача P0-1).
    Раньше дублировалась в traffic_shape / dashboard_connectivity / isolate_firewall
    / srouter — некорректное экранирование позволяло разорвать applescript-строку
    и выполнить произвольную команду (arbitrary command execution) через admin-мост.

    Порядок replace критичен для безопасности: сначала бэкслэши, потом кавычки.
    Если сделать наоборот, ввод `\\"` даст `\\\\"` -> две пары `\\` + голая кавычка,
    которая снова разорвёт applescript-строку. Тесты на векторы атаки —
    tests/test_applescript_text.py.
    """
    return str(text).replace("\\", "\\\\").replace('"', '\\"')


def _first(pattern, text):
    m = re.search(pattern, text)
    return m.group(1) if m else ""


def _http_url(value):
    """Только http(s)-targets из local state; curl всё равно вызывается списком args."""
    return isinstance(value, str) and value.startswith(("http://", "https://"))


def _safe_seconds(value, default):
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return default
    if seconds <= 0 or seconds > 120:
        return default
    return int(seconds) if seconds.is_integer() else seconds


def _seconds_arg(value):
    return str(int(value)) if isinstance(value, int) or float(value).is_integer() else str(value)


def _safe_port(value):
    if isinstance(value, bool):
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _probe_defaults():
    try:
        return local_state._DEFAULT_STATE.get("probes", {})
    except AttributeError as exc:
        _log.debug("local_state._DEFAULT_STATE недоступен (%s) — используется встроенный дефолт", exc)
        return {
            "reachability_targets": ["https://api.ip.sb/ip"],
            "throughput_targets": [{"url": "https://speed.cloudflare.com/__down?bytes=1048576", "bytes": 1048576}],
            "connect_timeout_sec": 4,
            "max_time_sec": 8,
        }


def _normalize_reachability_targets(raw, defaults):
    # Валидация — единый хелпер local_state (один источник, как _is_valid_host);
    # семантика прежняя: не-список/пусто → дефолт из схемы probes.
    return local_state.normalize_http_targets(raw, defaults.get("reachability_targets", []))


def _normalize_throughput_targets(raw, defaults):
    items = raw if isinstance(raw, list) else defaults.get("throughput_targets", [])
    targets = []
    for item in items:
        if not isinstance(item, dict) or not _http_url(item.get("url")):
            continue
        raw_bytes = item.get("bytes")  # None = ключа нет → 0 → continue ниже, как int(None)→TypeError раньше
        try:
            expected_bytes = int(raw_bytes) if raw_bytes is not None else 0
        except (TypeError, ValueError):
            continue
        if expected_bytes > 0:
            targets.append({"url": item["url"], "bytes": expected_bytes})
    if targets:
        return targets
    if raw is defaults.get("throughput_targets"):
        return []
    return _normalize_throughput_targets(defaults.get("throughput_targets", []), defaults)


def _probe_options(state_path=None):
    """Прочитать probes из local state без записи; битые значения заменяются defaults."""
    defaults = _probe_defaults()
    state = local_state.load_state(path=state_path)
    raw = state.get("probes")  # один .get(): сужение через переменную (два вызова pyright не свяжет)
    raw = raw if isinstance(raw, dict) else {}
    connect_timeout = _safe_seconds(raw.get("connect_timeout_sec"), defaults.get("connect_timeout_sec", 4))
    max_time = _safe_seconds(raw.get("max_time_sec"), defaults.get("max_time_sec", 8))
    if max_time < connect_timeout:
        max_time = connect_timeout
    return {
        "reachability_targets": _normalize_reachability_targets(raw.get("reachability_targets"), defaults),
        "throughput_targets": _normalize_throughput_targets(raw.get("throughput_targets"), defaults),
        "connect_timeout_sec": connect_timeout,
        "max_time_sec": max_time,
    }


def _ip_literal(value):
    if not isinstance(value, str) or not value:
        return False
    if "%" in value:
        return False
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return False
    # Privileged route-команды интерполируют принятое значение в shell text.
    # Принимаем только canonical literals: scoped IPv6 zone-id и альтернативные
    # написания не должны обходить границу через ipaddress.ip_address().
    return str(parsed) == value


def _iface_is_physical(iface, prefixes):
    """True если имя интерфейса начинается с одного из физических префиксов (источник истины —
    config PHYSICAL_IFACE_PREFIXES, НЕ зашитый литерал 'en'). VPN/туннели (ppp/utun) в дефолтный
    набор не входят и физическими не считаются. Строгий сигнал gw==GATEWAY проверяется отдельно."""
    if not isinstance(iface, str) or not iface:
        return False
    return any(iface.startswith(p) for p in prefixes if isinstance(p, str) and p)


def _active_route_context():
    """Свежий route target без DNS. Hostname без route_ip не блокирует status path."""
    try:
        active = local_state.active_node() or {}
    except (AttributeError, TypeError, KeyError) as exc:
        _log.debug("local_state.active_node() недоступен (%s) — route_ip неприменим", exc)
        active = {}
    if not isinstance(active, dict):
        active = {}
    name = active.get("name", "") if isinstance(active.get("name"), str) else ""
    endpoint = active.get("endpoint_host", "") if isinstance(active.get("endpoint_host"), str) else ""
    explicit_route_ip = active.get("route_ip", "") if isinstance(active.get("route_ip"), str) else ""
    # Dashboard hot path не делает DNS: иначе /api/status может зависнуть на gethostbyname.
    # Для split-route нужен явный route_ip; IP endpoint допустим как safe fallback.
    route_ip = explicit_route_ip if _ip_literal(explicit_route_ip) else ""
    if not route_ip and _ip_literal(endpoint):
        route_ip = endpoint
    return {"key": (name, explicit_route_ip, endpoint), "route_ip": route_ip}


def _active_route_ip():
    """Свежий route_ip активного узла. Empty/broken/hostname-only state -> ""."""
    return _active_route_context()["route_ip"]
