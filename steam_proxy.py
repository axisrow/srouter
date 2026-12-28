"""HTTP-прокси Steam на macOS. Записываем только свой отдельный файл Valve KeyValues."""
import os
from pathlib import Path
import stat
import tempfile

import local_state
import proxy_config_contract as contract
import sys_probe
from health_constants import XRAY_PORT

CONFIG = Path.home() / "Library/Application Support/Steam/config/proxyconfig.vdf"
PROXY = f"http://127.0.0.1:{XRAY_PORT}"
# Не включаем родительский steampowered.com, серверы игр и SteamPipe (steamcontent.com).
WEB_DOMAINS = ("store.steampowered.com", "steamcommunity.com", "steamstatic.com")
_VDF = f'''// srouter: Steam HTTP proxy (managed)
"proxyconfig"
{{
	"proxy_mode"		"2"
	"address"		"127.0.0.1"
	"port"		"{XRAY_PORT}"
	"exclude_local"		"1"
}}
'''.encode("ascii")


def _state():
    if CONFIG.parent.is_symlink() or CONFIG.parent.parent.is_symlink():
        return contract.UNKNOWN
    try:
        info = CONFIG.lstat()
    except FileNotFoundError:
        return contract.ABSENT
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        return contract.UNKNOWN
    if info.st_size != len(_VDF) or CONFIG.read_bytes() != _VDF:
        return contract.FOREIGN
    return contract.MANAGED_ON


def _route_hint():
    state, readable = local_state.load_state_checked()
    routing = state.get("routing")
    active = routing.get("active", []) if isinstance(routing, dict) else []
    if not readable or not isinstance(active, list):
        return "Не удалось прочитать список маршрутов."
    missing = [host for host in WEB_DOMAINS if f"domain:{host}" not in active]
    if missing:
        return "Для туннеля нужен перезапуск Xray через srouter routing add-domain " + " ".join(missing)
    return "Домены магазина, сообщества и статики есть в списке Xray."


def status():
    try:
        state = _state()
    except OSError:
        state = contract.UNKNOWN
    enabled = state == contract.MANAGED_ON
    available = CONFIG.parent.is_dir()
    if state == contract.UNKNOWN:
        detail = "Проверьте тип файла и доступ к proxyconfig.vdf."
    elif state == contract.FOREIGN:
        detail = "В Steam уже есть свой proxyconfig.vdf. Файл сохранён без изменений."
    elif not available:
        detail = "Каталог настроек Steam отсутствует. Сначала запустите Steam."
    else:
        detail = "Изменения вступят в силу при следующем запуске Steam. " + _route_hint()
    return {"state": state, "enabled": enabled, "proxy": PROXY if enabled else "",
            "status": "unknown" if state == contract.UNKNOWN else "ok",
            "manageable": available and state in (contract.ABSENT, contract.MANAGED_ON),
            "detail": detail}


def enable(*, force=False):
    """Не заменять уже существующий VDF даже при force или конкурентной записи Steam."""
    try:
        current = status()
        if current["enabled"]:
            return {"ok": True, "changed": False}
        if not current["manageable"]:
            return {"ok": False, "err": current["detail"]}
        if not sys_probe.port_open("127.0.0.1", XRAY_PORT):
            return {"ok": False, "err": "Локальный вход Xray недоступен."}
        # link публикует полностью записанный файл и отказывает, если имя уже занято.
        with tempfile.NamedTemporaryFile(dir=CONFIG.parent, prefix=".srouter-steam-") as tmp:
            tmp.write(_VDF)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.link(tmp.name, CONFIG)
        return {"ok": True, "changed": True}
    except OSError as exc:
        return {"ok": False, "err": f"Не удалось создать proxyconfig.vdf ({exc.strerror})."}


def disable(*, owned_only=False):
    try:
        state = _state()
        if state == contract.ABSENT or (owned_only and state == contract.FOREIGN):
            return {"ok": True, "changed": False}
        if state != contract.MANAGED_ON:
            return {"ok": False, "err": "Файл proxyconfig.vdf не принадлежит srouter или изменён."}
        CONFIG.unlink()
        return {"ok": True, "changed": True}
    except OSError as exc:
        return {"ok": False, "err": f"Не удалось снять прокси Steam ({exc.strerror})."}
