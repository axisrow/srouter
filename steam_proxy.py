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
        directory = os.open(CONFIG.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return contract.ABSENT
    try:
        try:
            os.stat(CONFIG.name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            return contract.ABSENT
        # A concurrent name replacement must not turn a symlink or FIFO into
        # our managed file. Classify the opened inode, not an earlier lstat.
        return _moved_state(directory, CONFIG.name)
    finally:
        os.close(directory)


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


# Never discard the moved inode: Steam may still be writing through an open fd.
# A bounded set of private backup slots avoids unbounded accumulation; no slot
# is reused or automatically removed, since it may contain foreign settings.
_BACKUP_SLOTS = 16


def _moved_state(directory, name):
    """Classify the captured object without following a symlink or blocking on a FIFO."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                return contract.UNKNOWN
            if info.st_size != len(_VDF) or os.read(fd, len(_VDF) + 1) != _VDF:
                return contract.FOREIGN
            return contract.MANAGED_ON
        finally:
            os.close(fd)
    except OSError:
        return contract.UNKNOWN


def _disable_managed(*, owned_only):
    parent = os.open(CONFIG.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for number in range(1, _BACKUP_SLOTS + 1):
            slot = f".srouter-steam-disabled-{number:02d}"
            try:
                os.mkdir(slot, mode=0o700, dir_fd=parent)
                break
            except FileExistsError:
                continue
        else:
            return {"ok": False, "err": "Все резервные слоты Steam заняты; проверьте сохранённые файлы."}
        backup = str(CONFIG.parent / slot / CONFIG.name)
        captured = os.open(slot, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            # Atomically take whichever inode actually occupies the name. Never
            # unlink the earlier state() result from the live configuration.
            try:
                os.rename(CONFIG.name, CONFIG.name, src_dir_fd=parent, dst_dir_fd=captured)
            except FileNotFoundError:
                os.rmdir(slot, dir_fd=parent)
                return {"ok": True, "changed": False}
            state = _moved_state(captured, CONFIG.name)
            if state != contract.MANAGED_ON:
                try:
                    # No-clobber restore. Retain the captured inode even if
                    # another process replaces the restored name or writes to it.
                    os.link(CONFIG.name, CONFIG.name, src_dir_fd=captured, dst_dir_fd=parent,
                            follow_symlinks=False)
                except OSError:
                    return {"ok": False, "err": f"Конфликт настроек Steam; файл сохранён: {backup}",
                            "backup": backup}
                if owned_only and state == contract.FOREIGN:
                    return {"ok": True, "changed": False, "backup": backup}
                return {"ok": False, "err": f"Файл Steam изменился; восстановлен, копия: {backup}",
                        "backup": backup}
            try:
                os.stat(CONFIG.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return {"ok": True, "changed": True, "backup": backup}
            return {"ok": False, "err": f"Steam создал новый файл; предыдущий сохранён: {backup}",
                    "backup": backup}
        except OSError as exc:
            return {"ok": False, "err": f"Не удалось снять прокси Steam ({exc.strerror}); проверьте {backup}",
                    "backup": backup}
        finally:
            os.close(captured)
    finally:
        os.close(parent)


def disable(*, owned_only=False):
    try:
        state = _state()
        if state == contract.ABSENT or (owned_only and state == contract.FOREIGN):
            return {"ok": True, "changed": False}
        if state != contract.MANAGED_ON:
            return {"ok": False, "err": "Файл proxyconfig.vdf не принадлежит srouter или изменён."}
        return _disable_managed(owned_only=owned_only)
    except OSError as exc:
        return {"ok": False, "err": f"Не удалось снять прокси Steam ({exc.strerror})."}
