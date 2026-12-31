"""Прокси окружения MCP-сервера node_repl (Codex / ChatGPT.app), issue #492.

Факты (2026-12-18, ChatGPT.app 26.1212.42035, codex-cli 0.178.0 / 0.178.0-alpha.5):
  - Codex не передаёт прокси-переменные родителя в окружение MCP-сервера: берутся только
    таблица `env` и список `env_vars` самого сервера. Единственный источник настройки
    tool-node_repl — `[mcp_servers.node_repl.env]` в config.toml ($CODEX_HOME, по умолчанию
    ~/.codex). Это НЕ desktop-node (NodeService приложения, блок ~/.zshrc) и НЕ глобальное
    окружение (launchctl gui, shell) — те проверяются отдельно.
  - Секцию пишет само приложение: `config/batchWrite` с mergeStrategy=replace подставляет
    заново собранный `[mcp_servers.node_repl]` при запуске. Дописанные руками ключи в `env`
    это не переживает, поэтому настройка проверяется и восстанавливается явно, а не один раз.
  - Формы значений проверены на встроенном node v24.24.0: с NODE_USE_ENV_PROXY=1 fetch
    читает HTTP_PROXY/HTTPS_PROXY (и строчные) только в HTTP-форме — SOCKS там не принимается;
    NO_PROXY с loopback обязателен, иначе локальные адреса уходят в прокси; ALL_PROXY (SOCKS5h)
    fetch не использует — он для остальных потребителей окружения.
  - Нативный MCP и дочерний JS дают РАЗНЫЙ результат. Сам node_repl получает таблицу env и его
    собственный трафик идёт через прокси (TCP-соединение с Xray подтверждено владельцем; его
    телеметрия приходила в тестовый прокси только с ключами). Worker инструмента `js` node_repl
    запускает с минимальным окружением (HOME, PATH, TMPDIR, NODE_REPL_NODE_MODULE_DIRS), без
    прокси-ключей: его fetch идёт напрямую, а в песочнице Codex получает EPERM. Результат
    worker'а ничего не говорит о маршруте MCP; srouter его окружение и песочницу не меняет.

Контракт (тот же, что git_proxy/claude_proxy/vscode_proxy, proxy_config_contract):
  state ∈ ABSENT | MANAGED_ON | FOREIGN | MIXED | UNKNOWN сразу по девяти ключам;
  restore — идемпотентен (на управляемых значениях не пишет и не бэкапит), чужие значения
  перезаписывает только с force; rollback — точечный: трогает лишь ключи, равные нашим
  управляемым значениям, и возвращает прежние строки из лизинга, остальное в файле не меняет.

Чужой конфиг: правятся только строки наших ключей в существующей таблице env, остальной
текст — байт-в-байт; результат сверяется разбором TOML (расхождение — отказ без записи).
Таблицу сервера создаёт приложение, srouter её не выдумывает. Живая проверка на временном
профиле — tests/macos/test_node_repl_live.py (обе сборки Codex; per-thread env приложения
ключи из файла не затирает).

Это dashboard-модуль, НЕ root-helper (там свой stdlib-only паритет).
"""
import contextlib
import copy
import fcntl
import json
import logging
import os
import re
import stat
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import backup_lib
import codex_wrappers
import install_config
import local_state
import proxy_config_contract as _contract
import proxy_routes

try:
    import tomllib
except ImportError:  # Python < 3.11: модуль импортируется, конфиг честно «неизвестен»
    tomllib = None

_log = logging.getLogger("srouter.node_repl_proxy")

SERVER = "node_repl"
CLIENT = "chatgpt_app"
TABLE = f"mcp_servers.{SERVER}"
SOURCE = f"[{TABLE}.env]"
OWNER = ("ChatGPT.app — пишет таблицу целиком (config/batchWrite, replace) при запуске; "
         "srouter управляет только ключами прокси в env")
JS_NOTE = ("worker инструмента js не наследует прокси-окружение MCP — его fetch идёт напрямую, "
           "а в песочнице Codex получает EPERM; это не доказательство маршрута MCP, "
           "srouter окружение и песочницу worker'а не меняет")
# Порядок — как в рабочей записи владельца: верхний регистр, нижний, затем флаг Node.
KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy", "NODE_USE_ENV_PROXY")
NO_PROXY_KEYS = ("NO_PROXY", "no_proxy")
_TABLE_FLAGS = ("created_table", "blank_before", "blank_after", "eof_newline")  # как srouter добавлял таблицу
LOCK_WAIT = 5.0

_HEADER = re.compile(r"[ \t]*\[+([^\n]*?)\]+[ \t]*(?:#.*)?$")
_KEY_LINE = re.compile(r"[ \t]*([A-Za-z0-9_\"'\- .]*?)[ \t]*=")
_PART = re.compile(r"([A-Za-z0-9_-]+)|\"([^\"]+)\"|'([^']+)'")
_PATH = {"server": ("mcp_servers", SERVER), "env": ("mcp_servers", SERVER, "env")}


class _Unsupported(Exception):
    """Раскладку TOML правим только руками (inline/точечная env, нераспознанные строки)."""


# ---------- разбор текста: где в файле таблица env и строки наших ключей ----------

def _parse(text):
    if tomllib is None:
        raise ValueError("нужен Python 3.11+ (tomllib)")
    return tomllib.loads(text[1:] if text.startswith("\ufeff") else text)


def _keys(text):
    """Путь из точечных ключей (`a . "b c"`); None, если это не ключи."""
    parts = []
    for part in text.split("."):
        match = _PART.fullmatch(part.strip())
        if match is None:
            return None
        parts.append(next(group for group in match.groups() if group is not None))
    return tuple(parts)


def _multiline(line, state):
    """Незакрытая многострочная строка ('\"\"\"' / \"'''\") после line; line начинается в state."""
    index, size = 0, len(line)
    while index < size:
        if state is not None:
            end = line.find(state, index)
            if end < 0:
                return state
            index, state = end + 3, None
        elif line[index] == "#":
            return None
        elif line.startswith('"""', index) or line.startswith("'''", index):
            state = line[index:index + 3]
            index += 3
        elif line[index] in "\"'":
            quote = line[index]
            index += 1
            while index < size and line[index] not in (quote, "\n"):
                index += 2 if quote == '"' and line[index] == "\\" else 1
            index += 1
        else:
            index += 1
    return state


def _top(lines):
    """{index: (kind, keys)} строк, начинающихся вне многострочных строк.

    kind="header" — заголовок таблицы (keys None, если путь не разобран), "key" — оператор
    ключа. Строки внутри `\"\"\"…\"\"\"` и `'''…'''` пропускаются: заголовок или ключ внутри
    строки — не операторы."""
    found = {}
    state = None
    for index, line in enumerate(lines):
        if state is not None:
            state = _multiline(line, state)
            continue
        if line.lstrip(" \t").startswith("["):
            match = _HEADER.match(line.rstrip("\r\n"))
            found[index] = ("header", _keys(match.group(1)) if match else None)
        else:
            match = _KEY_LINE.match(line)
            if match:
                found[index] = ("key", _keys(match.group(1)))
        state = _multiline(line, None)
    return found


def _table(lines, found, name):
    """(header, end): заголовок таблицы name и следующий заголовок (или конец файла); (-1, -1)."""
    for index, (kind, keys) in found.items():
        if kind == "header" and keys == _PATH[name]:
            return index, next((i for i, (k, _) in found.items() if i > index and k == "header"), len(lines))
    return -1, -1


def _statements(lines, found, start, end):
    """{KEY: (index, count)} — операторы наших ключей в теле таблицы."""
    result = {}
    for index in range(start, end):
        kind, keys = found.get(index, (None, None))
        if kind == "key" and keys is not None and len(keys) == 1 and keys[0] in KEYS:
            count, state = 1, _multiline(lines[index], None)
            while state is not None and index + count < end:
                state = _multiline(lines[index + count], state)
                count += 1
            result[keys[0]] = (index, count)
    return result


def _newline(line):
    return "\r\n" if line.endswith("\r\n") else "\n"


def _render(indent, key, value, newline):
    return f"{indent}{key} = {json.dumps(value)}{newline}"


def _set(text, env, replace):
    """Проставить ключи env в таблице (replace — какие существующие переписать).

    (new_text, raw_before, created | None): raw_before — прежние строки переписанных ключей
    (для лизинга), created — как была добавлена отсутствовавшая таблица (для отката)."""
    lines = text.splitlines(keepends=True)
    found = _top(lines)
    header, end = _table(lines, found, "env")
    if header < 0:
        return _create(lines, found, env)
    body = _statements(lines, found, header + 1, end)
    if any(key not in body for key in replace):
        raise _Unsupported("строки ключей прокси не найдены в таблице")
    raw = {}
    for key in sorted(replace, key=lambda item: body[item][0], reverse=True):
        index, count = body[key]
        raw[key] = "".join(lines[index:index + count])
        indent = lines[index][:len(lines[index]) - len(lines[index].lstrip(" \t"))]
        newline = "\r\n" if raw[key].endswith("\r\n") else "\n" if raw[key].endswith("\n") else ""
        lines[index:index + count] = [_render(indent, key, env[key], newline)]
    newline = _newline(lines[header])
    if not lines[header].endswith("\n"):
        lines[header] += newline
    lines[header + 1:header + 1] = [_render("", key, env[key], newline) for key in KEYS if key not in body]
    return "".join(lines), raw, None


def _create(lines, found, env):
    """Таблицы env нет — добавить явную `[mcp_servers.node_repl.env]` после таблицы сервера."""
    header, end = _table(lines, found, "server")
    if header < 0:
        raise _Unsupported(f"[{TABLE}] задана неявно (inline-таблицей или точечными ключами)")
    newline = _newline(lines[header])
    created = dict.fromkeys(_TABLE_FLAGS, False)
    created["created_table"] = True
    block = [f"[{TABLE}.env]{newline}"] + [_render("", key, env[key], newline) for key in KEYS]
    created["blank_before"] = bool(lines[end - 1].strip())  # как пишет приложение: под-таблица после пустой строки
    block = ([newline] if created["blank_before"] else []) + block
    if end == len(lines):
        if not lines[end - 1].endswith("\n"):
            lines[end - 1] += newline
            block[-1] = block[-1][:-len(newline)]  # файл без финального перевода строки остаётся таким же
            created["eof_newline"] = True
    else:
        created["blank_after"] = True
        block.append(newline)
    lines[end:end] = block
    return "".join(lines), {}, created


def _unset(text, env, managed, lease):
    """Снять наши ключи: равные управляемому значению — вернуть прежнюю строку из лизинга
    или удалить. Изменённые после нас (чужие) не трогаются.

    (new_text, removed, restored, expected_env, table_removed)"""
    lines = text.splitlines(keepends=True)
    found = _top(lines)
    header, end = _table(lines, found, "env")
    if header < 0:
        raise _Unsupported(f"таблица {SOURCE} не найдена или задана неявно")
    raw = lease.get("raw", {}) if lease else {}
    removed, restored, expected = [], [], dict(env)
    statements = sorted(_statements(lines, found, header + 1, end).items(),
                        key=lambda item: item[1][0], reverse=True)  # с конца: индексы не съезжают
    for key, (index, count) in statements:
        if env.get(key) != managed[key]:
            continue
        statement = raw.get(key)
        lines[index:index + count] = [statement] if statement else []
        (restored if statement else removed).append(key)
        if statement:
            expected[key] = _parse(statement)[key]
        else:
            expected.pop(key)
    if not removed and not restored:
        return text, [], [], expected, False
    table_removed = False
    if lease and lease.get("created_table"):
        found = _top(lines)
        header, end = _table(lines, found, "env")
        if not any(kind == "key" for i, (kind, _keys_) in found.items() if header < i < end):
            del lines[header]
            for flag, offset in (("blank_after", 0), ("blank_before", -1)):
                if lease.get(flag) and 0 <= header + offset < len(lines) and not lines[header + offset].strip():
                    del lines[header + offset]
            if lease.get("eof_newline") and lines[-1].endswith("\n"):
                lines[-1] = lines[-1].rstrip("\r\n")
            table_removed = True
    return "".join(lines), [key for key in KEYS if key in removed], [key for key in KEYS if key in restored], \
        expected, table_removed


def _checked(new_text, data, env, *, drop_env=False):
    """Новый текст обязан разбираться и отличаться от исходного ТОЛЬКО таблицей env."""
    try:
        parsed = _parse(new_text)
    except ValueError as exc:
        raise _Unsupported("после правки TOML не разбирается") from exc
    wanted = copy.deepcopy(data)
    if drop_env:
        del wanted["mcp_servers"][SERVER]["env"]
    else:
        wanted["mcp_servers"][SERVER]["env"] = env
    if parsed != wanted:
        raise _Unsupported("правка затронула бы больше, чем ключи прокси")


# ---------- чтение состояния ----------

def _tables(data):
    """(server, env): таблицы [mcp_servers.node_repl] и её env; отсутствующей нет — None."""
    servers = data.get("mcp_servers")
    server = servers.get(SERVER) if isinstance(servers, dict) else None
    if server is not None and not isinstance(server, dict):
        raise ValueError(f"[{TABLE}] — не таблица")
    env = server.get("env") if isinstance(server, dict) else None
    if env is not None and not isinstance(env, dict):
        raise ValueError(f"{SOURCE} — не таблица")
    return server, env


def _classify(data, managed):
    """(state, managed, absent, foreign) по девяти ключам. foreign — обезличенные адреса."""
    _server, env = _tables(data)
    states, done, absent, foreign = {}, [], [], {}
    for key in KEYS:
        if env is None or key not in env:
            states[key] = _contract.ABSENT
            absent.append(key)
        elif env[key] == managed[key]:
            states[key] = _contract.MANAGED_ON
            done.append(key)
        else:
            states[key] = _contract.FOREIGN
            foreign[key] = proxy_routes.safe_proxy(env[key])
    unique = set(states.values())
    if unique == {_contract.MANAGED_ON}:
        state = _contract.MANAGED_ON
    elif unique == {_contract.ABSENT}:
        state = _contract.ABSENT
    elif not done:
        state = _contract.FOREIGN
    else:
        state = _contract.MIXED  # часть ключей на месте, части нет или она чужая
    return state, done, absent, foreign


def _reason(exc):
    unreadable = tomllib is not None and isinstance(exc, tomllib.TOMLDecodeError)
    return "TOML не разбирается" if unreadable else str(exc)


def _read(path):
    """(text, data). Бросает OSError / ValueError — вызывающий переводит их в unknown/отказ."""
    text = path.read_bytes().decode("utf-8")
    return text, _parse(text)


def _unchanged(path, text):
    try:
        return path.read_bytes() == text.encode("utf-8")
    except OSError:
        return False


def _missing(path):
    """Файла нет. Ошибка stat — не «нет»: дальше _load даст структурированный отказ."""
    try:
        return not path.exists()
    except OSError:
        return False


def _load(path):
    """(text, data, meta) под локом; при отказе — (None, причина)."""
    try:
        if path.is_symlink():
            return None, f"{path} — ссылка, оставлена без изменений"
        text, data = _read(path)
        return (text, data, _meta(path)), ""
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return None, f"конфиг нечитаем: {_reason(exc)}"


def _meta(path):
    info = path.stat()
    return {"mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid}


def _write(path, data, meta):
    """Атомарная замена (tmp + fsync + rename) с сохранением режима и владельца. True при успехе.

    Не бросает: OSError на любой стадии (нет места, исчерпаны дескрипторы, каталог без права на
    запись) — структурированный отказ вызывающего, исходный файл не тронут."""
    tmp = None
    try:
        fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
        tmp = Path(name)
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), meta["mode"])
            if (meta["uid"], meta["gid"]) != (os.geteuid(), os.getegid()):
                os.fchown(handle.fileno(), meta["uid"], meta["gid"])
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        local_state._fsync_parent_dir(path)
        return True
    except OSError:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
        return False


def _save(path, text, new_text, meta):
    """Записать new_text, если файл всё ещё равен text, и подтвердить перечитыванием. '' = записано."""
    if not _unchanged(path, text):
        return "конфиг изменился во время операции — повтори команду"
    if not _write(path, new_text.encode("utf-8"), meta):
        return "конфиг не записан (ошибка атомарной записи)"
    if not _unchanged(path, new_text):
        return "запись не подтверждена перечитыванием — проверь srouter node-repl-proxy status"
    return ""


@contextlib.contextmanager
def _locked(path):
    """flock на `<config>.srouter-proxy-lock` на время чтения и записи. yield True; False — лок недоступен.

    Сериализует только операции самого srouter (CLI, uninstall). Codex — некооперативный писатель:
    проверено 2026-12-18 на codex-cli 0.178.0 — ни `codex mcp add`, ни `config/batchWrite` не ждут
    flock на config.toml.lock и своего файла замка не оставляют. Его запись в окне операции
    ловится перечитыванием перед заменой и контролем после записи; запись Codex ПОСЛЕ нашей
    могла бы снять ключи — это видно следующему status (документированный остаточный риск, как
    у git_proxy). Ждём лок не дольше LOCK_WAIT: работающие сессии не прерываем.

    Недоступный лок даёт False; ошибка внутри тела проходит вызывающему как есть (try/except
    вокруг yield превращал бы её в RuntimeError от contextlib)."""
    try:
        fd = os.open(path.parent / (path.name + ".srouter-proxy-lock"), os.O_CREAT | os.O_RDWR, 0o600)
    except OSError:
        yield False
        return
    try:
        deadline = time.monotonic() + LOCK_WAIT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
    except OSError:
        os.close(fd)
        yield False
        return
    try:
        yield True
    finally:
        os.close(fd)


# ---------- лизинг и бэкап ----------

def lease_path(path):
    """Лизинг: какие строки srouter заменил (single-slot lease рядом с конфигом, канон #328)."""
    return backup_lib.sidecar_path(Path(path))


def _read_lease(path):
    """Лизинг или None (нет/битый/чужой). Строки обязаны разбираться в свой ключ."""
    try:
        data = json.loads(lease_path(path).read_text(encoding="utf-8"))
        raw = data.get("raw") if isinstance(data, dict) else None
        if data.get("version") != 1 or not isinstance(raw, dict):
            return None
        for key, statement in raw.items():
            if key not in KEYS or not isinstance(statement, str) or set(_parse(statement)) != {key}:
                return None
        return data
    except (OSError, AttributeError, ValueError, TypeError):
        return None


def _write_lease(path, data):
    return _write(lease_path(path), (json.dumps(data, ensure_ascii=False) + "\n").encode("utf-8"),
                  {"mode": 0o600, "uid": os.geteuid(), "gid": os.getegid()})


def _remove_lease(path):
    try:
        lease_path(path).unlink(missing_ok=True)
        return ""
    except OSError as exc:
        return f"лизинг не удалён: {str(exc)[:150]}"


def _now():
    """Метка поколения бэкапа — тот же формат, что у install (единый источник backup_stamp)."""
    return install_config._now()


def _backup(path):
    """Поколение бэкапа рядом с конфигом + ротация окна. Путь или '' при сбое."""
    made = backup_lib.create_backup(path, SimpleNamespace(now=_now()))
    if made and backup_lib.rotate_backups(path)["failed"]:
        _log.warning("node_repl_proxy: ротация не удалила старые бэкапы %s", path)
    return made


# ---------- публичный API ----------

def config_path():
    """config.toml профиля Codex: SROUTER_CODEX_CONFIG → $CODEX_HOME → ~/.codex."""
    override = os.environ.get("SROUTER_CODEX_CONFIG", "").strip()
    if override:
        return Path(override)
    return Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex") / "config.toml"


def managed_env(state_path=None) -> tuple:
    """(env, entry): девять управляемых значений из clients.chatgpt_app и сама запись настройки.

    HTTP(S)_PROXY — HTTP-форма входа (Node не принимает SOCKS), ALL_PROXY — вход как есть
    (SOCKS5h для смешанного входа Xray), NO_PROXY — исключения loopback, NODE_USE_ENV_PROXY=1.
    env=None только при нечитаемом state. entry["err"] непуст при отброшенном настроенном
    значении — вызывающий обязан отказаться: тихо записать дефолт = спрятать ошибку конфига."""
    state, readable = local_state.load_state_checked(path=state_path)
    entry = local_state.client_proxy_settings(state if readable else None)[CLIENT]
    if not readable:
        return None, {"url": "", "source": "unknown",
                      "err": "srouter.local.json нечитаем или не JSON-object — выбранный адрес "
                             f"clients.{CLIENT} неизвестен"}
    http = codex_wrappers._http_proxy_form(entry["url"])
    env = {key: http for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")}
    env.update({key: entry["url"] for key in ("ALL_PROXY", "all_proxy")})
    env.update({key: codex_wrappers.CODEX_NO_PROXY_LOOPBACK for key in NO_PROXY_KEYS})
    env["NODE_USE_ENV_PROXY"] = "1"
    return env, entry


def status(path=None, state_path=None) -> dict:
    """Диагностика настройки: отсутствует / корректна / чужая. Ничего не пишет и не запускает."""
    path = Path(path) if path else config_path()
    managed, entry = managed_env(state_path)
    result = {"state": _contract.UNKNOWN, "enabled": False, "config": str(path), "present": None,
              "server": None, "env_table": None, "managed": [], "absent": list(KEYS), "foreign": {},
              "proxy": (managed or {}).get("HTTP_PROXY", ""), "socks": (managed or {}).get("ALL_PROXY", ""),
              "proxy_source": entry["source"], "proxy_err": entry["err"], "source": SOURCE, "owner": OWNER,
              "lease": False, "detail": ""}
    if managed is None or entry["err"]:
        result["detail"] = entry["err"]
    else:
        try:
            if not path.exists():
                result.update(present=False, server=False, env_table=False, state=_contract.ABSENT)
            else:
                _text, data = _read(path)
                state, done, absent, foreign = _classify(data, managed)
                server, env = _tables(data)
                result.update(present=True, state=state, managed=done, absent=absent, foreign=foreign,
                              server=server is not None, env_table=env is not None)
                if server is None:
                    result["detail"] = (f"MCP-сервер {SERVER} не зарегистрирован в config.toml — секцию "
                                        "создаёт ChatGPT.app/Codex, srouter её не создаёт")
            result["enabled"] = result["state"] == _contract.MANAGED_ON
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            result.update(state=_contract.UNKNOWN, detail=_reason(exc))
    result["lease"] = _read_lease(path) is not None
    return result


def restore(path=None, state_path=None, force=False) -> dict:
    """Вернуть девять ключей прокси в [mcp_servers.node_repl.env]. {ok, changed, state, backup?, err?}.

    Идемпотентно: на корректной настройке не пишет, не бэкапит и не меняет лизинг. Перед
    записью — поколение бэкапа и лизинг с прежними строками перезаписанных ключей; запись
    атомарная, с сохранением режима и владельца. Чужие значения — только с force (#307).
    Работающие процессы не прерывает: маршрут получают новые экземпляры после перечитывания
    конфигурации.
    """
    path = Path(path) if path else config_path()
    managed, entry = managed_env(state_path)
    if managed is None or entry["err"]:
        return {"ok": False, "changed": False,
                "err": f"{entry['err']}; восстановление отменено — исправь clients.{CLIENT}.proxy "
                       "в srouter.local.json"}
    if _missing(path):
        return {"ok": False, "changed": False, "err": f"{path} не найден — профиль Codex не создан"}
    with _locked(path) as locked:
        if not locked:
            return {"ok": False, "changed": False, "err": "конфиг занят другой командой srouter — повтори позже"}
        loaded, err = _load(path)
        if loaded is None:
            return {"ok": False, "changed": False, "err": err}
        text, data, meta = loaded
        try:
            state, done, _absent, foreign = _classify(data, managed)
            server, env = _tables(data)
        except ValueError as exc:
            return {"ok": False, "changed": False, "err": f"конфиг нечитаем: {exc}"}
        if state == _contract.MANAGED_ON:
            return {"ok": True, "changed": False, "state": state}
        if foreign and not force:
            return dict(_contract.conflict_result(state), foreign=foreign, changed=False)
        if server is None:
            return {"ok": False, "changed": False, "state": state,
                    "err": f"MCP-сервер {SERVER} не зарегистрирован в config.toml — секцию создаёт "
                           "ChatGPT.app/Codex; srouter её не создаёт"}
        try:
            new_text, raw, created = _set(text, managed, foreign)
            _checked(new_text, data, {**(env or {}), **managed})
        except (_Unsupported, ValueError) as exc:
            return {"ok": False, "changed": False, "state": state, "err": f"{exc} — правь {SOURCE} вручную"}
        previous = _read_lease(path)
        # Лизинг описывает только то, что заменил srouter и что до сих пор на месте. Строка
        # ключа, заменённого раньше, нужна откату, пока ключ стоит нашим значением; ключи,
        # исчезнувшие между запусками (секцию пересоздало приложение), откатывать не на что.
        # Таблица, созданная srouter, остаётся нашей, пока в ней есть наши ключи.
        lease = {"version": 1, **dict.fromkeys(_TABLE_FLAGS, False), "raw": dict(raw), **(created or {})}
        if done and not created:
            lease["raw"].update({key: line for key, line in (previous or {}).get("raw", {}).items() if key in done})
            lease.update({flag: (previous or {}).get(flag, False) for flag in _TABLE_FLAGS})
        made = _backup(path)
        if not made:
            return {"ok": False, "changed": False, "err": "не удалось создать резервную копию конфига"}
        if not _write_lease(path, lease):
            return {"ok": False, "changed": False, "err": "не удалось сохранить лизинг (прежние значения)"}
        err = _save(path, text, new_text, meta)
        if err:
            # Конфиг не записан — лизинг возвращаем в исходное состояние, прежде чем отказаться.
            _write_lease(path, previous) if previous is not None else _remove_lease(path)
            return {"ok": False, "changed": False, "err": err}
        return {"ok": True, "changed": True, "state": _contract.MANAGED_ON, "backup": made}


def rollback(path=None, state_path=None) -> dict:
    """Точечный откат: снять ТОЛЬКО ключи, равные управляемым значениям. {ok, changed, removed, restored, kept, err?}.

    Ключ, изменённый после restore, не трогается (попадает в kept). Прежние строки — из
    лизинга, когда он есть; без лизинга (значения совпали с нашими, но писал не srouter)
    строки снимаются по совпадению значения — как git_proxy.disable. Остальной файл,
    включая поздние правки, не меняется.
    """
    path = Path(path) if path else config_path()
    managed, entry = managed_env(state_path)
    nothing = {"ok": True, "changed": False, "removed": [], "restored": [], "kept": []}
    if managed is None or entry["err"]:
        return {"ok": False, "changed": False, "err": f"{entry['err']}; настройки не тронуты"}
    if _missing(path):
        return dict(nothing)
    with _locked(path) as locked:
        if not locked:
            return {"ok": False, "changed": False, "err": "конфиг занят другой командой srouter — повтори позже"}
        loaded, err = _load(path)
        if loaded is None:
            return {"ok": False, "changed": False, "err": err}
        text, data, meta = loaded
        try:
            _state, done, _absent, foreign = _classify(data, managed)
            _server, env = _tables(data)
        except ValueError as exc:
            return {"ok": False, "changed": False, "err": f"конфиг нечитаем: {exc}"}
        lease = _read_lease(path)
        if not done:
            # Откатывать нечего. Оставшийся лизинг (секцию успел пересоздать приложение) — убрать.
            result = dict(nothing)
            if lease is not None and (err := _remove_lease(path)):
                result["err"] = err
            return result
        try:
            new_text, removed, restored, expected, table_removed = _unset(text, env, managed, lease)
            _checked(new_text, data, expected, drop_env=table_removed)
        except (_Unsupported, ValueError) as exc:
            return {"ok": False, "changed": False, "err": f"{exc} — правь {SOURCE} вручную"}
        err = _save(path, text, new_text, meta)
        if err:
            return {"ok": False, "changed": False, "err": err}
        result = {"ok": True, "changed": True, "removed": removed, "restored": restored,
                  "kept": [key for key in KEYS if key in foreign]}
        if err := _remove_lease(path):
            result["err"] = err
        return result


def live(snapshot=None) -> dict:
    """Один снимок живых процессов: нативный MCP (node_repl) и дочерний JS (node) — раздельно.

    Адреса — только обезличенные посредники и класс пути сокета (xray/privoxy/direct/…);
    сырых args, env и IP наружу не отдаёт. Результаты разделены намеренно: EPERM у fetch из
    песочницы говорит об ограничении sandbox, а не о маршруте самого MCP.
    """
    snap = proxy_routes.snapshot() if snapshot is None else snapshot
    result = {"error": snap.error, "partial": snap.partial, "native": [], "js": []}
    for pid, process in sorted(snap.processes.items(), key=lambda item: int(item[0])):
        group = {"tool-node_repl": "native", "tool-node": "js"}.get(process.get("profile"))
        if group:
            sockets = sorted({f"{conn['path']} {conn['state']}" for conn in snap.connections if conn["pid"] == pid})
            result[group].append({"pid": pid, "proxy": sorted(set(process["settings"].values())),
                                  "node_env_proxy": process.get("node_env_proxy"), "sockets": sockets})
    return result


def helper_check(snapshot, report):
    """Сравниваем видимые адреса, исключения loopback и флаг Node. Сокеты и JS — отдельные наблюдения.

    Определённый вердикт «требуется перезапуск» (и деградация health) — только при managed-on:
    сохранённая секция верна, а живой helper её не содержит. При absent (после rollback или
    если не включали) / foreign / mixed перезапуск helper перечитает тот же неуправляемый
    конфиг — маршрут вернёт только restore, поэтому вердикт информационный, с подсказкой."""
    details = []
    stale = False
    for pid, proc in snapshot.processes.items():
        if proc.get("profile") != "tool-node_repl":
            continue
        state = report["state"]
        if proc.get("node_env_proxy") is None or state == _contract.UNKNOWN:
            verdict = "окружение неизвестно"
        elif state != _contract.MANAGED_ON:
            verdict = "перезапуск не поможет — сначала `srouter node-repl-proxy restore`"
        elif not proc["node_env_proxy"] or proc.get("node_loopback_only") is False or any(
            proc["settings"].get(key) != proxy_routes.safe_proxy(
                report["socks"] if key.lower() == "all_proxy" else report["proxy"])
            for key in KEYS if key not in NO_PROXY_KEYS and key != "NODE_USE_ENV_PROXY"
        ):
            stale = True
            verdict = "требуется перезапуск или перезагрузка существующего MCP после проверки настроек"
        else:
            verdict = "прокси настроен по видимым адресам и флагу Node"
        details.append(f"PID {pid}: {verdict}")
    if snapshot.error or snapshot.partial:
        details.append("неполный снимок, состояние остальных процессов неизвестно")
    if details:
        details.insert(0, f"config.toml: {report['state']}")
        details.append("сквозной маршрут не подтверждён")
        return {"name": "node_repl MCP", "ok": False, "info": not stale, "detail": ". ".join(details)}
