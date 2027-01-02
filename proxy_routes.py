"""Пассивный аудит TCP. Один снимок на запрос, без хранения сырых args и env."""
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import time
from typing import Optional
from urllib.parse import urlsplit

import codex_app_launcher
import hot_routes
import local_state
import proxy_policy
import proxy_profiles
from proxy_profiles import CLIENTS, TOOLS
import sys_probe
from health_constants import PRIVOXY_PORT, XRAY_PORT


_current: ContextVar[Optional[dict]] = ContextVar("proxy_observation", default=None)
_PRIVATE = tuple(ipaddress.ip_network(cidr) for cidr in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
))
_TOOLS = {"git": "git", "git-remote-http": "git", "git-remote-https": "git",
          "gh": "gh", "go": "go", "ssh": "ssh", "ao": "ao"}
_PROXY_SETTING = re.compile(r"(?:^|\s)(--proxy-server|(?:https?|all)_proxy)=(\S+)", re.I)
_NODE_ENV_PROXY = re.compile(r"(?:^|\s)NODE_USE_ENV_PROXY=1(?:\s|$)")
EXPECTED = {
    "git": "xray", "claude": "privoxy", "vscode": "xray", "cursor": "xray",
    "codex": "xray", "codex-server": "xray", "codex-ide": "xray", "desktop": "xray",
    "chromium": "xray", "desktop-helpers": "xray", "claude-app": "privoxy", "gh": "direct",
    "go": "unknown", "ssh": "unknown", "ao": "unknown", "system": "xray", "gui": "unset",
    "steam": "xray",
    "tools": "unknown",
}
_ENDPOINT = re.compile(r"\b(TCP|UDP)\s+(\S+)->(\S+)(?:\s+\((ESTABLISHED|SYN_SENT)\))?")
_ACCESS = re.compile(
    r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(?:\.\d{1,9})?)\s+from (?:tcp:)?(\S+) "
    r"accepted tcp:([a-zA-Z0-9.\[\]:_-]+):(\d+) \[([^\s\]]+) (?:->|>>|==>) ([^\s\]]+)\]"
)


@contextmanager
def audit_session(observed=None):
    if observed is not None and sampled() is observed:
        yield
        return
    token = _current.set({"snapshot": observed} if observed is not None else {})
    try:
        yield
    finally:
        _current.reset(token)


def snapshot():
    cache = _current.get()
    if cache is None:
        return Snapshot()
    if "snapshot" not in cache:
        cache["snapshot"] = Snapshot()
    return cache["snapshot"]


def select_policy(path):
    """Один неизменяемый набор правил для всех проверок текущего отчёта."""
    cache = _current.get()
    if cache is None:
        return proxy_policy.load(path)
    if "policy" not in cache or cache.get("policy_path") != path:
        cache["policy"] = proxy_policy.load(path)
        cache["policy_path"] = path
    return cache["policy"]


def current_policy():
    return select_policy((_current.get() or {}).get("policy_path"))


def sampled():
    return (_current.get() or {}).get("snapshot")


def safe_detail(text):
    return re.sub(r"(?i)\b(?:https?|socks5?h?)://[^\s<>()\"]+",
                  lambda match: safe_proxy(match.group()), str(text or ""))


def safe_proxy(value):
    """Только адрес посредника. Убираем userinfo, путь, параметры и фрагмент."""
    if not value:
        return ""
    try:
        url = urlsplit(value)
        if url.scheme not in ("http", "https", "socks", "socks5", "socks5h") or not url.hostname:
            return "other"
        host = url.hostname
        if not re.fullmatch(r"[a-zA-Z0-9._:-]+", host):
            return "other"
        if ":" in host:
            host = f"[{host}]"
        return f"{url.scheme}://{host}" + (f":{url.port}" if url.port else "")
    except (ValueError, TypeError, AttributeError):
        return "other"


def _node_socks_conflict(values):
    """#499: Node 24/26 с NODE_USE_ENV_PROXY=1 отвергает SOCKS в HTTP(S)_PROXY.

    Node предпочитает lower-case, даже если значение пустое. ALL_PROXY (SOCKS)
    сам по себе допустим. Возвращаем только имена конфликтующих ключей, не env.
    """
    if not _NODE_ENV_PROXY.search(values):
        return []
    entries = dict(re.findall(r"(?:^|\s)(HTTP_PROXY|HTTPS_PROXY|http_proxy|https_proxy)=(\S*)", values))
    conflicts = []
    for key in ("HTTP_PROXY", "HTTPS_PROXY"):
        effective = key.lower() if key.lower() in entries else key
        if entries.get(effective, "").lower().startswith(("socks://", "socks5://", "socks5h://")):
            conflicts.append(effective)
    return conflicts


def _codex_hook_tree_role(tokens, flags):
    """Роль процесса codex в дереве с Node-хуками (#499) или None, если хуков в нём нет.

    Хуки берут снимок env самого процесса app-server: общий daemon и клиентский app-server,
    exec (app-server внутри процесса) и TUI --no-daemon (встроенный core). TUI с общим daemon
    сам хуков не держит. Признак --no-daemon живёт здесь, а не в proxy_profiles.flags: тот
    набор — ключ роли в реестре. Полезная нагрузка после -- не разбирается. Неявные уходы от
    общего daemon (-c, --profile) не распознаются. Признак exec — токен в argv до -- (кавычки
    теряются): TUI с позиционным промптом, содержащим слово exec, тоже получит роль exec;
    лечение то же — перезапуск через обёртку.
    """
    if "app-server" in flags:
        # У супервизора и daemon одинаковый component ("daemon").
        return ("pid-update-loop" if "pid-update-loop" in tokens
                else "daemon" if "daemon" in flags else "app-server")
    if flags:
        return None
    head = tokens[:tokens.index("--")] if "--" in tokens else tokens
    if "exec" in head:
        return "exec"
    return "tui --no-daemon" if "--no-daemon" in head else None


def _endpoint(value):
    host, _, port = value.rpartition(":")
    try:
        address = ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if port.isdecimal() and 0 < int(port) < 65536:
            return address, int(port)
    except ValueError:
        pass
    return None


def _path(address, port):
    if str(address) in ("127.0.0.1", "::1"):
        if port == XRAY_PORT:
            return "xray"
        if port == PRIVOXY_PORT:
            return "privoxy"
    if address.is_loopback:
        return "loopback"
    if (address.is_link_local or address.is_multicast or address.is_unspecified
            or any(address in network for network in _PRIVATE)):
        return "private"
    return "direct"


def _xray_destinations(*, config=None, inlet_port=XRAY_PORT, since=0, include_tag=False):
    """Точное совпадение локального адреса, порта, входа и свежей записи access."""
    try:
        if config is None:
            config = json.loads(Path(local_state.XRAY_CONFIG_PATH).read_text(encoding="utf-8"))
        path = Path(config["log"]["access"])
        if not path.is_absolute() or not path.is_file() or path.is_symlink():
            return {}
        inputs = {item["tag"] for item in config["inbounds"] if item.get("port") == inlet_port}
        protocols = {item["tag"]: item.get("protocol") for item in config["outbounds"] if "tag" in item}
        exits = {"freedom": "direct", "vless": "tunnel", "blackhole": "blocked"}
        recent = {}
        now = time.time()
        for line in hot_routes._read_tail(path, 512, 131072):
            match = _ACCESS.match(line)
            if not match:
                continue
            stamp, source, host, port, inbound, outbound = match.groups()
            local = _endpoint(source)
            if inbound not in inputs or not local or not local[0].is_loopback:
                continue
            whole, _, fraction = stamp.partition(".")
            ts = datetime.strptime(whole, "%Y/%m/%d %H:%M:%S").timestamp()
            if fraction:
                ts += int(fraction) / (10 ** len(fraction))
            # Second-resolution records from the same second cannot prove they
            # were emitted after this probe began. Never round the probe down.
            if (since and ts <= since) or not 0 <= now - ts <= 15:
                continue
            target = f"{host}:{port}", exits.get(protocols.get(outbound) or "", "unknown")
            recent[local] = None if local in recent else ((*target, outbound) if include_tag else target)
        return recent
    except (OSError, KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return {}


def _process(comm, parent):
    import health

    # steam_osx держит прямое соединение с сервером клиента. Для веб-прокси важен только CEF.
    if comm.endswith("/Steam.AppBundle/Steam/Contents/Frameworks/Steam Helper.app/Contents/MacOS/Steam Helper"):
        return "steam", "Steam Helper"
    if "/Contents/Resources/cua_node/bin/" in comm and health._is_codex_app_comm(comm):
        return "tools", os.path.basename(comm)
    kind = health._codex_app_process_kind(comm)
    if kind:
        if kind == "rust":
            return "desktop", "app-server"
        return "desktop-helpers", kind
    if "/Claude.app/" in comm:
        return "claude-app", "helper"
    if health._is_claude_code_comm(comm):
        return "claude", "CLI"
    if health._is_codex_binary_comm(comm):
        if any(marker in comm or marker in parent for marker in (
                "/Visual Studio Code.app/", "/Cursor.app/", "/.vscode/", "/.cursor/")):
            return "codex-ide", "IDE"
        return "codex", "CLI"
    if "/Visual Studio Code.app/" in comm:
        return "vscode", "Code"
    if "/Cursor.app/" in comm:
        return "cursor", "Cursor"
    binary = os.path.basename(comm)
    if binary == "nc" and os.path.basename(parent) == "ssh":
        return "ssh", "ProxyCommand"
    if binary in _TOOLS:
        return _TOOLS[binary], binary
    return None


def _ao_origin(pid, parents, commands):
    """Родитель AO может запускать Codex через оболочку или отдельный host.

    Промежуточные codex-процессы (ao → codex exec → codex app-server) не прерывают
    подъём по цепочке: иначе app-server получил бы профиль обычного сервера и чужие
    разрешения. Обрыв — на launchd, пустом имени (обрезан ps) или независимом инструменте.
    """
    seen = {pid}
    parent = parents.get(pid)
    while parent and parent not in seen:
        seen.add(parent)
        name = os.path.basename(commands.get(parent, ""))
        if name == "ao":
            return True
        if not name or name == "launchd" or name in _TOOLS:
            break
        parent = parents.get(parent)
    return False


def _assign_profiles(processes, parents, commands, markers):
    """Роль определяется заново для каждого процесса. Родитель не передаёт разрешения."""
    children = {}
    for pid, parent in parents.items():
        children.setdefault(parent, []).append(pid)
    pending = []
    for pid, process in processes.items():
        kind = process["client"]
        if kind == "tools":
            kind = "tool-" + process["component"]
        elif kind not in CLIENTS and kind != "ao":
            continue
        flags = markers.get(pid, set())
        if kind in ("codex", "codex-ide", "desktop", "desktop-helpers") and pid not in markers:
            process["role_unconfirmed"] = True
        if kind == "desktop-helpers" and commands[pid].endswith((
                "/ChatGPT.app/Contents/MacOS/ChatGPT", "/Codex.app/Contents/MacOS/Codex")):
            kind = "browser"
        ao = kind == "codex" and _ao_origin(pid, parents, commands)
        profile = proxy_profiles.resolve(kind, flags, ao=ao)
        if ao:
            process["origin"] = "ao"
        elif kind == "codex" and "/.ao/" in commands[pid]:
            process["origin"] = profile = "unknown"
        if profile == "tool-sandbox":
            process.update(client="tools", component="sandbox")
        elif kind == "browser":
            process["component"] = "browser"
        elif kind == "desktop-helpers" and profile != "unknown":
            process["component"] = proxy_profiles.ELECTRON[next(iter(flags))][1]
            if profile == "chromium":
                process["client"] = "chromium"
        elif kind in ("codex", "desktop", "codex-ide"):
            if "exec-server" in flags:
                process["component"] = "exec-server"
            elif "app-server" in flags and (kind == "codex" or "/cua_node/bin/" in commands.get(parents[pid], "")):
                process.update(client="codex-server", component="daemon" if "daemon" in flags else "app-server")
                if kind != "codex":
                    profile = "unknown"
        process["profile"] = profile
        # Сам AO имеет собственные правила. Область потомков начинается с Codex.
        if kind != "ao":
            pending.append(pid)
    while pending:
        for pid in children.get(pending.pop(), ()):
            process = processes.setdefault(pid, {"pid": pid, "client": "tools", "component": "unknown",
                                                 "settings": {}})
            if "profile" in process:
                continue
            client = process["client"]
            process["profile"] = "tool-" + client if client in TOOLS else "unknown"
            pending.append(pid)


class Snapshot:
    def __init__(self):
        self.processes = {}
        self.connections = []
        self.error = ""
        self.app_proxy_flag = False
        self.ps_ok = False
        self.partial = False
        self.roles_confirmed = False
        result = sys_probe.run(["/bin/ps", "-axo", "pid=,ppid=,comm="], timeout=3)
        # rc=None без таймаута — процесс не стартовал (нет бинаря, EACCES, fork/ENOMEM): сбой
        # инструмента, а не «ничего не запущено» (#487). Полное наблюдение — только rc=0.
        if result.get("timeout") or result.get("rc") != 0:
            self.error = "timeout ps" if result.get("timeout") else "ps недоступен"
            return
        commands = {}
        parents = {}
        self.ps_ok = True
        for line in (result.get("out") or "").splitlines():
            match = re.match(r"^\s*(\d+)\s+(?:(\d+)\s+)?(.+)$", line)
            if match:
                pid, parent, command = match.groups()
                commands[pid] = command
                parents[pid] = parent
        for pid, command in commands.items():
            role = _process(command, commands.get(parents[pid], ""))
            if role:
                self.processes[pid] = {"pid": pid, "client": role[0], "component": role[1],
                                       "settings": {}}
        if not self.processes:
            self.roles_confirmed = True
            return
        pids = ",".join(self.processes)
        args = sys_probe.run(["/bin/ps", "-wwE", "-p", pids, "-o", "pid=,args="], timeout=3)
        markers = {}
        if not args.get("timeout"):
            for line in (args.get("out") or "").splitlines():
                parts = line.split(None, 1)
                if len(parts) != 2 or parts[0] not in self.processes:
                    continue
                process = self.processes[parts[0]]
                values = parts[1]
                argv = re.split(r"\s[A-Z_][A-Z_0-9]*=", values, maxsplit=1)[0]
                if process["client"] == "steam":
                    if "--utility-sub-type=network.mojom.NetworkService" in argv.split():
                        process["component"] = "NetworkService"
                    continue
                if process["client"] == "desktop-helpers" and codex_app_launcher.app_argv_has_proxy_flag(argv):
                    self.app_proxy_flag = True
                for key, value in _PROXY_SETTING.findall(values):
                    process["settings"][key] = safe_proxy(value)
                if process["client"] == "tools":
                    # node_repl и его node-потомки читают прокси окружения только с этим флагом (#492).
                    process["node_env_proxy"] = bool(_NODE_ENV_PROXY.search(values))
                if process["client"] in ("desktop-helpers", "desktop", "codex", "codex-ide"):
                    tokens = argv.split()
                    flags = markers[parts[0]] = proxy_profiles.flags(tokens)
                    if process["client"] == "codex":
                        role = _codex_hook_tree_role(tokens, flags)
                        if role:
                            # Обёртка задаёт флаг вместе с HTTP-плечом; дерево, созданное мимо неё
                            # (или до её переустановки), держит прежний env нового клиента.
                            conflicts = _node_socks_conflict(values)
                            if conflicts:
                                process["node_proxy_conflict"] = conflicts
                                process["daemon_role"] = role
                    if flags == {"--utility-sub-type=node.mojom.NodeService"}:
                        process["node_env_proxy"] = bool(_NODE_ENV_PROXY.search(values))
                    if process["client"] == "codex" and not flags:
                        for token in tokens:
                            if token == "--":
                                break
                            if token in ("exec", "resume"):
                                process["component"] = token
                                break
        # Второй ps — роли и env. Таймаут, ненулевой rc (исчезшие PID, частичный вывод) или
        # незапуск (rc=None без таймаута, #487) означают неполный снимок: роль не подтверждена,
        # но уже собранные данные сохраняем.
        if args.get("timeout") or args.get("rc") != 0:
            self.partial = True
            if args.get("rc") is None and not args.get("timeout"):
                self.error = "ps (роли) недоступен"
        else:
            self.roles_confirmed = True
        self.processes = {pid: proc for pid, proc in self.processes.items()
                          if proc["component"] != "Steam Helper"}
        # Only the selected Steam NetworkService matters. An empty filtered
        # set is not an lsof failure (including unconfirmed roles).
        if not self.processes:
            return
        _assign_profiles(self.processes, parents, commands, markers)
        sockets = sys_probe.run(["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(self.processes),
                                 "-iTCP", "-iUDP"], timeout=3)
        # Частичный вывод lsof при таймауте всё равно содержит живые сокеты — сохраняем их.
        lsof_degraded = sockets.get("timeout") or sockets.get("rc") == 1
        if sockets.get("timeout"):
            self.error = "timeout lsof"
            self.partial = True
        elif sockets.get("rc") not in (0, 1):
            # Включая rc=None без таймаута: lsof не стартовал, пустой вывод — не «сокетов нет» (#487).
            self.error = "lsof недоступен"
            return
        self.partial = self.partial or lsof_degraded
        destinations = None
        for line in (sockets.get("out") or "").splitlines():
            match = _ENDPOINT.search(line)
            fields = line.split(None, 2)
            if not match or len(fields) < 2 or fields[1] not in self.processes:
                continue
            protocol, local, remote, state = match.groups()
            if protocol == "TCP" and not state:
                continue
            peer = _endpoint(remote)
            if not peer:
                continue
            address, port = peer
            path = _path(address, port)
            destination = None
            outbound = "unknown"
            if protocol == "TCP" and path == "xray" and state == "ESTABLISHED":
                if destinations is None:
                    destinations = _xray_destinations()
                target = destinations.get(_endpoint(local))
                if target:
                    destination, outbound = target
            self.connections.append({"pid": fields[1], "path": path,
                                     "peer": str(address), "port": port, "state": state or "UDP",
                                     "protocol": protocol.lower(),
                                     "destination": destination, "outbound": outbound})
        if lsof_degraded and not self.connections:
            # Ноль данных при деградации lsof: нельзя утверждать «сокетов нет» — пробы
            # обязаны уйти в unknown. Частичный снимок из второго ps сокеты не обесценивает.
            self.error = self.error or "lsof недоступен"

    def pids(self, *clients):
        return {pid for pid, process in self.processes.items() if process["client"] in clients}

    def sockets(self, *clients):
        pids = self.pids(*clients)
        return [connection for connection in self.connections if connection["pid"] in pids]

    def rows(self, client):
        return [dict(process, sockets=[dict(conn) for conn in self.connections if conn["pid"] == pid])
                for pid, process in self.processes.items() if process["client"] == client]


def probe(clients, title, *, observed=None):
    """Результат проверки первого перехода. SYN_SENT публичному узлу уже означает обход."""
    observed = observed or snapshot()
    expected = EXPECTED[clients[0]]
    pids = observed.pids(*clients)
    if observed.error or not pids:
        return {"status": "unknown", "source": "n/a",
                "detail": observed.error or f"{title} не запущен"}
    sockets = observed.sockets(*clients)
    found = {route for route in ("xray", "privoxy")
             if any(conn["state"] == "ESTABLISHED" and conn["path"] == route for conn in sockets)}
    direct = [conn for conn in sockets if conn["path"] == "direct"]
    has_direct = bool(direct)
    granted = False
    if direct and observed.roles_confirmed:
        policy = current_policy()
        granted = all(
            not observed.processes[conn["pid"]].get("role_unconfirmed")
            and policy.socket(observed.processes[conn["pid"]].get("profile"), conn)["decision"] == "allow"
            for conn in direct
        )
        has_direct = not granted
    if has_direct:
        status = "mixed" if found else "down"
    elif len(found) > 1:
        status = "mixed"
    elif found:
        status = "ok" if expected in found else "warn"
    elif granted and not observed.partial and any(c["state"] in ("ESTABLISHED", "UDP") for c in direct):
        # Обрезанный снимок не доказывает отсутствие обхода: ok — только по полному.
        status = "ok"
    else:
        status = "unknown"
    names = {"xray": f"Xray {XRAY_PORT}", "privoxy": f"Privoxy {PRIVOXY_PORT}",
             "direct": "прямой выход разрешён правилом" if granted else "напрямую (direct)"}
    details = []
    for path, label in names.items():
        for state in ("ESTABLISHED", "SYN_SENT", "UDP"):
            matches = sorted({conn["pid"] for conn in sockets
                              if conn["path"] == path and conn["state"] == state})
            if matches:
                details.append(f"{label} {state} PID {','.join(matches)}")
    detail = "; ".join(details) or f"нет подтверждённого маршрута (PID {','.join(sorted(pids))})"
    return {"status": status, "source": "runtime", "has_direct": has_direct, "detail": f"{title} — {detail}"}
