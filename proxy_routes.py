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
import sys_probe
from health_constants import PRIVOXY_PORT, XRAY_PORT


_current: ContextVar[Optional[dict]] = ContextVar("proxy_observation", default=None)
_NETWORK_SERVICE = "--utility-sub-type=network.mojom.NetworkService"
_ELECTRON_ROLES = {
    _NETWORK_SERVICE: "NetworkService",
    "--utility-sub-type=node.mojom.NodeService": "NodeService",
    "--utility-sub-type=storage.mojom.StorageService": "StorageService",
    "--type=renderer": "renderer",
    "--type=gpu-process": "GPU",
}
_PRIVATE = tuple(ipaddress.ip_network(cidr) for cidr in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
))
CLIENTS = frozenset(("codex", "codex-ao", "codex-ide", "codex-server", "codex-daemon",
                     "codex-ao-server", "codex-ao-daemon", "codex-ao-exec",
                     "desktop", "desktop-exec", "chromium", "desktop-helpers",
                     "desktop-node", "desktop-storage", "desktop-gpu", "desktop-renderer"))
TOOLS = frozenset(("git", "gh", "go", "ssh", "node_repl", "node", "sandbox"))
_TOOLS = {"git": "git", "git-remote-http": "git", "git-remote-https": "git",
          "gh": "gh", "go": "go", "ssh": "ssh", "ao": "ao"}
_PROXY_SETTING = re.compile(r"(?:^|\s)(--proxy-server|(?:https?|all)_proxy)=(\S+)", re.I)
EXPECTED = {
    "git": "xray", "claude": "privoxy", "vscode": "xray", "cursor": "xray",
    "codex": "xray", "codex-server": "xray", "codex-ide": "xray", "desktop": "xray",
    "chromium": "xray", "desktop-helpers": "xray", "claude-app": "privoxy", "gh": "direct",
    "go": "unknown", "ssh": "unknown", "ao": "unknown", "system": "xray", "gui": "unset",
    "tools": "unknown",
}
_ENDPOINT = re.compile(r"\b(TCP|UDP)\s+(\S+)->(\S+)(?:\s+\((ESTABLISHED|SYN_SENT)\))?")
_ACCESS = re.compile(
    r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)(?:\.\d+)?\s+from (?:tcp:)?(\S+) "
    r"accepted tcp:([a-zA-Z0-9.\[\]:_-]+):(\d+) \[([^\s\]]+) (?:->|>>|==>) ([^\s\]]+)\]"
)


@contextmanager
def audit_session():
    token = _current.set({})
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
    """Единый источник исключений для вложенных probe; загружается один раз за снимок."""
    cache = _current.get()
    if cache is not None:
        cache["policy_path"] = path
        cache.pop("policy", None)


def current_policy():
    """Все probe одного отчёта видят один список правил, как один снимок сокетов."""
    cache = _current.get()
    if cache is None:
        import proxy_policy
        return proxy_policy.load(None)
    if "policy" not in cache:
        import proxy_policy
        cache["policy"] = proxy_policy.load(cache.get("policy_path"))
    return cache["policy"]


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


def _xray_destinations():
    """Точное совпадение локального адреса, порта, входа и свежей записи access."""
    try:
        config = json.loads(Path(local_state.XRAY_CONFIG_PATH).read_text(encoding="utf-8"))
        path = Path(config["log"]["access"])
        if not path.is_absolute() or not path.is_file() or path.is_symlink():
            return {}
        inputs = {item["tag"] for item in config["inbounds"] if item.get("port") == XRAY_PORT}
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
            if not 0 <= now - datetime.strptime(stamp, "%Y/%m/%d %H:%M:%S").timestamp() <= 15:
                continue
            target = f"{host}:{port}", exits.get(protocols.get(outbound) or "", "unknown")
            recent[local] = None if local in recent else target
        return recent
    except (OSError, KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return {}


def _process(comm, parent):
    import health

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


def _assign_profiles(processes, parents, commands):
    """Расширяем область аудита на потомков, сохраняя собственную роль каждого."""
    children = {}
    for pid, parent in parents.items():
        children.setdefault(parent, []).append(pid)
    pending = []
    for pid, process in processes.items():
        client = process["client"]
        role = process["component"]
        if client == "tools":
            profile = "tool-" + role
        elif client not in CLIENTS:
            continue
        elif client in ("codex", "codex-server") and _ao_origin(pid, parents, commands):
            process["origin"] = "ao"
            profile = {"app-server": "codex-ao-server", "daemon": "codex-ao-daemon",
                       "exec-server": "codex-ao-exec"}.get(role, "codex-ao")
        elif client in ("codex", "codex-server") and "/.ao/" in commands[pid]:
            # Путь к управляемому бинарнику не доказывает происхождение процесса.
            process["origin"] = "unknown"
            profile = "unknown"
        elif client == "codex-server" and role == "daemon":
            profile = "codex-daemon"
        elif client == "desktop" and role == "exec-server":
            profile = "desktop-exec"
        elif client == "desktop-helpers":
            profile = {"NodeService": "desktop-node", "StorageService": "desktop-storage",
                       "GPU": "desktop-gpu", "renderer": "desktop-renderer",
                       "browser": "desktop-helpers"}.get(role, "unknown")
        else:
            profile = client
        process["profile"] = profile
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
        if result.get("timeout") or result.get("rc") not in (0, None):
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
        if not args.get("timeout"):
            for line in (args.get("out") or "").splitlines():
                parts = line.split(None, 1)
                if len(parts) != 2 or parts[0] not in self.processes:
                    continue
                process = self.processes[parts[0]]
                values = parts[1]
                argv = re.split(r"\s[A-Z_][A-Z_0-9]*=", values, maxsplit=1)[0]
                if process["client"] == "desktop-helpers" and codex_app_launcher.app_argv_has_proxy_flag(argv):
                    self.app_proxy_flag = True
                for key, value in _PROXY_SETTING.findall(values):
                    process["settings"][key] = safe_proxy(value)
                if process["client"] == "desktop-helpers":
                    flags = set(argv.split())
                    roles = [role for flag, role in _ELECTRON_ROLES.items() if flag in flags]
                    if len(roles) == 1:
                        process["component"] = roles[0]
                        if roles[0] == "NetworkService":
                            process["client"] = "chromium"
                        elif roles[0] == "NodeService":
                            process["node_env_proxy"] = bool(re.search(
                                r"(?:^|\s)NODE_USE_ENV_PROXY=1(?:\s|$)", values))
                    elif not roles and commands[parts[0]].endswith((
                            "/ChatGPT.app/Contents/MacOS/ChatGPT", "/Codex.app/Contents/MacOS/Codex")):
                        process["component"] = "browser"
                elif process["client"] in ("desktop", "codex", "codex-ide"):
                    mode = re.search(r"(?:^|\s)(app-server|exec-server|sandbox|exec|resume)(?:\s|$)", argv)
                    if not mode:
                        continue
                    command = mode.group(1)
                    parent = commands.get(parents[parts[0]], "")
                    if command == "sandbox":
                        process.update(client="tools", component=command)
                    elif command == "exec-server":
                        process.update(component=command)
                    elif command == "app-server":
                        if process["client"] == "codex" or "/cua_node/bin/" in parent:
                            daemon = re.search(r"\sdaemon(?:\s|$)|--listen[= ]unix://", argv)
                            process.update(client="codex-server", component="daemon" if daemon else "app-server")
                    else:
                        process.update(client="codex", component=command)
        # Второй ps — роли и env. Таймаут или ненулевой rc (исчезшие PID, частичный вывод)
        # означают неполный снимок: роль не подтверждена, но уже собранные данные сохраняем.
        if args.get("timeout") or args.get("rc") not in (0, None):
            self.partial = True
        else:
            self.roles_confirmed = True
        _assign_profiles(self.processes, parents, commands)
        sockets = sys_probe.run(["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(self.processes),
                                 "-iTCP", "-iUDP"], timeout=3)
        # Частичный вывод lsof при таймауте всё равно содержит живые сокеты — сохраняем их.
        lsof_degraded = sockets.get("timeout") or sockets.get("rc") == 1
        if sockets.get("timeout"):
            self.error = "timeout lsof"
            self.partial = True
        elif sockets.get("rc") not in (0, 1, None):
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
            policy.socket(observed.processes[conn["pid"]].get("profile"), conn)["decision"] == "allow"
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
