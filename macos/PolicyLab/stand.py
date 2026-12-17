"""#466. Только одноразовая macOS VM, отдельные тестовый UID и оператор."""
import argparse
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import socket
import socketserver
import subprocess
import sys
import threading
from typing import Dict, List, TypedDict

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import proxy_policy  # noqa: E402
from proxy_profiles import BINARY_KINDS, CATALOG_VERSION  # noqa: E402
from health_constants import XRAY_PORT  # noqa: E402

APP = "/Applications/SrouterLab.app/Contents/MacOS/SrouterLab"


def run(cmd, timeout=8, *, data=None):
    return subprocess.run(cmd, check=True, input=data, timeout=timeout, capture_output=True).stdout


def guard():
    if sys.platform != "darwin" or os.getenv("SROUTER_VM_ACCEPTANCE") != "1":
        raise SystemExit("Только одноразовая macOS VM с SROUTER_VM_ACCEPTANCE=1")
    try:
        model = run(["/usr/sbin/sysctl", "-n", "hw.model"])
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit("Не удалось подтвердить виртуальную машину. Операция отменена.") from exc
    if not model.startswith(b"VirtualMac"):
        raise SystemExit("PolicyLab разрешён только в тестовой macOS VM.")


def controller(command, *, data=None):
    """Граница CLI: причины отказа приложения видны оператору, отсутствие приложения — blocked (77)."""
    try:
        return run([APP, command], 120, data=data).decode().strip()
    except OSError as exc:  # нет файла или не исполняется — как `test -x` в standctl
        print(f"Нет запускаемого {APP}: {exc.strerror}", file=sys.stderr)
        raise SystemExit(77)
    except subprocess.SubprocessError as exc:
        reason = (getattr(exc, "stderr", None) or b"").decode("utf-8", "replace").strip()
        raise SystemExit(reason or f"{APP} {command}: {exc}")


class Snapshot(TypedDict):
    uid: int
    catalog: str
    proxyPort: int
    binaries: Dict[str, str]
    rules: List[dict]
    generation: str


def snapshot(policy, uid, binaries) -> Snapshot:
    """Только валидированные правила. Пустое/нечитаемое состояние даёт ноль разрешений."""
    if type(uid) is not int or not 501 <= uid < 2**31 or uid == os.getuid():
        raise ValueError("Нужен отдельный пользователь стенда")
    if not binaries or not set(binaries.values()) <= BINARY_KINDS:
        raise ValueError("Неизвестная роль")
    rules = [dict(client=c, host=h, transport=proto, port=p, via=v)
             for c, h, proto, p, v in policy.rules] if policy.status == "ready" else []
    result = dict(uid=uid, catalog=CATALOG_VERSION, proxyPort=XRAY_PORT, binaries=binaries, rules=rules)
    generation = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
    return Snapshot(uid=uid, catalog=CATALOG_VERSION, proxyPort=XRAY_PORT, binaries=binaries,
                    rules=rules, generation=generation)


def trusted(path):
    """Доверяем только путям, которыми владеет root без записи для группы и остальных."""
    return all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022 for p in (path, *path.parents))


def bindings(values):
    result = {}
    for pair in values:
        role, sep, name = pair.partition("=")
        try:
            path = Path(name).resolve(strict=True)
        except OSError:
            path = None
        if (not sep or path is None or not path.is_file() or not os.access(path, os.X_OK)
                or str(path) in result or role not in BINARY_KINDS):
            raise ValueError("Некорректная привязка роли")
        if not trusted(path):
            raise ValueError("Требуются защищённые от записи пути root")
        result[str(path)] = role
    return result


def chatgpt_bindings(bundle):
    """Привязать только проверенные исполняемые файлы внутри оригинального приложения."""
    root = bundle.resolve(strict=True)
    if not root.is_dir() or not trusted(root):
        raise ValueError("Нужна защищённая копия ChatGPT.app в тестовой ВМ")
    requirement = ('anchor apple generic and identifier "com.openai.codex" '
                   'and certificate leaf[subject.OU] = "2DC432GLL2"')
    try:
        run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + requirement, str(root)], timeout=90)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Не подтверждена подпись ChatGPT.app") from exc
    contents = root / "Contents"
    resources = contents / "Resources"
    entries = [
        ("browser", contents / "MacOS/ChatGPT"),
        ("desktop", resources / "codex-cli/CodexCLI.app/Contents/MacOS/codex"),
        ("tool-node", resources / "cua_node/bin/node"),
        ("tool-node_repl", resources / "cua_node/bin/node_repl"),
    ]
    helpers = contents / "Frameworks/Codex Framework.framework/Versions/Current/Helpers"
    for app in sorted(helpers.glob("*.app")):
        entries.append(("desktop-helpers", app / "Contents/MacOS" / app.stem))
    if not any(role == "desktop-helpers" for role, _ in entries):
        raise ValueError("Не найдены исполняемые файлы Electron")
    pins = bindings([f"{role}={path}" for role, path in entries])
    if not all(root in Path(path).parents for path in pins):
        raise ValueError("Исполняемый файл находится вне проверенного приложения")
    return pins


def peer_pid(output, port):
    """Одна точная пара адресов. Открытый порт и PID из запроса не доказывают роль."""
    owner = None
    ids = set()
    for line in output.splitlines():
        if line.startswith("p"):
            owner = line[1:] if line[1:].isdigit() else None
        if line == f"n127.0.0.1:{port}->127.0.0.1:{XRAY_PORT}" and owner:
            ids.add(owner)
    return ids.pop() if len(ids) == 1 else None


def owner(port, uid):
    out = run(["/usr/sbin/lsof", "-nP", "-a", "-u", str(uid), "-iTCP@127.0.0.1:" + str(XRAY_PORT),
               "-sTCP:ESTABLISHED", "-Fpn"])
    return peer_pid(out.decode("ascii", "replace"), port)


def read_exact(conn, n):
    data = bytearray()
    while len(data) < n:
        piece = conn.recv(n - len(data))
        if not piece:
            raise ConnectionError
        data.extend(piece)
    return bytes(data)


def destination(conn, first):
    """Один SOCKS5 CONNECT с DNS-именем либо HTTP CONNECT. Заголовки не пересылаются."""
    if first == b"\x05":
        count = read_exact(conn, 1)[0]
        if not count or b"\0" not in read_exact(conn, count):
            raise ValueError("auth")
        conn.sendall(b"\x05\x00")
        if read_exact(conn, 4) != b"\x05\x01\x00\x03":
            raise ValueError("command")
        host = read_exact(conn, read_exact(conn, 1)[0]).decode("ascii")
        port = int.from_bytes(read_exact(conn, 2), "big")
        return host, port
    if first != b"C":
        raise ValueError("protocol")
    header = bytearray(first)
    while len(header) < 8192 and not header.endswith(b"\r\n\r\n"):
        header.extend(read_exact(conn, 1))
    request = bytes(header).partition(b"\r\n")[0]
    match = re.fullmatch(rb"CONNECT ([a-zA-Z0-9.-]+):([0-9]{1,5}) HTTP/1\.[01]", request)
    if not header.endswith(b"\r\n\r\n") or not match:
        raise ValueError("CONNECT")
    return match[1].decode("ascii"), int(match[2])


def connect_tunnel(upstream, host, port):
    name = host.encode("ascii")
    upstream.sendall(b"\x05\x01\x00")
    if read_exact(upstream, 2) != b"\x05\x00":
        raise ConnectionError
    upstream.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"))
    head = read_exact(upstream, 4)
    if head[:3] != b"\x05\x00\x00":
        raise ConnectionError
    n = read_exact(upstream, 1)[0] if head[3] == 3 else {1: 4, 4: 16}.get(head[3])
    if not n:
        raise ConnectionError
    read_exact(upstream, n + 2)


IDLE = 300  # сек: предел простоя и зависшей записи авторизованного потока


def exchange(a, b):
    # Таймаут рукопожатия не должен резать разрешённый поток на медленном приёмнике.
    for sock in (a, b):
        sock.settimeout(IDLE)
    sources = [a, b]
    while sources:
        available = select.select(sources, [], [], IDLE)[0]
        if not available:
            return
        for src in available:
            data = src.recv(65536)
            dst = b if src is a else a
            if data:
                dst.sendall(data)
            else:
                sources.remove(src)
                dst.shutdown(socket.SHUT_WR)


@dataclass
class Session:
    state: Path
    uid: int
    binaries: dict
    upstream: tuple
    generation: str

    def authorize(self, port, host, remote_port):
        policy = proxy_policy.load(self.state)
        if policy.status != "ready" or snapshot(policy, self.uid, self.binaries)["generation"] != self.generation:
            return None
        pid = owner(port, self.uid)
        if not pid:
            return None
        role = run([APP, "profile", pid, self.generation]).decode("ascii").strip()
        if role not in proxy_policy.PROFILES or owner(port, self.uid) != pid:
            return None
        verdict = policy.decide(client=role, host=host, protocol="tcp", port=remote_port, via="xray")
        if verdict["decision"] != "allow":
            return None
        return policy.rules[verdict["rule"] - 1][1]


def handle(conn, session):
    conn.settimeout(8)
    first = read_exact(conn, 1)
    host, port = destination(conn, first)
    approved = session.authorize(conn.getpeername()[1], host, port)
    if not approved:
        conn.sendall(b"\x05\x02\x00\x01" + bytes(6) if first == b"\x05"
                     else b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
        print("deny: role, policy or destination", flush=True)
        return
    # Не открывать даже соединение к Xray до проверки назначения. Никакого direct fallback.
    with socket.create_connection(session.upstream, timeout=8) as upstream:
        connect_tunnel(upstream, approved, port)
        conn.sendall(b"\x05\x00\x00\x01" + bytes(6) if first == b"\x05"
                     else b"HTTP/1.1 200 Connection Established\r\n\r\n")
        try:
            exchange(conn, upstream)
        except OSError:
            # Поток был разрешён: обрыв реле не считается отказом политики в счётчиках отчёта.
            print("relay: соединение оборвано после разрешения", flush=True)


class Gateway(socketserver.ThreadingTCPServer):
    # Перезапуск шлюза сразу после остановки, пока старые соединения в TIME_WAIT.
    allow_reuse_address = True


class Gate(socketserver.BaseRequestHandler):
    slots = threading.BoundedSemaphore(64)

    def handle(self):
        if not self.slots.acquire(False):
            print("busy: лимит одновременных соединений", flush=True)
            return
        try:
            handle(self.request, getattr(self.server, "session"))
        except (ValueError, OSError, subprocess.SubprocessError):
            print("deny: invalid request or unavailable dependency", flush=True)
        finally:
            self.slots.release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "install", "enable", "status", "serve", "disable", "remove"))
    parser.add_argument("--state", type=Path, default=ROOT / "srouter.local.json")
    parser.add_argument("--uid", type=int)
    parser.add_argument("--binary", action="append", default=[], metavar="ROLE=PATH")
    parser.add_argument("--chatgpt-app", type=Path, help="Оригинальная подписанная ChatGPT.app в ВМ")
    parser.add_argument("--upstream", help="IPv4 тестового Xray на серверной VM, TCP 10990")
    args = parser.parse_args()
    guard()
    if args.action not in ("plan", "serve", "enable"):
        print(controller(args.action))
        return
    try:
        policy = proxy_policy.load(args.state)
        mapping = bindings(args.binary)
        if args.chatgpt_app:
            app = chatgpt_bindings(args.chatgpt_app)
            if app.keys() & mapping.keys():
                raise ValueError("Нельзя переопределять роли проверенного приложения")
            mapping.update(app)
        config = snapshot(policy, args.uid, mapping)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    if any(via == "direct" and port == 10990 for _, _, _, port, via in policy.rules):
        parser.error("Порт тестового Xray зарезервирован для шлюза")
    if args.action == "plan":
        print(json.dumps({"generation": config["generation"], "catalog": config["catalog"],
                          "policy": policy.status, "rules": len(config["rules"]),
                          "bindings": sorted(set(mapping.values())), "enforced": False}))
        return
    if args.action == "enable":
        print(controller("enable", data=json.dumps(config).encode()))
        return
    if not args.upstream:
        parser.error("Укажите --upstream")
    try:
        address = ipaddress.IPv4Address(args.upstream)
    except ValueError:
        address = None
    if address is None or not any(address in ipaddress.ip_network(net)
                                  for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        parser.error("Нужен адрес серверной VM в частной сети")
    expected = f"configured=true generation={config['generation']}"
    if controller("status") != expected:
        raise SystemExit("Нет активной конфигурации с таким набором правил")
    with Gateway(("127.0.0.1", XRAY_PORT), Gate) as server:
        server.daemon_threads = True
        setattr(server, "session", Session(args.state, args.uid, mapping, (str(address), 10990), config["generation"]))
        server.serve_forever()


if __name__ == "__main__":
    main()
