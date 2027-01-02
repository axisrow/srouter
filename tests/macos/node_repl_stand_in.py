"""Stand-in MCP-сервер для живой проверки #492 (tests/macos/test_node_repl_live.py).

Codex запускает его вместо node_repl по [mcp_servers.node_repl] временного профиля. При старте
фиксирует, какие прокси-переменные реально получил процесс, затем устанавливает настоящее
соединение с прокси из своего окружения (HTTP CONNECT по HTTP_PROXY, SOCKS5 по ALL_PROXY) и
отвечает на минимальный MCP по stdio. Ничего не пересылает наружу.
"""
import json
import os
import socket
import sys
from urllib.parse import urlsplit

KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
        "all_proxy", "no_proxy", "NODE_USE_ENV_PROXY")


def _endpoint(value):
    try:
        parts = urlsplit(value)
        return parts.hostname, parts.port or (1080 if parts.scheme.startswith("socks") else 80)
    except ValueError:
        return None


TARGET = "example.test"


def _http(host, port):
    with socket.create_connection((host, port), timeout=4) as sock:
        sock.settimeout(4)
        sock.sendall(f"CONNECT {TARGET}:443 HTTP/1.1\r\nHost: {TARGET}:443\r\n\r\n".encode("ascii"))
        return sock.recv(64).split(b"\r\n", 1)[0].decode("latin-1")


def _socks(host, port):
    with socket.create_connection((host, port), timeout=4) as sock:
        sock.settimeout(4)
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            return "no-auth refused"
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(TARGET)]) + TARGET.encode("ascii") + (443).to_bytes(2, "big"))
        return sock.recv(10).hex()


def write(target, report):
    temporary = target + f".{os.getpid()}.tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(report, handle)
    os.replace(temporary, target)


def serve():
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if "id" not in message:
            continue
        result = {}
        if message.get("method") == "initialize":
            result = {"protocolVersion": message["params"].get("protocolVersion", "2025-06-18"),
                      "capabilities": {"tools": {}}, "serverInfo": {"name": "srouter-stand-in", "version": "0"}}
        elif message.get("method") == "tools/list":
            result = {"tools": []}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    target = sys.argv[1]
    # Окружение фиксируется сразу: Codex может завершить exec раньше пробных соединений.
    report = {"env": {key: os.environ[key] for key in KEYS if key in os.environ},
              "per_thread": os.environ.get("EXAMPLE_EXECUTOR_ID"), "http": "", "socks5": ""}
    write(target, report)
    for name, keys, connect in (("http", ("HTTP_PROXY", "http_proxy"), _http),
                                ("socks5", ("ALL_PROXY", "all_proxy"), _socks)):
        for key in keys:
            endpoint = _endpoint(os.environ.get(key, ""))
            if endpoint:
                try:
                    report[name] = connect(*endpoint)
                except OSError as exc:
                    report[name] = f"error {exc.errno}"
                write(target, report)
                break
    serve()
