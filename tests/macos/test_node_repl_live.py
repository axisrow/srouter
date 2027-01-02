"""Опциональная проверка #492: прокси окружения MCP node_repl на временном профиле Codex.

Настоящие сборки Codex (CLI и встроенная в ChatGPT.app) запускают MCP-сервер по config.toml
временного каталога; приёмник играет смешанный прокси (HTTP CONNECT и SOCKS5 на одном порту) и
фиксирует только цели. Рабочие профиль, приложение и сессии не меняются: все сокеты — loopback,
все процессы — дочерние. Парный живой тест к мокам tests/test_node_repl_proxy.py.
"""
from contextlib import contextmanager
import http.server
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
import time

import pytest

import node_repl_proxy

pytestmark = pytest.mark.skipif(
    sys.platform != "darwin" or os.getenv("SROUTER_NODE_REPL_LAB") != "1",
    reason="Отдельный прогон SROUTER_NODE_REPL_LAB=1 на macOS",
)

CUA = "/Applications/ChatGPT.app/Contents/Resources/cua_node"
APP_CODEX = "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
BUILDS = {name: path for name, path in (("app", APP_CODEX), ("cli", "/opt/homebrew/bin/codex"))
          if Path(path).is_file()}
STAND_IN = Path(__file__).with_name("node_repl_stand_in.py")
CLEAN = {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"}
KEYS = node_repl_proxy.KEYS
PROVIDER = """
model_provider = "lab"
model = "local-probe"

[model_providers.lab]
name = "lab"
base_url = "http://allowed.invalid/v1"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
requires_openai_auth = false
"""
TARGET = "example.test:443"


class _Proxy(socketserver.BaseRequestHandler):
    """Смешанный тестовый прокси: отвечает синтетически, ничего не пересылает."""

    def handle(self):
        self.request.settimeout(4)
        try:
            self._socks() if self.request.recv(1, socket.MSG_PEEK) == b"\x05" else self._http()
        except OSError:
            pass

    def _exact(self, size):
        data = b""
        while len(data) < size:
            chunk = self.request.recv(size - len(data))
            if not chunk:
                return b""
            data += chunk
        return data

    def _socks(self):
        greeting = self._exact(2)
        if len(greeting) != 2 or greeting[0] != 5 or not self._exact(greeting[1]):
            return
        self.request.sendall(b"\x05\x00")
        head = self._exact(4)
        length = self._exact(1)
        host = self._exact(length[0]) if length else b""
        tail = self._exact(2)
        if len(head) == 4 and host and len(tail) == 2:
            getattr(self.server, "requests").append(
                ("socks5", f"{host.decode('ascii', 'replace')}:{int.from_bytes(tail, 'big')}"))
            self.request.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

    def _http(self):
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 16384:
            chunk = self.request.recv(4096)
            if not chunk:
                break
            data += chunk
        parts = data.split(b"\r\n", 1)[0].decode("latin-1").split(" ")
        if len(parts) >= 2:
            getattr(self.server, "requests").append(("http", parts[1]))
            self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n" if parts[0] == "CONNECT"
                                 else b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@contextmanager
def _proxy():
    requests = []
    with _Server(("127.0.0.1", 0), _Proxy) as server:
        setattr(server, "requests", requests)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server.server_address[1], requests
        finally:
            server.shutdown()
            server.server_close()


class _Local(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        getattr(self.server, "hits").append(self.path)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args, **kwargs):
        pass


@contextmanager
def _local():
    hits = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _Local)
    setattr(server, "hits", hits)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1], hits
    finally:
        server.shutdown()
        server.server_close()


def _stand_in(requests):
    return [protocol for protocol, target in requests if target.startswith(TARGET)]


def _state(tmp_path, port):
    path = tmp_path / f"state-{port}.json"
    path.write_text(json.dumps({"clients": {"chatgpt_app": {"proxy": f"socks5h://127.0.0.1:{port}"}}}))
    return path


def _section(home):
    return ('[mcp_servers.node_repl]\n'
            f'command = "{sys.executable}"\n'
            f'args = ["-I", "{STAND_IN}", "{home / "dump.json"}"]\n'
            'startup_timeout_sec = 20\n')


def _rpc(child, ident, method, params, wait):
    assert child.stdin is not None and child.stdout is not None
    child.stdin.write(json.dumps({"jsonrpc": "2.0", "id": ident, "method": method, "params": params}) + "\n")
    child.stdin.flush()
    deadline = time.monotonic() + wait
    while select.select([child.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
        line = child.stdout.readline()
        if not line:
            return {}
        response = json.loads(line)
        if response.get("id") == ident:
            return response.get("result", {})
    return {}


def _app_server(binary, env, home):
    """Путь приложения: app-server по stdio и thread/start с per-thread env, как у ChatGPT.app."""
    with subprocess.Popen([binary, "app-server"], env=env, cwd=home, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1) as child:
        try:
            _rpc(child, 1, "initialize", {"clientInfo": {"name": "srouter-lab", "title": "Lab", "version": "1"}}, 15)
            assert child.stdin is not None
            child.stdin.write(json.dumps({"method": "initialized", "params": {}}) + "\n")
            child.stdin.flush()
            _rpc(child, 2, "thread/start", {
                "cwd": str(home), "ephemeral": True, "sandbox": "read-only", "approvalPolicy": "never",
                "config": {"mcp_servers": {"node_repl": {"env": {"EXAMPLE_EXECUTOR_ID": "per-thread"}}}}}, 15)
            time.sleep(5)
        finally:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)


def _launch(build, home, parent, requests):
    """Новый процесс Codex на профиле → (отчёт stand-in, цели, принятые прокси)."""
    dump = home / "dump.json"
    dump.unlink(missing_ok=True)
    requests.clear()
    env = dict(CLEAN, HOME=str(home), TMPDIR=str(home), CODEX_HOME=str(home), **parent)
    if build == "cli":
        subprocess.run([BUILDS[build], "exec", "--ephemeral", "--skip-git-repo-check", "--sandbox",
                        "read-only", "local synthetic probe"], cwd=home, env=env, capture_output=True, timeout=60)
    else:
        _app_server(BUILDS[build], env, home)
    deadline = time.monotonic() + 25
    while not dump.exists() and time.monotonic() < deadline:
        time.sleep(0.2)
    time.sleep(1.5)
    return (json.loads(dump.read_text()) if dump.exists() else {}), list(requests)


@pytest.mark.skipif(not BUILDS, reason="нет Codex (CLI или встроенного в ChatGPT.app)")
@pytest.mark.parametrize("build", sorted(BUILDS))
def test_mcp_gets_proxy_only_from_its_own_env_table(tmp_path, build):
    with _proxy() as (port, requests):
        home = tmp_path / build
        home.mkdir()
        http = f"http://127.0.0.1:{port}"
        state = _state(tmp_path, port)
        config = home / "config.toml"
        parent = {"HTTP_PROXY": http, "HTTPS_PROXY": http, "NODE_USE_ENV_PROXY": "1"}

        def launch(text):
            config.write_text(text)
            return _launch(build, home, parent, requests)

        report, seen = launch(PROVIDER + _section(home))
        assert report["env"] == {} and _stand_in(seen) == [], "прокси родителя до MCP не доходит"

        restored = node_repl_proxy.restore(config, state)
        assert restored["changed"] and Path(restored["backup"]).is_file()
        report, seen = launch(config.read_text())
        assert set(report["env"]) == set(KEYS) and report["http"].startswith("HTTP/1.1 200")
        assert report["env"]["HTTP_PROXY"] == http and report["env"]["ALL_PROXY"].endswith(f":{port}")
        assert _stand_in(seen) == ["http", "socks5"], "новый экземпляр реально соединился с прокси"
        # per-thread env приложения (thread/start) ключи из файла не затирает.
        assert report["per_thread"] == ("per-thread" if build == "app" else None)

        report, seen = launch(PROVIDER + _section(home) + '\n[notice.model_migrations]\n"old" = "new"\n')
        assert report["env"] == {} and _stand_in(seen) == [], "пересозданная секция теряет настройку"
        assert node_repl_proxy.status(config, state)["state"] == "absent"
        assert node_repl_proxy.restore(config, state)["changed"]
        assert node_repl_proxy.status(config, state)["state"] == "managed-on"


def _env_names(pid):
    """Имена переменных окружения живого процесса (значения не читаем)."""
    output = subprocess.run(["/bin/ps", "-wwE", "-p", str(pid), "-o", "args="],
                            capture_output=True, text=True, timeout=5).stdout
    return {token.split("=", 1)[0] for token in output.split()
            if "=" in token and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token.split("=", 1)[0])}


def _children(pid):
    output = subprocess.run(["/bin/ps", "-axo", "pid=,ppid=,comm="], capture_output=True, text=True,
                            timeout=5).stdout
    return [int(line.split()[0]) for line in output.splitlines()
            if len(line.split()) == 3 and line.split()[1] == str(pid)]


def test_native_node_repl_gets_keys_while_js_worker_does_not(tmp_path):
    """Нативный MCP и дочерний JS — разные результаты: ключи доходят до node_repl, но не до
    worker'а инструмента js; его fetch не идёт через прокси и о маршруте MCP не говорит."""
    node_repl = Path(CUA) / "bin" / "node_repl"
    if not os.access(node_repl, os.X_OK):
        pytest.skip("нет node_repl из ChatGPT.app")
    with _proxy() as (port, requests):
        home = tmp_path / "native"
        home.mkdir()
        env = dict(CLEAN, HOME=str(home), TMPDIR=str(home), CODEX_HOME=str(home),
                   NODE_REPL_NODE_PATH=f"{CUA}/bin/node", NODE_REPL_NODE_MODULE_DIRS=f"{CUA}/lib/node_modules",
                   NODE_REPL_TRUSTED_CODE_PATHS=f"{CUA}/lib/node_modules", BROWSER_USE_CODEX_APP_VERSION="0.0.0-lab",
                   **node_repl_proxy.managed_env(_state(tmp_path, port))[0])
        seen = {}
        stop = threading.Event()

        def watch(parent):
            while not stop.is_set():
                for pid in _children(parent):
                    seen.setdefault(pid, _env_names(pid))
                time.sleep(0.1)

        child = subprocess.Popen([str(node_repl)], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True, bufsize=1)
        watcher = threading.Thread(target=watch, args=(child.pid,), daemon=True)
        watcher.start()
        try:
            _rpc(child, 1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                          "clientInfo": {"name": "srouter-lab", "version": "1"}}, 15)
            assert child.stdin is not None
            child.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            child.stdin.flush()
            # Код держит worker занятым 6 с после fetch — иначе короткоживущий процесс не успеет попасть в ps.
            code = ('await fetch("https://example.test/", {signal: AbortSignal.timeout(5000)})'
                    '.then(response => console.log("status", response.status),'
                    ' error => console.log("error", (error.cause && error.cause.code) || error.code));'
                    ' const end = Date.now() + 6000; while (Date.now() < end) {} "done"')
            result = _rpc(child, 2, "tools/call", {"name": "js", "arguments": {"code": code}}, 40)
            native = _env_names(child.pid)
        finally:
            stop.set()
            watcher.join(timeout=5)
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        assert not result.get("isError") and result.get("content"), result
        assert set(KEYS) <= native, "нативный node_repl получил ключи из env"
        assert seen and all(not names & set(KEYS) for names in seen.values()), seen
        assert _stand_in(requests) == [], "fetch из worker'а идёт мимо прокси (напрямую или EPERM)"


@pytest.mark.parametrize("case", ["no-flag", "http-form", "lowercase", "socks-form",
                                  "loopback-no-proxy", "loopback-without-no-proxy"])
def test_bundled_node_honours_only_http_forms(tmp_path, case):
    """Формы значений на настоящем node из ChatGPT.app: HTTP для HTTP(S)_PROXY, SOCKS там не
    принимается, строчные читаются, NO_PROXY с loopback обязателен, без флага прокси игнорируется."""
    node = Path(CUA) / "bin" / "node"
    if not os.access(node, os.X_OK):
        pytest.skip("нет node из ChatGPT.app")
    with _proxy() as (port, requests), _local() as (local_port, hits):
        http, loop = f"http://127.0.0.1:{port}", f"http://127.0.0.1:{local_port}/ping"
        flag, both = {"NODE_USE_ENV_PROXY": "1"}, {"HTTP_PROXY": http, "HTTPS_PROXY": http}
        cases = {
            "no-flag": (both, "https://example.test/", []),
            "http-form": (dict(flag, **both), "https://example.test/", ["http"]),
            "lowercase": (dict(flag, https_proxy=http), "https://example.test/", ["http"]),
            "socks-form": (dict(flag, HTTPS_PROXY=f"socks5h://127.0.0.1:{port}"), "https://example.test/", []),
            "loopback-no-proxy": (dict(flag, **both, NO_PROXY="localhost,127.0.0.1,::1"), loop, []),
            "loopback-without-no-proxy": (dict(flag, **both), loop, ["http"]),
        }
        variables, url, protocols = cases[case]
        script = "fetch(process.argv[1], {signal: AbortSignal.timeout(4000)}).catch(() => {});"
        subprocess.run([str(node), "-e", script, url], env=dict(CLEAN, HOME=str(tmp_path), **variables),
                       capture_output=True, timeout=20)
        assert sorted({protocol for protocol, _ in requests}) == protocols
        assert len(hits) == (1 if case == "loopback-no-proxy" else 0)
