"""Опциональная проверка #466. Только временные loopback-сокеты и дочерние процессы."""
from contextlib import contextmanager, ExitStack
import errno
import json
import os
from pathlib import Path
import select
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time

import pytest

import gen_xray_config
import proxy_policy
import sys_probe

pytestmark = pytest.mark.skipif(
    sys.platform != "darwin" or os.getenv("SROUTER_POLICY_LAB") != "1",
    reason="Отдельный прогон SROUTER_POLICY_LAB=1 на macOS",
)
SANDBOX = "/usr/bin/sandbox-exec"
XRAY = shutil.which("xray") or "/opt/homebrew/bin/xray"
CLEAN_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}


def _isolated(port):
    assert isinstance(port, int) and 1024 <= port <= 65535
    policy = ('(version 1) (allow default) (deny network-outbound) '
              f'(allow network-outbound (remote tcp "localhost:{port}"))')
    return [SANDBOX, "-p", policy]


class _Receiver(socketserver.StreamRequestHandler):
    """Имитация SOCKS-получателя. Записывает назначение, ничего не пересылает."""
    def handle(self):
        self.connection.settimeout(3)
        if self.rfile.read(1) != b"\x05":
            return
        self.rfile.read(self.rfile.read(1)[0])
        self.wfile.write(b"\x05\x00")
        header = self.rfile.read(4)
        if len(header) != 4 or header[3] != 3:
            getattr(self.server, "requests").append(("unexpected", 0))
            return
        host = self.rfile.read(self.rfile.read(1)[0]).decode("ascii")
        port = int.from_bytes(self.rfile.read(2), "big")
        getattr(self.server, "requests").append((host, port))
        self.wfile.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        if self.rfile.readline(512).startswith(b"GET "):
            self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")


@contextmanager
def _stand(tmp_path, rules):
    source = tmp_path / "policy.json"
    source.write_text(json.dumps({"proxy_policy": {"mode": "audit", "rules": rules}}))
    with socketserver.TCPServer(("127.0.0.1", 0), _Receiver) as receiver:
        requests = []
        setattr(receiver, "requests", requests)
        upstream = receiver.server_address[1]
        with ExitStack() as reservations:
            ports = {}
            for profile in ("codex-ao", "chromium", "desktop-node", "codex-ao-server", "desktop"):
                sock = reservations.enter_context(socket.socket())
                sock.bind(("127.0.0.1", 0))
                ports[profile] = sock.getsockname()[1]
        config = gen_xray_config.policy_test_config(proxy_policy.load(source), ports, upstream)
        path = tmp_path / "isolated-xray.json"
        path.write_text(json.dumps(config))
        worker = threading.Thread(target=receiver.serve_forever, daemon=True)
        worker.start()
        try:
            with subprocess.Popen([*_isolated(upstream), XRAY, "run", "-config", str(path)],
                                  env=CLEAN_ENV, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
                try:
                    deadline = time.monotonic() + 6
                    while not all(sys_probe.port_open("127.0.0.1", port, 0.1) for port in ports.values()):
                        if process.poll() is not None:
                            pytest.fail(process.communicate(timeout=1)[1].decode(errors="replace")[:400])
                        assert time.monotonic() < deadline, "Xray readiness timeout"
                        time.sleep(0.05)
                    yield ports, requests
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)
        finally:
            receiver.shutdown()
            worker.join(timeout=2)


def _fetch(client_port, proxy_port, target):
    command = [*_isolated(client_port), "/usr/bin/curl", "-q", "--noproxy", "",
               "--proxy", f"socks5h://127.0.0.1:{proxy_port}", "-sS", "-m", "3",
               "-o", "/dev/null", "-w", "%{http_code}", f"http://{target}/"]
    return sys_probe.run(command, timeout=5, env=CLEAN_ENV)


def test_separated_profiles_and_proxy_loss(tmp_path):
    rule = {"client": "codex-ao", "via": "xray", "host": "allowed.invalid", "port": 443, "protocol": "tcp"}
    with _stand(tmp_path, [rule]) as (ports, requests):
        allowed = ports["codex-ao"]
        other = ports["chromium"]
        result = _fetch(allowed, allowed, "allowed.invalid:443")
        assert result["rc"] == 0 and result["out"] == "204", result
        for client, proxy, target in (
            (other, other, "allowed.invalid:443"), (other, allowed, "allowed.invalid:443"),
            (allowed, allowed, "blocked.invalid:443"), (allowed, allowed, "sub.allowed.invalid:443"),
            (allowed, allowed, "allowed.invalid:80"), (allowed, allowed, "192.0.2.1:443"),
            (allowed, allowed, "[2001:db8::1]:443"),
        ):
            assert _fetch(client, proxy, target)["rc"] != 0
        assert requests == [("allowed.invalid", 443)]
    assert _fetch(allowed, allowed, "allowed.invalid:443")["rc"] != 0


def _app_env(root, port):
    http = f"http://127.0.0.1:{port}"
    socks = f"socks5h://127.0.0.1:{port}"
    return dict(CLEAN_ENV, HOME=str(root), TMPDIR=str(root), NODE_USE_ENV_PROXY="1", HTTP_PROXY=http,
                HTTPS_PROXY=http, http_proxy=http, https_proxy=http, NO_PROXY="localhost,127.0.0.1,::1",
                no_proxy="localhost,127.0.0.1,::1", ALL_PROXY=socks, all_proxy=socks)


def test_node_http_proxy_on_isolated_xray(tmp_path):
    """Реальный Node из бандла, без запуска приложения или чтения его профиля."""
    node = "/Applications/ChatGPT.app/Contents/Resources/node"
    if not os.access(node, os.X_OK):
        pytest.skip("нет Node из ChatGPT.app")
    rules = [{"client": "desktop-node", "via": "xray", "host": "allowed.invalid",
              "port": port, "protocol": "tcp"} for port in (80, 443)]
    script = """fetch(process.argv[1], {signal: AbortSignal.timeout(2200)})
        .then(response => {console.log(response.status); process.exit(response.status === 204 ? 0 : 1)})
        .catch(() => process.exit(1))"""

    def request(url):
        return sys_probe.run([*_isolated(port), node, "-e", script, url], timeout=5, env=env)

    with _stand(tmp_path, rules) as (ports, requests):
        port = ports["desktop-node"]
        env = _app_env(tmp_path, port)
        allowed = request("http://allowed.invalid/")
        assert allowed["rc"] == 0 and allowed["out"] == "204", allowed
        # Приёмник не завершает TLS. Проверяем адрес CONNECT на втором переходе.
        assert request("https://allowed.invalid/")["rc"] != 0
        assert request("http://blocked.invalid/")["rc"] != 0
        assert requests == [("allowed.invalid", 80), ("allowed.invalid", 443)]
    assert request("http://allowed.invalid/")["rc"] != 0


def _app_server_probe(command, env, root):
    """Запуск по stdio с пустым CODEX_HOME и одноразовым диалогом."""
    with subprocess.Popen([*command, "app-server"], env=env, cwd=root, bufsize=0,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        deadline = time.monotonic() + 15

        def rpc(method, params, number=None):
            assert child.stdin is not None and child.stdout is not None
            message = {"method": method, "params": params}
            if number is not None:
                message["id"] = number
            child.stdin.write((json.dumps(message) + "\n").encode())
            if number is None:
                return
            while select.select([child.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                line = child.stdout.readline()
                assert line, f"app-server exited during {method}"
                response = json.loads(line)
                if response.get("id") == number:
                    assert "result" in response, f"app-server failed during {method}"
                    return response["result"]
            pytest.fail(f"timeout during {method}")

        try:
            rpc("initialize", {"clientInfo": {"name": "local-probe", "title": "Lab", "version": "1"}}, 1)
            rpc("initialized", {})
            thread = rpc("thread/start", {"cwd": str(root), "ephemeral": True,
                                          "sandbox": "read-only", "approvalPolicy": "never"}, 2)
            assert thread is not None and child.stdout is not None
            rpc("turn/start", {"threadId": thread["thread"]["id"],
                               "input": [{"type": "text", "text": "local synthetic probe"}]}, 3)
            while select.select([child.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                line = child.stdout.readline()
                if not line or json.loads(line).get("method") == "turn/completed":
                    return
            pytest.fail("timeout waiting for the local receiver")
        finally:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()


@pytest.mark.parametrize("profile", ["desktop", "codex-ao", "codex-ao-server"])
def test_bundled_codex_reaches_only_local_receiver(tmp_path, profile):
    """Проверяем транспорт на фиктивном провайдере. Приёмник не запускает модель."""
    binary = Path("/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex")
    if not binary.is_file():
        pytest.skip("нет встроенного Codex")
    (tmp_path / "config.toml").write_text("""
model_provider = "lab"
model = "local-probe"
[model_providers.lab]
name = "lab"
base_url = "http://allowed.invalid/v1"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
requires_openai_auth = false
""")
    rule = {"client": profile, "via": "xray", "host": "allowed.invalid", "port": 80, "protocol": "tcp"}
    with _stand(tmp_path, [rule]) as (ports, requests):
        port = ports[profile]
        env = _app_env(tmp_path, port)
        env["CODEX_HOME"] = str(tmp_path)
        if profile != "desktop":
            del env["NODE_USE_ENV_PROXY"]
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                env[key] = env["ALL_PROXY"]
        command = [*_isolated(port), str(binary)]
        if profile == "codex-ao":
            result = subprocess.run([*command, "exec", "--ephemeral", "--skip-git-repo-check",
                                     "--sandbox", "read-only", "local synthetic probe"],
                                    cwd=tmp_path, env=env, capture_output=True, timeout=15)
            assert result.returncode != 0  # Нет ответа модели от приёмника.
        else:
            _app_server_probe(command, env, tmp_path)
        assert requests == [("allowed.invalid", 80)]


@pytest.mark.parametrize("rules", [[], [{"client": "unknown"}]])
def test_empty_or_invalid_allowlist_reaches_no_upstream(tmp_path, rules):
    with _stand(tmp_path, rules) as (ports, requests):
        port = ports["codex-ao"]
        assert _fetch(port, port, "allowed.invalid:443")["rc"] != 0
        assert requests == []


def test_parent_keeps_control_while_sandboxed_descendant_is_denied():
    with socket.socket() as control:
        control.bind(("127.0.0.1", 0))
        control.listen(1)
        control.settimeout(3)
        port = control.getsockname()[1]
        grandchild = ("import socket, sys; sock = socket.socket(); sock.settimeout(1); "
                      "print(sock.connect_ex((\"127.0.0.1\", int(sys.argv[1]))))")
        child = ("import subprocess, sys; "
                 "subprocess.run([sys.executable, \"-I\", \"-c\", sys.argv[1], sys.argv[2]], check=True, timeout=3); "
                 "sys.stdin.read(1)")
        command = [SANDBOX, "-p", "(version 1) (allow default) (deny network-outbound)",
                   sys.executable, "-I", "-c", child, grandchild, str(port)]
        with subprocess.Popen(command, env=CLEAN_ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as isolated:
            try:
                assert isolated.stdout and select.select([isolated.stdout], [], [], 5)[0]
                assert isolated.stdout.readline().strip() in (b"1", b"13")
                assert isolated.poll() is None
                with socket.create_connection(("127.0.0.1", port), timeout=1) as parent:
                    parent.sendall(b"control")
                    peer, _ = control.accept()
                    with peer:
                        peer.settimeout(1)
                        assert peer.recv(7) == b"control"
            finally:
                isolated.communicate(input=b"x", timeout=4)


@pytest.mark.parametrize("family,host", [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")])
@pytest.mark.parametrize("kind", [socket.SOCK_STREAM, socket.SOCK_DGRAM])
def test_direct_denied_before_local_receiver_and_parent_still_online(family, host, kind, request):
    with socket.socket(family, kind) as listener, socket.socket() as proxy:
        listener.bind((host, 0))
        proxy.bind(("127.0.0.1", 0))
        if kind == socket.SOCK_STREAM:
            listener.listen()
        destination = listener.getsockname()[:2]
        capture = None
        if os.getenv("SROUTER_PACKET_LAB") == "1":
            protocol = "tcp" if kind == socket.SOCK_STREAM else "udp"
            capture = subprocess.Popen(
                ["/usr/sbin/tcpdump", "-i", "lo0", "-nn", "-tt", "-q", "-s", "96", "-c", "1",
                 f"{protocol} and dst host {host} and dst port {destination[1]}"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=CLEAN_ENV, bufsize=0)

            def stop_capture():
                if capture.poll() is None:
                    capture.terminate()
                    capture.communicate(timeout=3)

            request.addfinalizer(stop_capture)
            assert capture.stderr is not None
            deadline = time.monotonic() + 4
            while select.select([capture.stderr], [], [], max(0, deadline - time.monotonic()))[0]:
                banner = capture.stderr.readline()
                assert banner, "tcpdump недоступен для текущего пользователя"
                if b"listening on lo0" in banner:
                    break
            else:
                pytest.fail("tcpdump readiness timeout")
        child = """
import errno, socket, sys
with socket.socket(int(sys.argv[1]), int(sys.argv[2])) as client:
    client.settimeout(1)
    target = (sys.argv[3], int(sys.argv[4]))
    try:
        if client.type == socket.SOCK_DGRAM:
            client.sendto(bytes.fromhex("010001000001000000000000076578616d706c6507696e76616c69640000010001"), target)
        else:
            client.connect(target)
    except OSError as exc:
        print(exc.errno)
"""
        result = sys_probe.run([*_isolated(proxy.getsockname()[1]), sys.executable, "-B", "-c", child,
                                str(int(family)), str(int(kind)), host, str(destination[1])],
                               timeout=5, env=CLEAN_ENV)
        assert result["rc"] == 0 and result["out"] in (str(errno.EPERM), str(errno.EACCES)), result
        listener.settimeout(0.15)
        with pytest.raises(socket.timeout):
            listener.accept() if kind == socket.SOCK_STREAM else listener.recv(128)
        listener.settimeout(2)
        control_started = time.time()
        with socket.socket(family, kind) as control:
            control.settimeout(2)
            if kind == socket.SOCK_STREAM:
                control.connect(destination)
                peer, _ = listener.accept()
                peer.close()
            else:
                control.sendto(b"control", destination)
                assert listener.recv(128) == b"control"
        if capture is not None:
            packet, _ = capture.communicate(timeout=5)
            assert capture.returncode == 0 and packet, "Нет контрольного пакета"
            assert float(packet.split()[0]) >= control_started, "Пакет до начала положительного контроля"
