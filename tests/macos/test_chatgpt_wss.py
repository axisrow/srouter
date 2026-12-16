"""#468. Встроенный Node и отдельный Xray. Оба адресата WSS живут на loopback."""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import select
import shutil
import socket
import ssl
import subprocess
import threading
import time

import pytest

import gen_xray_config
from sys_probe import port_open, run

NODE = "/Applications/ChatGPT.app/Contents/Resources/node"
XRAY = shutil.which("xray") or "/opt/homebrew/bin/xray"
# В загруженной ВМ запуск утилит занимает больше 5 с. На сам WebSocket остаются 3 с в JS.
PROCESS_TIMEOUT = 60
pytestmark = pytest.mark.skipif(
    os.getenv("SROUTER_CHATGPT_LAB") != "1" or not Path(NODE).is_file() or not Path(XRAY).is_file(),
    reason="Отдельный прогон на macOS с ChatGPT.app и xray",
)


class Upgrade(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
        self.end_headers()
        self.close_connection = True


@pytest.mark.parametrize("family,host", [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")])
def test_wss_reconnect_and_proxy_loss(tmp_path, family, host):
    env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
    key, cert, cnf = (tmp_path / name for name in ("key.pem", "cert.pem", "test.cnf"))
    cnf.write_text("[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ext\n[dn]\nCN=localhost\n"
                   "[ext]\nsubjectAltName=IP:127.0.0.1,IP:::1\nbasicConstraints=CA:TRUE\n")
    result = run(["/usr/bin/openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                  "-config", str(cnf), "-keyout", str(key), "-out", str(cert)], PROCESS_TIMEOUT, env=env)
    assert result["rc"] == 0, result
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    with socket.socket(family) as direct, HTTPServer(("127.0.0.1", 0), Upgrade) as upstream:
        direct.bind((host, 0))
        direct.listen()
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        key.unlink()
        upstream.socket = tls.wrap_socket(upstream.socket, server_side=True)
        config = tmp_path / "test.json"
        inbound = dict(gen_xray_config._main_socks_inbound(), port=port)
        config.write_text(json.dumps({"inbounds": [inbound], "outbounds": [
            {"protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{upstream.server_port}"}}]}))
        url = f"wss://{'[::1]' if family == socket.AF_INET6 else host}:{direct.getsockname()[1]}/"
        script = """const ws = new WebSocket(process.argv[1]);
            ws.onopen = () => process.exit(0);
            ws.onerror = () => process.exit(1);
            setTimeout(() => process.exit(2), 3000);"""

        def connect(enabled):
            # Адрес-ловушка сам на loopback, поэтому исключения NO_PROXY здесь выключены.
            proxy = f"http://127.0.0.1:{port}"
            child = dict(env, NODE_EXTRA_CA_CERTS=str(cert), NODE_USE_ENV_PROXY=enabled,
                         HTTPS_PROXY=proxy, HTTP_PROXY=proxy, https_proxy=proxy, http_proxy=proxy)
            return run([NODE, "-e", script, url], PROCESS_TIMEOUT, env=child)

        worker = threading.Thread(target=upstream.serve_forever, daemon=True)
        worker.start()
        try:
            with subprocess.Popen([XRAY, "run", "-config", str(config)], env=env,
                                  stdout=subprocess.DEVNULL) as proxy:
                try:
                    deadline = time.monotonic() + PROCESS_TIMEOUT
                    while not port_open("127.0.0.1", port, 0.1):
                        assert proxy.poll() is None and time.monotonic() < deadline
                        time.sleep(0.05)
                    for _ in range(2):
                        response = connect("1")
                        assert response["rc"] == 0, response
                    assert not select.select([direct], [], [], 0)[0]
                finally:
                    proxy.terminate()
                    proxy.wait(timeout=5)
            response = connect("1")
            assert response["rc"] == 1, response
            assert not select.select([direct], [], [], 0.1)[0]
            # Контроль чувствительности ловушки при отключённой поддержке env.
            connect("0")
            assert select.select([direct], [], [], 0.1)[0]
        finally:
            upstream.shutdown()
            worker.join(timeout=2)
