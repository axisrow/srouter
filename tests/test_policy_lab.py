"""Проверки #466 без установки расширения или изменения настроек Mac."""
import importlib
import io
import json
import os
import socket
import socketserver
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest

import proxy_policy
from macos.PolicyLab import stand


ROLE = "codex-ao"
CLIENTS = ("chromium", "desktop-node", "desktop", "codex-ao", "codex",
           "tool-node_repl", "codex-daemon", "codex-ao-daemon", "codex-ao-server", "codex-ao-exec")
DEST = {"client": ROLE, "host": "example.org", "port": 443, "protocol": "tcp", "via": "xray"}
UID = 59001


def policy_file(tmp_path, rules):
    source = tmp_path / "srouter.local.json"
    source.write_text(json.dumps({"proxy_policy": {"mode": "audit", "rules": rules}}))
    return source


@pytest.mark.parametrize("peer,path", [("192.0.2.5", "direct"), ("2001:db8::5", "direct"), ("10.0.1.1", "private")])
@pytest.mark.parametrize("transport", ["tcp", "udp"])
@pytest.mark.parametrize("role", CLIENTS)
def test_direct_is_exact_and_independent(tmp_path, peer, path, transport, role):
    grant = dict(DEST, client=role, host=peer, via="direct", protocol=transport)
    policy = proxy_policy.load(policy_file(tmp_path, [grant]))
    event = dict(path=path, peer=peer, protocol=transport, port=443,
                 state="SYN_SENT" if transport == "tcp" else "UDP")
    assert policy.socket(role, event)["decision"] == "allow"
    for other in set(CLIENTS) - {role}:
        assert policy.socket(other, event)["reason"] == "direct_forbidden"
    assert policy.socket(role, dict(event, port=444))["reason"] == "direct_forbidden"
    assert policy.socket(role, dict(event, path="xray", outbound="direct"))["reason"] == "direct_forbidden"
    assert policy.decide(**dict(DEST, client=role))["decision"] == "deny"


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "fe80::1%lo0", "::ffff:127.0.0.1", "::", "224.1.2.3",
                                  "example.org", "192.0.2.1/32", "*", None, "::192.0.2.1"])
def test_direct_invalid_grant_cancels_everything(tmp_path, host):
    invalid = dict(DEST, host=host, via="direct")
    assert proxy_policy.load(policy_file(tmp_path, [DEST, invalid])).status == "invalid"


def test_compiled_policy_omits_secrets_and_fails_closed(tmp_path):
    p = policy_file(tmp_path, [DEST])
    state = json.loads(p.read_bytes())
    state["nodes"] = [{"name": "unrelated-secret"}]
    p.write_text(json.dumps(state))
    pins = {"/test/codex": "codex"}
    plan = stand.snapshot(proxy_policy.load(p), UID, pins)
    assert len(plan["rules"]) == 1
    assert "unrelated-secret" not in json.dumps(plan)
    assert stand.snapshot(proxy_policy.load(p), UID + 1, pins)["generation"] != plan["generation"]
    with pytest.raises(ValueError):
        stand.snapshot(proxy_policy.load(p), os.getuid(), pins)
    for value in ("{", "{}", '{"proxy_policy":{"mode":"audit","rules":[]}}'):
        p.write_text(value)
        assert not stand.snapshot(proxy_policy.load(p), UID, pins)["rules"]


def test_host_guard(monkeypatch):
    monkeypatch.setenv("SROUTER_VM_ACCEPTANCE", "1")
    monkeypatch.setattr(stand, "run", lambda cmd: b"MacBookPro")
    with pytest.raises(SystemExit):
        stand.guard()


@pytest.fixture
def guest(monkeypatch):
    """Гость без программ стенда: guard пропущен, APP подменяет тест."""
    monkeypatch.setattr(stand, "guard", lambda: None)
    monkeypatch.setattr(sys, "argv", ["stand.py"])


@pytest.mark.parametrize("broken", ["missing", "not executable"])
def test_cli_without_usable_controller_is_blocked(tmp_path, monkeypatch, capsys, guest, broken):
    app = tmp_path / "SrouterLab"
    if broken == "not executable":
        app.write_text("#!/bin/sh\nexit 0\n")
    monkeypatch.setattr(stand, "APP", str(app))
    monkeypatch.setattr(sys, "argv", ["stand.py", "install"])
    with pytest.raises(SystemExit) as stop:
        stand.main()
    assert stop.value.code == 77
    assert "SrouterLab" in capsys.readouterr().err


def test_cli_shows_controller_reason(tmp_path, monkeypatch, guest):
    stub = tmp_path / "SrouterLab"
    stub.write_text("#!/bin/sh\necho 'Требуется перезагрузка гостевой macOS.' >&2\nexit 1\n")
    stub.chmod(0o755)
    monkeypatch.setattr(stand, "APP", str(stub))
    monkeypatch.setattr(sys, "argv", ["stand.py", "install"])
    with pytest.raises(SystemExit) as stop:
        stand.main()
    # SystemExit с текстом: интерпретатор напечатает причину и выйдет с кодом 1.
    assert stop.value.code == "Требуется перезагрузка гостевой macOS."


class Node:
    """Компонент пути с заданными владельцем и правами."""
    def __init__(self, uid=0, mode=0o100755, parents=()):
        self.parents = parents
        self.stat = lambda: os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))


@pytest.mark.parametrize("node, trusted", [
    (Node(), True),
    (Node(parents=[Node(mode=0o40755)]), True),
    (Node(mode=0o100775), False),
    (Node(mode=0o100757), False),
    (Node(parents=[Node(mode=0o1777)]), False),
    (Node(parents=[Node(uid=501)]), False),
    (Node(parents=[Node(mode=0o40755), Node(uid=501)]), False),
])
def test_pinned_path_needs_root_owned_unwritable_chain(node, trusted):
    assert stand.trusted(node) is trusted


def test_bindings_follow_symlinks_and_reject_unusable_entries(tmp_path):
    real = str(Path("/bin/sh").resolve())
    link = tmp_path / "link"
    link.symlink_to("/bin/sh")
    assert stand.bindings([f"ao={link}"]) == {real: "ao"}
    local = tmp_path / "codex"
    local.write_text("#!/bin/sh\nexit 0\n")
    for values in (["codex"], [f"codex={tmp_path / 'missing'}"], ["unknown=/bin/sh"],
                   ["codex=/bin/sh", "ao=/bin/sh"], [f"ao={link}", "ao=/no/such/file"]):
        with pytest.raises(ValueError, match="Некорректная привязка роли"):
            stand.bindings(values)
    local.chmod(0o644)
    with pytest.raises(ValueError, match="Некорректная привязка роли"):
        stand.bindings([f"codex={local}"])
    local.chmod(0o755)
    with pytest.raises(ValueError, match="защищённые от записи"):
        stand.bindings([f"codex={local}"])  # исполняется, но предки не root


def controller_stub(tmp_path, monkeypatch, generation=""):
    """Приложение-заглушка: status отвечает заданной генерацией, остальное пишет stdin в $0.stdin."""
    stub = tmp_path / "SrouterLab"
    stub.write_text('#!/bin/sh\n[ "$1" = status ] && echo "configured=true generation=$LAB_GENERATION"'
                    ' && exit 0\ncat > "$0.stdin"\necho saved\n')
    stub.chmod(0o755)
    monkeypatch.setenv("LAB_GENERATION", generation)
    monkeypatch.setattr(stand, "APP", str(stub))
    return stub


def lab_argv(monkeypatch, state, action, *extra):
    monkeypatch.setattr(os, "getuid", lambda: UID + 1)  # snapshot требует uid ≠ свой
    monkeypatch.setattr(sys, "argv", ["stand.py", action, "--state", str(state),
                                      "--uid", str(UID), "--binary", "codex=/bin/sh", *extra])


def test_enable_hands_validated_snapshot_to_controller(tmp_path, monkeypatch, guest, capsys):
    state = policy_file(tmp_path, [DEST])
    stub = controller_stub(tmp_path, monkeypatch)
    lab_argv(monkeypatch, state, "enable")
    stand.main()
    pins = {str(Path("/bin/sh").resolve()): "codex"}
    assert json.loads(Path(f"{stub}.stdin").read_bytes()) == stand.snapshot(proxy_policy.load(state), UID, pins)
    assert capsys.readouterr().out == "saved\n"


def test_plan_only_shows_counts_and_catalog(tmp_path, monkeypatch, guest, capsys):
    state = policy_file(tmp_path, [DEST])
    lab_argv(monkeypatch, state, "plan")
    monkeypatch.setattr(stand, "controller", lambda *_: pytest.fail("plan must not call the app"))
    stand.main()
    text = capsys.readouterr().out
    result = json.loads(text)
    assert result["bindings"] == ["codex"]
    assert result["rules"] == 1 and not result["enforced"]
    assert result["catalog"] == stand.CATALOG_VERSION
    assert "example.org" not in text and "/bin/sh" not in text
    monkeypatch.setattr(stand, "CATALOG_VERSION", "different")
    stand.main()
    assert json.loads(capsys.readouterr().out)["generation"] != result["generation"]


def test_signed_app_registers_separate_helpers_without_granting_rights(tmp_path, monkeypatch):
    bundle = tmp_path / "ChatGPT.app"
    for name in ("MacOS/ChatGPT", "Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
                 "Resources/cua_node/bin/node", "Resources/cua_node/bin/node_repl",
                 "Frameworks/Codex Framework.framework/Versions/Current/Helpers/Service.app/Contents/MacOS/Service"):
        path = bundle / "Contents" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(mode=0o755)
    monkeypatch.setattr(stand, "trusted", lambda _: True)
    calls = []
    monkeypatch.setattr(stand, "run", lambda cmd, timeout: calls.append(cmd))
    pins = stand.chatgpt_bindings(bundle)
    assert set(pins.values()) == {"browser", "desktop", "desktop-helpers", "tool-node", "tool-node_repl"}
    assert calls[0][:3] == ["/usr/bin/codesign", "--verify", "--strict"]
    assert "com.openai.codex" in calls[0][3]
    rules = stand.snapshot(proxy_policy.load(policy_file(tmp_path, [DEST])), UID, pins)["rules"]
    assert [rule["client"] for rule in rules] == [ROLE]
    tool = bundle / "Contents/Resources/cua_node/bin/node_repl"
    tool.unlink()
    tool.symlink_to("/bin/sh")
    with pytest.raises(ValueError, match="вне"):
        stand.chatgpt_bindings(bundle)

    def reject(cmd, timeout):
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(stand, "run", reject)
    with pytest.raises(ValueError, match="подпись"):
        stand.chatgpt_bindings(bundle)


def test_plan_disallows_relabeling_helper(tmp_path, monkeypatch, guest):
    lab_argv(monkeypatch, policy_file(tmp_path, [DEST]), "plan", "--chatgpt-app", "/Applications/ChatGPT.app")
    monkeypatch.setattr(stand, "chatgpt_bindings", lambda _: {str(Path("/bin/sh").resolve()): "tool-node_repl"})
    with pytest.raises(SystemExit) as exc:
        stand.main()
    assert exc.value.code == 2


def test_enable_refuses_direct_rule_on_upstream_port(tmp_path, monkeypatch, guest, capsys):
    reserved = dict(DEST, client="codex", host="192.0.2.9", port=10990, protocol="udp", via="direct")
    controller_stub(tmp_path, monkeypatch)
    lab_argv(monkeypatch, policy_file(tmp_path, [reserved]), "enable")
    with pytest.raises(SystemExit) as stop:
        stand.main()
    assert stop.value.code == 2 and "зарезервирован" in capsys.readouterr().err


def test_enable_reports_missing_uid_as_usage_error(tmp_path, monkeypatch, guest, capsys):
    controller_stub(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "argv", ["stand.py", "enable", "--state", str(policy_file(tmp_path, [DEST])),
                                      "--binary", "codex=/bin/sh"])
    with pytest.raises(SystemExit) as stop:
        stand.main()
    assert stop.value.code == 2 and "отдельный пользователь" in capsys.readouterr().err


@pytest.mark.parametrize("upstream", ["", "8.8.8.8", "10.0.0.1%en0", "server.invalid", "fd00::1"])
def test_serve_refuses_unusable_upstream_as_usage_error(tmp_path, monkeypatch, guest, capsys, upstream):
    controller_stub(tmp_path, monkeypatch)
    lab_argv(monkeypatch, policy_file(tmp_path, [DEST]), "serve",
             *(["--upstream", upstream] if upstream else []))
    with pytest.raises(SystemExit) as stop:
        stand.main()
    assert stop.value.code == 2
    assert "Traceback" not in capsys.readouterr().err


def test_serve_requires_active_configuration_with_same_rules(tmp_path, monkeypatch, guest):
    monkeypatch.setattr(stand, "XRAY_PORT", 0)  # никогда не занимаем настоящий 10808
    state = policy_file(tmp_path, [DEST])
    controller_stub(tmp_path, monkeypatch, "stale")
    lab_argv(monkeypatch, state, "serve", "--upstream", "10.0.0.1")
    with pytest.raises(SystemExit, match="Нет активной конфигурации"):
        stand.main()
    seen = []
    monkeypatch.setattr(stand.Gateway, "serve_forever", lambda self: seen.append(self.session))
    pins = {str(Path("/bin/sh").resolve()): "codex"}
    monkeypatch.setenv("LAB_GENERATION", stand.snapshot(proxy_policy.load(state), UID, pins)["generation"])
    stand.main()
    assert seen[0].upstream == ("10.0.0.1", 10990) and seen[0].generation == os.environ["LAB_GENERATION"]


def packet_check_module(monkeypatch):
    """packet_check запускается скриптом из своего каталога — импортируем так же."""
    monkeypatch.syspath_prepend(str(Path(stand.__file__).parent))
    return importlib.import_module("packet_check")


@pytest.mark.parametrize("error", [ConnectionRefusedError(), BrokenPipeError(), OSError(50), TimeoutError()])
def test_probe_counts_any_send_failure_as_no_reply(monkeypatch, capsys, error):
    packet_check = packet_check_module(monkeypatch)

    def refused(host, udp):
        raise error

    monkeypatch.setattr(packet_check, "send", refused)
    packet_check.probe("192.0.2.9", False)
    assert capsys.readouterr().out == "probe-started\n"


def test_probe_reports_reply_from_forbidden_peer(monkeypatch):
    packet_check = packet_check_module(monkeypatch)
    monkeypatch.setattr(packet_check, "send", lambda host, udp: True)
    with pytest.raises(SystemExit, match="Есть ответ"):
        packet_check.probe("192.0.2.9", False)


class Wire:
    """Клиентский сокет: ответ приходит указанными кусками."""
    def __init__(self, chunks):
        self.chunks = chunks

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def settimeout(self, timeout):
        pass

    def connect(self, address):
        pass

    def sendall(self, data):
        pass

    def recv(self, size):
        return self.chunks.pop(0) if self.chunks else b""


@pytest.mark.parametrize("chunks, answered", [
    ([b"srouter-lab-", b"control\n"], True), ([b"srouter-lab-control\n"], True),
    ([b"srouter-lab-control\nextra"], True), ([b"other reply"], False), ([], False),
])
def test_control_reply_is_read_whole(monkeypatch, chunks, answered):
    """Короткий recv не должен выдать часть ответа за его отсутствие."""
    packet_check = packet_check_module(monkeypatch)
    monkeypatch.setattr(packet_check.socket, "socket", lambda *args: Wire(chunks))
    assert packet_check.send("192.0.2.9", False) is answered


@pytest.mark.parametrize("address", ["10.0.0.1%en0", "server.invalid", "8.8.8.8"])
def test_packet_check_refuses_unusable_address_as_usage_error(monkeypatch, capsys, address):
    packet_check = packet_check_module(monkeypatch)
    monkeypatch.setattr(packet_check, "guard", lambda: None)
    monkeypatch.setattr(sys, "argv", ["packet_check.py", "check", address])
    with pytest.raises(SystemExit) as stop:
        packet_check.main()
    assert stop.value.code == 2
    assert "Traceback" not in capsys.readouterr().err


def test_peer_requires_exact_unambiguous_socket():
    row = "p123\nn127.0.0.1:51111->127.0.0.1:10808\n"
    assert stand.peer_pid(row, 51111) == "123"
    assert stand.peer_pid(row, 5111) is None
    assert stand.peer_pid(row + row.replace("p123", "p999"), 51111) is None
    assert stand.peer_pid(row.replace("127.0.0.1", "192.0.2.5"), 51111) is None


class Stream:
    def __init__(self, data):
        self.src = io.BytesIO(data)
        self.writes = bytearray()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def recv(self, size):
        return self.src.read(min(size, 2))

    def sendall(self, data):
        self.writes.extend(data)


def test_connect_and_socks_fragmentation():
    stream = Stream(b"ONNECT example.org:443 HTTP/1.1\r\nHost: example.org\r\n\r\n")
    assert stand.destination(stream, b"C") == ("example.org", 443)
    stream = Stream(b"\x01\x00\x05\x01\x00\x03\x0bexample.org\x01\xbb")
    assert stand.destination(stream, b"\x05") == ("example.org", 443)
    assert stream.writes == b"\x05\0"


@pytest.mark.parametrize("req", [b"GET / HTTP/1.1\r\n\r\n", b"CONNECT x@y:443 HTTP/1.1\r\n\r\n",
                                 b"\x05\x01\x02", b"\x05\x01\x00\x05\x03\x00\x03",
                                 b"\x05\x01\x00\x05\x01\x00\x01", b"C" + 8200 * b"x"])
def test_reject_other_protocols(req):
    with pytest.raises(ValueError):
        stand.destination(Stream(req[1:]), req[:1])


def test_gateway_rechecks_uid_pid_role_and_generation(tmp_path, monkeypatch):
    path = policy_file(tmp_path, [DEST])
    pins = {"/test/codex": "codex"}
    version = stand.snapshot(proxy_policy.load(path), UID, pins)["generation"]
    session = stand.Session(path, UID, pins, ("127.0.0.1", 1), version)
    monkeypatch.setattr(stand, "owner", lambda *args: "21")
    monkeypatch.setattr(stand, "run", lambda cmd: (ROLE + "\n").encode())
    assert session.authorize(51111, "EXAMPLE.ORG.", 443) == "example.org"
    assert session.authorize(51111, "forbidden.invalid", 443) is None
    assert session.authorize(51111, "example.org", 8443) is None
    monkeypatch.setattr(stand, "run", lambda cmd: b"codex")
    assert session.authorize(51111, "example.org", 443) is None
    monkeypatch.setattr(stand, "run", lambda cmd: ROLE.encode())
    owners = iter(("21", "22"))
    monkeypatch.setattr(stand, "owner", lambda *args: next(owners))
    assert session.authorize(51111, "example.org", 443) is None
    policy_file(tmp_path, [DEST, dict(DEST, client="codex")])
    assert session.authorize(51111, "example.org", 443) is None
    path.write_text("{")
    assert session.authorize(51111, "example.org", 443) is None


@contextmanager
def serving(handler, server_class=socketserver.ThreadingTCPServer, port=0):
    with server_class(("127.0.0.1", port), handler) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=3)


@pytest.mark.parametrize("http", [True, False])
@pytest.mark.parametrize("role", CLIENTS)
def test_gateway_blocks_before_upstream_and_relays_allowed(tmp_path, monkeypatch, http, role):
    """Реальные сокеты loopback. Вместо внешнего туннеля локальный имитатор SOCKS."""
    seen = []

    class Target(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(3)
            assert stand.read_exact(self.request, 3) == b"\x05\x01\x00"
            self.request.sendall(b"\x05\x00")
            assert stand.read_exact(self.request, 4) == b"\x05\x01\x00\x03"
            host = stand.read_exact(self.request, stand.read_exact(self.request, 1)[0])
            seen.append((host, int.from_bytes(stand.read_exact(self.request, 2), "big")))
            self.request.sendall(b"\x05\x00\x00\x01" + bytes(6))
            self.request.sendall(stand.read_exact(self.request, 4))

    path = policy_file(tmp_path, [dict(DEST, client=role)])
    pins = {"/test/codex": "codex"}
    version = stand.snapshot(proxy_policy.load(path), UID, pins)["generation"]
    monkeypatch.setattr(stand, "owner", lambda *args: "21")
    monkeypatch.setattr(stand, "run", lambda cmd: role.encode())
    with serving(Target) as target, serving(stand.Gate) as gate:
        setattr(gate, "session", stand.Session(path, UID, pins, target.server_address, version))
        for name, allowed in ((b"denied.invalid", False), (b"example.org", True)):
            with socket.create_connection(("127.0.0.1", gate.server_address[1]), timeout=4) as client:
                if http:
                    client.sendall(b"CONNECT " + name + b":443 HTTP/1.1\r\n\r\n")
                    response = client.recv(256)
                    assert response.startswith(b"HTTP/1.1 200" if allowed else b"HTTP/1.1 403")
                else:
                    client.sendall(b"\x05\x01\x00")
                    assert stand.read_exact(client, 2) == b"\x05\x00"
                    client.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + b"\x01\xbb")
                    assert stand.read_exact(client, 10)[1] == (0 if allowed else 2)
                if allowed:
                    client.sendall(b"ping")
                    assert stand.read_exact(client, 4) == b"ping"
                else:
                    assert not seen
        assert seen == [(b"example.org", 443)]


def test_gateway_outage_and_policy_restore(tmp_path, monkeypatch):
    path = policy_file(tmp_path, [DEST])
    pins = {"/test/codex": "codex"}
    version = stand.snapshot(proxy_policy.load(path), UID, pins)["generation"]
    session = stand.Session(path, UID, pins, ("127.0.0.1", 10990), version)
    monkeypatch.setattr(stand, "owner", lambda *args: "21")
    monkeypatch.setattr(stand, "run", lambda cmd: ROLE.encode())
    attempts = []

    def offline(address, timeout):
        attempts.append(address)
        raise ConnectionRefusedError

    monkeypatch.setattr(socket, "create_connection", offline)
    conn = Stream(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n")
    monkeypatch.setattr(conn, "settimeout", lambda _: None, raising=False)
    monkeypatch.setattr(conn, "getpeername", lambda: ("127.0.0.1", 51111), raising=False)
    with pytest.raises(ConnectionRefusedError):
        stand.handle(conn, session)
    assert attempts == [session.upstream]
    assert not conn.writes

    original = path.read_bytes()
    path.write_text("{")
    assert session.authorize(51111, "example.org", 443) is None
    path.write_bytes(original)
    assert session.authorize(51111, "example.org", 443) == "example.org"


def test_exchange_does_not_cut_authorized_flow_by_handshake_timeout(monkeypatch):
    seen = []

    class End:
        def settimeout(self, value):
            seen.append(value)

        def recv(self, size):
            return b""

        def shutdown(self, how):
            pass

    monkeypatch.setattr(stand.select, "select", lambda sources, *args: (list(sources), [], []))
    stand.exchange(End(), End())
    assert seen == [300, 300]


def test_gateway_rebinds_while_old_connection_is_in_time_wait():
    class Close(socketserver.BaseRequestHandler):
        def handle(self):
            pass  # сервер закрывает первым: его сокет уходит в TIME_WAIT

    with serving(Close, stand.Gateway) as first:
        with socket.create_connection(("127.0.0.1", first.server_address[1]), timeout=4) as client:
            assert client.recv(1) == b""
        port = first.server_address[1]
    with serving(Close, stand.Gateway, port) as second:
        assert second.server_address[1] == port


def test_relay_error_is_not_counted_as_deny(tmp_path, monkeypatch, capsys):
    session = stand.Session(policy_file(tmp_path, []), UID, {}, ("127.0.0.1", 1), "v")
    session.authorize = lambda port, host, remote_port: "example.org"
    monkeypatch.setattr(socket, "create_connection", lambda *args, **kwargs: Stream(b""))
    monkeypatch.setattr(stand, "connect_tunnel", lambda *args: None)

    def broken(*args):
        raise ConnectionResetError

    monkeypatch.setattr(stand, "exchange", broken)
    conn = Stream(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n")
    monkeypatch.setattr(conn, "settimeout", lambda _: None, raising=False)
    monkeypatch.setattr(conn, "getpeername", lambda: ("127.0.0.1", 51111), raising=False)
    stand.handle(conn, session)  # авторизованный поток: обрыв реле не роняет обработчик
    assert "relay" in capsys.readouterr().out


def test_gateway_reports_slot_exhaustion(monkeypatch, capsys):
    monkeypatch.setattr(stand.Gate, "slots", threading.BoundedSemaphore(1))
    assert stand.Gate.slots.acquire(False)
    left, right = socket.socketpair()
    try:
        with socketserver.TCPServer(("127.0.0.1", 0), stand.Gate) as server:
            stand.Gate(right, ("127.0.0.1", 1), server)  # 65-е соединение: ответа нет, причина — в журнале
    finally:
        left.close()
        right.close()
    assert "busy" in capsys.readouterr().out


def test_ao_process_gets_its_own_profile(tmp_path):
    grant = dict(DEST, client="ao")
    policy = proxy_policy.load(policy_file(tmp_path, [grant]))
    assert policy.decide(**grant) == {"decision": "allow", "reason": "matched", "rule": 1}
    assert policy.decide(**dict(grant, client="agent-orchestrator"))["decision"] == "deny"


def test_permitted_direct_does_not_hide_unpermitted_sibling(monkeypatch, tmp_path):
    import proxy_routes
    from test_proxy_routes import DIRECT, _sample

    rule = dict(DEST, host="2001:db8::11", client="desktop", via="direct")
    state = policy_file(tmp_path, [rule])
    with proxy_routes.audit_session():
        proxy_routes.select_policy(state)
        _sample(monkeypatch, DIRECT.replace("SYN_SENT", "ESTABLISHED"))
        observed = proxy_routes.snapshot()
        assert proxy_routes.probe(("desktop",), "mock")["status"] == "ok"
        link = observed.connections[0]
        observed.connections.append(dict(link, port=444, state="SYN_SENT"))
        assert proxy_routes.probe(("desktop",), "mock")["status"] == "down"
        observed.connections.pop()
        observed.roles_confirmed = False
        assert proxy_routes.probe(("desktop",), "mock")["status"] == "down"
