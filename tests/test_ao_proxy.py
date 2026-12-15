"""ТДД-тесты ao_proxy: scmProxyUrl AO-демона синхронен с эффективной прокси-конфигурацией.

Контракт (issue #436): PATCH /api/v1/settings/scm-proxy {"url": ...} (сверено с OpenAPI AO —
схема UpdateScmProxyURLRequest, поле url, НЕ scmProxyUrl; чтение — GET /api/v1/settings →
.scmProxyUrl). Значение по контракту srouter: socks5h-туннель (канон git_proxy — SCM-класс),
режим «напрямую» (github-direct split в direct) → пустая строка. Демон не запущен — тихий skip.

Тесты гоняют СОБСТВЕННЫЙ loopback HTTP-заглушку (http.server в потоке) — живой прокси-стек
и живой AO-демон не трогаются: base_url передаётся явно, running.json — в tmp.
"""
from __future__ import annotations

import http.client
import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import ao_proxy


EXPECTED_PROXY = "socks5h://127.0.0.1:10808"
SETTINGS_PATH = "/api/v1/settings"
SCM_PROXY_PATH = "/api/v1/settings/scm-proxy"


class _StubAO(BaseHTTPRequestHandler):
    """Мини-двойник AO settings API: живой захват PATCH-тел (канон mock-format)."""

    def log_message(self, format, *args):  # тишина в pytest-выводе; подпись base — (format, *args)
        pass

    def _reply(self, code, payload):
        raw = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _stub_server(self) -> "_StubServer":
        # self.server stdlib типизировал как BaseServer: динамическую пару handler↔stub-сервер
        # pyright не выражает — единственный осознанный downcast на класс (см. _StubServer).
        return self.server  # pyright: ignore[reportAttributeAccessIssue, reportReturnType]

    def do_GET(self):
        if self.path == SETTINGS_PATH:
            srv = self._stub_server()
            settings: dict = {"scmProxyUrl": srv.scm_proxy_url}
            if hasattr(srv, "codex_proxy_url"):
                settings["codexProxyUrl"] = srv.codex_proxy_url
            self._reply(200, settings)
        else:
            self._reply(404, {"error": "not_found"})

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        srv = self._stub_server()
        srv.patch_calls.append(body)
        if srv.fail_patch:
            self._reply(srv.fail_patch, {"error": "boom"})
            return
        if self.path == "/api/v1/settings/codex-proxy":
            if not getattr(srv, "ignore_write", False):
                srv.codex_proxy_url = body["url"]
            self._reply(200, {"codexProxyUrl": body["url"]})
            return
        srv.scm_proxy_url = body.get("url", "")
        self._reply(200, {"scmProxyUrl": srv.scm_proxy_url})


class _StubServer(HTTPServer):
    """HTTPServer + тестовое состояние: аннотации дают pyright типы вместо произвольных атрибутов."""

    scm_proxy_url: str
    patch_calls: list
    codex_proxy_url: str | None
    ignore_write: bool
    fail_patch: int


def _start_stub(*, scm_proxy_url="", fail_patch=0):
    server = _StubServer(("127.0.0.1", 0), _StubAO)
    server.scm_proxy_url = scm_proxy_url
    server.patch_calls = []
    server.fail_patch = fail_patch
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


@pytest.fixture
def codex_ao(monkeypatch):
    server = _start_stub(scm_proxy_url="http://scm.test:8080")
    server.codex_proxy_url = ""
    monkeypatch.setattr(ao_proxy, "_daemon_base_url",
                        lambda *args: f"http://127.0.0.1:{server.server_port}")
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def test_ao_codex_manual_only(codex_ao, capsys):
    import srouter_cli
    parser = srouter_cli.build_parser()
    for action, expected in (("status", "unset"), ("sync", "configured"),
                             ("sync", "configured"), ("clear", "unset")):
        args = parser.parse_args(["ao-codex-proxy", action])
        assert args.func(args) == 0
        assert json.loads(capsys.readouterr().out)["status"] == expected
    assert codex_ao.patch_calls == [{"url": EXPECTED_PROXY}, {"url": ""}]
    assert codex_ao.scm_proxy_url == "http://scm.test:8080"
    ao_proxy.sync(github_status={"ok": True, "split": True, "direct": False})
    assert codex_ao.codex_proxy_url == ""


def test_codex_refuses_unknown_and_foreign_settings(codex_ao):
    del codex_ao.codex_proxy_url
    assert ao_proxy.codex_proxy("sync")["status"] == "unsupported"
    codex_ao.codex_proxy_url = None
    assert ao_proxy.codex_proxy("sync")["status"] == "invalid_response"
    codex_ao.codex_proxy_url = "http://other.test:8080"
    for action in ("clear", "sync"):
        # Чужое значение видно в отчёте (настройка отдельно от вердикта), но не трогается.
        assert ao_proxy.codex_proxy(action) == {"ok": False, "status": "foreign",
                                                "url": "http://other.test:8080"}
    assert not codex_ao.patch_calls
    # Сырая строка чужого прокси не утекает в CLI-JSON: userinfo/путь/query сняты.
    codex_ao.codex_proxy_url = "socks5://user:secret@corp.example:3128/hidden?q=1#frag"
    assert ao_proxy.codex_proxy("status") == {"ok": False, "status": "foreign",
                                              "url": "socks5://corp.example:3128"}


def test_codex_reports_not_running_when_daemon_down():
    # Потеря связи: демон завершился — ручка не бросает исключение и честно not_running.
    server = _start_stub()
    port = server.server_address[1]
    server.shutdown()
    server.server_close()
    base = f"http://127.0.0.1:{port}"
    for action in ("status", "sync", "clear"):
        assert ao_proxy.codex_proxy(action, base_url=base) == {"ok": False, "status": "not_running"}


# ==================== оборванный HTTP-ответ (IncompleteRead) — три шага sync ====================
# Воспроизведение из feedback (2026-12-15): mock build_opener, read() бросает
# IncompleteRead — живая сеть не трогается. sync обязан не падать исключением ни на
# одном из трёх шагов (GET → PATCH → проверочный GET).


class _TruncatedBody:
    status = 200

    def read(self) -> bytes:
        raise http.client.IncompleteRead(b"{", 10)

    def __enter__(self) -> "_TruncatedBody":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _FullBody:
    status = 200

    def __init__(self, payload: dict):
        self.raw = json.dumps(payload).encode()

    def read(self) -> bytes:
        return self.raw

    def __enter__(self) -> "_FullBody":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _ScriptedOpener:
    """Открыватель по сценарию: 'ok' — полный ответ, 'trunc' — обрыв чтения тела,
    'timeout' — запрос ушёл, ответ не пришёл (TimeoutError после записи вызова)."""

    def __init__(self, steps: list[str], payloads: list[dict]):
        self.steps = steps
        self.payloads = payloads
        self.calls: list[str] = []

    def open(self, req: urllib.request.Request, timeout: float | None = None
             ) -> _TruncatedBody | _FullBody:
        index = len(self.calls)
        self.calls.append(req.get_method())
        if self.steps[min(index, len(self.steps) - 1)] == "trunc":
            return _TruncatedBody()
        if self.steps[min(index, len(self.steps) - 1)] == "timeout":
            raise TimeoutError("timed out")
        return _FullBody(self.payloads[min(index, len(self.payloads) - 1)])


def _script_opener(monkeypatch: pytest.MonkeyPatch, steps: list[str],
                   payloads: list[dict]) -> list[str]:
    opener = _ScriptedOpener(steps, payloads)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: opener)
    return opener.calls


def test_codex_sync_truncated_get_reports_unavailable_without_patch(codex_ao, monkeypatch):
    calls = _script_opener(monkeypatch, ["trunc"], [{}])
    assert ao_proxy.codex_proxy("sync") == {"ok": False, "status": "unavailable"}
    assert calls == ["GET"]  # состояние нечитаемо — PATCH не отправлялся


def test_codex_sync_truncated_patch_reports_write_unconfirmed_once(codex_ao, monkeypatch):
    payload = {"scmProxyUrl": "http://scm.test:8080", "codexProxyUrl": ""}
    calls = _script_opener(monkeypatch, ["ok", "trunc"], [payload])
    # Запись могла примениться, а могла нет: не patch_failed и не успех — неизвестно.
    assert ao_proxy.codex_proxy("sync") == {"ok": False, "status": "write_unconfirmed"}
    assert calls == ["GET", "PATCH"]  # ни слепого повтора PATCH, ни проверочного GET


def test_codex_sync_patch_timeout_reports_write_unconfirmed(codex_ao, monkeypatch):
    # Таймаут ПОСЛЕ отправки PATCH — результат записи тоже неизвестен: не повторять вслепую.
    payload = {"scmProxyUrl": "http://scm.test:8080", "codexProxyUrl": ""}
    calls = _script_opener(monkeypatch, ["ok", "timeout"], [payload])
    assert ao_proxy.codex_proxy("sync") == {"ok": False, "status": "write_unconfirmed"}
    assert calls == ["GET", "PATCH"]


def test_codex_sync_truncated_verify_get_reports_verification_failed(codex_ao, monkeypatch):
    payload = {"scmProxyUrl": "http://scm.test:8080", "codexProxyUrl": ""}
    calls = _script_opener(monkeypatch, ["ok", "ok", "trunc"], [payload])
    assert ao_proxy.codex_proxy("sync") == {"ok": False, "status": "verification_failed"}
    assert calls == ["GET", "PATCH", "GET"]  # PATCH ровно один


class _TruncatingPatchAO(_StubAO):
    """Демон ПРИМЕНЯЕТ запись, но обрывает ответ до полного тела (реальный отказ):
    Content-Length завышен, тело короче — у клиента IncompleteRead на read()."""

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        srv = self._stub_server()
        srv.patch_calls.append(body)
        srv.codex_proxy_url = body["url"]  # запись применена до обрыва ответа
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "100")
        self.end_headers()
        self.wfile.write(b"{")


def test_write_unconfirmed_then_manual_status_recovers():
    # Реальная петля: демон применил PATCH, ответ оборван → write_unconfirmed без
    # слепого повтора; ручная сверка (status) читает свежее значение и подтверждает.
    server = _StubServer(("127.0.0.1", 0), _TruncatingPatchAO)
    server.scm_proxy_url = ""
    server.patch_calls = []
    server.fail_patch = 0
    server.codex_proxy_url = ""
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        assert ao_proxy.codex_proxy("sync", base_url=base) == \
            {"ok": False, "status": "write_unconfirmed"}
        assert server.patch_calls == [{"url": EXPECTED_PROXY}]  # ровно один PATCH
        assert ao_proxy.codex_proxy("status", base_url=base) == \
            {"ok": True, "status": "configured", "changed": False, "url": EXPECTED_PROXY}
        assert server.patch_calls == [{"url": EXPECTED_PROXY}]  # сверка без повторной записи
    finally:
        server.shutdown()
        server.server_close()


def test_codex_verifies_after_write(codex_ao):
    codex_ao.ignore_write = True
    assert ao_proxy.codex_proxy("sync") == {"ok": False, "status": "verification_failed"}
    codex_ao.fail_patch = 500
    assert ao_proxy.codex_proxy("sync") == {"ok": False, "status": "patch_failed"}
    assert ao_proxy.codex_proxy("sync", base_url="http://other.test:8080")["status"] == "invalid_local_api"


def test_desired_url_tunnel_by_default(monkeypatch):
    assert ao_proxy.desired_url(github_status={"ok": True, "split": False, "direct": False}) \
        == EXPECTED_PROXY
    assert ao_proxy.desired_url(github_status={"ok": False, "err": "config_unreadable"}) \
        == EXPECTED_PROXY
    # github_status=None → статус читается из live-конфига; в тестах не зависим от машины
    # (на этой машине github-direct может быть включён — канон ambient/machine-dependent).
    monkeypatch.setattr(ao_proxy, "_github_direct_status",
                        lambda: {"ok": True, "split": False, "direct": False})
    assert ao_proxy.desired_url() == EXPECTED_PROXY


def test_desired_url_empty_in_direct_mode():
    # «напрямую» = github-direct split переключён на direct — SCM-хосты мимо туннеля
    assert ao_proxy.desired_url(github_status={"ok": True, "split": True, "direct": True}) == ""


def test_sync_patches_daemon_and_is_idempotent():
    server = _start_stub(scm_proxy_url="")
    try:
        r = ao_proxy.sync(base_url=f"http://127.0.0.1:{server.server_address[1]}",
                          github_status={"ok": True, "split": False, "direct": False})
        assert r["ok"] is True and r.get("changed") is True and r["url"] == EXPECTED_PROXY
        # Тело PATCH — по схеме UpdateScmProxyURLRequest: ключ url (НЕ scmProxyUrl).
        assert server.patch_calls == [{"url": EXPECTED_PROXY}]
        # Повторная синхронизация: значение уже верное — записи нет (идемпотентность).
        r2 = ao_proxy.sync(base_url=f"http://127.0.0.1:{server.server_address[1]}",
                           github_status={"ok": True, "split": False, "direct": False})
        assert r2["ok"] is True and r2.get("changed") is False
        assert len(server.patch_calls) == 1
    finally:
        server.shutdown()


def test_sync_clears_url_in_direct_mode():
    server = _start_stub(scm_proxy_url=EXPECTED_PROXY)
    try:
        r = ao_proxy.sync(base_url=f"http://127.0.0.1:{server.server_address[1]}",
                          github_status={"ok": True, "split": True, "direct": True})
        assert r["ok"] is True and r.get("changed") is True and r["url"] == ""
        assert server.patch_calls == [{"url": ""}]
        assert server.scm_proxy_url == ""
    finally:
        server.shutdown()


def test_sync_silent_skip_when_daemon_down():
    # Порт гарантированно никого не слушает: подняли сервер и сразу закрыли.
    server = _start_stub()
    port = server.server_address[1]
    server.shutdown()
    server.server_close()
    r = ao_proxy.sync(base_url=f"http://127.0.0.1:{port}",
                      github_status={"ok": True, "split": False, "direct": False})
    assert r["ok"] is True
    assert r.get("skipped") == "not_running"


def test_sync_silent_skip_when_running_json_missing(tmp_path):
    r = ao_proxy.sync(running_json=tmp_path / "absent.json",
                      github_status={"ok": True, "split": False, "direct": False})
    assert r["ok"] is True
    assert r.get("skipped") == "not_running"


# Настоящий discovery захватывается ДО autouse-гварда conftest (_block_ao_daemon_http
# глушит ao_proxy._daemon_base_url на время каждого теста) — этот тест проверяет его сам.
_REAL_DAEMON_BASE_URL = ao_proxy._daemon_base_url


def test_daemon_port_from_running_json(tmp_path, monkeypatch):
    monkeypatch.setattr(ao_proxy, "_daemon_base_url", _REAL_DAEMON_BASE_URL)
    running = tmp_path / "running.json"
    running.write_text(json.dumps({"pid": 123, "port": 3456}), encoding="utf-8")
    assert ao_proxy._daemon_base_url(running_json=running) == "http://127.0.0.1:3456"
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert ao_proxy._daemon_base_url(running_json=broken) is None


def test_sync_reports_api_error():
    server = _start_stub(fail_patch=500)
    try:
        r = ao_proxy.sync(base_url=f"http://127.0.0.1:{server.server_address[1]}",
                          github_status={"ok": True, "split": False, "direct": False})
        assert r["ok"] is False
        assert "500" in (r.get("err") or "")
    finally:
        server.shutdown()


# ==================== disable(): снять НАШЕ значение (uninstall-путь, value-match #112) ====================

def test_disable_clears_owned_value():
    server = _start_stub(scm_proxy_url=EXPECTED_PROXY)
    try:
        r = ao_proxy.disable(base_url=f"http://127.0.0.1:{server.server_address[1]}")
        assert r["ok"] is True and r.get("changed") is True
        assert server.patch_calls == [{"url": ""}]
        assert server.scm_proxy_url == ""
    finally:
        server.shutdown()


def test_disable_leaves_foreign_value_alone():
    # чужой корпоративный прокси — НЕ трогаем (fail-closed provenance, канон #112)
    foreign = "http://corp-proxy.example:3128"
    server = _start_stub(scm_proxy_url=foreign)
    try:
        r = ao_proxy.disable(base_url=f"http://127.0.0.1:{server.server_address[1]}")
        assert r["ok"] is True and r.get("changed") is False
        assert server.patch_calls == []
        assert server.scm_proxy_url == foreign
    finally:
        server.shutdown()


def test_disable_silent_skip_when_daemon_down():
    server = _start_stub()
    port = server.server_address[1]
    server.shutdown()
    server.server_close()
    r = ao_proxy.disable(base_url=f"http://127.0.0.1:{port}")
    assert r["ok"] is True
    assert r.get("skipped") == "not_running"


# ==================== хвост cmd_routing: смена маршрута дёргает синк (issue #436) ====================

def test_routing_add_domain_syncs_ao(tmp_path, monkeypatch):
    from types import SimpleNamespace

    import local_state
    import srouter_cli

    calls = []
    monkeypatch.setattr(srouter_cli.ao_proxy, "sync",
                        lambda *a, **k: calls.append(k) or {"ok": True, "changed": False})
    monkeypatch.setattr(local_state, "routing_apply",
                        lambda *a, **k: {"ok": True, "changed": True, "err": ""})

    args = SimpleNamespace(routing_subcommand="add-domain", host="example.com",
                           ips=None, adopt=True, xray_config=str(tmp_path / "c.json"),
                           state=str(tmp_path / "s.json"), outbound=None)
    assert srouter_cli.cmd_routing(args) == 0
    assert len(calls) == 1
