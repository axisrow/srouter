"""#509. Реальные точки входа, временный HOME/state, только синтетические пробы."""
import json
from types import SimpleNamespace

import pytest

import health
import srouter
from test_health import _all_up_monkey


@pytest.fixture
def watch(tmp_path, monkeypatch, offline_proxy_audit):
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "WATCHDOG_STATE", tmp_path / "Library/Logs/srouter-watchdog.last")
    monkeypatch.setattr(health, "WATCHDOG_STATUS_LOG", tmp_path / "audit")
    monkeypatch.setattr(health, "WATCHDOG_NOTIFY_LOG", tmp_path / "notify")
    monkeypatch.setattr(health, "_record_watchdog_lifecycle", lambda: None)
    monkeypatch.setattr(health, "_record_watchdog_metrics", lambda result: None)
    monkeypatch.setattr(health, "cached_attribution", lambda: None)
    monkeypatch.setattr(health, "_tunnel_parameter_note", lambda: None)
    monkeypatch.setattr(health, "_tunnel_window_stats", lambda **kwargs: None)
    monkeypatch.setattr(health.diag_netprobe, "current_net", lambda: None)
    monkeypatch.setattr(health, "_codenv_job_check", lambda: {"status": "ok", "detail": ""})
    monkeypatch.setenv("SROUTER_WATCHDOG_DEGRADED_CONFIRM", "2")
    monkeypatch.setenv("SROUTER_WATCHDOG_DEGRADED_COOLDOWN", "0")
    monkeypatch.setenv("SROUTER_WATCHDOG_DOWN_COOLDOWN", "0")
    monkeypatch.setenv("SROUTER_WATCHDOG_HEARTBEAT_STALE", "300")
    calls = []

    def run(cmd, timeout=5, **kwargs):
        if cmd[0] == health.OSASCRIPT:
            calls.append(cmd[-1])
        return {"rc": 0, "timeout": False, "out": "", "err": ""}

    monkeypatch.setattr(health.sys_probe, "run", run)
    return calls


def test_watchdog_episode_survives_restart_and_flapping(watch, monkeypatch):
    def tick(status, *names):
        monkeypatch.setattr(health, "check_all", lambda **kw: {
            "status": status, "checks": [{"name": n, "ok": False} for n in names]})
        assert health.main(["watchdog"]) == int(status != "ok")

    tick("down", "privoxy")
    tick("ok")
    tick("degraded", "privoxy")
    assert not watch
    tick("degraded", "privoxy")
    assert watch == ["Ping"]
    # Каждый запуск заново читает файл. Временный lock теряется при перезапуске.
    health.WATCHDOG_STATE.with_suffix(".last.lock").unlink()
    tick("ok")
    for _ in range(3):
        tick("degraded", "privoxy")
    assert watch == ["Ping"]
    for _ in range(2):
        tick("degraded", "dashboard", "privoxy")
    for _ in range(2):
        tick("degraded", "privoxy")
    for _ in range(2):
        tick("degraded", "dashboard", "privoxy")
    assert watch == ["Ping", "Ping"]
    for status in ("down", "degraded", "down"):
        for _ in range(2):
            tick(status, "privoxy")
    tick("ok")
    assert watch == ["Ping", "Ping", "Basso"]
    tick("ok")
    tick("ok")
    assert watch == ["Ping", "Ping", "Basso", "Glass"]


@pytest.mark.parametrize("retry", [True, False])
def test_watchdog_failed_delivery_no_orphan(watch, monkeypatch, retry):
    original = health.sys_probe.run

    def fail(cmd, **kwargs):
        assert cmd[0] == health.OSASCRIPT
        return {"rc": 1, "err": "fixture-secret"}

    monkeypatch.setattr(health.sys_probe, "run", fail)
    monkeypatch.setattr(health, "check_all", lambda **kw: {
        "status": "down", "checks": [{"name": "privoxy", "ok": False}]})
    for _ in range(2):
        health.main(["watchdog"])
    log = health.WATCHDOG_NOTIFY_LOG.read_text()
    assert "failed" in log and "fixture-secret" not in log
    monkeypatch.setattr(health.sys_probe, "run", original)
    if retry:
        health.main(["watchdog"])
    monkeypatch.setattr(health, "check_all", lambda **kw: {"status": "ok", "checks": []})
    for _ in range(3):
        health.main(["watchdog"])
    assert watch == (["Basso", "Glass"] if retry else [])


def test_watchdog_doctor_json_and_freshness(watch, monkeypatch, capsys):
    def read(flag, expected):
        assert srouter.main(["doctor", flag]) == int(expected != "ok")
        raw = capsys.readouterr().out
        assert "fixture-secret" not in raw
        event = json.loads(raw)
        assert event["status"] == expected
        return event

    assert not read("--cached", "unknown")["fresh"]
    monkeypatch.setattr(health, "_network_interface_up",
                        lambda: {"up": True, "detail": "fixture", "iface": "utun3"})
    monkeypatch.setattr(health, "_vpn_socks_note", lambda: "fixture-secret")
    monkeypatch.setattr(health, "_port_up", lambda port: port == health.XRAY_PORT)
    monkeypatch.setattr(health, "_tunnel_up", lambda **kw: (False, "failed", False, None))
    monkeypatch.setattr(health, "DASHBOARD_ERR_LOG", health.WATCHDOG_STATE.parent / "missing")
    import proxy_registry
    # Пустой снимок, а не object(): гейт node_repl в check_all читает observed.error/partial/
    # processes — на голом object() падает AttributeError, а check_all обязан не бросать (#518).
    monkeypatch.setattr(health.proxy_routes, "sampled",
                        lambda: SimpleNamespace(error="", partial=False, processes={}))
    monkeypatch.setattr(proxy_registry, "audit_rows", lambda *a, **k: [
        {"id": "chromium", "processes": [{"sockets": [
            {"state": "ESTABLISHED", "path": "direct", "peer": "fixture-secret"},
            {"state": "SYN_SENT", "path": "xray"}]}]}])
    monkeypatch.setattr(health.proxy_policy, "summary", lambda rows: None)
    assert health.main(["watchdog"]) == 1
    cached = read("--cached", "degraded")
    live = read("--json", "degraded")
    for event in (live, cached):
        assert set(event["failed"]) >= {"privoxy", "dashboard", "tunnel"}
        assert "xray" not in event["failed"]
        assert event["default_route"] == "vpn" and event["vpn_warning"]
        assert event["observed_paths"] == {"chromium": ["direct"]}
    assert not watch
    health.main(["watchdog"])
    assert read("--cached", "degraded")["changed_at"] == cached["changed_at"]
    monkeypatch.setattr(health, "check_all", lambda **kw: {"status": "ok", "checks": []})
    health.main(["watchdog"])
    assert read("--cached", "ok")["previous"] == "degraded"
    monkeypatch.setattr(health, "check_all", lambda **kw: pytest.fail("cached launched probes"))
    now = health.time.time()
    monkeypatch.setattr(health.time, "time", lambda: now + 301)
    assert not read("--cached", "unknown")["fresh"]
    health.WATCHDOG_STATE.write_text("{")
    assert not read("--cached", "unknown")["fresh"]


def test_watchdog_stale_candidate_and_state_write_failure(watch, monkeypatch):
    monkeypatch.setattr(health, "check_all", lambda **kw: {
        "status": "degraded", "checks": [{"name": "privoxy", "ok": False}]})
    health.main(["watchdog"])
    now = health.time.time()
    monkeypatch.setattr(health.time, "time", lambda: now + 601)
    health.main(["watchdog"])
    assert not watch
    with monkeypatch.context() as patch:
        patch.setattr(health, "_write_watchdog_state", lambda path, state: False)
        health.main(["watchdog"])
        assert not watch
    health.main(["watchdog"])
    health.main(["watchdog"])
    assert watch == ["Ping"]


def test_watchdog_recovery_retry_once(watch, monkeypatch):
    monkeypatch.setattr(health, "check_all", lambda **kw: {
        "status": "degraded", "checks": [{"name": "privoxy", "ok": False}]})
    for _ in range(2):
        health.main(["watchdog"])
    monkeypatch.setattr(health, "check_all", lambda **kw: {"status": "ok", "checks": []})
    with monkeypatch.context() as patch:
        patch.setattr(health.sys_probe, "run", lambda *a, **k: {"rc": 1})
        for _ in range(2):
            health.main(["watchdog"])
    assert watch == ["Ping"]
    for _ in range(4):
        health.main(["watchdog"])
    assert watch == ["Ping", "Glass"]
