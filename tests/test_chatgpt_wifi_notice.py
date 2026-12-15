"""Напоминание о выключенном Wi-Fi SOCKS без изменений рабочей сети."""
import json
import time

import pytest

import health
import proxy_registry
import system_proxy_control
from test_codex_app_system_proxy import (
    EMPTY_SNAPSHOT, FILLED_SNAPSHOT, MAIN_FLAG, MAIN_NOFLAG, NETWORK_PROCESS, _route, _run_snap, _status,
)
from test_health import _all_up_monkey


@pytest.fixture
def watch(monkeypatch, tmp_path, offline_proxy_audit):
    probe = health._codex_app_chromium_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_chromium_proxy_check", probe)
    monkeypatch.setattr(health, "_record_watchdog_lifecycle", lambda: None)
    monkeypatch.setattr(health, "_record_watchdog_metrics", lambda result: None)
    monkeypatch.setattr(health, "cached_attribution", lambda: None)
    monkeypatch.setattr(health, "WATCHDOG_STATE", tmp_path / "state")
    monkeypatch.setattr(health, "WATCHDOG_STATUS_LOG", tmp_path / "events")
    monkeypatch.setattr(health, "WATCHDOG_NOTIFY_LOG", tmp_path / "notifications")
    monkeypatch.setenv("SROUTER_WATCHDOG_DEGRADED_CONFIRM", "2")
    monkeypatch.setenv("SROUTER_WATCHDOG_DEGRADED_COOLDOWN", "900")
    messages = []
    monkeypatch.setattr(health, "_notify", lambda msg, sound: messages.append(msg))
    wifi = _status(enabled=False)
    monkeypatch.setattr(system_proxy_control, "status", lambda: wifi)
    monkeypatch.setattr(proxy_registry, "_workspace_result", lambda obs: "unknown")

    def tick(*, snapshot=EMPTY_SNAPSHOT, main=MAIN_NOFLAG, tcp="SYN_SENT", timeout=False):
        sockets = _route("96016", "192.0.2.10:443").replace("ESTABLISHED", tcp) if tcp else ""
        monkeypatch.setattr(health.sys_probe, "run",
                            _run_snap(NETWORK_PROCESS + main, sockets, snapshot, timeout))
        health.cmd_watchdog()

    return tick, messages, wifi


def test_wifi_hint_confirm_once_and_rearm(watch):
    tick, messages, wifi = watch
    tick()
    assert not messages
    tick()
    tick()
    assert len(messages) == 1
    assert all(word in messages[0] for word in ("ChatGPT", "Wi-Fi", "SOCKS", "Включи"))
    assert len(messages[0]) <= 90 and "PID" not in messages[0]
    wifi.update(_status(enabled=True))
    tick(snapshot=FILLED_SNAPSHOT)
    wifi.update(_status(enabled=False))
    tick()
    tick()
    assert messages.count(messages[0]) == 2


@pytest.mark.parametrize("snapshot", [
    EMPTY_SNAPSHOT.replace("HTTPEnable : 0", "HTTPEnable : 1"),
    EMPTY_SNAPSHOT.replace("ProxyAutoConfigEnable : 0", "ProxyAutoConfigEnable : 1"),
    FILLED_SNAPSHOT.replace("127.0.0.1", "other.invalid"),
], ids=["http", "pac", "foreign-socks"])
def test_unrelated_proxy_does_not_rearm_reminder(watch, snapshot):
    tick, messages, _ = watch
    tick()
    tick()
    tick(snapshot=snapshot)
    tick()
    tick()
    assert sum("Включи SOCKS" in msg for msg in messages) == 1


def test_reminder_survives_other_failures_and_cooldown(watch, monkeypatch):
    tick, messages, _ = watch
    health.WATCHDOG_STATE.write_text(json.dumps({
        "status": "degraded", "failed": ["other"], "notified_failed": ["other"],
        "last_degraded_push": time.time(),
    }))
    tick()
    monkeypatch.setattr(health, "_dashboard_check", lambda: {"name": "other", "ok": False})
    tick()
    assert len(messages) == 1 and "Включи SOCKS" in messages[0]


def test_wifi_hint_ignores_flaps_and_does_not_hide_other_alerts(watch, monkeypatch):
    tick, messages, _ = watch
    tick()
    tick(tcp="")
    tick()
    assert not messages
    tick()
    monkeypatch.setattr(health, "_dashboard_check", lambda: {"name": "dashboard", "ok": False})
    tick()
    tick()
    assert len(messages) == 2 and "dashboard" in messages[1]
    tick(tcp="")
    tick()
    tick()
    assert sum("Включи SOCKS" in msg for msg in messages) == 1


def test_recent_workspace_error_also_confirms_failure(watch, monkeypatch):
    tick, messages, _ = watch
    monkeypatch.setattr(proxy_registry, "_workspace_result", lambda obs: "down")
    rust = "901 /Applications/ChatGPT.app/Contents/Resources/codex\n"
    for _ in range(2):
        tick(main=MAIN_NOFLAG + rust, tcp="ESTABLISHED")
    assert len(messages) == 1 and "Включи SOCKS" in messages[0]


@pytest.mark.parametrize("case", ["flag", "vpn", "enabled", "foreign", "unreadable",
                                  "unknown", "idle", "established", "xray_down", "offline", "other_proxy",
                                  "missing_interface", "wrong_port", "ethernet", "dns_down"])
def test_no_false_wifi_hint(watch, monkeypatch, case):
    tick, messages, wifi = watch
    if case == "vpn":
        wifi["interface"] = "ipsec0"
    if case == "enabled":
        wifi.update(_status(enabled=True))
    if case == "foreign":
        wifi["socks"]["server"] = "other.invalid"
    if case == "missing_interface":
        wifi["interface"] = None
    if case == "ethernet":
        wifi["service"] = "Ethernet"
    if case == "wrong_port":
        wifi["socks"]["port"] = 9999
    if case == "unknown":
        wifi["status"] = "unknown"
    if case == "xray_down":
        monkeypatch.setattr(health, "_port_up", lambda port: port != health.XRAY_PORT)
    if case == "offline":
        monkeypatch.setattr(health, "_network_interface_up", lambda: {"up": False, "detail": "offline"})
    if case == "dns_down":
        monkeypatch.setattr(health, "_dns_up", lambda: {"up": False, "detail": "DNS unavailable"})
    for _ in range(3):
        tick(snapshot=FILLED_SNAPSHOT if case == "other_proxy" else EMPTY_SNAPSHOT,
             main=MAIN_FLAG if case == "flag" else MAIN_NOFLAG, timeout=case == "unreadable",
             tcp={"idle": "", "established": "ESTABLISHED"}.get(case, "SYN_SENT"))
    assert not any("Включи SOCKS" in msg for msg in messages)
