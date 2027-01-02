"""Полностью синтетические сценарии doctor."""
import json
import time
from types import SimpleNamespace

import pytest

import health
import health_paths
import health_probes
import proxy_routes
import srouter
import sys_probe
from test_health import _all_up_monkey, _mock_doctor_only_checks


@pytest.fixture
def doctor(monkeypatch, tmp_path, offline_proxy_audit, capsys):
    _all_up_monkey(monkeypatch)
    _mock_doctor_only_checks(monkeypatch)
    monkeypatch.setattr(health, "_tunnel_window_stats", lambda: None)
    monkeypatch.setattr(health, "_record_watchdog_lifecycle", lambda: None)
    monkeypatch.setattr(health, "_record_watchdog_metrics", lambda result: None)
    monkeypatch.setattr(health, "WATCHDOG_STATE", tmp_path / "watchdog")
    monkeypatch.setattr(health, "WATCHDOG_STATUS_LOG", tmp_path / "status")
    monkeypatch.setattr(health, "DASHBOARD_ERR_LOG", tmp_path / "err")
    monkeypatch.setattr(health, "_XRAY_CONFIG_PATH", tmp_path / "config")
    monkeypatch.setattr(health, "TUNNEL_TARGETS", ("https://primary.test/",))
    state = tmp_path / "state.json"

    def run(data, rc=0, human=False):
        state.write_text(json.dumps(data))
        args = ["doctor", "--state", str(state)] + ([] if human else ["--json"])
        code = srouter.main(args)
        out = capsys.readouterr().out
        assert code == rc, out
        return out if human else json.loads(out)["checks"]

    return run


@pytest.mark.parametrize("crash", [True, False])
def test_dashboard_only(monkeypatch, doctor, crash):
    monkeypatch.setattr(health, "_port_up", lambda port: port != health.DASHBOARD_PORT)
    if crash:
        health.DASHBOARD_ERR_LOG.write_text("ModuleNotFoundError: No module named 'flask'")
    check = next(c for c in doctor({}) if c["name"].startswith("dashboard"))
    assert not check["ok"] and check["info"]
    assert ("flask" if crash else "недоступна") in check["detail"]
    assert "⚠️ dashboard" in doctor({}, human=True)
    health.WATCHDOG_STATE.write_text("ok")
    monkeypatch.setattr(health, "_notify", lambda *a, **k: pytest.fail("unexpected push"))
    result = health.check_all()
    assert result["status"] == "ok"
    health._cmd_watchdog_locked(result)
    monkeypatch.setattr(health, "_port_up", lambda port: True)
    health._cmd_watchdog_locked(health.check_all())


def test_mandatory_failure(monkeypatch, doctor):
    monkeypatch.setattr(health, "_port_up", lambda port: port != health.PRIVOXY_PORT)
    doctor({}, rc=1)
    monkeypatch.setattr(health, "_port_up", lambda port: True)
    monkeypatch.setattr(health, "_tunnel_up", lambda **kw: (False, "timeout", False, []))
    doctor({}, rc=1)


def test_service_timeout(monkeypatch, doctor):
    def run(cmd, timeout):
        if cmd[-1].startswith("https://www.youtube.com"):
            assert "-I" in cmd and health._PROXY in cmd
            return {"timeout": True, "rc": 28, "err": "private"}
        return {"rc": 0, "out": "200 0 0 0 0"}

    monkeypatch.setattr(sys_probe, "run", run)
    monkeypatch.setattr(health, "_tunnel_up", health_probes._tunnel_up)
    data = {"probes": {"metrics_targets": ["https://www.youtube.com/"]}}
    checks = doctor(data)
    assert next(c for c in checks if c.get("id") == "tunnel")["ok"]
    row = next(c for c in checks if c.get("id") == "service")
    assert row["info"] and not row["ok"] and "timeout" in row["detail"]
    assert "private" not in str(checks)
    report = doctor(data, human=True)
    assert "www.youtube.com" in report and "воспроизведение не проверено" in report


@pytest.mark.parametrize("required,actual,rc", [(True, "direct", 1), (False, "direct", 0),
                                               (True, "up", 0), (True, None, 0)])
def test_two_inlets(monkeypatch, doctor, tmp_path, required, actual, rc):
    second = 1_798_000_000
    monkeypatch.setattr(health_paths, "time", SimpleNamespace(time=lambda: second + 0.25))
    monkeypatch.setattr(proxy_routes, "time", SimpleNamespace(time=lambda: second + 0.75))
    log = tmp_path / "access"
    rules = [{"inboundTag": ["probe-a"], "outboundTag": "probe-out"}]
    if required and actual != "direct":
        rules.append({"domain": ["domain:primary.test"], "outboundTag": "up"})
    config = {"log": {"access": str(log)}, "routing": {"rules": rules},
              "inbounds": [{"listen": "127.0.0.1", "tag": name, "protocol": "socks", "port": port}
                           for name, port in [("main", health.XRAY_PORT), ("probe-a", 12000)]],
              "outbounds": [{"tag": "direct", "protocol": "freedom"},
                            {"tag": "up", "protocol": "vless"}, {"tag": "probe-out", "protocol": "vless"}]}
    health._XRAY_CONFIG_PATH.write_text(json.dumps(config))

    def run(cmd, timeout):
        if "-x" not in cmd:
            return {"rc": 0, "out": ""}
        probe = cmd[cmd.index("-x") + 1].endswith(":12000")
        tag, out, port = ("probe-a", "probe-out", 22001) if probe else ("main", actual, 22002)
        if out:
            with log.open("a") as f:
                f.write(time.strftime("%Y/%m/%d %H:%M:%S", time.localtime(second)) + ".500000" +
                        f" from 127.0.0.1:{port} accepted tcp:primary.test:443 [{tag} -> {out}]\n")
        return {"rc": 0, "out": f"200 {port}"}

    monkeypatch.setattr(sys_probe, "run", run)
    rows = doctor({"routing": {"active": ["domain:primary.test"] if required else [], "outbound": "up"}}, rc)
    prod = next(c for c in rows if c.get("id") == "production")
    assert next(c for c in rows if c.get("id") == "diagnostic")["ok"]
    assert prod["ok"] == bool(actual and not rc)
    assert prod["info"] == (rc == 0)
    if required and actual == "direct":
        # Даже правильный конфиг на диске не отменяет фактический direct в access.
        rules.append({"domain": ["domain:primary.test"], "outboundTag": "up"})
        health._XRAY_CONFIG_PATH.write_text(json.dumps(config))
        log.write_text("")
        doctor({"routing": {"active": ["domain:primary.test"], "outbound": "up"}}, 1)


_DEFAULT = "resolver #1\nnameserver[0] : 127.0.0.1\n"
_SCOPED = "DNS configuration (for scoped queries)\n"
_WIFI = "resolver #1\nif_index : 4 (en0)\nnameserver[0] : 127.0.0.1\n"


@pytest.mark.parametrize("iface,server,ok", [("en0", "127.0.0.1", True), ("en0", "192.0.2.1", False),
                                             ("en1", "127.0.0.1", False)])
def test_dns(monkeypatch, doctor, iface, server, ok):
    def run(cmd, timeout):
        out = ""
        if "default" in cmd:
            out = "interface: " + iface
        elif "-listnetworkserviceorder" in cmd:
            out = "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n(2) USB\n(Hardware Port: USB, Device: en1)"
        elif "-getdnsservers" in cmd:
            out = "127.0.0.1"
        elif "--dns" in cmd:
            out = _DEFAULT + _SCOPED + _WIFI.replace("127.0.0.1", server)
        elif "-q" in cmd:
            out = "ip_address: 192.0.2.2\nipv6_address: 2001:db8::1"
        elif cmd[0].endswith("dig"):
            out = ";; status: NOERROR,\nexample.test. 1 IN " + cmd[-1] + (" 192.0.2.3" if cmd[-1] == "A" else " 2001:db8::2")
        return {"rc": 0, "out": out}

    monkeypatch.setattr(sys_probe, "run", run)
    rows = doctor({"network": {"dns_restore": {"Wi-Fi": {"servers": []}}},
                   "routing": {"active": ["domain:example.test"]}})
    assert next(c for c in rows if c["name"].startswith("DNS macOS"))["ok"] == ok
    answers = [c for c in rows if "DNS example.test" in c["name"]]
    assert len(answers) == (2 if iface == "en0" else 0)
    assert all(not c["ok"] and c["info"] for c in answers)


@pytest.mark.parametrize("snapshot,expected", [
    ({"timeout": True}, "нет данных"),
    ({"rc": 1, "out": _DEFAULT + _SCOPED + _WIFI}, "нет данных"),
    ({"rc": 0, "out": _DEFAULT + _SCOPED + "resolver #1\nif_index : 4 (en0)\n"}, "нет данных"),
    ({"rc": 0, "out": _DEFAULT.replace("127.0.0.1", "192.0.2.1") + _SCOPED + _WIFI}, "дрейф"),
    ({"rc": 0, "out": _DEFAULT}, "нет данных"),
    ({"rc": 0, "out": _WIFI + _SCOPED + _WIFI.replace("en0", "en1")}, "нет данных"),
    ({"rc": 0, "out": _SCOPED + _WIFI}, "нет данных"),
    ({"rc": 0, "out": _DEFAULT + _SCOPED + _WIFI.replace("127.0.0.1", "192.0.2.1")}, "дрейф"),
    ({"rc": 0, "out": _DEFAULT + _SCOPED + _WIFI}, "127.0.0.1"),
])
def test_dns_snapshot(monkeypatch, doctor, snapshot, expected):
    monkeypatch.setattr(health_probes, "_route_default_interface", lambda: "en0")

    def run(cmd, timeout):
        if "-listnetworkserviceorder" in cmd:
            return {"rc": 0, "out": "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)"}
        if "-getdnsservers" in cmd:
            return {"rc": 0, "out": "127.0.0.1"}
        if "--dns" in cmd:
            return snapshot
        return {"timeout": True}

    monkeypatch.setattr(sys_probe, "run", run)
    state = {"network": {"dns_restore": {"Wi-Fi": {"servers": []}}}}
    row = next(c for c in doctor(state) if c["name"].startswith("DNS macOS"))
    assert row["info"] and row["ok"] == (expected == "127.0.0.1")
    assert f"default/scoped {expected}" in row["detail"]
    assert ("дрейф" in row["detail"]) == (expected == "дрейф")
    assert ("нет данных" in row["detail"]) == (expected == "нет данных")
    assert row["detail"] in doctor(state, human=True)


def test_reconnect_dhcp_and_timeout(monkeypatch, doctor):
    monkeypatch.setattr(health_probes, "_route_default_interface", lambda: "en0")
    dhcp = False

    def run(cmd, timeout):
        if "-listnetworkserviceorder" in cmd:
            out = "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)"
        elif "-getdnsservers" in cmd:
            out = "There aren't any DNS Servers set on Wi-Fi." if dhcp else "127.0.0.1"
        elif "--dns" in cmd:
            out = _DEFAULT + _SCOPED + _WIFI
        elif "dig" in cmd[0]:
            return {"timeout": True}
        else:
            out = ""
        return {"rc": 0, "out": out}

    monkeypatch.setattr(sys_probe, "run", run)
    assert not any(c["name"].startswith("DNS macOS") for c in doctor({}))
    state = {"network": {"dns_restore": {"Wi-Fi": {"servers": []}}}}
    for dhcp in (False, True, False):
        rows = doctor(state)
        row = next(c for c in rows if c["name"].startswith("DNS macOS"))
        assert row["ok"] != dhcp
        assert ("DHCP" in row["detail"]) == dhcp
        assert any("dnsmasq timeout" in c.get("detail", "") for c in rows)


def test_service_http_error():
    url = "https://service.test/secret?key=private"
    row, = health_paths.service_checks([url], [], [{"target": "service.test", "status": "ok",
                                                   "code": "403"}], "http://localhost")
    assert not row["ok"] and "HTTP 403" in row["detail"] and "private" not in str(row)
