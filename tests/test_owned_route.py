"""Offline launchd, SOCKS and upstream contract at the real CLI entry point."""
import json
import plistlib

import pytest

import health
import health_probes
import local_state
import local_state_xray
import srouter_cli
import system_proxy_control as proxy
from test_system_proxy_control import ProxyRunner


@pytest.fixture
def stack(monkeypatch, tmp_path):
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({
        "srouter": {"marker": "srouter-managed"},
        "inbounds": [{"tag": "srouter-socks", "protocol": "socks", "listen": proxy.TARGET_SERVER,
                      "port": proxy.TARGET_PORT}],
        "outbounds": [{"tag": "active", "protocol": "vless"}],
        "routing": {"rules": [{"type": "field", "domain": ["domain:anthropic.com"],
                               "inboundTag": ["srouter-socks"], "outboundTag": "active"}]},
    }))
    monkeypatch.setattr(local_state_xray, "XRAY_CONFIG_PATH", str(cfg))
    monkeypatch.setattr(local_state, "compare_endpoint_with_xray", lambda **kw: {
        "synced": True, "local": "node.example", "placeholder": False})
    runner = ProxyRunner()
    runner.pid = None
    runner.listener = None
    runner.code = "401"

    def run(cmd, timeout):
        if cmd[0] not in ("/bin/launchctl", "/usr/bin/curl"):
            return runner(cmd, timeout)
        runner.calls.append(cmd)
        if cmd[1] == "kickstart":
            runner.pid = runner.listener = "17"
            return {"rc": 0}
        if cmd[1] == "print":
            pid = f"pid = {runner.pid}" if runner.pid else ""
            return {"rc": 0, "out": f"program = /opt/homebrew/opt/xray/bin/xray\n{cfg}\n{pid}"}
        assert cmd[1:5] == ["-q", "--noproxy", "", "--proxy"]
        assert cmd[5] == f"socks5h://{proxy.TARGET_SERVER}:{proxy.TARGET_PORT}"
        assert cmd[-1] == "https://api.anthropic.com/"
        return {"rc": 0, "out": runner.code}

    plist = tmp_path / "sh.brew.xray.plist"
    plist.write_bytes(plistlib.dumps({"Label": "sh.brew.xray", "KeepAlive": True,
                                       "ProgramArguments": ["/opt/homebrew/opt/xray/bin/xray", "-c", str(cfg)]}))
    monkeypatch.setattr(health, "_user_launchagent_plist", lambda label: plist)
    monkeypatch.setattr(health_probes, "_launchd_disabled_status", lambda *a: "enabled")
    monkeypatch.setattr(health, "_xray_service_target", lambda: "sh.brew.xray")
    monkeypatch.setattr(health, "_listener_pid", lambda port: runner.listener)
    monkeypatch.setattr(health, "_launchd_pid", lambda *a: runner.pid)
    monkeypatch.setattr(health, "_xray_config_freshness_check", lambda: {"status": "ok"})
    monkeypatch.setattr(health, "_zombie_recheck_delay", lambda: None)
    monkeypatch.setattr(srouter_cli, "make_privileged_runner", lambda _: run)
    return runner, run, cfg, tmp_path / "state.json"


def test_repair_start_probe_enable_resume_and_restore(stack):
    runner, run, _, state = stack
    cli = ["system-proxy", "repair", "--state", str(state)]
    assert srouter_cli.main(cli) == 0
    steps = [cmd[1] for cmd in runner.calls]
    assert steps.index("kickstart") < steps.index("-q") < steps.index("-setsocksfirewallproxystate")
    original = state.read_bytes()
    runner.calls.clear()
    runner.pid = runner.listener = None
    assert not proxy.owned_route_check(state, run)["ok"]
    runner.pid = runner.listener = "29"
    assert proxy.owned_route_check(state, run)["ok"]
    runner.server = "foreign.example"
    assert not proxy.owned_route_check(state, run)["ok"]
    assert not runner.mutations() and state.read_bytes() == original
    runner.server = proxy.TARGET_SERVER
    assert srouter_cli.main(["system-proxy", "restore", "--state", str(state)]) == 0
    assert not runner.enabled


@pytest.mark.parametrize("failure", ["partial", "foreign", "direct", "upstream"])
def test_blocked_before_mutation(stack, failure, capsys):
    runner, _, cfg, state = stack
    if failure == "partial":
        cfg.write_text("{}")
    elif failure == "foreign":
        runner.listener = "99"
    elif failure == "direct":
        cfg.write_text(cfg.read_text().replace('"outboundTag": "active"', '"outboundTag": "direct"'))
    else:
        runner.code = "000"
    assert srouter_cli.main(["system-proxy", "repair", "--state", str(state)]) == 1
    assert "SOCKS не изменён" in capsys.readouterr().err
    assert not runner.mutations() and not state.exists()
    if failure != "upstream":
        assert not any(cmd[1] in ("kickstart", "-q") for cmd in runner.calls)


def test_disabled_job_not_started(stack, monkeypatch):
    runner, _, _, state = stack
    monkeypatch.setattr(health_probes, "_launchd_disabled_status", lambda *a: "disabled")
    assert srouter_cli.main(["system-proxy", "repair", "--state", str(state)]) == 1
    assert not runner.mutations() and not state.exists()
    assert not any(cmd[1] == "kickstart" for cmd in runner.calls)


def test_service_changed_during_probe(stack, monkeypatch):
    runner, _, _, state = stack

    def change(*args, **kwargs):
        runner.enabled, runner.server = True, "vpn.example"
        return ""

    monkeypatch.setattr(proxy, "_route_error", change)
    assert srouter_cli.main(["system-proxy", "repair", "--state", str(state)]) == 1
    assert not runner.mutations() and not state.exists()
