"""Только временный каталог Steam, синтетические сокеты и локальная копия маршрутов."""
import json
import os
import re
import stat

import pytest

import dashboard
import install_lib
import proxy_registry
import proxy_routes
import srouter_cli
import steam_proxy
from test_proxy_routes import DIRECT, SOCKS, _sample


@pytest.fixture
def config(monkeypatch, tmp_path):
    path = tmp_path / "Steam/config/proxyconfig.vdf"
    path.parent.mkdir(parents=True)
    monkeypatch.setattr(steam_proxy, "CONFIG", path)
    monkeypatch.setattr(steam_proxy.sys_probe, "port_open", lambda *_: True)
    return path


def _cli(*argv):
    args = srouter_cli.build_parser().parse_args(argv)
    return args.func(args)


def test_vdf_roundtrip_without_rewriting(config, monkeypatch, capsys):
    _sample(monkeypatch, "", processes="", args="")
    assert _cli("steam-proxy", "enable") == 0
    expected = {"proxy_mode": "2", "address": "127.0.0.1",
                "port": str(steam_proxy.XRAY_PORT), "exclude_local": "1"}
    assert dict(re.findall(r'"(\w+)"\s+"([^"]+)"', config.read_text())) == expected
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    inode = config.stat().st_ino
    assert _cli("steam-proxy", "enable") == 0
    assert config.stat().st_ino == inode
    assert _cli("steam-proxy", "status") == 0
    assert "managed-on" in capsys.readouterr().out
    assert _cli("steam-proxy", "disable") == 0
    assert not config.exists()
    assert not steam_proxy.disable()["changed"]


def test_foreign_or_edited_file_is_preserved_even_on_force(config):
    assert steam_proxy.enable()["ok"]
    edited = config.read_bytes() + b"// manual change\n"
    config.write_bytes(edited)
    assert steam_proxy.status()["state"] == "foreign"
    assert not steam_proxy.enable(force=True)["ok"]
    assert not steam_proxy.disable()["ok"]
    assert steam_proxy.disable(owned_only=True)["ok"]
    assert config.read_bytes() == edited


def test_missing_steam_closed_proxy_and_symlink(config, monkeypatch):
    config.parent.rmdir()
    assert not steam_proxy.enable()["ok"] and not config.parent.exists()
    config.parent.mkdir()
    monkeypatch.setattr(steam_proxy.sys_probe, "port_open", lambda *_: False)
    assert not steam_proxy.enable()["ok"] and not config.exists()
    target = config.parent / "other"
    target.write_bytes(steam_proxy._VDF)
    config.symlink_to(target)
    assert steam_proxy.status()["state"] == "unknown"
    assert not steam_proxy.disable()["ok"] and config.is_symlink()
    assert not steam_proxy.enable()["ok"]


def test_steam_wins_concurrent_creation(config, monkeypatch):
    link = steam_proxy.os.link

    def race(src, dst):
        config.write_bytes(b"steam")
        link(src, dst)

    monkeypatch.setattr(steam_proxy.os, "link", race)
    assert not steam_proxy.enable()["ok"]
    assert config.read_bytes() == b"steam"
    assert list(config.parent.iterdir()) == [config]


def test_dashboard_only_changes_steam_on_explicit_toggle(config, monkeypatch):
    _sample(monkeypatch, "", processes="", args="")
    monkeypatch.setattr(proxy_registry, "CONSUMERS", (proxy_registry._BY_ID["steam"],))
    client = dashboard.app.test_client()

    def toggle(action, ids=None):
        return client.post("/api/proxy/" + action, json={"ids": ids} if ids else {},
                           headers={"Origin": "http://127.0.0.1:8787"}).get_json()

    assert toggle("enable")["applied"] == []
    assert not toggle("enable", ["steam", "git"])["ok"] and not config.exists()
    assert toggle("enable", ["steam"])["ok"]
    row = client.get("/api/proxy/overview").get_json()["consumers"][0]
    assert row["configured"] and row["manageable"] and row["running"] is False
    assert row["id"] == "steam" and row["proxy"] == steam_proxy.PROXY
    assert "srouter routing add-domain" in row["detail"]
    assert toggle("disable", ["steam"])["ok"] and not config.exists()


def test_only_network_service_counts_as_steam_web(config, monkeypatch):
    root = "/Applications/Steam.AppBundle/Steam/Contents/"
    helper = root + "Frameworks/Steam Helper.app/Contents/MacOS/Steam Helper"
    ps = f"100 1 {root}MacOS/steam_osx\n200 100 {helper}\n201 100 {helper}\n"
    args = (f"200 {helper} --utility-sub-type=network.mojom.NetworkService\n"
            f"201 {helper} --type=renderer\n")
    assert steam_proxy.enable()["ok"]
    for data, expected in [(SOCKS + DIRECT, "ok"), (SOCKS + DIRECT.replace("100 ", "200 "), "mixed")]:
        _sample(monkeypatch, data, processes=ps, args=args)
        row = next(r for r in proxy_registry.overview()["consumers"] if r["id"] == "steam")
        assert [p["pid"] for p in row["processes"]] == ["200"]
        assert row["runtime"] == expected
        assert row["mismatch"] is (expected == "mixed")
        assert row["delivery"] == "unknown"


@pytest.mark.parametrize("role_failed", [False, True])
def test_only_non_network_steam_helpers_do_not_run_lsof(config, monkeypatch, role_failed):
    helper = "/Applications/Steam.AppBundle/Steam/Contents/Frameworks/Steam Helper.app/Contents/MacOS/Steam Helper"
    _sample(monkeypatch, "", processes=f"201 100 {helper}\n", args=f"201 {helper} --type=renderer\n")
    runner = proxy_routes.sys_probe.run

    def guarded(cmd, timeout):
        if cmd[0] == "/usr/sbin/lsof":
            pytest.fail("lsof must not run with an empty filtered PID set")
        result = runner(cmd, timeout)
        if role_failed and cmd[:2] == ["/bin/ps", "-wwE"]:
            result.update(rc=None, timeout=False, out="")
        return result

    monkeypatch.setattr(proxy_routes.sys_probe, "run", guarded)
    snap = proxy_routes.snapshot()
    assert snap.processes == {} and snap.connections == []
    assert snap.error == ("ps (роли) недоступен" if role_failed else "")
    assert snap.roles_confirmed is not role_failed
    assert snap.partial is role_failed


def test_status_never_reads_replacement_symlink(config, monkeypatch):
    assert steam_proxy.enable()["ok"]
    target = config.with_name("foreign-target")
    target.write_bytes(steam_proxy._VDF)
    original_stat = os.stat
    switched = False

    def race(path, *args, **kwargs):
        nonlocal switched
        info = original_stat(path, *args, **kwargs)
        if not switched and not kwargs.get("follow_symlinks", True) and (
            path == config or path == str(config) or (path == config.name and kwargs.get("dir_fd") is not None)
        ):
            switched = True
            config.unlink()
            config.symlink_to(target)
        return info

    monkeypatch.setattr(os, "stat", race)
    assert steam_proxy.status()["state"] == "unknown"
    assert switched and config.is_symlink()
    assert target.read_bytes() == steam_proxy._VDF


@pytest.mark.parametrize("explicit", [False, True])
def test_web_routes_apply_together_without_touching_games(config, monkeypatch, tmp_path, explicit):
    from local_state_xray import _routing_outbound_tag, read_xray_active_address

    xray = tmp_path / "xray.json"
    state = tmp_path / "state.json"
    existing = ["domain:example.org"]
    rule = {"type": "field", "domain": existing, "outboundTag": "current", "_srouter_managed": True}
    ip_rule = {"type": "field", "ip": ["192.0.2.0/24"], "outboundTag": "current", "_srouter_managed_ips": True}
    strict = {"type": "field", "domain": ["domain:anthropic.com"], "outboundTag": "current", "_srouter_strict": True}
    github = {"type": "field", "domain": ["domain:github.com"], "outboundTag": "direct", "_srouter_github": True}
    rules = [strict, github, rule, ip_rule]
    xray.write_text(json.dumps({"routing": {"rules": rules}, "outbounds": [
        {"tag": "current", "protocol": "vless", "settings": {"address": "fixture.invalid"}},
        {"tag": "direct", "protocol": "freedom"},
    ]}))
    state.write_text("{}")
    calls = []

    def restart(component, runner, **kwargs):
        calls.append(component)
        return {"rc": 0}

    monkeypatch.setattr(install_lib, "_restart_component", restart)
    monkeypatch.setattr(srouter_cli, "_ao_scm_proxy_sync", lambda *_: None)
    monkeypatch.setattr(steam_proxy.local_state, "_DEFAULT_PATH", state)
    opts = ["--state", str(state), "--xray-config", str(xray)]
    if explicit:
        opts += ["--outbound", "current"]
    domains = ("store.steampowered.com", "steamcommunity.com", "steamstatic.com")
    assert _cli("routing", "add-domain", *domains, *opts) == 0
    applied = json.loads(xray.read_text())["routing"]["rules"]
    assert applied[:2] == rules[:2] and applied[3] == ip_rule
    assert applied[2] == dict(rule, domain=existing + ["domain:" + d for d in domains])
    assert json.loads(state.read_text())["routing"]["active"] == applied[2]["domain"]
    assert json.loads(state.read_text())["routing"]["outbound"] == "current"
    assert _routing_outbound_tag(state) == "current"
    assert read_xray_active_address(xray, tag=_routing_outbound_tag(state)) == {
        "status": "ok", "address": "fixture.invalid",
    }
    assert "add-domain" not in steam_proxy.status()["detail"]
    assert _cli("routing", "add-domain", *domains, *opts) == 0
    assert calls == ["xray"]
    assert _cli("routing", "remove-domain", *domains, *opts) == 0
    assert json.loads(xray.read_text())["routing"]["rules"] == rules
    assert json.loads(state.read_text())["routing"]["active"] == existing
    assert calls == ["xray", "xray"]

    # Other consumers must still use the real adopted route, not reality-out.
    local = steam_proxy.local_state
    assert local.ssh_route("on", config_path=xray, state_path=state)["ok"]
    assert local.github_direct("off", config_path=xray, state_path=state)["ok"]
    final = json.loads(xray.read_text())["routing"]["rules"]
    assert next(r for r in final if r.get("_srouter_ssh"))["outboundTag"] == "current"
    assert next(r for r in final if r.get("_srouter_github"))["outboundTag"] == "current"
    assert next(r for r in final if r.get("_srouter_strict")) == strict
    assert next(r for r in final if r.get("_srouter_managed_ips")) == ip_rule
    assert calls == ["xray"] * 4

    # A real IP set edit may rebuild the IP-only rule; use the same adopted tag.
    assert _cli("routing", "add-ip", "198.51.100.10", *opts) == 0
    final = json.loads(xray.read_text())["routing"]["rules"]
    rebuilt_ip = next(r for r in final if r.get("_srouter_managed_ips"))
    assert rebuilt_ip["outboundTag"] == "current"
    assert rebuilt_ip["ip"] == ip_rule["ip"] + ["198.51.100.10"]
    assert json.loads(state.read_text())["routing"]["outbound"] == "current"
    assert _cli("routing", "add-ip", "198.51.100.10", *opts) == 0
    assert calls == ["xray"] * 5


@pytest.mark.parametrize("tag,requested", [("current", "other"), (None, None), ("", None)])
def test_web_routes_refuse_unknown_or_different_managed_outbound(monkeypatch, tmp_path, tag, requested):
    xray = tmp_path / "xray.json"
    state = tmp_path / "state.json"
    rule = {"type": "field", "domain": ["domain:example.org"], "_srouter_managed": True}
    if tag is not None:
        rule["outboundTag"] = tag
    xray.write_text(json.dumps({"routing": {"rules": [rule]}}))
    state.write_text("{}")
    before = xray.read_bytes(), state.read_bytes()
    monkeypatch.setattr(install_lib, "_restart_component", lambda *_a, **_kw: pytest.fail("restart"))
    monkeypatch.setattr(srouter_cli, "_ao_scm_proxy_sync", lambda *_: pytest.fail("sync"))
    opts = ["--state", str(state), "--xray-config", str(xray)]
    if requested is not None:
        opts += ["--outbound", requested]
    assert _cli("routing", "add-domain", "store.steampowered.com", "steamcommunity.com", *opts) == 2
    assert (xray.read_bytes(), state.read_bytes()) == before


@pytest.mark.parametrize("replace", [False, True])
@pytest.mark.parametrize("owned_only", [False, True])
def test_disable_preserves_concurrent_foreign_bytes(config, monkeypatch, replace, owned_only):
    assert steam_proxy.enable()["ok"]
    original_state = steam_proxy._state
    edited = b"steam changed this config"

    def race():
        result = original_state()
        if replace:
            foreign = config.with_name("steam-new.vdf")
            foreign.write_bytes(edited)
            foreign.replace(config)
        else:
            config.write_bytes(edited)
        return result

    monkeypatch.setattr(steam_proxy, "_state", race)
    result = steam_proxy.disable(owned_only=owned_only)
    assert not result.get("changed")
    assert config.read_bytes() == edited


def test_disable_keeps_inode_for_late_steam_writer(config):
    assert steam_proxy.enable()["ok"]
    with config.open("r+b") as writer:
        result = steam_proxy.disable()
        assert result["ok"] and result["changed"] and not config.exists()
        # A writer holding the old inode can still change it after the detach.
        writer.seek(0)
        writer.write(b"late Steam write")
        writer.truncate()
        writer.flush()
        backup = config.parent / ".srouter-steam-disabled-01" / config.name
        assert backup.read_bytes() == b"late Steam write"
        assert stat.S_IMODE(backup.parent.stat().st_mode) == 0o700


def test_disable_restore_conflict_keeps_both_files(config, monkeypatch):
    assert steam_proxy.enable()["ok"]
    original_state = steam_proxy._state
    rename = steam_proxy.os.rename

    def race():
        result = original_state()
        config.write_bytes(b"first foreign file")
        return result

    def replace_after_move(*args, **kwargs):
        rename(*args, **kwargs)
        config.write_bytes(b"second foreign file")

    monkeypatch.setattr(steam_proxy, "_state", race)
    monkeypatch.setattr(steam_proxy.os, "rename", replace_after_move)
    result = steam_proxy.disable(owned_only=True)
    assert not result["ok"] and not result.get("changed")
    assert config.read_bytes() == b"second foreign file"
    backup = config.parent / ".srouter-steam-disabled-01" / config.name
    assert backup.read_bytes() == b"first foreign file"
    assert str(backup) in result["err"]


def test_disable_never_overwrites_occupied_backup_slots(config, monkeypatch):
    monkeypatch.setattr(steam_proxy, "_BACKUP_SLOTS", 1)
    assert steam_proxy.enable()["ok"]
    assert steam_proxy.disable()["ok"]
    backup = config.parent / ".srouter-steam-disabled-01" / config.name
    backup.write_bytes(b"retained foreign contents")
    assert steam_proxy.enable()["ok"]
    result = steam_proxy.disable()
    assert not result["ok"] and not result.get("changed")
    assert config.read_bytes() == steam_proxy._VDF
    assert backup.read_bytes() == b"retained foreign contents"


def test_disable_racing_symlink_preserved_without_touching_target(config, monkeypatch):
    assert steam_proxy.enable()["ok"]
    original_state = steam_proxy._state
    target = config.with_name("steam-target")
    target.write_bytes(b"foreign target")

    def race():
        result = original_state()
        replacement = config.with_name("new-link")
        replacement.symlink_to(target)
        replacement.replace(config)
        return result

    monkeypatch.setattr(steam_proxy, "_state", race)
    assert not steam_proxy.disable()["ok"]
    assert config.is_symlink() and config.read_bytes() == b"foreign target"
    assert target.read_bytes() == b"foreign target"
