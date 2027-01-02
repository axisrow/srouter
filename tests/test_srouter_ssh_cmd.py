"""Тесты `srouter ssh route|setup|status` (#438) — моки на владельцах (канон github-direct)."""
from types import SimpleNamespace

import pytest

import srouter
import local_state
import srouter_cli
import ssh_client_config


def _args_route(action, state=None, xray_config=None):
    return SimpleNamespace(ssh_route_action=action, state=state, xray_config=xray_config)


def _args_setup(config=None, interval=15, countmax=4):
    return SimpleNamespace(config=config, interval=interval, countmax=countmax)


def _args_status(config=None, state=None, xray_config=None):
    return SimpleNamespace(config=config, state=state, xray_config=xray_config)


def _patch_runner(monkeypatch):
    monkeypatch.setattr(srouter_cli, "make_privileged_runner",
                        lambda run=None, **k: (lambda cmd, timeout: {"rc": 0}))


def test_route_on_calls_transaction_and_reports(tmp_path, monkeypatch, capsys):
    seen = {}

    def fake_ssh_route(action, **kwargs):
        seen["call"] = (action, kwargs)
        return {"ok": True, "changed": True, "step": "done", "on": True}

    monkeypatch.setattr(local_state, "ssh_route", fake_ssh_route)
    _patch_runner(monkeypatch)

    rc = srouter_cli.cmd_ssh_route(_args_route(
        "on", state=str(tmp_path / "s.json"), xray_config=str(tmp_path / "c.json")))

    assert rc == 0
    assert seen["call"][0] == "on"
    assert seen["call"][1]["state_path"] == str(tmp_path / "s.json")
    assert "ВКЛ" in capsys.readouterr().out


def test_route_off_reports(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(local_state, "ssh_route",
                        lambda action, **k: {"ok": True, "changed": True, "step": "done"})
    _patch_runner(monkeypatch)

    rc = srouter_cli.cmd_ssh_route(_args_route("off", state=str(tmp_path / "s.json")))

    assert rc == 0
    assert "выкл" in capsys.readouterr().out.lower()


def test_route_noop_maps_to_rc0(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(local_state, "ssh_route",
                        lambda action, **k: {"ok": True, "changed": False, "step": "noop"})
    _patch_runner(monkeypatch)

    rc = srouter_cli.cmd_ssh_route(_args_route("on", state=str(tmp_path / "s.json")))

    assert rc == 0
    assert "уже" in capsys.readouterr().out


def test_route_refusal_maps_to_rc2(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(local_state, "ssh_route",
                        lambda action, **k: {"ok": False, "changed": False, "step": "restart",
                                             "err": "restart_failed:xray_port_not_up"})
    _patch_runner(monkeypatch)

    rc = srouter_cli.cmd_ssh_route(_args_route("on", state=str(tmp_path / "s.json")))

    assert rc == 2
    assert "restart_failed" in capsys.readouterr().err


def test_route_status_prints_state(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(local_state, "ssh_route_status",
                        lambda **k: {"ok": True, "on": True})
    _patch_runner(monkeypatch)

    rc = srouter_cli.cmd_ssh_route(_args_route("status", state=str(tmp_path / "s.json")))

    assert rc == 0
    assert "ВКЛ" in capsys.readouterr().out


def test_setup_calls_owner_with_params(tmp_path, monkeypatch, capsys):
    seen = {}

    def fake_setup(config_path=None, **kwargs):
        seen["call"] = (config_path, kwargs)
        return {"ok": True, "changed": True, "backup": None,
                "managed": str(tmp_path / "srouter.conf")}

    monkeypatch.setattr(ssh_client_config, "setup", fake_setup)
    monkeypatch.setattr(ssh_client_config, "audit",
                        lambda **k: {"status": "ok", "detail": "mock ok"})

    rc = srouter_cli.cmd_ssh_setup(_args_setup(
        config=str(tmp_path / "cfg"), interval=30, countmax=3))

    assert rc == 0
    assert seen["call"][0] == str(tmp_path / "cfg")
    assert seen["call"][1]["interval"] == 30
    assert seen["call"][1]["countmax"] == 3
    assert "ok" in capsys.readouterr().out


def test_setup_failure_maps_to_rc2(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ssh_client_config, "setup",
                        lambda config_path=None, **k: {"ok": False, "changed": False,
                                                       "err": "setup_failed:OSError"})
    rc = srouter_cli.cmd_ssh_setup(_args_setup())

    assert rc == 2
    assert "setup_failed" in capsys.readouterr().err


def test_status_combines_route_and_client(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(local_state, "ssh_route_status",
                        lambda **k: {"ok": True, "on": False})
    monkeypatch.setattr(ssh_client_config, "audit",
                        lambda **k: {"status": "warn", "detail": "нет ServerAlive"})

    rc = srouter_cli.cmd_ssh_status(_args_status(state=str(tmp_path / "s.json")))

    assert rc == 0
    out = capsys.readouterr().out
    assert "route on" in out, "подсказка включения правила"
    assert "ServerAlive" in out, "клиентский аудит в выводе"


def test_status_null_config_ignores_managed_include(tmp_path, capsys):
    xray = tmp_path / "xray.json"
    xray.write_text('{"routing":{"rules":[{"_srouter_ssh":true,"port":"22","outboundTag":"reality-out"}]}}')
    assert srouter.main(["ssh", "status", "--config", "/dev/null", "--xray-config", str(xray)]) == 0
    out = capsys.readouterr().out
    assert "ВКЛ" in out and "-F /dev/null" in out
    assert "системный маршрут" in out and "ssh setup" not in out


@pytest.mark.parametrize("extra,expected", [
    ("", "системный маршрут через VPN (ipsec0)"),
    ("proxycommand none\nproxyjump none", "системный маршрут через VPN (ipsec0)"),
    ("proxyjump private.invalid", "ProxyJump — маршрут через SOCKS5 не подтверждён"),
    ("proxycommand nc -x 127.0.0.1:10808 -X 5 %h %p", "задан SOCKS5 srouter — доступность"),
    ("proxycommand helper private.invalid 127.0.0.1:10808", "другой ProxyCommand"),
    ("host second.invalid", "неизвестно"),
])
def test_status_effective_transport(tmp_path, capsys, monkeypatch, extra, expected):
    monkeypatch.setattr(ssh_client_config, "audit", lambda **kw: pytest.fail("saved config"))
    snapshot = tmp_path / "effective"
    snapshot.write_text("host private.invalid\nhostname private.invalid\nport 22\n" + extra)
    rc = srouter.main(["ssh", "status", "--ssh-g", str(snapshot), "--route-interface", "ipsec0",
                       "--xray-config", str(tmp_path / "absent")])
    out = capsys.readouterr().out
    assert rc == 0 and expected in out
    assert "private.invalid" not in out
    assert ("ipsec0" in out) == ("ipsec0" in expected)


@pytest.mark.parametrize("diagnostic,refused", [
    ("nc: connectx to 127.0.0.1 port 10808 (tcp) failed: Connection refused", True),
    ("nc: connect to 127.0.0.1 port 10808 (tcp) failed: Connection refused", True),
    ("nc: connectx to 127.0.0.1 port 10809 (tcp) failed: Connection refused", False),
    ("ssh: connect to host private.invalid port 22: Connection refused", False),
    ("user@private.invalid: Permission denied (publickey).", False),
])
def test_status_explicit_ao_proxy_refusal(tmp_path, capsys, diagnostic, refused):
    snapshot = tmp_path / "ao-effective"
    snapshot.write_text("host private.invalid\nhostname private.invalid\nport 22\n"
                        "proxycommand /usr/bin/nc -x 127.0.0.1:10808 -X 5 %h %p\n")
    stderr = tmp_path / "ao-stderr"
    stderr.write_text(f"private.invalid\n{diagnostic}\n")
    rc = srouter.main(["ssh", "status", "--ssh-g", str(snapshot), "--ssh-stderr", str(stderr),
                       "--route-interface", "ipsec0", "--xray-config", str(tmp_path / "absent")])
    captured = capsys.readouterr()
    assert rc == 0 and "задан SOCKS5 srouter" in captured.out
    assert ("отказ подключения к локальному SOCKS5" in captured.out) == refused
    assert "выход Xray не подтверждён" in captured.out
    for sensitive in ("private.invalid", "/usr/bin/nc", "ipsec0", diagnostic):
        assert sensitive not in captured.out + captured.err


@pytest.mark.parametrize("command,diagnostic,category", [
    ("none", "ssh: connect to host private.invalid port 22: Connection refused",
     "отказе подключения к указанной цели"),
    ("none", "ssh: connect to host private.invalid port 22: Operation timed out",
     "таймауте подключения к указанной цели"),
    ("/usr/bin/nc -x 127.0.0.1:10808 -X 5 %h %p",
     "kex_exchange_identification: Connection closed by remote host\nConnection closed by UNKNOWN port 65535",
     "закрыто на этапе SSH identification"),
    ("none", "kex_exchange_identification: read: Connection reset by peer",
     "сброшено на этапе SSH identification"),
    ("none", "Host key verification failed.", "не подтвердил ключ хоста"),
    ("none", "private@private.invalid: Permission denied (publickey).",
     "отказе аутентификации"),
    ("none", "ssh: connect to host another.invalid port 22: Connection refused",
     "доступность по stderr неизвестна"),
    ("none", "ssh: connect to host private.invalid port 23: Connection refused",
     "доступность по stderr неизвестна"),
    ("none", "nc: connect to 127.0.0.1 port 10808 (tcp) failed: Connection refused",
     "доступность по stderr неизвестна"),
    ("/usr/bin/nc -x 127.0.0.1:10808 -X 5 %h %p",
     "nc: connect to 127.0.0.1 port 10808 (tcp) failed: Connection refused\nkex_exchange_identification: Connection closed by remote host",
     "отказ подключения к локальному SOCKS5"),
    ("none", "Host key verification failed.\nprivate@private.invalid: Permission denied (publickey).",
     "неоднозначный stderr"),
    ("none", "TCP connection succeeded", "доступность по stderr неизвестна"),
])
def test_status_distinguishes_saved_ssh_failure(tmp_path, capsys, command, diagnostic, category):
    snapshot = tmp_path / "effective"
    snapshot.write_text("host private.invalid\nhostname private.invalid\nport 22\n"
                        f"proxycommand {command}\n")
    stderr = tmp_path / "stderr"
    stderr.write_text(diagnostic + "\n")
    rc = srouter.main(["ssh", "status", "--ssh-g", str(snapshot), "--ssh-stderr", str(stderr),
                       "--route-interface", "ipsec0", "--xray-config", str(tmp_path / "absent")])
    captured = capsys.readouterr()
    assert rc == 0 and category in captured.out
    assert "private.invalid" not in captured.out + captured.err
    assert "another.invalid" not in captured.out + captured.err
    assert diagnostic not in captured.out + captured.err
    assert "SSH успеш" not in captured.out
    if command == "none":
        assert "системный маршрут через VPN (ipsec0)" in captured.out
    else:
        assert "выход Xray не подтверждён" in captured.out


@pytest.mark.parametrize("extra,diagnostic,category", [
    ("", "ssh: connect to host another.invalid port 22: Connection refused\nHost key verification failed.",
     "неоднозначный stderr"),
    ("", "ssh: connect to host private.invalid port 23: Connection refused\n"
         "ssh: connect to host private.invalid port 22: Operation timed out",
     "неоднозначный stderr"),
    ("", "another@private.invalid: Permission denied (publickey).",
     "параметры попытки не совпадают"),
    ("proxyjump jump.invalid\n", "Host key verification failed.",
     "не установлено, относится ли это к конечному хосту"),
    ("proxyjump jump.invalid\n", "kex_exchange_identification: Connection closed by remote host",
     "не установлено, относится ли это к конечному хосту"),
    ("proxycommand helper %h %p\n", "Host key verification failed.",
     "не установлено, относится ли это к конечному хосту"),
    ("", "fixture@private.invalid: Permission denied (publickey).",
     "отказе аутентификации"),
])
def test_status_refuses_mixed_target_identity_and_unknown_jump(tmp_path, capsys, extra, diagnostic, category):
    snapshot = tmp_path / "effective"
    snapshot.write_text("host private.invalid\nhostname private.invalid\nport 22\nuser fixture\n" + extra)
    stderr = tmp_path / "stderr"
    stderr.write_text(diagnostic + "\n")
    rc = srouter.main(["ssh", "status", "--ssh-g", str(snapshot), "--ssh-stderr", str(stderr),
                       "--route-interface", "ipsec0", "--xray-config", str(tmp_path / "absent")])
    captured = capsys.readouterr()
    assert rc == 0 and category in captured.out
    for private in ("private.invalid", "another.invalid", "jump.invalid", "fixture@", diagnostic):
        assert private not in captured.out + captured.err
    if "неоднозначный" in category:
        assert "ключ хоста" not in captured.out
        assert "таймауте подключения" not in captured.out
    if "параметры попытки" in category:
        assert "отказе аутентификации" not in captured.out
