import pytest

import isolate_firewall
import privileged_ops as ops
import srouter_cli as cli
import srouter_privileged
from test_srouter_install_cmd import _stub_cmd_install_internals
from test_srouter_uninstall_cmd import _stub_cmd_uninstall_internals


@pytest.mark.parametrize("command", ["install", "uninstall"])
@pytest.mark.parametrize("failure", ["cancel", "expire", None])
def test_one_terminal_authorization(monkeypatch, command, failure):
    if command == "install":
        _stub_cmd_install_internals(monkeypatch)
    else:
        _stub_cmd_uninstall_internals(monkeypatch, env_ok=True)
    calls = []

    def execute(cmd, timeout):
        calls.append(cmd)
        assert cmd[0] != ops.OSASCRIPT
        rc = int((failure == "cancel" and cmd == [ops.SUDO, "-v"]) or
                 (failure == "expire" and len(calls) >= 4))
        return {"rc": rc, "err": "", "out": "", "timeout": False}

    runner = srouter_privileged.make_privileged_runner(execute)
    runner.terminal_auth = True
    monkeypatch.setattr(cli, "run", execute)
    monkeypatch.setattr(cli, "make_privileged_runner", lambda run: runner)

    def apply(**kwargs):
        run = kwargs["runner"]
        run([ops.BREW, "install", "xray"], 20)
        run([ops.SUDO, ops.BREW, "services", "start", "dnsmasq"], 20)
        run([ops.NETWORKSETUP, "-setdnsservers", "Wi-Fi", "127.0.0.1"], 10)
        isolate_firewall._admin_run("true")
        return {"ok": True}

    monkeypatch.setattr(cli, "apply_" + command, apply)
    assert cli.main([command, "-y"]) == (2 if failure else 0)
    assert calls.count([ops.SUDO, "-v"]) == 1
    assert calls[-1] == [ops.SUDO, "-k"]
    assert ops.terminal_admin.get() is None
    if failure == "cancel":
        assert len(calls) == 2
    else:
        assert calls[2] == [ops.BREW, "install", "xray"]
        assert calls[3] == [ops.SUDO, "-n", "--", ops.BREW, "services", "start", "dnsmasq"]
        assert all(cmd[:2] == [ops.SUDO, "-n"] for cmd in calls[3:-1])
        if failure:
            assert len(calls) == 6
        else:
            assert calls[4][3] == ops.NETWORKSETUP
            assert calls[5][3:] == ["/bin/sh", "-c", "true"]


@pytest.mark.parametrize("protected", ["state", "physical", "late"])
def test_protected_uninstall_refuses_before_teardown_or_ticket(monkeypatch, tmp_path, capsys, protected):
    from pathlib import Path
    from types import SimpleNamespace

    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True)
    state_path = (tmp_path / "fake.json" if protected in ("state", "late") else
                  Path(cli.__file__).resolve().parent / "srouter.local.json")
    monkeypatch.setattr(cli, "_env_from_args", lambda args: SimpleNamespace(state_path=state_path))
    monkeypatch.setattr(cli, "InstallEnv", SimpleNamespace)
    checks = []

    def state_protected(path):
        checks.append(path)
        return protected == "state" or (protected == "late" and len(checks) > 1)

    monkeypatch.setattr(cli.privoxy_system, "state_protected", state_protected)
    monkeypatch.setattr(cli.privoxy_system, "protection_present", lambda: protected == "physical")

    def untouched(*args, **kwargs):
        pytest.fail("protected uninstall must not authorize or mutate before separate unprotect")

    calls = []

    def execute(cmd, timeout):
        if protected != "late":
            untouched()
        assert cmd in ([ops.SUDO, "-v"], [ops.SUDO, "-n", "-v"], [ops.SUDO, "-k"])
        calls.append(cmd)
        return {"rc": 0, "err": "", "out": "", "timeout": False}

    runner = srouter_privileged.make_privileged_runner(execute)
    runner.terminal_auth = True
    monkeypatch.setattr(cli, "make_privileged_runner", lambda run: runner)
    monkeypatch.setattr(cli, "run", execute)
    monkeypatch.setattr(cli, "stop_uninstall_agents", untouched)
    monkeypatch.setattr(cli, "_remove_optional_features", untouched)
    monkeypatch.setattr(cli.privoxy_system, "unprotect", untouched)
    monkeypatch.setattr(cli, "apply_uninstall", untouched)
    assert cli.main(["uninstall", "-y"]) == 2
    assert "srouter privoxy unprotect" in capsys.readouterr().err
    assert calls == ([[ops.SUDO, "-v"], [ops.SUDO, "-n", "-v"], [ops.SUDO, "-k"]]
                     if protected == "late" else [])
    assert ops.terminal_admin.get() is None
