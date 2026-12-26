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
