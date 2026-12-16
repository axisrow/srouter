import json
from types import SimpleNamespace

import pytest

import vpn_observe as watch


def test_vpn_samples_separate_roles_and_omit_private_data():
    target = dict(enabled=True, server=watch.control.TARGET_SERVER, port=watch.control.TARGET_PORT)
    saved = dict(status="ok", interface="en0", services=[dict(service="private", socks=target)])
    observed = SimpleNamespace(
        processes={"101": {"profile": "desktop"}, "102": {"profile": "chromium"},
                   "103": {"profile": "desktop-node"}, "104": {"profile": "codex"}},
        connections=[
            dict(pid=pid, protocol="tcp", peer="2001:db8::1", path="direct", state="SYN_SENT")
            for pid in ("101", "102", "103", "104")
        ],
        partial=False, error="", app_proxy_flag=False, roles_confirmed=True,
    )
    before = watch.sample(saved, dict(status="ok", socks=target), observed)
    assert before["vpn_interface"] is False and before["effective"] == "xray"
    assert before["tcp"] == {f"{role}/v6/direct/SYN_SENT": 1 for role in watch.ROLES}
    assert all(s not in json.dumps(before) for s in ("private", "2001:", "101", "codex"))
    saved["interface"] = "utun3"
    observed.partial = observed.app_proxy_flag = True
    observed.connections = []
    during = watch.sample(saved, dict(status="ok", socks={"enabled": False}), observed)
    assert during["vpn_interface"] and during["saved"] == {"xray": 1}
    assert during["effective"] == "off" and not during["tcp"]
    assert during["partial"] and during["explicit_proxy"]
    assert watch.sample(saved, {"status": "unknown"}, observed)["effective"] == "unknown"


def test_monitor_refuses_physical_mac(monkeypatch):
    monkeypatch.setattr(watch.sys, "argv", ["vpn_observe.py"])
    monkeypatch.setattr(watch.sys, "platform", "darwin")
    monkeypatch.setenv("SROUTER_VM_ACCEPTANCE", "1")
    monkeypatch.setattr(watch.sys_probe, "run", lambda *_: {"rc": 0, "out": "MacBookPro"})
    with pytest.raises(SystemExit, match="виртуальную"):
        watch.main()


def test_monitor_samples_vm_without_inventing_data(monkeypatch, capsys):
    """Позитивная ветка main(): гость подтверждён → цикл печатает JSON-строки и завершается без
    падения, даже если программ гостя нет — данные не выдумываются (effective=unknown, saved=null)."""
    monkeypatch.setattr(watch.sys, "argv", ["vpn_observe.py", "--seconds", "1"])
    monkeypatch.setattr(watch.sys, "platform", "darwin")
    monkeypatch.setenv("SROUTER_VM_ACCEPTANCE", "1")
    real_status = watch.control.status

    def missing(cmd, timeout):
        if cmd[0] == "/usr/sbin/sysctl":
            return {"rc": 0, "out": "VirtualMac2,1"}
        return {"rc": None, "out": "", "err": "FileNotFoundError", "timeout": False}

    clock = iter((0.0, 0.0, 1.0))
    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: next(clock), sleep=lambda seconds: None))
    monkeypatch.setattr(watch.sys_probe, "run", missing)
    monkeypatch.setattr(watch.control, "status", lambda: real_status(runner=missing))

    watch.main()
    row, = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert row["effective"] == "unknown" and row["saved"] is None and row["roles"] == []
    assert row["vpn_interface"] is None and row["tcp"] == {} and row["seconds"] == 0.0
