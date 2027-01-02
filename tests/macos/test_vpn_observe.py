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
            dict(pid=pid, protocol="tcp", peer="2001:db8::1", port=443, path="direct", state="SYN_SENT")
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


def test_partial_tcp_recheck_counts_only_matching_observations(monkeypatch):
    conn = dict(pid="201", protocol="tcp", peer="2001:db8::1", port=443, path="direct", state="ESTABLISHED")
    udp = dict(pid="202", protocol="udp", peer="2001:db8::1", port=443, path="direct", state="UDP")
    obs = SimpleNamespace(processes={"201": {"profile": "chromium"}, "202": {"profile": "desktop"}},
                          connections=[conn, conn, udp], roles_confirmed=True, partial=True, error="",
                          app_proxy_flag=False)
    line = "Helper 201 user 3u IPv6 TCP [::1]:50123->[2001:db8::1]:443 (ESTABLISHED)\n"
    result = dict(rc=0, out=line + line.replace("201 ", "202 ") + line.replace(":443 ", ":80 ")
                  + line.replace("ESTABLISHED", "SYN_SENT") + line.replace("::1]:443", "::2]:443"))
    calls = []

    def run(cmd, timeout):
        calls.append(cmd)
        return result

    monkeypatch.setattr(watch.sys_probe, "run", run)
    unknown = {"status": "unknown"}
    row = watch.sample(unknown, unknown, obs)
    assert calls == [["/usr/sbin/lsof", "-nP", "-a", "-p", "201", "-iTCP"]]
    assert row["partial"] and row["tcp"] == {"chromium/v6/direct/ESTABLISHED": 2}
    assert row["rechecked_tcp"] == {"chromium/v6/direct/ESTABLISHED": 1}
    assert "2001:" not in json.dumps(row) and "201" not in json.dumps(row)
    result["rc"] = 1
    assert not watch.sample(unknown, unknown, obs)["rechecked_tcp"]
    result.update(rc=0, timeout=True)
    assert not watch.sample(unknown, unknown, obs)["rechecked_tcp"]
    result.update(timeout=False)
    obs.error = "timeout lsof"
    assert watch.sample(unknown, unknown, obs)["rechecked_tcp"] == {"chromium/v6/direct/ESTABLISHED": 1}
    obs.roles_confirmed = False
    assert not watch.sample(unknown, unknown, obs)["rechecked_tcp"]
    assert len(calls) == 4


@pytest.mark.parametrize("attribute", ["partial", "roles_confirmed"])
def test_complete_or_unconfirmed_snapshot_is_not_rechecked(monkeypatch, attribute):
    """Полный снимок в повторе не нуждается, неподтверждённые роли повтор не спасёт: lsof не вызывается."""
    obs = SimpleNamespace(processes={"301": {"profile": "desktop"}}, error="", app_proxy_flag=False,
                          roles_confirmed=True, partial=True,
                          connections=[dict(pid="301", protocol="tcp", peer="198.51.100.1", port=443,
                                            path="direct", state="SYN_SENT")])
    setattr(obs, attribute, False)
    monkeypatch.setattr(watch.sys_probe, "run", lambda cmd, timeout: pytest.fail(f"лишний повтор: {cmd}"))
    row = watch.sample({"status": "unknown"}, {"status": "unknown"}, obs)
    assert row["tcp"] == {"desktop/v4/direct/SYN_SENT": 1} and not row["rechecked_tcp"]


def test_monitor_refuses_physical_mac(monkeypatch):
    monkeypatch.setattr(watch.sys, "argv", ["vpn_observe.py"])
    monkeypatch.setattr(watch.sys, "platform", "darwin")
    monkeypatch.setenv("SROUTER_VM_ACCEPTANCE", "1")
    monkeypatch.setattr(watch.sys_probe, "run", lambda *_: {"rc": 0, "out": "MacBookPro"})
    with pytest.raises(SystemExit, match="виртуальную"):
        watch.main()


def test_monitor_samples_vm_without_inventing_data(monkeypatch, capsys):
    """Позитивная ветка main(): гость подтверждён → цикл печатает JSON-строки и завершается без
    падения, даже если программ гостя нет — данные не выдумываются (effective=unknown, saved=null).
    #487: инструмент гостя не стартовал (rc=None без таймаута) — выборка помечена partial,
    а не выглядит полной и пустой."""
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
    assert row["partial"], "ps не стартовал — это сбой инструмента, а не «в госте пусто»"
