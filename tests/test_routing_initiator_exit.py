"""#539: обрыв CLI после stop, без Homebrew и живых портов."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest


@pytest.mark.skipif(os.name != "posix", reason="POSIX sessions and flock")
@pytest.mark.parametrize(("interrupt", "fail_first_start"), [
    (False, False), (False, True), ("cli", False), ("cli", True), ("worker", False),
])
def test_routing_survives_cli_exit(tmp_path, fail_first_start, interrupt, monkeypatch, capsys):
    root = Path(__file__).resolve().parents[1]
    # Подменяем системные границы до импорта CLI в обоих интерпретаторах.
    (tmp_path / "sitecustomize.py").write_text("""
import sys

def offline(event, args):
    if event == 'socket.connect' or (event == 'subprocess.Popen' and args[0] != sys.executable):
        raise AssertionError(event)

sys.addaudithook(offline)
import atexit
import os
import signal
import sys_probe
import ao_proxy
from pathlib import Path
import time

def port_open(*args):
    return Path('up').exists()

def run(cmd, timeout):
    assert cmd[1:] in (['services', 'stop', 'xray'], ['services', 'start', 'xray'])
    if cmd[2] == 'stop':
        Path('up').unlink(missing_ok=True)
        atexit.register(Path('finished').touch)
        Path('stopped').touch()
        deadline = time.monotonic() + 10
        while not Path('resume').exists():
            assert time.monotonic() < deadline
            time.sleep(0.01)
        if Path('kill_worker').exists():
            os.kill(os.getpid(), signal.SIGKILL)
    elif Path('fail_once').exists():
        Path('fail_once').unlink()
        return {'rc': 1, 'err': 'test'}
    else:
        Path('up').touch()
    return {'rc': 0}

sys_probe.run = run
sys_probe.port_open = port_open
ao_proxy.sync = lambda: {'ok': True}
""")
    config = tmp_path / "config.json"
    state = tmp_path / "state.json"
    rule = {"type": "field", "outboundTag": "reality-out", "_srouter_managed": True,
            "domain": ["domain:old.example"]}
    config.write_text(json.dumps({"routing": {"rules": [rule]}}))
    state.write_text('{"nodes": []}')
    before = config.read_bytes(), state.read_bytes()
    up = tmp_path / "up"
    up.touch()
    if fail_first_start:
        (tmp_path / "fail_once").touch()

    def wait_for(path):
        deadline = time.monotonic() + 5
        while not path.exists():
            assert time.monotonic() < deadline, path.name
            time.sleep(0.01)

    cmd = [sys.executable, str(root / "srouter.py"), "routing", "add-domain", "new.example",
           "--xray-config", str(config), "--state", str(state)]
    env = dict(os.environ, HOME=str(tmp_path), PYTHONPATH=os.pathsep.join(map(str, (tmp_path, root))))
    journal = tmp_path / "config.json.srouter-restart"
    if interrupt == "worker":
        (tmp_path / "kill_worker").touch()
        import health
        import srouter_cli

        monkeypatch.setattr(health, "_XRAY_CONFIG_PATH", str(config))
        monkeypatch.setattr(health, "_port_up", lambda port: port != health.XRAY_PORT)
        monkeypatch.setattr(health, "_service_running",
                            lambda label, domain: "not_running" if "xray" in label else "running")
        monkeypatch.setattr(health, "_xray_service_target", lambda: "sh.brew.xray")
        monkeypatch.setattr(health, "_privoxy_service_target", lambda: ("privoxy", "system"))
        monkeypatch.setattr(health, "_user_launchagent_plist", lambda label: config)
        monkeypatch.setattr(health, "_launchd_job_snapshot", lambda label: {
            "loaded": False, "plist": {"exists": True}, "error": "Could not find service"})
        monkeypatch.setattr(health, "cached_attribution", lambda: None)
        monkeypatch.setattr(health, "cached_throughput", lambda: None)
        monkeypatch.setattr(health, "check_all", lambda **kw: {"status": "down", "checks": [
            {"name": f"xray ({health.XRAY_PORT})", "ok": False},
            dict(health._local_proxy_up(), name="локальный прокси", ok=False)]})

    with subprocess.Popen(cmd, cwd=tmp_path, start_new_session=True, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as cli:
        try:
            wait_for(tmp_path / "stopped")
            assert not up.exists()
            if interrupt == "worker":
                assert "выполняется" in health._local_proxy_up()["detail"]
            if interrupt == "cli":
                os.killpg(cli.pid, signal.SIGKILL)
                assert cli.wait(timeout=5) == -signal.SIGKILL
        finally:
            (tmp_path / "resume").touch()
        out, err = cli.communicate(timeout=5)
        if not interrupt:
            assert cli.returncode == (2 if fail_first_start else 0)
            assert "restart_failed:test" in err if fail_first_start else "new.example" in out
    if interrupt == "worker":
        assert cli.returncode == 2 and "srouter doctor" in err
        assert not up.exists()
        assert "brew services start xray" in journal.read_text()
        assert srouter_cli.main(["doctor"]) == 1
        report = capsys.readouterr().out
        assert "не завершён" in report and "выгружен" in report
        assert "brew services start xray" in report and "restart xray" not in report
        monkeypatch.setattr(health, "_launchd_job_snapshot", lambda label: {
            "loaded": True, "plist": {"exists": True}, "error": ""})
        assert srouter_cli.main(["doctor"]) == 1
        report = capsys.readouterr().out
        assert "крах" in report and "restart xray" in report and "выгружен" not in report
        # Следующий apply берёт тот же flock и снимает запись после успешного старта.
        (tmp_path / "kill_worker").unlink()
        cmd[4] = "next.example"
        subprocess.run(cmd, cwd=tmp_path, env=env, timeout=5, check=True)
    wait_for(tmp_path / "finished")
    assert not journal.exists()
    assert up.exists()
    if fail_first_start:
        assert (config.read_bytes(), state.read_bytes()) == before
    else:
        domains = json.loads(config.read_text())["routing"]["rules"][0]["domain"]
        assert "domain:new.example" in domains
        assert json.loads(state.read_text())["routing"]["active"] == domains


@pytest.mark.skipif(os.name != "posix", reason="POSIX flock")
@pytest.mark.parametrize("conflict", [False, True])
def test_restart_record_on_failure(tmp_path, conflict):
    import local_state

    config = tmp_path / "config.json"
    state = tmp_path / "state.json"
    record = tmp_path / "config.json.srouter-restart"
    config.write_text(json.dumps({"routing": {"rules": [
        {"type": "field", "outboundTag": "reality-out", "_srouter_managed": True,
         "domain": ["domain:old.example"]}]}}))
    state.write_text('{"nodes": []}')
    before = config.read_bytes(), state.read_bytes()
    if conflict:
        record.write_text("foreign")
    calls = []

    def runner(cmd, timeout):
        calls.append(cmd[-2])
        return {"rc": 1 if cmd[-2] == "start" else 0, "err": "test"}

    result = local_state.routing_apply(["new.example"], config_path=str(config), state_path=state,
                                       runner=runner, port_checker=lambda *args: False)
    assert not result["ok"] and not result["changed"]
    assert (config.read_bytes(), state.read_bytes()) == before
    if conflict:
        assert "restart_record_failed" in result["err"]
        assert not calls and record.read_text() == "foreign"
    else:
        assert "recovery_restart_failed" in result["err"]
        assert calls == ["stop", "start", "stop", "start"]
        assert "brew services start xray" in record.read_text()
