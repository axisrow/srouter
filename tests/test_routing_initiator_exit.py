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
@pytest.mark.parametrize("interrupt", [False, True])
@pytest.mark.parametrize("fail_first_start", [False, True])
def test_routing_survives_cli_exit(tmp_path, fail_first_start, interrupt):
    root = Path(__file__).resolve().parents[1]
    # Подменяем системные границы до импорта CLI в обоих интерпретаторах.
    (tmp_path / "sitecustomize.py").write_text("""
import sys

def offline(event, args):
    if event == 'socket.connect' or (event == 'subprocess.Popen' and args[0] != sys.executable):
        raise AssertionError(event)

sys.addaudithook(offline)
import atexit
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
    with subprocess.Popen(cmd, cwd=tmp_path, start_new_session=True, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as cli:
        try:
            wait_for(tmp_path / "stopped")
            assert not up.exists()
            if interrupt:
                os.killpg(cli.pid, signal.SIGKILL)
                assert cli.wait(timeout=5) == -signal.SIGKILL
        finally:
            (tmp_path / "resume").touch()
        out, err = cli.communicate(timeout=5)
        if not interrupt:
            assert cli.returncode == (2 if fail_first_start else 0)
            assert "restart_failed:test" in err if fail_first_start else "new.example" in out
    wait_for(tmp_path / "finished")
    assert up.exists()
    if fail_first_start:
        assert (config.read_bytes(), state.read_bytes()) == before
    else:
        domains = json.loads(config.read_text())["routing"]["rules"][0]["domain"]
        assert "domain:new.example" in domains
        assert json.loads(state.read_text())["routing"]["active"] == domains
