"""Опциональная проверка локальной сборки AO. Не подключается к рабочему демону."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

import pytest

import ao_proxy


@contextmanager
def _daemon(binary, root):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    run_file = root / "running.json"
    env = {"HOME": str(root), "TMPDIR": str(root), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
           "AO_DATA_DIR": str(root / "state"), "AO_RUN_FILE": str(run_file),
           "AO_TELEMETRY_EVENTS": "off", "AO_VERSION_REFRESH": "off", "AO_PORT": str(port)}
    policy = ('(version 1) (allow default) (deny network-outbound) (deny file-write*) '
              f'(allow file-write* (subpath "{root}") (literal "/dev/null")) '
              f'(deny file-read* (subpath {json.dumps(str(Path.home()))}))')
    with subprocess.Popen(["/usr/bin/sandbox-exec", "-p", policy, str(binary), "daemon"],
                          cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                assert child.poll() is None, f"AO lab exited {child.returncode}"
                try:
                    info = json.loads(run_file.read_text())
                except (OSError, ValueError):
                    info = {}
                if info.get("pid") == child.pid and info.get("port") == port:
                    base = f"http://127.0.0.1:{port}"
                    if ao_proxy.codex_proxy(base_url=base, timeout=1)["ok"]:

                        def _stop() -> None:
                            if child.poll() is None:
                                child.terminate()
                                try:
                                    child.wait(timeout=12)
                                except subprocess.TimeoutExpired:
                                    child.kill()
                                    child.wait(timeout=3)

                        yield SimpleNamespace(base=base, stop=_stop)
                        return
                time.sleep(0.1)
            pytest.fail("AO lab readiness timeout")
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)


@pytest.mark.skipif(sys.platform != "darwin" or not os.getenv("SROUTER_AO_LAB_BINARY"),
                    reason="Нужна отдельная сборка AO в /private/tmp")
def test_codex_setting_persists_without_changing_scm():
    binary = Path(os.environ["SROUTER_AO_LAB_BINARY"]).resolve(strict=True)
    assert Path("/private/tmp") in binary.parents and binary.name == "ao"
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="ao-test-") as directory:
        root = Path(directory)
        with _daemon(binary, root) as lab:
            base = lab.base
            assert ao_proxy.codex_proxy(base_url=base)["status"] == "unset"
            assert ao_proxy.codex_proxy("sync", base_url=base)["changed"]
            assert not ao_proxy.codex_proxy("sync", base_url=base)["changed"]
            assert ao_proxy._current_scm_proxy(base, 1) == ("", "")
            # Потеря связи: живой демон останавливается — ручка не бросает и not_running.
            lab.stop()
            assert ao_proxy.codex_proxy(base_url=base) == {"ok": False, "status": "not_running"}
            assert ao_proxy.codex_proxy("sync", base_url=base) == \
                {"ok": False, "status": "not_running"}
        with _daemon(binary, root) as lab:
            base = lab.base
            # Новая сессия: настройка пережила рестарт демона; SCM по-прежнему не тронут.
            assert ao_proxy.codex_proxy(base_url=base)["status"] == "configured"
            assert ao_proxy.codex_proxy("clear", base_url=base)["changed"]
            assert ao_proxy.codex_proxy(base_url=base)["status"] == "unset"
            assert ao_proxy._current_scm_proxy(base, 1) == ("", "")
