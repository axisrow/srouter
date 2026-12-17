"""Исполняем настоящий шаблон только с фиктивным приложением и заглушкой open."""
import plistlib
from pathlib import Path
import socket
import subprocess
import sys

import pytest

import codex_wrappers


pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="Нужны macOS plutil и nc")
TEMPLATE = Path(__file__).resolve().parents[2] / "launchagents/srouter-codex-app-proxy-wrapper.sh"


def test_managed_launch_requires_configured_listener(tmp_path):
    contents = tmp_path / "ChatGPT.app/Contents"
    exe = contents / "MacOS/ChatGPT"
    exe.parent.mkdir(parents=True)
    exe.touch(mode=0o755)
    (contents / "Info.plist").write_bytes(plistlib.dumps(
        {"CFBundleIdentifier": "test.srouter", "CFBundleExecutable": "ChatGPT"}))
    marker = tmp_path / "opened"
    fake_open = tmp_path / "open"
    fake_open.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{marker}"\n')
    fake_open.chmod(0o755)

    template = (TEMPLATE.read_text()
                .replace("/Applications/ChatGPT.app", str(contents.parent))
                .replace("/Applications/Codex.app", str(tmp_path / "missing.app"))
                .replace("/usr/bin/pgrep", "/usr/bin/false")
                .replace("/usr/bin/open", f'"{fake_open}"')
                .replace("/tmp/codex-app-proxy.log", str(tmp_path / "wrapper.log")))
    assert "/usr/bin/open" not in template

    def launch(*args):
        return subprocess.run(["/bin/zsh", "-f", str(script), *args], timeout=15, capture_output=True,
                              text=True, check=False)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        script = tmp_path / "codex-app-proxy"
        script.write_text(codex_wrappers._render_codex_wrapper(template, f"socks5h://127.0.0.1:{port}"))
        assert launch().returncode == 1
        assert not marker.exists()
        listener.listen()
        for arg in ("--no-proxy-server", "--proxy-server=direct://", "--proxy-bypass-list=*",
                    "--proxy-pac-url", "--proxy-auto-detect"):
            assert launch(arg).returncode == 2
            assert not marker.exists()
        assert launch("--test-flag").returncode == 0
        args = marker.read_text().splitlines()
        assert f"--proxy-server=socks5://127.0.0.1:{port}" in args
        assert f"HTTPS_PROXY=http://127.0.0.1:{port}" in args
        assert f"ALL_PROXY=socks5h://127.0.0.1:{port}" in args
        assert "NODE_USE_ENV_PROXY=1" in args
        assert args[-1] == "--test-flag"


def test_ipv6_listener_is_rendered_without_url_brackets():
    script = codex_wrappers._render_codex_wrapper(TEMPLATE.read_text(), "socks5h://[::1]:23456")
    assert '/usr/bin/nc -z -G 3 "::1" "23456"' in script
    assert 'CHROMIUM_PROXY_URL="socks5://[::1]:23456"' in script
