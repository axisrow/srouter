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
# Chromium признаёт префиксом и «--», и «-» и обрезает пробелы с обеих сторон аргумента
# (base/command_line.cc), последний дубль switch побеждает: все эти формы переключают маршрут.
ROUTE_FLAG_PREFIXES = ("--", "-", " --")
ROUTE_FLAG_SUFFIXES = ("", " ", "\t", "\r")
ROUTE_FLAGS = (("proxy-server", "=direct://"), ("proxy-bypass-list", "=*"), ("proxy-pac-url", "=x"),
               ("no-proxy-server", ""), ("proxy-auto-detect", ""))


def _listen(family, host):
    """Слушающий сокет на loopback → (sock, port). Адреса нет в этой среде (IPv6 выключен) — skip."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.bind((host, 0))
    except OSError as exc:
        sock.close()
        pytest.skip(f"loopback {host} недоступен: {exc}")
    sock.listen(8)
    return sock, sock.getsockname()[1]


def _launcher(tmp_path, proxy_url, *, second_bundle=False):
    """(launch, marker): шаблон с фиктивным ChatGPT.app и заглушкой open; nc и порт настоящие."""
    contents = tmp_path / "ChatGPT.app/Contents"
    exe = contents / "MacOS/ChatGPT"
    exe.parent.mkdir(parents=True)
    exe.touch(mode=0o755)
    (contents / "Info.plist").write_bytes(plistlib.dumps(
        {"CFBundleIdentifier": "test.srouter", "CFBundleExecutable": "ChatGPT"}))
    second = tmp_path / "Codex.app"
    if second_bundle:
        second_exe = second / "Contents" / "MacOS" / "Codex"
        second_exe.parent.mkdir(parents=True)
        second_exe.touch(mode=0o755)
        (second / "Contents" / "Info.plist").write_bytes(plistlib.dumps(
            {"CFBundleIdentifier": "test.second", "CFBundleExecutable": "Codex"}))
    marker = tmp_path / "opened"
    fake_open = tmp_path / "open"
    fake_open.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{marker}"\n')
    fake_open.chmod(0o755)

    template = (TEMPLATE.read_text()
                .replace("/Applications/ChatGPT.app", str(contents.parent))
                .replace("/Applications/Codex.app", str(second))
                .replace("/usr/bin/pgrep", "/usr/bin/false")
                .replace("/usr/bin/open", f'"{fake_open}"')
                .replace("/tmp/codex-app-proxy.log", str(tmp_path / "wrapper.log")))
    assert "/usr/bin/open" not in template
    script = tmp_path / "codex-app-proxy"
    script.write_text(codex_wrappers._render_codex_wrapper(template, proxy_url))

    def launch(*args):
        return subprocess.run(["/bin/zsh", "-f", str(script), *args], timeout=15, capture_output=True,
                              text=True, check=False)
    return launch, marker


@pytest.mark.parametrize("state", ["closed", "bound-without-listen"])
def test_managed_launch_refuses_before_open_without_listener(tmp_path, state):
    """Прокси не слушает (xray не запущен; порт занят без listen) → отказ до open: rc 1, stderr
    объясняет причину, stdout пуст, open не вызван. Отказ записан в лог (запуск из Dock не имеет
    stderr), строка Starting не писалась."""
    holder = socket.socket()
    holder.bind(("127.0.0.1", 0))
    port = holder.getsockname()[1]
    if state == "closed":
        holder.close()
    launch, marker = _launcher(tmp_path, f"socks5h://127.0.0.1:{port}")
    result = launch()
    holder.close()
    assert result.returncode == 1, (result.returncode, result.stdout, result.stderr)
    assert "локальный прокси недоступен" in result.stderr, result.stderr
    assert result.stdout == ""
    assert not marker.exists()
    log = (tmp_path / "wrapper.log").read_text()
    assert "127.0.0.1:" in log and "локальный прокси недоступен" in log, log
    assert "Starting" not in log


@pytest.mark.parametrize("family,bind_host,url_host", [
    (socket.AF_INET, "127.0.0.1", "127.0.0.1"),
    # localhost при слушателе только на IPv4 (как xray): nc перебирает адреса, ложного отказа нет.
    (socket.AF_INET, "127.0.0.1", "localhost"),
    (socket.AF_INET6, "::1", "[::1]"),
])
def test_managed_launch_passes_with_listener(tmp_path, family, bind_host, url_host):
    """Живой вход на любом разрешенном валидатором хосте → запуск: rc 0, три формы одного входа."""
    sock, port = _listen(family, bind_host)
    launch, marker = _launcher(tmp_path, f"socks5h://{url_host}:{port}")
    result = launch("--test-flag")
    sock.close()
    assert result.returncode == 0, result.stderr
    assert "маршрут не проверен" in result.stdout
    args = marker.read_text().splitlines()
    assert f"--proxy-server=socks5://{url_host}:{port}" in args
    assert f"HTTPS_PROXY=http://{url_host}:{port}" in args
    assert f"ALL_PROXY=socks5h://{url_host}:{port}" in args
    assert "NODE_USE_ENV_PROXY=1" in args
    assert args[-1] == "--test-flag"


def test_managed_launch_rejects_route_override_flags(tmp_path):
    """Флаги маршрута Chromium отклоняются до open (rc 2) во всех формах, которые он разбирает,
    включая пробелы с обеих сторон аргумента; похожие имена и аргумент без тире — не switch,
    запуск проходит."""
    sock, port = _listen(socket.AF_INET, "127.0.0.1")
    launch, marker = _launcher(tmp_path, f"socks5h://127.0.0.1:{port}")
    overrides = [f"{prefix}{flag}{value}{suffix}" for suffix in ROUTE_FLAG_SUFFIXES
                 for flag, value in ROUTE_FLAGS for prefix in ROUTE_FLAG_PREFIXES]
    for arg in overrides:
        result = launch(arg)
        assert (result.returncode, marker.exists()) == (2, False), (arg, result.stdout, result.stderr)
        assert "нельзя переопределять маршрут" in result.stderr, (arg, result.stderr)
        assert result.stdout == ""
    # Пробел внутри («--proxy-server =x») Chromium не вырезает: имя switch с хвостом — другой ключ.
    lookalikes = ("--test-flag", "--enable-features=proxy-server", "--foo-proxy-server=1", "proxy-server",
                  "--proxy-server =x")
    assert launch(*lookalikes).returncode == 0
    assert marker.read_text().splitlines()[-len(lookalikes):] == list(lookalikes)
    sock.close()


def test_ipv6_listener_is_rendered_without_url_brackets():
    script = codex_wrappers._render_codex_wrapper(TEMPLATE.read_text(), "socks5h://[::1]:23456")
    assert '/usr/bin/nc -z -G 3 "::1" "23456"' in script
    assert 'CHROMIUM_PROXY_URL="socks5://[::1]:23456"' in script


@pytest.mark.parametrize("invalid", ["directory", "traversal", "nonstring-id", "blank-id"])
def test_managed_launch_skips_invalid_first_bundle(tmp_path, invalid):
    sock, port = _listen(socket.AF_INET, "127.0.0.1")
    try:
        launch, marker = _launcher(tmp_path, f"socks5h://127.0.0.1:{port}", second_bundle=True)
        contents = tmp_path / "ChatGPT.app" / "Contents"
        info = {"CFBundleIdentifier": "test.srouter", "CFBundleExecutable": "ChatGPT"}
        exe = contents / "MacOS" / "ChatGPT"
        if invalid == "directory":
            exe.unlink()
            exe.mkdir()
        elif invalid == "traversal":
            info["CFBundleExecutable"] = "../outside"
            (contents / "outside").touch(mode=0o755)
        elif invalid == "nonstring-id":
            info["CFBundleIdentifier"] = 123
        else:
            info["CFBundleIdentifier"] = " \t"
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        result = launch()
        assert result.returncode == 0, result.stderr
        assert marker.read_text().splitlines()[:2] == ["-a", str(tmp_path / "Codex.app")]
    finally:
        sock.close()
