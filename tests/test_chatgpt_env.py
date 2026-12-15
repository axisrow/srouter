"""#468. Блок ~/.zshrc для запроса окружения ChatGPT.app."""
import os
from pathlib import Path
import subprocess

import pytest

import codex_wrappers as wrappers
import srouter_cli
from test_srouter_uninstall_cmd import _args, _stub_cmd_uninstall_internals


@pytest.fixture
def zshrc(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    return tmp_path / ".zshrc"


def command(action):
    return srouter_cli.main(["wrappers", "chatgpt-env", action])


@pytest.mark.parametrize("original", [None, b"", b"# user", b"# user\n\n", b"# user  \r\n"])
def test_install_status_and_rollback(zshrc, original):
    if original is not None:
        zshrc.write_bytes(original)
        zshrc.chmod(0o600)
    assert command("status") == 0
    assert command("install") == 0
    first = zshrc.stat()
    assert command("install") == command("status") == 0
    assert zshrc.stat().st_ino == first.st_ino
    assert first.st_mode & 0o777 == 0o600
    assert zshrc.read_text().count(wrappers.CHATGPT_ENV_BEGIN) == 1
    backups = list(zshrc.parent.glob(".zshrc.srouter-backup-*"))
    assert [p.read_bytes() for p in backups] == ([] if original is None else [original])
    assert command("uninstall") == command("uninstall") == 0
    assert (zshrc.read_bytes() if zshrc.exists() else None) == original


def test_removal_preserves_later_edits_and_cli(zshrc):
    original = wrappers._CODEX_FUNC_BLOCK + "\n"
    zshrc.write_text(original)
    assert command("install") == 0
    zshrc.write_text(zshrc.read_text() + "export CUSTOM=unchanged\n")
    assert command("uninstall") == 0
    assert zshrc.read_text() == original + "export CUSTOM=unchanged\n"


@pytest.mark.parametrize("damaged", [wrappers.CHATGPT_ENV_BEGIN, wrappers._CHATGPT_ENV_BLOCK * 2,
                                     wrappers._CHATGPT_ENV_BLOCK.replace("fi\n", "custom\nfi\n")])
def test_no_overwrite_of_unrecognized_block(zshrc, damaged):
    zshrc.write_text(damaged)
    for action in ("install", "status", "uninstall"):
        assert command(action) == 1
        assert zshrc.read_text() == damaged


def test_refuse_symlink_and_backup_failure(zshrc, monkeypatch):
    target = zshrc.parent / "config"
    target.write_text("# user\n")
    zshrc.symlink_to(target)
    assert command("install") == 1
    assert zshrc.is_symlink() and target.read_text() == "# user\n"
    zshrc.unlink()
    zshrc.write_text("# user\n")
    monkeypatch.setattr(wrappers, "_backup_and_rotate", lambda *a: "")
    assert command("install") == 1
    assert zshrc.read_text() == "# user\n"


def test_install_refuses_unadaptable_proxy_scheme(zshrc, monkeypatch):
    # dashboard_common сменил scheme: replace промахнулся, HTTP_PROXY получил socks5:// —
    # Node его не примет. Install обязан отказать, а не молча ставить инертный блок.
    drifted = "socks5://127.0.0.1:10808"
    monkeypatch.setattr(wrappers, "_CODEX_PROXY_URL", drifted)
    monkeypatch.setattr(wrappers, "_CHATGPT_HTTP", drifted)
    assert command("install") == 1
    assert not zshrc.exists()
    assert command("status") == 0
    assert not zshrc.exists()


def test_install_keeps_concurrent_edits(zshrc, monkeypatch):
    zshrc.write_text("# user\n")

    def edit(path, env):
        path.write_text("# saved during backup\n")
        return "backup"

    monkeypatch.setattr(wrappers, "_backup_and_rotate", edit)
    assert command("install") == 1
    assert zshrc.read_text() == "# saved during backup\n"


def test_full_uninstall_removes_opt_in_and_reports_damage(zshrc, monkeypatch):
    assert command("install") == 0
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True)
    monkeypatch.setattr(srouter_cli, "chatgpt_env", wrappers.chatgpt_env)
    assert srouter_cli.cmd_uninstall(_args()) == 0
    assert not zshrc.exists()
    zshrc.write_text(wrappers.CHATGPT_ENV_END)
    assert srouter_cli.cmd_uninstall(_args()) == 2
    assert zshrc.read_text() == wrappers.CHATGPT_ENV_END


@pytest.mark.skipif(not Path("/bin/zsh").is_file(), reason="нужен zsh")
def test_only_chatgpt_parent_and_exact_env_request(zshrc):
    assert command("install") == 0
    # Подменяем только ps в тестовом файле. Команду запроса исполняет настоящий zsh.
    stub = zshrc.parent / "ps"
    stub.write_text('#!/bin/sh\n[ "$*" = "-p $PPID_FOR_TEST -o comm=" ] && echo "$PARENT_FOR_TEST"\n')
    stub.chmod(0o700)
    zshrc.write_text(zshrc.read_text().replace("/bin/ps", f'"{stub}"'))
    app = "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"
    delimiter = r"printf '\0%s\0' '_SHELL_ENV_DELIMITER_'"
    request = f"{delimiter}; command env -0 || exit; {delimiter}; exit"

    def shell(parent=app, flag="1", query=request):
        env = dict(HOME=str(zshrc.parent), ZDOTDIR=str(zshrc.parent), PATH="/usr/bin:/bin",
                   CODEX_SHELL=flag, PPID_FOR_TEST=str(os.getpid()), PARENT_FOR_TEST=parent,
                   https_proxy="untouched", NO_PROXY="*")
        result = subprocess.run(["/bin/zsh", "-ilc", query], env=env, capture_output=True, timeout=15, check=True)
        return dict(pair.split("=", 1) for pair in result.stdout.decode().split("\0") if "=" in pair)

    values = shell()
    assert values["NODE_USE_ENV_PROXY"] == "1"
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        assert values[name] == "http://127.0.0.1:10808"
    assert values["NO_PROXY"] == values["no_proxy"] == wrappers.CODEX_NO_PROXY_LOOPBACK
    for other in (shell(flag="0"), shell(query="command env -0"), shell(parent=app + " Helper"),
                  shell(parent="/usr/local/bin/codex"), shell(parent="ao"), shell(parent="Claude")):
        assert "NODE_USE_ENV_PROXY" not in other and "HTTP_PROXY" not in other
        assert other["https_proxy"] == "untouched" and other["NO_PROXY"] == "*"
