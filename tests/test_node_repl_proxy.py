"""#492: прокси окружения MCP node_repl — источник, диагностика, восстановление, откат.

Все профили искусственные. Раскладка и состав ключей секции захвачены с ChatGPT.app
26.1212.42035 (codex-cli 0.178.0-alpha.5) 2026-12-18; значения и пути обезличены.
Парная живая проверка реальных сборок Codex — tests/macos/test_node_repl_live.py.
"""
import contextlib
import json
import stat
import tomllib
from types import SimpleNamespace

import pytest

import node_repl_proxy as nrp
import proxy_profiles
import proxy_routes
import srouter_cli
from test_proxy_routes import _sample

HTTP = "http://127.0.0.1:10808"
SOCKS = "socks5h://127.0.0.1:10808"
LOOPBACK = "localhost,127.0.0.1,::1"
MANAGED = {
    "HTTP_PROXY": HTTP, "HTTPS_PROXY": HTTP, "ALL_PROXY": SOCKS, "NO_PROXY": LOOPBACK,
    "http_proxy": HTTP, "https_proxy": HTTP, "all_proxy": SOCKS, "no_proxy": LOOPBACK,
    "NODE_USE_ENV_PROXY": "1",
}
LINES = "".join(f'{key} = "{value}"\n' for key, value in MANAGED.items())
# Чужая (корпоративная) настройка всех девяти ключей — ни один не совпадает с нашим.
CORPORATE = (
    'HTTP_PROXY = "http://user:secret@proxy.example:3128"  # офисный\n'
    'HTTPS_PROXY = "http://user:secret@proxy.example:3128"\n'
    'ALL_PROXY = "http://proxy.example:3128"\n'
    'NO_PROXY = "localhost,.corp.example"\n'
    'http_proxy = "http://proxy.example:3128"\n'
    'https_proxy = "http://proxy.example:3128"\n'
    'all_proxy = "http://proxy.example:3128"\n'
    'no_proxy = "localhost,.corp.example"\n'
    'NODE_USE_ENV_PROXY = "true"\n'
)
CORPORATE_SAFE = {
    "HTTP_PROXY": "http://proxy.example:3128", "HTTPS_PROXY": "http://proxy.example:3128",
    "ALL_PROXY": "http://proxy.example:3128", "NO_PROXY": "other",
    "http_proxy": "http://proxy.example:3128", "https_proxy": "http://proxy.example:3128",
    "all_proxy": "http://proxy.example:3128", "no_proxy": "other", "NODE_USE_ENV_PROXY": "other",
}
ENV_HEADER = "[mcp_servers.node_repl.env]\n"
SERVER = ('[mcp_servers.node_repl]\nargs = []\n'
          'command = "/Applications/Example.app/Contents/Resources/cua_node/bin/node_repl"\n'
          'env_vars = ["EXAMPLE_EXECUTOR_ID"]\nstartup_timeout_sec = 120\n\n')
SECTION = SERVER + ENV_HEADER + (
    'NODE_REPL_NODE_PATH = "/Applications/Example.app/Contents/Resources/cua_node/bin/node"\n'
    "NODE_REPL_TRUSTED_SERVICES = '{\"browser\":\"/example/browser-service.mjs\",\"sky\":\"@oai/sky/service\"}'\n"
    'BROWSER_USE_CODEX_APP_VERSION = "0.0.0-example"\n')
HEAD = ('# профиль для теста: раскладка секции захвачена с ChatGPT.app 26.1212.42035, 2026-12-18\n'
        'model = "example-model"\n\n')
TAIL = '\n[notice.model_migrations]\n"example-old" = "example-new"\n'
LEASE_FILE = "config.toml.srouter-proxy-backup.json"
NOTHING = {"ok": True, "changed": False, "removed": [], "restored": [], "kept": []}


@pytest.fixture(autouse=True)
def no_live_processes(monkeypatch):
    # Живой снимок (ps/lsof) не запускаем: команды отвечают пустым выводом — процессов нет.
    monkeypatch.setattr(proxy_routes.sys_probe, "run",
                        lambda cmd, timeout: {"out": "", "timeout": False, "rc": 0})


@pytest.fixture
def profile(tmp_path, monkeypatch):
    monkeypatch.delenv("CODEX_HOME", raising=False)
    config = tmp_path / "codex" / "config.toml"
    config.parent.mkdir()
    config.write_text(HEAD + SECTION + TAIL)
    config.chmod(0o600)
    state = tmp_path / "srouter.local.json"
    state.write_text(json.dumps({"clients": {"chatgpt_app": {"proxy": SOCKS}}}))
    monkeypatch.setenv("SROUTER_STATE_PATH", str(state))
    monkeypatch.setattr(nrp.local_state, "_DEFAULT_PATH", state)  # state_path=None → тот же временный state
    monkeypatch.setenv("SROUTER_CODEX_CONFIG", str(config))
    clock = {"tick": 0}

    def tick():
        clock["tick"] += 1  # у каждого поколения бэкапа своё имя, как при реальных повторных запусках
        return f"2026-12-18T{clock['tick'] // 3600:02d}:{clock['tick'] // 60 % 60:02d}:{clock['tick'] % 60:02d}Z"

    monkeypatch.setattr(nrp, "_now", tick)
    return SimpleNamespace(config=config, state=state)


def env_of(config):
    return tomllib.loads(config.read_text())["mcp_servers"]["node_repl"]["env"]


def backups(profile):
    return sorted(profile.config.parent.glob("config.toml.srouter-backup-*"))


def lease_file(profile):
    return profile.config.parent / LEASE_FILE


def hand_made(body=LINES):
    """Рабочий профиль с записанными руками значениями (по умолчанию — совпадающими с нашими)."""
    return HEAD + SECTION.replace(ENV_HEADER, ENV_HEADER + body) + TAIL


def replaced(key, line):
    """LINES, где строка ключа key заменена на line (чужое значение того же ключа)."""
    return LINES.replace(f'{key} = "{MANAGED[key]}"\n', line)


def command(action, *flags):
    return srouter_cli.main(["node-repl-proxy", action, *flags])


# ---------- источник настройки и формы значений ----------

def test_managed_forms_come_from_existing_client_setting(profile):
    assert nrp.KEYS == tuple(MANAGED)
    env, entry = nrp.managed_env()
    assert env == MANAGED and entry["source"] == "default" and entry["err"] == ""
    profile.state.write_text(json.dumps({"clients": {"chatgpt_app": {"proxy": "socks5h://127.0.0.1:24680"}}}))
    env, entry = nrp.managed_env()
    assert entry["source"] == "config"
    assert env["HTTP_PROXY"] == env["HTTPS_PROXY"] == env["http_proxy"] == env["https_proxy"] == "http://127.0.0.1:24680"
    assert env["ALL_PROXY"] == env["all_proxy"] == "socks5h://127.0.0.1:24680"
    assert env["NO_PROXY"] == env["no_proxy"] == LOOPBACK and env["NODE_USE_ENV_PROXY"] == "1"
    profile.state.write_text(json.dumps({"clients": {"chatgpt_app": {"proxy": "http://127.0.0.1:8118"}}}))
    env, _ = nrp.managed_env()
    assert env["HTTP_PROXY"] == env["ALL_PROXY"] == "http://127.0.0.1:8118"


def test_profile_source_names_the_setting_and_stays_separate_from_node_service():
    # proxy_profiles — листовой модуль (его импортируют аудит и PolicyLab): строка задана литералом,
    # поэтому сверяем с константами владельца, а не наоборот.
    assert proxy_profiles.source("tool-node_repl") == f"clients.{nrp.CLIENT} · {nrp.TABLE}.env"
    assert proxy_profiles.source("desktop-node") == "clients.chatgpt_app"
    assert proxy_profiles.source("tool-node") == "tool-specific / env"


# ---------- диагностика ----------

def test_status_correct_for_hand_made_values_without_taking_ownership(profile):
    profile.config.write_text(hand_made())
    status = nrp.status()
    assert status["state"] == "managed-on" and status["enabled"] and status["lease"] is False
    assert status["managed"] == list(MANAGED) and status["absent"] == [] and status["foreign"] == {}
    assert status["server"] is True and status["env_table"] is True and status["present"] is True
    assert status["proxy"] == HTTP and status["socks"] == SOCKS and status["source"] == nrp.SOURCE
    assert status["config"] == str(profile.config) and "ChatGPT.app" in status["owner"]
    assert nrp.status(str(profile.config)) == status
    assert profile.config.read_text() == hand_made() and not backups(profile) and not lease_file(profile).exists()


def test_status_absent_distinguishes_missing_file_server_and_env_table(profile):
    status = nrp.status()
    assert status["state"] == "absent" and status["absent"] == list(MANAGED) and status["env_table"] is True
    profile.config.write_text(HEAD + SERVER + TAIL)
    status = nrp.status()
    assert status["state"] == "absent" and status["server"] is True and status["env_table"] is False
    profile.config.write_text(HEAD + TAIL)
    status = nrp.status()
    assert status["state"] == "absent" and status["server"] is False and "ChatGPT.app" in status["detail"]
    profile.config.unlink()
    status = nrp.status()
    assert status["state"] == "absent" and status["present"] is False and status["enabled"] is False


@pytest.mark.parametrize("body,state,absent,foreign", [
    (CORPORATE, "foreign", [], CORPORATE_SAFE),
    ('HTTP_PROXY = ""\n', "foreign", [key for key in MANAGED if key != "HTTP_PROXY"], {"HTTP_PROXY": ""}),
    ("HTTP_PROXY = 8080\n", "foreign", [key for key in MANAGED if key != "HTTP_PROXY"], {"HTTP_PROXY": "other"}),
    (replaced("HTTPS_PROXY", 'HTTPS_PROXY = "http://10.0.0.1:3128"\n'), "mixed", [],
     {"HTTPS_PROXY": "http://10.0.0.1:3128"}),
    (replaced("no_proxy", ""), "mixed", ["no_proxy"], {}),
], ids=["corporate", "empty", "not-a-string", "one-foreign", "one-missing"])
def test_status_foreign_and_partial_are_not_absent(profile, body, state, absent, foreign):
    profile.config.write_text(hand_made(body))
    status = nrp.status()
    assert status["state"] == state and status["absent"] == absent and status["foreign"] == foreign
    assert status["enabled"] is False
    assert "secret" not in json.dumps(status) and "corp" not in json.dumps(status)


@pytest.mark.parametrize("text,detail", [
    (HEAD + SECTION + "[broken\n", "TOML"),
    (HEAD + '[mcp_servers.node_repl]\ncommand = "/usr/bin/true"\nenv = "not a table"\n' + TAIL, "env"),
    (HEAD + '[mcp_servers.node_repl]\ncommand = "/usr/bin/true"\nenv = [{ NODE_USE_ENV_PROXY = "1" }]\n' + TAIL, "env"),
    (HEAD + '[mcp_servers]\nnode_repl = "not a table"\n' + TAIL, "node_repl"),
], ids=["broken-toml", "env-string", "env-array", "server-string"])
def test_status_unknown_for_unreadable_or_malformed(profile, text, detail):
    profile.config.write_text(text)
    status = nrp.status()
    assert status["state"] == "unknown" and status["enabled"] is False and detail in status["detail"]
    assert status["managed"] == [] and status["foreign"] == {}
    assert nrp.restore(force=True)["ok"] is False and nrp.rollback()["ok"] is False
    assert profile.config.read_text() == text and not backups(profile) and not lease_file(profile).exists()


def test_status_and_restore_refuse_when_selected_address_is_unknown(profile):
    before = profile.config.read_bytes()
    profile.state.write_text("{")
    status = nrp.status()
    assert status["state"] == "unknown" and status["proxy_source"] == "unknown"
    assert nrp.restore(force=True)["ok"] is False and nrp.rollback()["ok"] is False
    profile.state.write_text(json.dumps({"clients": {"chatgpt_app": {"proxy": "socks5h://user:secret@10.0.0.1:1"}}}))
    status = nrp.status()
    assert status["state"] == "unknown" and "secret" not in json.dumps(status)
    assert nrp.restore(force=True)["ok"] is False and nrp.rollback()["ok"] is False
    assert profile.config.read_bytes() == before and not backups(profile)


# ---------- восстановление ----------

def test_restore_adds_keys_to_recreated_section_and_keeps_everything_else(profile):
    original = profile.config.read_bytes()
    result = nrp.restore()
    assert result == {"ok": True, "changed": True, "state": "managed-on", "backup": str(backups(profile)[0])}
    assert profile.config.read_text() == HEAD + SECTION.replace(ENV_HEADER, ENV_HEADER + LINES) + TAIL
    data = tomllib.loads(profile.config.read_text())
    app = tomllib.loads(SECTION)["mcp_servers"]["node_repl"]
    assert env_of(profile.config) == dict(app["env"], **MANAGED)
    assert {k: v for k, v in data["mcp_servers"]["node_repl"].items() if k != "env"} == {
        k: v for k, v in app.items() if k != "env"}
    assert data["model"] == "example-model" and data["notice"] == {"model_migrations": {"example-old": "example-new"}}
    assert stat.S_IMODE(profile.config.stat().st_mode) == 0o600
    assert [p.read_bytes() for p in backups(profile)] == [original]
    assert stat.S_IMODE(backups(profile)[0].stat().st_mode) == 0o600
    saved = lease_file(profile)
    assert json.loads(saved.read_text()) == {"version": 1, "created_table": False, "blank_before": False,
                                             "blank_after": False, "eof_newline": False, "raw": {}}
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    assert sorted(p.name for p in profile.config.parent.iterdir()) == sorted([
        "config.toml", "config.toml.srouter-proxy-lock", LEASE_FILE, backups(profile)[0].name])
    status = nrp.status()
    assert status["state"] == "managed-on" and status["lease"] is True


def test_restore_is_idempotent_and_does_not_adopt_correct_values(profile):
    nrp.restore()
    first = profile.config.read_bytes()
    info = profile.config.stat()
    assert nrp.restore() == nrp.restore(force=True) == {"ok": True, "changed": False, "state": "managed-on"}
    assert profile.config.read_bytes() == first and profile.config.stat().st_ino == info.st_ino
    assert profile.config.stat().st_mtime_ns == info.st_mtime_ns and len(backups(profile)) == 1
    profile.config.write_text(hand_made())
    assert nrp.restore() == {"ok": True, "changed": False, "state": "managed-on"}
    assert len(backups(profile)) == 1 and nrp.status()["lease"] is True  # лизинг остался от первого restore


def test_update_that_preserves_section_needs_nothing(profile):
    nrp.restore()
    text = profile.config.read_text().replace("0.0.0-example", "1.0.0-example")
    profile.config.write_text(text)
    assert nrp.status()["state"] == "managed-on" and nrp.status()["lease"] is True
    assert nrp.restore()["changed"] is False and profile.config.read_text() == text


def test_update_that_recreates_section_is_detected_and_restored(profile):
    nrp.restore()
    # Приложение переписало таблицу целиком: наши ключи исчезли, соседние разделы изменились.
    profile.config.write_text(HEAD.replace("example-model", "example-model-2")
                              + SECTION.replace("0.0.0-example", "1.0.0-example")
                              + TAIL + '\n[projects."/example/project"]\ntrust_level = "trusted"\n')
    status = nrp.status()
    assert status["state"] == "absent" and status["absent"] == list(MANAGED)
    assert nrp.restore()["changed"] is True
    assert nrp.status()["state"] == "managed-on"
    data = tomllib.loads(profile.config.read_text())
    assert data["model"] == "example-model-2" and data["projects"] == {"/example/project": {"trust_level": "trusted"}}
    assert len(backups(profile)) == 2


def test_foreign_setting_is_a_conflict_until_force_and_rollback_returns_it_byte_exact(profile):
    original = hand_made(CORPORATE)
    profile.config.write_text(original)
    refused = nrp.restore()
    assert refused["ok"] is False and refused["conflict"] is True and refused["state"] == "foreign"
    assert refused["foreign"] == CORPORATE_SAFE and refused["changed"] is False
    assert "secret" not in json.dumps(refused) and "corp" not in json.dumps(refused)
    assert profile.config.read_text() == original and not backups(profile) and not lease_file(profile).exists()
    forced = nrp.restore(force=True)
    assert forced["ok"] and forced["changed"]
    text = profile.config.read_text()
    assert "secret" not in text and "офисный" not in text and "corp" not in text
    assert env_of(profile.config) == dict(tomllib.loads(SECTION)["mcp_servers"]["node_repl"]["env"], **MANAGED)
    saved = lease_file(profile)
    assert json.loads(saved.read_text())["raw"] == {line.split(" = ", 1)[0]: line
                                                   for line in CORPORATE.splitlines(keepends=True)}
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    assert nrp.rollback()["changed"] is True
    assert profile.config.read_text() == original
    assert not lease_file(profile).exists() and len(backups(profile)) == 1


OFFICE = CORPORATE.splitlines(keepends=True)[0]
OFFICE_HTTPS = CORPORATE.splitlines(keepends=True)[1]


def test_rollback_does_not_resurrect_values_removed_before_the_last_restore(profile):
    """force на чужих значениях → приложение пересоздало секцию → restore без force → rollback.
    Чужие строки исчезли ещё ДО второго restore (их убрало приложение, не srouter): лизинг
    описывает только то, что заменил последний restore, — возвращать нечего."""
    profile.config.write_text(hand_made(CORPORATE))
    assert nrp.restore(force=True)["changed"] is True
    recreated = (HEAD.replace("example-model", "example-model-2")
                 + SECTION.replace("0.0.0-example", "1.0.0-example") + TAIL)
    profile.config.write_text(recreated)
    assert nrp.restore()["changed"] is True
    assert json.loads(lease_file(profile).read_text())["raw"] == {}
    result = nrp.rollback()
    assert result["restored"] == [] and result["removed"] == list(MANAGED)
    assert profile.config.read_text() == recreated and not lease_file(profile).exists()


def test_lease_keeps_previous_lines_only_for_keys_still_managed(profile):
    """Ключи, заменённые раньше и до сих пор стоящие нашим значением, остаются обязанностью
    отката: после промежуточного restore (удалённый ключ дополнился) чужие строки
    возвращаются байт-в-байт. Семь ручных строк, совпавших с нашими, лизинг не описывает —
    rollback снимает их по совпадению значения."""
    original = hand_made(OFFICE + OFFICE_HTTPS
                         + LINES.replace(f'HTTP_PROXY = "{HTTP}"\n', "").replace(f'HTTPS_PROXY = "{HTTP}"\n', ""))
    after = HEAD + SECTION.replace(ENV_HEADER, ENV_HEADER + OFFICE + OFFICE_HTTPS) + TAIL
    profile.config.write_text(original)
    assert nrp.restore(force=True)["changed"] is True
    profile.config.write_text(profile.config.read_text().replace(f'no_proxy = "{LOOPBACK}"\n', ""))
    assert nrp.restore()["changed"] is True
    assert json.loads(lease_file(profile).read_text())["raw"] == {"HTTP_PROXY": OFFICE, "HTTPS_PROXY": OFFICE_HTTPS}
    result = nrp.rollback()
    assert result["restored"] == ["HTTP_PROXY", "HTTPS_PROXY"]
    assert result["removed"] == [key for key in MANAGED if key not in ("HTTP_PROXY", "HTTPS_PROXY")]
    assert profile.config.read_text() == after and not lease_file(profile).exists()


def test_lease_drops_previous_line_of_a_key_that_was_absent_before_restore(profile):
    """Тот же случай, но перед вторым restore пользователь стёр ключ, у которого в лизинге
    была прежняя чужая строка: новый restore создал ключ заново, откатывать нечего —
    rollback снимает его, а не возвращает строку, исчезнувшую до restore."""
    rest = LINES.replace(f'HTTP_PROXY = "{HTTP}"\n', "").replace(f'HTTPS_PROXY = "{HTTP}"\n', "")
    profile.config.write_text(hand_made(OFFICE + OFFICE_HTTPS + rest))
    assert nrp.restore(force=True)["changed"] is True
    profile.config.write_text(profile.config.read_text().replace(f'HTTPS_PROXY = "{HTTP}"\n', ""))
    assert nrp.restore()["changed"] is True
    assert json.loads(lease_file(profile).read_text())["raw"] == {"HTTP_PROXY": OFFICE}
    result = nrp.rollback()
    assert result["restored"] == ["HTTP_PROXY"] and "HTTPS_PROXY" in result["removed"]
    assert profile.config.read_text() == HEAD + SECTION.replace(ENV_HEADER, ENV_HEADER + OFFICE) + TAIL


def test_rollback_touches_only_managed_keys_and_keeps_later_edits(profile):
    nrp.restore()
    later = 'BROWSER_USE_CODEX_APP_VERSION = "2.0.0-example"\nCUSTOM_NOTE = "оставить"\n# комментарий пользователя\n'
    profile.config.write_text(profile.config.read_text().replace('BROWSER_USE_CODEX_APP_VERSION = "0.0.0-example"\n', later))
    result = nrp.rollback()
    assert result["ok"] and result["changed"] and result["removed"] == list(MANAGED) and result["restored"] == []
    assert profile.config.read_text() == HEAD + SECTION.replace(
        'BROWSER_USE_CODEX_APP_VERSION = "0.0.0-example"\n', later) + TAIL
    assert not lease_file(profile).exists()
    assert nrp.rollback() == NOTHING
    assert stat.S_IMODE(profile.config.stat().st_mode) == 0o600


def test_rollback_keeps_value_changed_after_restore(profile):
    nrp.restore()
    profile.config.write_text(profile.config.read_text().replace(
        f'HTTPS_PROXY = "{HTTP}"', 'HTTPS_PROXY = "http://127.0.0.1:9999"'))
    result = nrp.rollback()
    assert result["ok"] and result["changed"] and result["removed"] == [k for k in MANAGED if k != "HTTPS_PROXY"]
    assert result["restored"] == [] and result["kept"] == ["HTTPS_PROXY"]
    assert env_of(profile.config)["HTTPS_PROXY"] == "http://127.0.0.1:9999"
    assert not lease_file(profile).exists()


def test_rollback_without_lease_removes_only_values_equal_to_managed(profile):
    look_alike = '[shell_environment_policy.set]\nHTTP_PROXY = "http://127.0.0.1:10808"\n'
    profile.config.write_text(hand_made() + "\n" + look_alike)
    result = nrp.rollback()
    assert result["ok"] and result["removed"] == list(MANAGED) and result["restored"] == []
    assert profile.config.read_text() == HEAD + SECTION + TAIL + "\n" + look_alike
    assert nrp.rollback() == NOTHING


SERVER_ONLY = '[mcp_servers.node_repl]\ncommand = "/usr/bin/true"\n'


@pytest.mark.parametrize("original,expected", [
    (HEAD + SERVER_ONLY + TAIL, HEAD + SERVER_ONLY + "\n[mcp_servers.node_repl.env]\n" + LINES + TAIL),
    (HEAD + SERVER_ONLY + "[notice]\nx = 1\n",
     HEAD + SERVER_ONLY + "\n[mcp_servers.node_repl.env]\n" + LINES + "\n[notice]\nx = 1\n"),
    (HEAD + SERVER_ONLY.rstrip("\n"),
     HEAD + SERVER_ONLY + "\n[mcp_servers.node_repl.env]\n" + LINES.rstrip("\n")),
], ids=["blank-gap", "no-gap", "no-final-newline"])
def test_server_without_env_table_gets_one_and_rollback_restores_bytes(profile, original, expected):
    profile.config.write_text(original)
    assert nrp.restore()["changed"] is True
    assert profile.config.read_text() == expected and nrp.status()["state"] == "managed-on"
    assert json.loads(lease_file(profile).read_text())["created_table"] is True
    assert nrp.rollback()["changed"] is True
    assert profile.config.read_text() == original and not lease_file(profile).exists()


def test_created_table_is_remembered_until_the_section_is_recreated(profile):
    """Таблицу env создал srouter; следующий restore только дополнил удалённый ключ — таблица
    всё ещё наша, и откат снимает её вместе с ключами. После пересоздания секции — уже нет."""
    original = HEAD + SERVER_ONLY + TAIL
    profile.config.write_text(original)
    nrp.restore()
    profile.config.write_text(profile.config.read_text().replace(f'NO_PROXY = "{LOOPBACK}"\n', ""))
    assert nrp.restore()["changed"] is True
    saved = json.loads(lease_file(profile).read_text())
    assert saved["created_table"] is True and saved["raw"] == {}
    assert nrp.rollback()["removed"] == list(MANAGED)
    assert profile.config.read_text() == original and not lease_file(profile).exists()


@pytest.mark.parametrize("damage", ["server", "tomllib", "lock", "lease"])
def test_restore_refuses_without_mutation(profile, damage, monkeypatch):
    if damage == "server":
        profile.config.write_text(HEAD + TAIL)
    elif damage == "tomllib":
        monkeypatch.setattr(nrp, "tomllib", None)
    elif damage == "lock":
        monkeypatch.setattr(nrp, "_locked", lambda path: contextlib.nullcontext(False))
    else:  # лизинг не записан — конфиг не трогаем
        monkeypatch.setattr(nrp, "_write", lambda path, data, meta: path != lease_file(profile))
    before = profile.config.read_bytes()
    result = nrp.restore(force=True)
    assert result["ok"] is False and result["err"] and "conflict" not in result
    assert profile.config.read_bytes() == before and not lease_file(profile).exists()
    assert len(backups(profile)) == (1 if damage == "lease" else 0)  # бэкап — только перед реальной записью


@pytest.mark.parametrize("env_line", ['env = { HTTP_PROXY = "http://proxy.example:3128" }\n',
                                      'env.HTTP_PROXY = "http://proxy.example:3128"\n'],
                         ids=["inline", "dotted"])
def test_inline_or_dotted_env_is_reported_but_never_rewritten(profile, env_line):
    text = HEAD + SERVER_ONLY + env_line + TAIL
    profile.config.write_text(text)
    status = nrp.status()
    assert status["state"] == "foreign" and status["foreign"] == {"HTTP_PROXY": "http://proxy.example:3128"}
    result = nrp.restore(force=True)
    assert result["ok"] is False and "вручную" in result["err"]
    assert profile.config.read_text() == text and not backups(profile) and not lease_file(profile).exists()


def test_failed_write_leaves_original_and_lease_untouched(profile, monkeypatch):
    original = profile.config.read_bytes()
    failing = {"config": True}
    write = nrp._write

    def flaky(path, data, meta):  # падает только запись самого конфига; лизинг пишется по-настоящему
        return write(path, data, meta) if path != profile.config or not failing["config"] else False

    monkeypatch.setattr(nrp, "_write", flaky)
    result = nrp.restore()
    assert result["ok"] is False and "запис" in result["err"]
    assert profile.config.read_bytes() == original and not lease_file(profile).exists()
    failing["config"] = False
    assert nrp.restore()["ok"] and lease_file(profile).exists()
    kept = profile.config.read_bytes()
    failing["config"] = True
    assert nrp.rollback()["ok"] is False
    assert profile.config.read_bytes() == kept and lease_file(profile).exists()


def test_tmp_file_creation_failure_is_a_structured_refusal(profile, monkeypatch, capsys):
    """ENOSPC/EMFILE/каталог без права на запись при создании tmp — отказ {ok: False, err},
    а не исключение из restore/rollback (в uninstall оно рвало бы откат посреди пути)."""
    broken = {"on": True}
    mkstemp = nrp.tempfile.mkstemp

    def flaky(*args, **kwargs):
        if broken["on"]:
            raise OSError(28, "No space left on device")
        return mkstemp(*args, **kwargs)

    monkeypatch.setattr(nrp, "tempfile", SimpleNamespace(mkstemp=flaky))
    original = profile.config.read_bytes()
    assert command("restore") == 1
    out = capsys.readouterr().out
    assert "отказ" in out and "Traceback" not in out
    assert profile.config.read_bytes() == original and not lease_file(profile).exists()
    broken["on"] = False
    assert nrp.restore()["ok"]
    kept = profile.config.read_bytes()
    broken["on"] = True
    result = nrp.rollback()
    assert result["ok"] is False and "запис" in result["err"]
    assert profile.config.read_bytes() == kept and lease_file(profile).exists()


def test_lock_reports_unavailable_and_does_not_mask_body_errors(tmp_path, monkeypatch):
    target = tmp_path / "config.toml"
    monkeypatch.setattr(nrp, "LOCK_WAIT", 0.0)
    with nrp._locked(target) as locked:
        assert locked is True
        with nrp._locked(target) as second:  # тот же процесс держит flock другим дескриптором
            assert second is False
    with pytest.raises(OSError):  # ошибка тела проходит как есть, не превращаясь в RuntimeError
        with nrp._locked(target):
            raise OSError(28)


def test_change_during_operation_is_not_overwritten(profile, monkeypatch):
    original = profile.config.read_bytes()
    read = nrp._read
    seen = []

    def racing(path):
        text, data = read(path)
        if not seen:
            seen.append(1)
            profile.config.write_bytes(original + b'\n[late]\nkey = 1\n')
        return text, data

    monkeypatch.setattr(nrp, "_read", racing)
    result = nrp.restore()
    assert result["ok"] is False and "изменился" in result["err"]
    assert profile.config.read_bytes() == original + b'\n[late]\nkey = 1\n'
    assert not lease_file(profile).exists()


def test_symlink_is_refused_and_target_untouched(profile):
    target = profile.config.parent / "real.toml"
    target.write_text(HEAD + SECTION + TAIL)
    profile.config.unlink()
    profile.config.symlink_to(target)
    assert nrp.restore()["ok"] is False
    assert profile.config.is_symlink() and target.read_text() == HEAD + SECTION + TAIL
    assert not backups(profile)


@pytest.mark.parametrize("mode", [0o600, 0o644], ids=["private", "shared"])
def test_mode_is_preserved(profile, mode):
    profile.config.chmod(mode)
    nrp.restore()
    assert stat.S_IMODE(profile.config.stat().st_mode) == mode
    nrp.rollback()
    assert stat.S_IMODE(profile.config.stat().st_mode) == mode


def test_crlf_profile_keeps_its_line_endings(profile):
    text = (HEAD + SECTION + TAIL).replace("\n", "\r\n")
    profile.config.write_bytes(text.encode())
    assert nrp.restore()["ok"]
    out = profile.config.read_bytes().decode()
    assert out.count("\r\n") == text.count("\r\n") + len(MANAGED)
    assert "\n" not in out.replace("\r\n", "")
    assert nrp.rollback()["changed"] is True and profile.config.read_bytes().decode() == text


@pytest.mark.parametrize("header", ['[mcp_servers.node_repl.env]\n', '[ mcp_servers . "node_repl" . env ]  # секция\n',
                                    "[mcp_servers.'node_repl'.env]\r\n"], ids=["plain", "spaced-quoted", "crlf"])
def test_header_spellings_are_recognized(profile, header):
    profile.config.write_text(HEAD + SECTION.replace(ENV_HEADER, header) + TAIL)
    assert nrp.restore()["ok"] and nrp.status()["state"] == "managed-on"
    out = profile.config.read_bytes().decode()  # байты: read_text() схлопнул бы \r\n
    ending = "\r\n" if header.endswith("\r\n") else "\n"
    assert out == HEAD + SERVER + header + LINES.replace("\n", ending) + SECTION[len(SERVER) + len(ENV_HEADER):] + TAIL


def test_foreign_key_is_replaced_in_place_and_neighbors_untouched(profile):
    text = HEAD + SECTION.replace(ENV_HEADER, ENV_HEADER + '  "HTTP_PROXY" = ""\t# пусто\n') + TAIL
    profile.config.write_text(text)
    assert nrp.restore(force=True)["ok"]
    out = profile.config.read_text()
    assert '  HTTP_PROXY = "' + HTTP + '"\n' in out and "пусто" not in out
    assert env_of(profile.config)["HTTP_PROXY"] == HTTP and nrp.status()["state"] == "managed-on"
    assert nrp.rollback()["ok"] and profile.config.read_text() == text


def test_lines_inside_multiline_strings_are_not_edited(profile):
    prompt = 'developer = """\n[mcp_servers.node_repl.env]\nHTTP_PROXY = "not a key"\n\'\'\'\n"""\n'
    literal = "instructions = '''\r\n[mcp_servers.node_repl.env]\nHTTP_PROXY = \"not a key either\"\n'''\n"
    original = HEAD + prompt + SECTION + literal + TAIL
    profile.config.write_bytes(original.encode())
    assert nrp.restore()["ok"] and nrp.status()["state"] == "managed-on"
    out = profile.config.read_bytes().decode()
    assert 'HTTP_PROXY = "not a key"' in out and 'HTTP_PROXY = "not a key either"' in out
    assert out.count(f'HTTP_PROXY = "{HTTP}"') == 1
    assert nrp.rollback()["ok"] and profile.config.read_bytes().decode() == original


def test_backups_are_rotated(profile, monkeypatch):
    stamps = iter(f"2026-12-18T10:{index:02d}:00Z" for index in range(10))
    monkeypatch.setattr(nrp, "_now", lambda: next(stamps))
    for _ in range(5):
        assert nrp.rollback()["ok"] and nrp.restore()["ok"]
    assert [p.name for p in backups(profile)] == [
        f"config.toml.srouter-backup-2026-12-18T10{minute:02d}00Z" for minute in (2, 3, 4)]


# ---------- живые процессы ----------

def test_live_splits_native_mcp_and_child_js():
    snapshot = SimpleNamespace(
        error="", partial=False,
        processes={"30": {"profile": "tool-node", "settings": {"HTTP_PROXY": HTTP}, "node_env_proxy": True},
                   "11": {"profile": "tool-node_repl", "settings": {}, "node_env_proxy": False},
                   "10": {"profile": "tool-node_repl", "settings": {"https_proxy": HTTP}, "node_env_proxy": True},
                   "40": {"profile": "desktop-node", "settings": {"HTTPS_PROXY": HTTP}, "node_env_proxy": True}},
        connections=[{"pid": "10", "path": "xray", "state": "ESTABLISHED", "peer": "127.0.0.1", "port": 10808},
                     {"pid": "11", "path": "direct", "state": "SYN_SENT", "peer": "203.0.113.9", "port": 443},
                     {"pid": "40", "path": "xray", "state": "ESTABLISHED", "peer": "127.0.0.1", "port": 10808}])
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("proxy_routes.snapshot", lambda: snapshot)
        assert nrp.live() == nrp.live(snapshot) == {
            "error": "", "partial": False,
            "native": [{"pid": "10", "proxy": [HTTP], "node_env_proxy": True, "sockets": ["xray ESTABLISHED"]},
                       {"pid": "11", "proxy": [], "node_env_proxy": False, "sockets": ["direct SYN_SENT"]}],
            "js": [{"pid": "30", "proxy": [HTTP], "node_env_proxy": True, "sockets": []}],
        }


def test_snapshot_marks_env_proxy_flag_for_node_repl(monkeypatch):
    tool = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl"
    _sample(monkeypatch, "", f"100 1 {tool}\n101 1 {tool}\n",
            f"100 {tool} NODE_USE_ENV_PROXY=1 HTTPS_PROXY={HTTP}\n101 {tool}\n")
    observed = proxy_routes.snapshot()
    assert observed.processes["100"]["node_env_proxy"] is True and observed.processes["101"]["node_env_proxy"] is False
    assert observed.processes["100"]["settings"] == {"HTTPS_PROXY": HTTP}
    assert observed.processes["100"]["profile"] == "tool-node_repl"


# ---------- CLI ----------

def test_cli_status_restore_rollback_exit_codes(profile, capsys):
    assert command("status") == 1
    out = capsys.readouterr().out
    assert "отсутствует" in out.lower() and "restore" in out and "ChatGPT.app" in out
    assert "нативный MCP" in out and "дочерний JS" in out and "mcp_servers.node_repl.env" in out
    assert command("restore") == 0
    assert str(backups(profile)[0]) in capsys.readouterr().out
    assert command("status") == 0
    out = capsys.readouterr().out
    assert "корректн" in out.lower() and "песочниц" in out and "не запущены" in out and "сокеты" not in out
    assert command("rollback") == 0
    assert command("status") == 1
    assert command("rollback") == 0


def test_cli_conflict_unreadable_and_explicit_config(profile, capsys):
    profile.config.write_text(hand_made(CORPORATE))
    assert command("status") == 1
    out = capsys.readouterr().out
    assert "чуж" in out.lower() and "secret" not in out and "corp" not in out and "proxy.example:3128" in out
    assert command("restore") == 1
    out = capsys.readouterr().out
    assert "--force" in out and "secret" not in out
    other = profile.config.parent / "other.toml"
    other.write_text("[broken\n")
    assert command("status", "--config", str(other)) == 2
    assert command("restore", "--config", str(other), "--force") == 1
    assert other.read_text() == "[broken\n" and nrp.status()["state"] == "foreign"


def test_cli_uses_codex_home_and_refuses_when_server_is_missing(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.delenv("SROUTER_CODEX_CONFIG")
    monkeypatch.setenv("CODEX_HOME", str(home))
    assert command("status") == 1
    assert str(home / "config.toml") in capsys.readouterr().out
    (home / "config.toml").write_text(HEAD + TAIL)
    assert command("restore") == 1
    assert "не зарегистрирован" in capsys.readouterr().out
    assert (home / "config.toml").read_text() == HEAD + TAIL


@pytest.mark.parametrize("old_env", [
    {},
    {**MANAGED, "NO_PROXY": "*"},
    {**MANAGED, "no_proxy": "internal.example"},
    {key: value for key, value in MANAGED.items() if key != "no_proxy"},
], ids=["empty", "wildcard", "foreign", "missing"])
def test_idle_helpers_after_restore(profile, monkeypatch, capsys, old_env):
    import health
    from test_health import _all_up_monkey

    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    original = profile.config.read_bytes()
    tool = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl"
    old = f"100 1 {tool}\n"
    old_args = f"100 {tool} HOME=/tmp " + " ".join(f"{k}={v}" for k, v in old_env.items()) + "\n"
    _sample(monkeypatch, "", old, old_args)
    assert command("restore") == 0
    saved = profile.config.read_bytes()
    env = " ".join(f"{key}={value}" for key, value in MANAGED.items())
    _sample(monkeypatch, "", old + f"101 1 {tool}\n102 1 {tool}\n",
            old_args + f"101 {tool} {env}\n")
    assert "internal.example" not in repr(proxy_routes.snapshot().processes)
    assert command("status") == 0  # rc по-прежнему описывает сохранённую секцию
    out = capsys.readouterr().out
    assert "managed-on" in out and "ничего делать не нужно" not in out
    assert "internal.example" not in out
    assert "PID 100: требуется перезапуск" in out and "PID 101: прокси настроен" in out
    assert "PID 102: окружение неизвестно" in out and "маршрут не подтверждён" in out
    report = health.check_all()
    check = next(c for c in report["checks"] if c["name"] == "node_repl MCP")
    monkeypatch.setattr(health, "check_all", lambda **kwargs: report)
    assert srouter_cli.main(["doctor"]) == 1
    doctor = capsys.readouterr().out
    assert "PID 100: требуется перезапуск" in doctor and "internal.example" not in doctor
    assert not check["ok"] and not check.get("info") and "PID 100: требуется перезапуск" in check["detail"]
    assert profile.config.read_bytes() == saved and len(backups(profile)) == 1
    assert command("rollback") == 0 and profile.config.read_bytes() == original


def _synth_report(state):
    """Синтетический report status(): адреса status всегда считает из state независимо от config.toml."""
    return {"state": state, "proxy": HTTP, "socks": SOCKS}


def _synth_snapshot(processes, error="", partial=False):
    return SimpleNamespace(processes=processes, connections=[], error=error, partial=partial)


def _synth_helper(settings=None, node_env_proxy: bool | None = False):
    return {"profile": "tool-node_repl", "settings": settings or {}, "node_env_proxy": node_env_proxy}


@pytest.mark.parametrize("state", ["absent", "foreign", "mixed"])
def test_helper_check_non_managed_state_is_informational(state):
    # absent — после rollback или если не включали; foreign/mixed — секция не наша. Рестарт
    # helper перечитает тот же неуправляемый конфиг, поэтому ни «требуется перезапуск»,
    # ни деградация health (info=False) недопустимы — только подсказка restore (#518).
    check = nrp.helper_check(_synth_snapshot({"100": _synth_helper()}), _synth_report(state))
    assert check is not None and check["name"] == "node_repl MCP" and not check["ok"]
    assert check["info"] is True
    assert "требуется перезапуск" not in check["detail"]
    assert "node-repl-proxy restore" in check["detail"]


def test_helper_check_managed_on_stale_helper_requires_restart():
    # managed-on + живой helper без прокси-ключей — ровно сценарий #518: рестарт нужен
    # и health деградирует (info=False).
    check = nrp.helper_check(_synth_snapshot({"100": _synth_helper()}), _synth_report("managed-on"))
    assert check is not None and not check["ok"] and check["info"] is False
    assert "PID 100: требуется перезапуск" in check["detail"]


def test_helper_check_managed_on_configured_helper_is_informational():
    # managed-on + helper с нашими адресами и флагом: подтверждён только видимый env,
    # сквозной маршрут не доказан — строка информационная.
    addresses = {key: (SOCKS if key.lower() == "all_proxy" else HTTP)
                 for key in MANAGED if key not in nrp.NO_PROXY_KEYS and key != "NODE_USE_ENV_PROXY"}
    check = nrp.helper_check(_synth_snapshot({"101": _synth_helper(addresses, node_env_proxy=True)}),
                             _synth_report("managed-on"))
    assert check is not None and check["info"] is True and "PID 101: прокси настроен" in check["detail"]


def test_helper_check_unknown_env_is_informational():
    # недоступное окружение процесса — «неизвестно», не «настроен» и не «stale» (#518).
    check = nrp.helper_check(_synth_snapshot({"100": _synth_helper(node_env_proxy=None)}),
                             _synth_report("managed-on"))
    assert check is not None and check["info"] is True and "PID 100: окружение неизвестно" in check["detail"]
