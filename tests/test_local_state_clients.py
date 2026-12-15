"""#465: единые настройки прокси четырёх клиентов из srouter.local.json.

client_proxy_settings() — единый источник настроек ChatGPT.app, Codex CLI, Claude.app и
Claude Code: секция `clients` в local state. Матрица валидации: схема
(http/https/socks5/socks5h), loopback-вход с явным портом, SOCKS-запрет для
Claude-клиентов (#127: Claude-приложения ломаются на SOCKS5; #130: CC SOCKS5 не умеет).
Битое настроенное значение → канонический дефолт + честная ошибка (НЕ молча —
канон loose-validator-recurring-leak).
"""
import pytest

import local_state


def test_defaults_match_canonical_sources():
    """Дефолты clients == канонические константы dashboard_common (parity-гвард #155:
    local_state stdlib-only и не может импортировать dashboard_common — паритет держит тест)."""
    clients = local_state._DEFAULT_STATE["clients"]
    assert clients["codex_cli"]["proxy"] == "socks5h://127.0.0.1:10808"
    assert clients["chatgpt_app"]["proxy"] == "socks5h://127.0.0.1:10808"
    assert clients["claude_app"]["proxy"] == "http://127.0.0.1:8118"
    assert clients["claude_code"]["proxy"] == "http://127.0.0.1:8118"


def test_missing_section_returns_defaults():
    entries = local_state.client_proxy_settings({})
    assert entries["codex_cli"] == {"url": "socks5h://127.0.0.1:10808",
                                    "source": "default", "err": ""}
    assert entries["chatgpt_app"]["url"] == "socks5h://127.0.0.1:10808"
    assert entries["claude_app"]["url"] == "http://127.0.0.1:8118"
    assert entries["claude_code"]["source"] == "default"
    assert all(e["err"] == "" for e in entries.values())


def test_none_state_treated_as_empty():
    entries = local_state.client_proxy_settings(None)
    assert entries["claude_app"]["source"] == "default"


def test_configured_value_used_and_default_value_collapses():
    """Настроенное значение используется (source=config); значение, равное дефолту,
    неотличимо от «не задано» (source=default, тот же URL) — merge из _DEFAULT_STATE
    заполняет секцию дефолтами и не должен читаться как пользовательская настройка."""
    state = {"clients": {"codex_cli": {"proxy": "socks5h://127.0.0.1:11080"}}}
    assert local_state.client_proxy_settings(state)["codex_cli"] == {
        "url": "socks5h://127.0.0.1:11080", "source": "config", "err": ""}

    same_as_default = {"clients": {"codex_cli": {"proxy": "socks5h://127.0.0.1:10808"}}}
    e = local_state.client_proxy_settings(same_as_default)["codex_cli"]
    assert e["source"] == "default" and e["url"] == "socks5h://127.0.0.1:10808" and e["err"] == ""


@pytest.mark.parametrize("value", [
    "http://10.9.9.9:8118",        # не loopback — утечка трафика чужому хосту
    "socks5h://127.0.0.1",         # нет порта
    "ftp://127.0.0.1:8118",        # чужая схема
    "socks5h://127.0.0.1:999999",  # порт вне диапазона
    "socks5h://127.0.0.1:port",    # порт не число
    "socks5h://127.0.0.1:0",       # порт 0 — невалидный endpoint
    "http://[::1",                 # незакрытая скобка — urlsplit кидает ValueError
    "http://127.0.0.1:8118/x",     # путь запрещён
    "http://127.0.0.1:8118/",      # трейлинг-слэш — тоже путь
    "socks5h://127.0.0.1:10808?x=1",   # query запрещён
    "http://127.0.0.1:8118#frag",  # fragment запрещён
    "socks5h://user:pw@127.0.0.1:10808",  # userinfo запрещён
    "socks5h://127.0.0.1:10808\n",  # whitespace-вырезание urlsplit'ом не проходит
    "http://127.0.0.1:8118\x00",   # control-символ запрещён
    "not a url",                   # нет схемы
    "",                            # пустая строка — явная поломка
    123,                           # не строка
])
def test_invalid_configured_value_falls_back_with_error(value):
    state = {"clients": {"codex_cli": {"proxy": value}}}
    e = local_state.client_proxy_settings(state)["codex_cli"]
    assert e["source"] == "default"
    assert e["url"] == "socks5h://127.0.0.1:10808"
    assert "codex_cli" in e["err"], f"ошибка обязана называть клиента: {e['err']}"
    # Сырой ввод НЕ воспроизводится в причине ошибки (хвост «использован дефолт …» легитимно
    # называет дефолт и может содержать значение как подстроку-префикс).
    reason = e["err"].split(" — использован дефолт")[0]
    if str(value):
        assert str(value) not in reason, f"эхо исходной строки в причине: {e['err']}"


@pytest.mark.parametrize("value", [
    "http://127.0.0.1:1",          # нижняя граница порта
    "socks5h://127.0.0.1:65535",   # верхняя граница порта
])
def test_port_boundaries_accepted(value):
    state = {"clients": {"chatgpt_app": {"proxy": value}}}
    e = local_state.client_proxy_settings(state)["chatgpt_app"]
    assert e["source"] == "config", f"{value}: {e['err']}"


def test_configured_url_returned_in_canonical_form():
    """Принятое значение пересобирается из разобранных частей (схема://netloc): в обёртки
    попадает валидированный endpoint, а не сырой ввод."""
    state = {"clients": {"chatgpt_app": {"proxy": "socks5://[::1]:10808"}}}
    e = local_state.client_proxy_settings(state)["chatgpt_app"]
    assert e["url"] == "socks5://[::1]:10808" and e["source"] == "config"


@pytest.mark.parametrize("client", ["chatgpt_app", "codex_cli"])
def test_https_config_preserved(client):
    """https-вход — легитимная настройка; он нигде не понижается до http (выводит
    https://netloc — деривации плеч обязаны сохранять схему)."""
    state = {"clients": {client: {"proxy": "https://127.0.0.1:8443"}}}
    e = local_state.client_proxy_settings(state)[client]
    assert e["source"] == "config" and e["url"] == "https://127.0.0.1:8443"


@pytest.mark.parametrize("value", [
    "http://127.0.0.1:8118",
    "http://localhost:8118",
    "socks5://[::1]:10808",
    "https://127.0.0.1:8118",
])
def test_loopback_forms_accepted(value):
    state = {"clients": {"chatgpt_app": {"proxy": value}}}
    e = local_state.client_proxy_settings(state)["chatgpt_app"]
    assert e["source"] == "config", f"{value}: {e['err']}"


@pytest.mark.parametrize("client", ["claude_app", "claude_code"])
def test_socks_rejected_for_claude_clients(client):
    """Claude-клиенты ломаются на SOCKS5 (#127) / не умеют его (#130) — socks-схема
    для них невалидна даже на loopback."""
    state = {"clients": {client: {"proxy": "socks5h://127.0.0.1:10808"}}}
    e = local_state.client_proxy_settings(state)[client]
    assert e["source"] == "default"
    assert "#127" in e["err"], f"ошибка обязана ссылаться на канон #127: {e['err']}"


def test_socks_allowed_for_codex_clients():
    """socks-схема для codex-клиентов валидна (значение != дефолту, чтобы увидеть source=config)."""
    for client in ("codex_cli", "chatgpt_app"):
        state = {"clients": {client: {"proxy": "socks5h://127.0.0.1:11080"}}}
        e = local_state.client_proxy_settings(state)[client]
        assert e["source"] == "config", f"{client}: {e['err']}"


def test_null_proxy_treated_as_unconfigured():
    """JSON-null = «не задано» (default без ошибки), не поломка."""
    state = {"clients": {"codex_cli": {"proxy": None}}}
    e = local_state.client_proxy_settings(state)["codex_cli"]
    assert e["source"] == "default" and e["err"] == ""


def test_malformed_clients_section_degrades_to_defaults():
    for raw in ([], "x", 5, {"codex_cli": "not-a-dict"}, {"codex_cli": {"proxy": {}}}):
        entries = local_state.client_proxy_settings({"clients": raw})
        assert entries["codex_cli"]["url"] == "socks5h://127.0.0.1:10808"
    # {"proxy": {}} — настроенное не-строковое → ошибка, не тихий default
    e = local_state.client_proxy_settings({"clients": {"codex_cli": {"proxy": {}}}})["codex_cli"]
    assert e["err"] != ""


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
