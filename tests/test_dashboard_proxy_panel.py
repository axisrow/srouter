"""Frontend-контракт панели «Прокси»: одна таблица вместо разрозненных тогглов.

Ключевое требование редизайна — ДВЕ НЕЗАВИСИМЫЕ КОЛОНКИ: «настроен» (из конфига) и
«физически» (замер трафика). Старый UI показывал только первую и потому рапортовал
зелёный ON при мёртвом туннеле.

Тестируем чистую функцию proxyRowHtml(consumer) через node — тот же приём, что в
test_dashboard_frontend.py (JS-фреймворков в проекте нет).
"""
import json
import shutil
import subprocess

import pytest

from _frontend_extract import HTML, extract_functions

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node не установлен")

_STUBS = r"""
var LANG = 'ru';
// t() при отсутствии ключа падает обратно в I18N.en — заглушка обязана его определить,
// иначе node роняется на TypeError вместо проверки контракта рендера.
var _KEYS = {
  proxy_yes: 'да', proxy_no: 'нет', proxy_unknown: '?',
  proxy_works: 'работает', proxy_broken: 'не идёт', proxy_na: '—',
  proxy_state_unknown: 'неизвестно', proxy_mixed: 'частично',
  // issue #307: новые ключи маппятся сами в себя — ассерт «proxy_foreign in html» ловит
  // именно использование ключа, а не совпадение человеческого текста.
  proxy_foreign: 'proxy_foreign', proxy_mixed_state: 'proxy_mixed_state',
  proxy_running_yes: 'процесс жив', proxy_running_no: 'процесс не найден',
  proxy_on: 'Включить', proxy_off: 'Выключить'
};
var I18N = { ru: _KEYS, en: _KEYS };
function esc(v){ return String(v==null?'':v)
  .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
"""


def _run_node(src):
    r = subprocess.run(["node", "-e", src], capture_output=True, text=True, timeout=20)
    if r.returncode != 0:
        raise AssertionError("node упал:\n" + r.stderr + "\n---stdout---\n" + r.stdout)
    return json.loads(r.stdout.strip().splitlines()[-1])


def _render(consumer):
    funcs = extract_functions(HTML, ["t", "proxyRowHtml"])
    body = "console.log(JSON.stringify({html: proxyRowHtml(%s)}));" % json.dumps(consumer)
    return _run_node(_STUBS + "\n" + funcs + "\n" + body)["html"]


def test_configured_and_working_shows_both_positive():
    html = _render({"id": "vscode", "title": "VSCode / codex", "configured": True,
                    "runtime": "ok", "proxy": "socks5h://127.0.0.1:10808",
                    "detail": "", "manageable": True})
    assert "VSCode / codex" in html
    assert "socks5h://127.0.0.1:10808" in html


def test_configured_but_broken_is_visually_marked_as_problem():
    """ГЛАВНАЯ строка: настроен, но трафик не идёт. Ради неё вся панель и делается."""
    html = _render({"id": "claude", "title": "Claude Code", "configured": True,
                    "runtime": "down", "proxy": "http://127.0.0.1:8118",
                    "detail": "идёт напрямую", "manageable": True})
    # Расхождение обязано быть видно как опасность, а не как нейтральная строка.
    assert "text-danger" in html or "bg-danger" in html


def test_not_configured_does_not_render_as_working():
    """«не настроен» не имеет права выглядеть как работающий прокси."""
    html = _render({"id": "git", "title": "git → github", "configured": False,
                    "runtime": "n/a", "proxy": "", "detail": "", "manageable": True})
    assert "bg-success" not in html


def test_unmanageable_consumer_gets_no_toggle_button():
    """Системный прокси read-only: кнопки быть не должно, иначе обещаем несуществующее."""
    html = _render({"id": "system", "title": "Система (macOS)", "configured": False,
                    "runtime": "n/a", "proxy": "", "detail": "", "manageable": False})
    assert "proxy-toggle" not in html


def test_manageable_consumer_gets_toggle_button():
    html = _render({"id": "git", "title": "git → github", "configured": True,
                    "runtime": "ok", "proxy": "socks5h://x", "detail": "", "manageable": True})
    assert "proxy-toggle" in html
    assert 'data-consumer="git"' in html


def test_hostile_detail_is_escaped_not_injected():
    """detail приходит из health-проб (там PID/пути/вывод команд) — экранируем всегда."""
    html = _render({"id": "git", "title": "git", "configured": True, "runtime": "down",
                    "proxy": "", "detail": "<img src=x onerror=alert(1)>", "manageable": True})
    assert "<img" not in html
    assert "&lt;img" in html


def test_hostile_title_is_escaped():
    html = _render({"id": "x", "title": "<script>bad()</script>", "configured": None,
                    "runtime": "unknown", "proxy": "", "detail": "", "manageable": False})
    assert "<script>bad()" not in html


def test_process_details_show_hop_and_delivery_separately():
    html = _render({"title": "ChatGPT.app", "expected": "xray", "runtime": "mixed",
                    "mismatch": True, "delivery": "down", "delivery_source": "account/read",
                    "processes": [{"pid": "123", "component": "app-server",
                                   "settings": {"HTTP_PROXY": "socks5h://127.0.0.1:10808"},
                                   "sockets": [{"peer": "2001:db8::1", "port": 443, "path": "direct",
                                                "state": "SYN_SENT", "destination": "<host>"}]}]})
    assert "table-danger" in html and "account/read" in html
    assert "PID 123" in html and "SYN_SENT" in html and "[2001:db8::1]:443" in html
    assert "<host>" not in html and "&lt;host&gt;" in html


def test_policy_preview_labels_parent_and_rule():
    html = _render({"title": "Codex", "processes": [
        {"pid": "111", "component": "CLI", "profile": "codex-ao", "sockets": [
            {"path": "xray", "peer": "127.0.0.1", "port": 10808, "state": "ESTABLISHED",
             "policy": {"decision": "allow", "reason": "matched", "rule": 3}},
            {"path": "direct", "peer": "192.0.2.1", "port": 443, "state": "SYN_SENT",
             "policy": {"decision": "deny", "reason": "direct_forbidden", "rule": None}}
        ]}
    ]})
    assert "codex-ao" in html and "#3" in html
    assert "policy_deny" in html and "policy_direct_forbidden" in html


def test_ao_and_node_launch_settings_are_distinct():
    html = _render({"id": "ao", "title": "AO", "setting_source": "scmProxyUrl",
                    "codex_proxy": "unsupported", "runtime": "unknown", "processes": []})
    assert "scmProxyUrl" in html and "codexProxyUrl · unsupported" in html
    html = _render({"id": "desktop-helpers", "title": "Helpers", "runtime": "unknown",
                    "processes": [{"pid": "42", "component": "NodeService", "node_env_proxy": True}]})
    assert "NODE_USE_ENV_PROXY=1" in html and "NodeService" in html


def test_long_detail_is_truncated_in_the_row():
    """detail от health-проб бывает многострочной инструкцией на сотни символов.

    Обнаружено на живых данных: _github_direct_check() возвращает ~700 символов с
    переносами строк — в ячейке таблицы это ломает вёрстку. В строке показываем
    короткую выжимку, полный текст уходит в title (tooltip).
    """
    long_detail = "первая строка причины. " + ("подробность " * 60) + "\nвторая строка"
    html = _render({"id": "git", "title": "git", "configured": True, "runtime": "down",
                    "proxy": "", "detail": long_detail, "manageable": True})
    # В видимом тексте — обрезанный вариант, не полотно.
    visible = html.split('title="')[0] if 'title="' in html else html
    assert len(visible) < 1200, "строка таблицы не должна нести полотно текста"
    assert "…" in html or "..." in html


def test_multiline_detail_does_not_break_row_layout():
    """Переносы строк из вывода команд не должны попадать в ячейку как есть."""
    html = _render({"id": "git", "title": "git", "configured": True, "runtime": "down",
                    "proxy": "", "detail": "строка один\nстрока два\nстрока три",
                    "manageable": True})
    body = html.split("</tr>")[-2] if "</tr>" in html else html
    assert "\n" not in body.replace("\\n", "")


# ==================== issue #302: process-alive ось running видна в строке ====================

def test_running_true_is_visible_in_row():
    """#302: running=True (process-alive) обязан быть виден — ось не только в API."""
    html = _render({"id": "desktop", "title": "Desktop / ChatGPT.app", "configured": None,
                    "runtime": "n/a", "running": True, "proxy": "", "detail": "", "manageable": False})
    assert "процесс жив" in html


def test_running_false_is_visible_in_row():
    html = _render({"id": "vscode", "title": "VSCode / codex", "configured": True,
                    "runtime": "n/a", "running": False, "proxy": "", "detail": "", "manageable": True})
    assert "процесс не найден" in html


def test_running_none_adds_no_marker():
    """None = не измеряли (probe=False) — никакого маркера, не выдумываем состояние."""
    html = _render({"id": "git", "title": "git → github", "configured": True,
                    "runtime": "n/a", "running": None, "proxy": "", "detail": "", "manageable": True})
    assert "процесс жив" not in html and "процесс не найден" not in html


# ==================== issue #307: foreign/mixed видны пользователю ====================

def test_foreign_state_is_shown_distinctly_not_as_not_configured():
    """ДЫРА #307: чужое значение НЕ имеет права выглядеть как «нет» (не настроено) —
    обычный клик «Включить» выглядит безобидно, а уничтожил бы чужую настройку."""
    html = _render({"id": "git", "title": "git → github", "configured": False,
                    "state": "foreign", "runtime": "n/a",
                    "proxy": "https://corp-proxy:8443", "detail": "", "manageable": True})
    assert "proxy_foreign" in html, "чужое значение подписано отдельным состоянием"
    assert "text-warning" in html, "чужое значение подсвечено как требующее внимания"


def test_mixed_state_is_shown_distinctly():
    html = _render({"id": "vscode", "title": "VSCode / codex", "configured": False,
                    "state": "mixed", "runtime": "n/a",
                    "proxy": "http://corp-proxy:3128", "detail": "", "manageable": True})
    assert "proxy_mixed_state" in html


def test_absent_state_keeps_plain_no_label():
    """Обычное «не настроено» (absent) не превращается в warning — сигнал не размывается."""
    html = _render({"id": "git", "title": "git → github", "configured": False,
                    "state": "absent", "runtime": "n/a",
                    "proxy": "", "detail": "", "manageable": True})
    assert "proxy_foreign" not in html


# ==================== issue #307 (review PR #328): выбор action с учётом state ====================

_TOGGLE_STUBS = r"""
var LANG = 'ru';
var _KEYS = {
  proxy_yes: 'да', proxy_no: 'нет', proxy_unknown: '?',
  proxy_works: 'работает', proxy_broken: 'не идёт', proxy_na: '—',
  proxy_state_unknown: 'неизвестно', proxy_mixed: 'частично',
  proxy_foreign: 'чужое значение', proxy_mixed_state: 'разные значения',
  proxy_force_confirm: 'ЧУЖОЕ: {0}',
  proxy_on: 'Включить', proxy_off: 'Выключить',
  proxy_applied: 'включён', proxy_cleared: 'выключен', proxy_failed: 'ошибка: {0}',
  proxy_consumer_not_found: 'устарело'
};
var I18N = { ru: _KEYS, en: _KEYS };
function esc(v){ return String(v==null?'':v)
  .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
var CALLS = { posts: [], confirms: [], toasts: [] };
var PROXY_DATA = { consumers: [] };
function tryBeginMutation(){ return true; }
function finishMutation(){}
function toast(msg, kind){ CALLS.toasts.push([String(msg), kind]); }
function loadProxyPanel(){ return Promise.resolve(); }
window = { confirm: function (msg) { CALLS.confirms.push(String(msg)); return CONFIRM_ANSWER; } };
var CONFIRM_ANSWER = true;
var btn = {
  innerHTML: 'btn', disabled: false,
  getAttribute: function (name) { return name === 'data-consumer' ? CONSUMER_ID : null; }
};
var CONSUMER_ID = 'vscode';
function fetch(url, opts) {
  CALLS.posts.push({ url: String(url), body: JSON.parse(opts.body) });
  var status = (CALLS.posts.length === 1 && FIRST_CONFLICT) ? 409 : 200;
  var res = (CALLS.posts.length === 1 && FIRST_CONFLICT)
    ? { ok: false, results: [{ id: CONSUMER_ID, ok: false, conflict: true, state: 'mixed', err: 'x' }] }
    : { ok: true, results: [] };
  return Promise.resolve({ json: function () { return Promise.resolve(res); } });
}
var FIRST_CONFLICT = true;
"""


def _toggle(state, configured):
    """Прогнать toggleProxyConsumer через node: вернуть {posts, confirms}."""
    funcs = extract_functions(HTML, ["t", "toggleProxyConsumer"])
    PROXY_DATA = {"consumers": [{"id": "vscode", "configured": configured, "state": state,
                                 "proxy": "http://corp-proxy:3128", "manageable": True}]}
    body = ("PROXY_DATA.consumers = %s;\n"
            "toggleProxyConsumer(btn);\n"
            "setTimeout(function(){ console.log(JSON.stringify({posts: CALLS.posts, "
            "confirms: CALLS.confirms})); }, 10);" % json.dumps(PROXY_DATA["consumers"]))
    return _run_node(_TOGGLE_STUBS + "\n" + funcs + "\n" + body)


def test_mixed_row_with_configured_true_goes_enable_force_path():
    """Regression (review PR #328): mixed + configured=true (Code managed, Cursor foreign) —
    кнопка ОБЯЗАНА вести на enable (с force-confirm), а не disable: иначе confirm
    недостижим и чужое значение молча остаётся/не подтверждается."""
    out = _toggle("mixed", True)
    assert out["posts"][0]["url"] == "/api/proxy/enable", out
    assert out["confirms"], "перед force обязан быть confirm с чужим значением"
    assert "corp-proxy:3128" in out["confirms"][0]
    assert out["posts"][-1]["body"] == {"ids": ["vscode"], "force": True}, out


def test_foreign_row_with_configured_true_goes_enable_force_path():
    out = _toggle("foreign", True)
    assert out["posts"][0]["url"] == "/api/proxy/enable", out
    assert out["posts"][-1]["body"] == {"ids": ["vscode"], "force": True}, out


def test_managed_on_row_goes_disable_without_confirm():
    out = _toggle("managed-on", True)
    assert out["posts"][0]["url"] == "/api/proxy/disable", out
    assert out["posts"][0]["body"] == {"ids": ["vscode"]}, out
    assert out["confirms"] == [], "disable нашего значения — без confirm"


def test_confirmed_refusal_never_sends_force():
    """Отказ в confirm — force НЕ отправляется (осознанность действия)."""
    funcs = extract_functions(HTML, ["t", "toggleProxyConsumer"])
    consumers = [{"id": "vscode", "configured": True, "state": "mixed",
                  "proxy": "http://corp:1", "manageable": True}]
    stubs = _TOGGLE_STUBS.replace("var CONFIRM_ANSWER = true;", "var CONFIRM_ANSWER = false;")
    body = ("PROXY_DATA.consumers = %s;\n"
            "toggleProxyConsumer(btn);\n"
            "setTimeout(function(){ console.log(JSON.stringify({posts: CALLS.posts, "
            "confirms: CALLS.confirms})); }, 10);" % json.dumps(consumers))
    out = _run_node(stubs + "\n" + funcs + "\n" + body)
    assert out["confirms"], "confirm показан"
    assert len(out["posts"]) == 1, "после отказа force не отправляется"
