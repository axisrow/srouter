"""e2e-тесты srouter.cmd_install: -y/--yes минует TTY-gate (issue #106), #416 — без квиза.

cmd_install падал в не-TTY среде (cron/launchd/CI/фоновый процесс) ДАЖЕ с -y: isatty()-gate
(подтверждение установки) стоял ДО проверки args.yes. -y именно для того, чтобы промпт не
требовался → TTY не требовался. Симметрично test_srouter_uninstall_cmd.py (эталон stub'а).

#416: интерактив install — только y/N. Конфликты foreign_config/foreign_port авторазрешаются
дефолтным путём (backup → перегенерация → рестарт) в apply_install; adopt/skip — флагами
--xray/--privoxy/--dnsmasq. Неавторазрешимые конфликты (non_brew_binary) блокируют rc=2 с подсказкой
флага — слов печатать не надо ни в TTY, ни вне его.
"""
import sys
from pathlib import Path
from types import SimpleNamespace

import srouter
# Моки ставим на srouter_cli — модуль-ВЛАДЕЛЕЦ команд (#259). cmd_* резолвят свои
# глобалы в srouter_cli.__dict__, поэтому setattr(srouter, ...) был бы тихим no-op:
# имя на srouter есть (re-export), AttributeError не будет, а реальная реализация
# всё равно выполнится и полезет в ФС/сеть. Вызовы намеренно оставлены через srouter —
# они проверяют, что публичный контракт srouter.cmd_* по-прежнему ведёт в реализацию.
import srouter_cli


def _args(**over):
    """Минимальный args для cmd_install (как argparse отдаёт). yes=True минует _prompt_bool."""
    base = dict(state=None, prefix=None, launchagents_dir=None, python=None, yes=True)
    base.update(over)
    return SimpleNamespace(**base)


_FORCE_SEEN = {}


def _force_seen(consumer, force):
    """Записать force, с которым cmd_install позвал enable (Codex finding 1: -y не означает
    разрешение перезаписывать чужие proxy-настройки)."""
    _FORCE_SEEN[consumer] = force
    return None


def _stub_cmd_install_internals(monkeypatch, *, apply_ok=True, tty=True):
    """Застенить все внешние сайд-эффекты cmd_install.

    apply_ok управляет возвратом apply_install. tty — есть ли терминал (минует ранний возврат
    «подтверждение требует терминал»). plan возвращается БЕЗ конфликтов (конфликт-блок :530 не
    тестируем — там TTY нужен legitimately, см. docstring модуля).

    ИНВАРИАНТ: ВСЕ хелперы после apply_install замокаются — cmd_install после успешного apply
    вызывает claude_proxy/_install_generic_launchagent/_install_ppp_hook/_install_codex_wrappers/
    _install_codex_zsh_function (issue #97)/_install_launchctl_env/_ensure_home_bin_in_path, и КАЖДЫЙ
    лезет в реальную ФС/сеть/launchd. Пропуск любого мока = тест пишет в ~/.zshrc, ~/bin, plist.
    `_install_codex_zsh_function` обязательно: без мока она падает в try/except на env.now mock'а,
    и тест проходит СЛУЧАЙНО (маскируя вызов) — хрупкость, ломающаяся при любом изменении stub'а.
    """
    monkeypatch.setattr(srouter_cli, "_env_from_args", lambda args: SimpleNamespace(root=Path("."), state_path=Path("/private/tmp/srouter-unit-state-unused.json")))
    monkeypatch.setattr(srouter_cli, "_tracked_install", lambda env, paths, action, **kw: action())
    monkeypatch.setattr(srouter_cli, "_install_claude_app_wrapper", lambda env: "")
    monkeypatch.setattr(srouter_cli, "make_privileged_runner", lambda *a, **k: (lambda cmd, t: {"rc": 0}))
    # plan без конфликтов → блок :527 (conflicts) пустой → доходим до gate :544.
    monkeypatch.setattr(srouter_cli, "build_plan", lambda **k: {"components": {}})
    monkeypatch.setattr(srouter_cli, "format_plan", lambda p: "")
    monkeypatch.setattr(srouter.sys, "stdin", SimpleNamespace(isatty=lambda: tty))
    monkeypatch.setattr(srouter_cli, "apply_install",
                        lambda **k: {"ok": apply_ok, "blocked": []})
    # best-effort хелперы после успешного apply (мокаем, чтобы не трогать реальную ФС/сеть).
    monkeypatch.setattr(srouter_cli, "claude_proxy", SimpleNamespace(
        # state_path=#465: run_post_install передаёт путь выбранного state-файла.
        enable=lambda force=False, state_path=None: (
            _force_seen("claude", force), {"ok": True})[1]))
    # issue #130: git → SOCKS5 (xray 10808) через gitconfig, симметрично claude_proxy/vscode_proxy.
    monkeypatch.setattr(srouter_cli, "git_proxy", SimpleNamespace(
        enable=lambda force=False: (_force_seen("git", force),
                                    {"ok": True, "proxy": "socks5h://127.0.0.1:10808"})[1]))
    monkeypatch.setattr(srouter_cli, "_install_generic_launchagent", lambda *a, **k: (True, ""))
    # #445: keeper-логи — _watchdog_keeper_env читает env.log_out/err; стаб _env_from_args
    # выше отдаёт SimpleNamespace без них → мокаем identity (как остальные best-effort хелперы).
    monkeypatch.setattr(srouter_cli, "_watchdog_keeper_env", lambda env: env)
    monkeypatch.setattr(srouter_cli, "_install_ppp_hook", lambda *a, **k: "")
    monkeypatch.setattr(srouter_cli, "_install_codex_wrappers", lambda env: "")
    if hasattr(srouter_cli, "_install_codex_zsh_function"):
        # issue #97: лезет в реальный ~/.zshrc (_zshrc_path = Path.home()/.zshrc, не замокан).
        monkeypatch.setattr(srouter_cli, "_install_codex_zsh_function", lambda env: "")
    monkeypatch.setattr(srouter_cli, "_install_launchctl_env", lambda env, runner: "")
    monkeypatch.setattr(srouter_cli, "_ensure_home_bin_in_path", lambda env: "")
    # issue #185: scoped SOCKS5 через VSCode http.proxy (вместо gui-SOCKS5, который ломал CC #130).
    monkeypatch.setattr(srouter_cli, "vscode_proxy",
                        SimpleNamespace(enable=lambda force=False: (
                            _force_seen("vscode", force), {"ok": True, "paths": []})[1]))
    # issue #168: PF codex-изоляция (sub-anchor). Лезет в реальный pfctl/osascript — мокаем.
    if hasattr(srouter_cli, "_install_codex_isolation"):
        monkeypatch.setattr(srouter_cli, "_install_codex_isolation", lambda env, runner: "")
    # issue #112 Часть 4: cmd_install регистрирует known_markers в state после установки wrappers/zshrc.
    # Мокаем (как все best-effort хелперы) — иначе лезет в реальный state_path и local_state.save_state.
    if hasattr(srouter_cli, "populate_known_markers"):
        monkeypatch.setattr(srouter_cli, "populate_known_markers", lambda *a, **k: "")


def test_cmd_install_yes_works_without_tty(monkeypatch):
    """issue #106: не-TTY + yes=True → НЕ падает с «требует терминал», доходит до apply (rc=0)."""
    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)

    rc = srouter.cmd_install(_args(yes=True))

    assert rc == 0, f"не-TTY + -y должно работать как неинтерактивный запуск, получил {rc}"


def test_cmd_install_no_tty_without_yes_fails_closed(monkeypatch, capsys):
    """issue #106 (fail-closed сохранён): не-TTY + yes=False → rc=2 с «требует терминал».

    Нельзя запускать install неинтерактивно БЕЗ явного -y — иначе _prompt_bool зависнет на EOF.
    Gate остаётся, но теперь он смотрит И isatty, И yes.
    """
    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)

    rc = srouter.cmd_install(_args(yes=False))

    assert rc == 2, f"не-TTY без -y → отказ (нет ни TTY, ни подтверждения), получил {rc}"
    err = capsys.readouterr().err.lower()
    assert "терминал" in err, f"stderr объясняет: нужен TTY или -y: {err}"


# ============================ issue #110 Дефект 2 e2e: idempotent install после partial uninstall ============================
# Базовый сценарий бага #110: srouter uninstall (rc=0 «Откат завершён» — leftover скрыт) → srouter install
# сразу падает в non-TTY «обнаружены конфликты (xray, privoxy, dnsmasq)», rc=2. Причина: install видел
# stale-managed конфиги (state.managed=True, маркер пропал) как foreign → конфликт-блок non-TTY отказывал
# независимо от -y. Фикс: reclaimable (state.managed=True, маркера нет) исключён из конфликт-фильтра →
# авторазрешается с backup в apply_install. non-TTY -y проходит rc=0.
def test_cmd_install_idempotent_after_partial_uninstall(monkeypatch):
    """Дефект 1+2 интеграция: uninstall оставил stale-managed → повторный install (non-TTY, -y) rc=0.

    plan содержит reclaimable-компонент (conflict=True И reclaimable=True). До фикса cmd_install
    фильтровал конфликты без учёта reclaimable → non-TTY падал rc=2. Теперь reclaimable исключён →
    apply_install авторазрешает его (с backup), rc=0. Это и есть идемпотентность uninstall→install.
    """
    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)
    # Переопределяем build_plan: компонент с conflict=True И reclaimable=True (stale-managed).
    monkeypatch.setattr(srouter_cli, "build_plan", lambda **k: {
        "components": {
            "privoxy": {"name": "privoxy", "conflict": True, "reclaimable": True,
                        "conflicts": ["foreign_config"], "config_path": "/tmp/x", "port_owner": None},
        }
    })

    rc = srouter.cmd_install(_args(yes=True))

    assert rc == 0, ("reclaimable (stale-managed) НЕ должен блокировать non-TTY install: "
                     f"авторазрешается с backup, получил rc={rc}")


def test_cmd_install_foreign_conflict_auto_resolves_non_tty(monkeypatch):
    """#416: true-foreign конфликт (reclaimable=False) в non-TTY с -y → НЕ rc=2, а авто-путь.

    Прежний контракт «без выбора → rc=2» и был квизом из issue. Теперь: apply_install зовётся
    (дефолтный путь backup → перегенерация → рестарт внутри), rc=0. Защита чужого = backup +
    отчёт, а не блокировка с требованием напечатать слово.
    """
    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)
    seen = {}
    monkeypatch.setattr(srouter_cli, "build_plan", lambda **k: {
        "components": {
            "privoxy": {"name": "privoxy", "conflict": True, "reclaimable": False,
                        "conflicts": ["foreign_config"], "config_path": "/tmp/x", "port_owner": None},
        }
    })
    monkeypatch.setattr(srouter_cli, "apply_install",
                        lambda **k: (seen.update(k), {"ok": True, "blocked": [], "actions": []})[1])

    rc = srouter.cmd_install(_args(yes=True))

    assert rc == 0, f"foreign_config в non-TTY с -y должен идти авто-путём, получил rc={rc}"
    assert seen.get("choices") == {}, "без флагов choices пуст — авторазрешение в apply_install"


def test_cmd_install_non_auto_conflict_blocks_with_flag_hint(monkeypatch, capsys):
    """#416: non_brew_binary не авторазрешается — rc=2 с подсказкой флага (и в TTY тоже).

    Никакого интерактивного выбора слов: единственный путь — явный флаг --<name> adopt|overwrite|skip.
    """
    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=True)
    monkeypatch.setattr(srouter_cli, "build_plan", lambda **k: {
        "components": {
            "privoxy": {"name": "privoxy", "conflict": True, "reclaimable": False,
                        "conflicts": ["foreign_config", "non_brew_binary"],
                        "config_path": "/tmp/x", "port_owner": None},
        }
    })

    rc = srouter.cmd_install(_args(yes=True))

    assert rc == 2, "non_brew_binary без флага — блок даже с -y и в TTY"
    err = capsys.readouterr().err
    assert "--privoxy" in err, f"stderr подсказывает флаг: {err}"


def test_cmd_install_passes_component_choice_flags(monkeypatch):
    """#416: флаги --xray/--privoxy/--dnsmasq (adopt|overwrite|skip) доходят до apply_install.choices."""
    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)
    seen = {}
    monkeypatch.setattr(srouter_cli, "apply_install",
                        lambda **k: (seen.update(k), {"ok": True, "blocked": [], "actions": []})[1])

    args = _args(yes=True)
    args.privoxy = "skip"
    rc = srouter.cmd_install(args)

    assert rc == 0
    assert seen.get("choices") == {"privoxy": "skip"}, "флаг компонента передан в apply_install"


def test_cmd_install_reports_overwritten_backups(monkeypatch, capsys):
    """#416: после apply — по одной строке на перезаписанный компонент: где лежит backup оригинала."""
    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)
    monkeypatch.setattr(srouter_cli, "apply_install", lambda **k: {
        "ok": True, "blocked": [],
        "actions": [{"component": "privoxy", "mode": "managed", "changed": True,
                     "backup": "/tmp/x/config.srouter-backup-2026-11-01T000000Z"}],
    })

    rc = srouter.cmd_install(_args(yes=True))

    assert rc == 0
    out = capsys.readouterr().out
    assert "privoxy" in out and "/tmp/x/config.srouter-backup-2026-11-01T000000Z" in out, (
        f"отчёт называет компонент и путь backup: {out}"
    )


def test_parser_exposes_component_choice_flags():
    """#416: srouter install принимает --xray/--privoxy/--dnsmasq adopt|overwrite|skip (для скриптов)."""
    args = srouter_cli.build_parser().parse_args(
        ["install", "-y", "--xray", "skip", "--privoxy", "adopt"])
    assert args.xray == "skip"
    assert args.privoxy == "adopt"
    assert args.dnsmasq is None


# ============================ issue #189: codenv (gui-env SOCKS5) ВОССТАНОВЛЕН + VSCode scoped =====
# Эмпирика #189 (verify, lsof per-process): ChatGPT.app = Electron-оболочка над Rust-бинарником —
# ДВА независимых сетевых стека. (1) Chromium-оболочка → уважает СИСТЕМНЫЙ SOCKS (scutil) — работает.
# (2) Rust app-server (/Resources/codex, основной WS к chatgpt.com) → НЕ уважает системный SOCKS,
# берёт ТОЛЬКО env SOCKS5 → без env идёт напрямую → GFW рвёт (error_kind=TimedOut в logs_2.sqlite).
# config.toml [network] proxy_url МЁРТВ в codex 0.146. Единственный путь для Rust app-server =
# env SOCKS5 в launchd gui-домене → com.srouter.codenv LaunchAgent (_install_launchctl_env).
# codenv НЕ ломает Claude Code (#130 снят): CC CLI читает прокси из ~/.claude/settings.json
# (claude_proxy.py), НЕ из launchd gui-env → месяц коэкзиста CC+Codex это подтверждает.
# VSCode http.proxy (#185) остаётся для codex-расширения openai.chatgpt (отдельный клиент) — они
# КОМПЛЕМЕНТАРНЫ (разные клиенты/стеки), НЕ взаимоисключающи. cmd_install вызывает ОБА.
def test_cmd_install_activates_codenv_and_vscode_proxy(monkeypatch):
    """issue #189: install → _install_launchctl_env (codenv для Rust app-server) И vscode_proxy.enable()
    (scoped для расширения) — ОБА вызваны. Они покрывают разных клиентов, не конфликтуют."""
    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)
    calls = {"vscode_enable": 0, "launchctl_env": 0}
    monkeypatch.setattr(srouter_cli, "vscode_proxy",
                        SimpleNamespace(enable=lambda force=False: (calls.__setitem__("vscode_enable", 1), {"ok": True})[1]))
    monkeypatch.setattr(srouter_cli, "_install_launchctl_env",
                        lambda env, runner: (calls.__setitem__("launchctl_env", 1), "")[1])

    rc = srouter.cmd_install(_args(yes=True))

    assert rc == 0
    assert calls["launchctl_env"] == 1, (
        "install обязан грузить codenv LaunchAgent (gui-env SOCKS5) — без него Rust app-server "
        "ChatGPT.app идёт напрямую и GFW рвёт WS к chatgpt.com (#189)."
    )
    assert calls["vscode_enable"] == 1, (
        "install обязан активировать scoped VSCode http.proxy (#185) для codex-расширения "
        "openai.chatgpt — отдельный клиент от ChatGPT.app."
    )


# ============================ issue #130: git → SOCKS5 через gitconfig, автоматически в install =====
def test_cmd_install_enables_git_proxy(monkeypatch):
    """issue #130: install обязан вызвать git_proxy.enable() — git ходит через SOCKS5 (xray 10808)
    scoped на github.com, без ручной правки ~/.gitconfig."""
    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)
    calls = {"git_enable": 0}
    monkeypatch.setattr(srouter_cli, "git_proxy", SimpleNamespace(
        enable=lambda force=False: (calls.__setitem__("git_enable", 1), {"ok": True, "proxy": "socks5h://127.0.0.1:10808"})[1]))

    rc = srouter.cmd_install(_args(yes=True))

    assert rc == 0
    assert calls["git_enable"] == 1, "install обязан настроить git-прокси автоматически (#130)"


# ============ issue #307 round 2 (Codex finding 1): install не форсирует чужие значения ============

def test_cmd_install_does_not_force_proxy_overwrite_by_default(monkeypatch):
    """Codex cycle-review PR #328 finding 1: `install` и даже `-y` НЕ означают разрешение
    перезаписывать чужие proxy-настройки: enable зовётся без force; конфликт честно
    репортится в note. Перезапись — только явный --force-proxy-overwrite."""
    mod = sys.modules[__name__]
    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)
    mod._FORCE_SEEN.clear()

    rc = srouter.cmd_install(_args(yes=True))

    assert rc == 0
    assert mod._FORCE_SEEN == {"claude": False, "git": False, "vscode": False}, mod._FORCE_SEEN


def test_cmd_install_force_proxy_overwrite_flag_forces(monkeypatch):
    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)
    mod = sys.modules[__name__]
    mod._FORCE_SEEN.clear()

    rc = srouter.cmd_install(_args(yes=True, force_proxy_overwrite=True))

    assert rc == 0
    assert mod._FORCE_SEEN == {"claude": True, "git": True, "vscode": True}, mod._FORCE_SEEN


# ============ #465: согласованный выбор state-файла всеми клиентами ============

def test_install_uninstall_use_selected_state_for_claude_code(monkeypatch, tmp_path):
    """--state выбирает ОДИН state-файл для всех клиентов (#465): claude_proxy.enable внутри
    run_post_install берёт clients.claude_code из НЕГО (а не из канонического расположения),
    uninstall симметрично снимает value-match'ем против того же плеча. Wrappers и так читают
    env.state_path — дыра была именно в enable/disable без state_path."""
    import json

    import claude_proxy
    from test_srouter_uninstall_cmd import _args as uninstall_args
    from test_srouter_uninstall_cmd import _stub_cmd_uninstall_internals

    settings = tmp_path / "settings.json"
    monkeypatch.setattr(claude_proxy, "SETTINGS", settings)
    state = tmp_path / "state.json"
    state.write_text(json.dumps(
        {"clients": {"claude_code": {"proxy": "http://127.0.0.1:23459"}}}), encoding="utf-8")

    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)
    # -state: _env_from_args стаба игнорирует args → пере-стаб с выбранным файлом.
    monkeypatch.setattr(
        srouter_cli, "_env_from_args",
        lambda args: SimpleNamespace(root=Path("."), state_path=Path(str(state))))
    monkeypatch.setattr(srouter_cli, "claude_proxy", claude_proxy)  # реальный модуль поверх стаба
    assert srouter.cmd_install(_args(yes=True, state=str(state))) == 0
    env_data = json.loads(settings.read_text(encoding="utf-8"))["env"]
    assert env_data["HTTPS_PROXY"] == "http://127.0.0.1:23459", \
        "плечо из ВЫБРАННОГО --state файла, не из канонического расположения"

    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True, tty=False)
    monkeypatch.setattr(srouter_cli, "claude_proxy", claude_proxy)
    assert srouter.cmd_uninstall(uninstall_args(yes=True, state=str(state))) == 0
    env_data = json.loads(settings.read_text(encoding="utf-8"))["env"]
    assert "HTTPS_PROXY" not in env_data and "HTTP_PROXY" not in env_data, \
        "disable снял ключ value-match'ем против плеча из того же файла"


def test_install_honors_srouter_state_path_env(monkeypatch, tmp_path):
    """SROUTER_STATE_PATH (env-форма выбора state) — тот же согласованный маршрут плеча."""
    import json

    import claude_proxy

    settings = tmp_path / "settings.json"
    monkeypatch.setattr(claude_proxy, "SETTINGS", settings)
    state = tmp_path / "env-state.json"
    state.write_text(json.dumps(
        {"clients": {"claude_code": {"proxy": "http://127.0.0.1:23460"}}}), encoding="utf-8")
    monkeypatch.setenv("SROUTER_STATE_PATH", str(state))

    _stub_cmd_install_internals(monkeypatch, apply_ok=True, tty=False)
    monkeypatch.setattr(
        srouter_cli, "_env_from_args",
        lambda args: SimpleNamespace(root=Path("."), state_path=Path(str(state))))
    monkeypatch.setattr(srouter_cli, "claude_proxy", claude_proxy)
    assert srouter.cmd_install(_args(yes=True)) == 0
    env_data = json.loads(settings.read_text(encoding="utf-8"))["env"]
    assert env_data["HTTPS_PROXY"] == "http://127.0.0.1:23460"


def test_assisted_install_one_confirmation_then_manual_handoff(monkeypatch, capsys):
    import install_lib

    _stub_cmd_install_internals(monkeypatch)
    monkeypatch.setattr(srouter_cli, "format_plan", install_lib.format_plan)
    monkeypatch.setattr(srouter_cli, "build_plan", lambda **kw: {
        "components": {"xray": {"port": 10808, "listening": False}}})
    prompts = []

    def confirm(prompt):
        plan = capsys.readouterr().out
        assert "DNS, автозапуск и отдельные приложения" in plan
        assert "Xray не отвечает на 127.0.0.1:10808" in plan
        assert "Оставьте системный SOCKS без изменений" in plan
        prompts.append(prompt)
        return "y"

    monkeypatch.setattr("builtins.input", confirm)
    assert srouter.main(["install"]) == 0
    assert prompts == ["Применить установку стека? [y/N]: "]
    summary = capsys.readouterr().out
    assert "ассистент не должен закрывать" in summary
    assert "сами выйдите из ChatGPT" in summary
    assert "~/bin/codex-app-proxy" in summary
    assert "srouter doctor и маршрут запроса" in summary


def test_assisted_install_foreign_listener_cancel(monkeypatch, capsys):
    import install_lib
    from unittest.mock import Mock

    _stub_cmd_install_internals(monkeypatch)
    monkeypatch.setattr(srouter_cli, "format_plan", install_lib.format_plan)
    monkeypatch.setattr(srouter_cli, "build_plan", lambda **kw: {
        "components": {"xray": {"conflict": True, "conflicts": ["foreign_port"],
                                "listening": True, "port": 10808}}})
    apply = Mock()
    monkeypatch.setattr(srouter_cli, "apply_install", apply)
    monkeypatch.setattr("builtins.input", lambda prompt: "")
    assert srouter.main(["install"]) == 1
    apply.assert_not_called()
    report = capsys.readouterr().out
    assert "Не продолжайте до проверки владельца" in report
    assert "Xray не отвечает" not in report
    assert "сами выйдите" not in report


def test_assisted_install_unidentified_listener_cancel(monkeypatch, tmp_path, capsys):
    import install_config
    from unittest.mock import Mock

    _stub_cmd_install_internals(monkeypatch)
    env = install_config.InstallEnv.from_env(prefix=tmp_path)
    xray = install_config._inspect_component(
        "xray", env, runner=lambda *args: {"timeout": True},
        port_checker=lambda *args, **kwargs: True,
    )
    monkeypatch.setattr(srouter_cli, "build_plan", lambda **kw: {"components": {"xray": xray}})
    monkeypatch.setattr(srouter_cli, "format_plan", install_config.format_plan)
    apply = Mock()
    monkeypatch.setattr(srouter_cli, "apply_install", apply)
    monkeypatch.setattr("builtins.input", lambda prompt: "n")

    assert srouter.main(["install"]) == 1
    apply.assert_not_called()
    report = capsys.readouterr().out
    assert "xray: UNKNOWN" in report
    assert "Владелец 127.0.0.1:10808 не установлен" in report
    assert "Не продолжайте до проверки владельца" in report
    assert "Оставьте системный SOCKS без изменений" in report
    assert "Xray не отвечает" not in report
