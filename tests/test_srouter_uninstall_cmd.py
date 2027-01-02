"""e2e-тесты srouter.cmd_uninstall: проброс статуса подсистем в ненулевой rc.

cmd_uninstall агрегирует множество шагов отката. Канон privileged-boundary-fail-closed (issue #94
DEFECT A): если критичная подсистема НЕ подтвердила откат (мёртвый прокси остался в gui-домене),
uninstall обязан вернуть ненулевой rc — НЕ рапортовать полный успех. Раньше env-cleanup возвращал
только строку, конкатенировавшуюся в сообщение → fail-open (rc=0 при живом socks5 в GUI).

Покрываем СВЯЗКУ: _remove_launchctl_env → cmd_uninstall rc. Изолированный контракт {ok:bool} покрыт
в test_srouter_codex_wrappers.py; здесь — что cmd_uninstall действительно пробрасывает ok=False в rc=2.
"""
from types import SimpleNamespace

import srouter
# Моки ставим на srouter_cli — модуль-ВЛАДЕЛЕЦ команд (#259). cmd_* резолвят свои
# глобалы в srouter_cli.__dict__, поэтому setattr(srouter, ...) был бы тихим no-op:
# имя на srouter есть (re-export), AttributeError не будет, а реальная реализация
# всё равно выполнится и полезет в ФС/сеть. Вызовы намеренно оставлены через srouter —
# они проверяют, что публичный контракт srouter.cmd_* по-прежнему ведёт в реализацию.
import srouter_cli


def _args(**over):
    """Минимальный args для cmd_uninstall (как argparse отдаёт). yes=True минует _prompt_bool."""
    base = dict(state=None, prefix=None, launchagents_dir=None, python=None, yes=True)
    base.update(over)
    return SimpleNamespace(**base)


def _stub_cmd_uninstall_internals(monkeypatch, *, env_ok, leftover=None, tty=True, actions=None):
    """Застенить все внешние сайд-эффекты cmd_uninstall, КРОМЕ _remove_launchctl_env.

    env_ok управляет возвратом _remove_launchctl_env (тестируемая связка). leftover (issue #110
    Дефект 1) управляет ключом leftover в apply_uninstall — частичный откат (srouter ставил, но не
    откатил) → cmd_uninstall меняет headline + rc=2. tty — есть ли терминал (минует ранний возврат
    «подтверждение требует терминал»).

    ИНВАРИАНТ: ВСЕ хелперы отката замокаются — cmd_uninstall после apply_uninstall вызывает
    _remove_active_split_route/claude_proxy.disable/_remove_ppp_hook/_remove_codex_wrappers/
    _remove_codex_zsh_function (issue #97)/_remove_home_bin_from_path, и КАЖДЫЙ лезет в реальную
    ФС/сеть/route. `_remove_codex_zsh_function` обязательно: без мока она резолвит реальный
    Path.home()/.zshrc и удаляет managed-блок — на машине разработчика с установленным srouter
    (маркер в ~/.zshrc есть) тест молча переписывает shell-конфиг. Cycle-review #108 cycle 2
    (Codex critical) — зафиксировано spy.
    """
    monkeypatch.setattr(srouter_cli, "_env_from_args", lambda args: SimpleNamespace())
    monkeypatch.setattr(srouter_cli, "make_privileged_runner", lambda *a, **k: (lambda cmd, t: {"rc": 0}))
    monkeypatch.setattr(srouter_cli, "build_uninstall_plan", lambda **k: {"state_readable": True})
    monkeypatch.setattr(srouter_cli, "format_uninstall_plan", lambda p: "")
    monkeypatch.setattr(srouter_cli, "stop_uninstall_agents", lambda *a, **k: {"ok": True, "actions": []})
    monkeypatch.setattr(srouter_cli, "_remove_optional_features", lambda *a: {"ok": True, "errors": []})
    monkeypatch.setattr(srouter_cli, "_restore_user_files", lambda *a: {"ok": True, "handled": [], "fallback": [], "blocked": [], "errors": []})
    monkeypatch.setattr(srouter_cli, "_remaining_user_artifacts", lambda *a: [])
    monkeypatch.setattr(srouter_cli.install_restore, "finish_file_restore", lambda *a: None)
    monkeypatch.setattr(srouter_cli, "purge_user_data", lambda *a: {"ok": True})
    monkeypatch.setattr(srouter_cli, "purge_system_data", lambda *a: {"ok": True})
    monkeypatch.setattr(srouter_cli, "remove_installed_dependencies", lambda *a: {"ok": True})
    monkeypatch.setattr(srouter.sys, "stdin", SimpleNamespace(isatty=lambda: tty))
    monkeypatch.setattr(srouter_cli, "apply_uninstall",
                        lambda **k: {"ok": True, "blocked": [], "leftover": leftover or [],
                                     "actions": actions or []})
    monkeypatch.setattr(srouter_cli, "_remove_active_split_route", lambda *a, **k: 0)
    monkeypatch.setattr(srouter_cli, "claude_proxy",
                        # *a/**k: cmd_uninstall передаёт state_path=#465 (плечо из выбранного state).
                        SimpleNamespace(disable=lambda *a, **k: {"ok": True}))
    # issue #130: git → SOCKS5 через gitconfig — disable симметричен enable в install.
    monkeypatch.setattr(srouter_cli, "git_proxy",
                        SimpleNamespace(disable=lambda: {"ok": True}))
    # issue #185: scoped SOCKS5 через VSCode http.proxy — disable симметричен enable в install.
    monkeypatch.setattr(srouter_cli, "vscode_proxy",
                        SimpleNamespace(disable=lambda: {"ok": True}))
    monkeypatch.setattr(srouter_cli, "_remove_ppp_hook", lambda *a, **k: "")
    monkeypatch.setattr(srouter_cli, "_remove_codex_wrappers", lambda: "")
    monkeypatch.setattr(srouter_cli, "chatgpt_env", lambda *a: ("", True))
    if hasattr(srouter_cli, "_remove_codex_zsh_function"):
        # issue #97: лезет в реальный ~/.zshrc (_zshrc_path = Path.home()/.zshrc, не замокан).
        monkeypatch.setattr(srouter_cli, "_remove_codex_zsh_function", lambda: "")
    monkeypatch.setattr(srouter_cli, "_remove_home_bin_from_path", lambda: "")
    monkeypatch.setattr(srouter_cli, "_remove_codex_isolation",
                        lambda *a: {"ok": True, "note": "Codex PF: mock."})
    monkeypatch.setattr(srouter_cli, "_remove_claude_app_wrapper", lambda: "")
    # issue #492: node_repl_proxy.rollback лезет в ~/.codex/config.toml — замокан.
    monkeypatch.setattr(srouter_cli, "node_repl_proxy",
                        SimpleNamespace(rollback=lambda **k: {"ok": True, "changed": False}))
    # ЕДИНСТВЕННЫЙ варьируемый параметр: статус env-cleanup.
    monkeypatch.setattr(srouter_cli, "_remove_launchctl_env",
                        lambda runner, env=None: {"ok": env_ok, "note": "Codex env: mock."})


def test_cmd_uninstall_returns_nonzero_when_env_not_removed(monkeypatch, capsys):
    """DEFECT A e2e: _remove_launchctl_env → ok=False (мёртвый прокси в gui) → cmd_uninstall rc=2.

    До фикса env_status был строкой и конкатенировался в сообщение → rc=0 (fail-open). Теперь
    ok=False пробрасывается в ненулевой rc: оператор видит, что uninstall НЕ завершён чисто.
    """
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=False)

    rc = srouter.cmd_uninstall(_args())

    assert rc == 2, f"env не снят → ненулевой rc (fail-closed), получил {rc}"
    err = capsys.readouterr().err.lower()
    assert "env" in err and "не" in err, f"stderr объясняет причину (env не снят): {err}"


def test_cmd_uninstall_returns_zero_when_env_removed(monkeypatch):
    """DEFECT A e2e (контроль): env ok=True (всё снято) → rc=0 — валидный путь не сломан."""
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True)

    rc = srouter.cmd_uninstall(_args())

    assert rc == 0, f"env снят → rc=0, получил {rc}"


def test_cmd_uninstall_reports_user_cleanup_failure(monkeypatch, capsys):
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True)
    monkeypatch.setattr(srouter_cli, "_remove_codex_isolation", lambda *a: {
        "ok": False, "note": "пользователь не удалён: eDSPermissionError"})
    assert srouter.cmd_uninstall(_args()) == 2
    output = capsys.readouterr()
    assert "Откат выполнен частично" in output.out
    assert "eDSPermissionError" in output.err
    assert "LaunchAgent: без изменений" in output.out
    assert "LaunchAgent удалён" not in output.out


def test_cmd_uninstall_reports_changed_categories(monkeypatch, capsys):
    """Позитивная ветка честного итога: actions с changed=True → «LaunchAgent: изменено».

    Ревью #415: стаб apply_uninstall без ключа actions не покрывал позитивную ветку —
    регрессия к статичному «без изменений» пережила бы сюиту. Мутационные инверсии:
    статичная строка валит первый ассерт, всегда-«изменено» валит негативный ассерт.
    """
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True,
                                  actions=[{"category": "launchagent", "changed": True}])

    assert srouter.cmd_uninstall(_args()) == 0
    out = capsys.readouterr().out
    assert "LaunchAgent: изменено" in out
    assert "LaunchAgent: без изменений" not in out


# ============================ -y/--yes минует TTY-gate (issue #106) ============================
# cmd_uninstall падал в не-TTY среде (cron/launchd/CI/фоновый процесс) ДАЖЕ с -y: isatty()-gate
# стоял ДО проверки args.yes. -y именно для того, чтобы промпт не требовался → TTY не требуется.
def test_cmd_uninstall_yes_works_without_tty(monkeypatch):
    """issue #106: не-TTY + yes=True → НЕ падает с «требует терминал», доходит до apply (rc=0)."""
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True, tty=False)

    rc = srouter.cmd_uninstall(_args(yes=True))

    assert rc == 0, f"не-TTY + -y должно работать как неинтерактивный запуск, получил {rc}"


def test_cmd_uninstall_no_tty_without_yes_fails_closed(monkeypatch, capsys):
    """issue #106 (fail-closed сохранён): не-TTY + yes=False → rc=2 с «требует терминал».

    Нельзя запускать uninstall неинтерактивно БЕЗ явного -y — иначе промпт _prompt_bool зависнет
    или прочитает EOF. Gate остаётся, но теперь он смотрит И isatty, И yes.
    """
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True, tty=False)

    rc = srouter.cmd_uninstall(_args(yes=False))

    assert rc == 2, f"не-TTY без -y → отказ (нет ни TTY, ни подтверждения), получил {rc}"
    err = capsys.readouterr().err.lower()
    assert "терминал" in err, f"stderr объясняет: нужен TTY или -y: {err}"


# ============================ issue #110 Дефект 1 e2e: leftover → partial headline + rc=2 ============================
# cmd_uninstall агрегирует apply_uninstall. До #110 apply_uninstall рапортовал ok=True БЕЗУСЛОВНО → rc=0
# «Откат завершён» даже когда srouter ставил компоненты, но не откатил их (нет backup/маркер пропал).
# Теперь apply_uninstall возвращает leftover, cmd_uninstall меняет headline + rc=2 и перечисляет leftover
# поимённо (иначе «частично» без деталей = новый обман). true-foreign НЕ попадает в leftover (см. unit-тесты).
def test_cmd_uninstall_partial_rc_when_leftover(monkeypatch, capsys):
    """Дефект 1 e2e: apply_uninstall вернул leftover → rc=2, headline «частично» + leftover поимённо.

    Сценарий: srouter ставил privoxy (state managed=True), но backup потерян / маркер пропал →
    uninstall не откатил конфиг, но не крашнулся (ok=True). cmd_uninstall ДОЛЖЕН сообщить честно:
    частично + rc=2 (не маскировать rc=0 «Откат завершён»).
    """
    _stub_cmd_uninstall_internals(
        monkeypatch, env_ok=True, tty=False,
        leftover=[{"name": "privoxy", "status": "managed — no safe backup/marker, left untouched",
                   "reason": "not restorable (no backup / marker missing)"}])

    rc = srouter.cmd_uninstall(_args(yes=True))

    assert rc == 2, "leftover (srouter ставил, не откатил) → rc=2 (частичный, fail-closed)"
    out = capsys.readouterr()
    assert "частично" in out.out.lower(), "headline «Откат выполнен частично»"
    assert "privoxy" in out.err, "leftover перечислен поимённо в stderr (детали, не обман)"


def test_cmd_uninstall_zero_rc_when_clean_rollback(monkeypatch):
    """Дефект 1 e2e (контроль): leftover=[] + env_ok=True → rc=0 «Откат завершён».

    Валидный полный откат не сломан: все компоненты restorable (откатились), env снят → честный rc=0.
    """
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True, leftover=[], tty=False)

    rc = srouter.cmd_uninstall(_args(yes=True))

    assert rc == 0, "полный откат (leftover=[], env снят) → rc=0"


# ============================ issue #130: git → SOCKS5 через gitconfig, снятие в uninstall =====
def test_cmd_uninstall_disables_git_proxy(monkeypatch):
    """issue #130: uninstall обязан вызвать git_proxy.disable() — убрать SOCKS5 из ~/.gitconfig,
    возвращая git к состоянию до srouter."""
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True, tty=False)
    calls = {"git_disable": 0}
    monkeypatch.setattr(srouter_cli, "git_proxy", SimpleNamespace(
        disable=lambda: (calls.__setitem__("git_disable", 1), {"ok": True})[1]))

    rc = srouter.cmd_uninstall(_args(yes=True))

    assert rc == 0
    assert calls["git_disable"] == 1, "uninstall обязан снять git-прокси автоматически (#130)"


def test_cmd_uninstall_returns_nonzero_when_git_proxy_not_removed(monkeypatch, capsys):
    """Regression (Codex cycle-review PR #221): git_proxy.disable() ok=False → rc=2 (fail-closed).

    До фикса gp["ok"] влиял только на текст сообщения (cp_note), не на итоговый rc — locked/
    read-only ~/.gitconfig или ошибка git config давали «Откат завершён» rc=0, пока git всё ещё
    указывал на мёртвый 127.0.0.1:10808 (xray уже остановлен apply_uninstall). Тот же класс бага,
    что issue #94 DEFECT A для env-cleanup — теперь применяем инвариант и к git-proxy.
    """
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True, tty=False)
    monkeypatch.setattr(srouter_cli, "git_proxy", SimpleNamespace(
        disable=lambda: {"ok": False, "err": "git config --unset failed"}))

    rc = srouter.cmd_uninstall(_args(yes=True))

    assert rc == 2, f"git-proxy не снят → ненулевой rc (fail-closed), получил {rc}"
    err = capsys.readouterr().err.lower()
    assert "git" in err, f"stderr объясняет причину (git-proxy не снят): {err}"


# ==================== issue #436: uninstall снимает НАШЕ scmProxyUrl AO-демона ====================
def test_cmd_uninstall_disables_ao_scm_proxy(monkeypatch):
    """issue #436: uninstall обязан снять наш scmProxyUrl (== socks5h:10808) — после остановки
    xray мёртвый прокси в демоне ломал бы его SCM-клиентов. Value-match: чужое не трогаем."""
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True, tty=False)
    calls = {"ao_disable": 0}
    monkeypatch.setattr(srouter_cli, "ao_proxy", SimpleNamespace(
        disable=lambda: (calls.__setitem__("ao_disable", 1), {"ok": True, "changed": True})[1]))

    rc = srouter.cmd_uninstall(_args(yes=True))

    assert rc == 0
    assert calls["ao_disable"] == 1, "uninstall обязан снять scmProxyUrl AO (issue #436)"


# ============== issue #492: uninstall снимает НАШИ ключи прокси из окружения MCP node_repl ==============
def test_cmd_uninstall_rolls_back_node_repl_proxy(monkeypatch):
    """issue #492: после остановки xray мёртвый прокси в [mcp_servers.node_repl.env] ломал бы
    node_repl — uninstall обязан вызвать node_repl_proxy.rollback (value-match: чужое не трогаем)."""
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True, tty=False)
    calls = []
    monkeypatch.setattr(srouter_cli, "node_repl_proxy", SimpleNamespace(
        rollback=lambda **k: (calls.append(k), {"ok": True, "changed": True})[1]))

    rc = srouter.cmd_uninstall(_args(yes=True))

    assert rc == 0
    assert len(calls) == 1, "uninstall обязан откатить прокси окружения node_repl (issue #492)"


def test_cmd_uninstall_returns_nonzero_when_node_repl_proxy_not_removed(monkeypatch, capsys):
    """Тот же инвариант, что для git-proxy и env-cleanup: rollback ok=False → rc=2, а не тихий успех."""
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True, tty=False)
    monkeypatch.setattr(srouter_cli, "node_repl_proxy", SimpleNamespace(
        rollback=lambda **k: {"ok": False, "err": "конфиг занят"}))

    rc = srouter.cmd_uninstall(_args(yes=True))

    assert rc == 2
    err = capsys.readouterr().err.lower()
    assert "node_repl" in err and "конфиг занят" in err, err


def test_uninstall_removes_only_managed_steam_proxy(monkeypatch, tmp_path):
    _stub_cmd_uninstall_internals(monkeypatch, env_ok=True, tty=False)
    steam = srouter_cli.steam_proxy
    path = tmp_path / "proxyconfig.vdf"
    monkeypatch.setattr(steam, "CONFIG", path)
    path.write_bytes(steam._VDF)
    assert srouter.cmd_uninstall(_args(yes=True)) == 0
    assert not path.exists()
    path.write_bytes(b"other")
    assert srouter.cmd_uninstall(_args(yes=True)) == 0
    assert path.read_bytes() == b"other"
