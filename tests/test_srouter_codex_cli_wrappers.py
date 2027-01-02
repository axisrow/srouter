"""Общие test-cases srouter codex SOCKS5-wrappers + launchctl env + PATH.

Codex (CLI + App) идёт напрямую в xray (10808), минуя privoxy (портит WS): ALL_PROXY — SOCKS5,
HTTP(S)_PROXY — HTTP-плечо того же входа, NODE_USE_ENV_PROXY=1 (#499).
srouter install ставит ~/bin/codex-srouter + ~/bin/codex-app-proxy + LaunchAgent env-plist + ~/bin в PATH;
uninstall убирает. Канон — _install_ppp_hook/_remove_ppp_hook (best-effort, marker-gate «чужое не
трогать», строка-статус).

Issue #251: subprocess.run(...) на реальный wrapper-скрипт использует timeout=30/45 (не 10/15) — под
pytest-xdist -n 8 несколько десятков таких вызовов исполняются одновременно (каждый сам по себе
спавнит readlink/stat/grep/env), и CPU-contention на 10-ядерной машине не укладывается в 10-15с
(эмпирически подтверждено: TimeoutExpired ровно на границе timeout, воспроизводится с чистым PATH без
реального ~/bin — т.е. дело не в гонке за общий каталог, а в тесном таймауте под параллельной нагрузкой).
"""
import json
import os
import subprocess
from pathlib import Path

import pytest

import codex_wrappers
import srouter


def _mock_home(monkeypatch, tmp_path):
    """Мок HOME → tmp/home (~/bin должен быть в tmp, не реальный ~)."""
    home = tmp_path / "home"
    home.mkdir()
    (home / "bin").mkdir()
    (home / "Library" / "LaunchAgents").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", lambda: home)
    return home


def _env(tmp_path):
    """Минимальный InstallEnv: root=реальный репо (шаблоны launchagents/ оттуда).
    launchagent_dir = home/Library/LaunchAgents (как прод) — _install_launchctl_env пишет туда,
    _remove_launchctl_env ищет там же; путь должен совпадать."""
    home = Path.home()  # monkeypatched _mock_home
    import install_lib
    return install_lib.InstallEnv(
        root=Path(__file__).resolve().parent.parent,
        prefix=tmp_path / "homebrew",
        state_path=tmp_path / "srouter.local.json",
        launchagent_dir=home / "Library" / "LaunchAgents",
        python_bin="/usr/bin/python3",
        now="2026-07-04T00-00-00Z",
    )


def _markers():
    """Маркеры из CODEX_WRAPPERS: {name: marker}."""
    return {name: marker for name, _, marker in srouter.CODEX_WRAPPERS}


def _cli_wrapper_name():
    """Имя CLI-wrapper'а в ~/bin (первая запись CODEX_WRAPPERS) — единый источник правды."""
    return srouter.CODEX_WRAPPERS[0][0]


def _cli_wrapper_path():
    """Путь к CLI-wrapper в ~/bin (для тестов — через канон _codex_wrapper_path)."""
    return srouter._codex_wrapper_path(_cli_wrapper_name())


# ============================ _install/_remove_codex_wrappers ============================
def test_install_creates_wrappers(monkeypatch, tmp_path):
    """install ставит ~/bin/codex-srouter + ~/bin/codex-app-proxy с маркером + socks5h + executable.

    Issue #169: CLI-wrapper переименован codex → codex-srouter — убрать коллизию неймспейса
    (wrapper и real binary оба звались codex). Имя берётся из CODEX_WRAPPERS (единый источник)."""
    home = _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    bin_dir = home / "bin"
    markers = _markers()

    note = srouter._install_codex_wrappers(env)

    assert "установ" in note.lower(), f"install должен éxito: {note}"
    assert "минуя privoxy" in note and "SOCKS5 минуя" not in note, \
        f"статус install описывает текущий транспорт (HTTP-плечо + SOCKS5h, #499): {note}"
    for name, marker in markers.items():
        w = bin_dir / name
        assert w.exists(), f"~/bin/{name} создан"
        text = w.read_text(encoding="utf-8")
        assert marker in text, f"~/bin/{name} содержит srouter-маркер"
        assert os.access(w, os.X_OK), f"~/bin/{name} executable"
    # Issue #169 — rename: CLI-wrapper файл называется codex-srouter, НЕ codex (коллизия с real binary).
    assert _cli_wrapper_name() == "codex-srouter", "CLI-wrapper переименован в codex-srouter (#169)"
    assert (bin_dir / "codex-srouter").exists(), "wrapper под именем codex-srouter"
    assert not (bin_dir / "codex").exists(), "старого ~/bin/codex НЕТ (rename, коллизия устранена)"
    # CLI wrapper: контракт один для любого вызова (#499) — HTTP(S)_PROXY = HTTP-плечо того же входа
    # xray, ALL_PROXY = socks5h (DNS via proxy для GFW), NODE_USE_ENV_PROXY=1 задан явно; env -u
    # санирует унаследованный прокси (от ~/.claude/settings.json env) + exec реального codex.
    # Issue #96: без очистки privoxy из окружения Codex идёт через 8118 → privoxy режёт WS →
    # "Falling back to HTTPS".
    cli_text = (bin_dir / "codex-srouter").read_text(encoding="utf-8")
    assert "socks5h://" in cli_text, "ALL_PROXY использует socks5h (DNS via proxy)"
    assert "exec " in cli_text, "CLI exec'ает реальный codex"
    # env -u для всех 8 прокси-переменных (верхний/нижний регистр + ALL_PROXY + NO_PROXY).
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                "http_proxy", "https_proxy", "all_proxy",
                "NO_PROXY", "no_proxy"):
        assert f"-u {var}" in cli_text, f"CLI очищает унаследованную {var} через env -u (#96)"
    # НИ ОДНОГО упоминания privoxy/8118 — launcher не должен тащить privoxy.
    assert "8118" not in cli_text, "CLI launcher не содержит privoxy-порт (#96)"
    assert 'HTTP_PROXY="$HTTP_PROXY_URL" HTTPS_PROXY="$HTTP_PROXY_URL" ALL_PROXY="$PROXY"' in cli_text, \
        "HTTP(S)_PROXY — HTTP-плечо, SOCKS5h только в ALL_PROXY: Node с флагом не принимает SOCKS (#499)"
    assert "NODE_USE_ENV_PROXY=1" in cli_text, "флаг задан явно: сетевые Node-клиенты идут через прокси (#499)"
    assert "127.0.0.1:10808" in cli_text, "CLI指向 xray SOCKS5 10808"
    app_text = (bin_dir / "codex-app-proxy").read_text(encoding="utf-8")
    assert 'CHROMIUM_PROXY_URL="socks5://127.0.0.1:10808"' in app_text
    open_args, chromium_args = app_text.split('--args "--proxy-server=$CHROMIUM_PROXY_URL"')
    assert '"$@"' in chromium_args
    assert 'APP_PROXY_URL="socks5h://127.0.0.1:10808"' in open_args
    assert 'LOOPBACK="localhost,127.0.0.1,::1"' in open_args
    assert '--env "NODE_USE_ENV_PROXY=1"' in open_args
    assert 'APP_HTTP_PROXY_URL="http://127.0.0.1:10808"' in open_args, \
        "HTTP-плечо Node рендерится из клиентов-настройки (#465), не деривируется в shell"
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        assert f'--env "{key}=$APP_HTTP_PROXY_URL"' in open_args
    for key in ("ALL_PROXY", "all_proxy"):
        assert f'--env "{key}=$APP_PROXY_URL"' in open_args
    for key in ("NO_PROXY", "no_proxy"):
        assert f'--env "{key}=$LOOPBACK"' in open_args
    assert "ChatGPT.app" in app_text, "App wrapper поддерживает фактическое имя ChatGPT.app"
    assert "CFBundleExecutable" in app_text, "App wrapper не предполагает executable Codex"
    assert 'pgrep -x "$APP_EXEC_NAME"' in app_text, "работающее приложение требует штатного перезапуска"
    assert 'tell application id' not in app_text and 'pkill -x' not in app_text
    assert "Заверши его штатно" in app_text


def test_install_marker_gate_foreign_not_touched(monkeypatch, tmp_path):
    """Чужой ~/bin/codex-srouter (без маркера srouter) — НЕ перезаписывать (unmarked → WARN, #112 Часть 4)."""
    home = _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    foreign = "# my custom codex wrapper\n#!/bin/sh\nexec /usr/local/bin/codex\n"
    (home / "bin" / "codex-srouter").write_text(foreign, encoding="utf-8")

    note = srouter._install_codex_wrappers(env)

    # #112 Часть 4: unmarked wrapper (нет current, нет legacy) → WARN «без srouter-маркера — не трогаем».
    # Формулировка migration-aware (отличает unmarked от чисто-foreign для оператора), семантика та же.
    assert "не трогаем" in note.lower() or "чуж" in note.lower(), \
        f"unmarked/foreign wrapper → WARN, не перезаписывать: {note}"
    assert (home / "bin" / "codex-srouter").read_text(encoding="utf-8") == foreign


# ===================== #465: единые настройки клиентов (srouter.local.json) =====================

def _write_clients_state(env, clients):
    """Секция clients в state по каноническому пути env.state_path — единственный источник
    настроек прокси клиентов (#465). Тесты не зависят от реального HOME/state."""
    Path(env.state_path).write_text(json.dumps({"clients": clients}), encoding="utf-8")


def test_app_wrapper_renders_independent_client_ports(monkeypatch, tmp_path):
    """Критерий #465 «клиенты с разными настройками работают одновременно»: ChatGPT на
    нестандартном порту 24680, CLI на другом 11080 — каждый по своему. Схемы по потребителям
    App: Chromium socks5://, Node http://, Rust ALL_PROXY socks5h://. Dock-блок #469
    (pgrep-отказ без принудительного завершения) сохранён."""
    home = _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    _write_clients_state(env, {
        "chatgpt_app": {"proxy": "socks5h://127.0.0.1:24680"},
        "codex_cli": {"proxy": "socks5h://127.0.0.1:11080"},
    })

    note = srouter._install_codex_wrappers(env)

    assert "ВНИМАНИЕ" not in note, f"валидные настройки не дают предупреждений: {note}"
    app_text = (home / "bin" / "codex-app-proxy").read_text(encoding="utf-8")
    cli_text = (home / "bin" / "codex-srouter").read_text(encoding="utf-8")
    # CLI — только свой порт, в обеих формах одного входа (#499).
    assert 'PROXY="socks5h://127.0.0.1:11080"' in cli_text
    assert 'HTTP_PROXY_URL="http://127.0.0.1:11080"' in cli_text, "HTTP-плечо CLI — тот же настроенный порт"
    assert "10808" not in cli_text and "24680" not in cli_text, "CLI изолирован от App-порта"
    # App — три формы одного входа 24680.
    assert 'CHROMIUM_PROXY_URL="socks5://127.0.0.1:24680"' in app_text, \
        "Chromium получает socks5-форму (не понимает socks5h)"
    assert 'APP_PROXY_URL="socks5h://127.0.0.1:24680"' in app_text, "Rust ALL_PROXY — socks5h"
    assert 'APP_HTTP_PROXY_URL="http://127.0.0.1:24680"' in app_text, "Node — http-форма"
    assert "11080" not in app_text, "App изолирован от CLI-порта"
    # Dock-блок #469: штатный отказ при живом приложении, никаких принудительных завершений.
    assert 'pgrep -x "$APP_EXEC_NAME"' in app_text
    assert "Заверши его штатно" in app_text
    assert "pkill" not in app_text and "tell application id" not in app_text


def test_https_client_proxy_not_downgraded(monkeypatch, tmp_path):
    """https-настройка ChatGPT не понижается до http: Node/Rust плечо и Chromium-форма
    остаются https (тихое ослабление TLS запрещено)."""
    home = _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    _write_clients_state(env, {"chatgpt_app": {"proxy": "https://127.0.0.1:8443"}})

    srouter._install_codex_wrappers(env)

    app_text = (home / "bin" / "codex-app-proxy").read_text(encoding="utf-8")
    assert 'APP_PROXY_URL="https://127.0.0.1:8443"' in app_text
    assert 'APP_HTTP_PROXY_URL="https://127.0.0.1:8443"' in app_text
    assert 'CHROMIUM_PROXY_URL="https://127.0.0.1:8443"' in app_text


def test_invalid_configured_client_proxy_falls_back_with_warning(monkeypatch, tmp_path):
    """Битые настроенные значения (не loopback / без порта) → канонический дефолт в рендере
    + ВНИМАНИЕ в статусе на каждый клиент; исходная строка не эхится; fallback не молчит."""
    home = _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    _write_clients_state(env, {"chatgpt_app": {"proxy": "http://10.9.9.9:8118"},
                               "codex_cli": {"proxy": "socks5h://127.0.0.1"}})

    note = srouter._install_codex_wrappers(env)

    app_text = (home / "bin" / "codex-app-proxy").read_text(encoding="utf-8")
    cli_text = (home / "bin" / "codex-srouter").read_text(encoding="utf-8")
    assert 'CHROMIUM_PROXY_URL="socks5://127.0.0.1:10808"' in app_text, "App — канонический дефолт"
    assert "10808" in cli_text, "CLI — канонический дефолт"
    assert note.count("ВНИМАНИЕ") == 2, f"по предупреждению на каждый битый клиент: {note}"
    assert "10.9.9.9" not in note, "сырое настроенное значение не эхится в статусе"


def test_unreadable_state_falls_back_with_warning(monkeypatch, tmp_path):
    """Нечитаемый state → канонический дефолт + ВНИМАНИЕ (не тихий дефолт)."""
    home = _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    Path(env.state_path).write_text("{broken json", encoding="utf-8")

    note = srouter._install_codex_wrappers(env)

    assert "нечитаем" in note and "ВНИМАНИЕ" in note
    app_text = (home / "bin" / "codex-app-proxy").read_text(encoding="utf-8")
    assert 'CHROMIUM_PROXY_URL="socks5://127.0.0.1:10808"' in app_text


def test_cli_launcher_renders_configured_proxy(monkeypatch, tmp_path):
    """Launcher рендерит __SROUTER_CODEX_PROXY_URL__/__SROUTER_CODEX_NO_PROXY__ из модульных
    констант, а не хардкодит 10808. Меняем источник — меняется launcher (#96, anti-drift).

    CLI-wrapper рендерит CODEX_NO_PROXY_LOOPBACK (loopback-only, БЕЗ z.ai — санитизация #96),
    НЕ CODEX_NO_PROXY (z.ai релевантен только launchctl-gui moonbridge)."""
    _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    # Константы живут в codex_wrappers (#228) — патчим модуль-владелец, т.к. именно оттуда
    # _install_codex_wrappers их читает. Через srouter (re-export) патч бы не подействовал.
    monkeypatch.setattr(codex_wrappers, "_CODEX_PROXY_URL", "socks5h://127.0.0.1:99999")
    monkeypatch.setattr(codex_wrappers, "CODEX_NO_PROXY_LOOPBACK", "localhost,internal")

    srouter._install_codex_wrappers(env)
    cli_text = (Path.home() / "bin" / _cli_wrapper_name()).read_text(encoding="utf-8")

    assert "127.0.0.1:99999" in cli_text, "launcher использует отрендеренный _CODEX_PROXY_URL"
    assert "internal" in cli_text, "launcher использует отрендеренный CODEX_NO_PROXY_LOOPBACK"
    assert "10808" not in cli_text, "launcher НЕ хардкодит 10808 литералом"


def _install_with_fake_codex(monkeypatch, tmp_path, fake_codex):
    """Общий хелпер интеграционных тестов launcher'а. monkeypatch _codex_bin_path → заглушка как
    install-time GATE (есть ли codex вообще), и делает её достижимой как `codex` в PATH
    вызывающего — wrapper с #144 runtime-резолвит binary по PATH минуя себя, путь НЕ вшивается.
    Заглушка кладётся в tmp_path/fakebin/codex, fakebin добавлен в PATH через monkeypatch.setenv
    (наследуется env={**os.environ, ...}). Возвращает путь к wrapper.

    #257: заглушка — hardlink на прогретую session-мастер-копию (фикстура fake_codex), поведение
    задаётся env SROUTER_FAKE_* при запуске. Новый inode стоил бы ~0.4s syspolicyd-штрафа."""
    _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    fakebin = tmp_path / "fakebin"
    stub = fake_codex(fakebin / "codex")
    monkeypatch.setattr(codex_wrappers, "_codex_bin_path", lambda: str(stub))
    # ~/bin ПЕРЕД fakebin: проверяем, что wrapper пропускает себя и берёт fakebin/codex (антирекурсия).
    monkeypatch.setenv("PATH", f"{Path.home() / 'bin'}:{fakebin}:/usr/bin:/bin")
    srouter._install_codex_wrappers(env)
    return Path.home() / "bin" / _cli_wrapper_name()


def test_cli_launcher_clears_inherited_privoxy_env(monkeypatch, tmp_path, fake_codex):
    """Интеграционный (#96 core): запуск ~/bin/codex-srouter с унаследованным privoxy-окружением →
    дочерний codex видит контракт xray, privoxy (8118) отсутствует. Доказывает env -u работает.

    Fake-codex дампит своё окружение построчно KEY=value — проверяем значения 8 переменных.
    #499: HTTP(S)_PROXY — HTTP-плечо того же входа (Node с NODE_USE_ENV_PROXY не принимает SOCKS),
    ALL_PROXY — SOCKS5h.
    """
    out_file = tmp_path / "child-env.txt"
    wrapper = _install_with_fake_codex(monkeypatch, tmp_path, fake_codex)
    # Наследуем privoxy-окружение (как от ~/.claude/settings.json env).
    inherited = {
        "HTTP_PROXY": "http://127.0.0.1:8118", "HTTPS_PROXY": "http://127.0.0.1:8118",
        "ALL_PROXY": "http://127.0.0.1:8118",
        "http_proxy": "http://127.0.0.1:8118", "https_proxy": "http://127.0.0.1:8118",
        "all_proxy": "http://127.0.0.1:8118",
        "NO_PROXY": "localhost,127.0.0.1,::1,z.ai", "no_proxy": "localhost,127.0.0.1,::1,z.ai",
        "SROUTER_FAKE_ENV": str(out_file),
    }
    subprocess.run([str(wrapper), "arg1"], env={**os.environ, **inherited},
                   check=True, timeout=30)
    child = dict(
        line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines() if "=" in line
    )
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        assert child[k] == "http://127.0.0.1:10808", \
            f"{k} = HTTP-плечо входа xray в дочернем процессе (#499): {child[k]}"
        assert "8118" not in child[k], f"{k} не содержит privoxy-порт"
    for k in ("ALL_PROXY", "all_proxy"):
        assert child[k] == "socks5h://127.0.0.1:10808", \
            f"{k} = SOCKS5 в дочернем процессе (не унаследованный privoxy): {child[k]}"
        assert "8118" not in child[k], f"{k} не содержит privoxy-порт"
    assert "z.ai" not in child["NO_PROXY"], "NO_PROXY очищен от чужих z.ai-исключений"


def test_cli_launcher_forwards_argv_verbatim(monkeypatch, tmp_path, fake_codex):
    """argv доходит до codex-бинаря как есть: пробелы, кавычки, glob-символы, ведущие дефисы."""
    argv_file = tmp_path / "argv.txt"
    wrapper = _install_with_fake_codex(monkeypatch, tmp_path, fake_codex)
    args = ["--flag", "with space", "with'quote", "*.glob", "--", "-leading-dash"]
    subprocess.run([str(wrapper), *args],
                   env={**os.environ, "SROUTER_FAKE_ARGV": str(argv_file)},
                   check=True, timeout=30)
    forwarded = argv_file.read_text(encoding="utf-8").splitlines()
    assert forwarded == args, f"argv проброшен verbatim: {forwarded}"


def test_cli_launcher_propagates_exit_status(monkeypatch, tmp_path, fake_codex):
    """exec пробрасывает exit-код реального codex (например 23) — без потерь.

    #257: timeout обязателен — без него зависший wrapper держал бы прогон бесконечно (единственный
    subprocess.run без timeout в файле)."""
    wrapper = _install_with_fake_codex(monkeypatch, tmp_path, fake_codex)
    rc = subprocess.run([str(wrapper)], env={**os.environ, "SROUTER_FAKE_RC": "23"},
                        timeout=30).returncode
    assert rc == 23, f"launcher возвращает реальный exit-код: {rc}"


def test_install_idempotent(monkeypatch, tmp_path):
    """Повторный install на srouter-managed wrapper — обновляет, не падает."""
    home = _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    srouter._install_codex_wrappers(env)
    first = (home / "bin" / _cli_wrapper_name()).read_text(encoding="utf-8")
    srouter._install_codex_wrappers(env)  # повторный
    second = (home / "bin" / _cli_wrapper_name()).read_text(encoding="utf-8")
    assert first == second, "повторный install = idempotent"


def test_remove_deletes_managed(monkeypatch, tmp_path):
    """uninstall удаляет wrappers если они srouter-managed."""
    home = _mock_home(monkeypatch, tmp_path)
    srouter._install_codex_wrappers(_env(tmp_path))
    assert (home / "bin" / _cli_wrapper_name()).exists()

    note = srouter._remove_codex_wrappers()

    assert "удалён" in note.lower()
    assert not (home / "bin" / _cli_wrapper_name()).exists()
    assert not (home / "bin" / "codex-app-proxy").exists()


def test_remove_marker_gate_foreign(monkeypatch, tmp_path):
    """Чужой wrapper (без маркера) — НЕ удалять."""
    home = _mock_home(monkeypatch, tmp_path)
    foreign = "# my custom\n#!/bin/sh\nexec codex\n"
    (home / "bin" / _cli_wrapper_name()).write_text(foreign, encoding="utf-8")

    note = srouter._remove_codex_wrappers()

    assert "чуж" in note.lower()
    assert (home / "bin" / _cli_wrapper_name()).read_text(encoding="utf-8") == foreign


# ============================ issue #144: wrapper runtime-резолвит binary (подход A) ============================
# ДЫРА: srouter.py _codex_bin_path() хардкодил ОДИН codex-binary в __SROUTER_CODEX_BIN__; >1 binary на
# диске или caller с другим PATH → второй codex идёт напрямую, fail-closed нарушен.
#
# ФИКС (A): wrapper НЕ хардкодит binary, а runtime-резолвит его по PATH ВЫЗЫВАЮЩЕЙ оболочки, МИНУЯ
# сам себя (антирекурсия). Один wrapper ловит любую версию codex, оказавшуюся в PATH caller'а.
# Это best-effort layer (не fail-closed): честный kill-switch = PF (isolate_firewall.py, отдельная граница).


def test_wrapper_does_not_hardcode_bin_placeholder(monkeypatch, tmp_path):
    """#144(A): отрендеренный wrapper НЕ содержит литерального __SROUTER_CODEX_BIN__ и НЕ вшивает
    абсолютный путь найденного binary. Binary резолвится в runtime по PATH, а не вшит в install-time."""
    home = _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    # Даже когда codex найден, путь НЕ должен попасть в wrapper.
    fake_bin = tmp_path / "realcodex"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    monkeypatch.setattr(codex_wrappers, "_codex_bin_path", lambda: str(fake_bin))

    srouter._install_codex_wrappers(env)
    cli_text = (home / "bin" / _cli_wrapper_name()).read_text(encoding="utf-8")

    assert "__SROUTER_CODEX_BIN__" not in cli_text, "плейсхолдер должен быть заменён runtime-резолвом"
    assert str(fake_bin) not in cli_text, "абсолютный путь binary НЕ вшит (#144 runtime-резолв)"
    assert "/opt/homebrew/bin/codex" not in cli_text, "хардкод homebrew-пути отсутствует"


def _install_with_path_resolving_wrapper(monkeypatch, tmp_path):
    """Install wrapper БЕЗ вшитого binary (подход A): _codex_bin_path возвращает found (чтобы install
    не упал на «binary не найден»), но путь не используется в рендере. Возвращает путь к wrapper."""
    _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    # Наличие codex нужно install'у как gate (WARN если совсем нет), но путь не вшивается.
    monkeypatch.setattr(codex_wrappers, "_codex_bin_path", lambda: str(tmp_path / "any-codex"))
    srouter._install_codex_wrappers(env)
    return Path.home() / "bin" / _cli_wrapper_name()


def test_wrapper_runtime_resolves_codex_from_caller_path(monkeypatch, tmp_path, fake_codex):
    """#144(A) core: wrapper в runtime находит codex из PATH ВЫЗЫВАЮЩЕЙ оболочки (минуя себя) и exec'ает
    именно его. Смена binary в PATH НЕ требует reinstall wrapper'а — runtime всегда берёт текущий.

    Fake codex пишет маркер своего пути → проверяем, что exec'нут именно тот codex, что первым в PATH.
    """
    called = tmp_path / "called-codex.txt"
    codex_dir = tmp_path / "codexbin"
    fake_codex(codex_dir / "codex")
    wrapper = _install_with_path_resolving_wrapper(monkeypatch, tmp_path)

    subprocess.run([str(wrapper), "x"],
                    env={**os.environ, "PATH": f"{Path.home() / 'bin'}:{codex_dir}:/usr/bin:/bin",
                         "SROUTER_FAKE_OUT": str(called), "SROUTER_FAKE_TAG": "real-codex"},
                    check=True, timeout=30)
    assert called.exists(), "wrapper runtime-резолвнул и exec'нул codex из PATH"
    assert called.read_text(encoding="utf-8") == "real-codex", "exec'нут именно codex из PATH caller'а"


def test_wrapper_skips_itself_no_recursion(monkeypatch, tmp_path, fake_codex):
    """#144(A) антирекурсия: wrapper НЕ находит сам себя как реальный binary. ~/bin/codex = wrapper,
    он первый в PATH → wrapper обязан его ПРОПУСТИТЬ и взять следующий codex, иначе бесконечный цикл."""
    called = tmp_path / "called.txt"
    fake_codex(tmp_path / "other" / "codex")
    wrapper = _install_with_path_resolving_wrapper(monkeypatch, tmp_path)

    # ~/bin ПЕРВЫМ в PATH (там wrapper), затем каталог с реальным codex. Без skip-self — рекурсия/timeout.
    subprocess.run([str(wrapper), "x"],
                    env={**os.environ, "PATH": f"{Path.home() / 'bin'}:{tmp_path / 'other'}:/usr/bin:/bin",
                         "SROUTER_FAKE_OUT": str(called), "SROUTER_FAKE_TAG": "real"},
                    check=True, timeout=30)
    assert called.exists() and called.read_text(encoding="utf-8") == "real", \
        "wrapper пропустил себя (антирекурсия) и взял следующий codex из PATH"


def test_wrapper_skips_itself_hardlink_no_recursion(monkeypatch, tmp_path, fake_codex):
    """#144(A) антирекурсия — hardlink-случай (корневой инвариант «wrapper не exec'нет сам себя»).

    Hardlink-копия wrapper'а в другой PATH-директории: тот же inode, но ДРУГОЙ realpath.
    Сравнение только по realpath (пути) НЕ распознаёт hardlink как себя → бесконечная рекурсия.
    Антирекурсия обязана ловить и hardlink (inode+device совпадают), не только symlink (realpath).

    Без фикса: wrapper берёт hardlink как «реальный codex» → exec'ает копию себя → снова → timeout.
    """
    called = tmp_path / "called.txt"
    fake_codex(tmp_path / "realdir" / "codex")
    wrapper = _install_with_path_resolving_wrapper(monkeypatch, tmp_path)
    # hardbin/codex — HARDLINK на wrapper (тот же inode, другой путь). os.link создаёт hardlink.
    # ВАЖНО (#257): здесь hardlink делается на WRAPPER, а не на fake-codex — это предмет теста,
    # его подменять прогретой заглушкой нельзя (превратило бы антирекурсию в no-op).
    hardbin = tmp_path / "hardbin"
    hardbin.mkdir()
    os.link(str(wrapper), str(hardbin / "codex"))
    assert os.stat(wrapper).st_ino == os.stat(hardbin / "codex").st_ino, "precondition: hardlink = тот же inode"
    # hardbin ПЕРВЫМ (минуя wrapper в ~/bin), затем realdir. Без hardlink-aware skip → рекурсия/timeout.
    try:
        subprocess.run([str(wrapper), "x"],
                        env={**os.environ,
                             "PATH": f"{Path.home() / 'bin'}:{hardbin}:{tmp_path / 'realdir'}:/usr/bin:/bin",
                             "SROUTER_FAKE_OUT": str(called), "SROUTER_FAKE_TAG": "real"},
                        check=True, timeout=30)
    except subprocess.TimeoutExpired:
        pytest.fail("hardlink-копия wrapper'а в PATH вызвала рекурсию (антирекурсия не ловит hardlink)")
    assert called.exists() and called.read_text(encoding="utf-8") == "real", \
        "wrapper пропустил hardlink-копию себя (inode-aware антирекурсия) и взял реальный codex"


def test_wrapper_skips_other_managed_copy_no_recursion(monkeypatch, tmp_path, fake_codex):
    """#144(A) антирекурсия — корневой инвариант: wrapper НЕ exec'нит ДРУГУЮ управляемую srouter-копию.

    Две НЕЗАВИСИМЫЕ копии managed wrapper'а в PATH (разные inode, разные realpath — например текущая
    ~/bin/codex + stale-копия из прежней установки/миграции). inode/realpath их различают → копия A
    принимает B за «реальный codex» и exec'ает её; B принимает A → бесконечный ping-pong через exec
    → зависание. Управляемый wrapper отличим от реального codex ТОЛЬКО по srouter-маркеру в содержимом,
    не по пути/inode. Антирекурсия обязана skip'ать любого кандидата, несущего srouter-маркер wrapper'а.
    """
    called = tmp_path / "called.txt"
    fake_codex(tmp_path / "realdir" / "codex")
    wrapper = _install_with_path_resolving_wrapper(monkeypatch, tmp_path)
    # stalebin/codex — ВТОРАЯ независимая копия managed wrapper'а (другой путь, другой inode).
    # ВАЖНО (#257): копия делается с WRAPPER'а (write_text = намеренно новый inode) — это предмет
    # теста, прогретой заглушкой не подменяется. Штраф syspolicyd тут оплачивается осознанно.
    stalebin = tmp_path / "stalebin"
    stalebin.mkdir()
    (stalebin / "codex").write_text(wrapper.read_text(encoding="utf-8"), encoding="utf-8")
    (stalebin / "codex").chmod(0o755)
    assert os.stat(wrapper).st_ino != os.stat(stalebin / "codex").st_ino, "precondition: разные inode (не hardlink)"
    # ~/bin (копия A) → stalebin (копия B) → realdir. Без marker-aware skip → A↔B рекурсия/timeout.
    try:
        subprocess.run([str(wrapper), "x"],
                        env={**os.environ,
                             "PATH": f"{Path.home() / 'bin'}:{stalebin}:{tmp_path / 'realdir'}:/usr/bin:/bin",
                             "SROUTER_FAKE_OUT": str(called), "SROUTER_FAKE_TAG": "real"},
                        check=True, timeout=30)
    except subprocess.TimeoutExpired:
        pytest.fail("две управляемые копии wrapper'а в PATH вызвали ping-pong рекурсию "
                    "(антирекурсия не распознаёт srouter-маркер у другой копии)")
    assert called.exists() and called.read_text(encoding="utf-8") == "real", \
        "wrapper пропустил ДРУГУЮ managed-копию (по srouter-маркеру) и взял реальный codex"


def test_wrapper_picks_second_codex_when_two_binaries(monkeypatch, tmp_path):
    """#144 корень дыры: на диске ДВА разных codex-binary. Caller с PATH, ведущим ко второму, должен
    попасть в него через wrapper (а не в вшитый-единственный, как раньше).

    Две директории, в каждой свой codex (пишут разные маркеры). Wrapper runtime берёт тот, что в PATH
    вызывающего — независимо от того, что нашёл _codex_bin_path в install-time.
    """
    first_called = tmp_path / "first.txt"
    second_called = tmp_path / "second.txt"
    d1 = tmp_path / "d1"
    d2 = tmp_path / "d2"
    d1.mkdir(); d2.mkdir()
    (d1 / "codex").write_text(f"#!/bin/sh\nprintf 'first' > {first_called}\n", encoding="utf-8")
    (d1 / "codex").chmod(0o755)
    (d2 / "codex").write_text(f"#!/bin/sh\nprintf 'second' > {second_called}\n", encoding="utf-8")
    (d2 / "codex").chmod(0o755)
    # install-time нашёл d1/codex (раньше вшло бы в __SROUTER_CODEX_BIN__ и d2 был бы проигнорирован).
    monkeypatch.setattr(codex_wrappers, "_codex_bin_path", lambda: str(d1 / "codex"))
    _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    srouter._install_codex_wrappers(env)
    wrapper = Path.home() / "bin" / _cli_wrapper_name()

    # Caller с PATH, где d2 ПЕРВЫМ (минуя wrapper в ~/bin): wrapper должен взять d2/codex.
    subprocess.run([str(wrapper), "x"],
                    env={**os.environ, "PATH": f"{Path.home() / 'bin'}:{d2}:{d1}:/usr/bin:/bin"},
                    check=True, timeout=30)
    assert second_called.exists() and second_called.read_text(encoding="utf-8") == "second", \
        "caller с PATH→d2 дошёл до d2/codex через runtime-резолв (не до вшитого d1)"
    assert not first_called.exists(), "вшитый install-time codex НЕ выиграл у PATH caller'а"


def test_wrapper_runtime_resolves_after_binary_change(monkeypatch, tmp_path):
    """#144 подводный камень «незаметная смена binary после brew upgrade»: runtime-резолв берёт ТЕКУЩИЙ
    codex из PATH. Сменился binary в том же пути — wrapper сам подхватывает новый, reinstall не нужен."""
    marker = tmp_path / "marker.txt"
    bin_slot = tmp_path / "slot"
    bin_slot.mkdir()
    wrapper = _install_with_path_resolving_wrapper(monkeypatch, tmp_path)

    # Версия 1 по пути slot/codex.
    (bin_slot / "codex").write_text(f"#!/bin/sh\nprintf 'v1' > {marker}\n", encoding="utf-8")
    (bin_slot / "codex").chmod(0o755)
    subprocess.run([str(wrapper), "x"],
                    env={**os.environ, "PATH": f"{Path.home() / 'bin'}:{bin_slot}:/usr/bin:/bin"},
                    check=True, timeout=30)
    assert marker.read_text(encoding="utf-8") == "v1"

    # brew upgrade: тот же путь, другой binary. БЕЗ reinstall wrapper'а.
    (bin_slot / "codex").write_text(f"#!/bin/sh\nprintf 'v2' > {marker}\n", encoding="utf-8")
    (bin_slot / "codex").chmod(0o755)
    subprocess.run([str(wrapper), "x"],
                    env={**os.environ, "PATH": f"{Path.home() / 'bin'}:{bin_slot}:/usr/bin:/bin"},
                    check=True, timeout=30)
    assert marker.read_text(encoding="utf-8") == "v2", "runtime-резолв подхватил обновлённый binary"


def test_install_warns_about_uncovered_entry_points(monkeypatch, tmp_path):
    """#144 подход A — best-effort, НЕ fail-closed. install обязан ЧЕСТНО предупредить оператора, что
    wrapper НЕ покрывает: прямой абсолютный путь /opt/.../codex, node .../codex.js, exec.LookPath с
    другим PATH. PF kill-switch — единственная настоящая граница (отдельная, здесь не трогаем)."""
    home = _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    fake_bin = tmp_path / "codex"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    monkeypatch.setattr(codex_wrappers, "_codex_bin_path", lambda: str(fake_bin))

    note = srouter._install_codex_wrappers(env)

    low = note.lower()
    assert ("best-effort" in low or "best effort" in low), \
        f"install честно маркирует wrapper как best-effort (не fail-closed): {note}"
    # Подсветка необёрнутых точек входа (хоть бы общим WARN «прямой вызов/абсолютный путь не покрыт»).
    assert ("абсолют" in low or "напрям" in low or "не покрыт" in low
            or "не перехват" in low or "не обёрнут" in low), \
        f"install WARN про необёрнутые точки входа: {note}"


def test_cli_wrapper_loopback_only_no_zai():
    """CLI-wrapper (~/bin/codex-srouter) рендерит CODEX_NO_PROXY_LOOPBACK — БЕЗ z.ai.

    Две разные границы: launchctl-gui (moonbridge→api.z.ai напрямую) vs CLI-codex (managed SOCKS5).
    CLI-codex идёт через xray→VPS — z.ai в его NO_PROXY ломал бы #96 (санитизация унаследованного
    privoxy-окружения: NO_PROXY должен быть loopback-only). Regression-гвард против слияния
    CODEX_NO_PROXY (z.ai) и CODEX_NO_PROXY_LOOPBACK обратно в одну константу (канон
    route-scope-not-shared-validator — общая константа для разных границ = гарантированная утечка)."""
    assert "z.ai" not in srouter.CODEX_NO_PROXY_LOOPBACK, \
        f"CLI-wrapper NO_PROXY loopback-only, БЕЗ z.ai: {srouter.CODEX_NO_PROXY_LOOPBACK}"
    assert "z.ai" in srouter.CODEX_NO_PROXY, \
        f"launchctl-gui NO_PROXY содержит z.ai (moonbridge): {srouter.CODEX_NO_PROXY}"


# Три хука Ponytail (session_start, user_prompt_submit, subagent_start) — локальные Node-скрипты
# одной формы: `node -e … hooks/<script>.js`. Заглушки повторяют форму, не трогая плагин.
PONYTAIL_HOOKS = ("hooks/ponytail-activate.js", "hooks/ponytail-mode-tracker.js",
                  "hooks/ponytail-subagent.js")
_HOOK_STUB = '\'process.stdin.resume();process.stdin.on("end",()=>console.log(process.argv[1]))\''
# Деревья Codex, где хуки берут env самого процесса app-server (снимок при старте сессии): общий
# daemon — супервизор наследует env запуска; exec — app-server внутри процесса; TUI --no-daemon.
_CODEX_TREES = [("app-server", "daemon", "start"), ("app-server", "daemon", "update"),
                ("exec", "--sandbox", "read-only"), ("--no-daemon",)]


def _install_wrapper_with_fake_codex(monkeypatch, tmp_path, body, proxy_url="socks5h://127.0.0.1:10808"):
    """Обёртка во временный HOME + заглушка codex (body — её тело на sh). Нет сети, модели и Codex.
    Наследованное окружение — как у потока десктопа: флаг и SOCKS в https_proxy (#499)."""
    import shutil
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is not installed")
    # Флаг NODE_USE_ENV_PROXY Node читает с 24: на младшем сетевой тест уходил бы direct, а не в skip.
    major = subprocess.run([node, "-p", "process.versions.node.split('.')[0]"],
                           capture_output=True, text=True, timeout=30).stdout.strip()
    if not major.isdigit() or int(major) < 24:
        pytest.skip(f"Node {major or '?'} не читает NODE_USE_ENV_PROXY (нужно 24+)")
    home = _mock_home(monkeypatch, tmp_path)
    stub = tmp_path / "real" / "codex"
    stub.parent.mkdir()
    stub.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    stub.chmod(0o755)
    monkeypatch.setattr(codex_wrappers, "_codex_bin_path", lambda: str(stub))
    monkeypatch.setattr(codex_wrappers, "_client_proxy", lambda env, client, default: (proxy_url, ""))
    assert "установлен" in srouter._install_codex_wrappers(_env(tmp_path))
    inherited = {**os.environ, "PATH": f"{stub.parent}:/usr/bin:/bin", "TEST_NODE": node,
                 "NODE_USE_ENV_PROXY": "1", "HTTPS_PROXY": "socks5h://127.0.0.1:9",
                 "https_proxy": "socks5h://127.0.0.1:9"}
    return home / "bin" / "codex-srouter", inherited


@pytest.mark.parametrize("argv", _CODEX_TREES)
def test_codex_tree_runs_three_local_hooks_with_node_env_proxy(monkeypatch, tmp_path, argv):
    """#499: в каждом дереве Codex (daemon, exec, TUI --no-daemon) три локальных Node-хука стартуют
    с NODE_USE_ENV_PROXY=1: HTTP(S)_PROXY — HTTP-плечо, ALL_PROXY — SOCKS5h. С SOCKS в HTTP(S)_PROXY
    Node падает до исполнения скрипта; без флага хуки идут, но сетевые Node-клиенты уходят direct."""
    command = " ".join(argv)
    hooks = " ".join(PONYTAIL_HOOKS)
    body = (f'test "$*" = "{command}" || exit 55\n'
            'test "$NODE_USE_ENV_PROXY" = 1 || exit 59\n'
            'test "$ALL_PROXY" = "socks5h://127.0.0.1:10808" || exit 57\n'
            + f'for hook in {hooks}; do\n'
            + f'  "$TEST_NODE" -e {_HOOK_STUB} "$hook" </dev/null || exit 56\n'
            + 'done\n')
    wrapper, inherited = _install_wrapper_with_fake_codex(monkeypatch, tmp_path, body)
    result = subprocess.run([str(wrapper), *argv], env=inherited, capture_output=True, text=True, timeout=45)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == list(PONYTAIL_HOOKS)


@pytest.mark.parametrize("argv", _CODEX_TREES)
def test_codex_tree_node_network_client_only_goes_through_proxy(monkeypatch, tmp_path, argv):
    """#499: сетевой Node-клиент любого дерева Codex не уходит direct: запрос видит только прокси,
    недоступный прокси — ошибка, а не прямой выход. Прокси-заглушка вместо живого xray."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    seen = []

    class Proxy(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.command, self.path))
            self.send_response(502)
            self.end_headers()

        def do_CONNECT(self):
            # Node 24.22 туннелирует даже HTTP. Отвечаем на вложенный GET локально.
            seen.append((self.command, self.path))
            self.send_response(200)
            self.end_headers()
            self.close_connection = False

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    fetch = ('\'fetch(process.argv[1]).then(r=>console.log("status",r.status))'
             '.catch(e=>console.log("err",e.cause?e.cause.code||e.cause.message:e.message))\'')
    target = "http://192.0.2.1/"  # TEST-NET-1: напрямую недостижим, ответить может только прокси
    command = " ".join(argv)
    body = (f'test "$*" = "{command}" || exit 55\n'
            + f'exec "$TEST_NODE" -e {fetch} {target}\n')
    wrapper, inherited = _install_wrapper_with_fake_codex(
        monkeypatch, tmp_path, body, proxy_url=f"socks5h://127.0.0.1:{server.server_address[1]}")
    result = subprocess.run([str(wrapper), *argv], env=inherited, capture_output=True, text=True, timeout=45)
    assert (result.returncode, result.stdout.strip()) == (0, "status 502"), result.stderr
    assert seen in ([("GET", target)], [("CONNECT", "192.0.2.1:80"), ("GET", "/")])
    server.shutdown()
    server.server_close()
    result = subprocess.run([str(wrapper), *argv], env=inherited, capture_output=True, text=True, timeout=45)
    assert result.returncode == 0 and result.stdout.strip() == "err ECONNREFUSED", result.stderr


@pytest.mark.parametrize("argv", [("exec", "--json", "app-server daemon start"), ("--", "app-server"), ()])
def test_cli_wrapper_contract_is_the_same_for_every_call(monkeypatch, tmp_path, argv):
    """#499: контракт не зависит от argv — TUI, exec и полезная нагрузка после -- получают ту же форму,
    что и daemon. Раньше вне app-server шли шесть SOCKS5h без флага: сетевые Node-клиенты деревьев exec
    и TUI --no-daemon уходили direct, а daemon, пересозданный из TUI, наследовал этот же env.
    HTTP-плечо — тот же настроенный порт, что и SOCKS5h; флаг задаёт обёртка, даже если наследовался 0."""
    http, socks = "http://127.0.0.1:11080", "socks5h://127.0.0.1:11080"
    loopback = "localhost,127.0.0.1,::1"
    body = "".join(f'test "${var}" = "{value}" || exit {rc}\n' for var, value, rc in (
        ("HTTP_PROXY", http, 57), ("HTTPS_PROXY", http, 57), ("http_proxy", http, 57),
        ("https_proxy", http, 57), ("ALL_PROXY", socks, 57), ("all_proxy", socks, 57),
        ("NODE_USE_ENV_PROXY", "1", 59), ("NO_PROXY", loopback, 61), ("no_proxy", loopback, 61)))
    wrapper, inherited = _install_wrapper_with_fake_codex(monkeypatch, tmp_path, body, proxy_url=socks)
    inherited["NODE_USE_ENV_PROXY"] = "0"
    result = subprocess.run([str(wrapper), *argv], env=inherited, capture_output=True, text=True, timeout=45)
    assert result.returncode == 0, result.stderr


def test_repair_desktop_without_cli(monkeypatch, tmp_path, capsys):
    import plistlib

    import codex_app_launcher
    import srouter_cli

    home = _mock_home(monkeypatch, tmp_path)
    bundle = tmp_path / "ChatGPT.app"
    other = tmp_path / "Codex.app"
    monkeypatch.setattr(codex_app_launcher, "_APP_CANDIDATES", (str(bundle), str(other)))
    override = tmp_path / "Other.app"
    (override / "Contents" / "MacOS").mkdir(parents=True)
    (override / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.example.other", "CFBundleExecutable": "app"}))
    foreign_binary = override / "Contents" / "MacOS" / "app"
    foreign_binary.touch()
    foreign_binary.chmod(0o755)
    monkeypatch.setenv("SROUTER_CODEX_APP_BUNDLE", str(override))
    monkeypatch.setattr(codex_wrappers, "_codex_bin_path", lambda: "")
    monkeypatch.setattr(srouter_cli, "_env_from_args", lambda args: _env(tmp_path))
    monkeypatch.setattr(srouter_cli, "_install_claude_app_wrapper", lambda env: "")
    wrapper = home / "bin/codex-app-proxy"
    assert srouter.main(["wrappers", "repair"]) == 0
    assert not wrapper.exists()
    bundle.mkdir()
    assert srouter.main(["wrappers", "repair"]) == 0
    assert not wrapper.exists()
    contents = bundle / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    info = contents / "Info.plist"
    info.write_bytes(b"<broken>")
    assert srouter.main(["wrappers", "repair"]) == 0
    assert not wrapper.exists()
    info.write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.example.codex",
                                     "CFBundleExecutable": "missing"}))
    assert srouter.main(["wrappers", "repair"]) == 0
    assert not wrapper.exists()
    binary = contents / "MacOS" / "missing"
    binary.touch()
    assert srouter.main(["wrappers", "repair"]) == 0
    assert not wrapper.exists()
    binary.chmod(0o755)
    assert srouter.main(["wrappers", "repair"]) == 0
    assert not _cli_wrapper_path().exists()
    assert os.access(wrapper, os.X_OK), capsys.readouterr().out
    assert "__SROUTER_" not in wrapper.read_text()
    assert "srouter wrappers chatgpt-env install" in wrapper.read_text()
    assert "маршрут не проверен" in wrapper.read_text()


def test_bundled_cli_login_shell(monkeypatch, tmp_path):
    import shutil

    import socket
    import threading

    zsh = shutil.which("zsh")
    if not zsh:
        pytest.skip("requires zsh")
    home = _mock_home(monkeypatch, tmp_path)
    env = _env(tmp_path)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(codex_wrappers, "_APPLICATIONS", home / "Applications")
    render = codex_wrappers._render_codex_wrapper
    monkeypatch.setattr(codex_wrappers, "_render_codex_wrapper",
                        lambda t, url: render(t.replace("/Applications/", f"{home}/Applications/"), url))
    cli = home / "Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
    cli.parent.mkdir(parents=True)
    cli.write_text('#!/bin/sh\necho "bundle $1 $HTTPS_PROXY"\n')
    assert not codex_wrappers._codex_bin_path()
    cli.write_bytes(cli.read_bytes() + b"# \xff\n")
    cli.chmod(0o755)
    assert codex_wrappers._codex_bin_path() == str(cli)
    _, template, marker = srouter.CODEX_WRAPPERS[0]
    codex_wrappers._install_one_wrapper(env, _cli_wrapper_path(), template, marker)
    codex_wrappers._install_codex_zsh_function(env)

    def run():
        return subprocess.run([zsh, "-lic", "codex --version"], timeout=5, capture_output=True,
                              text=True, env={"PATH": f"{home}/bin:/usr/bin:/bin", "HOME": str(home)})

    assert run().stdout.strip() == "bundle --version http://127.0.0.1:10808"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(4)
        requests = []

        def accept():
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(3)
                requests.append(conn.recv(4096))
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")

        proxy = f"socks5h://127.0.0.1:{listener.getsockname()[1]}"
        monkeypatch.setattr(codex_wrappers, "_client_proxy", lambda *args: (proxy, ""))
        codex_wrappers._install_one_wrapper(env, _cli_wrapper_path(), template, marker)
        cli.write_text("#!/bin/sh\nexec curl -qsS --max-time 3 http://127.0.0.2:1/test\n")
        worker = threading.Thread(target=accept, daemon=True)
        worker.start()
        assert run().stdout == "OK"
        worker.join(timeout=5)
        assert requests[0].startswith(b"GET http://127.0.0.2:1/test ")
    standalone = home / "bin/codex"
    standalone.write_text("#!/bin/sh\necho standalone\n")
    standalone.chmod(0o755)
    assert run().stdout.strip() == "standalone"
    cli.rename(cli.with_name("codex-new"))
    standalone.unlink()
    assert run().returncode == 127
    cli.symlink_to(_cli_wrapper_path())
    assert not codex_wrappers._codex_bin_path()
    assert run().returncode == 127
