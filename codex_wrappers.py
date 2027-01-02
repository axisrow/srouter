"""Codex wrappers, launchctl-env и PATH/zsh-интеграция (вынесено из srouter.py, #228).

Экстракция без редизайна: тела функций перенесены байт-в-байт, публичные имена
и семантика сохранены. srouter.py переэкспортирует всё отсюда для обратной
совместимости с тестами и потребителями.
"""

from __future__ import annotations

import base64
import logging
import os
import plistlib
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse
from xml.parsers.expat import ExpatError

import codex_app_launcher
import health
import install_restore
import local_state
import marker_block
from install_lib import (
    BREW,
    LAUNCHCTL,
    _install_generic_launchagent,
    _launchd_domain,
    _launchd_unload,
    _write_text_atomic,
    load_known_markers,
)

# Codex (CLI + App) идёт напрямую в xray (10808), минуя privoxy (портит WS): ALL_PROXY — SOCKS5,
# HTTP(S)_PROXY — HTTP-плечо того же входа (#499).
# srouter install ставит ~/bin/codex + ~/bin/codex-app-proxy + launchctl env (через LaunchAgent
# plist, переживает ребут) + ~/bin в PATH; uninstall убирает. Канон — _install_ppp_hook
# (best-effort, marker-gate, строка-статус).
# URL SOCKS5 — из dashboard_common (SOCKS_PROXY_URL), единый источник правды для xray-порта.
# except BaseException (не Exception): dashboard_common raise SystemExit при отсутствии
# srouter_config.py, а SystemExit не ловится Exception — fallback должен сработать и для него.
try:
    from dashboard_common import SOCKS_PROXY_URL as _CODEX_PROXY_URL, GUI_NO_PROXY as _GUI_NO_PROXY
except BaseException:
    _CODEX_PROXY_URL = "socks5h://127.0.0.1:10808"
    _GUI_NO_PROXY = "localhost,127.0.0.1,::1,z.ai,.z.ai"
# NO_PROXY для launchctl-gui env: loopback (Codex→moonbridge на loopback и локальные сервисы)
# + z.ai,.z.ai (moonbridge→api.z.ai — внешний хост, доступен напрямую мимо SOCKS5/xray/VPS).
# z.ai НЕ за GFW: при мёртвом VPS (#194) moonbridge-клиент обязан достучаться к api.z.ai напрямую,
# иначе codex ломается. ОБА варианта: z.ai = точный хост, .z.ai = поддомены (api.z.ai и др.).
# Канон: zai-direct-no-proxy, srouter-critical-infra-24-7 (VPS-смерть не валит z.ai-трафик).
# Значение — единый источник dashboard_common.GUI_NO_PROXY (канон #155; ревью #404: байт-в-байт
# дубликат в claude_wrappers тихо разошёлся бы при эволюции z.ai-политики).
CODEX_NO_PROXY = _GUI_NO_PROXY
# NO_PROXY для CLI-wrapper (~/bin/codex-srouter) — ТОЛЬКО loopback, БЕЗ z.ai. CLI-codex идёт через
# xray (managed путь, xray→VPS; ALL_PROXY — SOCKS5, HTTP(S)_PROXY — HTTP-плечо того же входа, #499) —
# его NO_PROXY = санитизация унаследованного privoxy-окружения (#96 core), НЕ provider-direct.
# z.ai-прямой-доступ релевантен moonbridge (GUI launchctl-gui выше),
# а не CLI-codex. Две разные границы = две константы (канон route-scope-not-shared-validator).
CODEX_NO_PROXY_LOOPBACK = "localhost,127.0.0.1,::1"


def _http_proxy_form(proxy_url):
    """HTTP-форма того же входа для HTTP-клиентов: socks5h://h:p → http://h:p (Node не
    принимает SOCKS в HTTPS_PROXY; xray вход смешанный — HTTP CONNECT и SOCKS на одном
    порту). http/https — БЕЗ изменений: тихая подмена https→http = тихое ослабление TLS."""
    parts = urlparse(proxy_url)
    if parts.scheme in ("http", "https"):
        return f"{parts.scheme}://{parts.netloc}"
    return "http://" + parts.netloc


def _chromium_proxy_url(proxy_url):
    """Chromium-форма (--proxy-server не понимает socks5h): socks5(h):// → socks5://,
    http(s):// — как есть. Единая деривация для обёртки App (#465) — не хардкод 10808."""
    parts = urlparse(proxy_url)
    scheme = "socks5" if parts.scheme in ("socks5", "socks5h") else parts.scheme
    return f"{scheme}://{parts.netloc}"

_log = logging.getLogger("srouter.codex_wrappers")
# SET-список (env-key, value) для gui-домена УДАЛЁН (контракт маршрутизации 2026-10-07):
# ambient env-прокси не сеется ни в один слой — через туннель ходит только явно попросившее
# (xray-правила, git per-host, per-tool wrappers, curl -x). Роль LaunchAgent com.srouter.codenv —
# residual-ЧИСТКА (unsetenv), см. launchagents/srouter-codex-env.sh. История: scheme-ключи несли
# privoxy (терминальное плечо #331/#340; socks5h ломал pip через SOCKSProxyManager).
# Список ключей ДЛЯ СНЯТИЯ (uninstall + residual-чистка, единый со скриптом — паритет гвардит
# tests/test_codex_env_contract.py): scheme-ключи + ALL_PROXY/all_proxy, которые старые версии
# codenv ставили в gui-домен (#331/#340), + NO_PROXY/no_proxy (динамический посев #197, снят
# вместе с ambient). setenv не ретроактивен и не снимает то, чего не ставит → «не ставить» ≠
# «убрать»: без unsetenv residual из старой установки жил бы в gui-домене вечно и продолжал
# ломать pip.
CODEX_LAUNCHCTL_UNSET_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                              "http_proxy", "https_proxy", "all_proxy",
                              "NO_PROXY", "no_proxy")
# Wrappers: (name, template, marker). Цикл в install/remove — не два явных вызова.
# Issue #169: CLI-wrapper переименован codex → codex-srouter — убрать коллизию неймспейса (wrapper и
# real binary оба звались codex → natural-рекурсия #150/#144, foreign-wrapper резолвит codex=wrapper).
# После rename wrapper файл = codex-srouter, real binary так и зовётся codex → wrapper больше не
# находит себя по имени при runtime-резолве, коллизия устранена СТРУКТУРНО. Маркер НЕ менялся при rename
# (идентифицирует «srouter-managed wrapper», не имя файла) — migration старого ~/bin/codex по этому маркеру.
CODEX_WRAPPERS = (
    ("codex-srouter", "srouter-codex-cli-wrapper.sh", "# srouter: codex CLI wrapper (managed)"),
    ("codex-app-proxy", "srouter-codex-app-proxy-wrapper.sh", "# srouter: codex-app-proxy wrapper (managed)"),
)
# Имя CLI-wrapper'а (первая запись CODEX_WRAPPERS) — единый источник правды для rename-migration.
CODEX_CLI_WRAPPER_NAME = CODEX_WRAPPERS[0][0]
# Старое имя CLI-wrapper'а до rename (#169). Migration: srouter-managed ~/bin/codex (по маркеру) → удалить
# при install/remove; чужой (без маркера) — не трогать (канон provenance issue-112-hybrid-uninstall).
CODEX_CLI_WRAPPER_LEGACY_NAME = "codex"
# LaunchAgent residual-чистки gui-домена (контракт 2026-10-07: ambient-прокси не сеется,
# агент только снимает proxy-ключи; переживает ребут).
# Label = com.srouter.codenv → prefix CODENV для плейсхолдеров __SROUTER_CODENV_*__ в шаблоне plist.
CODEX_ENV_LABEL = "com.srouter.codenv"
CODEX_ENV_MARKER = "srouter-managed-codex-env-v1"
ZSHRC_PATH_MARKER = "# srouter: ~/bin в PATH для codex wrapper"
# Shell-функция codex() в ~/.zshrc (issue #96): вызывает ~/bin/codex-srouter по абсолютному пути, чтобы
# порядок brew в PATH был не важен (функция всегда бьёт binary). Без неё wrapper #83 проигрывает
# /opt/homebrew/bin/codex. Парные маркеры для marker-gate install/remove (как ZSHRC_PATH_MARKER).
# Issue #169: функция зовёт ПЕРЕИМЕНОВАННЫЙ wrapper ~/bin/codex-srouter (имя codex освобождено под real
# binary — коллизия неймспейса устранена). Функция по-прежнему зовётся codex() в интерактивном шелле,
# чтобы пользовательский habit `codex …` работал — только внутри она ведёт на codex-srouter.
ZSHRC_CODEX_FUNC_MARKER_BEGIN = "# >>> srouter-managed-codex-function-v1 >>>"
ZSHRC_CODEX_FUNC_MARKER_END = "# <<< srouter-managed-codex-function-v1 <<<"
# function codex { … }, не голый codex() — существующий alias может помешать парсингу определения.
# guard `! $+aliases[codex] && ! $+functions[codex]` — не перекрываем молча чужое определение.
# Без exec внутри (заменит интерактивный шелл). Абсолютный путь "$HOME/bin/codex-srouter" (#169 rename).
_CODEX_FUNC_BLOCK = (
    f"{ZSHRC_CODEX_FUNC_MARKER_BEGIN}\n"
    'if (( ! ${+aliases[codex]} && ! ${+functions[codex]} )); then\n'
    '  function codex {\n'
    '    "$HOME/bin/codex-srouter" "$@"\n'
    '  }\n'
    "fi\n"
    f"{ZSHRC_CODEX_FUNC_MARKER_END}"
)


def _codex_wrapper_path(name: str) -> Path:
    """Путь к wrapper в ~/bin (вычисляется динамически — дружелюбно к мокам Path.home в тестах)."""
    return Path.home() / "bin" / name


def _zshrc_path() -> Path:
    """Путь к ~/.zshrc (динамически, для моков Path.home в тестах)."""
    return Path.home() / ".zshrc"


def _looks_like_managed_codex_wrapper(path: str) -> bool:
    """Файл path — наш managed codex-wrapper (несёт srouter-маркер)? Маркер — единственный признак
    «managed wrapper», НЕ путь/имя (memory issue-144: wrapper ≠ binary). cycle-review cycle-4 FIX #1:
    install-time resolver обязан различать managed-wrapper от real binary по маркеру — иначе legacy
    ~/bin/codex (managed) misclassify как real binary → migration удаляет его без независимого real codex
    → новый codex-srouter exit 127. Тот же marker-skip, что wrapper template делает в runtime-резолве.

    #176: marker-in-content classification централизован в marker_block.is_managed_artifact."""
    return marker_block.is_managed_artifact(path, CODEX_WRAPPERS[0][2])


_APPLICATIONS = Path("/Applications")


def _has_launchable_desktop_app() -> bool:
    """Match the fixed bundles that codex-app-proxy can actually launch."""
    for candidate in codex_app_launcher._APP_CANDIDATES:
        bundle = Path(candidate)
        try:
            with (bundle / "Contents" / "Info.plist").open("rb") as stream:
                info = plistlib.load(stream)
            if not isinstance(info, dict):
                continue
            identifier = info.get("CFBundleIdentifier")
            executable = info.get("CFBundleExecutable")
            if not isinstance(identifier, str) or not identifier.strip():
                continue
            if (not isinstance(executable, str) or not executable or
                    Path(executable).name != executable or executable in (".", "..") or "\0" in executable):
                continue
            binary = bundle / "Contents" / "MacOS" / executable
            if binary.is_file() and os.access(binary, os.X_OK):
                return True
        except (OSError, ValueError, TypeError, plistlib.InvalidFileException, ExpatError):
            continue
    return False


def _codex_bin_path() -> str:
    """Абсолютный путь к реальному codex binary (не наш wrapper) — install-time GATE: отвечает только
    на вопрос «есть ли на диске независимый real codex» (если нет → WARN, wrapper не ставится). ПУТЬ сюда НЕ
    вшивается: с #144 CLI-wrapper runtime-резолвит codex по PATH вызывающего минуя себя (подход A),
    так что >1 binary на диске и смена binary после brew upgrade покрыты без reinstall.
    shutil.which минуя наш wrapper (codex-srouter после #169), fallback на homebrew-пути (Apple Silicon / Intel).
    '' если не найден. cycle-review cycle-4 FIX #1: отвергаем ЛЮБОЙ кандидат с managed-маркером (не только
    codex-srouter) — legacy ~/bin/codex (managed) НЕ считается real binary, иначе migration удалила бы его
    без независимого real codex. Примечание #169: real binary зовётся codex (имя освобождено от wrapper'а)."""
    found = shutil.which("codex")
    if found and not _looks_like_managed_codex_wrapper(found):
        return found
    for cand in (str(Path(BREW).parent / "codex"), "/opt/homebrew/bin/codex", "/usr/local/bin/codex"):
        if Path(cand).exists() and not _looks_like_managed_codex_wrapper(cand):
            return cand
    for app in ("ChatGPT.app", "Codex.app"):
        cli = _APPLICATIONS / app / "Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
        if (cli.is_file() and os.access(cli, os.X_OK) and cli.resolve() == cli
                and not _looks_like_managed_codex_wrapper(str(cli))):
            return str(cli)
    return ""  # не найден — _install_one_wrapper покажет WARN


# #465: шаблон → клиент секции clients (srouter.local.json). CLI и App получают НЕЗАВИСИМЫЕ
# настройки прокси — разные порты работают одновременно (критерий приёмки #465).
_WRAPPER_CLIENTS = {
    "srouter-codex-cli-wrapper.sh": "codex_cli",
    "srouter-codex-app-proxy-wrapper.sh": "chatgpt_app",
}


def _client_proxy(env, client, fallback):
    """(url, warn): настройка клиента из srouter.local.json (#465) или fallback-константа.

    source=config → настроенное значение (валидатор local_state уже отклонил чужие схемы/
    не-loopback/бессхемные URL). Иначе fallback (канонический дефолт) + warn при отброшенном
    настроенном значении или нечитаемом state — fallback никогда не молчит."""
    state, readable = local_state.load_state_checked(path=env.state_path)
    entry = local_state.client_proxy_settings(state if readable else None)[client]
    if entry["source"] == "config":
        return entry["url"], ""
    warn = entry["err"]
    if not readable:
        warn = (f"{warn}; " if warn else "") + \
               "srouter.local.json нечитаем — использован канонический дефолт"
    return fallback, warn


def _render_codex_wrapper(template_text, proxy_url):
    """Рендер плейсхолдеров codex-обёртки из URL клиента (#465). CLI и App делят плейсхолдеры
    прокси/NO_PROXY; для App выводятся обе производные формы того же входа: Chromium (socks5:// —
    не понимает socks5h) и HTTP-плечо для Node/Rust (https-настройка НЕ понижается до http).
    Чистая функция — parity-гвард портов гоняет её на дефолте."""
    parts = urlparse(proxy_url)
    return (template_text
            .replace("__SROUTER_APP_PROXY_HOST__", parts.hostname or "")
            .replace("__SROUTER_APP_PROXY_PORT__", parts.netloc.rpartition(":")[2])
            .replace("__SROUTER_CODEX_PROXY_URL__", proxy_url)
            .replace("__SROUTER_CODEX_APP_CHROMIUM_PROXY_URL__", _chromium_proxy_url(proxy_url))
            .replace("__SROUTER_CODEX_APP_HTTP_PROXY_URL__", _http_proxy_form(proxy_url))
            .replace("__SROUTER_CODEX_NO_PROXY__", CODEX_NO_PROXY_LOOPBACK))


def _install_one_wrapper(env, wrapper_path: Path, template_name: str, marker: str) -> str:
    """Поставить один wrapper. Marker-gate + marker-migration + atomic write + chmod +x.

    issue #112 Часть 4 (РЕШЕНИЕ 2): при существующем wrapper'е различаем ТРИ случая:
      - current-маркер есть → переустановить (idempotent, обновить рендер).
      - legacy-маркер из known_markers → МИГРИРОВАТЬ (перезаписать с current-маркером). Смена версии
        маркера: старый «свой» распознаётся через state-таблицу, иначе залипал бы на старой версии.
      - unmarked (нет ни current, ни legacy) → WARN, НЕ adopt молча (канон fail-closed, чужое не трогаем).

    #465: прокси рендерится из единого источника клиентов (srouter.local.json → clients):
    CLI — clients.codex_cli, App — clients.chatgpt_app (независимые порты). Не задано/битое
    значение → канонический дефолт (_CODEX_PROXY_URL) + предупреждение в статусе — fallback
    никогда не молчит (канон loose-validator-recurring-leak).
    """
    try:
        if wrapper_path.exists():
            content = wrapper_path.read_text(encoding="utf-8")
            if marker in content:
                pass  # наш current — переустановим (idempotent).
            else:
                # Marker-migration: проверить legacy-маркеры из known_markers (state-based, #112 ч.4).
                known = load_known_markers(env.state_path, "wrappers", [marker])
                legacy_hits = [m for m in known if m != marker and m in content]
                if not legacy_hits:
                    # Unmarked wrapper — не наш (нет current, нет legacy). WARN, не adopt.
                    return (f"Codex {wrapper_path.name}: существует без srouter-маркера — не трогаем "
                            f"(удали вручную, если это твой старый wrapper).")
                # legacy-маркер найден → мигрируем (продолжаем к рендеру, atomic write обновит файл).
        client = _WRAPPER_CLIENTS.get(template_name)
        if not (client == "chatgpt_app" and _has_launchable_desktop_app()) and not _codex_bin_path():
            if client == "chatgpt_app":
                return f"Codex {wrapper_path.name}: ChatGPT.app/Codex.app и codex не найдены."
            return f"Codex {wrapper_path.name}: codex binary не найден — wrapper не установлен (установи codex)."
        template = (env.root / "launchagents" / template_name).read_text(encoding="utf-8")
        warn = ""
        if client is not None:
            proxy_url, warn = _client_proxy(env, client, _CODEX_PROXY_URL)
        else:
            proxy_url = _CODEX_PROXY_URL
        rendered = _render_codex_wrapper(template, proxy_url)
        wrapper_path.parent.mkdir(parents=True, exist_ok=True)
        if not _write_text_atomic(wrapper_path, rendered):
            return f"Codex {wrapper_path.name}: не записан (ошибка atomic write)."
        wrapper_path.chmod(0o755)
        if wrapper_path.name == CODEX_CLI_WRAPPER_NAME:
            # CLI-wrapper: best-effort layer (#144). Не fail-closed — честная граница = PF kill-switch.
            note = (f"Codex {wrapper_path.name}: установлен ({wrapper_path} — напрямую в xray, минуя privoxy). "
                    f"Best-effort (НЕ fail-closed): runtime-резолвит codex по PATH вызывающего. "
                    f"НЕ перехватывает прямой абсолютный путь к binary, `node codex.js` и вызов с "
                    f"другим PATH — настоящая fail-closed граница = PF kill-switch (isolate_firewall.py).")
        else:
            note = f"Codex {wrapper_path.name}: установлен ({wrapper_path} — напрямую в xray, минуя privoxy)."
        return f"{note} ВНИМАНИЕ: {warn}" if warn else note
    except (OSError, ValueError, TypeError) as exc:
        # Файловые операции + PATH-манипуляции → OSError, ValueError, TypeError
        return f"Codex {wrapper_path.name}: не установлен ({str(exc)[:80]})."


def _install_codex_wrappers(env) -> str:
    """Поставить ~/bin/codex-srouter + ~/bin/codex-app-proxy. Best-effort, цикл по CODEX_WRAPPERS.

    Issue #169 rename-migration: перед установкой нового codex-srouter подчищаем устаревший
    srouter-managed ~/bin/codex от прежней установки (до rename) — иначе коллизия неймспейса
    остаётся (два wrapper'а: старый codex + новый codex-srouter). Чужой ~/bin/codex (без маркера)
    — не трогаем (fail-closed provenance, #112).

    cycle-review FIX A (транзакционность): migration legacy ~/bin/codex → удаление разрешено ТОЛЬКО
    если новый codex-srouter установлен и валиден (несёт current-маркер, executable). Если install
    нового упал (codex binary не найден / write-fail / foreign codex-srouter без маркера) — legacy
    СОХРАНЯЕТСЯ, иначе пользователь терял работающий wrapper без замены (молчаливый частичный успех)."""
    parts = [_install_one_wrapper(env, _codex_wrapper_path(name), tmpl, marker)
             for name, tmpl, marker in CODEX_WRAPPERS]
    cli_marker = CODEX_WRAPPERS[0][2]
    # Транзакционность: новый codex-srouter должен стоять И быть нашим (current-маркер + executable).
    # Иначе миграция отменилась бы (удаление legacy без замены = потеря wrapper'а).
    # _codex_zsh_target_installed() — единый критерий валидности target (общий с _install_codex_zsh_function,
    # cycle-review cycle-2 FIX #1): одно определение «target валиден» → нет рассинхрона между
    # legacy-preservation (здесь) и zsh-migration (там).
    if _codex_zsh_target_installed():
        migration_note = _migrate_legacy_codex_cli_wrapper(cli_marker, action="install")
        if migration_note:
            parts.append(migration_note)
    else:
        legacy = _codex_wrapper_path(CODEX_CLI_WRAPPER_LEGACY_NAME)
        if legacy.exists():
            parts.append(
                f"Codex {CODEX_CLI_WRAPPER_LEGACY_NAME}: миграция отложена — новый "
                f"{CODEX_CLI_WRAPPER_NAME} не установлен/не валиден (сохранил устаревший wrapper, #169).")
    return "\n".join(parts)


def _migrate_legacy_codex_cli_wrapper(marker: str, *, action: str) -> str:
    """Rename-migration старого ~/bin/codex (#169). Возвращает note-строку (пусто = нечего делать).

    install: srouter-managed ~/bin/codex (по маркеру) → УДАЛИТЬ (устарел, заменён на codex-srouter);
             чужой (без маркера) → WARN «не трогаем» (fail-closed provenance #112, как marker-gate).
    remove:  srouter-managed ~/bin/codex → удалить (leftover cleanup, симметрия install);
             чужой → пусто (remove молча не трогает чужое, WARN только в install-контексте).

    Маркер НЕ менялся при rename (идентифицирует «srouter-managed wrapper», не имя файла) → один и тот же
    маркер валиден и для codex-srouter, и для устаревшего codex. Это и есть признак «наш»."""
    legacy = _codex_wrapper_path(CODEX_CLI_WRAPPER_LEGACY_NAME)
    try:
        if not legacy.exists():
            return ""
        content = legacy.read_text(encoding="utf-8")
        if marker in content:
            # srouter-managed устаревший wrapper → удалить (rename-cleanup).
            legacy.unlink()
            return (f"Codex {CODEX_CLI_WRAPPER_LEGACY_NAME}: мигрирован → удалён устаревший "
                    f"wrapper (заменён на {CODEX_CLI_WRAPPER_NAME}, #169).")
        # Чужой ~/bin/codex без маркера — не наш. install WARN'ует оператору, remove молча пропускает.
        if action == "install":
            return (f"Codex {CODEX_CLI_WRAPPER_LEGACY_NAME}: существует чужой ~/bin/{CODEX_CLI_WRAPPER_LEGACY_NAME} "
                    f"без srouter-маркера — не трогаем (замени на codex-srouter или удали вручную).")
        return ""
    except (OSError, ValueError, TypeError) as exc:
        # Файловые операции → OSError, ValueError, TypeError
        return (f"Codex {CODEX_CLI_WRAPPER_LEGACY_NAME}: миграция не выполнена ({str(exc)[:60]}).")


def _remove_one_wrapper(wrapper_path: Path, marker: str) -> str:
    """Удалить один wrapper (если srouter-managed). Marker-gate обязательный."""
    try:
        if not wrapper_path.exists():
            return f"Codex {wrapper_path.name}: не был установлен."
        if marker not in wrapper_path.read_text(encoding="utf-8"):
            return f"Codex {wrapper_path.name}: чужой {wrapper_path} — не трогаем."
        wrapper_path.unlink()
        return f"Codex {wrapper_path.name}: удалён."
    except (OSError, ValueError, TypeError) as exc:
        # Файловые операции → OSError, ValueError, TypeError
        return f"Codex {wrapper_path.name}: не удалён ({str(exc)[:60]})."


def _remove_codex_wrappers(*, skip_paths=()) -> str:
    """Удалить wrappers (если srouter-managed). Цикл по CODEX_WRAPPERS, единый разделитель с install.

    Issue #169 rename-migration: также подчищаем устаревший srouter-managed ~/bin/codex от прежней
    установки (до rename) — leftover иначе даёт «призрак» wrapper'а после деинсталляции. Чужой
    ~/bin/codex (без маркера) — не трогаем (fail-closed provenance #112)."""
    skip_paths = {str(Path(path).absolute()) for path in skip_paths}
    parts = [_remove_one_wrapper(_codex_wrapper_path(name), marker)
             for name, _, marker in CODEX_WRAPPERS
             if str(_codex_wrapper_path(name).absolute()) not in skip_paths]
    cli_marker = CODEX_WRAPPERS[0][2]
    migration_note = (_migrate_legacy_codex_cli_wrapper(cli_marker, action="remove")
                      if str(_codex_wrapper_path(CODEX_CLI_WRAPPER_LEGACY_NAME).absolute()) not in skip_paths else "")
    if migration_note:
        parts.append(migration_note)
    return "\n".join(parts)


def _install_launchctl_env(env, runner) -> str:
    """Residual-чистка gui-домена через LaunchAgent — переживает ребут (контракт 2026-10-07).

    LaunchAgent com.srouter.codenv (RunAtLoad + StartInterval=300) вызывает скрипт
    srouter-codex-env.sh, который при загрузке и каждые 5 минут СНИМАЕТ proxy-ключи из
    GUI-домена launchd (ambient env-прокси не сеется ни в один слой: через туннель ходит
    только явно попросившее — xray-правила, git per-host, per-tool wrappers, curl -x).

    Через _install_generic_launchagent (как watchdog): marker-gate + atomic write + _launchd_reload
    (bootout→poll→bootstrap-retry, решает гонку занятого домена — PR #80).

    issue #250 guard: plist рендерится из env.root. install, запущенный ИЗ эфемерного AO-worktree,
    зашивает в ПОСТОЯННЫЙ LaunchAgent путь, который скоро исчезнет — мина замедленного действия
    (реальный инцидент: worktree srouter-117 стёрт → /bin/sh не находит скрипт → exit 127 при каждом
    из 1419 запусков, residual-чистка gui-домена молча не выполнялась). Отказываемся ставить вовсе
    (fail-closed: явный отказ при install лучше 1419 падений в тишине). Канон ao-worktree-vs-main-worktree-confusion.
    """
    script_path = env.root / "launchagents" / "srouter-codex-env.sh"
    # health._in_ao_worktree — ЕДИНАЯ точка решения (тот же предикат, что детектит doctor):
    # guard установки и детектор обязаны видеть worktree одинаково, иначе одна сторона молчит.
    # Внутри: resolve(strict=False) (нормализует '..' и относительные пути даже для
    # несуществующего файла) + casefold (на APFS '.AO' и '.ao' — один каталог, cycle-review round 2).
    if health._in_ao_worktree(script_path):
        return (f"Codex env: НЕ установлен — путь ведёт в эфемерный AO-worktree ({script_path}). "
                f"LaunchAgent постоянен, worktree — нет: после его удаления job упадёт с exit 127 "
                f"(issue #250). Запусти srouter install из канонического репозитория.")
    try:
        # Предупредить, если в GUI-домене уже есть ЧУЖОЙ прокси (корпоративный/ручной): по
        # контракту 2026-10-07 агент НЕ перезаписывает его разово, а СННИМАЕТ каждые 5 минут
        # без восстановления — recurring removal стороннего конфига, оператор обязан видеть.
        # Не блокируем, но WARN в статусе.
        # issue #191 (эмпирически подтверждено): `getenv gui/<uid> HTTP_PROXY` МОЛЧА игнорирует домен
        # (Usage: getenv <key> — ровно один позиционный аргумент, второй отбрасывается) → val ВСЕГДА
        # пуст, WARN никогда не срабатывал. Единственный домен-осознанный источник — `launchctl print
        # gui/<uid>` (health._read_gui_proxy_env, тот же паттерн, что doctor-чеки #189).
        warn = ""
        gui = health._read_gui_proxy_env(runner, keys_filter=CODEX_LAUNCHCTL_UNSET_KEYS)
        if not gui.get("verifiable"):
            return "Codex env: не установлен — исходное GUI-окружение не прочитано."
        state, readable = local_state.load_state_checked(path=env.state_path)
        if not readable:
            return "Codex env: не установлен — state нечитаем."
        detected = state.setdefault("detected_environment", {})
        if "launchctl_env_restore" not in detected:
            detected["launchctl_env_restore"] = gui.get("keys", {})
            if local_state.save_state(state, path=env.state_path) is None:
                return "Codex env: не установлен — исходное окружение не сохранено."
        val = gui.get("keys", {}).get("HTTP_PROXY", "")
        if val:
            warn = (f" ВНИМАНИЕ: существующий GUI HTTP_PROXY={val[:40]} будет СНЯТ агентом каждые "
                    f"5 минут; исходное окружение сохранено для uninstall.")
        ok, err = _install_generic_launchagent(
            env, runner,
            template_name="com.srouter.codenv.plist",
            label=CODEX_ENV_LABEL,
            marker=CODEX_ENV_MARKER,
            script_path=env.root / "launchagents" / "srouter-codex-env.sh",
        )
        if ok:
            return (f"Codex env: LaunchAgent {CODEX_ENV_LABEL} загружен (residual-чистка gui-домена "
                    f"каждые 5 мин, ambient-прокси не сеется — контракт 2026-10-07; переживает "
                    f"ребут).{warn}")
        if err.endswith("_foreign"):
            return f"Codex env: чужой LaunchAgent {CODEX_ENV_LABEL} — не трогаем."
        return f"Codex env: не установлен ({err})."
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
        # LaunchAgent операции + subprocess → OSError, subprocess исключения
        return f"Codex env: не установлен ({str(exc)[:80]})."


def _restore_saved_launchctl_env(env, runner, plist_path):
    state, readable = local_state.load_state_checked(path=env.state_path)
    if not readable:
        return {"ok": False, "note": "Codex env: state нечитаем."}
    detected = state.get("detected_environment") or {}
    if "launchctl_env_restore" not in detected:
        return None
    previous = detected["launchctl_env_restore"]
    if not isinstance(previous, dict) or any(k not in CODEX_LAUNCHCTL_UNSET_KEYS or not isinstance(v, str) for k, v in previous.items()):
        return {"ok": False, "note": "Codex env: backup невалиден."}
    if _launchd_unload(_launchd_domain(), CODEX_ENV_LABEL, runner=runner)["state"] is not False:
        return {"ok": False, "note": "Codex env: не подтверждена выгрузка агента."}
    current = health._read_gui_proxy_env(runner, keys_filter=CODEX_LAUNCHCTL_UNSET_KEYS)
    if not current.get("verifiable"):
        return {"ok": False, "note": "Codex env: GUI-окружение не прочитано."}
    keys = current.get("keys", {})
    if any(k in keys and keys[k] != value for k, value in previous.items()):
        return {"ok": False, "note": "Codex env: поздняя чужая правка сохранена; backup оставлен."}
    for key, value in previous.items():
        if key not in keys:
            result = runner([LAUNCHCTL, "asuser", str(os.getuid()), LAUNCHCTL, "setenv", key, value], 5)
            if result.get("timeout") or result.get("rc") != 0:
                return {"ok": False, "note": "Codex env: не восстановлен " + key}
    after = health._read_gui_proxy_env(runner, keys_filter=CODEX_LAUNCHCTL_UNSET_KEYS)
    if not after.get("verifiable") or any(after.get("keys", {}).get(k) != value for k, value in previous.items()):
        return {"ok": False, "note": "Codex env: восстановление не подтверждено."}
    plist_path.unlink(missing_ok=True)
    detected.pop("launchctl_env_restore")
    if local_state.save_state(state, path=env.state_path) is None:
        return {"ok": False, "note": "Codex env: восстановлен, но state не сохранён."}
    return {"ok": True, "note": "Codex env: исходное GUI-окружение восстановлено."}


def _remove_launchctl_env(runner, env=None) -> dict:
    """Выгрузить LaunchAgent env + снять переменные из GUI-домена + удалить plist.

    Возвращает {ok: bool, note: str}. ok=False пробрасывается в ненулевой rc cmd_uninstall — это
    и есть fail-closed (раньше возвращалась только строка → конкатенировалась в сообщение → fail-open).

    Порядок важен: bootout ПЕРЕД unlink. Если bootout не сработал, а агент всё ещё загружен
    (_launchd_is_loaded), НЕ удаляем plist — иначе StartInterval-агент останется в памяти и будет
    пере-применять мёртвый socks5 env каждые 5 мин (утечка нерабочего прокси в GUI-домен).

    env-cleanup — ВНУТРИ gui-домена явно (issue #94 DEFECT A, переписано issue #191). `launchctl
    setenv/unsetenv/getenv` оперируют «caller's context» (man launchctl): setenv делает LaunchAgent-
    скрипт, запущенный launchd В gui-домене → переменные в gui. uninstall бежит из процесса
    cmd_uninstall (caller-context может быть user/<uid> из SSH/cron). unsetenv без домена снял бы НЕ
    в gui → gui-домен остался бы с мёртвым 127.0.0.1:10808. Изначальный фикс #94 предполагал, что
    домен принимается голым аргументом (`unsetenv gui/<uid> <key>` / `getenv gui/<uid> <key>`) —
    ОПРОВЕРГНУТО эмпирически (issue #191): эти вызовы молча игнорируют домен-аргумент (Usage:
    getenv <key> — ровно один позиционный аргумент). Рабочий путь: `launchctl asuser <uid> launchctl
    unsetenv <key>` (man: исполняет в bootstrap-контексте target-пользователя — реально gui), затем
    верификация `launchctl print gui/<uid>` блок environment={...} (строгий первоисточник, НЕ getenv).
    Любой ключ, оставшийся в gui-домене → ok=False (fail-closed).
    """
    try:
        plist_path = ((env.launchagent_dir if env is not None else Path.home() / "Library" / "LaunchAgents")
                      / f"{CODEX_ENV_LABEL}.plist")
        if not plist_path.exists():
            if env is not None:
                saved = _restore_saved_launchctl_env(env, runner, plist_path)
                if saved is not None:
                    return saved
            return {"ok": True, "note": "Codex env: не был установлен."}
        if CODEX_ENV_MARKER not in plist_path.read_text(encoding="utf-8"):
            return {"ok": True, "note": f"Codex env: чужой LaunchAgent {CODEX_ENV_LABEL} — не трогаем."}
        # bootout + poll реальной выгрузки — единый контракт _launchd_unload (issue #84). bootout
        # асинхронен: без poll _launchd_is_loaded вернёт True в окне → ложный «ещё загружен» → plist
        # оставлен + StartInterval-агент пере-применяет мёртвый env. tristate проходит насквозь.
        loaded = _launchd_unload(_launchd_domain(), CODEX_ENV_LABEL, runner=runner)["state"]
        # None = unknown (launchctl list timeout) — fail-safe: НЕ удаляем plist (оставить контроль).
        # True = агент реально ещё загружен после settle — тоже не удаляем.
        if loaded is not False:
            note = (f"Codex env: LaunchAgent {CODEX_ENV_LABEL} "
                    f"{'не подтверждена выгрузка' if loaded is None else 'всё ещё загружен'} "
                    f"после bootout — plist оставлен (не удалять контроль). "
                    f"Проверь: launchctl list | grep {CODEX_ENV_LABEL}")
            # Агент потенциально жив в gui-домене → env активен. ok=False: cmd_uninstall не должен
            # рапортовать полный успех, пока env-прокси не подтверждённо снят (fail-closed).
            return {"ok": False, "note": note}
        if env is not None:
            saved = _restore_saved_launchctl_env(env, runner, plist_path)
            if saved is not None:
                return saved
        # Снять переменные ИЗ gui-домена явно и верифицировать.
        #
        # issue #191 (эмпирически подтверждено на реальной машине, не гипотеза): `launchctl unsetenv/
        # getenv gui/<uid> KEY` МОЛЧА не работают — `Usage: launchctl getenv <key>` принимает РОВНО
        # один позиционный аргумент; вызов с двумя ("gui/<uid>", "KEY") трактует ПЕРВЫЙ как имя
        # переменной, ВТОРОЙ молча игнорируется (доказано: `setenv gui/501 X` + `getenv gui/501` → X).
        # То же для unsetenv — реальный ключ в gui-домене не снимается, rc=0 без эффекта.
        #
        # Рабочий домен-осознанный путь (эмпирика + man launchctl asuser): `launchctl asuser <uid>
        # launchctl unsetenv KEY` — asuser выполняет команду "in as similar an execution context as
        # possible to that of the target user's bootstrap" (man), то есть РЕАЛЬНО внутри gui-домена,
        # независимо от caller-context процесса cmd_uninstall (SSH/cron/AO-shell). Верификация —
        # `launchctl print gui/<uid>` блок `environment = {...}` (единственный домен-осознанный
        # источник чтения, тот же паттерн, что health._read_gui_proxy_env для doctor-чеков #189).
        uid = os.getuid()
        all_keys = CODEX_LAUNCHCTL_UNSET_KEYS
        for key in all_keys:
            runner([LAUNCHCTL, "asuser", str(uid), LAUNCHCTL, "unsetenv", key], 5)
        gui = health._read_gui_proxy_env(runner, keys_filter=all_keys)
        if not gui.get("verifiable"):
            # print gui/<uid> не смог спросить (timeout / домен недоступен) → состояние НЕверифицируемо.
            # fail-closed (канон): НЕ рапортуем «снято», ok=False — оператор должен проверить вручную.
            # Plist оставлен как контроль. Отличие от leftover: переменные МОГУТ быть сняты, но мы не знаем.
            return {"ok": False,
                    "note": (f"Codex env: НЕ подтверждено снятие — launchctl print gui/{uid} не ответил "
                             f"(таймаут/домен недоступен). Проверь: launchctl print gui/{uid}. "
                             f"Plist оставлен.")}
        leftover = [k for k in all_keys if k in gui["keys"]]
        if leftover:
            # Переменная осталась ЖИВОЙ в gui-домене → мёртвый 127.0.0.1:10808 утечёт в GUI-приложения.
            # НЕ удаляем plist (контроль), ok=False → cmd_uninstall вернёт ненулевой rc (fail-closed).
            return {"ok": False,
                    "note": (f"Codex env: НЕ снят — переменные остались в gui-домене ({', '.join(leftover)}). "
                             f"Проверь: launchctl print gui/{uid} | "
                             f"launchctl asuser {uid} launchctl unsetenv {leftover[0]}. Plist оставлен.")}
        plist_path.unlink()
        return {"ok": True,
                "note": f"Codex env: снят (LaunchAgent {CODEX_ENV_LABEL} выгружен, env очищен, plist удалён)."}
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
        # LaunchAgent + файловые операции + subprocess → OSError, subprocess исключения
        return {"ok": False, "note": f"Codex env: не снят ({str(exc)[:80]})."}


def _backup_and_rotate(zshrc, env):
    """Generation-бэкап ~/.zshrc + ротация поколений сверх окна (PR-2 #339, контракт §3:
    A4/A6 — install-конфиги и zshrc ротируются одним примитивом; fail-closed внутри
    backup_lib.rotate_backups; best-effort — сбой чистки правку zshrc не срывает).
    Сбой ротации логируется (noisy-log-better-than-no-log, review #350): молчаливые
    неочищенные реликты оператор иначе увидел бы только в doctor-грани «накопление»."""
    from backup_lib import create_backup, rotate_backups

    backup = create_backup(zshrc, env)  # timestamped generation, канон-примитив (PR-1 #339)
    if not backup:
        return ""
    rotation = rotate_backups(zshrc)
    if rotation["failed"]:
        _log.warning("zshrc: ротация бэкапов не удалила %d поколение(й): %s",
                     len(rotation["failed"]), ", ".join(str(p) for p in rotation["failed"]))
    return backup


# CODEX_SHELL наследуют и дочерние процессы. Нужен именно запрос env от главного процесса (#468).
CHATGPT_ENV_BEGIN = "# >>> srouter-managed-chatgpt-env-v1 >>>"
CHATGPT_ENV_END = "# <<< srouter-managed-chatgpt-env-v1 <<<"
_CHATGPT_HTTP = _http_proxy_form(_CODEX_PROXY_URL)
_CHATGPT_DELIMITER = r"printf '\0%s\0' '_SHELL_ENV_DELIMITER_'"


def _chatgpt_env_block(http_proxy):
    """Блок ~/.zshrc для env-запроса ChatGPT.app (#468/#469) с данным HTTP-плечом.

    Содержимое зависит от clients.chatgpt_app (#465): Dock-запуск и обёртка codex-app-proxy
    обязаны нести ОДНО плечо одного клиента. Смена настройки меняет блок; блок на диске,
    не равный ожидаемому, — «повреждён/изменён» (fail-closed, не overwrite)."""
    return f"""{CHATGPT_ENV_BEGIN}
if [[ ${{CODEX_SHELL-}} == 1 && -o login && -o interactive &&
      ${{ZSH_EXECUTION_STRING-}} == "{_CHATGPT_DELIMITER}; command env -0 || exit; {_CHATGPT_DELIMITER}; exit" &&
      $(/bin/ps -p "$PPID" -o comm= 2>/dev/null) == /Applications/ChatGPT.app/Contents/MacOS/ChatGPT ]]; then
  export NODE_USE_ENV_PROXY=1
  export HTTP_PROXY={http_proxy} HTTPS_PROXY={http_proxy}
  export http_proxy=$HTTP_PROXY https_proxy=$HTTPS_PROXY
  export NO_PROXY={CODEX_NO_PROXY_LOOPBACK} no_proxy={CODEX_NO_PROXY_LOOPBACK}
fi
{CHATGPT_ENV_END}"""


_CHATGPT_ENV_BLOCK = _chatgpt_env_block(_CHATGPT_HTTP)


def _chatgpt_span_proxy(span):
    """HTTP-плечо блока на диске, ЕСЛИ span — байт-в-байт канонический шаблон с валидным
    loopback http(s)-адресом; иначе None (повреждён/дублирован/ручная правка/socks-мусор).

    Распознавание перехода #465: clients.chatgpt_app сменился → блок от ПРЕЖНЕЙ настройки
    не равен ожидаемому, но это не «повреждение». Лояльны ТОЛЬКО к точному каноническому
    шаблону с другим валидным адресом: rebuild `_chatgpt_env_block(candidate) == span`
    гарантирует byte-exact всю форму, валидатор — локальный http(s)-endpoint. Чистая функция."""
    match = re.search(r"^  export HTTP_PROXY=(\S+) HTTPS_PROXY=\S+$", span, re.MULTILINE)
    if not match:
        return None
    candidate = match.group(1)
    if _chatgpt_env_block(candidate) != span:
        return None
    if local_state._client_proxy_error(candidate, allow_socks=False) is not None:
        return None
    return candidate


def _chatgpt_http_for(env):
    """HTTP-плечо ChatGPT из единой настройки клиентов (#465): clients.chatgpt_app (любая
    поддержанная схема → http(s)-форма, https не понижается); секция не задана/битая →
    канонический _CHATGPT_HTTP (#469). env без state_path (stub cmd_uninstall) → дефолт."""
    state_path = getattr(env, "state_path", None)
    state, readable = local_state.load_state_checked(path=state_path)
    entry = local_state.client_proxy_settings(state if readable else None)["chatgpt_app"]
    if entry["source"] == "config":
        return _http_proxy_form(entry["url"])
    return _CHATGPT_HTTP


def chatgpt_env(env, action: str) -> tuple[str, bool]:
    """Ручная настройка для запуска ChatGPT.app из Dock. Откат сохраняет соседние правки.

    Переход настройки (#465): блок от ПРЕЖНЕГО clients.chatgpt_app (байт-в-байт канонический,
    другой валидный loopback-адрес) — не «повреждение»: install переписывает плечо на месте,
    uninstall снимает, status честно рапортует stale. Всё иное (ручная правка, дубль маркеров,
    мусор) — refuse без мутации, как прежде."""
    path = _zshrc_path()
    try:
        original = install_restore._snapshot(path)
        if original and "link" in original:
            return "ChatGPT: ~/.zshrc — ссылка, оставлена без изменений.", False
        text = base64.b64decode(original["data"]).decode() if original else ""
        http_proxy = _chatgpt_http_for(env)
        expected_block = _chatgpt_env_block(http_proxy)
        block = marker_block.find_managed_block(text, CHATGPT_ENV_BEGIN, CHATGPT_ENV_END)
        marked = CHATGPT_ENV_BEGIN in text or CHATGPT_ENV_END in text
        stale_proxy = None
        if marked and (not block or block.span_text != expected_block):
            stale_proxy = _chatgpt_span_proxy(block.span_text) if block else None
            if stale_proxy is None:
                return "ChatGPT: повреждён или изменён блок ~/.zshrc. Проверь его вручную.", False
        stale_note = (f" со старым плечом {stale_proxy} (настройка теперь {http_proxy}) — "
                      f"обнови: wrappers chatgpt-env install") if stale_proxy else ""
        if action == "status":
            state = "установлен" + stale_note if block else "отсутствует"
            return f"ChatGPT: блок ~/.zshrc {state}.", True
        if action == "install" and block is not None and block.span_text == expected_block:
            return "ChatGPT: блок ~/.zshrc установлен.", True
        if action == "uninstall" and not block:
            return "ChatGPT: блок ~/.zshrc отсутствует.", True

        backup = ""
        if action == "install":
            if not http_proxy.startswith(("http://", "https://")):
                # Derivation промахнулась (смена схемы в dashboard_common/конфиге): HTTP_PROXY
                # ушёл бы с socks-схемой, Node её не примет — fail-closed вместо инертного блока.
                return ("ChatGPT: прокси "
                        f"({http_proxy[:40]}) не адаптируема в HTTP-плечо, блок не поставлен.", False)
            if block is not None:
                # Переход со старой канонической настройки: блок переписывается на месте,
                # соседние правки сохраняются (replace_managed_block — чистая нарезка по span).
                updated = marker_block.replace_managed_block(text, block, expected_block)
            else:
                updated = (text + "\n" if original else "") + expected_block + "\n"
            if original:
                backup = _backup_and_rotate(path, env)
                if not backup:
                    return "ChatGPT: не удалось создать бэкап ~/.zshrc.", False
        elif action == "uninstall" and block:
            before, after = text[:block.begin_idx], text[block.end_idx_inclusive + 1:]
            # Снимаем только свой разделитель. Не склеиваем команды, дописанные после блока.
            if not after or before.endswith("\n\n") or before == "\n":
                before = before[:-1]
            updated = before + after
        else:
            return "ChatGPT: неизвестное действие.", False

        if install_restore._snapshot(path) != original:
            # Откат при изменившемся state (~/.zshrc менялся во время операции): ничего не пишем.
            return "ChatGPT: ~/.zshrc изменился, повтори команду.", False
        if action == "uninstall" and block is not None and text == block.span_text + "\n":
            # В существующий файл всегда добавляем разделитель перед блоком, даже в пустой.
            path.unlink()
        else:
            metadata = original or {"mode": 0o600, "uid": os.getuid(), "gid": os.getgid(), "acl": ""}
            install_restore._restore(path, dict(metadata, data=base64.b64encode(updated.encode()).decode()))
        note = f" Бэкап: {backup}." if backup else ""
        return "ChatGPT: ~/.zshrc обновлён." + note + " Перезапусти приложение штатно из Dock.", True
    except (OSError, ValueError) as exc:
        return f"ChatGPT: ошибка ~/.zshrc ({exc}).", False


def _ensure_home_bin_in_path(env) -> str:
    """Добавить ~/bin в PATH через ~/.zshrc (marker-gate + backup через backup_lib.create_backup + atomic write).

    CLI wrapper требует ~/bin раньше системного codex в PATH.
    """
    try:
        zshrc = _zshrc_path()
        block = f'\n{ZSHRC_PATH_MARKER}\nexport PATH="$HOME/bin:$PATH"\n'
        if not zshrc.exists():
            # Тот же порядок, что и append (marker → export), чтобы _remove_home_bin_from_path
            # (удаляет marker + следующую строку) корректно убирал блок. Не export→marker (иначе
            # uninstall оставит висячий export).
            _write_text_atomic(zshrc, f'{ZSHRC_PATH_MARKER}\nexport PATH="$HOME/bin:$PATH"\n')
            return "PATH: создан ~/.zshrc с ~/bin (новый терминал подхватит codex wrapper)."
        content = zshrc.read_text(encoding="utf-8")
        if ZSHRC_PATH_MARKER in content or '$HOME/bin' in content or "${HOME}/bin" in content:
            return "PATH: ~/bin уже в ~/.zshrc (idempotent)."
        _backup_and_rotate(zshrc, env)
        _write_text_atomic(zshrc, content + block)
        return "PATH: ~/bin добавлен в ~/.zshrc (backup: .zshrc.srouter-backup-*)."
    except (OSError, ValueError, TypeError) as exc:
        # Файловые операции → OSError, ValueError, TypeError
        return f"PATH: не изменён ({str(exc)[:80]})."


def _remove_home_bin_from_path() -> str:
    """Убрать srouter-блок ~/bin из ~/.zshrc (симметрично _ensure_home_bin_in_path). Marker-gate.

    Удаляет ТОЛЬКО наш управляемый блок: маркер + следующую за ним строку export. Чужой
    `export PATH="$HOME/bin:$PATH"` в другом месте файла — НЕ трогаем (правило «чужое не трогать»).
    """
    try:
        zshrc = _zshrc_path()
        if not zshrc.exists():
            return "PATH: не был изменён."
        lines = zshrc.read_text(encoding="utf-8").splitlines()
        if ZSHRC_PATH_MARKER not in lines:
            return "PATH: не был изменён."
        # Найти индекс маркера, удалить его + следующую строку (наш export PATH).
        out = []
        i = 0
        while i < len(lines):
            if lines[i] == ZSHRC_PATH_MARKER:
                # Пропустить маркер и следующую строку (управляемый блок). Если следующая не наш
                # export — всё равно пропускаем (мы её сами добавили после маркера при install).
                i += 2
                continue
            out.append(lines[i])
            i += 1
        _write_text_atomic(zshrc, "\n".join(out).rstrip() + "\n")
        return "PATH: ~/bin убран из ~/.zshrc."
    except (OSError, ValueError, TypeError) as exc:
        # Файловые операции → OSError, ValueError, TypeError
        return f"PATH: не убран ({str(exc)[:80]})."


def _codex_zsh_target_installed() -> bool:
    """Установлен ли новый codex-srouter И валиден (is_file + executable + current-маркер)?

    cycle-review cycle-2 FIX #1 (transactional coherence): zsh-migration stale-блока codex→codex-srouter
    согласовывается с wrapper-install — мигрируем zsh только если target реально стоит. Иначе FIX A
    сохранит рабочий legacy ~/bin/codex, а FIX B перенаправит zsh на codex-srouter (которого нет) →
    inconsistency (`codex` зовёт несуществующий файл, притом рабочий legacy стоит). Те же критерии, что
    new_installed_ok в _install_codex_wrappers — единый источник правды валидности target.

    #176: тело (is_file + X_OK + marker в содержимом) централизовано в marker_block.validate_target_installed."""
    try:
        wrapper = _codex_wrapper_path(CODEX_CLI_WRAPPER_NAME)
        return marker_block.validate_target_installed(wrapper, CODEX_WRAPPERS[0][2])
    except OSError:
        return False


def _install_codex_zsh_function(env) -> str:
    """Добавить shell-функцию codex() в ~/.zshrc (issue #96).

    Функция вызывает ~/bin/codex-srouter по АБСОЛЮТНОМУ пути — порядок brew в PATH не важен (функция
    всегда бьёт binary). Без неё wrapper #83 проигрывает /opt/homebrew/bin/codex → Codex идёт через privoxy
    (наследует HTTP_PROXY от ~/.claude/settings.json env) → режёт WS → "Falling back to HTTPS".

    Issue #169: функция зовёт переименованный wrapper ~/bin/codex-srouter (внутри _CODEX_FUNC_BLOCK).
    Сама функция по-прежнему зовётся codex() в интерактивном шелле — пользовательский habit `codex …`
    сохранён, только внутри ведёт на codex-srouter (имя codex освобождено под real binary).

    Marker-gate (парные begin/end) + backup через backup_lib.create_backup + atomic write — тот же
    канон, что _ensure_home_bin_in_path. Fail-closed: чужой alias codex/function codex без нашего
    маркера → НЕ добавляем блок (не перекрываем молча).

    #176: ordered-pair marker-parsing централизован в marker_block.find_managed_block (единственный
    источник инварианта «ровно одна упорядоченная пара» — замыкает cycle-3/cycle-4 класс дыр разом).
    Никакого count/find/ordered_pair вне marker_block: здесь только find → block, inspect span, replace.
    """
    try:
        zshrc = _zshrc_path()
        content = zshrc.read_text(encoding="utf-8") if zshrc.exists() else ""
        # Idempotent ИЛИ migration stale-блока (cycle-review FIX B). Managed-блок уже на месте —
        # но он может быть от установки ДО rename (#169) и звать устаревший ~/bin/codex. Только по
        # голому маркеру short-circuit'ить нельзя: zsh-функция осталась бы звать удалённый legacy
        # wrapper → `codex` в интерактивном шелле ломался, притом install рапортил успех.
        # Различаем: блок зовёт текущий codex-srouter → idempotent; зовёт устаревший codex → обновляем.
        block = marker_block.find_managed_block(content,
                                                ZSHRC_CODEX_FUNC_MARKER_BEGIN,
                                                ZSHRC_CODEX_FUNC_MARKER_END)
        any_marker = (ZSHRC_CODEX_FUNC_MARKER_BEGIN in content
                      or ZSHRC_CODEX_FUNC_MARKER_END in content)
        if any_marker and block is None:
            # Маркеры присутствуют, но не образуют ровно одну упорядоченную пару → fail-closed
            # (реверснутые/дублированные: count для диагностического сообщения, решение = отказ).
            begins = content.count(ZSHRC_CODEX_FUNC_MARKER_BEGIN)
            ends = content.count(ZSHRC_CODEX_FUNC_MARKER_END)
            return ("Codex функция: повреждённый managed-маркер в ~/.zshrc "
                    f"(begin={begins}, end={ends}) — не обновляю (проверь вручную).")
        if block is not None:
            # Инспектируем target-строку ТОЛЬКО внутри валидированного span (cycle-4 FIX #2:
            # строка по всему content не должна обходить инвариант — берём span_text из find_managed_block).
            span = block.span_text
            if '"$HOME/bin/codex-srouter" "$@"' in span:
                # cycle-review cycle-4 FIX #2: current-блок принимаем «idempotent» ТОЛЬКО после target-gate.
                # Иначе предсуществующий блок (target удалён) ведёт в никуда, а install рапортует ОК.
                if not _codex_zsh_target_installed():
                    return ("Codex функция: managed-блок зовёт codex-srouter, но target не установлен/не валиден — "
                            "проверь ~/bin/codex-srouter (блок не трогаю, не рапортую idempotent вслепую).")
                return "Codex функция: уже в ~/.zshrc (idempotent)."
            if '"$HOME/bin/codex" "$@"' in span:
                # cycle-review cycle-3 FIX #1-root (unified target gate): мигрируем stale-блок codex → codex-srouter
                # ТОЛЬКО если новый codex-srouter установлен и валиден. Иначе FIX A сохранит legacy ~/bin/codex
                # (рабочий), а zsh перенаправится на codex-srouter (которого нет) → inconsistency.
                if not _codex_zsh_target_installed():
                    return ("Codex функция: новый codex-srouter не установлен/не валиден — "
                            "stale zsh-блок НЕ мигрирую (оставляя ~/bin/codex, рабочий). "
                            "Запусти srouter install после установки codex binary.")
                _backup_and_rotate(zshrc, env)  # generation + ротация (PR-2 #339)
                updated_block = span.replace('"$HOME/bin/codex" "$@"',
                                             '"$HOME/bin/codex-srouter" "$@"')
                new_content = marker_block.replace_managed_block(content, block, updated_block)
                # проверяем результат atomic-write, не рапортуем успех молча (cycle-2 FIX #1b).
                if not _write_text_atomic(zshrc, new_content):
                    return "Codex функция: не обновлена (ошибка atomic write ~/.zshrc)."
                return ("Codex функция: обновлён путь в managed-блоке (codex → codex-srouter, rename #169). "
                        "Backup: .zshrc.srouter-backup-*. "
                        "ВНИМАНИЕ: существующие терминалы/codex-процессы не получат новое окружение — "
                        "перезапусти их (exec zsh -l, затем закрыть/открыть TUI).")
            # Managed-маркер есть, но target-строка не распознана (модифицированный блок) — не трогаем (fail-closed).
            return "Codex функция: уже в ~/.zshrc (idempotent)."
        # block is None AND not any_marker → fresh-create/append path. cycle-review cycle-3 FIX #1-root
        # (unified target gate): zsh-функция (codex-srouter) создаётся ТОЛЬКО если target установлен и
        # валиден. Иначе она shadow'ит сохранённый legacy ~/bin/codex (FIX A) и зовёт несуществующий
        # codex-srouter — та же inconsistency через fresh-create.
        # Замкнутый инвариант: _codex_zsh_target_installed() — единый gate ДЛЯ ВСЕХ путей (migration/create/append).
        if not _codex_zsh_target_installed():
            return ("Codex функция: новый codex-srouter не установлен/не валиден — "
                    "zsh-функция не добавляется (иначе shadow'нет рабочий ~/bin/codex, зовя несуществующий target). "
                    "Запусти srouter install после установки codex binary.")
        # Fail-closed: чужое определение codex (alias или function) без нашего маркера — не трогаем.
        # `alias codex=` или `codex()` или `function codex`/`codex ()`. Ищем как определение,
        # не как упоминание в комментарии (требуем синтаксис присваивания/определения).
        has_foreign = bool(re.search(r'(^|\n)\s*(alias\s+codex\s*=|function\s+codex\b|codex\s*\(\s*\)\s*\{)',
                                    content))
        if has_foreign:
            return ("Codex функция: обнаружен чужой alias/function codex в ~/.zshrc — "
                    "не добавляю (конфликт). ~/bin/codex-srouter доступен как явная точка входа.")
        if not zshrc.exists():
            _write_text_atomic(zshrc, _CODEX_FUNC_BLOCK + "\n")
            return ("Codex функция: создан ~/.zshrc с codex() → ~/bin/codex-srouter (новый терминал подхватит). "
                    "ВНИМАНИЕ: существующие терминалы/codex-процессы не получат новое окружение — "
                    "перезапусти их (exec zsh -l в каждом, затем закрыть/открыть TUI).")
        _backup_and_rotate(zshrc, env)  # generation + ротация (PR-2 #339)
        _write_text_atomic(zshrc, content.rstrip() + "\n\n" + _CODEX_FUNC_BLOCK + "\n")
        return ("Codex функция: добавлена в ~/.zshrc (codex → ~/bin/codex-srouter по абс. пути, "
                "бьёт brew в PATH). Backup: .zshrc.srouter-backup-*. "
                "ВНИМАНИЕ: существующие терминалы/codex-процессы не получат новое окружение — "
                "перезапусти их (exec zsh -l, затем закрыть/открыть TUI); иначе старая TUI пойдёт "
                "через privoxy 8118 и порвёт long-lived WS (#120).")
    except (OSError, ValueError, TypeError) as exc:
        # Файловые операции → OSError, ValueError, TypeError
        return f"Codex функция: не добавлена ({str(exc)[:80]})."


def _remove_codex_zsh_function() -> str:
    """Убрать managed-блок codex() из ~/.zshrc (симметрично _install_codex_zsh_function).

    Удаляет ТОЛЬКО парный begin…end блок (включая function-определение внутри). Чужой контент
    (export PATH, комментарии, чужой alias/function codex — если появился позже) НЕ трогаем.
    Если маркеры непарные (повреждённое состояние) — fail-closed: отказ, не широкое удаление.

    #176: ordered-pair marker-parsing + newline-cleanup централизованы в marker_block
    (find_managed_block → block; remove_managed_block → slice + rstrip "\n", byte-for-byte как прежде).
    """
    try:
        zshrc = _zshrc_path()
        if not zshrc.exists():
            return "Codex функция: не была изменена."
        content = zshrc.read_text(encoding="utf-8")
        if ZSHRC_CODEX_FUNC_MARKER_BEGIN not in content and ZSHRC_CODEX_FUNC_MARKER_END not in content:
            return "Codex функция: не была изменена."
        # cycle-review cycle-4 FIX #3: тот же ordered-pair инвариант, что в install (cycle-3). Ровно одна
        # УПОРЯДОЧЕННАЯ пара (begin перед end). Реверснутые/дублированные → safe no-op, НЕ corruption
        # (иначе start>end → slice overlap → дублирование контента .zshrc, рапорт «убрана»).
        # Замкнут в marker_block.find_managed_block (None = повреждено/непарно).
        block = marker_block.find_managed_block(content,
                                                ZSHRC_CODEX_FUNC_MARKER_BEGIN,
                                                ZSHRC_CODEX_FUNC_MARKER_END)
        if block is None:
            begins = content.count(ZSHRC_CODEX_FUNC_MARKER_BEGIN)
            ends = content.count(ZSHRC_CODEX_FUNC_MARKER_END)
            return ("Codex функция: не удалена — повреждённый маркер "
                    f"(begin={begins}, end={ends}), проверь ~/.zshrc вручную.")
        # remove_managed_block: slice блока + зачистка окружающих \n (мы добавляли \n\n перед блоком при install).
        new_content = marker_block.remove_managed_block(content, block)
        # проверяем результат atomic-write, не рапортуем успех молча (cycle-4 симметрия с install).
        if not _write_text_atomic(zshrc, new_content):
            return "Codex функция: не убрана (ошибка atomic write ~/.zshrc)."
        return "Codex функция: убрана из ~/.zshrc."
    except (OSError, ValueError, TypeError) as exc:
        # Файловые операции → OSError, ValueError, TypeError
        return f"Codex функция: не убрана ({str(exc)[:80]})."


def _install_codex_isolation(env, runner) -> str:
    """Best-effort: provisioning _srouter_codex (uid 503) + включить PF codex-изоляцию.

    PF kill-switch — настоящая fail-closed граница codex (epic #166, issue #168/#186): блокирует
    прямой выход UID 503 в ядре, разрешает только loopback SOCKS5 10808. Правила (user 503) матчат
    трафик ТОЛЬКО когда системный пользователь с этим UID существует → provisioning создаёт его
    ДО загрузки правил. Сбой provisioning оставляет install работоспособным, но PF не включается.
    Known-limitation (follow-up): запуск codex под uid 503 (sudo -u в wrapper) — отдельный PR.
    """
    try:
        import isolate_firewall
        state_path = getattr(env, "state_path", None) if env is not None else None
        state, readable = local_state.load_state_checked(path=state_path)
        if not readable:
            return "Codex PF-изоляция: state нечитаем."
        raw_lease = (state.get("runtime") or {}).get("active_codex_isolate")
        if raw_lease is not None and not local_state._valid_active_codex_isolate(raw_lease):
            return "Codex PF-изоляция: lease повреждён; проверьте PF вручную."
        detected = state.setdefault("detected_environment", {})
        if "codex_user_restore" not in detected:
            previous_user = isolate_firewall.probe_codex_user()
            if not (previous_user.get("missing") or previous_user.get("provisioned")):
                return "Codex PF-изоляция: исходная запись пользователя не прочитана."
            detected["codex_user_restore"] = {"created": bool(previous_user.get("missing"))}
            if local_state.save_state(state, path=state_path) is None:
                return "Codex PF-изоляция: исходная запись пользователя не сохранена."
        original = detected["codex_user_restore"]
        if not isinstance(original, dict) or type(original.get("created")) is not bool:
            return "Codex PF-изоляция: происхождение пользователя повреждено."
        # 1) Provisioning UID 503 ДО enable (канон fail-closed: правила активны сразу после загрузки).
        prov = isolate_firewall.provision_codex_user()
        prov_note = "" if prov.get("ok") else f" provisioning не удался ({prov.get('err', 'unknown')});"
        if not prov.get("ok"):
            return "Codex PF-изоляция: не включена;" + prov_note
        # 2) Переиспользуем существующий token из lease (как CLI enable-codex, isolate_firewall.py:534),
        #    иначе re-install каждый раз зовёт pfctl -E → копит leaked enable-ref'ы (cycle-review cycle 1).
        lease = local_state.load_active_codex_isolate(path=state_path) or {}
        r = isolate_firewall.enable_codex_isolation(token=lease.get("token"))
        if r.get("ok"):
            saved = local_state.save_active_codex_isolate({"token": r.get("token"), "applied_at": None}, path=state_path)
            if saved is None:
                if not lease:
                    isolate_firewall.disable_codex_isolation(token=r.get("token"))
                return "Codex PF-изоляция: lease не сохранён."
            return ("Codex PF-изоляция: sub-anchor загружен + _srouter_codex (uid 503) создан "
                    f"(kill-switch активен).{prov_note} "
                    "Запуск codex под uid 503 (sudo -u) — follow-up.")
        return f"Codex PF-изоляция: не включена ({r.get('err', 'unknown')}).{prov_note}"
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
        # isolate_firewall subprocess + state операции → OSError, subprocess исключения
        return f"Codex PF-изоляция: сбой ({str(exc)[:80]})."


def _remove_codex_isolation(env, runner) -> dict:
    """Снять codex-изоляцию при uninstall (flush sub-anchor + release token) +
    deprovision _srouter_codex (uid 503). Идемпотентно.

    state очищается ТОЛЬКО при подтверждённом disable (r.ok) — иначе leaked pfctl -E enable-ref
    остаётся захваченным, но token стёрт → release невозможен без pfctl -d (cycle-review cycle 1,
    канон fail-closed-proxy-down: state обязан отражать реальность). Deprovision пользователя —
    ПОСЛЕ успешного disable+clear (правила сняты → субъект правила больше не нужен; симметрия
    state-lifecycle: не трогаем пользователя при незавершённом disable, repeatable).
    """
    try:
        import isolate_firewall
        state_path = getattr(env, "state_path", None) if env is not None else None
        state, readable = local_state.load_state_checked(path=state_path)
        if not readable:
            return {"ok": False, "note": "Codex PF: state нечитаем."}
        raw_lease = (state.get("runtime") or {}).get("active_codex_isolate")
        if raw_lease is not None and not local_state._valid_active_codex_isolate(raw_lease):
            return {"ok": False, "note": "Codex PF: lease повреждён; оставлен для ручного разбора."}
        lease = local_state.load_active_codex_isolate(path=state_path) or {}
        r = isolate_firewall.disable_codex_isolation(token=lease.get("token"))
        if r.get("ok"):
            if lease and not local_state.clear_active_codex_isolate(path=state_path):
                return {"ok": False, "note": "Codex PF: правила сняты, но lease не очищен."}
            state, readable = local_state.load_state_checked(path=state_path)
            if not readable:
                return {"ok": False, "note": "Codex PF: state нечитаем."}
            original = state.get("detected_environment", {}).get("codex_user_restore")
            if original is None:
                user = isolate_firewall.probe_codex_user()
                return {"ok": bool(user.get("missing")), "note": "Codex PF: снята; пользователь отсутствует." if user.get("missing") else
                        "Codex PF: снята; происхождение пользователя неизвестно, запись сохранена."}
            if not isinstance(original, dict) or type(original.get("created")) is not bool:
                return {"ok": False, "note": "Codex PF: снята; происхождение пользователя повреждено."}
            if original["created"]:
                deprov = isolate_firewall.deprovision_codex_user()
                if not deprov.get("ok"):
                    return {"ok": False, "note": f"Codex PF: снята; пользователь не удалён ({deprov.get('err', '')})."}
            state["detected_environment"].pop("codex_user_restore")
            if local_state.save_state(state, path=state_path) is None:
                return {"ok": False, "note": "Codex PF: снята; история пользователя не очищена."}
            return {"ok": True, "note": "Codex PF: снята; пользователь удалён." if original["created"] else
                    "Codex PF: снята; прежний пользователь сохранён."}
        return {"ok": False, "note": f"Codex PF-изоляция: частично ({r.get('err', '')})."}
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
        # isolate_firewall subprocess + state операции → OSError, subprocess исключения
        return {"ok": False, "note": f"Codex PF-изоляция: не снята ({str(exc)[:80]})."}
