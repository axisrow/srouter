"""Аудит маршрутов и явное управление поддерживаемыми клиентами.

Настройка, локальный сокет, выход Xray и доставка — независимые сигналы.
Пассивная проверка не запускает клиентов. Активные пробы включаются по запросу.
"""
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import re

import ao_proxy
import claude_proxy
import git_proxy
import go_proxy
import health
import hot_routes
import proxy_policy
import proxy_routes
import steam_proxy
import sys_probe
import system_proxy
import vscode_proxy

try:
    from dashboard_common import PRIVOXY_ADDR, XRAY_SOCKS_ADDR
except SystemExit:  # pragma: no cover
    # Тот же fallback, что в git_proxy/claude_proxy/vscode_proxy: без srouter_config.py
    # модуль обязан импортироваться (install-путь), а не падать.
    PRIVOXY_ADDR = ("127.0.0.1", 8118)
    XRAY_SOCKS_ADDR = ("127.0.0.1", 10808)

_log = logging.getLogger(__name__)

_ACTIONS = ("enable", "disable")

# Статусы health-проб, которые означают «трафик реально идёт мимо прокси» либо «не идёт».
_RUNTIME_ALLOWED = ("ok", "down", "warn", "unknown", "mixed", "n/a")
# Роли процессов codex с Node-хуками, которые лечатся перезапуском самого клиента (#499):
# общий daemon на них не влияет. Супервизор и daemon — отдельные шаги в _row.
_HOOK_TREE_CLIENTS = frozenset({"app-server", "exec", "tui --no-daemon"})


class ConsumerSpec:
    """Декларативное описание одного потребителя прокси.

    status_fn  — сырое состояние конфига (свой формат у каждого модуля);
    health_fn  — проба из health.py ({status, detail}); её СМЫСЛ задаёт evidence (#302):
                 physical -> runtime, config-only -> не runtime (см. докстринг модуля);
    evidence   — класс физического сигнала: physical | active-probe | config-only;
    enable_fn/disable_fn — write-путь; None -> manageable=False (только наблюдаем).
    """

    __slots__ = ("id", "title", "kind", "status_fn", "health_fn", "evidence",
                 "enable_fn", "disable_fn", "note")

    def __init__(self, id, title, kind, status_fn, health_fn=None,
                 enable_fn=None, disable_fn=None, note="", evidence="config-only"):
        self.id = id
        self.title = title
        self.kind = kind
        self.status_fn = status_fn
        self.health_fn = health_fn
        self.evidence = evidence
        self.enable_fn = enable_fn
        self.disable_fn = disable_fn
        self.note = note

    @property
    def manageable(self):
        return self.enable_fn is not None and self.disable_fn is not None


def _system_status():
    """Системный прокси -> общая форма {enabled, proxy}. any_enabled=None -> unknown."""
    st: dict = system_proxy.status()
    any_on = st.get("any_enabled")
    if any_on is None:
        return {"enabled": False, "proxy": "", "status": "unknown"}
    parts = []
    for name in ("http", "https", "socks"):
        ch = st.get(name) or {}
        if ch.get("enabled") and ch.get("server"):
            parts.append(f"{name}://{ch['server']}:{ch.get('port') or '?'}")
    pac = st.get("pac") or {}
    if pac.get("enabled") and pac.get("url"):
        parts.append("PAC")
    socks = st.get("socks") or {}
    xray_socks = (socks.get("enabled") is True
                  and (socks.get("server"), socks.get("port")) == XRAY_SOCKS_ADDR)
    return {"enabled": bool(any_on), "proxy": ", ".join(parts), "xray_socks_enabled": xray_socks}


CONSUMERS = (
    ConsumerSpec(
        id="git", title="git → github", kind="git-config",
        status_fn=lambda: git_proxy.status(),
        # #302: физика git — ТОЛЬКО активная проба (_git_verified), не _github_direct_check:
        # та читает git-config (класс configured) и вдобавок зовёт ok «идёт напрямую».
        health_fn=lambda: _git_verified(),
        evidence="active-probe",
        enable_fn=lambda force=False: git_proxy.enable(force=force),
        disable_fn=lambda: git_proxy.disable(),
        note="~/.gitconfig · http.https://github.com.proxy",
    ),
    ConsumerSpec(
        id="claude", title="Claude Code", kind="env-json",
        status_fn=lambda: claude_proxy.status(),
        health_fn=lambda: health._claude_proxy_probe(),
        evidence="physical",
        enable_fn=lambda force=False: claude_proxy.enable(force=force),
        disable_fn=lambda: claude_proxy.disable(),
        note="~/.claude/settings.json · env.HTTPS_PROXY",
    ),
    ConsumerSpec(
        id="vscode", title="VSCode / codex", kind="json-settings",
        status_fn=lambda: vscode_proxy.status(),
        health_fn=lambda: health._vscode_proxy_check(),
        evidence="config-only",
        enable_fn=lambda force=False: vscode_proxy.enable(force=force),
        disable_fn=lambda: vscode_proxy.disable(),
        note="settings.json · http.proxy",
    ),
    ConsumerSpec("codex", "Codex CLI", "wrapper", None, lambda: health._codex_proxy_probe(),
                 evidence="physical", note="~/bin/codex-srouter"),
    ConsumerSpec("codex-server", "Codex app-server / daemon", "process", None,
                 evidence="physical", note="app-server"),
    ConsumerSpec("codex-ide", "Codex IDE", "process", None, evidence="physical", note="IDE"),
    ConsumerSpec("desktop", "ChatGPT.app · Rust", "process", None,
                 lambda: health._codex_app_proxy_check(), evidence="physical", note="app-server"),
    ConsumerSpec("chromium", "ChatGPT.app · Chromium", "process", None,
                 lambda: health._codex_app_chromium_proxy_check(), evidence="physical", note="NetworkService"),
    ConsumerSpec("desktop-helpers", "ChatGPT.app · helpers", "process", None,
                 evidence="physical", note="Electron"),
    ConsumerSpec("claude-app", "Claude.app", "process", None, lambda: health._claude_app_proxy_check(),
                 evidence="physical", note="~/bin/claude-app"),
    ConsumerSpec("cursor", "Cursor", "json-settings", None, note="settings.json · http.proxy"),
    ConsumerSpec("gh", "GitHub CLI", "env", None, note="gh · HTTPS_PROXY"),
    ConsumerSpec("go", "Go", "wrapper", None, note="GOPROXY · ~/bin/go"),
    ConsumerSpec("ssh", "SSH", "ssh-config", None, note="ProxyCommand · Xray"),
    ConsumerSpec("ao", "Agent Orchestrator · SCM", "scm", None, note="scmProxyUrl"),
    ConsumerSpec("steam", "Steam · Web", "vdf", lambda: steam_proxy.status(),
                 enable_fn=lambda force=False: steam_proxy.enable(force=force),
                 disable_fn=lambda: steam_proxy.disable(), note="Steam · config/proxyconfig.vdf"),
    ConsumerSpec("tools", "Codex · tools", "process", None, note="node_repl / sandbox"),
    ConsumerSpec("gui", "macOS · launchd", "launchctl", None, lambda: health._desktop_proxy_check(),
                 note="launchctl gui"),
    ConsumerSpec(
        id="system", title="Система (macOS)", kind="system",
        status_fn=_system_status,
        health_fn=None,
        evidence="config-only",
        note="Network settings · только чтение",
    ),
)

_BY_ID = {consumer.id: consumer for consumer in CONSUMERS}


def _health_call(fn):
    """Вызов health-пробы с fail-soft. Отдельная функция — точка подмены в тестах."""
    return fn()


def _effective():
    import proxy_effective
    return proxy_effective.proxy_effective_probe()


GITHUB_PROBE_URL = "https://github.com/axisrow/srouter.git"


def _git_verified():
    """Активный физический замер git (#302): ls-remote через СОБСТВЕННЫЙ стек git —
    его scoped git-config proxy, его LibreSSL-стек. Секунды через GFW, поэтому зовётся
    только при probe=True и только при configured=True (не настроен — путь не задействован).

    ok   — rc=0: стек git доставил ответ github (с его прокси или без — как настроено);
    down — иной rc: транспорт не доставил ответ (мёртвый прокси/сеть);
    unknown — таймаут замера (не гадаем, что именно не ответило).
    """
    r = sys_probe.run(["git", "ls-remote", "--exit-code", GITHUB_PROBE_URL, "HEAD"], timeout=15)
    if r.get("timeout"):
        return {"status": "unknown",
                "detail": f"git ls-remote timeout — физический замер {GITHUB_PROBE_URL} не ответил"}
    if r.get("rc") == 0:
        return {"status": "ok",
                "detail": "git ls-remote ok — стек git (со своим scoped-прокси) доставляет ответ github"}
    return {"status": "down", "detail": f"git ls-remote не удался (rc={r.get('rc')})"}


def _configured_from(raw):
    """{enabled, proxy, state?, status?} -> (configured: bool|None, proxy: str, state: str|None).

    status == 'unknown' -> configured=None: конфиг не прочитан, и это НЕ «выключено»
    (канон verify-dont-guess — неизвестность не равна отрицанию).
    state (issue #307) — absent/managed-on/foreign/mixed/unknown: foreign обязан дойти до
    панели как ОТДЕЛЬНОЕ состояние, иначе «Включить» выглядит безопасным кликом, а
    уничтожил бы чужую настройку.
    """
    if not isinstance(raw, dict):
        return None, "", None
    if raw.get("status") == "unknown":
        return None, str(raw.get("proxy") or ""), _UNKNOWN_STATE
    return bool(raw.get("enabled")), str(raw.get("proxy") or ""), raw.get("state")


_UNKNOWN_STATE = "unknown"


def _diagnose_config(spec, row, probe, checks):
    """Дополнительные источники. Возвращаем только маршрут и источник."""
    if spec.id == "git" and probe:
        effective = git_proxy.effective_proxy()
        row["setting_source"] = effective.get("layer", "unknown")
        row["effective_proxy"] = proxy_routes.safe_proxy(effective.get("proxy"))
    elif spec.id == "gh":
        key = next((name for name in ("HTTPS_PROXY", "https_proxy") if os.environ.get(name)), None)
        row["setting_source"] = "shell · " + (key or "direct")
        row["proxy"] = proxy_routes.safe_proxy(os.environ.get(key)) if key else ""
    elif spec.id == "go" and probe:
        status = go_proxy.status()
        row["setting_source"] = status["verdict"]
        row["expected"] = "xray" if status["wrapper"]["managed"] else status["verdict"]
        row["proxy"] = proxy_routes.safe_proxy(
            go_proxy.TUNNEL_PROXY if status["wrapper"]["managed"] else status.get("env_proxy"))
    elif spec.id == "go" and go_proxy.wrapper_layer()["managed"]:
        row.update(expected="xray", proxy=go_proxy.TUNNEL_PROXY, configured=True)
    elif spec.id == "ssh" and (probe or "ssh" in checks):
        check = checks.get("ssh") or health._ssh_tunnel_check()
        row["setting_source"] = f"SSH + Xray · {check['status']}"
        if check["status"] == "ok":
            row["expected"] = "xray"
    elif spec.id == "ao" and probe:
        row["expected"] = "xray" if ao_proxy.desired_url() else "direct"
        base = ao_proxy._daemon_base_url()
        if base and re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", base):
            response = ao_proxy._request("GET", base + ao_proxy.SETTINGS_PATH, timeout=1)
            settings = response["data"]
            if response["status"] == 200 and isinstance(settings, dict):
                value = settings.get("scmProxyUrl")
                row["proxy"] = proxy_routes.safe_proxy(value)
                row["configured"] = bool(value)
                row["codex_proxy"] = ao_proxy.codex_proxy_status(settings)
    elif spec.id == "cursor":
        for path, entry in vscode_proxy.status().get("paths", {}).items():
            if "/Cursor/" in path and entry.get("present"):
                row["proxy"] = proxy_routes.safe_proxy(entry.get("proxy"))
                row["configured"] = entry.get("proxy") == vscode_proxy.PROXY


def _row(spec, probe, checks, observed):
    configured, proxy, state = None, "", None
    settings = None
    if spec.status_fn:
        try:
            settings = spec.status_fn()
            configured, proxy, state = _configured_from(settings)
        except Exception as exc:  # noqa: BLE001
            _log.warning("proxy_registry: status %s: %s", spec.id, type(exc).__name__)
    row = {
        "id": spec.id, "title": spec.title, "kind": spec.kind,
        "configured": configured, "state": state, "expected": proxy_routes.EXPECTED[spec.id],
        "setting_source": spec.note, "proxy": proxy_routes.safe_detail(proxy) if spec.id == "system"
        else proxy_routes.safe_proxy(proxy),
        "runtime": "n/a", "running": None, "evidence": spec.evidence,
        "outbound": "unknown", "delivery": "unknown", "delivery_source": "",
        "known_limitation": False,
        "partial": observed.partial or bool(observed.error),
        "processes": observed.rows(spec.id), "detail": spec.note,
        "manageable": spec.manageable, "note": spec.note, "direct_exceptions": [],
    }
    if spec.id == "system" and isinstance(settings, dict):
        row["xray_socks_enabled"] = settings.get("xray_socks_enabled")
    if spec.id not in ("system", "gui") and observed.ps_ok:
        row["running"] = bool(row["processes"])
    try:
        _diagnose_config(spec, row, probe, checks)
    except Exception as exc:  # noqa: BLE001
        _log.warning("proxy_registry: config %s: %s", spec.id, type(exc).__name__)
    if spec.evidence == "physical":
        try:
            if spec.id in checks:
                check = checks[spec.id]
            elif spec.health_fn:
                check = _health_call(spec.health_fn)
            else:
                check = proxy_routes.probe((spec.id,), spec.title, observed=observed)
            row["runtime"] = check["status"]
            row["detail"] = proxy_routes.safe_detail(check.get("detail"))
            row["known_limitation"] = bool(check.get("known_limitation"))
            if check.get("direct_host") and re.fullmatch(r"[a-z0-9._:-]+", check["direct_host"]):
                row["direct_exceptions"] = [check["direct_host"]]
        except Exception as exc:  # noqa: BLE001
            row.update(runtime="unknown", detail=f"Ошибка чтения · {type(exc).__name__}")
    elif spec.evidence == "active-probe" and probe and configured is True:
        try:
            check = _health_call(spec.health_fn)
            row.update(runtime="unknown", delivery=check["status"],
                       delivery_source="git ls-remote · github.com",
                       detail=proxy_routes.safe_detail(check.get("detail")))
        except Exception as exc:  # noqa: BLE001
            row.update(runtime="unknown", detail=f"Активная проба не удалась · {type(exc).__name__}")
    elif spec.evidence == "config-only" and spec.health_fn and probe:
        try:
            row["detail"] = proxy_routes.safe_detail(_health_call(spec.health_fn).get("detail"))
        except Exception as exc:  # noqa: BLE001
            row["detail"] = f"Ошибка чтения · {type(exc).__name__}"
    if spec.status_fn and configured is None and row["runtime"] == "n/a":
        row["runtime"] = "unknown"
    if row["runtime"] not in _RUNTIME_ALLOWED:
        row["runtime"] = "unknown"
    if spec.evidence != "physical":
        # Ревью #471: апгрейд evidence честен только при ПОЛНОМ совпадении ESTABLISHED-путей
        # с expected. Легитимный direct (whitelist-контракт: VSCode telemetry/marketplace,
        # github-direct #199) не превращается пассивным снимком в вечный warn/mismatch —
        # решение #302 (config-only без runtime-вердикта) остаётся в силе.
        sockets = observed.sockets(spec.id)
        paths = {conn["path"] for conn in sockets if conn["state"] == "ESTABLISHED"
                 and conn["path"] not in ("private", "loopback")}
        if paths and paths == {row["expected"]}:
            row["evidence"] = "physical"
            row["runtime"] = "ok"
        elif sockets:
            row["runtime"] = "unknown"
    if spec.id == "steam" and isinstance(settings, dict):
        row.update(manageable=settings["manageable"], detail=settings["detail"])
        if configured and row["processes"]:
            check = proxy_routes.probe(("steam",), spec.title, observed=observed)
            row.update(runtime=check["status"], evidence="physical")
            row["detail"] = check["detail"] + ". " + row["detail"]
    endpoints = {endpoint for process in row["processes"] for endpoint in process["settings"].values()}
    if endpoints and spec.status_fn is None:
        row["setting_source"] = "PID · env / argv"
        row["proxy"] = ", ".join(sorted(endpoints))
        target = XRAY_SOCKS_ADDR if row["expected"] == "xray" else PRIVOXY_ADDR
        if row["expected"] in ("xray", "privoxy"):
            row["configured"] = all(endpoint.endswith(f"://{target[0]}:{target[1]}") for endpoint in endpoints)
    if spec.id == "claude" and "transport" in checks:
        row.update(delivery=checks["transport"]["status"], delivery_source="Claude CLI · api.anthropic.com")
    if spec.id == "desktop" and row["processes"]:
        try:
            row.update(delivery=_workspace_result(observed), delivery_source="ChatGPT.app · account/read")
        except (OSError, ValueError, RuntimeError):
            row["delivery"] = "unknown"
    exits = {conn["outbound"] for conn in observed.sockets(spec.id) if conn["outbound"] != "unknown"}
    if exits:
        remaining = any(conn["path"] == "xray" and conn["outbound"] == "unknown"
                        for conn in observed.sockets(spec.id))
        if not remaining:
            row["outbound"] = next(iter(exits)) if len(exits) == 1 else "mixed"
    # known_limitation (задокументированный app-internal микс Claude.app) — виден в runtime,
    # но не mismatch: лечения до PF follow-up нет (#404), вечный «настроен, но не идёт»
    # на рабочей машине = анти-паттерн #403.
    row["mismatch"] = ((row["runtime"] in ("down", "warn") and not row["known_limitation"])
                       or (row["evidence"] == "physical" and row["runtime"] == "mixed")
                       or row["delivery"] == "down")
    if spec.id in ("codex", "codex-server"):
        conflicting = [process for process in row["processes"] if process.get("node_proxy_conflict")]
        if conflicting:
            conflicts = [f"PID {process['pid']} {process.get('daemon_role', 'app-server')}"
                         f" ({', '.join(process['node_proxy_conflict'])})" for process in conflicting]
            roles = {process.get("daemon_role", "app-server") for process in conflicting}
            # Шаг — по роли. Пока супервизор держит env, restart одного демона ничего не меняет.
            # Старая обёртка при пересоздании воспроизвела бы прежний контракт: сначала её переустановка.
            steps = []
            if "pid-update-loop" in roles:
                steps.append(
                    "Демон пересоздаётся супервизором pid-update-loop и наследует его env, а start при "
                    "работающем демоне — no-op. После переустановки обёртки (srouter install) и завершения "
                    "активных задач пересоздайте супервизор: "
                    "~/bin/codex-srouter app-server daemon stop, затем "
                    "~/bin/codex-srouter app-server daemon start. Проверка — srouter doctor: "
                    "PID pid-update-loop остался в этом списке — супервизор держит прежний env. ")
            elif "daemon" in roles:
                steps.append(
                    "Для daemon после переустановки обёртки (srouter install) и завершения активных задач "
                    "используйте ~/bin/codex-srouter app-server daemon restart: start при работающем демоне — no-op. ")
            if roles & _HOOK_TREE_CLIENTS:
                steps.append(
                    "PID " + ", ".join(sorted(roles & _HOOK_TREE_CLIENTS))
                    + " — клиентские процессы с Node-хуками (app-server --stdio внешнего клиента; exec и "
                    "TUI --no-daemon с app-server внутри процесса): после переустановки обёртки (srouter install) "
                    "перезапустите клиент через ~/bin/codex-srouter с теми же аргументами, "
                    "общий daemon на эти PID не влияет. ")
            # Не подменяем физический маршрут: Xray может быть жив, а запуск Node-хуков — нет.
            row["node_proxy_conflict"] = ("NODE_USE_ENV_PROXY=1 + SOCKS в " + ", ".join(conflicts)
                + ": Node-хуки могут падать до исполнения. " + "".join(steps)
                + "Не отключайте прокси глобально. Сетевой маршрут дочерних процессов проверяется отдельно.")
            row["detail"] += " · " + row["node_proxy_conflict"]
            row["mismatch"] = True
    return row


def _workspace_result(observed):
    """Последний ответ account/read из текущего приложения, без текста и идентификаторов."""
    now = datetime.now(timezone.utc)
    directory = Path.home() / "Library/Logs/com.openai.codex" / now.strftime("%Y/%m/%d")
    pids = observed.pids("desktop-helpers", "desktop")
    events = []
    for path in directory.glob("codex-desktop-*-t0-*.log"):
        match = re.search(r"-(\d+)-t0-", path.name)
        if not match or match.group(1) not in pids or path.is_symlink() or not path.is_file():
            continue
        for line in hot_routes._read_tail(path, 256, 65536):
            if "workspace routing discovery timed out" in line or "Workspace routing is unavailable" in line:
                status = "down"
            elif "response_routed" in line and "method=account/read" in line.split():
                # ChatGPT пишет errorCode=null и при успешном ответе.
                failed = any(
                    field == "hasError=true" or (field.startswith("errorCode=") and field != "errorCode=null")
                    for field in line.split()
                )
                status = "down" if failed else "ok"
            else:
                continue
            try:
                stamp = datetime.fromisoformat(line.partition(" ")[0].replace("Z", "+00:00"))
                if 0 <= (now - stamp).total_seconds() <= 120:
                    events.append((stamp, status))
            except (TypeError, ValueError, OverflowError):
                continue
    # Одинаковый таймстамп: сбой побеждает (fail-closed) — иначе «ok» лексикографически выше «down».
    return max(events, key=lambda event: (event[0], event[1] == "down"))[1] if events else "unknown"


def audit_rows(observed, *, probe=False, checks=None, policy_path=None):
    """Один контракт для doctor, /health, watchdog и панели.

    Вложенные probe строк видят тот же снимок и тот же файл правил, что и аудит.
    """
    with proxy_routes.audit_session(observed):
        policy = proxy_routes.select_policy(policy_path)
        rows = [_row(spec, probe, checks or {}, observed) for spec in CONSUMERS]
    proxy_policy.audit(rows, policy=policy, confirmed=observed.roles_confirmed)
    if probe and observed.pids("desktop", "chromium", "codex", "codex-ide", "codex-server"):
        test = sys_probe.socks_probe("chatgpt.com", health._CODENV_SOCKS_URL, connect_timeout=3, max_time=5)
        for row in rows:
            if row["id"] in ("desktop", "chromium", "codex", "codex-ide", "codex-server"):
                row["channel_probe"] = {"host": "chatgpt.com", "kind": test.get("kind", "unknown")}
    return rows


def route_summary(row):
    states = {}
    settings = set()
    for process in row["processes"]:
        settings.update(process["settings"].values())
        if "node_env_proxy" in process:
            settings.add(f"PID {process['pid']} NODE_USE_ENV_PROXY=" +
                         ("1" if process["node_env_proxy"] else "?"))
        for socket in process["sockets"]:
            role = process["component"]
            if process.get("origin") == "ao":
                role = "AO · " + role
            key = (role, socket["path"], socket["state"], socket["peer"],
                   socket["port"], socket["destination"])
            states.setdefault(key, set()).add(process["pid"])
    paths = []
    for (role, path, state, host, port, destination), pids in states.items():
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        if destination:
            target += " → " + destination
        paths.append(f"{role} PID {','.join(sorted(pids))} {path} {target} {state}")
    configured = ", ".join(sorted(settings)) or row.get("effective_proxy") or row["proxy"] or row["setting_source"]
    if row["direct_exceptions"]:
        configured += " · direct " + ", ".join(row["direct_exceptions"])
    actual = ", ".join(paths) if paths else "—"
    channel = row.get("channel_probe")
    test = f" · curl → {channel['host']} {channel['kind']}" if channel else ""
    if "codex_proxy" in row:
        test += f" · AO codexProxyUrl={row['codex_proxy']}"
    policy = row.get("policy")
    if policy:
        outcomes = set()
        for process in row["processes"]:
            for conn in process["sockets"]:
                verdict = conn.get("policy")
                if verdict:
                    reason = f"#{verdict['rule']}" if verdict["rule"] else verdict["reason"]
                    # Вердикт посчитан для профиля с учётом подтверждения роли, а не для сырой роли.
                    outcomes.add(f"{process.get('policy_profile', process['profile'])} "
                                 f"{verdict['decision']} {reason}")
        test += " · audit " + (", ".join(sorted(outcomes)) or policy["status"])
    return (f"{row['title']} [{row['runtime'].upper()}] {row['expected']} ({configured}) → {actual}"
            f" · {row['outbound']} · {row['delivery']} {row['delivery_source']}{test}").rstrip()


def _stack():
    """Живы ли локальные прокси-порты. Быстро (TCP-connect), без brew/launchctl."""
    return {
        "privoxy": sys_probe.port_open(*PRIVOXY_ADDR),
        "xray": sys_probe.port_open(*XRAY_SOCKS_ADDR),
    }


def _short(text, limit=200):
    """Выжимка многострочного detail: health-пробы возвращают инструкции в сотни символов
    с переносами строк (напр. _github_direct_check ~700), а warning должен читаться одной
    строкой. Полный текст остаётся в поле detail соответствующего потребителя."""
    flat = " ".join(str(text or "").split())
    return flat if len(flat) <= limit else flat[:limit] + "…"


def _warnings(rows, stack, effective):
    """Расхождения, ради которых панель и существует — человеческим языком, по-русски."""
    out = []
    for row in rows:
        if row["mismatch"]:
            reason = row["delivery_source"] + " · down" if row["delivery"] == "down" else row["detail"]
            if row.get("policy", {}).get("bypass"):
                reason = "direct · " + ", ".join(row["policy"]["bypass"])
            out.append(f"{row['title']}: {_short(reason)}")
    if not stack.get("privoxy"):
        out.append("Privoxy не принимает подключения на локальном порту")
    if not stack.get("xray"):
        out.append("Xray не принимает подключения на локальном порту")
    if effective and effective.get("verdict") == "proxy-broken":
        out.append(f"физический замер: {_short(effective.get('detail', 'прокси не работает'))}")
    return out


@proxy_routes.audit_session()
def overview(*, probe=False):
    """Пассивные наблюдения всегда. Активные пробы доставки — только по запросу."""
    rows = audit_rows(proxy_routes.snapshot(), probe=probe)
    stack = _stack()
    effective = None
    if probe:
        try:
            effective = _effective()
            if effective.get("detail"):
                effective["detail"] = proxy_routes.safe_detail(effective["detail"])
            if effective.get("proxy_url"):
                effective["proxy_url"] = proxy_routes.safe_proxy(effective["proxy_url"])
        except Exception as exc:  # noqa: BLE001
            _log.warning("proxy_registry: effective probe failed: %s", type(exc).__name__)
            effective = {"status": "unknown", "verdict": "unknown", "works": None}
    return {
        "consumers": rows,
        "proxy_policy": proxy_policy.summary(rows),
        "stack": stack,
        "effective": effective,
        "warnings": _warnings(rows, stack, effective),
    }


def apply(ids=None, *, action, force=False):
    """Включить/выключить потребителей по реестру. {ok, partial, results, applied,
    rolled_back, rollback_errors, failed, unattempted}.

    Вайтлист id и action ДО любой мутации (канон: мутирующий путь валидирует по вайтлисту).
    Неуправляемый потребитель -> честный отказ, а не молчаливый успех.

    АТОМАРНОСТЬ (issue #303): валидация ДО мутаций (action, id, manageability), затем
    stop-on-first-error + компенсирующий rollback. Первая неудавшаяся мутация (включая
    conflict) останавливает применение — не расширяем частично изменённое состояние
    (fail-closed). Откат восстанавливает ИСХОДНОЕ состояние (review #347): pre-state
    снимается через status_fn до мутации; откатывается только реально изменённое
    (enable -> disable_fn для был-выключен; disable -> enable(force=True) для был-включён-НАШ);
    уже-включённый потребитель не выключается откатом, foreign/mixed pre-state не
    перезаписывается force-восстановлением (#307), нечитаемый pre-state — честный skip.
    Отчитываемся явно: applied / rolled_back / rollback_errors / rollback_skipped / failed /
    unattempted / partial — partial-состояние не может быть тихим. Ошибки и skips rollback
    НЕ глотаются: они видны в ответе и в warning-логе; rollback_errors -> ok=False.

    force (issue #307) — осознанная перезапись чужого значения: реестр доносит его до
    enable_fn каждого потребителя; без force enable на foreign/mixed возвращает per-consumer
    {ok: False, conflict: True} (панель показывает confirm вместо silent-перезаписи).
    """
    if action not in _ACTIONS:
        return {"ok": False, "err": f"unknown action: {action!r}", "results": [],
                "partial": False, "applied": [], "rolled_back": [], "rollback_errors": [],
                "rollback_skipped": [], "failed": None, "unattempted": []}

    if ids is None:
        # Steam меняет настройки отдельного приложения только по явному выбору.
        targets = [c for c in CONSUMERS if c.manageable and c.id != "steam"]
    else:
        if "steam" in ids and ids != ["steam"]:
            return {"ok": False, "err": "Переключайте Steam отдельно.", "results": [],
                    "partial": False, "applied": [], "rolled_back": [], "rollback_errors": [],
                    "rollback_skipped": [], "failed": None, "unattempted": list(ids)}
        targets = []
        for cid in ids:
            spec = _BY_ID.get(cid)
            if spec is None:
                return {"ok": False, "err": f"unknown consumer: {cid!r}", "results": [],
                        "partial": False, "applied": [], "rolled_back": [],
                        "rollback_errors": [], "rollback_skipped": [], "failed": None,
                        "unattempted": []}
            targets.append(spec)

    results = []
    applied = []          # [(spec, pre_state_dict)] — pre-state снимается ДО мутации
    failed = None

    # Review #347: manageability-проверка — В фазе валидации, до любых мутаций (канон
    # «мутирующий путь валидирует по вайтлисту»). Иначе отказ unmanageable посреди цикла
    # оставляет применённую половину без rollback при ok=False — тихий partial в обход #303.
    for spec in targets:
        if not spec.manageable:
            return {"ok": False, "err": f"{spec.title}: управление отсюда не поддерживается ({spec.note})",
                    "results": [{"id": spec.id, "ok": False,
                                 "err": f"{spec.title}: управление отсюда не поддерживается ({spec.note})"}],
                    "partial": False, "applied": [], "rolled_back": [], "rollback_errors": [],
                    "rollback_skipped": [], "failed": None, "unattempted": []}

    for spec in targets:
        # Review #347: pre-state снимается ДО мутации — rollback обязан восстанавливать
        # исходное состояние, а не слепо применять противоположное действие.
        try:
            pre = spec.status_fn() if spec.status_fn is not None else None
        except Exception:  # noqa: BLE001 — нечитаемый pre-state честно попадёт в skip
            pre = None
        fn = spec.enable_fn if action == "enable" else spec.disable_fn
        try:
            # fn формально Optional, но manageable-гейт валидации выше гарантирует не-None;
            # остаточный None → TypeError → except-ветка ниже (сознательный defensive-путь).
            r = (fn(force=force) if action == "enable" else fn()) or {}  # pyright: ignore[reportOptionalCall]
            entry = {"id": spec.id, "ok": bool(r.get("ok")), "err": str(r.get("err") or "")}
            if r.get("conflict"):
                entry["conflict"] = True
                entry["state"] = r.get("state")
            results.append(entry)
        except Exception as e:  # noqa: BLE001 — сбой мутации = стоп + rollback (см. докстринг)
            _log.warning("proxy_registry: %s %s failed: %s", action, spec.id, e)
            entry = {"id": spec.id, "ok": False, "err": str(e) or e.__class__.__name__}
            results.append(entry)
        if not entry["ok"]:
            failed = {"id": spec.id, "err": entry["err"]}
            break
        applied.append((spec, pre))

    # #303: компенсирующий rollback применённого — в обратном порядке. Review #347:
    # откатывается только РЕАЛЬНО изменённое (pre-state выключен при enable / включён и
    # наш при disable); уже-включённый потребитель не выключается откатом, чужой pre-state
    # (foreign/mixed) не перезаписывается force-восстановлением (#307).
    rolled_back, rollback_errors, rollback_skipped = [], [], []
    if failed is not None:
        for spec, pre in reversed(applied):
            skip = _rollback_skip_reason(action, pre, force)
            if skip:
                _log.warning("proxy_registry: rollback %s skipped: %s", spec.id, skip)
                rollback_skipped.append({"id": spec.id, "reason": skip})
                continue
            try:
                if action == "enable":
                    ir = spec.disable_fn() or {}
                else:
                    ir = spec.enable_fn(force=True) or {}
                if ir.get("ok") is False:
                    rollback_errors.append({"id": spec.id, "err": str(ir.get("err") or "rollback refused")})
                else:
                    rolled_back.append(spec.id)
            except Exception as e:  # noqa: BLE001 — ошибка отката не может быть тихой
                _log.warning("proxy_registry: rollback %s failed: %s", spec.id, e)
                rollback_errors.append({"id": spec.id, "err": str(e) or e.__class__.__name__})

    failed_index = next((i for i, s in enumerate(targets) if s.id == (failed or {}).get("id")), len(targets))
    unattempted = [s.id for s in targets[failed_index + 1:]]

    return {
        "ok": failed is None and not rollback_errors,
        "partial": failed is not None and bool(applied),
        "results": results,
        "applied": [s.id for s, _ in applied],
        "rolled_back": rolled_back,
        "rollback_errors": rollback_errors,
        "rollback_skipped": rollback_skipped,
        "failed": failed,
        "unattempted": unattempted,
    }


def _rollback_skip_reason(action, pre, force=False):
    """Review #347: причина, по которой consumer НЕ откатывается (None = откатывать можно).

    Слепая инверсия опасна в обе стороны: disable уже-включённого = новое разрушение
    рабочего состояния; enable(force=True) поверх foreign = перезапись без consent (#307).
    Нечитаемый pre-state — тоже skip: неизвестность не равна «изменилось» (verify-dont-guess).
    """
    if not isinstance(pre, dict) or pre.get("status") == "unknown" or "enabled" not in pre:
        return "pre-state неизвестен — слепой откат опасен (review #347)"
    enabled_pre = bool(pre.get("enabled"))
    if action == "enable" and enabled_pre:
        # Code-review 2-й pass: force перезаписал ЧУЖОЕ включённое значение — restore
        # значением невозможен (enable_fn не принимает значение); выключать тоже нельзя
        # (до apply прокси работал). Честно называем перезапись и прежнее значение.
        if force and pre.get("state") in ("foreign", "mixed"):
            return (f"pre-state {pre.get('state')} ({pre.get('proxy') or 'значение не читается'}) "
                    f"перезаписан force-включением — auto-restore значением невозможен, "
                    f"требуется ручной шаг (#307)")
        return "уже был включён до apply — откат выключил бы рабочее состояние"
    if action == "disable":
        if not enabled_pre:
            return "уже был выключен до apply — восстанавливать нечего"
        if pre.get("state") in ("foreign", "mixed"):
            return f"pre-state {pre.get('state')} — force-перезапись чужого значения без consent (#307)"
    return None
