#!/usr/bin/env python3
"""Flask-роуты дашборда (issue #227): все @app.get/@app.post + приватные хелперы фич.

Экстракция из dashboard.py (эпик #107/#158, канон no-hidden-magic-follow-canon): чистый
перенос кода, без редизайна. Flask app/gather_status/guard'ы — в dashboard_app.py, общие
статус-хелперы — в dashboard_common.py. dashboard.py остаётся тонким фасадом.
"""
import json
import logging
import re
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

from flask import jsonify, request

import local_state
from dashboard_app import app, gather_status
from dashboard_common import BREW, CHANNEL_TARGETS, GATEWAY, OSASCRIPT, ROUTE, _active_route_ip, _ip_literal
from dashboard_connectivity import switch_channel
from dashboard_nodes import probe_nodes, probe_nodes_snapshot
from dashboard_traffic import probe_traffic_guard
import node_selector
import sys_probe
from srouter_launchd import tracked_route_action
import traffic_shape  # throttle-движок (#13): зовём через атрибут (traffic_shape.apply_throttle)
import isolate_firewall  # PF-изоляция доменов: зовём через атрибут
import git_proxy  # вкл/откл git-прокси для github (через git config --global)
import claude_proxy  # вкл/откл HTTPS_PROXY для Claude Code (~/.claude/settings.json)
import health  # check_all для /health эндпоинта
import proxy_registry  # единая картина прокси: кто настроен + идёт ли трафик
import ao_proxy  # issue #436: синхронизация scmProxyUrl AO-демона при смене узла
import metrics_store  # heartbeat-метрики туннеля (JSONL watchdog'а) для /api/metrics/tunnel
import hot_routes  # _read_tail — bounded-чтение хвоста status.jsonl для /api/incidents
import proxy_errors  # пассивный 5xx-rate из privoxy access-лога (observe-only)
import concurrent.futures  # bounded-ожидание apply: git_proxy берёт БЛОКИРУЮЩИЙ flock
import privoxy_system  # protected system-service gate (#122)
import lock_hierarchy  # #159: кэш-лок роута метрик — в графе, захват bounded

_log = logging.getLogger("srouter.dashboard_routes")


# ============================ privileged: osascript-мост ============================
def _route_result(r):
    r = r or {}
    rc = r.get("rc")
    err = r.get("err") or ""
    timeout = bool(r.get("timeout"))
    cancelled = rc == -128 or (rc not in (0, None) and "-128" in err)
    return {
        "ok": rc == 0 and not timeout,
        "cancelled": cancelled,
        "rc": rc,
        "out": r.get("out") or "",
        "err": err,
        "timeout": timeout,
    }


def _sudo_route_ip(action, route_ip):
    if not _ip_literal(route_ip):
        return {"rc": None, "out": "", "err": "Нет active route_ip: настрой srouter.local.json", "timeout": False}
    if action == "add":
        shell_cmd = f"{ROUTE} -n add -host {route_ip} {GATEWAY}"
    elif action == "remove":
        shell_cmd = f"{ROUTE} -n delete -host {route_ip}"
    else:
        raise ValueError("bad action")        # глубокая защита
    # ВАЖНО: shell_cmd собран из констант и validated local_state, ввод запроса сюда не попадает никогда.
    # Если кто-то добавит динамическую команду — обязан добавить вайтлист + экранирование.
    applescript = f'do shell script "{shell_cmd}" with administrator privileges'
    return tracked_route_action(action, route_ip, GATEWAY,
                                lambda: sys_probe.run([OSASCRIPT, "-e", applescript], timeout=60),
                                runner=sys_probe.run)


def sudo_route(action):
    return _sudo_route_ip(action, _active_route_ip())


def _active_host_route_ip():
    """Manual route endpoint может резолвить DNS; status hot path это не делает."""
    try:
        active = local_state.active_node() or {}
        route_ip = local_state.resolve_route_ip(active)
    except (AttributeError, TypeError, KeyError) as exc:
        _log.debug("_active_host_route_ip: local_state недоступен (%s) — route_ip неприменим", exc)
        route_ip = ""
    return route_ip if _ip_literal(route_ip) else ""


def _host_route_action():
    body = request.get_json(silent=True)
    action = body.get("action", "") if isinstance(body, dict) else ""
    action = action or request.form.get("action", "") or request.args.get("action", "")
    if not isinstance(action, str):
        return ""
    return {"add": "add", "remove": "remove", "del": "remove"}.get(action, "")


def _guard_payload():
    """Достать {mode, domains} из тела запроса Traffic Guard. Defensive: не бросает.

    Возвращает dict как есть (валидацию делает local_state.validate_traffic_guard);
    None означает не-объектное/битое тело — роут отдаёт 400.
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return None
    # Берём только известные v1-ключи: mode + domains. Всё остальное игнорируем,
    # чтобы клиент не мог протащить служебные поля state в секцию traffic_guard.
    return {"mode": body.get("mode", "off"), "domains": body.get("domains", {})}


def _throttle_payload():
    """Достать {action, domain, rate} из тела запроса throttle. Defensive: не бросает.

    Возвращает dict с сырыми значениями (валидацию делает роут через
    local_state.validate_throttle_request); None означает не-объектное/битое тело.
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return None
    return {"action": body.get("action"), "domain": body.get("domain"), "rate": body.get("rate")}


_THROTTLE_PUBLIC_REDACTIONS = (
    (re.compile(r"Token\s*:\s*\d+"), "Token : [redacted]"),
    (re.compile(r"-X\s+\d+"), "-X [redacted]"),
)


def _redact_throttle_text(value):
    """Убрать pf release-token из публичной диагностики throttle.

    Raw token остаётся только в server-side result["token"] и state lease; err/out/rollback
    уходят в JSON/UI, поэтому чистим оба известных представления из traffic_shape (#68).
    """
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)
    for pattern, replacement in _THROTTLE_PUBLIC_REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def _throttle_result(r):
    """Свести dict от traffic_shape.{apply,clear}_throttle к ПУБЛИЧНОЙ форме для UI.

    Движок возвращает {ok, cancelled, rc, out, err, timeout, token?, rollback?}.
    token (pf enable-ref) наружу НЕ отдаём — он нужен только серверу для pfctl -X;
    роут читает его напрямую из result. Наружу — только статус/диагностика.
    """
    r = r or {}
    return {
        "ok": bool(r.get("ok")),
        "cancelled": bool(r.get("cancelled")),
        "rc": r.get("rc"),
        "out": _redact_throttle_text(r.get("out")),
        "err": _redact_throttle_text(r.get("err")),
    }


# ============================ non-privileged: сервисы ============================
def service_control(name, action):
    if name == "privoxy" and privoxy_system.protection_present():
        return {
            "rc": 77,
            "out": "",
            "err": "privoxy_protected: используйте `srouter privoxy start|stop|restart`",
            "timeout": False,
        }
    return sys_probe.run([BREW, "services", action, name], timeout=20)


# ============================ Flask-роуты ============================
@app.get("/api/status")
def api_status():
    # ?only=services,ping — частичный прогон probe для двухволнового lazy-UI.
    # Пустой/отсутствующий only — легаси ноль-арг вызов (тесты гардов монкипатчат лямбдой).
    only = (request.args.get("only") or "").strip() or None
    if only is not None:
        return jsonify(gather_status(only))
    return jsonify(gather_status())


@app.get("/api/probe/nodes")
def api_probe_nodes():
    return jsonify(probe_nodes())


@app.get("/api/nodes/ranking")
def api_nodes_ranking():
    metrics = probe_nodes_snapshot()
    active = (local_state.active_node() or {}).get("name")
    return jsonify(node_selector.recommendation(metrics, active))


@app.post("/api/node/select/<name>")
def api_node_select(name):
    enabled = {n.get("name") for n in local_state.enabled_nodes()}
    if name not in enabled:
        return jsonify({"ok": False, "err": "node not enabled or unknown"}), 400
    result = node_selector.select_node(name, enabled_names=enabled, runner=sys_probe.run, state_path=None)
    if not result.get("ok") and result.get("step") == "adopt-mode":
        # ожидаемый отказ hand-managed машины (#136/#313), не серверная ошибка
        return jsonify(result), 409
    if result.get("ok"):
        # issue #436: best-effort синк scmProxyUrl AO-демона с новым активным узлом.
        # sync не бросает и в ответ не попадает: ошибка синка не отличима для UI от успеха.
        ao_proxy.sync()
    return jsonify(result), (200 if result.get("ok") else 500)


@app.post("/api/route/host")
def api_route_host():
    action = _host_route_action()
    if action not in ("add", "remove"):
        return jsonify({"ok": False, "err": "bad action"}), 400
    route_ip = _active_host_route_ip()
    r = _sudo_route_ip(action, route_ip)
    return jsonify({"action": action, "route_ip": route_ip, **_route_result(r)})


@app.post("/api/route/<action>")
def api_route(action):
    if action not in ("add", "remove"):
        return jsonify({"ok": False, "err": "bad action"}), 400
    r = sudo_route(action)
    return jsonify(_route_result(r))


@app.post("/api/channel")
@app.post("/api/channel/")
def api_channel_empty():
    return jsonify({"ok": False, "err": "bad channel target"}), 400


@app.post("/api/channel/<target>")
def api_channel(target):
    if target not in CHANNEL_TARGETS:
        return jsonify({"ok": False, "err": "bad channel target"}), 400
    result = switch_channel(target)
    return jsonify(result), (200 if result.get("ok") or result.get("cancelled") else 500)


@app.post("/api/service/<name>/<action>")
def api_service(name, action):
    if name not in ("xray", "privoxy") or action not in ("start", "stop", "restart"):
        return jsonify({"ok": False, "err": "not allowed"}), 400
    r = service_control(name, action)
    status = 409 if r.get("rc") == 77 else 200
    return jsonify({"ok": r["rc"] == 0, **r}), status


@app.get("/api/guard")
def api_guard_get():
    """Текущая секция Traffic Guard для UI-редактора: {mode, editable, domains, counts}.

    Возвращает ЧЕСТНЫЙ mode (on|off|auto). auto (#23, channel-семантика) v1-редактор
    не редактирует, поэтому editable=false и domains={} — плоскую проекцию активного
    канала НЕ отдаём: иначе пользователь сохранил бы её обратно легальным on/off-POST
    и затёр channel-map (round-trip потеря). fail-closed зеркалится в POST → 409.
    """
    guard = local_state.traffic_guard_config()
    raw_mode = guard.get("mode")
    mode = raw_mode if raw_mode in ("on", "off", "auto") else "off"
    editable = mode in ("on", "off")
    # Для редактируемых режимов отдаём реальные block/allow правила; для auto — пусто.
    domains = guard.get("domains") if (editable and isinstance(guard.get("domains"), dict)) else {}
    return jsonify(
        {
            "mode": mode,
            "editable": editable,
            "domains": domains,
            "guard": probe_traffic_guard(),
            # Активный throttle-lease для UI после перезагрузки страницы. token наружу
            # НЕ отдаём (он нужен только серверу для pfctl -X) — лишь domain+rate.
            "throttle": _public_active_throttle(),
        }
    )


def _public_throttle(entry):
    """Публичная (без token) проекция throttle-lease или None.

    token наружу НЕ отдаём (он нужен только серверу для pfctl -X) — лишь
    domain/rate/applied_at + cleanup-маркеры. entry=None -> None.
    """
    if not entry:
        return None
    needs_cleanup = bool(entry.get("needs_cleanup"))
    cleanup_persisted = bool(entry.get("cleanup_persisted")) if "cleanup_persisted" in entry else needs_cleanup
    if not needs_cleanup:
        cleanup_persisted = False
    return {
        "domain": entry.get("domain"),
        "rate": entry.get("rate"),
        "applied_at": entry.get("applied_at"),
        "needs_cleanup": needs_cleanup,
        "cleanup_persisted": cleanup_persisted,
    }


def _public_active_throttle():
    """Публичная проекция ТЕКУЩЕГО активного lease из state (re-read) — для GET-роута."""
    return _public_throttle(local_state.load_active_throttle())


@app.post("/api/guard")
def api_guard():
    """Редактор Traffic Guard (#15): записать {mode, domains} в unified state.

    Scope v1-редактора — только on/off + block/allow. auto (#23, channel-семантика)
    и throttle (#13) здесь не поддерживаются и режутся ПРЯМО в роуте, до общего
    валидатора: local_state.validate_traffic_guard эволюционирует (#56 разрешил
    auto+channel-карты), поэтому scope роута нельзя привязывать к нему. Дальше
    validate_traffic_guard ловит невалидные block/allow/parent-child. Пишем через
    atomic save_state; при невалидном/битом вводе state не перезаписывается.
    """
    guard = _guard_payload()
    if guard is None:
        return jsonify({"ok": False, "errors": ["traffic_guard payload must be an object"]}), 400

    # Жёсткая scope-граница редактора: mode строго on/off. auto/throttle/прочее reject
    # здесь, независимо от того, что общий валидатор мог их начать принимать.
    if guard.get("mode") not in ("on", "off"):
        return jsonify(
            {"ok": False, "errors": ['traffic_guard.mode must be "on" or "off" (auto/throttle not supported in editor)']}
        ), 400

    errors = local_state.validate_traffic_guard(guard)
    if errors:
        return jsonify({"ok": False, "errors": errors}), 400

    # Читаем текущий state и не трогаем файл, если его нельзя безопасно перезаписать.
    state, readable = local_state.load_state_checked()
    if not readable:
        return jsonify({"ok": False, "errors": ["local state is not safely writable"]}), 409

    # Round-trip fail-closed: если ТЕКУЩИЙ state в auto (#23, channel-map), v1-редактор
    # его не перезаписывает даже легальным on/off — иначе затрёт channel-семантику,
    # которую редактор не умеет представлять. Это отдельная граница от payload-mode выше.
    current = state.get("traffic_guard")
    if isinstance(current, dict) and current.get("mode") == "auto":
        return jsonify(
            {"ok": False, "errors": ["traffic_guard is in auto mode; v1 editor cannot overwrite it"]}
        ), 409

    state["traffic_guard"] = guard
    if local_state.save_state(state) is None:
        return jsonify({"ok": False, "errors": ["failed to persist traffic_guard"]}), 500

    # Свежий probe для UI: обновлённый rule/blocked count из только что записанного state.
    return jsonify({"ok": True, "errors": [], "guard": probe_traffic_guard()})


@app.post("/api/guard/throttle")
def api_guard_throttle():
    """Traffic Guard throttle (#13/#22): apply/clear per-domain шейпинга через traffic_shape.

    EXPERIMENTAL: движок ещё не валидирован вручную на реальном pf (automation ladder
    issue #22) — UI помечает throttle experimental.

    Тело: {action:"apply", domain, rate} | {action:"clear"}. Валидация ВХОДА — ПРЯМО
    в роуте (fail-closed, канон #60): невалидный domain/rate -> 400, движок НЕ зван.

    Одно-pipe'овый движок (PIPE_NUM один -> один активный throttle за раз). Повторный
    apply при активном lease -> 409 (НЕ скрытый auto-clear+apply: тот при сбое clear
    потерял бы токен/оставил pipe — магия на привилегированной границе; канон no-hidden-magic).
    Пользователь сначала явно clear.

    Токен pf enable-ref из apply ОБЯЗАН персиститься (issue #61): без него clear после
    рестарта дашборда не отдаст токен в pfctl -X и enable-ref потечёт. Session-lease
    (кого clear'ить) — ответственность роута (traffic_shape.clear_throttle docstring).

    cancelled (rc -128, отмена пароля osascript) -> структурированный ответ, НЕ 500.
    """
    payload = _throttle_payload()
    if payload is None:
        return jsonify({"ok": False, "err": "throttle payload must be an object"}), 400

    action = payload.get("action")
    if action == "clear":
        return _throttle_clear()
    if action == "apply":
        return _throttle_apply(payload)
    return jsonify({"ok": False, "err": 'action must be "apply" or "clear"'}), 400


def _throttle_apply(payload):
    """apply-ветка /api/guard/throttle: валидация -> preflight -> lease-guard -> движок -> персист.

    Privileged-граница (pf enable-ref, cycle-2 review): token pf переживает сбой только
    если он durably recoverable в state. Поэтому:
    - preflight writability ДО apply_throttle: state неперезаписываем -> отказ ДО того,
      как движок создаст enable-ref (token ещё не родился, нечего терять);
    - при apply ok:False С распарсенным token (post--E failure): проверяем внутренний
      rollback движка. rollback.ok:True -> enable-ref уже свободен, token персистить НЕ
      надо (мусорный lease для уже-освобождённого ref). rollback отсутствует/ok:False ->
      persist cleanup-lease (token recoverable) + needs_cleanup для оператора/UI.
    """
    # Валидация входа В РОУТЕ: невалидный domain/rate -> 400, движок не зовём.
    domain, rate = local_state.validate_throttle_request(payload.get("domain"), payload.get("rate"))
    if domain is None:
        return jsonify(
            {"ok": False, "err": "domain must be a valid host and rate a positive integer (Kbit/s)"}
        ), 400

    # Один активный throttle за раз (движок одно-pipe'овый). Активный lease -> 409,
    # без скрытого авто-clear (fail-closed: не рискуем потерять токен при сбое clear).
    active = local_state.load_active_throttle()
    if active is not None:
        return jsonify(
            {
                "ok": False,
                "err": "throttle already active for '%s'; clear it first" % active.get("domain"),
                "active": _public_throttle(active),
            }
        ), 409

    # Preflight writability (#68): readable state ещё не доказывает, что atomic-write
    # exact save-path работает. Под mutation-lock делаем no-op save ДО privileged apply.
    if not local_state.preflight_state_write():
        return jsonify(
            {"ok": False, "err": "local state is not safely writable; cannot manage throttle lease"}
        ), 409

    result = traffic_shape.apply_throttle(domain, rate)
    body = {"action": "apply", "domain": domain, "rate": rate, **_throttle_result(result)}
    token = (result or {}).get("token")

    if body.get("cancelled"):
        # Отмена пароля osascript: не ошибка сервера, движок ничего не включил.
        return jsonify(body), 200

    if body.get("ok"):
        # apply с ok:true. На привилегированной границе не доверяем контракту движка как
        # инварианту этого слоя: ok БЕЗ token -> fail-closed 500 (clear_throttle(None) НЕ
        # зовёт pfctl -X, enable-ref бы тёк, маскировать под 'rolled back' нельзя — #61).
        if not token:
            body["ok"] = False
            body["err"] = "throttle applied but pf release-token missing — cannot persist lease"
            return jsonify(body), 500
        return _persist_active_or_cleanup(body, domain, rate, token)

    # apply ok:False С распарсенным token (post--E failure): pf включён, enable-ref жив.
    # Проверяем внутренний rollback движка — он уже мог освободить enable-ref.
    if token:
        rollback = (result or {}).get("rollback")
        if isinstance(rollback, dict) and rollback.get("ok"):
            # Движок сам подтвердил cleanup ok -> enable-ref свободен, token освобождён.
            # Честно рапортуем 'rolled back', cleanup-lease НЕ нужен (мусорный был бы).
            body["ok"] = False
            err = body.get("err")  # один .get(): дубликат pyright не свяжет, None-ветка не сужается
            body["err"] = (err + "; " if err else "") + "rolled back by engine"
            body["rollback"] = _throttle_result(rollback)
            return jsonify(body), 500
        # Внутреннего rollback не было ИЛИ он не ok (fail/cancel/timeout) — token жив на
        # pf, не освобождён. Persist cleanup-lease, чтобы он был recoverable после рестарта.
        return _persist_cleanup_lease(body, domain, rate, token)

    # apply ok:False без token (fail до -E, напр. busy pipe/probe-fail): pf не включён,
    # enable-ref не создан -> нечего персистить. Структурированный 500.
    return jsonify(body), 500


def _persist_active_or_cleanup(body, domain, rate, token):
    """apply ok:true: персист активный lease. При провале записи — откатываем throttle,
    проверяя rollback.ok (cycle-2 FIX): rollback подтверждён -> 'rolled back'; rollback
    cancel/fail -> cleanup-lease + needs_cleanup (token recoverable).
    """
    saved = local_state.save_active_throttle(
        {"domain": domain, "rate": rate, "token": token, "applied_at": int(time.time())}
    )
    if saved is not None:
        body["throttle"] = _public_throttle(saved)
        return jsonify(body), 200

    # Токен не удалось персистить — критично: clear его больше не найдёт в обычном lease.
    # Откатываем throttle ВАЛИДНЫМ токеном.
    rollback = traffic_shape.clear_throttle(token)
    body["ok"] = False
    if isinstance(rollback, dict) and rollback.get("ok"):
        # rollback подтверждён -> enable-ref освобождён, честно 'rolled back'.
        body["err"] = "throttle applied but token persist failed; rolled back"
        body["rollback"] = _throttle_result(rollback)
    else:
        # rollback cancel/fail -> enable-ref УТЁК. Token НЕ освобождён — persist cleanup-lease
        # (token recoverable) и structured needs_cleanup для оператора. Не маскируем под успех.
        body["err"] = "throttle applied, token persist failed AND rollback did not succeed"
        body["rollback"] = _throttle_result(rollback)
        cleanup = local_state.save_active_throttle(
            {"domain": domain, "rate": rate, "token": token, "applied_at": int(time.time())},
            needs_cleanup=True,
        )
        body["needs_cleanup"] = True
        body["cleanup_persisted"] = cleanup is not None
        body["throttle"] = _public_throttle(cleanup) if cleanup else None
    return jsonify(body), 500


def _persist_cleanup_lease(body, domain, rate, token):
    """apply ok:False (post--E failure) без подтверждённого внутреннего rollback:
    pf-токен ЖИВ, не освобождён. Persist cleanup-lease, чтобы token был recoverable
    для последующего clear (cycle-2 FIX #2). Structured needs_cleanup.
    """
    cleanup = local_state.save_active_throttle(
        {"domain": domain, "rate": rate, "token": token, "applied_at": int(time.time())},
        needs_cleanup=True,
    )
    body["ok"] = False
    body["err"] = (body.get("err") + "; " if body.get("err") else "") + (
        "pf enable-ref is live (apply failed post--E); token persisted for cleanup"
    )
    body["needs_cleanup"] = True
    body["cleanup_persisted"] = cleanup is not None
    body["throttle"] = _public_throttle(cleanup) if cleanup else None
    return jsonify(body), 500


def _throttle_clear():
    """clear-ветка /api/guard/throttle: снять активный throttle сохранённым токеном.

    cycle-2 FIX #1: нет активного lease -> NO-OP (409), движок НЕ зовётся ВООБЩЕ.
    clear_throttle(None) всё равно flush'ит throttle-anchor + удаляет PIPE_NUM без
    доказательства владения -> разрушил бы ЧУЖОЙ pipe при stale/corrupt/missing lease
    или Clear на неактивном дашборде. Orphan-repair (если нужен) — отдельный action.
    """
    active = local_state.load_active_throttle()
    if active is None:
        # Нечего снимать, И нельзя звать движок с token=None (деструктивный cleanup
        # чужого pipe). Честный no-op без privileged-вызова.
        return jsonify(
            {"ok": False, "err": "no active throttle to clear", "action": "clear"}
        ), 409

    # Токен из lease обязателен для pfctl -X (issue #61).
    token = active.get("token")
    result = traffic_shape.clear_throttle(token)
    body = {"action": "clear", **_throttle_result(result)}

    if body.get("cancelled"):
        # Отмена пароля: lease НЕ трогаем (throttle всё ещё активен на pf).
        return jsonify(body), 200

    if body.get("ok"):
        # Снято успешно (enable-ref освобождён) — сбрасываем lease. Если персист None
        # провалился (битый/неперезаписываемый state), lease остаётся — честно сообщаем
        # partial (throttle снят, но state рассинхрон; не маскируем под чистый успех).
        cleared = local_state.clear_active_throttle()
        if cleared:
            body["throttle"] = None
        else:
            err = body.get("err")  # один .get(): дубликат pyright не свяжет, None-ветка не сужается
            body["err"] = (err + "; " if err else "") + (
                "throttle cleared on pf, but active-lease state could not be persisted — "
                "it may reappear after restart"
            )
        return jsonify(body), 200

    # Сбой clear: lease оставляем (throttle всё ещё активен на pf) — явный сигнал для UI,
    # чтобы пользователь понял, что нужно повторить. ok:false, status 500 (серверная ошибка).
    body["still_active"] = True
    body["throttle"] = _public_throttle(active)
    return jsonify(body), 500


# ============================ PF-изоляция доменов (/api/isolate/*) ============================
def _isolate_result(r):
    """Свести dict от isolate_firewall к публичной форме для UI (как _throttle_result)."""
    r = r or {}
    return {
        "ok": bool(r.get("ok")),
        "cancelled": bool(r.get("cancelled")),
        "rc": r.get("rc"),
        "err": r.get("err") or "",
        "out": r.get("out") or "",
        "timeout": bool(r.get("timeout")),
    }


def _public_isolate(lease):
    """Публичный вид isolate-lease (БЕЗ token наружу — он идёт в pfctl -X)."""
    if not isinstance(lease, dict):
        return None
    return {
        "domains": lease.get("domains", []),
        "ips": lease.get("ips", {}),
        "unresolved": lease.get("unresolved", []),
        "ports": lease.get("ports", [80, 443]),
        "phase": lease.get("phase", "working"),
        "applied_at": lease.get("applied_at"),
    }


@app.get("/api/isolate")
def api_isolate_get():
    """Текущий isolate-lease (публичный, без token) + config."""
    active = local_state.load_active_isolate()
    cfg = (local_state.load_state() or {}).get("isolate") or {}
    return jsonify({"active": _public_isolate(active), "config": cfg})


@app.post("/api/isolate/enable")
def api_isolate_enable():
    """Включить PF-изоляцию: dig домены → pfctl -T replace. Валидация → preflight → lease-guard → движок → персист.

    Симметрично _throttle_apply, но проще: isolate_firewall.enable_isolation не делает внутренний
    rollback (упрощён vs throttle), поэтому cleanup-lease только при ok:False С token. fail-closed:
    ok без token = 500 (enable-ref бы тёк). cancelled = 200 (не ошибка сервера).
    """
    payload = request.get_json(silent=True) or {}
    cfg = (local_state.load_state() or {}).get("isolate") or {}
    domains = payload.get("domains") or cfg.get("domains") or isolate_firewall.DEFAULT_DOMAINS
    ports = payload.get("ports") or cfg.get("ports") or list(isolate_firewall.DEFAULT_PORTS)

    # Валидация В РОУТЕ: невалидные домены/порты → 400, движок не зовём.
    norm, errs = local_state.validate_isolate({"enabled": True, "domains": list(domains), "ports": list(ports)})
    if norm is None:
        return jsonify({"ok": False, "err": "; ".join(errs)}), 400
    domains, ports = norm["domains"], norm["ports"]

    # Один активный isolate за раз. Активный lease → 409 без скрытого авто-disable.
    active = local_state.load_active_isolate()
    if active is not None:
        return jsonify({"ok": False, "err": "isolate already active; disable it first",
                        "active": _public_isolate(active)}), 409

    # Preflight writability: state неперезаписываем → отказ ДО pf enable-ref.
    if not local_state.preflight_state_write():
        return jsonify({"ok": False, "err": "local state is not safely writable; cannot manage isolate lease"}), 409

    result = isolate_firewall.enable_isolation(domains, ports=ports)
    body = {"action": "enable", **_isolate_result(result),
            "domains": result.get("domains", {}), "unresolved": result.get("unresolved", []),
            "ports": result.get("ports", ports)}
    token = (result or {}).get("token")

    if body.get("cancelled"):
        return jsonify(body), 200  # отмена пароля osascript — не ошибка сервера

    if body.get("ok"):
        if not token:
            body["ok"] = False
            body["err"] = "isolate enabled but pf release-token missing — cannot persist lease"
            return jsonify(body), 500
        saved = local_state.save_active_isolate(
            {"domains": domains, "ips": result.get("domains", {}), "unresolved": result.get("unresolved", []),
             "ports": ports, "token": token, "applied_at": int(time.time()), "phase": "working"}
        )
        if saved is None:
            # token не персистился — критично. Cleanup валидным token, рапортуем partial.
            isolate_firewall.disable_isolation(token=token)
            body["ok"] = False
            body["err"] = "isolate enabled on pf but lease could not be persisted; rolled back"
            return jsonify(body), 500
        body["isolate"] = _public_isolate(saved)
        return jsonify(body), 200

    # ok:False С token (post--E failure): enable-ref жив. Persist cleanup-lease (token recoverable).
    if token:
        local_state.save_active_isolate(
            {"domains": domains, "ips": {}, "unresolved": result.get("unresolved", []),
             "ports": ports, "token": token, "applied_at": int(time.time()), "phase": "working"}
        )
        err = body.get("err")  # один .get(): дубликат pyright не свяжет, None-ветка не сужается
        body["err"] = (err + "; " if err else "") + "pf enable-ref live — cleanup-lease persisted"
    return jsonify(body), 500


@app.post("/api/isolate/disable")
def api_isolate_disable():
    """Снять PF-изоляцию. Нет активного lease → no-op 409 (движок не зовём — fail-closed)."""
    active = local_state.load_active_isolate()
    if active is None:
        return jsonify({"ok": False, "err": "no active isolate to disable", "action": "disable"}), 409
    token = active.get("token")
    result = isolate_firewall.disable_isolation(token=token)
    body = {"action": "disable", **_isolate_result(result)}
    if body.get("cancelled"):
        return jsonify(body), 200  # отмена пароля — lease НЕ трогаем (изоляция ещё активна)
    if body.get("ok"):
        cleared = local_state.clear_active_isolate()
        body["isolate"] = None if cleared else _public_isolate(active)
        if not cleared:
            err = body.get("err")  # один .get(): дубликат pyright не свяжет, None-ветка не сужается
            body["err"] = (err + "; " if err else "") + (
                "isolate disabled on pf, but lease state could not be persisted — may reappear after restart")
        return jsonify(body), 200
    body["still_active"] = True
    body["isolate"] = _public_isolate(active)
    return jsonify(body), 500


@app.post("/api/isolate/refresh")
def api_isolate_refresh():
    """Re-dig домены → pfctl -T replace (token из lease). IP меняются → обновление таблицы."""
    active = local_state.load_active_isolate()
    if active is None:
        return jsonify({"ok": False, "err": "no active isolate to refresh", "action": "refresh"}), 409
    domains = active.get("domains", [])
    ports = active.get("ports", [80, 443])
    token = active.get("token")
    result = isolate_firewall.refresh_isolation_ips(domains, ports=ports, token=token)
    body = {"action": "refresh", **_isolate_result(result),
            "domains": result.get("domains", {}), "unresolved": result.get("unresolved", [])}
    if body.get("ok"):
        # Обновим IP-снимок в lease (token/phase сохраняются).
        saved = local_state.save_active_isolate(
            {"domains": domains, "ips": result.get("domains", {}), "unresolved": result.get("unresolved", []),
             "ports": ports, "token": token, "applied_at": active.get("applied_at"), "phase": "working"}
        )
        body["isolate"] = _public_isolate(saved)
        return jsonify(body), 200
    return jsonify(body), 500


# ============================ git-proxy для github (/api/git-proxy) ============================
@app.get("/api/git-proxy")
def api_git_proxy_get():
    """Текущее состояние git-прокси для github (читает ~/.gitconfig)."""
    return jsonify(git_proxy.status())


@app.post("/api/git-proxy/enable")
def api_git_proxy_enable():
    """Прописать http.https://github.com.proxy = SOCKS5 xray (scoped github.com)."""
    return jsonify(git_proxy.enable()), 200


@app.post("/api/git-proxy/disable")
def api_git_proxy_disable():
    """Снять http.https://github.com.proxy (--unset). Идемпотентно."""
    return jsonify(git_proxy.disable()), 200


# ============================ Claude Code proxy (/api/claude-proxy) ============================
@app.get("/api/claude-proxy")
def api_claude_proxy_get():
    """Текущее состояние HTTPS_PROXY для Claude Code (читает ~/.claude/settings.json)."""
    return jsonify(claude_proxy.status())


@app.post("/api/claude-proxy/enable")
def api_claude_proxy_enable():
    """Прописать env.HTTPS_PROXY/HTTP_PROXY = privoxy в ~/.claude/settings.json."""
    return jsonify(claude_proxy.enable()), 200


@app.post("/api/claude-proxy/disable")
def api_claude_proxy_disable():
    """Удалить env proxy-ключи из ~/.claude/settings.json. Идемпотентно."""
    return jsonify(claude_proxy.disable()), 200


# ============================ единая картина прокси (/api/proxy/overview) ============================
# Зачем отдельный роут, а не поле в /api/status или /health: /health документирован как
# «мгновенный, лёгкий» (внешний мониторинг), а gather_status живёт с бюджетом 12s и кэшем
# 1.5s на телеметрию. Парный замер direct-vs-proxy стоит секунды и нужен ПО ТРЕБОВАНИЮ.
# GET (не POST) -> не попадает под _MUTATION_LOCK: чтение картины не должно ловить 409.
@app.get("/api/proxy/overview")
def api_proxy_overview():
    """Кто куда настроен + идёт ли трафик физически.

    По умолчанию — конфигурация и пассивный снимок процессов и сокетов.
    ?probe=1 дополнительно запускает активные пробы доставки.
    """
    # Вайтлист значения, а не bool(строки): "0"/"false" — это ВЫКЛ, а не «непустая строка».
    probe = (request.args.get("probe") or "").strip().lower() in ("1", "true", "yes")
    return jsonify(proxy_registry.overview(probe=probe))


# ============================ единый write-путь прокси (/api/proxy/<action>) ============================
# Заменяет разрозненные /api/git-proxy/* и /api/claude-proxy/*: одна точка на всех
# управляемых потребителей реестра.
#
# Бюджет на мутацию. git_proxy берёт БЛОКИРУЮЩИЙ cross-process flock (fcntl.LOCK_EX): если
# лок занят CLI-процессом (`srouter install`), прямой вызов повесил бы HTTP-запрос навсегда —
# lock_hierarchy этот путь не покрывает (там только threading.Lock, а flock межпроцессный).
# Поэтому apply уходит в отдельный поток с ограниченным ожиданием: превышение бюджета — это
# честный ok=false с причиной, а не бесконечный висяк на глазах у пользователя.
_PROXY_APPLY_TIMEOUT_SEC = 25

_PROXY_ACTIONS = ("enable", "disable")


@app.post("/api/proxy/<action>")
def api_proxy_apply(action):
    """Включить/выключить прокси у потребителей реестра. {ok, results:[{id, ok, err}]}.

    Тело: {"ids": ["git", ...]} либо {} — все управляемые. Вайтлист action в роуте
    (канон: мутирующий роут валидирует сам, не полагаясь на нижний слой).
    """
    if action not in _PROXY_ACTIONS:
        return jsonify({"ok": False, "err": f"unknown action: {action}"}), 404

    # get_json(silent=True) возвращает None и для malformed/non-JSON тела, И для валидного
    # JSON null — оба случая раньше схлопывались в `{}` через `or {}`, что означает
    # ids=None -> apply КО ВСЕМ управляемым потребителям (cycle-review PR #306, Codex:
    # ошибка транспорта/битое тело не должна незаметно мутировать git/Claude/VSCode).
    # Различаем: отсутствующее/невалидное тело -> 400; валидный non-dict JSON -> 400;
    # валидный {} -> осознанный apply-all (ids=None), как и раньше.
    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"ok": False, "err": "malformed or missing JSON body"}), 400
    if not isinstance(payload, dict):
        return jsonify({"ok": False, "err": "JSON body must be an object"}), 400
    ids = payload.get("ids")
    if ids is not None and not isinstance(ids, list):
        return jsonify({"ok": False, "err": "ids must be a list"}), 400
    if isinstance(ids, list) and not all(isinstance(i, str) for i in ids):
        return jsonify({"ok": False, "err": "ids must be strings"}), 400
    # force (issue #307) — осознанная перезапись чужого значения. Вайтлист типа: только
    # настоящий JSON bool; строка "yes"/число от клиента не может протащить «истину».
    force = payload.get("force", False)
    if not isinstance(force, bool):
        return jsonify({"ok": False, "err": "force must be a boolean"}), 400

    # Зовём через атрибут модуля (proxy_registry.apply), а не через from-import: тесты
    # подменяют именно атрибут — канон moving-caller-inverts-mock-ownership.
    #
    # НЕ используем `with ThreadPoolExecutor(...) as pool:` — pool.__exit__ безусловно
    # вызывает shutdown(wait=True), который заблокирует ЭТОТ return до завершения зависшего
    # потока, обесценивая timeout (cycle-review PR #300, Codex: заявленный бюджет был не
    # bounded на практике). shutdown(wait=False) отпускает HTTP-ответ немедленно; поток на
    # flock всё равно не прервать (тот же факт, что и раньше), но он больше не держит нас.
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = pool.submit(lambda: proxy_registry.apply(ids, action=action, force=force))
    try:
        result = future.result(timeout=_PROXY_APPLY_TIMEOUT_SEC)
    except concurrent.futures.TimeoutError:
        pool.shutdown(wait=False)
        return jsonify({
            "ok": False,
            "err": (f"таймаут {_PROXY_APPLY_TIMEOUT_SEC}s: операция не завершилась — "
                    "вероятно, конфиг занят другим процессом (srouter install?)"),
            "results": [],
        }), 504
    pool.shutdown(wait=False)

    # conflict (issue #307) — это КОНФЛИКТ состояния (клиент показывает confirm-force),
    # а не серверная ошибка: 409 отличим панели от 500-рядовой ошибки.
    status_code = 200
    if not result.get("ok"):
        status_code = 409 if any(r.get("conflict") for r in result.get("results", [])) else 500
    return jsonify(result), status_code


# ============================ качество туннеля (/api/metrics/tunnel) ============================
# Зачем отдельный роут, а не поле в /api/status (как /api/proxy/overview): здесь для
# baseline-тренда читается 7-дневный хвост metrics-JSONL и инкрементально парсится
# privoxy-лог (throttle 60s внутри proxy_errors) — это не для 5-секундного поллинга
# статуса. GET → не попадает под _MUTATION_LOCK: observe-only чтение не ловит 409.
_METRICS_HOURS_MIN, _METRICS_HOURS_MAX = 1, 168
# TTL-кэш сводки (как dashboard._cache у gather_status): writer пишет точку раз в
# interval_sec, поэтому чаще пересобирать 7-дневный хвост бессмысленно — несколько
# вкладок/F5 не должны каждый раз стоить полного парса JSONL.
_METRICS_CACHE_TTL_SEC = 30.0
_metrics_cache = {"key": None, "at": 0.0, "payload": None}
_metrics_cache_lock = threading.Lock()


def _metrics_empty_payload(hours, opts):
    """Пустой ответ роута: latest/baseline/ratio/trend берутся у самой summarize([]),
    а блок 5xx — у proxy_errors._empty_payload. Форму empty-state описывает тот, кто
    её производит, — иначе три копии контракта разъезжаются молча."""
    summary = metrics_store.summarize([])
    return {
        "status": "no-data", "hours": hours,
        "interval_sec": opts["interval_sec"], "retention_days": opts["retention_days"],
        "enabled": opts["enabled"], "last_event_at": None, "series": [], "targets": [],
        "attribution": None,
        "latest": summary["latest"], "baseline": summary["baseline"],
        "ratio": summary["ratio"], "trend": summary["trend"],
        "proxy_errors": proxy_errors._empty_payload("disabled", 1),
    }


def _metrics_target_rows(events, now=None):
    """Строки per-target для сравнения сайтов (мульти-таргет проба 2026-09-29). Чистая.

    По каждой цели: ok-rate за 1ч/24ч, медианы tls/ttfb/total по ok-замерам 24ч,
    samples (24ч) и последний статус. None-target (legacy fallback) и мусор строк
    не порождают. Смешивать цели нельзя — быстрый сайт разбавил бы деградацию
    медленного (зеркало бага одноканальности)."""
    now_ts = time.time() if now is None else now
    # #396: группировка (kind, target) — github даёт 2 ряда (direct vs tunnel),
    # это и есть A/B оверхеда туннеля; смешивать классы нельзя.
    by_target = {}
    for e in events:
        if not isinstance(e, dict):
            continue
        target = e.get("target")
        if not isinstance(target, str) or not target:
            continue
        by_target.setdefault((metrics_store.event_kind(e), target), []).append(e)
    rows = []
    for key in sorted(by_target):
        kind, target = key
        evs = by_target[key]

        def _ages(items):
            out = []
            for e in items:
                try:
                    out.append(now_ts - float(e.get("ts") or 0))
                except (TypeError, ValueError):
                    out.append(None)
            return out

        def _rate(window_sec):
            win = [e for e, age in zip(evs, _ages(evs))
                   if age is not None and 0.0 <= age <= window_sec]
            if not win:
                return None
            return round(sum(1 for e in win if e.get("status") == "ok") / float(len(win)), 3)

        ok_24h = [e for e, age in zip(evs, _ages(evs))
                  if age is not None and 0.0 <= age <= 86400.0 and e.get("status") == "ok"]
        try:
            last = max(evs, key=lambda e: float(e.get("ts") or 0))
        except (TypeError, ValueError):
            last = evs[-1]
        rows.append({
            "target": target,
            "kind": kind,
            "ok_rate_1h": _rate(3600.0),
            "ok_rate_24h": _rate(86400.0),
            "tls_ms": metrics_store._median([e.get("tls_ms") for e in ok_24h]),
            "ttfb_ms": metrics_store._median([e.get("ttfb_ms") for e in ok_24h]),
            "total_ms": metrics_store._median([e.get("total_ms") for e in ok_24h]),
            "samples": len(evs),
            "last_status": last.get("status"),
        })
    return rows


def _metrics_payload(hours):
    """Собрать ответ роута (тяжёлое чтение JSONL + инкремент privoxy-лога)."""
    opts = health._metrics_probe_options()
    payload = _metrics_empty_payload(hours, opts)
    if not opts["enabled"]:
        # Kill-switch обязан гасить сам сбор, а не только отрисовку (как
        # probe_hot_routes при enabled=false: лог/кэш не трогаются вообще).
        payload["status"] = "disabled"
        return payload
    payload["attribution"] = health.cached_attribution()
    payload["throughput"] = health.cached_throughput()
    events = metrics_store.read_timing_events(hours=None)  # весь retention для baseline
    if events:
        # Legacy top-level summary — ТОЛЬКО канареечная серия (+None): деградация
        # одного вендора (netflix) не должна читать trend=degraded для туннеля.
        # #396 kind-гард: direct/bulk-события в тренд и флап-статистику не подхватываются.
        canary_events = [e for e in events
                         if not isinstance(e, dict)
                         or (metrics_store.event_kind(e) == "tunnel"
                             and e.get("target") in (None, metrics_store.METRICS_CANARY_TARGET))]
        summary = metrics_store.summarize(canary_events)
        now = time.time()
        window_events = [e for e in canary_events if e.get("ts", 0) >= now - hours * 3600.0]
        payload.update({
            "status": "ok",
            "last_event_at": events[-1].get("timestamp"),
            "series": metrics_store.thin_series(window_events),
            "latest": summary["latest"],
            "baseline": summary["baseline"],
            "ratio": summary["ratio"],
            "trend": summary["trend"],
            "targets": _metrics_target_rows(events),
        })
    payload["proxy_errors"] = proxy_errors.probe_error_rate(window_hours=1)
    return payload


@app.get("/api/metrics/tunnel")
def api_metrics_tunnel():
    """Временной ряд качества туннеля: heartbeat-тайминги watchdog + пассивный 5xx-rate.

    ?hours= — окно серии/спарклайна (1..168, default 24). Baseline-тренд всегда
    считается по всему retention-окну (7 дней), независимо от hours. Observe-only:
    тренд ни на что не влияет, только показывается. Fail-soft: сбой чтения -> 200
    со status=warn (probe-канон), не 500.
    """
    raw = (request.args.get("hours") or "").strip()
    hours = 24
    if raw:
        try:
            hours = int(raw)
        except ValueError:
            return jsonify({"status": "warn", "error": "hours must be an integer"}), 400
        if not _METRICS_HOURS_MIN <= hours <= _METRICS_HOURS_MAX:
            return jsonify({"status": "warn", "error": "hours must be 1..168"}), 400
    now = time.time()
    try:
        with lock_hierarchy.bounded_acquire(
            _metrics_cache_lock, name="metrics-route", level=lock_hierarchy.LEVEL_CACHE
        ):
            if _metrics_cache["key"] == hours and now - _metrics_cache["at"] < _METRICS_CACHE_TTL_SEC:
                return jsonify(_metrics_cache["payload"])
    except lock_hierarchy.LockAcquireTimeout:
        pass  # кэш занят — считаем заново (медленнее, но роут не висит)
    try:
        payload = _metrics_payload(hours)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        return jsonify({"status": "warn", "hours": hours,
                        "error": str(exc) or exc.__class__.__name__})
    try:
        with lock_hierarchy.bounded_acquire(
            _metrics_cache_lock, name="metrics-route", level=lock_hierarchy.LEVEL_CACHE
        ):
            _metrics_cache.update({"key": hours, "at": now, "payload": payload})
    except lock_hierarchy.LockAcquireTimeout:
        pass  # не закэшировали — ответ всё равно корректный
    return jsonify(payload)


# ============================ /api/incidents (почасовой календарь деградаций) ============================
# status.jsonl watchdog'а — журнал переходов {previous, current, timestamp}; инцидент =
# начало не-ok эпизода (ok→degraded/down). Флап 5 раз за час = 5 инцидентов — честно
# показывает моргание (решение по кампании 2026-09: пуш исчезает, календарь остаётся).
_INCIDENTS_LOG = Path.home() / "Library" / "Logs" / "srouter-watchdog.status.jsonl"
_INCIDENTS_DAYS_MIN, _INCIDENTS_DAYS_MAX, _INCIDENTS_DAYS_DEFAULT = 1, 90, 30
# Размер бакета в минутах (переключатель календаря «по часам / по 10 минут»).
_INCIDENTS_BUCKETS = (60, 10)
# События редкие (десятки/день даже при флапе) — 100k строк с запасом перекрывают 90 дней.
_INCIDENTS_MAX_LINES = 100_000


def _read_status_events(max_lines=None, log_path=None):
    """Хвост status.jsonl сырыми строками (битые не режем здесь — их пропустит
    агрегатор). Bounded-чтение, отсутствующий файл → []. Никогда не бросает."""
    path = Path(log_path) if log_path else _INCIDENTS_LOG
    try:
        max_lines = max(1, int(max_lines)) if max_lines is not None else _INCIDENTS_MAX_LINES
    except (TypeError, ValueError):
        max_lines = _INCIDENTS_MAX_LINES
    try:
        return list(hot_routes._read_tail(path, max_lines, metrics_store._READ_MAX_BYTES))
    except OSError:
        return []


def _incident_nets(lines):
    """Distinct сети из журнала (для UI-селектора календаря). Чистая функция, не бросает."""
    nets = set()
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict):
            net = event.get("net")
            if isinstance(net, str) and net:
                nets.add(net)
    return sorted(nets)


def _overlay_bad(buckets, frm, to, bucket_minutes):
    """Разложить минуты интервала [frm, to) по слотам (bad_min); интервал может
    пересекать границы слотов и дней. Чистая функция над dict, не бросает."""
    cur = frm
    while cur < to:
        seg_end = min(to, cur.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1))
        while cur < seg_end:
            slot = (cur.hour * 60 + cur.minute) // bucket_minutes
            slot_end = (cur.replace(hour=0, minute=0, second=0, microsecond=0)
                        + timedelta(minutes=(slot + 1) * bucket_minutes))
            nxt = min(seg_end, slot_end)
            bucket = buckets.setdefault((cur.date().isoformat(), slot),
                                        {"count": 0, "down": 0, "bad_min": 0.0})
            bucket["bad_min"] += (nxt - cur).total_seconds() / 60.0
            cur = nxt


def _heartbeat_slots(net, days, now=None, bucket_minutes=60, log_path=None):
    """Слоты (дата ISO, слот), в которые watchdog РЕАЛЬНО мерил сеть net.

    Первоисточник — metrics.jsonl: строка каждый цикл с net (PR #385). Переходы
    (status.jsonl) молчат на стабильной сети и не различают «сеть ок» от «сеть
    не мерялась» — перенос состояния не может тянуться через период, когда
    watchdog мерял другую сеть. net=None — любая сеть; net=X — только строки с
    net==X (строки без net, до PR #385, сеть не атрибутируют и не покрывают).
    Битые строки/ts — пропуск. Fail-soft, никогда не бросает.
    """
    now = now or datetime.now()
    start = (now - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    slots = set()
    path = Path(log_path) if log_path else metrics_store.METRICS_LOG
    try:
        lines = hot_routes._read_tail(path, _INCIDENTS_MAX_LINES, metrics_store._READ_MAX_BYTES)
    except OSError:
        return slots
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or (net is not None and event.get("net") != net):
            continue
        try:
            dt = datetime.fromtimestamp(float(event["ts"]))  # naive local, как сетка
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            continue
        if dt < start:
            continue  # вне окна — сетка эти дни всё равно не рисует
        slots.add((dt.date().isoformat(), (dt.hour * 60 + dt.minute) // bucket_minutes))
    return slots


def _incident_counts(lines, days, now=None, bucket_minutes=60, net=None):
    """(бакеты, known_from) за последние days дней. Бакеты: (локальная дата ISO, слот)
    → {count, down, bad_min}.

    Слот = (час*60 + минута) // bucket_minutes: 60 → почасовые бакеты (0..23),
    10 → 10-минутные (0..143). Инцидент = previous.status == "ok" и
    current.status in (degraded, down); переходы внутри эпизода (down→degraded) и
    закрытие (→ok) не считаются. bad_min — минуты, проведённые watchdog'ом в
    degraded/down ВНУТРИ слота: состояние переносится вперёд от события к событию
    (перманентно мёртвая сеть даёт 0 переходов, но честные bad_min — #315), хвост —
    до now, состояние до начала окна берётся из последнего события до start.
    known_from — момент, с которого состояние потока известно: start, если есть
    событие ≤ start; иначе первое событие; None, если событий нет вообще (журнал
    хранит только переходы — тишина ДО первого события означает «данных нет»,
    а не «всё хорошо»; payload рисует такие слоты серыми).
    net: если задан — только события с этим net (строки без net — мимо; до PR #385
    ключа не было, они видны только в режиме «все сети»). Битый JSON, legacy строки
    (previous/current не dict), отсутствующий/битый timestamp — пропуск. Чистая
    функция, не бросает.
    """
    now = now or datetime.now()
    if now.tzinfo is not None:
        now = now.astimezone().replace(tzinfo=None)  # бакеты в локальной шкале
    start = (now - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    events = []
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        if net is not None and event.get("net") != net:
            continue
        prev, cur = event.get("previous"), event.get("current")
        if not (isinstance(prev, dict) and isinstance(cur, dict)):
            continue
        raw = event.get("timestamp")
        try:
            dt = datetime.fromisoformat(raw or "").astimezone().replace(tzinfo=None)
        except (ValueError, TypeError):
            continue
        events.append((dt, prev.get("status"), cur.get("status")))
    events.sort(key=lambda e: e[0])

    buckets = {}
    state, cursor = "ok", start
    for dt, prev_status, cur_status in events:
        if dt < start:
            if isinstance(cur_status, str):
                state = cur_status  # состояние до окна: из последнего события до start
            continue
        if state in ("degraded", "down") and dt > cursor:
            _overlay_bad(buckets, cursor, dt, bucket_minutes)
        if isinstance(cur_status, str):
            state = cur_status
        cursor = dt
        if prev_status == "ok" and cur_status in ("degraded", "down"):
            slot = (dt.hour * 60 + dt.minute) // bucket_minutes
            bucket = buckets.setdefault((dt.date().isoformat(), slot),
                                        {"count": 0, "down": 0, "bad_min": 0.0})
            bucket["count"] += 1
            if cur_status == "down":
                bucket["down"] += 1
    if state in ("degraded", "down") and now > cursor:
        _overlay_bad(buckets, cursor, now, bucket_minutes)
    for b in buckets.values():
        b["bad_min"] = round(b["bad_min"], 1)
    if not events:
        known_from = None
    elif events[0][0] <= start:
        known_from = start  # состояние до окна известно из последнего события до start
    else:
        # min: событие «из будущего» (skew часов) не должно делать всю сетку серой
        known_from = min(events[0][0], now)
    return buckets, known_from


def _incidents_payload(days, now=None, bucket_minutes=60, net=None):
    """Сетка days×(1440//bucket_minutes): {date, slots:[{count,down,bad_min}|null×N]} —
    null = слот ещё не наступил ИЛИ данных нет: в net-режиме — нет heartbeats этой
    сети (watchdog мерял другую / спал), в режиме «все сети» — до первого события
    журнала. Серая ячейка, не зелёная. Плюс nets — distinct сети журнала
    (UI-селектор). Дни в порядке «старые → новые» (лента слева направо,
    как у status-страниц)."""
    now = now or datetime.now()
    lines = _read_status_events()
    buckets, known_from = _incident_counts(lines, days, now, bucket_minutes, net=net)
    nets = _incident_nets(lines)
    covered = _heartbeat_slots(net, days, now, bucket_minutes) if net is not None else None
    slots_per_day = 1440 // bucket_minutes
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    out = []
    for i in range(days):
        day = today_start - timedelta(days=days - 1 - i)
        slots = []
        for s in range(slots_per_day):
            slot_start = day + timedelta(minutes=s * bucket_minutes)
            slot_end = slot_start + timedelta(minutes=bucket_minutes)
            # будущее (start > now — текущий слот рисуем: в нём count и частичный bad_min)
            # или данных нет: net-режим — нет heartbeats сети; «все сети» — до первого события
            if slot_start > now or (covered is not None and (day.date().isoformat(), s) not in covered) \
                    or (covered is None and (known_from is None or slot_end <= known_from)):
                slots.append(None)
                continue
            b = buckets.get((day.date().isoformat(), s))
            slots.append({"count": b["count"], "down": b["down"], "bad_min": b["bad_min"]} if b
                         else {"count": 0, "down": 0, "bad_min": 0.0})
        out.append({"date": day.date().isoformat(), "slots": slots})
    return {"status": "ok", "bucket_minutes": bucket_minutes, "nets": nets, "days": out}


@app.get("/api/incidents")
def api_incidents():
    """Календарь инцидентов watchdog за ?days= (1..90, default 30) с бакетом
    ?bucket= (вайтлист {60, 10} минут, default 60) и фильтром сети ?net=
    (пусто/absent = все сети; неизвестная сеть — пустая сетка, не 400).

    Observe-only, GET (без _MUTATION_LOCK). Fail-soft: сбой чтения → 200 status=warn
    (probe-канон), не 500.
    """
    raw = (request.args.get("days") or "").strip()
    days = _INCIDENTS_DAYS_DEFAULT
    if raw:
        try:
            days = int(raw)
        except ValueError:
            return jsonify({"status": "warn", "error": "days must be an integer"}), 400
        if not _INCIDENTS_DAYS_MIN <= days <= _INCIDENTS_DAYS_MAX:
            return jsonify({"status": "warn",
                            "error": f"days must be {_INCIDENTS_DAYS_MIN}..{_INCIDENTS_DAYS_MAX}"}), 400
    raw_bucket = (request.args.get("bucket") or "").strip()
    bucket = _INCIDENTS_BUCKETS[0]
    if raw_bucket:
        try:
            bucket = int(raw_bucket)
        except ValueError:
            return jsonify({"status": "warn", "error": "bucket must be an integer"}), 400
        if bucket not in _INCIDENTS_BUCKETS:
            return jsonify({"status": "warn",
                            "error": f"bucket must be one of {_INCIDENTS_BUCKETS}"}), 400
    net = (request.args.get("net") or "").strip() or None
    try:
        payload = _incidents_payload(days, bucket_minutes=bucket, net=net)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        return jsonify({"status": "warn", "error": str(exc) or exc.__class__.__name__})
    return jsonify(payload)


# ============================ /health (лёгкий healthcheck) ============================
@app.get("/health")
def health_endpoint():
    """Лёгкий healthcheck для внешнего мониторинга. 200 ok / 503 degraded|down.

    Мгновенный, без gather_status (не телеметрия). Используется uptime-мониторингом/balancer'ами.
    """
    h = health.check_all()
    code = 200 if h["status"] == "ok" else 503
    return jsonify(h), code
