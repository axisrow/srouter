"""#136: routing-domains в production xray-config (hybrid adopt).

Извлечено из local_state.py (issue #158, декомпозиция крупных файлов). Обращается к core state
I/O через фасад `local_state` (facade-lookup, канон moving-caller-inverts-mock-ownership —
см. docstring local_state_traffic_guard.py).

srouter управляет routing.rules секцией reality-out: adopt существующего rule (маркер
_srouter_managed на уровне rule, НЕ top-level — foreign-конфиг не захватывается целиком), домены
хранит в state (active + last_applied_hash для drift-detection). ip-состав — в ОТДЕЛЬНОМ ip-only
правиле (_srouter_managed_ips сразу после managed: xray соединяет матчеры одного rule через AND,
ip[] рядом с domain[] для сырых IP мёртв — инцидент 2026-10-19, Telegram). Two-phase: backup →
modify → restart → promote. Эталон read-xray: local_state_xray._read_xray_vless_address;
atomic-save: local_state.save_state; restart: install_lib._restart_component.
"""
import json
import os
import stat
import tempfile
from pathlib import Path

import local_state

ROUTING_MARKER = "_srouter_managed"  # ключ в rule (xray игнорирует неизвестные ключи — безопасно)
ROUTING_IPS_MARKER = "_srouter_managed_ips"  # ip-only правило: матчеры одного rule — AND, не OR
DEFAULT_ROUTING_OUTBOUND = "reality-out"


# #539: запись намерения без содержимого config/state. При SIGKILL остаётся на диске.
_RESTART_RECORD = "Xray restart pending. Check srouter doctor. If unloaded: brew services start xray\n"


def _restart_record(config_path):
    return Path(str(config_path) + ".srouter-restart")


def _is_restart_record(record):
    meta = record.lstat()
    return (stat.S_ISREG(meta.st_mode) and meta.st_size == len(_RESTART_RECORD)
            and record.read_bytes() == _RESTART_RECORD.encode())


def _begin_restart(record):
    # Публикуем целую запись до stop, без перезаписи чужого файла.
    with tempfile.NamedTemporaryFile(dir=record.parent) as stream:
        stream.write(_RESTART_RECORD.encode())
        stream.flush()
        os.fsync(stream.fileno())
        try:
            os.link(stream.name, record)
        except FileExistsError:
            if not _is_restart_record(record):
                raise
        local_state._fsync_parent_dir(record)


def _finish_restart(record):
    try:
        if _is_restart_record(record):
            record.unlink()
        local_state._fsync_parent_dir(record)
    except OSError:
        # Сбой уборки не должен запускать rollback уже работающего сервиса.
        pass


def routing_restart_status(config_path):
    """Doctor не создаёт lock и не ждёт завершения apply."""
    import fcntl

    record = _restart_record(config_path)
    try:
        if record.is_file() and _is_restart_record(record):
            with Path(str(config_path) + ".lock").open("rb") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    return "busy"
                if record.is_file() and _is_restart_record(record):
                    return "pending"
    except OSError:
        return "unknown"
    return None


def routing_has_managed_marker(config_path=None):
    """Живой конфиг содержит managed-правило (_srouter_managed:true) = hybrid-adopt (#136/#313).

    Вторая нога select-гвара рядом с state-тегом (_routing_outbound_tag): state без
    routing-секции (потерян/будущая миграция) не должен открывать мину регенерации на
    adopt-машине (review #379). Фейл-софт: конфиг absent/битый → False. Несколько
    managed-правил (ambiguous) → True — adopt тем более. Не бросает."""
    from local_state_xray import XRAY_CONFIG_PATH
    path = Path(config_path or XRAY_CONFIG_PATH)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return False
    rules = (data.get("routing") or {}).get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list):
        return False
    return _routing_find_managed_rule(rules) != -1


def routing_plan(current_domains, hosts, action="add"):
    """Построить новый домен-список: добавить/убрать hosts в current_domains. Чистая функция, без записи.

    hosts — bare hostnames ('telegram.org'); нормализуются в 'domain:<host>' (xray exact+subdomains).
    action='add' — добавить недостающие (idempotent: дубль игнорируется);
    action='remove' — убрать совпадающие.
    Возвращает новый список (сохраняя порядок current + new в конце для add).
    """
    if not isinstance(current_domains, list):
        current_domains = []
    if not isinstance(hosts, list):
        hosts = [hosts] if isinstance(hosts, str) else []
    norm = [f"domain:{h}" if not str(h).startswith("domain:") else str(h) for h in hosts if h]
    if action == "remove":
        rm = set(norm)
        return [d for d in current_domains if d not in rm]
    # add: сохранить порядок, дубли пропустить
    existing = set(current_domains)
    out = list(current_domains)
    for d in norm:
        if d not in existing:
            out.append(d)
            existing.add(d)
    return out


def _routing_find_managed_rule(rules):
    """Найти индекс rule с _srouter_managed:true. -1 если нет..Raise если их >1 (ambiguous)."""
    idxs = [i for i, r in enumerate(rules)
            if isinstance(r, dict) and r.get(ROUTING_MARKER) is True]
    if len(idxs) > 1:
        return -2  # ambiguous — несколько managed-секций, отказать
    return idxs[0] if idxs else -1


def _routing_current_ips(rules, rule, ip_idx):
    """Текущий ip-состав для drift/plan: legacy-источник приоритетен.

    ip[] внутри managed-правила (форма до миграции 2026-10-19) читается оттуда; иначе — из
    ip-only правила (_srouter_managed_ips, индекс ip_idx); иначе []. Чтение и вход routing_apply —
    ОДИН валидатор _normalize_ip_list (формы не расходятся). Возвращает (ips, err)."""
    raw = rule.get("ip")
    if raw is None and ip_idx >= 0:
        raw = rules[ip_idx].get("ip")
    if raw is None:
        return [], ""
    if not isinstance(raw, list):
        return None, "invalid_ip_field:not_a_list"
    return _normalize_ip_list(raw)


def _routing_domains_hash(domains, ips=None):
    """Стабильный hash состава matchers для drift-detection (сортировка → не зависит от порядка).

    ips=None/[] → вход байт-в-байт равен legacy-формуле (только домены): state без active_ips
    проходит drift-проверку против старого хеша без пере-apply (миграция бесшовна)."""
    import hashlib
    ordered = "\n".join(sorted(domains))
    if ips:
        ordered += "\n--ips--\n" + "\n".join(sorted(ips))
    return hashlib.sha256(ordered.encode("utf-8")).hexdigest()[:16]


def _normalize_ip(value):
    """Каноническая форма ip-матчера: /32 и /128 → голый адрес, прочие CIDR — канонический
    текст (host-bit «10.9.8.7/24» → «10.9.8.0/24»). /0 (match-all) и непарсящееся → None
    (трактовка «/00» как 0.0.0.0/0 — тот же loose-validator класс, отказ до записи в конфиг).
    Голый адрес хранится без префикса — байт-стабильно для существующих state/конфигов."""
    import ipaddress
    net = ipaddress.ip_network(str(value), strict=False)
    if net.prefixlen == 0:
        return None
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def _normalize_ip_list(values):
    """Строгая канонизация ip-списка (вход routing_apply и чтение ip[] из конфига — ОДИН
    валидатор, чтобы формы не расходились). values — list; элементы — только str.
    Возвращает (канонический список, ""). При любом нарушении — (None, "invalid_ip…"):
    fail-soft отказ вместо TypeError/чар-сплита (loose-validator = утечка)."""
    if not isinstance(values, list):
        return None, "invalid_ips_container"
    out = []
    for v in values:
        if not isinstance(v, str):
            return None, f"invalid_ip:{v}"
        try:
            canon = _normalize_ip(v)
        except ValueError:
            return None, f"invalid_ip:{v}"
        if canon is None:
            return None, f"invalid_ip:{v}"
        out.append(canon)
    return out, ""


def routing_plan_ips(current_ips, ips, action="add"):
    """Построить новый ip-список правила: добавить/убрать ips. Чистая функция, без записи.

    Валидация ip — на вызывающем (_validate_ips), здесь только списочная арифметика
    (idempotent add: дубль игнорируется; remove — убрать совпадающие)."""
    if not isinstance(current_ips, list):
        current_ips = []
    if not isinstance(ips, list):
        ips = [ips] if isinstance(ips, str) else []
    if action == "remove":
        rm = set(ips)
        return [i for i in current_ips if i not in rm]
    out = list(current_ips)
    for i in ips:
        if i not in out:
            out.append(i)
    return out


def routing_apply(hosts=None, *, action="add", ips=None, ip_action="add",
                  adopt=False, outbound=DEFAULT_ROUTING_OUTBOUND,
                  config_path=None, state_path=None, runner=None,
                  port_checker=None):
    """Применить изменение routing-матчеров (домены и/или ip) production xray-config + restart xray.

    Канон — ДВА правила: managed (_srouter_managed) domain-only и ip-only (_srouter_managed_ips)
    сразу после него: xray соединяет матчеры одного rule через AND, НЕ OR (правка 2026-10-19,
    инцидент Telegram: ip[] рядом с domain[] для сырых IP мёртв). hosts/ips=None → соответствующий
    состав не трогается; оба None и каноническая форма → no-op. ip-состав хранится в state
    (routing.active_ips), расширенный hash покрывает оба состава (legacy-совместим: без ip хеш =
    старому). Legacy-форма (ip[] внутри managed) мигрируется первым apply (structural-gate —
    рестарт с эквивалентной семантикой). Инварианты: ровно одно managed-правило, не более одного
    ip-правила (два → ambiguous_ip_rules). Adopt захватывает только доменное правило (критерий
    требует domain) — немаркированное ip-правило не трогается. Валидация ip строгая (ipaddress),
    отказ — до любых мутаций.

    Hybrid adopt: foreign-config без маркера → требует adopt=True (захватить секцию). После adopt
    rule помечается _srouter_managed, домены + hash пишутся в state. Locate по маркеру, не по tag
    (защита от переименования outbound). Hash-drift (конфиг меняли руками) → refuse.
    Транзакционность: state пишется ДО restart xray; при провале ЛЮБОГО шага (unreadable state,
    state-write, restart) — откат к исходному config (и state, если restart упал после успешной
    записи state), никогда не оставляя config и state рассинхронизированными. Существующий, но
    битый state-файл никогда не заменяется дефолтом (data-loss guard).
    Concurrency/atomicity (#139): критическая секция (read backup-snapshot → modify → restart)
    под process-safe flock на xray-config.json — конкурирующие apply сериализуются, нет lost-update.
    Все записи конфига (modify + ОБОИ rollback-ветки) атомарны (_atomic_write_text: tmp+fsync+rename),
    ENOSPC/IO-error при rollback не повреждают production-файл.

    Возвращает {ok, changed, err}. Не бросает (fail-soft как sync_route_ip_from_xray).
    """
    # Строгая канонизация входа ДО входа в транзакцию (fail-closed: невалидный ввод не должен
    # даже открывать lockfile/читать конфиг — отказ без побочных эффектов). Только list-of-str;
    # ips=None → ip-состав не трогается.
    norm_ips = None
    if ips is not None:
        norm_ips, err = _normalize_ip_list(ips)
        if err:
            return {"ok": False, "changed": False, "err": err}
    # config_path=None (default) резолвится тут, а не в сигнатуре: local_state.XRAY_CONFIG_PATH
    # определён в local_state_xray, который facade собирает ПОСЛЕ этого модуля — default-параметр,
    # вычисляемый на момент импорта, поймал бы partially-initialized module (circular import).
    if config_path is None:
        config_path = local_state.XRAY_CONFIG_PATH

    # lazy import чтобы не тащить зависимость модуля при простом чтении state
    try:
        import install_lib
    except ImportError:
        install_lib = None

    # ВСЯ транзакция (read config → read state → backup → modify → restart) под process-safe
    # exclusive flock на xray-config: критическая секция начинается С ЧТЕНИЯ config, не с записи —
    # иначе второй apply успевает закешировать stale snapshot ДО блокировки и затирает первый при
    # своей записи (lost-update). flock сериализует конкурирующие apply (ручной `srouter routing` ×
    # install/будущий gen_xray_config). #139 Finding 2.
    try:
        with local_state._routing_config_lock(config_path):
            return _routing_apply_locked(
                config_path, state_path, outbound, hosts, action, adopt, runner, port_checker,
                install_lib, norm_ips, ip_action,
            )
    except OSError:
        # lockfile не создался/не открылся — fail-closed: не мутируем config без сериализации.
        return {"ok": False, "changed": False, "err": "config_lock_failed"}


def _routing_apply_locked(config_path, state_path, outbound, hosts, action, adopt, runner,
                          port_checker, install_lib, ips=None, ip_action="add"):
    """Шаги 1..6 routing_apply под _routing_config_lock. Вынесено, чтобы lock держался от чтения
    config до завершения restart/recovery (включая все stale-snapshot-чувствительные шаги).

    Внутри lock: read config/state → backup → atomic modify → state-write → restart (с atomic
    rollback при провале). Rollback-записи атомарны (_atomic_write_text), не truncate+write —
    #139 Finding 1. Возвращает {ok, changed, err}. Не бросает (fail-soft)."""
    # 1. читать config (fail-soft)
    try:
        data = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        # OSError: ошибки файла/чтения; ValueError: невалидные данные (JSONDecodeError — подкласс ValueError);
        # TypeError: ошибки типа данных
        return {"ok": False, "changed": False, "err": "config_unreadable"}
    if not isinstance(data, dict):
        return {"ok": False, "changed": False, "err": "config_not_dict"}
    routing = data.get("routing")
    if not isinstance(routing, dict):
        return {"ok": False, "changed": False, "err": "no_routing_section"}
    rules = routing.get("rules")
    if not isinstance(rules, list) or not rules:
        return {"ok": False, "changed": False, "err": "no_routing_rules"}

    idx = _routing_find_managed_rule(rules)
    if idx == -2:
        return {"ok": False, "changed": False, "err": "ambiguous_managed_rules"}

    if idx == -1:
        # нет managed-секции
        if not adopt:
            return {"ok": False, "changed": False, "err": "foreign_config_needs_adopt"}
        # adopt: найти rule по outboundTag (ровно один)
        matches = [i for i, r in enumerate(rules)
                   if isinstance(r, dict) and r.get("outboundTag") == outbound
                   and isinstance(r.get("domain"), list)]
        if len(matches) != 1:
            return {"ok": False, "changed": False, "err": f"adopt_needs_one_{outbound}_rule"}
        idx = matches[0]

    # ip-only правило (_srouter_managed_ips) writer перестраивает при ЛЮБОМ apply → ambiguity-гвард
    # безусловный, даже при ips=None (молча взять первое из двух нельзя).
    ip_idx = _rule_index_by_marker(rules, ROUTING_IPS_MARKER)
    if ip_idx == -2:
        return {"ok": False, "changed": False, "err": "ambiguous_ip_rules"}

    rule = rules[idx]
    current_domains = list(rule.get("domain") or [])
    # ip[] читаем со сторожем (_routing_current_ips: legacy managed-ip[] приоритетен, иначе
    # ip-only правило): конфиг hand-managed (adopt-режим) — там может лежать скаляр или не-строки
    # (int ipaddress парсит — путаница естественна). Без стража: sorted/join ловит TypeError вне
    # fail-soft контракта, либо чар-сплит строки уходит в hash/конфиг.
    current_ips, ip_err = _routing_current_ips(rules, rule, ip_idx)
    if ip_err:
        return {"ok": False, "changed": False, "err": ip_err}

    # 2. читать state ОДИН раз здесь (readable проверяем всегда, drift — только когда есть с чем
    #    сравнивать). Битый существующий state-файл → fail-closed ДО любых мутаций конфига: не смеем
    #    ни читать активный набор для drift-сравнения, ни (ниже, в state-write) заменять его дефолтом
    #    (data-loss — теряет nodes/active_node/traffic_guard/isolate пользователя).
    try:
        state, state_readable = local_state._load_state_checked(state_path)
    except (OSError, ValueError, TypeError):
        # OSError: ошибки файла; ValueError: ошибки структуры; TypeError: ошибки типа данных
        state, state_readable = None, False
    if not state_readable or not isinstance(state, dict):
        return {"ok": False, "changed": False, "err": "state_unreadable"}
    if adopt is False or rule.get(ROUTING_MARKER) is True:
        rt = state.get("routing")
        rt = rt if isinstance(rt, dict) else {}
        stored_hash = rt.get("last_applied_hash")
        if stored_hash and _routing_domains_hash(current_domains, current_ips) != stored_hash:
            return {"ok": False, "changed": False, "err": "hash_drift_config_changed_externally"}

    new_domains = routing_plan(current_domains, hosts, action=action)
    new_ips = routing_plan_ips(current_ips, ips, action=ip_action)
    # structural-gate: содержимое сошлось, но форма неканонична (legacy ip[] в managed / ip-правило
    # отсутствует при непустом составе / лишнее при пустом) → миграция в канон двух правил.
    # Без него add-domain при неизменных ip навсегда оставлял бы legacy-форму (инцидент 2026-10-19).
    structural_stale = ("ip" in rule) or ((ip_idx == -1) != (not new_ips))
    if (new_domains == current_domains and new_ips == current_ips
            and not structural_stale):
        return {"ok": True, "changed": False, "err": ""}  # idempotent, restart не нужен

    # 3. backup (two-phase: восстановим при ошибке restart) — читаем СВЕЖИЙ config под lock.
    #    state_text — raw-снимок state ДО любых мутаций (шаг 5 может добавить секцию routing в
    #    legacy-state без неё; реконструкция только routing-полей при rollback оставила бы state
    #    мутированным → byte-exact rollback через raw-снимок, как для config. Codex round-3 P2).
    config_p = Path(config_path)
    backup_text = config_p.read_text(encoding="utf-8")
    state_p = Path(state_path) if state_path else local_state._DEFAULT_PATH
    state_existed = state_p.exists()
    original_state_text = state_p.read_text(encoding="utf-8") if state_existed else ""

    # 4. modify: managed — domain-only (xray соединяет матчеры одного rule через AND → ip[] рядом
    #    с domain[] мёртв для сырых IP, инцидент 2026-10-19), ip-состав — в ОТДЕЛЬНОМ ip-only
    #    правиле сразу после managed. atomic write (tmp+fsync+replace — единый _atomic_write_text)
    new_rule = dict(rule)
    new_rule["domain"] = new_domains
    new_rule.pop("ip", None)  # канон: managed без ip-ключа (пустой состав = ключа нет)
    new_rule[ROUTING_MARKER] = True
    new_rules = list(rules)
    new_rules[idx] = new_rule  # замена на месте → длину не меняет
    if ip_idx != -1:
        new_rules.pop(ip_idx)  # delete-then-insert: позиция idx+1 гарантирована
    if new_ips:
        new_rules.insert(idx + 1, {"type": "field", "outboundTag": outbound,
                                   "ip": list(new_ips), ROUTING_IPS_MARKER: True})
    new_data = dict(data)
    new_data["routing"] = dict(routing)
    new_data["routing"]["rules"] = new_rules
    if not local_state._atomic_write_text(config_p, json.dumps(new_data, ensure_ascii=False, indent=2) + "\n"):
        return {"ok": False, "changed": False, "err": "config_write_failed"}

    # 5. state-write ДО restart (транзакционность: если state не запишется — откатываем config и НЕ
    #    трогаем xray вовсе, не оставляя рассинхрон config↔state). state гарантированно readable dict
    #    (шаг 2 fail-closed на unreadable state ДО этой точки — исключений здесь не бывает).
    try:
        if not isinstance(state.get("routing"), dict):
            state["routing"] = {}
        state["routing"]["active"] = new_domains
        state["routing"]["active_ips"] = new_ips
        state["routing"]["outbound"] = outbound
        state["routing"]["last_applied_hash"] = _routing_domains_hash(new_domains, new_ips)
        state_write_ok = local_state.save_state(state, state_path) is not None
    except (OSError, ValueError, TypeError):
        # OSError: ошибки записи; ValueError: ошибки структуры; TypeError: ошибки типа данных
        state_write_ok = False
    if not state_write_ok:
        # atomic rollback: tmp+fsync+replace, не truncate+write (ENOSPC не повредит production).
        # ПРОВЕРЯЕМ результат rollback (Codex P1): провал rollback-replace оставляет config новым,
        # а state не записан → рассинхрон config↔state. Явно сообщаем rollback_failed, не маскируем
        # под state_write_failed (иначе хранитель рассинхрона в неведении о реальном состоянии config).
        rollback_ok = local_state._atomic_write_text(config_p, backup_text)
        err = "state_write_failed" if rollback_ok else "state_write_failed_rollback_failed"
        return {"ok": False, "changed": not rollback_ok, "err": err}

    # 6. restart xray (fail-closed: при провале — восстановить config+state И повторно перезапустить
    #    xray СО СТАРЫМ восстановленным конфигом. _restart_component уже сделал stop к моменту провала
    #    start — без recovery-рестарта xray остаётся down до ручного вмешательства, превращая рутинную
    #    неудачную операцию routing add-domain в постоянный простой всего прокси, Codex round 2).
    if runner is not None and install_lib is not None:
        record = _restart_record(config_p)
        try:
            _begin_restart(record)
        except OSError:
            # До stop не дошли: вернуть оба файла, не делать recovery-restart.
            record = None
        try:
            if record is None:
                res = {"rc": 1, "err": "restart_record_failed"}
            else:
                res = install_lib._restart_component("xray", runner, port_checker=port_checker)
        except Exception:  # noqa: BLE001 — транзакционная граница, осознанно широкий (issue #238 шаг 3)
            # _restart_component делает stop ДО start и дёргает ИНЖЕКТИРУЕМЫЙ runner напрямую, поэтому
            # тип исключения здесь не под нашим контролем (RuntimeError из runner'а — реальный кейс).
            # Любая утечка отсюда фатальна: config+state уже записаны, xray уже остановлен → прокси
            # лежит без откатов и без recovery-рестарта (каноны fail-closed-proxy-down,
            # srouter-critical-infra-24-7). Ловим всё и уходим в штатный rollback ниже.
            res = {"rc": 1, "err": "restart_exception"}
        if res.get("rc") != 0 or res.get("timeout"):
            # atomic rollback к backup (tmp+fsync+replace); провал записи не оставляет config
            # усечённым/молча неоткаченным — #139 Finding 1. ПРОВЕРЯЕМ результат config-rollback
            # (Codex P1 round-1): если rollback не удался — config остаётся новым. Тогда state НЕ
            # откатываем (иначе рассинхрон в обратную сторону: config новый, state откатан).
            # ПРОВЕРЯЕМ результат state-rollback (Codex P1 round-2): save_state может вернуть None
            # (ENOSPC) → config старый, state новый → рассинхрон. Оба исхода отражаются в err,
            # changed = False только при ПОЛНОМ успешном rollback (durable == исходное).
            config_rollback_ok = local_state._atomic_write_text(config_p, backup_text)
            # state-rollback: byte-exact восстановление raw-снимка original_state_text (а не
            # реконструкция routing-полей — иначе legacy-state без секции routing остаётся
            # мутированным после успешной записи, changed=False лжив. Codex round-3 P2).
            # Если state-файла изначально не было — удаляем созданный шагом-5.
            state_rollback_ok = False
            if config_rollback_ok:
                try:
                    if state_existed:
                        state_rollback_ok = local_state._atomic_write_text(state_p, original_state_text)
                    else:
                        state_p.unlink(missing_ok=True)
                        state_rollback_ok = True
                except OSError:
                    state_rollback_ok = False
            # err-признаки рассинхрона
            note = ""
            if not config_rollback_ok:
                note = "; rollback_failed_config_kept_new"
            elif not state_rollback_ok:
                note = "; rollback_failed_state_kept_new"
            recovery_err = ""
            try:
                if record is not None:
                    recovery = install_lib._restart_component("xray", runner, port_checker=port_checker)
                    if recovery.get("rc") != 0 or recovery.get("timeout"):
                        recovery_err = f"; recovery_restart_failed:{recovery.get('err', 'unknown')}"
                    elif not note:
                        _finish_restart(record)
            except Exception:  # noqa: BLE001 — last-resort recovery, осознанно широкий (issue #238 шаг 3)
                # Симметрично основному restart-catch: утечка отсюда оставила бы xray down с уже
                # откаченным config'ом и без диагностики в err. Recovery — последний шанс поднять
                # прокси, он обязан пережить любой тип сбоя runner'а.
                recovery_err = "; recovery_restart_exception"
            # changed=True если что-то осталось изменённым (не полный rollback); False при полном откате
            changed = not (config_rollback_ok and state_rollback_ok)
            return {"ok": False, "changed": changed,
                    "err": f"restart_failed:{res.get('err', 'unknown')}{note}{recovery_err}"}
        _finish_restart(record)

    return {"ok": True, "changed": True, "err": ""}


# ============================ github-direct: три списка (эксперимент 2026-10-11) ============================
# Инцидент: туннель флапает окнами → github умирает → агенты крутят настройки вручную.
# github — единственный сайт с двумя путями: туннель жив → туннель, мёртв → напрямую.
# Claude — только туннель (никогда не флипается, контракт «Anthropic никогда напрямую»);
# остальные сайты — только туннель, не участвуют. Команда: srouter github-direct on|off|status.
GITHUB_RULE_MARKER = "_srouter_github"
STRICT_RULE_MARKER = "_srouter_strict"
_GITHUB_SUFFIXES = ("github.com", "githubusercontent.com", "githubassets.com", "ghcr.io", "github.io")
_ANTHROPIC_SUFFIXES = ("anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com")


def _domain_family(entry):
    """strict (Claude) | github | general — по голому домену записи (префиксы снимаются)."""
    bare = str(entry).strip().lower()
    for prefix in ("domain:", "full:", "ext:"):
        if bare.startswith(prefix):
            bare = bare[len(prefix):]
            break
    bare = bare.split("/")[0]
    for suffixes, family in ((_ANTHROPIC_SUFFIXES, "strict"), (_GITHUB_SUFFIXES, "github")):
        for s in suffixes:
            if bare == s or bare.endswith("." + s):
                return family
    return "general"


def _rule_index_by_marker(rules, marker):
    """Индекс единственного rule с marker=true; -1 нет, -2 несколько (как managed-поиск)."""
    idxs = [i for i, r in enumerate(rules) if isinstance(r, dict) and r.get(marker) is True]
    if len(idxs) > 1:
        return -2
    return idxs[0] if idxs else -1


def github_direct_status(config_path=None):
    """Read-only: {ok, split, direct} — куда сейчас ходит github. Не бросает."""
    config_path = config_path or local_state.XRAY_CONFIG_PATH
    try:
        data = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {"ok": False, "err": "config_unreadable"}
    routing = data.get("routing") if isinstance(data, dict) else None
    rules = routing.get("rules") if isinstance(routing, dict) else None
    if not isinstance(rules, list):
        return {"ok": False, "err": "no_routing_rules"}
    idx = _rule_index_by_marker(rules, GITHUB_RULE_MARKER)
    if idx == -1:
        return {"ok": True, "split": False, "direct": False}
    return {"ok": True, "split": True,
            "direct": rules[idx].get("outboundTag") == "direct"}


def github_direct(action, *, config_path=None, state_path=None, runner=None,
                  port_checker=None, outbound=None):
    """Переключить путь github: on — напрямую (туннель мёртв), off — обратно в туннель.

    Первое применение делит managed-правило на три: strict (_srouter_strict, Claude —
    только туннель), github (_srouter_github — флипается) и managed (остальные — только
    туннель). Транзакция по канону routing_apply: flock → byte-exact backup → atomic
    write → state-hash под rest-состав (иначе следующий routing_apply умрёт по drift) →
    restart → rollback (конфиг и state byte-exact + recovery-рестарт) при провале.
    Idempotent: уже в нужном состоянии → changed=False без рестарта. Не бросает.
    """
    if action not in ("on", "off"):
        return {"ok": False, "changed": False, "err": "bad_action"}
    config_path = config_path or local_state.XRAY_CONFIG_PATH
    import local_state_xray  # lazy — тег туннеля резолвим на adopt-машине из state
    outbound = outbound or local_state_xray._routing_outbound_tag(state_path)
    try:
        with local_state._routing_config_lock(config_path):
            return _github_direct_locked(
                action, config_path, state_path, runner, port_checker, outbound)
    except OSError:
        return {"ok": False, "changed": False, "err": "config_lock_failed"}


def _github_direct_locked(action, config_path, state_path, runner, port_checker, outbound):
    target = "direct" if action == "on" else outbound
    import install_lib  # lazy, как routing_apply (circular-import канон)

    try:
        raw = Path(config_path).read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, ValueError, TypeError):
        return {"ok": False, "changed": False, "err": "config_unreadable"}
    routing = data.get("routing") if isinstance(data, dict) else None
    rules = routing.get("rules") if isinstance(routing, dict) else None
    if not isinstance(rules, list) or not rules:
        return {"ok": False, "changed": False, "err": "no_routing_rules"}
    m_idx = _routing_find_managed_rule(rules)
    if m_idx == -1:
        return {"ok": False, "changed": False, "err": "adopt_needed"}
    if m_idx == -2:
        return {"ok": False, "changed": False, "err": "ambiguous_managed_rules"}

    g_idx = _rule_index_by_marker(rules, GITHUB_RULE_MARKER)
    migration = g_idx == -1
    m_rule = rules[m_idx]
    if migration:
        parts = {"strict": [], "github": [], "general": []}
        for d in m_rule.get("domain") or []:
            parts[_domain_family(d)].append(d)
        if not parts["github"]:
            return {"ok": False, "changed": False, "err": "no_github_domains"}
        insert_at = m_idx
        if parts["strict"]:
            rules.insert(insert_at, {"type": "field", "outboundTag": outbound,
                                     "domain": parts["strict"], STRICT_RULE_MARKER: True})
            insert_at += 1
            m_idx += 1
        rules.insert(insert_at, {"type": "field", "outboundTag": outbound,
                                 "domain": parts["github"], GITHUB_RULE_MARKER: True})
        m_idx += 1
        m_rule["domain"] = parts["general"]
        g_idx = insert_at

    g_rule = rules[g_idx]
    if not migration and g_rule.get("outboundTag") == target:
        return {"ok": True, "changed": False, "step": "noop"}

    backup_text = raw
    state_backup = None
    if migration and state_path and Path(state_path).exists():
        try:
            state_backup = Path(state_path).read_text(encoding="utf-8")
        except OSError:
            state_backup = None
    g_rule["outboundTag"] = target
    local_state._atomic_write_text(
        config_path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    if migration and state_path:
        # hash под НОВЫЙ rest-состав managed-правила — иначе следующий routing_apply умрёт по drift.
        # ip-состав после канона 2026-10-19 живёт в ip-only правиле (в managed его нет) — lenient-
        # чтение по маркеру; строгую валидацию позже даст drift-guard routing_apply.
        ip_rule_idx = _rule_index_by_marker(rules, ROUTING_IPS_MARKER)
        ip_part = (rules[ip_rule_idx].get("ip") or []) if ip_rule_idx >= 0 else []
        st, readable = local_state._load_state_checked(state_path)
        if readable and isinstance(st, dict):
            st.setdefault("routing", {})["last_applied_hash"] = _routing_domains_hash(
                m_rule.get("domain") or [], ip_part)
            local_state._atomic_write_text(
                state_path, json.dumps(st, ensure_ascii=False, indent=2) + "\n")

    try:
        restart = install_lib._restart_component("xray", runner, port_checker=port_checker)
    except Exception as exc:  # noqa: BLE001 — runner инжектируемый, тип не под контролем
        restart = {"rc": 1, "out": "", "err": f"restart_exception:{exc}", "timeout": False}
    if restart.get("timeout") or restart.get("rc") != 0:
        local_state._atomic_write_text(config_path, backup_text)
        if migration and state_path and state_backup is not None:
            local_state._atomic_write_text(state_path, state_backup)
        try:
            install_lib._restart_component("xray", runner, port_checker=port_checker)
        except Exception:  # noqa: BLE001 — recovery любой ценой тише основного отказа
            pass
        return {"ok": False, "changed": False, "step": "restart",
                "err": f"restart_failed:{restart.get('err') or restart.get('rc')}"}
    return {"ok": True, "changed": True, "step": "done", "direct": target == "direct",
            "migrated": migration}


# ============================ ssh-route: port 22 → всегда туннель (#438) ============================
# Порт 22 наружу закрыт (Connection refused напрямую), туннель через SOCKS5 — работает, но
# длинные сессии рвутся, если путь не закреплён правилом. Правило port=22 → tunnel обязано
# стоять РАНЬШЕ любого правила, способного увести 22-й порт в direct: catch-all direct и
# github-правило (github-direct on переворачивает его in-place в direct). Никогда не
# пишется в state (не входит в managed-hash) — config единственный источник правды, как у
# github_direct. Маркер — свой (инвариант «ровно одно managed-правило» не нарушается).
SSH_ROUTE_MARKER = "_srouter_ssh"
SSH_ROUTE_PORT = "22"  # xray port-matcher: строка/диапазон
_SSH_INSERT_MARKERS = (GITHUB_RULE_MARKER, STRICT_RULE_MARKER, ROUTING_MARKER)


def _ssh_route_insert_index(rules):
    """Индекс вставки: перед ПЕРВЫМ правилом семейства (strict/github/managed) или
    перед первым direct-outbound (catch-all/чужие direct-правила). -1 если якорей нет."""
    idxs = []
    for marker in _SSH_INSERT_MARKERS:
        i = _rule_index_by_marker(rules, marker)
        if i >= 0:
            idxs.append(i)
    direct = [i for i, r in enumerate(rules)
              if isinstance(r, dict) and r.get("outboundTag") == "direct"]
    if direct:
        idxs.append(direct[0])
    return min(idxs) if idxs else -1


def ssh_route_status(config_path=None):
    """Read-only: {ok, on} — стоит ли port-22 правило. Не бросает (фейл-софт как github_direct_status)."""
    config_path = config_path or local_state.XRAY_CONFIG_PATH
    try:
        data = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {"ok": False, "err": "config_unreadable"}
    routing = data.get("routing") if isinstance(data, dict) else None
    rules = routing.get("rules") if isinstance(routing, dict) else None
    if not isinstance(rules, list):
        return {"ok": False, "err": "no_routing_rules"}
    idx = _rule_index_by_marker(rules, SSH_ROUTE_MARKER)
    if idx == -2:  # дубль маркера — fail-closed симметрично ssh_route (не «выключено»)
        return {"ok": False, "err": "ambiguous_ssh_rules"}
    return {"ok": True, "on": idx >= 0}


def ssh_route(action, *, config_path=None, state_path=None, runner=None,
                    port_checker=None, outbound=None):
    """Включить/выключить port-22 правило: on — SSH всегда через туннель (#438), off — убрать.

    Транзакция по канону github_direct: flock → byte-exact backup → atomic write → restart →
    rollback (конфиг byte-exact + recovery-рестарт) при провале. Правило вставляется ПЕРВЫМ из
    семейства (строже github-direct миграции) — github-direct on не может увести SSH напрямую.
    Без managed-правила — refuse (adopt_needed, как github_direct): чужой конфиг не трогаем.
    Не бросает."""
    if action not in ("on", "off"):
        return {"ok": False, "changed": False, "step": "validate", "err": "bad_action"}
    config_path = config_path or local_state.XRAY_CONFIG_PATH
    import local_state_xray  # lazy — тег туннеля резолвим на adopt-машине из state
    outbound = outbound or local_state_xray._routing_outbound_tag(state_path)
    try:
        with local_state._routing_config_lock(config_path):
            return _ssh_route_locked(
                action, config_path, runner, port_checker, outbound)
    except OSError:
        return {"ok": False, "changed": False, "step": "lock", "err": "config_lock_failed"}


def _ssh_route_locked(action, config_path, runner, port_checker, outbound):
    import install_lib  # lazy, как routing_apply (circular-import канон)

    try:
        raw = Path(config_path).read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, ValueError, TypeError):
        return {"ok": False, "changed": False, "step": "read", "err": "config_unreadable"}
    routing = data.get("routing") if isinstance(data, dict) else None
    rules = routing.get("rules") if isinstance(routing, dict) else None
    if not isinstance(rules, list) or not rules:
        return {"ok": False, "changed": False, "step": "read", "err": "no_routing_rules"}
    m_idx = _routing_find_managed_rule(rules)
    if m_idx == -1:
        return {"ok": False, "changed": False, "step": "read", "err": "adopt_needed"}
    if m_idx == -2:
        return {"ok": False, "changed": False, "step": "read", "err": "ambiguous_managed_rules"}

    s_idx = _rule_index_by_marker(rules, SSH_ROUTE_MARKER)
    if s_idx == -2:
        # дубль маркера (ручная правка конфига): on вставил бы третье правило, off сделал бы
        # rules.pop(-2) и удалил произвольное чужое правило — refuse по канону ambiguous_managed_rules
        return {"ok": False, "changed": False, "step": "read", "err": "ambiguous_ssh_rules"}
    if action == "on":
        if s_idx >= 0:
            if rules[s_idx].get("outboundTag") == outbound:
                return {"ok": True, "changed": False, "step": "noop"}
            rules[s_idx]["outboundTag"] = outbound  # тег переехал (переименование outbound)
        else:
            insert_at = _ssh_route_insert_index(rules)
            if insert_at == -1:
                return {"ok": False, "changed": False, "step": "read", "err": "no_insert_anchor"}
            rules.insert(insert_at, {"type": "field", "port": SSH_ROUTE_PORT,
                                     "outboundTag": outbound, SSH_ROUTE_MARKER: True})
    else:
        if s_idx == -1:
            return {"ok": True, "changed": False, "step": "noop"}
        rules.pop(s_idx)

    if not local_state._atomic_write_text(
            config_path, json.dumps(data, ensure_ascii=False, indent=2) + "\n"):
        return {"ok": False, "changed": False, "step": "write", "err": "config_write_failed"}
    try:
        restart = install_lib._restart_component("xray", runner, port_checker=port_checker)
    except Exception as exc:  # noqa: BLE001 — runner инжектируемый, тип не под контролем
        restart = {"rc": 1, "out": "", "err": f"restart_exception:{exc}", "timeout": False}
    if restart.get("timeout") or restart.get("rc") != 0:
        local_state._atomic_write_text(config_path, raw)
        try:
            install_lib._restart_component("xray", runner, port_checker=port_checker)
        except Exception:  # noqa: BLE001 — recovery любой ценой тише основного отказа
            pass
        return {"ok": False, "changed": False, "step": "restart",
                "err": f"restart_failed:{restart.get('err') or restart.get('rc')}"}
    return {"ok": True, "changed": True, "step": "done", "on": action == "on"}


def github_proxy_policy(proxy, config_path=None):
    """Статический путь github.com для SOCKS-входа Git. Сложные условия не угадываем."""
    from urllib.parse import urlsplit

    try:
        addr = urlsplit(proxy)
        data = json.loads(Path(config_path or local_state.XRAY_CONFIG_PATH).read_text(encoding="utf-8"))
        inputs = [i for i in data["inbounds"] if i["protocol"] == "socks" and i["port"] == addr.port
                  and i.get("listen", "0.0.0.0") in (addr.hostname, "0.0.0.0")]
        routing = data["routing"]
        outputs = data["outbounds"]
        if (len(inputs) != 1 or routing.get("domainStrategy", "AsIs") != "AsIs"
                or not isinstance(outputs, list) or not isinstance(routing["rules"], list)):
            return "unknown"
        selected = outputs[0]
        explicit = False
        for rule in routing["rules"]:
            tags = rule.get("inboundTag")
            if tags is not None:
                if not isinstance(tags, list) or not inputs[0].get("tag"):
                    return "unknown"
                if inputs[0]["tag"] not in tags:
                    continue
            if set(rule) - {"type", "inboundTag", "domain", "outboundTag", GITHUB_RULE_MARKER,
                            STRICT_RULE_MARKER, ROUTING_MARKER, "ruleTag"}:
                return "unknown"
            if "domain" in rule:
                domains = rule["domain"]
                if not isinstance(domains, list) or not domains:
                    return "unknown"
                for entry in domains:
                    prefix, sep, name = entry.lower().partition(":")
                    if not sep and prefix and prefix in "github.com":
                        break
                    if sep and prefix == "full" and name == "github.com":
                        break
                    if sep and prefix == "domain" and local_state._traffic_guard_domain_matches("github.com", name):
                        break
                    if sep and prefix not in ("domain", "full"):
                        return "unknown"
                else:
                    continue
            elif not tags:
                return "unknown"
            matches = [ob for ob in outputs if ob.get("tag") == rule["outboundTag"]]
            if len(matches) != 1:
                return "unknown"
            selected = matches[0]
            explicit = True
            break
        if selected["protocol"] == "freedom":
            return "direct (явное правило)" if explicit else "direct (по умолчанию, нет правила upstream)"
        if selected["protocol"] == "vless":
            return "upstream" if explicit else "upstream (по умолчанию)"
        if selected["protocol"] == "blackhole":
            return "blocked"
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError):
        return "unknown"
    return "unknown"
