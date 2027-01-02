"""Health-проверки стека srouter: общий движок для `srouter doctor`, `/health` и watchdog.

Переиспользует логику probe_tunnel (dashboard_network): curl через прокси к api.anthropic.com.
Прокси-трафик идёт через loopback (127.0.0.1:8118 → privoxy → xray → VPS IP), а PF-изоляция
режет только en*/ppp* — значит проверка НЕ блокируется даже при включённой изоляции.

Три потребителя:
  - `srouter doctor` (CLI) — разовый прогон, человекочитаемый отчёт.
  - `GET /health` (эндпоинт) — лёгкий, 200 ok / 503 degraded/down.
  - watchdog (launchd, раз в 20с) — фоновый пинг; нотификация при переходе ok→down.

Не бросает, всегда dict со status (probe-канон).

issue #158: файл вырос до 2895 строк — разбит на модули по обязанностям (probes/claude/codex/
codenv/devworkflow/endpoint), health.py остаётся тонким фасадом. `check_all` (оркестратор) и watchdog/report/
main остаются здесь: тесты monkeypatch'ат отдельные чеки через `monkeypatch.setattr(health, "_x", ...)`,
и check_all резолвит имена через модуль health в момент вызова — значит вызовы внутри check_all
обязаны оставаться module-level bare names в ЭТОМ модуле (не health_probes._port_up(...) и т.п.),
иначе monkeypatch на health перестанет перехватывать. Каждый под-модуль ре-экспортирует свои публичные
имена через `from <module> import *` (канон star-import-reexport-contract) — существующие
`from health import X` в коде/тестах продолжают работать без изменений (grep-consumer verified).
"""
from pathlib import Path
import fcntl  # macOS-only проект (PF/osascript/launchd) — flock для watchdog-лока
import json
import math  # isfinite для env-парсера флап-гейта (#362 review: nan/inf → дефолт)
import logging
import os
import re
import socket  # noqa: F401 — re-export для monkeypatch health.socket.getaddrinfo (health_probes._resolve_host)
import subprocess
import sys as _sys
import time  # noqa: F401 — re-export для monkeypatch health.time.sleep (health_codenv._codenv_unloaded_is_persistent)
import urllib.parse  # _bulk_target_or: строгий отбор URL bulk-цели (ревью #397)

import local_state  # noqa: F401 — re-export для monkeypatch health.local_state.* (health_probes/health_endpoint)
import diag_netprobe  # атрибуция деградации (leg_snapshots/diagnose_degradation) — top-level безопасен
import metrics_store
import throughput
import system_proxy_control
import privoxy_system
import proxy_routes
import proxy_policy
import sys_probe
import hot_routes  # bounded tail err-лога для диагноза crash-loop'а (_dashboard_check)

# Watchdog-launchagent запускает этот файл напрямую (`<python> health.py watchdog`, см.
# launchagents/com.srouter.watchdog.plist) — тогда исполняющийся модуль регистрируется в
# sys.modules как '__main__', НЕ 'health' (тот же эффект и у `python -m health`: runpy тоже
# исполняет модуль под именем '__main__'). health_probes.py ниже делает `import health as
# _health_facade` (циклический self-import для monkeypatch-совместимости, канон #158) — при
# запуске как __main__ Python не находит 'health' в sys.modules и заново импортирует/исполняет
# ЭТОТ ЖЕ файл под ключом 'health' — создаётся ВТОРОЙ, независимый объект модуля, у которого
# звёздный ре-экспорт (from health_probes import * ниже) ещё не связал имена (TUNNEL_TARGETS и
# т.п.) на момент обращения из health_probes._tunnel_up() → AttributeError. Регистрируем себя под
# именем 'health' ДО импорта health_probes — тогда его циклический `import health` находит ЭТОТ
# ЖЕ, уже строящийся модуль (как при обычном `import health`), а не запускает повторную
# инициализацию с нуля.
_sys.modules.setdefault("health", _sys.modules[__name__])

from health_constants import (_PROXY, DASHBOARD_ERR_LOG, DASHBOARD_PORT,  # noqa: F401 re-export
                              PRIVOXY_PORT, XRAY_PORT)
from health_probes import *  # noqa: F401,F403 re-export — probes/сеть/туннель/VPS (канон #158)
from health_claude import *  # noqa: F401,F403 re-export — Claude Code detection (канон #158)
from health_codex import *  # noqa: F401,F403 re-export — Codex detection/binaries/isolation (канон #158)
from health_codenv import *  # noqa: F401,F403 re-export — codenv/desktop/app-proxy (канон #158)
from health_devworkflow import *  # noqa: F401,F403 re-export — VSCode/gh/git dev-workflow (канон #158)
from health_endpoint import *  # noqa: F401,F403 re-export — ANTHROPIC_BASE_URL endpoint (канон #158)
from health_backups import *  # noqa: F401,F403 re-export — бэкап-слоты консистентность (#339 PR-3)

_log = logging.getLogger("srouter.health")

# Абсолютные пути: launchd/GUI PATH их не содержит (канон проекта).
OSASCRIPT = "/usr/bin/osascript"
LAUNCHCTL = "/bin/launchctl"

# #509: эпизод переживает перезагрузку. Keeper читает mtime того же файла.
WATCHDOG_STATE = Path.home() / "Library" / "Logs" / "srouter-watchdog.last"
WATCHDOG_NOTIFY_LOG = Path.home() / "Library" / "Logs" / "srouter-watchdog.notify.log"
WATCHDOG_LIFECYCLE_STATE = Path("/tmp/srouter-watchdog.launchd.json")
WATCHDOG_LIFECYCLE_LOG = Path.home() / "Library" / "Logs" / "srouter-watchdog.lifecycle.jsonl"
# Heartbeat-метрики туннеля (observe-only): {last_write, last_rotate} в /tmp — не переживает ребут и не должен (interval-троттлинг внутренний).
WATCHDOG_METRICS_STATE = Path("/tmp/srouter-watchdog.metrics.last.json")
# Audit-JSONL истории статуса (#315 п.2): событие при каждом изменении {status, failed} —
# ретроспективный анализ осцилляций ok↔degraded (диагностика #315 была слепа без него).
WATCHDOG_STATUS_LOG = Path.home() / "Library" / "Logs" / "srouter-watchdog.status.jsonl"
# Cooldown (сек) degraded-класса нотификаций — «деградировал»/«состав изменился» (#315 п.1/п.3):
# против спама от ok↔degraded-осцилляции PID-зависимых MIXED-чеков (каждые 1–7 мин по
# форензике #315). «упал»/«восстановлен» НЕ троттлятся (переходы статуса — редкие события).
# Env-параметризуемо (канон more-options-better): 0 — выключить троттлинг.
_DEGRADED_NOTIFY_COOLDOWN_DEFAULT_SEC = 900
_DEGRADED_NOTIFY_COOLDOWN_ENV = "SROUTER_WATCHDOG_DEGRADED_COOLDOWN"
# Down-пара «Упало/Восстановлено» (кампания 09-2026: при флапе VPS down↔ok каждые 20с
# давал ~93 пуша/24ч — пара ходила без всякого гейта).
_DOWN_NOTIFY_COOLDOWN_DEFAULT_SEC = 600
_DOWN_NOTIFY_COOLDOWN_ENV = "SROUTER_WATCHDOG_DOWN_COOLDOWN"

# #445 (инцидент 02.11): keeper watchdog'а — монитор монитора. «Watchdog умер тихо» из
# issue оказался misdiagnosis (метрики писались весь день; job state=exited — норма между
# тиками cron-джобы), но дыра реальна: при ПОСТОЯННОЙ смерти watchdog'а (битый деплой в
# главный чекаут — он и есть live-путь для launchd; апгрейд python framework; unload)
# никто не узнает. Keeper = второй launchd-cron (300с): heartbeat = mtime WATCHDOG_STATE
# (пишется каждым прогоном watchdog'а), push «Упало: watchdog» по канону пар #315/#380 —
# recovery только после прозвучавшего down, cooldown против флапа, sleep-guard (keeper сам
# не тикал во сне → смерть не доказана). Cron-канон self-heal: StartInterval=20 УЖЕ
# перезапускает упавший watchdog (тик ≤20с, эмпирия 02.11: crash-окна git-merge
# self-heal'ились за 1 тик); KeepAlive в plist НЕ добавлять — exit 1 на degraded-прогоне
# дал бы tight-loop check_all-спинов.
WATCHDOG_LABEL = "com.srouter.watchdog"
_CHATGPT_CHROMIUM_CHECK = "codex-app-proxy (ChatGPT.app Chromium system-proxy)"
_CHATGPT_WORKSPACE_CHECK = "ChatGPT.app (account/read)"
WATCHDOG_KEEPER_LABEL = "com.srouter.watchdog-keeper"
WATCHDOG_KEEPER_STATE = WATCHDOG_STATE.with_name("srouter-watchdog.keeper.json")
WATCHDOG_PLIST = Path.home() / "Library" / "LaunchAgents" / f"{WATCHDOG_LABEL}.plist"
WATCHDOG_KEEPER_PLIST = (Path.home() / "Library" / "LaunchAgents"
                         / f"{WATCHDOG_KEEPER_LABEL}.plist")
# Грация после собственного простоя keeper'а (сон/загрузка): heartbeat не старше пропуска
# keeper'а + 120с — смерть не доказана (после пробуждения тик watchdog'а догоняет).
_WATCHDOG_KEEPER_GRACE_SEC = 120
_WATCHDOG_HEARTBEAT_STALE_DEFAULT_SEC = 300
_WATCHDOG_HEARTBEAT_STALE_ENV = "SROUTER_WATCHDOG_HEARTBEAT_STALE"
_KEEPER_DOWN_COOLDOWN_DEFAULT_SEC = 900
_KEEPER_DOWN_COOLDOWN_ENV = "SROUTER_WATCHDOG_KEEPER_COOLDOWN"
# Doctor-чек keeper'а: молчание длиннее 5 пропущенных тиков (300с×5 + запас) при свежем
# watchdog-heartbeat (машина бодрая) = keeper мёртв.
_KEEPER_MAX_SILENCE_DEFAULT_SEC = 1800
_KEEPER_MAX_SILENCE_ENV = "SROUTER_WATCHDOG_KEEPER_MAX_SILENCE"

# #358 п.2: анти-флап гистерезис — смена состава пушится только после N проб подряд
# с одним и тем же новым составом (probe-интервал ~20с → окно ~40с при N=2). Фильтр на
# входе; cooldown (#326) остаётся верхней границей частоты поверх него. 1 = легаси.
_DEGRADED_CONFIRM_ENV = "SROUTER_WATCHDOG_DEGRADED_CONFIRM"
_DEGRADED_CONFIRM_DEFAULT = 2
# #362 п.2: per-driver флап-гейт туннеля — degraded только после M% фейлов в окне
# (metrics_store.WINDOW_SEC = 15м, тот же порог, что тренд-детектор дашборда — канон #341:
# два контура не расходятся), не единичного. 0 — гейт выключен (легаси: любой фейл = driver).
# fail-open: метрик нет (выключены/пусто) → гейт неприменим, драйвер считается как раньше.
_TUNNEL_FAIL_RATE_ENV = "SROUTER_WATCHDOG_TUNNEL_FAIL_RATE"
_TUNNEL_FAIL_RATE_DEFAULT = metrics_store.DEGRADE_FAILURE_RATE
# Атрибуция деградации: «почему тормозит» (Wi-Fi/провайдер/транзит/VPS/DPI) — заметка
# к деградационному пушу и doctor-выводу. Тяжёлый сбор (полный retention metrics-хвост
# + netprobe-хвост) — ТОЛЬКО в момент сборки пуша (cooldown 15м ограничивает сверху)
# и в doctor, НЕ на каждый тик и не в check_all (туда ходит /health дашборда).
_SEGMENT_NOTE_MAX = 120

# Ротация watchdog-журналов D2 (PR-4 #339, контракт §3 — дефолты «статус-jsonl: 14d/2MB»).
# Выключена по умолчанию — включение SROUTER_WATCHDOG_LOG_ROTATE=1 (граница согласия).
WATCHDOG_JOURNAL_RETENTION_DAYS = 14
WATCHDOG_JOURNAL_MAX_BYTES = 2 * 1024 * 1024
WATCHDOG_JOURNAL_ROTATE_ENV = "SROUTER_WATCHDOG_LOG_ROTATE"


def _tunnel_fail_rate_threshold():
    """Порог флап-гейта туннеля (#362 п.2) из env: clamp [0, 1], 0 — гейт выключен,
    мусор → дефолт (= DEGRADE_FAILURE_RATE тренд-детектора, 0.5). nan/inf — тоже мусор
    (не ValueError; после clamp nan/inf давали 1.0 — fail-open сильнее задуманного)."""
    raw = os.environ.get(_TUNNEL_FAIL_RATE_ENV)
    if raw is None:
        return _TUNNEL_FAIL_RATE_DEFAULT
    try:
        value = float(raw)
    except ValueError:
        return _TUNNEL_FAIL_RATE_DEFAULT
    if not math.isfinite(value):
        return _TUNNEL_FAIL_RATE_DEFAULT
    return max(0.0, min(1.0, value))


def _tunnel_window_stats(now=None, log_path=None):
    """Окно фейлов туннеля из metrics-JSONL (#362 п.2): {fails, samples, rate} | None.

    Bounded-хвост (read_timing_events, ≤120 строк) — вызывается из check_all ТОЛЬКО когда
    туннель-проба упала: healthy-тик не платит ничего (hot-path ~20с без новых проб).
    Окно = WINDOW_SEC (15м) — то же, что тренд-детектор дашборда. Нет данных → None
    (fail-open: гейт неприменим). Не бросает.
    """
    try:
        # Хвост обязан покрывать WINDOW_SEC при любом числе целей: за тик пишется событие
        # НА КАЖДУЮ (канарейки + extras), а 120 строк калибровали эпоху одной канарейки —
        # при дефолтных 9 целях хвост 120 строк ≈ 13.3 мин < окна 15м, при интервале 20с
        # гейт уходит в fail-open (PR #378, adversarial). Опции фейл-софт, пусто не бывает.
        max_lines = 120 * (1 + len(_metrics_probe_options()["metrics_targets"]))
        events = metrics_store.read_timing_events(hours=1, max_lines=max_lines,
                                                  log_path=log_path, now=now)
        # Мульти-таргет (2026-09-29): гейт считает только канарейку (+legacy None-события).
        # Фейл вендора (netflix) — не «туннель флапает»: OR-семантика пробы решает это,
        # гейт должен видеть ту же серию, что и проба решения.
        # #396 kind-guard (защита в глубину): reset/stalled bulk-класса и direct-события
        # не раздувает failure_rate флап-гейта, даже если их target совпадёт с канарейкой —
        # класс решает event_kind, не хост (регресс-тест tests/test_probe_classes.py).
        events = [e for e in events
                  if not isinstance(e, dict)
                  or (metrics_store.event_kind(e) == "tunnel"
                      and e.get("target") in (None, metrics_store.METRICS_CANARY_TARGET))]
        now_ts = metrics_store._now(now)
        window = []
        for event in events:
            try:
                age = now_ts - float(event.get("ts") or 0)
            except (TypeError, ValueError):
                continue
            if 0.0 <= age <= metrics_store.WINDOW_SEC:
                window.append(event)
        if not window:
            return None
        fails = sum(1 for e in window if e.get("status") != "ok")
        return {"fails": fails, "samples": len(window), "rate": fails / float(len(window))}
    except (OSError, ValueError, TypeError):
        return None


def _apply_tunnel_window_gate(tun_check):
    """Цифры окна в причине туннеля (#362 п.2), мутирует check. Вердикт НЕ меняет:
    гейт нотификаций живёт в notify-составе watchdog'а (_cmd_watchdog_locked) —
    cycle-review: /health и doctor обязаны видеть деградацию честно и сразу.

    Driver-фейл → detail дополняется цифрами окна («12/15 фейлов за 15м, rc=56 …») —
    класс отказа текущей пробы из её же timing (#326), без новых сетевых проб.
    Редкий фейл (rate < порога) честно помечается «ниже порога» в detail.
    """
    stats = _tunnel_window_stats()
    if stats is None:
        return
    # #362 review (тред 4): stats едут в чеке — notify-гейт (_cmd_watchdog_locked)
    # переиспользует их, без второго чтения хвоста metrics-JSONL на том же тике.
    tun_check["window_stats"] = stats
    # минуты окна — из константы, не литерал: смена WINDOW_SEC не должна врать в причине
    nums = f"{stats['fails']}/{stats['samples']} фейлов за {metrics_store.WINDOW_SEC // 60}м"
    threshold = _tunnel_fail_rate_threshold()
    if (stats["samples"] >= metrics_store.MIN_WINDOW_SAMPLES
            and stats["rate"] < threshold):
        tun_check["detail"] = (f"{tun_check['detail']} — {nums} ниже порога "
                               f"{threshold:.0%} (флап, наблюдаем)")
        return
    timing = tun_check.get("timing")
    suffix = nums
    if isinstance(timing, dict) and isinstance(timing.get("rc"), int):
        suffix += f", rc={timing['rc']}"
        err = timing.get("err")
        if isinstance(err, str) and err.strip():
            suffix += f" ({err.strip().splitlines()[0][:60]})"
    tun_check["detail"] = f"{tun_check['detail']} — {suffix}"


def _tunnel_parameter_note(now=None):
    """Заметка-атрибуция «сегмент: X — evidence» при деградации туннеля, None без данных.

    Тяжёлый сбор: полный retention metrics-хвоста (summarize: фазные ratios) +
    netprobe-хвост (leg_snapshots: RTT/loss по ногам) → diagnose_degradation. Вызывать
    ТОЛЬКО в момент сборки деградационного пуша и в doctor — не на каждый тик и не
    в check_all (см. комментарий у _SEGMENT_NOTE_MAX). Fail-open: любые проблемы
    данных → None (канон fail-soft, пуш уходит без заметки).
    """
    try:
        # Канареечная серия (мульти-таргет 2026-09-29): вендор-события не участвуют в
        # атрибуции деградации туннеля — тот же фильтр, что у flap-гейта.
        events = [e for e in metrics_store.read_timing_events(now=now)
                  if not isinstance(e, dict)
                  or (metrics_store.event_kind(e) == "tunnel"  # #396: direct-события того же хоста — не туннельная деградация
                      and e.get("target") in (None, metrics_store.METRICS_CANARY_TARGET))]
        summary = metrics_store.summarize(events)
        legs = diag_netprobe.leg_snapshots(now=now)
        diag = diag_netprobe.diagnose_degradation(summary, legs)
        if not diag:
            return None
        note = f"сегмент: {diag['suspect']} — {diag['evidence']}"
        return note[:_SEGMENT_NOTE_MAX]
    except (OSError, ValueError, TypeError):
        return None


def _network_known_check():
    """Известна ли текущая сеть в netname-мапе (SSID launchd скрывает — резолв по MAC шлюза).

    ok = обученное имя сети; warn = НОВАЯ необученная сеть + команда обучения;
    unknown = сети нет вообще (первичная причина уже в net_check). Известность —
    структурный флаг diag_netprobe.current_net_status(), не парсинг метки. Не бросает.
    """
    st = diag_netprobe.current_net_status()
    if st is None:
        return {"status": "unknown", "detail": "нет сети"}
    if not st["known"]:
        return {"status": "warn",
                "detail": f"НОВАЯ сеть {st['label']} — обучи: python3 diag_netprobe.py netname <имя>"}
    return {"status": "ok", "detail": st["label"]}


_CRASHLOG_FRESH_SEC = 900  # crash-loop KeepAlive переписывает err.log каждые ~10с; 15 мин — щедрый коридор


def _dashboard_check():
    """Порт дашборда + диагноз crash-loop'а по сигнатуре err.log (инцидент 2026-10-08).

    Порт мёртв, а хвост err.log содержит СВЕЖИЙ ModuleNotFoundError → демон запущен
    питоном без зависимостей пакета (классика: plist отрендерен /usr/bin/python3 без
    flask) — detail даёт ремонт (SROUTER_PYTHON / переустановку) и давность записи.
    Свежесть обязательна: launchd дописывает в StandardErrorPath годами (не ротирует
    ни stop, ни выгрузка plist) — старая сигнатура (осознанный stop с хвостом давнего
    инцидента) не evidence, иначе ложный диагноз утекает в форензику watchdog (#401).
    Crash-loop перезаписывает лог на каждой KeepAlive-попытке → true positive всегда
    свежий. Другая причина или лога нет — чек прежнего вида, без detail (не выдумываем
    диагноз, канон no-diagnosis-without-evidence). Не бросает (hot_routes._read_tail
    fail-soft).
    """
    chk = {"name": f"dashboard ({DASHBOARD_PORT})", "ok": _port_up(DASHBOARD_PORT), "info": True}
    if chk["ok"]:
        return chk
    text = "\n".join(hot_routes._read_tail(DASHBOARD_ERR_LOG, max_lines=40, max_bytes=8192))
    hit = re.search(r"No module named '([^']+)'", text)
    if not hit:
        return chk
    try:
        age_sec = max(0, int(time.time() - DASHBOARD_ERR_LOG.stat().st_mtime))
    except OSError:
        return chk
    if age_sec > _CRASHLOG_FRESH_SEC:
        return chk
    chk["detail"] = (f"демон crash-loop: python в plist без модуля '{hit.group(1)}' "
                     f"(запись {age_sec} сек назад) — ремонт: SROUTER_PYTHON=<python "
                     "с зависимостями> srouter install (или переустановить пакет)")
    return chk


def _watchdog_liveness_check():
    """#445: жив ли сам watchdog — heartbeat (mtime WATCHDOG_STATE) + launchd-форензика.

    «Молчание журнала» (status.jsonl пишет только переходы) перестаёт быть невидимым:
    doctor/health видят протухший heartbeat как симптом. Дешёвая happy-путь (exists+stat);
    subprocess (launchctl print) — только на failure-path (паттерн _dashboard_check).
    ok=False DRIVER только на ДОКАЗАННОЙ смерти: heartbeat протух сверх порога либо джоба
    выгружена из launchd. Остальное — info (машина без watchdog'а; файл удалён при живых
    тиках — первый тик перепишет) — не роняет вердикт (канон #329 «легитимная
    конфигурация», machine-independence тестов).
    """
    now = time.time()
    if not WATCHDOG_PLIST.exists():
        return {"id": "watchdog", "name": "watchdog (heartbeat)", "ok": True, "info": True,
                "detail": "watchdog не установлен (srouter install поставит)"}
    age = _heartbeat_age_sec(WATCHDOG_STATE, now)
    stale = _watchdog_heartbeat_stale_sec()
    if age is None:
        snap = _launchd_job_snapshot(WATCHDOG_LABEL)
        if not snap.get("loaded"):
            return {"id": "watchdog", "name": "watchdog (heartbeat)", "ok": False,
                    "detail": "watchdog-плит есть, но джоба не загружена в launchd — "
                              "машина слепа; ремонт: srouter install"}
        return {"id": "watchdog", "name": "watchdog (heartbeat)", "ok": True, "info": True,
                "detail": "heartbeat-файла нет (первый тик ≤20с или файл удалён — "
                          "джоба тикает, runs=" + str(snap.get("runs")) + ")"}
    if age > stale:
        return {"id": "watchdog", "name": "watchdog (heartbeat)", "ok": False,
                "detail": f"heartbeat устарел на {int(age)}с (> {stale}с) — watchdog не "
                          "тикает (crash-loop/завис/unload); ремонт: launchctl kickstart "
                          f"-k gui/{os.getuid()}/{WATCHDOG_LABEL}, диагностика: srouter doctor"}
    return {"id": "watchdog", "name": f"watchdog (heartbeat {int(age)}с назад)",
            "ok": True, "info": True, "detail": f"heartbeat свежий ({int(age)}с)"}


def _watchdog_keeper_liveness_check():
    """#445: жив ли keeper (монитор монитора). Driver ТОЛЬКО при свежем watchdog-heartbeat
    (машина заведомо бодрая): оба heartbeat старые → машина спала/не тикала, keeper не
    доказанно мёртв (sleep-guard, симметрично вердикту keeper'а) — info."""
    now = time.time()
    if not WATCHDOG_KEEPER_PLIST.exists():
        return {"id": "watchdog-keeper", "name": "watchdog-keeper (heartbeat)", "ok": True,
                "info": True,
                "detail": "keeper не установлен — пуш при потере heartbeat watchdog'а "
                          "недоступен (srouter install поставит)"}
    kage = _heartbeat_age_sec(WATCHDOG_KEEPER_STATE, now)
    if kage is None:
        return {"id": "watchdog-keeper", "name": "watchdog-keeper (heartbeat)", "ok": True,
                "info": True, "detail": "keeper ещё не тикал (первый тик ≤5 мин)"}
    silence = _keeper_max_silence_sec()
    if kage > silence:
        hb_age = _heartbeat_age_sec(WATCHDOG_STATE, now)
        if hb_age is not None and hb_age <= _watchdog_heartbeat_stale_sec():
            return {"id": "watchdog-keeper", "name": "watchdog-keeper (heartbeat)",
                    "ok": False,
                    "detail": f"keeper молчит {int(kage)}с (> {silence}с) при свежем "
                              "watchdog-heartbeat — монитор монитора мёртв; ремонт: "
                              "srouter install"}
        return {"id": "watchdog-keeper", "name": "watchdog-keeper (heartbeat)", "ok": True,
                "info": True,
                "detail": f"keeper молчит {int(kage)}с, но watchdog-heartbeat тоже стар — "
                          "машина спала/не тикала, ложной тревоги нет"}
    return {"id": "watchdog-keeper",
            "name": f"watchdog-keeper (heartbeat {int(kage)}с назад)",
            "ok": True, "info": True, "detail": f"keeper heartbeat свежий ({int(kage)}с)"}


def _vpn_socks_note():
    """#470: сохранённый SOCKS именных служб (networksetup) vs эффективный снимок scutil при
    default route через VPN. Пусто — расхождения нет либо проверка неприменима (не VPN, службы
    не посеяны, networksetup не ответил); иначе текст подсказки. Doctor и watchdog при VPN: route +
    networksetup + scutil — реальные subprocess, мокается в check_all-тестах (гвард #271)."""
    configured = system_proxy_control.status(runner=sys_probe.run)
    return system_proxy_control.vpn_socks_note(configured, runner=sys_probe.run)


@proxy_routes.audit_session()
def check_all(*, active_claude=False, policy_path=None):
    """Все проверки стека. {status: ok|degraded|down, checks: [{name, ok, detail?, info?}]}.

    status: ok (всё живо) / degraded (часть жива) / down (всё мертво). Не бросает.
    claude-proxy check имеет смысл только когда CC запущен: если unknown (CC не работает) — он
    добавляется в checks как info (не driver), чтобы не ронять вердикт без причины.
    """
    proxy_routes.select_policy(policy_path)
    checks = []
    checks.append({"name": f"privoxy ({PRIVOXY_PORT})", "ok": _port_up(PRIVOXY_PORT)})
    xray_up = _port_up(XRAY_PORT)
    checks.append({"name": f"xray ({XRAY_PORT})", "ok": xray_up})
    owned = system_proxy_control.owned_route_check()
    if owned:
        checks.append(owned)
    dashboard = _dashboard_check()
    if not dashboard["ok"]:
        dashboard.setdefault("detail", "панель недоступна")
    checks.append(dashboard)
    # #445: жив ли сам монитор — doctor/health видят молчание watchdog'а как симптом
    # (driver только на доказанной смерти; на здоровых машинах info — агрегацию не трогает).
    checks.append(_watchdog_liveness_check())
    checks.append(_watchdog_keeper_liveness_check())
    options = _metrics_probe_options(policy_path) if policy_path else _metrics_probe_options()
    targets = options["metrics_targets"]
    tun_ok, tun_detail, tun_vendor_outage, tun_timings = _tunnel_up(extra_targets=targets)
    # #207: vendor outage (оба вендора HTTP 5xx = канал жив, вендоры лежат) структурно помечаем
    # в check["category"] (как vps_check["info"] / lp_check["info"] ниже) — _print_report читает
    # поле, а не парсит detail-строку. Каскад #201: ...→сеть→VPS→туннель→vendor outage. При vendor
    # outage туннель driver-down, но VPS/local-proxy чеки ниже остаются info (они живы).
    # tun_timings — разложения времени тех же curl-запросов (connect/tls/ttfb/total) по ВСЕМ
    # целям мульти-таргетной пробы: consumer (heartbeat-метрики) пишет их, не делая доп.
    # сетевых запросов. "timing" — первая (канареечная) запись: стабильная серия для
    # window_stats-rc и легаси-потребителей.
    # id — структурный ключ чека (как category ниже): consumer'ы находят туннель по нему,
    # а не по префиксу человекочитаемого name (канон loose-validator-recurring-leak:
    # переименование строки не должно тихо гасить потребителя).
    tun_first = tun_timings[0] if isinstance(tun_timings, list) and tun_timings else tun_timings
    tun_check = {"id": "tunnel", "name": "туннель (api.anthropic.com через прокси)", "ok": tun_ok,
                 "detail": tun_detail, "timing": tun_first, "timings": tun_timings}
    if tun_vendor_outage:
        tun_check["category"] = "vendor-outage"
    elif not tun_ok:
        # #362 п.2: цифры окна в причине + per-driver флап-гейт (единичный фейл — не деградация).
        # Только для не-vendor провалов: vendor outage (#207) — событие вендора, не флап канала.
        _apply_tunnel_window_gate(tun_check)
    checks.append(tun_check)
    if active_claude:
        import health_paths
        checks.extend(health_paths.service_checks(targets, TUNNEL_TARGETS, tun_timings, _PROXY))
        checks.extend(health_paths.path_checks(policy_path, _XRAY_CONFIG_PATH, list(TUNNEL_TARGETS) + targets))
    # #203: активный сетевой интерфейс/маршрут — ПЕРВЫЙ чек каскада (нет сети → VPS → локальный
    # прокси → ...). Эпик #201 ситуация 1: doctor не различал «нет сети» (Wi-Fi/eth выкл, нет
    # default route) от «VPS мёртв» — TCP-probe VPS при мёртвой сети тоже timeout → ложный диагноз.
    # _network_interface_up ПЕРЕД VPS-probe перехватывает «нет сети» и даёт точную причину. DRIVER
    # только когда сети НЕТ (up=False): это совсем другая причина, чем «VPS мёртв» — подключи интернет.
    # up=True → info-only (картина, не роняет вердикт, как endpoint-override/versions). Каскад:
    # нет сети подавляет VPS-чек (info, не нагромождает «VPS мёртв» поверх «нет сети»). Канон:
    # verify-dont-guess (прямая причина), srouter-critical-infra-24-7 (точный диагноз = быстрая починка).
    net = _network_interface_up()
    net_check = {"name": "сеть (default route / активный интерфейс)",
                 "ok": net["up"], "detail": net["detail"]}
    if net["up"]:
        net_check["info"] = True  # сеть есть — не driver (как endpoint-override)
    checks.append(net_check)
    # Неизвестная сеть (SSID launchd всегда <redacted>): current_net_status() резолвит по MAC
    # шлюза из netname-мапы; сеть не обучена → НОВАЯ необученная. info-only ВСЕГДА: неизвестная
    # сеть — не сбой стека (канон #329 «легитимная конфигурация»), но метрики инцидентов идут
    # под безымянной gw:-меткой. gate под active_claude (doctor-only): резолвер = 3 subprocess
    # (arp/ipconfig), не для лёгкого /health/watchdog — тот же паттерн, что GFW/direct-first.
    if active_claude:
        nk = _network_known_check()
        if nk["status"] != "unknown":
            nk_check = {"name": "известность сети (netname-мапа)",
                        "ok": nk["status"] == "ok", "info": True, "detail": nk["detail"]}
            checks.append(nk_check)
    # #205: DNS-резолв — ВТОРОЙ чек каскада (после «нет сети» #203, ПЕРЕД VPS-probe #196). Эпик #201
    # ситуация 4: сломанный DNS (упал dnsmasq/resolver) → _upstream_vps_reachable ложно «VPS мёртв»
    # (port_open сам резолвит hostname → gaierror → unreachable). _dns_up ПЕРЕД VPS-probe перехватывает:
    # DNS не резолвит → точная причина «проверь резолвер», VPS-чек подавляется (info, не нагромождает
    # «VPS мёртв» поверх «DNS сломан»). DRIVER только когда DNS НЕ резолвит (up=False). up=True →
    # info-only (картина, не роняет вердикт, как net-up/endpoint-override). Каскад: нет сети
    # подавляет DNS (бессмысленно резолвить без сети), DNS подавляет VPS (gaierror ≠ VPS-смерть).
    # Канон: verify-dont-guess (прямая причина — resolve-ошибка), probe-semantics-from-primary-source.
    dns = _dns_up()
    dns_check = {"name": "DNS (резолв тестового домена)",
                 "ok": dns["up"], "detail": dns["detail"]}
    if dns["up"] or not net["up"]:
        # DNS работает → info-only (картина). НЕТ СЕТИ → тоже info (подавлен): резолв без сети
        # бессмысленен, первичная причина уже «нет сети» (net_check driver) — не нагромождаем
        # «DNS сломан» поверх «нет сети» (канон каскада #203→#205, как VPS-чек подавляется нет-сети).
        dns_check["info"] = True
    checks.append(dns_check)
    # #194: прямой TCP-probe до upstream VPS endpoint (минуя прокси). Различение «VPS мёртв» vs
    # «локальный прокси упал» — оба дают connection-failed через прокси, но прямой TCP доказывает
    # состояние VPS. DRIVER только когда СЕТЬ ЕСТЬ И DNS РЕЗОЛВИТ И туннель fail И VPS down
    # (гарантирует DOWN — VPS-смерть = critical-infra #194, не DEGRADED). VPS ok при туннель-fail → info «проблема в локальном
    # прокси, VPS жив» (туннель-чек уже driver). Туннель ok → info (VPS-доступность не релевантна).
    # placeholder TEST-NET / нет узла → info (картина, не сбой). Канон: verify-don't-guess.
    vps = _upstream_vps_reachable()
    vps_check = {"name": "upstream VPS (TCP-коннект до endpoint, минуя прокси)",
                 "ok": vps["status"] == "ok", "info": True, "detail": vps["detail"]}
    if net["up"] and dns["up"] and not tun_ok and vps["status"] == "down":
        # VPS мёртв + туннель fail + сеть есть + DNS работает → driver: усиливаем до DOWN.
        vps_check["ok"] = False
        vps_check["info"] = False
    checks.append(vps_check)
    # Инцидент 2026-10-08: `tunnel_code_up` сознательно считает 403 «живым каналом», из-за
    # чего регион-блок exit'а читался как «туннель ok», а диагноз увёл на VPS. Годность
    # выхода для Anthropic — отдельный info-only чек (401 = exit годен; 403 = регион/бан;
    # cf-mitigated: challenge = проба недостоверна). unknown не печатаем — живость канала
    # уже сказали туннель/порты. gate под active_claude: сетевой curl (как GFW per-domain).
    if active_claude:
        ax = _anthropic_exit_check()
        if ax["status"] != "unknown":
            checks.append({"name": "anthropic-exit (годность выхода для API)",
                           "ok": ax["status"] == "ok", "info": True, "detail": ax["detail"]})
    # Свежесть конфига xray vs процесса (2 дешёвых локальных subprocess, без сети — без gate):
    # конфиг новее процесса = рестарт не применён, боевой процесс живёт по старым маршрутам
    # (инцидент 2026-10-08: whitelist на диске, процесс гонял всё direct — никто не видел).
    fr = _xray_config_freshness_check()
    if fr["status"] != "unknown":
        checks.append({"name": "xray-config-freshness (конфиг vs процесс)",
                       "ok": fr["status"] == "ok", "info": True, "detail": fr["detail"]})
    # #204: локальный прокси (privoxy/xray) service-status — различение «локальный прокси упал»
    # (#201 ситуация 3) от «VPS мёртв» (#194) / «туннель сломан». _port_up чеки выше (privoxy/xray)
    # уже driver по TCP-listen; этот чек добавляет ЯВНЫЙ signal (зомби: port-open + service
    # not-running — orphan держит порт, launchd-сервис упал). DRIVER когда туннель fail (проблема
    # актуальна); туннель ok → info-only (порты живы, сервис-статус не роняет вердикт когда канал и
    # так работает). Канон: verify-don't-guess — service-status launchctl print, не brew services info
    # (последний слеп к protected privoxy system-daemon → ложный зомби на нормальной установке).
    lp = _local_proxy_up()
    lp_check = {"name": "локальный прокси (privoxy/xray service-status)",
                "ok": lp["status"] == "ok", "detail": lp["detail"]}
    if lp.get("xray_hint"):
        lp_check["xray_hint"] = lp["xray_hint"]
    if tun_ok:
        # туннель жив → сервис-статус не driver (порт-чеки выше уже валидны). Зомби при живом канале
        # — картина (например orphan на старом порту), не сбой: показываем в detail, не роняем.
        lp_check["info"] = True
    elif lp["status"] == "down" and vps["status"] == "ok":
        # туннель fail + VPS жив + локальный прокси down → ТОЧНАЯ причина: прокси упал, не VPS.
        # Усиливаем до driver-down (ситуация #3 #201). VPS жив (#194) исключает upstream-смерть.
        lp_check["ok"] = False
    elif lp["status"] == "down":
        # туннель fail + прокси down, но VPS статус не ok (info/down/placeholder) — прокси-down
        # всё равно driver (туннель fail уже driver выше; этот чек объясняет причину локально).
        lp_check["ok"] = False
    checks.append(lp_check)
    # #341: грань режима регистрации privoxy (protected vs brew). Прокси жив через вторую
    # легитимную регистрацию — это НЕ «зомби» и не сбой стека: отдельный info-only чек
    # (канон #329 — probe распознаёт легитимную альтернативную конфигурацию; warn-текст
    # объясняет, почему рестарт выбранного режима поверх живой альтернативы опасен).
    if lp.get("facets"):
        # ok=False (грань по построению — warn: выбранный режим не Running / crash-loop), но
        # info-only: не driver (канал в моменте работает). Захардкоженный ok=True рендерил бы
        # ✅ поверх предупреждающего текста — тот же класс, что #225.
        checks.append({"name": "локальный прокси (режим регистрации)",
                       "ok": False, "info": True, "detail": "; ".join(lp["facets"])})
    # #330: persists-across-boot — грань launchd-регистрации локального прокси. Орфан с живым
    # портом, но без регистрации (plist отсутствует / job не загружен), выглядел healthy до
    # ближайшего ребута (инцидент 2026-09-03: после ребута privoxy не поднялся, туннель лёг).
    # Info-only ВСЕГДА (паттерн codex-isolation probe «PF kill-switch не установлен — по
    # выбору»): warn «порт жив, но после перезагрузки не поднимется» требует внимания, но
    # не роняет вердикт — канал в моменте работает.
    bp = _local_proxy_boot_persistence()
    checks.append({"name": "локальный прокси (persists-across-boot)",
                   "ok": bp["status"] == "ok", "info": True, "detail": bp["detail"]})
    # #339 PR-3: бэкап-слоты консистентны (сирота-sidecar / stale-pointer / orphaned /
    # накопление / смешение слотов). Info-only ВСЕГДА (как persists-across-boot выше):
    # бэкап-слоты не влияют на канал в моменте, но warn требует внимания оператора —
    # «нашёл/ожидал» в detail, ничего не удаляем и не чиним сами.
    bs = _backup_slots_probe()
    checks.append({"name": "бэкап-слоты (консистентность)",
                   "ok": bs["status"] != "warn", "info": True, "detail": bs["detail"]})
    # Claude Code РЕАЛЬНО использует прокси? runtime (lsof), не файл. unknown (CC не запущен) →
    # info-only, не driver: проверять «CC юзает прокси» бессмысленно, если CC не работает.
    cp = _claude_proxy_probe()
    cp_check = {"name": "claude-proxy (HTTPS_PROXY для CLI)",
                "ok": cp["status"] == "ok", "detail": cp["detail"]}
    if cp["status"] == "unknown" or cp.get("overridden"):
        # #329/#335 + #362 п.1: override-гейт применён в статусном/нотификационном пути
        # (раньше был только в doctor-грани — класс #341 «два контура противоречат»).
        # При endpoint-override в NO_PROXY проба неприменима: прямой ход by design (#329)
        # ИЛИ дивергенция exec-env неверифицируема — files побеждают exec-env при старте
        # (#337, unknown с форензикой) — в обоих случаях observe-статус (info):
        # НЕ входит в failed/degraded-состав и не пушится watchdog'ом (спам ~15 пушей/день
        # #362). Doctor по-прежнему показывает detail с форензикой. Флаг overridden несёт
        # сам probe — повторного чтения конфига в hot path нет.
        cp_check["info"] = True  # не участвует в агрегации (drivers ниже фильтруют info)
    checks.append(cp_check)
    # Issue #331: консистентность прокси-env — SOCKS-плечо (ALL_PROXY/all_proxy из launchctl
    # gui-домена) не нейтрализовано при managed CC-прокси → warn DRIVER degraded: pip/requests
    # в сессиях CC падают (TypeError PoolKey). unknown (битый settings.json / чужой прокси /
    # claude_proxy недоступен) — info-only, как claude-proxy (fail-closed, не роняет вердикт).
    pe = _proxy_env_consistency()
    pe_check = {"name": "proxy-env (консистентность ALL_PROXY)",
                "ok": pe["status"] == "ok", "detail": pe["detail"]}
    if pe["status"] == "unknown":
        pe_check["info"] = True
    checks.append(pe_check)
    # Issue #340: residual-SOCKS в launchctl gui-домене (источник #331, не закрытый нейтрализацией
    # settings.json). warn = driver degraded (реально ломает pip во всех GUI-терминалах); unknown
    # (gui не верифицируем / чужой socks) — info-only, как claude-proxy.
    gsr = _gui_socks_residual_check()
    gsr_check = {"name": "proxy-env (launchctl gui-источник)",
                 "ok": gsr["status"] == "ok", "detail": gsr["detail"]}
    if gsr["status"] == "unknown":
        gsr_check["info"] = True
    checks.append(gsr_check)
    active = None
    if active_claude:
        active = _claude_transport_probe()
        active_check = {"name": "Claude Code transport (real CLI)",
                        "ok": active["status"] == "ok", "detail": active["detail"]}
        if active["status"] == "unknown":
            active_check["info"] = True
        checks.append(active_check)
    # endpoint-override (#129): info-only ВСЕГДА (как endpoint-xray-sync/vscode-proxy/gh-direct
    # ниже) — «стандартный endpoint» это картина, не сигнал живости прокси/сети. #225: eo_check
    # раньше был driver с ok захардкоженным в True (никогда не False) — единственный вечно-живой
    # driver держал вердикт на degraded, даже когда все реальные driver-чеки (порты/туннель/прокси)
    # мертвы. status у _endpoint_override_check() — только ok/info (никогда down/warn), значит он
    # органически не может сигналить о сбое стека — driver-роль была ошибкой агрегации.
    # ok отражает СТАТУС чека, а не «не роняй вердикт» (роль info): status=info у этого чека
    # означает WARN (override уводит CC мимо туннеля, #129) — захардкоженный ok=True выдавал его
    # за подтверждённое здоровье. Раньше это скрывала info-ветка рендера; ok-first её убрал.
    eo = _endpoint_override_check()
    eo_check = {"name": "endpoint (ANTHROPIC_BASE_URL)", "ok": eo["status"] == "ok",
                "info": True, "detail": eo["detail"]}
    checks.append(eo_check)
    # endpoint-xray sync (#200): рассинхрон active_node (local.json) ↔ рабочий xray config.
    # info-only ВСЕГДА (как endpoint-override) — картина для диагностики + подсказка `srouter sync`,
    # не сбой стека (прокси может работать через реальный xray, пока local.json — placeholder).
    # warn (рассинхрон) показываем в detail, но НЕ driver: apply-защита (#200 в install_lib) —
    # настоящая fail-closed граница от перезаписи; doctor лишь подсвечивает расхождение.
    exs = _endpoint_xray_sync_check()
    exs_check = {"name": "endpoint (local.json ↔ xray sync)", "ok": exs["status"] == "ok",
                 "info": True, "detail": exs["detail"]}
    checks.append(exs_check)
    # Desktop App proxy (#134): SOCKS5 в launchctl = broken Desktop App; warn = CLI/Desktop
    # расхождение (driver degraded — реальный сигнал несоответствия, не info-only).
    dp = _desktop_proxy_check()
    dp_check = {"name": "desktop proxy (launchctl)", "ok": dp["status"] == "ok", "detail": dp["detail"]}
    # unknown (launchctl пуст) ИЛИ info (codenv SOCKS5 — намеренный tradeoff #189, не инцидент #127)
    # → info-only, не driver (не роняет вердикт на нормальной установке с codenv).
    if dp["status"] in ("unknown", "info"):
        dp_check["info"] = True
    checks.append(dp_check)
    cx = _codex_proxy_probe()
    ap = _codex_app_proxy_check()
    acp = _codex_app_chromium_proxy_check()
    cap = _claude_app_proxy_check()
    for name, result in (
        ("codex-proxy (маршрут TUI)", cx),
        ("codex-app-proxy (ChatGPT.app gui-env SOCKS5)", ap),
        (_CHATGPT_CHROMIUM_CHECK, acp),
        ("claude-app-proxy (Claude.app маршрут)", cap),
    ):
        route_check = {"name": name, "ok": result["status"] == "ok", "detail": result["detail"]}
        # unknown — fail-closed info (#362); known_limitation — задокументированный
        # app-internal микс Claude.app: info-only, вечный driver на рабочей wrapper-машине
        # глушит 503-канал (ревью #404, прецедент _codex_isolation_check).
        if result["status"] == "unknown" or result.get("known_limitation"):
            route_check["info"] = True
        if result.get("source") == "wifi-socks-off" and xray_up and net["up"] and dns["up"]:
            route_check["wifi_socks_off"] = True
        checks.append(route_check)
    # Семейство ~/bin-wrapper'ов (инцидент-класс 2026-10-07): file-evidence — симлинки в
    # чужие репы / unmarked / отсутствующие ловятся здесь, ДО первого течения App.
    # warn — degraded; unknown (app не установлен — install сам откажется ставить wrapper /
    # источники чека недоступны) — info-only, как соседние App-чеки (ревью #405).
    gw = _gui_wrappers_check()
    gw_check = {"name": "gui-wrappers (семейство ~/bin)",
                "ok": gw["status"] == "ok", "detail": gw["detail"]}
    if gw["status"] == "unknown":
        gw_check["info"] = True
    elif gw["status"] == "warn":
        gw_check["ok"] = False
    checks.append(gw_check)
    # codenv launchd-job (#250): job загружен, но падает (exit != 0) / осиротел (plist удалён) /
    # указывает на несуществующий путь → down DRIVER. Реальный инцидент: 1419 падений подряд в
    # тишине — doctor читал plist-артефакт, а не состояние job'а. Без codenv Codex после ребута
    # идёт напрямую за GFW (fail-closed-proxy-down) → это настоящий сбой стека, не info-шёпот.
    # ok (здоровый job) — обычный ✅ БЕЗ info-флага: подтверждённо здоров ≠ «не смогли проверить».
    # (Исторически PR #262 выбрал ok ещё и потому, что _print_report красил ЛЮБОЙ info-чек жёлтым;
    # тот баг рендера исправлен — ok читается первым — но выбор верен по существу, а не как обход.)
    # unknown (job не загружен — codenv опционален / launchctl недоступен / exit-код неизвестен) —
    # info-only: не роняет вердикт, но и не притворяется подтверждённо здоровым.
    cj = _codenv_job_check()
    # ok == «проверено и прошло» (только status ok), НЕ «не down»: unknown — это «не смогли
    # проверить», и ok=True выдавал его за здоровье (✅ «состояние не определено» — fail-open).
    # info=True держит его вне агрегации вердикта — обе оси остаются независимыми.
    cj_check = {"name": "codenv LaunchAgent (job launchd)",
                "ok": cj["status"] == "ok", "detail": cj["detail"]}
    if cj["status"] == "unknown":
        cj_check["info"] = True
    checks.append(cj_check)
    # VSCode scoped SOCKS5 (#185): codex-расширение openai.chatgpt через http.proxy. info-only ВСЕГДА
    # (как endpoint-override) — VSCode может быть не установлен, srouter-stack от этого не падает.
    # down (http.proxy=privoxy/чужой — рвёт WS) показываем в detail, но НЕ driver: это scoped-диагностика
    # одного клиента (codex-расширение), не общий вердикт стека. Runtime-маршрут codex ловит cx_check выше.
    vp = _vscode_proxy_check()
    vp_check = {"name": "codex vscode-proxy (http.proxy)",
                "ok": vp["status"] == "ok", "info": True, "detail": vp["detail"]}
    checks.append(vp_check)
    # gh/git VPS-независимый dev-workflow (#199): github доступен напрямую через gh (Go-стек обходит
    # GFW TLS); scoped git-proxy → privoxy делает git pull/push VPS-зависимым. info-only ВСЕГДА (как
    # endpoint-override) — это образовательная подсказка для dev-workflow, не сбой стека: warn
    # (git-proxy ВКЛ) подсказывает env -u, не роняя вердикт. Лёгкий чек (git config --get, как git_proxy).
    gh = _github_direct_check()
    gh_check = {"name": "gh/git direct (github env -u)",
                "ok": gh["status"] == "ok", "info": True, "detail": gh["detail"]}
    checks.append(gh_check)
    # Инцидент 2026-10-10: пропажа urlmatch-ключа github-proxy + env HTTPS_PROXY перехватили
    # git в privoxy — push умер вместе с privoxy, а doctor молчал (gh/git direct — info-only).
    # Этот чек — driver (НЕ info при down): самовольное переключение маршрута git = сломанный
    # push, fail-closed (GFW режет прямой LibreSSL-TLS к github, verify #199).
    gpr = _git_proxy_route_check()
    gpr_check = {"name": "git github-proxy (socks5h xray)",
                 "ok": gpr["status"] == "ok", "detail": gpr["detail"]}
    if gpr["status"] != "down":
        gpr_check["info"] = True
    checks.append(gpr_check)
    # SSH-маршрут (#438): port 22 → туннель в xray + клиентский ProxyCommand/ServerAlive.
    # info-only ВСЕГДА (как gh/git direct): пользовательский ssh-конфиг не часть srouter-стека,
    # отсутствие правила/дефолтов — подсказка `srouter ssh route on` / `srouter ssh setup`,
    # не сбой стека (roadmap: observe → manual action).
    ssh_t = _ssh_tunnel_check()
    ssh_check = {"name": "ssh tunnel (port 22 + ProxyCommand)",
                 "ok": ssh_t["status"] == "ok", "info": True, "detail": ssh_t["detail"]}
    checks.append(ssh_check)
    # Установленные codex/claude-code binary на диске (#145): инвентаризация, info-only ВСЕГДА
    # (несколько версий — ранний сигнал конфликта #135, не сбой стека). unknown (ничего не установлено)
    # тоже info — не роняет вердикт. Doctor показывает картину, не угадывает.
    # cycle-review round 1: disk inventory запускает npm/brew/which/<binary> --version — НЕ лёгкий,
    # выполняет arbitrary PATH-discovered binaries. check_all шарится между doctor (active_claude=True),
    # /health (dashboard.py:990 «Мгновенный, лёгкий») и watchdog (раз в ~20с). Инвентаризация —
    # ТОЛЬКО doctor-путь, иначе лёгкий healthcheck получит DoS-поверхность + overhead.
    if active_claude:
        note = _vpn_socks_note()
        if note:
            checks.append({"name": "macOS SOCKS (VPN)", "ok": False, "info": True, "detail": note})
        # #143 runtime env живого CC: детект ANTHROPIC_BASE_URL/DEFAULT_*_MODEL override + stale-process
        # (живой CC держит override после сброса настроек — файлы doctor слепы). info-only (как
        # endpoint-override) — картина для диагностики (#143 п.1+4), НЕ driver. Под active_claude gate:
        # ps eww по живым PID + чтение env = overhead/поверхность, не для лёгкого /health/watchdog.
        rmo = _runtime_model_override_check()
        # info-only БЕЗУСЛОВНО (как _installed_versions_check/_privoxy_log_observability_check ниже):
        # диагностика подмены модели — картина, не сбой стека; ни ok, ни info, ни unknown не driver.
        rmo_check = {"name": "runtime env (ANTHROPIC_* живого CC)",
                     "ok": rmo["status"] == "ok", "info": True, "detail": rmo["detail"]}
        checks.append(rmo_check)
        iv = _installed_versions_check()
        iv_check = {"name": "версии (codex/claude-code на диске)",
                    "ok": iv["status"] == "ok", "info": True, "detail": iv["detail"]}
        checks.append(iv_check)
        # Privoxy-log observability (#152): молчалив ли privoxy? debug включён? logfile пишет?
        # info-only (не driver) — картина для диагностики флапа к github через 8118; WARN в detail.
        plo = _privoxy_log_observability_check()
        plo_check = {"name": "privoxy-log (observability)",
                     "ok": plo["status"] == "ok", "info": True, "detail": plo["detail"]}
        checks.append(plo_check)
        # PF codex kill-switch (#186): info-only ВСЕГДА (не driver) — незамкнутая граница на
        # нормальных установках (codex под user-UID 501, sudo -u = follow-up) — НЕ роняет вердикт
        # (избегаем шума как PR #135). ok только при реальном процессе под UID 503.
        # gate под active_claude (doctor-only): dscl + ps = overhead/поверхность, не для лёгкого
        # /health/watchdog (как _installed_versions_check / _runtime_model_override_check).
        ci = _codex_isolation_check()
        ci_check = {"name": "codex-isolation (PF kill-switch)",
                    "ok": ci["status"] == "ok", "detail": ci["detail"]}
        if ci["status"] == "info":
            ci_check["info"] = True
        checks.append(ci_check)
        # #206 GFW per-domain: github режется GFW избирательно (z.ai проходит напрямую) — различение
        # от «VPS мёртв»/«туннель fail». info-only ВСЕГДА (как _github_direct_check) — картина для
        # конкретного домена, не сбой стека: режется → подсказка «нужен прокси/VPS для домена», не
        # роняет вердикт. gate под active_claude (doctor-only): _direct_domain_probe делает прямой
        # curl к github/z.ai = сетевой overhead/поверхность, не для лёгкого /health/watchdog (как
        # _installed_versions_check/_codex_isolation_check). Каскад #201: ...→VPS→прокси→GFW per-domain.
        gfw = _gfw_domain_check()
        # category несёт НАСТОЯЩИЙ статус пробы (канон vendor-outage у туннеля, #207): ok=False
        # означает лишь «не подтверждено здоровым» и покрывает И gfw, И info («контрольный домен
        # недоступен — тест неприменим»). Совет «GFW режет домен» верен ТОЛЬКО для gfw, поэтому
        # _print_report гейтится на category, а не восстанавливает статус из перегруженного ok.
        gfw_check = {"name": "GFW per-domain (github vs z.ai прямой curl)",
                     "ok": gfw["status"] == "ok", "info": True, "detail": gfw["detail"]}
        if gfw["status"] == "gfw":
            gfw_check["category"] = "gfw"
        checks.append(gfw_check)
        # #418: туннель-доставка — GFW-канарейка (github) ЧЕРЕЗ прокси. Канарейки _tunnel_up
        # (anthropic/openai) доступны и напрямую → их 403-«жив» не различает «выход через VPS»
        # от «xray шлёт всё direct» (инцидент 2026-10-11: adopted-конфиг терял whitelist —
        # доктор зеленел при полностью обойдённом туннеле). github напрямую резан (gfw-чек выше)
        # → живость через прокси доказывает доставку, смерть при живых канарейках — driver.
        # Каскад: мёртвый tun_ok уже driver → доставка info (не дублируем причину).
        td = _tunnel_delivery_check(gfw.get("status"))
        td_check = {"name": "туннель-доставка (github через прокси)",
                    "ok": td["status"] == "ok", "detail": td["detail"], "info": True}
        if td["status"] == "down" and tun_ok:
            td_check["ok"] = False
            td_check["info"] = False
        checks.append(td_check)
        # github-direct (эксперимент 2026-10-11): куда сейчас ходит github — info-only
        # картина (read-only чтение конфига, дёшево — как xray-config-freshness, без gate).
        # #427: имя _github_direct_split_check — раньше это был health_probes._github_direct_check,
        # и health_devworkflow (импорт ниже) перетирал биндинг: строка показывала текст чека
        # «gh/git direct» вместо пути github. Гвард — tests/test_health_star_shadowing.py.
        gd = _github_direct_split_check()
        if gd["status"] != "unknown":
            checks.append({"name": "github-direct (путь github)", "ok": True, "info": True,
                           "detail": gd["detail"]})
        # #197 direct-first: какие candidate-домены (z.ai BUILTIN + user direct_domains) идут
        # напрямую (NO_PROXY) — переживают смерть VPS. info-only ВСЕГДА (как GFW-чек выше) — картина,
        # не сбой стека. gate под active_claude (doctor-only): direct_first.detect() делает прямой
        # curl per-domain = сетевой overhead, не для лёгкого /health/watchdog (тот же паттерн, что GFW).
        df = _direct_first_check()
        df_check = {"name": "direct-first (NO_PROXY reachable)",
                    "ok": df["status"] == "ok", "info": True, "detail": df["detail"]}
        checks.append(df_check)
        # Инцидент 2026-10-01 (agy login): '.googleapis.com' в env NO_PROXY (settings.json) →
        # процессы CC-сессий ходили на oauth2.googleapis.com напрямую и умирали по GFW. Хост в
        # NO_PROXY, недоступный напрямую при активном прокси, — warn-driver (ломает ДЕТЕЙ CC,
        # сам канал жив); unknown (нет прямой сети/битый settings) — info-only. gate под
        # active_claude (doctor-only): per-host прямой curl, не для лёгкого /health/watchdog.
        npd = _no_proxy_direct_check()
        npd_check = {"name": "NO_PROXY direct-reachable (settings.json env)",
                     "ok": npd["status"] == "ok", "detail": npd["detail"]}
        if npd["status"] == "unknown":
            npd_check["info"] = True
        checks.append(npd_check)
    routes = []
    observed = proxy_routes.sampled()
    if observed is not None:
        import proxy_registry
        measured = {"claude": cp, "codex": cx, "desktop": ap, "chromium": acp, "claude-app": cap, "ssh": ssh_t}
        if active is not None:
            measured["transport"] = active
        routes = proxy_registry.audit_rows(observed, probe=active_claude, checks=measured, policy_path=policy_path)
        if observed.error or observed.partial or any(
                p.get("profile") == "tool-node_repl" for p in observed.processes.values()):
            import node_repl_proxy
            check = node_repl_proxy.helper_check(observed, node_repl_proxy.status(state_path=policy_path))
            if check:
                checks.append(check)
        for row in routes:
            bypass = row.get("policy", {}).get("bypass")
            if bypass and not (row["id"] in proxy_policy.CLIENTS and row["runtime"] in ("down", "mixed")):
                checks.append({"name": f"proxy-policy ({row['title']})", "ok": False,
                               "detail": "Прямой выход · " + ", ".join(bypass)})
            if row.get("node_proxy_conflict"):
                checks.append({"name": f"Codex {'app-server' if row['id'] == 'codex-server' else 'CLI'}: "
                                      "Node proxy env",
                               "ok": False, "detail": row["node_proxy_conflict"]})
            if row["id"] in ("codex-server", "codex-ide", "desktop-helpers") and row["processes"]:
                checks.append({"name": row["title"], "ok": row["runtime"] == "ok",
                               "info": row["runtime"] == "unknown", "detail": row["detail"]})
            if row["id"] == "desktop" and row["delivery"] != "unknown":
                checks.append({"name": _CHATGPT_WORKSPACE_CHECK, "ok": row["delivery"] == "ok",
                               "detail": f"Последний результат запроса workspace · {row['delivery']}"})
    policy = proxy_policy.summary(routes)
    if policy:
        checks.append({"name": "proxy-policy (аудит, блокировка выключена)",
                       "ok": policy["status"] == "ready" and not policy["partial"], "info": True,
                       "detail": f"default deny · {policy['status']} · правил {policy['rule_count']} "
                                 f"· под запрет попало бы {policy['denied']}"
                                 + (f" · {policy['error']}" if policy["error"] else "")
                                 + (" · неполный снимок" if policy["partial"] else "")})
    for check in checks:
        if check.get("detail"):
            check["detail"] = proxy_routes.safe_detail(check["detail"])
    drivers = [c for c in checks if not c.get("info")]
    all_ok = all(c["ok"] for c in drivers)
    any_ok = any(c["ok"] for c in drivers)
    status = "ok" if all_ok else ("degraded" if any_ok else "down")
    # #194: VPS-смерть — абсолютный триггер DOWN (минуя degraded). Даже при живых локальных
    # портах мёртвый upstream VPS = весь стек бесполезен (нет куда гонять трафик). Таблица issue:
    # privoxy/xray open + VPS unreachable + туннель fail = upstream VPS мёртв (DOWN, не DEGRADED).
    # Канон: srouter-critical-infra-24-7 + fail-closed. Без этого — живые порты маскируют
    # VPS-смерть в degraded (регрессия #194). vps-driver ok=False = VPS точно мёртв (не placeholder/нет-узла — те info).
    # #203: net["up"] гвард — при мёртвой сети VPS-down НЕ абсолютный DOWN-override (TCP-timeout =
    # следствие «нет сети», не «VPS мёртв»). «Нет сети» уже driver через net_check выше.
    if net["up"] and dns["up"] and not tun_ok and vps["status"] == "down":
        status = "down"
    return {"status": status, "checks": checks, "routes": routes, "proxy_policy": policy,
            "default_route": ("vpn" if system_proxy_control._is_vpn_iface(net.get("iface", "")) else
                              "other" if net.get("iface") else "unknown")}


def _notify(msg, sound="Glass"):
    """macOS-нотификация через osascript + audit trail в лог (#109).

    Логируем ВСЕГДА (даже если osascript не сработал) — audit trail «что пушалось и когда».
    osascript — best-effort (не роняет watchdog при сбое).
    """
    from datetime import datetime
    sent = False
    try:
        # Динамический текст передаём как данные, вне исходного кода AppleScript.
        result = sys_probe.run([OSASCRIPT, "-e", "on run argv", "-e",
                                'display notification (item 1 of argv) with title "srouter" '
                                'sound name (item 2 of argv)', "-e", "end run", msg, sound],
                               timeout=5)
        sent = result.get("rc") == 0 and not result.get("timeout")
    except (OSError, subprocess.SubprocessError):
        _log.warning("osascript notify failed")
    try:
        WATCHDOG_NOTIFY_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(WATCHDOG_NOTIFY_LOG, "a", encoding="utf-8") as f:
            outcome = "accepted" if sent else "failed"
            f.write(f"{datetime.now().isoformat()} [{sound}] {outcome} {msg}\n")
    except OSError as exc:
        _log.warning("watchdog notify-log write failed: %s — audit trail неполон", exc)
    return sent


def _launchd_int(output, key):
    value = _launchd_field(output, key)
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _launchd_job_snapshot(label, *, plist_path=None, domain=None):
    """Компактный forensic snapshot launchd job без домыслов о причине отсутствия.

    KeepAlive-restart сохраняет загруженный label и plist, но меняет pid/runs/last-exit. Внешний
    `bootout` даёт loaded=false; последующий `brew services start` обычно меняет plist mtime/inode и
    сбрасывает runs. Эта разница нужна для #132: строка startup banner сама по себе её не показывает.
    """
    domain = domain or f"gui/{os.getuid()}"
    if plist_path is None:
        if domain == "system":
            plist_path = Path("/Library/LaunchDaemons") / f"{label}.plist"
        else:
            plist_path = Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"
    else:
        plist_path = Path(plist_path)

    result = sys_probe.run(
        [LAUNCHCTL, "print", f"{domain}/{label}"],
        timeout=3,
    )
    output = result.get("out") or ""
    loaded = result.get("rc") == 0 and bool(output.strip())

    plist = {"exists": False, "mtime_ns": None, "inode": None}
    try:
        stat = plist_path.stat()
        plist = {"exists": True, "mtime_ns": stat.st_mtime_ns, "inode": stat.st_ino}
    except OSError:
        pass

    error = ""
    if not loaded:
        error = (result.get("err") or ("timeout" if result.get("timeout") else "not loaded"))[:240]

    return {
        "label": label,
        "domain": domain,
        "loaded": loaded,
        "state": _launchd_field(output, "state") if loaded else None,
        "pid": _launchd_int(output, "pid") if loaded else None,
        "runs": _launchd_int(output, "runs") if loaded else None,
        "last_exit_code": _launchd_field(output, "last exit code") if loaded else None,
        "last_terminating_signal": (
            _launchd_field(output, "last terminating signal") if loaded else None
        ),
        "plist": plist,
        "error": error,
    }


def _collect_launchd_lifecycle():
    """Privoxy снимается в фактическом domain; xray остаётся стабильным user-контролем."""
    protected = privoxy_system.protection_present()
    return {
        "privoxy": _launchd_job_snapshot(
            # резолв поколения лейблов (2026-10-29): protected → system, brew → sh.brew/legacy
            _privoxy_service_target()[0],
            plist_path=(privoxy_system.DEFAULT_LAYOUT.launchdaemon_path if protected else None),
            domain=("system" if protected else None),
        ),
        "xray": _launchd_job_snapshot(_xray_service_target()),
    }


def _record_watchdog_lifecycle():
    """Записать JSONL только при изменении launchd lifecycle; первый снимок — тихий baseline.

    Best-effort: forensic logging не меняет health status и никогда не роняет watchdog. Даже если
    stop/start целиком попал между watchdog ticks, изменение plist mtime/inode или pid/runs остаётся
    видимым в следующем снимке.
    """
    try:
        current = _collect_launchd_lifecycle()
    except (OSError, subprocess.SubprocessError, AttributeError, KeyError) as exc:
        _log.debug("_collect_launchd_lifecycle failed: %s — lifecycle-снимок пропущен", exc)
        return

    previous = None
    try:
        if WATCHDOG_LIFECYCLE_STATE.exists():
            previous = json.loads(WATCHDOG_LIFECYCLE_STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _log.debug("watchdog lifecycle state read failed: %s — baseline считается пустым", exc)
        previous = None

    if previous is not None and previous != current:
        try:
            from datetime import datetime

            WATCHDOG_LIFECYCLE_LOG.parent.mkdir(parents=True, exist_ok=True)
            event = {
                "timestamp": datetime.now().astimezone().isoformat(),
                "previous": previous,
                "current": current,
            }
            with open(WATCHDOG_LIFECYCLE_LOG, "a", encoding="utf-8") as log_file:
                log_file.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
        except OSError as exc:
            _log.warning("watchdog lifecycle-log write failed: %s — событие не записано", exc)

    try:
        # PR-1 #339 (инвентарь D4): через канон _write_watchdog_state
        # (local_state._atomic_write_text: tmp+fsync+rename) — прежний write_text оставлял
        # битый baseline-файл при обрыве, и следующий прогон молча считал его fresh.
        if not _write_watchdog_state(WATCHDOG_LIFECYCLE_STATE, current):
            raise OSError("atomic write failed")
    except OSError as exc:
        _log.warning("watchdog lifecycle-state write failed: %s — следующий прогон может ложно "
                     "считать это baseline", exc)


# Нижняя граница metrics_interval_sec (кламп): чаще прогона watchdog писать бессмысленно.
# Вынесена в константу — pre-check троттлинга в _record_watchdog_metrics обязан использовать
# ту же грань, иначе дешёвая проверка отбросила бы запись, разрешённую конфигом.
_METRICS_INTERVAL_MIN_SEC = 20


def _metrics_probe_options(state_path=None):
    """probes.metrics_* из srouter.local.json, defensive (битое -> дефолты).

    metrics_enabled по умолчанию True: доп. сетевого трафика нет вообще — пишется
    timing curl-пробы, которую watchdog и так выполняет каждые ~20с. Клампы:
    interval ≥ 20с (чаще прогона watchdog бессмысленно), retention 1..90 дней.
    """
    # Дефолты — из local_state._DEFAULT_STATE (единый источник схемы probes, как
    # dashboard_common._probe_defaults), а не четвёртая копия чисел здесь.
    try:
        defaults = local_state._DEFAULT_STATE.get("probes", {})
    except AttributeError:
        defaults = {}
    try:
        state = local_state.load_state(path=state_path)
        raw = state.get("probes")
        raw = raw if isinstance(raw, dict) else {}
    except (OSError, ValueError, TypeError) as exc:
        _log.debug("metrics options: local state недоступен (%s) — дефолты", exc)
        raw = {}

    def _int_or(key, fallback, lo, hi):
        default = defaults.get(key, fallback)
        raw_value = raw.get(key)  # None = ключа нет → дефолтная ветка; int(None) раньше падал так же
        if raw_value is not None:
            try:
                return max(lo, min(hi, int(raw_value)))
            except (TypeError, ValueError, OverflowError):
                pass
        try:
            return max(lo, min(hi, int(default)))
        except (TypeError, ValueError):
            return fallback

    return {
        "enabled": raw.get("metrics_enabled", defaults.get("metrics_enabled")) is not False,
        "interval_sec": _int_or("metrics_interval_sec", metrics_store.DEFAULT_INTERVAL_SEC,
                                _METRICS_INTERVAL_MIN_SEC, 86400),
        "retention_days": _int_or("metrics_retention_days", metrics_store.DEFAULT_RETENTION_DAYS, 1, 90),
        # Мульти-таргет проба: список URL (сравнение сайтов). Валидация — общий хелпер
        # local_state (один источник с reachability_targets); мусор → дефолт схемы.
        "metrics_targets": local_state.normalize_http_targets(
            raw.get("metrics_targets"), defaults.get("metrics_targets", [])),
        # #396: классы проб — direct (мимо прокси) и bulk (объёмная передача).
        "metrics_direct_targets": local_state.normalize_http_targets(
            raw.get("metrics_direct_targets"), defaults.get("metrics_direct_targets", [])),
        "throughput": throughput.options(raw),
        "bulk_bytes": _int_or("metrics_bulk_bytes", 262144, 16384, 1048576),
        "metrics_bulk_target": _bulk_target_or(
            raw.get("metrics_bulk_target"), defaults.get("metrics_bulk_target")),
    }


def _bulk_target_or(raw, fallback):
    """URL bulk-цели или fallback. Строгий отбор (канон loose-validator): схема http(s)
    + hostname — мусорная строка дала бы curl rc 3 и «мёртвый» bulk-класс каждую минуту.
    Правило то же, что local_state.normalize_http_targets (схема+host), без ре-нормализации
    пути (?bytes= должен выжить)."""
    if isinstance(raw, str):
        try:
            parts = urllib.parse.urlsplit(raw.strip())
        except ValueError:
            parts = None
        if parts is not None and parts.scheme in ("http", "https") and parts.hostname:
            return raw.strip()
    return fallback if isinstance(fallback, str) and fallback.strip() else None


def _read_watchdog_state(path):
    """Прочитать sidecar-state watchdog'а (JSON-dict). Missing/битый -> {}. Не бросает."""
    try:
        if not Path(path).exists():
            return {}
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _log.debug("watchdog state read failed (%s): %s — считаем fresh", path, exc)
        return {}
    return data if isinstance(data, dict) else {}


def _write_watchdog_state(path, state):
    """Атомарно записать sidecar-state (канон local_state._atomic_write_text: tmp+fsync+rename —
    оборванная запись не оставляет пустой/битый файл). Возвращает True/False, не бросает."""
    return local_state._atomic_write_text(
        path, json.dumps(state, ensure_ascii=False, sort_keys=True))


def _state_float(state, key):
    """Числовое поле sidecar-state; отсутствующее/битое -> 0.0 (=== «никогда не делали»)."""
    try:
        return float(state.get(key) or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _record_watchdog_metrics(result):
    """Дописать heartbeat-метрики туннеля в metrics_store JSONL (observe-only).

    Помимо direct/bulk, timing берётся из curl-пробы, которую
    check_all() и так выполнил в этом прогоне. Пишем не чаще probes.metrics_interval_sec
    (default 60с при watchdog-тике ~20с); ретеншн-ротация — не чаще раза в час.
    Best-effort, как _record_watchdog_lifecycle: сбой записи не роняет watchdog.
    """
    try:
        tun_check = next(
            (c for c in result.get("checks", []) if c.get("id") == "tunnel"), None)
        if tun_check is None:
            return
        now = time.time()
        state = _read_watchdog_state(WATCHDOG_METRICS_STATE)
        # Троттлинг проверяем ДО чтения local state: на 2 тиках из 3 (тик 20с, интервал
        # 60с) запись не состоится — незачем открывать и парсить srouter.local.json.
        interval_floor = min(metrics_store.DEFAULT_INTERVAL_SEC, _METRICS_INTERVAL_MIN_SEC)
        if now - _state_float(state, "last_write") < interval_floor:
            return
        opts = _metrics_probe_options()
        if not opts["enabled"] or now - _state_float(state, "last_write") < opts["interval_sec"]:
            return

        # Метка сети один раз на записывающий тик (#384): резолвер — 3 subprocess
        # (ipconfig/route/arp), на троттлинговых тиках не зовём вовсе.
        net = diag_netprobe.current_net()
        # Мульти-таргет (2026-09-29): timings-список → по событию на цель (схема события
        # та же, target различается). Легаси-shape (timing-дикт без timings) и fallback
        # (curl убит до -w) — по-прежнему одна запись: failure_rate окна видит и падения.
        wrote = 0
        timings = tun_check.get("timings")
        if isinstance(timings, list):
            for entry in timings:
                if isinstance(entry, dict):
                    metrics_store.append_timing_event(
                        metrics_store.build_event(entry, now=now, net=net))
                    wrote += 1
        if not wrote:
            timing = tun_check.get("timing")
            if isinstance(timing, dict):
                event = metrics_store.build_event(timing, now=now, net=net)
            else:
                # curl не успел вывести -w (sys_probe timeout) — фиксируем сам факт
                # провала как замер: failure_rate окна обязан видеть и падения тоже.
                event = metrics_store.build_event(
                    {"status": "down" if not tun_check.get("ok") else "unknown"},
                    now=now, net=net)
            metrics_store.append_timing_event(event)

        # #396 классы direct/bulk: тот же записывающий тик, та же net-метка. Каждый класс
        # в своём try/except — сбой одной пробы не отменяет запись остальных (fail-soft,
        # как сам _record_watchdog_metrics). Оба класса В ПАРАЛЛЕЛЬНОМ пуле (ревью #397):
        # последовательно это +27с к тику под flock при блэкауте — пуши задерживаются,
        # соседние 20с-тики пропускаются по LOCK_NB; параллельно худший случай +17с.
        direct_exc = bulk_exc = None
        direct_timings = bulk_timing = None
        try:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=2) as pool:
                fut_d = pool.submit(
                    _direct_up, extra_targets=opts.get("metrics_direct_targets") or None)
                fut_b = pool.submit(
                    _bulk_probe, url=opts.get("metrics_bulk_target") or None,
                    expected_bytes=opts["bulk_bytes"])
                try:
                    _, _, direct_timings = fut_d.result()
                except (OSError, ValueError, TypeError) as exc:
                    direct_exc = exc
                try:
                    bulk_timing = fut_b.result()
                except (OSError, ValueError, TypeError) as exc:
                    bulk_exc = exc
        except (OSError, ValueError, TypeError, RuntimeError) as exc:
            bulk_exc = exc  # пул недоступен — классы пропущены, тик продолжает работу
        if direct_exc is not None:
            _log.debug("direct-probe metrics failed: %s — класс пропущен", direct_exc)
        else:
            for entry in direct_timings or []:
                if isinstance(entry, dict):
                    metrics_store.append_timing_event(
                        metrics_store.build_event(entry, now=now, net=net))
        if bulk_exc is not None:
            _log.debug("bulk-probe metrics failed: %s — класс пропущен", bulk_exc)
        elif bulk_timing:
            # falsy = проба не состоялась (мок/деградация) — мусорное unknown-событие
            # в туннельный класс не пишем.
            metrics_store.append_timing_event(
                metrics_store.build_event(bulk_timing, now=now, net=net))

        if now - _state_float(state, "last_rotate") >= metrics_store.RETENTION_CHECK_INTERVAL_SEC:
            metrics_store.rotate_metrics_log(retention_days=opts["retention_days"])
            # PR-4 #339 (D2): тот же hourly-гейт крутит и watchdog-журналы (при
            # выключенной ручке — no-op; отдельный таймер не заводим).
            _rotate_watchdog_journals()
            state["last_rotate"] = now

        message = None
        if bulk_timing:
            try:
                message = throughput.record(
                    state, bulk_timing, now=now, net=net, opts=opts,
                    active=local_state.active_node().get("name"),
                    nodes=local_state.enabled_nodes() if opts["throughput"]["compare"] else [],
                    socks_port=XRAY_PORT, probe=_bulk_probe)
            except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
                state.pop("throughput", None)
                _log.debug("throughput window reset: %s", exc)
        state["last_write"] = now
        if _write_watchdog_state(WATCHDOG_METRICS_STATE, state) and message:
            _notify(message)
        # #396 вердикт «что тормозит» — на том же write-тике: события уже в журнале,
        # снапшот читает хвост и кладёт verdict в sidecar (Flask читает cached_attribution).
        _attribution_snapshot(now=now)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        _log.debug("watchdog metrics recording failed: %s — метрики пропущены", exc)


# ============================ #396: атрибуция «что тормозит» ============================
# Пользовательская боль (issue #396): «всё работает, а дашборд красный» — вердикт по
# разовым handshake-пробам шумит, а реальные классы отказов (обрыв/залипание передачи,
# локальный интернет) не измерялись вовсе. Вердикт строится по ОКНУ 10 минут (разовый
# фейл rate не двигает) из трёх классов событий metrics.jsonl:
#   direct-down → провайдер; direct-ok + tunnel-молчание (rc 28) → залипание прокси-стека;
#   direct-ok + tunnel-обрывы → туннель/VPS/DPI; живые классы + мёртвая цель → сайт;
#   живые handshake + bulk reset/stall → потери посреди передачи. Fail-open: мало выборки
# → unknown (UI молчит, не гадает). Observe-only: ремедиация — текст в detail, вручную.
ATTRIB_WINDOW_SEC = 600
ATTRIB_MIN_SAMPLES = 4
ATTRIB_RATE_BAD = 0.5


def _attribution_from_events(events, now=None):
    """Чистый вердикт «что тормозит» из событий metrics.jsonl (#396). Не бросает.

    Возвращает {verdict: ok|provider|chain-wedge|tunnel|site|channel|unknown,
                culprit, detail, chain_wedge: bool, rates: {...}, samples: {...},
                computed_ts}. Правила — по первому совпавшему (порядок = приоритет
                атрибуции: провайдер объясняет всё, поэтому проверяется первым).
    """
    now_ts = metrics_store._now(now)
    win, hour = [], []
    for e in events or []:
        if not isinstance(e, dict):
            continue
        try:
            age = now_ts - float(e.get("ts") or 0)
        except (TypeError, ValueError):
            continue
        if age < 0 or age > 3600:
            continue
        hour.append(e)
        if age <= ATTRIB_WINDOW_SEC:
            win.append(e)

    def _rates(kinds):
        sel = [e for e in win if metrics_store.event_kind(e) in kinds]
        ok_n = sum(1 for e in sel if e.get("status") == "ok")
        # «Молчание» = классический timeout ИЛИ curl rc 28 (его же --max-time убил
        # процесс до kill'а sys_probe → статус connection-failed с кодом 000 — ревью
        # #397: живой стенд accept-и-молчит дал именно connection-failed/rc28; статус
        # timeout в туннельном классе в проде почти не возникает).
        to_n = sum(1 for e in sel
                   if e.get("status") in ("timeout", "no-response")
                   or (e.get("status") == "connection-failed" and e.get("rc") == 28))
        return ok_n, len(sel), to_n

    d_ok, d_n, _ = _rates(("direct",))
    t_ok, t_n, t_to = _rates(("tunnel",))
    # bulk-«не донёс»: обрыв/стоп байтов/не стартовало при живых handshake. Порог 2:
    # одиночный транзиентный rc — шум, вердикт он не разворачивает (как и прочие rate-правила).
    bulk_bad = sum(1 for e in win if metrics_store.event_kind(e) == "bulk"
                   and e.get("status") in ("reset", "stalled", "timeout"))
    dir_rate = d_ok / d_n if d_n else None
    tun_rate = t_ok / t_n if t_n else None
    tun_to_rate = t_to / t_n if t_n else None

    verdict, culprit, detail = "ok", None, None
    if (t_n + d_n) < ATTRIB_MIN_SAMPLES:
        verdict, detail = "unknown", f"выборка окна < {ATTRIB_MIN_SAMPLES} (fail-open)"
    elif d_n >= ATTRIB_MIN_SAMPLES and dir_rate is not None and dir_rate < ATTRIB_RATE_BAD:
        verdict, culprit = "provider", "локальная сеть/провайдер"
        detail = f"прямые сайты {d_ok}/{d_n} за 10м"
    elif tun_rate is not None and tun_rate < ATTRIB_RATE_BAD:
        # #411: «chain-wedge» смешивал DPI-окно узла и реальное залипание локального
        # стека. Дискриминатор по тем же событиям: ЧАСТИЧНО живой туннель (ok-пробы
        # через тот же прокси-стек в окне) = стек трафик проводит, таймауты
        # пер-соединительные/пер-SNI → деградация пути до узла (DPI-драмп), рестарт
        # локального стека не нужен. Залипание = ТОЛЬКО полное молчание (t_ok == 0,
        # выборка ≥ порога) при живом direct: эпизод 2026-10-08 (27/64 ok, рестарт не
        # понадобился) не должен звать мутацию. Порог консервативен намеренно: wedge,
        # начавшийся посреди окна, доедет до вердикта ≤10м (окно сползёт) — цена
        # задержки меньше цены лишнего рестарта боевого стека.
        direct_alive = (d_n >= ATTRIB_MIN_SAMPLES and dir_rate is not None
                        and dir_rate >= ATTRIB_RATE_BAD)
        silent = (tun_to_rate is not None and tun_to_rate >= ATTRIB_RATE_BAD)
        if direct_alive and silent and t_n >= ATTRIB_MIN_SAMPLES:
            if t_ok == 0:
                verdict, culprit = "chain-wedge", "залипание прокси-стека (privoxy/xray)"
                detail = (f"via-proxy молчит (timeout {t_to}/{t_n} за 10м) при живом direct "
                          f"({d_ok}/{d_n}); дискриминатор раньше мутации — probe-порт узла "
                          f"(см. doctor), privoxy status / launchctl print; рестарт: xray "
                          f"пересоздаёт Reality-сессии, при активном DPI-окне бесполезен")
            else:
                verdict, culprit = "tunnel", "туннель/VPS/DPI"
                detail = (f"стек НЕ залип: {t_ok} ok через тот же прокси за 10м при "
                          f"таймаутах {t_to}/{t_n} и живом direct ({d_ok}/{d_n}) — "
                          f"деградация пути/SNI-драмп (DPI-окно); рестарт не нужен, "
                          f"окно обычно закрывается само")
        else:
            verdict, culprit = "tunnel", "туннель/VPS/DPI"
            detail = f"туннель ok {t_ok}/{t_n} за 10м"
            if d_n < ATTRIB_MIN_SAMPLES:
                detail += "; прямая проба ещё набирает выборку — провайдер не исключён"
    else:
        per_target = {}
        for e in hour:
            if metrics_store.event_kind(e) != "tunnel":
                continue
            tgt = e.get("target")
            if not tgt:
                continue
            acc = per_target.setdefault(tgt, [0, 0])
            acc[1] += 1
            if e.get("status") == "ok":
                acc[0] += 1
        bad = [(t, ok, n) for t, (ok, n) in per_target.items()
               if n >= 3 and ok / n < ATTRIB_RATE_BAD]
        if bad:
            tgt, ok_n, n = min(bad, key=lambda x: x[1] / x[2])
            verdict, culprit = "site", tgt
            detail = f"{tgt}: ok {ok_n}/{n} за 1ч при живых классах"
        elif bulk_bad >= 2:
            verdict, culprit = "channel", "потери посреди передачи"
            detail = f"bulk reset/stalled/timeout ×{bulk_bad} за 10м при живых handshake"
        else:
            detail = f"прямые {d_ok}/{d_n}, туннель {t_ok}/{t_n} за 10м"
    return {"verdict": verdict, "culprit": culprit, "detail": detail,
            "chain_wedge": verdict == "chain-wedge",
            "rates": {"direct": dir_rate, "tunnel": tun_rate,
                      "tunnel_timeout": tun_to_rate},
            "samples": {"direct": d_n, "tunnel": t_n, "bulk_bad": bulk_bad},
            "computed_ts": now_ts}


def _attribution_snapshot(now=None, log_path=None, state_path=None):
    """Посчитать вердикт по хвосту metrics.jsonl и положить в sidecar-state (write-тик).

    Хвост bounded (тот же паттерн, что _tunnel_window_stats: строк с запасом на цели).
    Best-effort: сбой → None, state не трогаем. Не бросает.
    """
    try:
        max_lines = 240 * (1 + len(_metrics_probe_options()["metrics_targets"]))
        events = metrics_store.read_timing_events(
            hours=1, max_lines=max_lines, log_path=log_path, now=now)
        attr = _attribution_from_events(events, now=now)
        state = _read_watchdog_state(state_path or WATCHDOG_METRICS_STATE)
        state["attribution"] = attr
        if _write_watchdog_state(state_path or WATCHDOG_METRICS_STATE, state):
            return attr
        return None
    except (OSError, ValueError, TypeError):
        return None


def cached_attribution(max_age_sec=300, state_path=None, now=None):
    """Вердикт атрибуции из sidecar-state для Flask/doctor. None = нет/устарел (UI молчит)."""
    try:
        attr = _read_watchdog_state(state_path or WATCHDOG_METRICS_STATE).get("attribution")
        if not isinstance(attr, dict):
            return None
        ts = attr.get("computed_ts")
        if not isinstance(ts, (int, float)):
            return None
        if metrics_store._now(now) - float(ts) > max_age_sec:
            return None
        return attr
    except (OSError, ValueError, TypeError):
        return None


def _rotate_watchdog_journals():
    """Ротация watchdog-журналов D2 (PR-4 #339, контракт §3): status/lifecycle JSONL
    (ISO 'timestamp') и notify.log (ISO-префикс) — обобщённым примитивом
    metrics_store.rotate_journal, дефолты 14d/2MB.

    ВЫКЛЮЧЕНА ПО УМОЛЧАНИЮ (граница согласия автора): удаление содержимого логов —
    только с явного opt-in оператора, env SROUTER_WATCHDOG_LOG_ROTATE=1. Повешена на
    тот же hourly-гейт, что и metrics-ротация (RETENTION_CHECK_INTERVAL_SEC); при
    выключенной ручке — дешёвый no-op. Best-effort: сбой не роняет watchdog."""
    if os.environ.get(WATCHDOG_JOURNAL_ROTATE_ENV, "") != "1":
        return
    for log_path, ts_of_line in (
        (WATCHDOG_STATUS_LOG, metrics_store.iso_timestamp_ts),
        (WATCHDOG_LIFECYCLE_LOG, metrics_store.iso_timestamp_ts),
        (WATCHDOG_NOTIFY_LOG, metrics_store.iso_prefix_ts),
    ):
        metrics_store.rotate_journal(log_path, retention_days=WATCHDOG_JOURNAL_RETENTION_DAYS,
                                     max_bytes=WATCHDOG_JOURNAL_MAX_BYTES,
                                     ts_of_line=ts_of_line, log_name=log_path.name)


def cached_throughput():
    try:
        data = _read_watchdog_state(WATCHDOG_METRICS_STATE).get("throughput")
        return throughput.report(data, time.time())
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError):
        return {}


def _print_report(result):
    """Человекочитаемый отчёт check_all (для doctor). Вывод в stdout."""
    print(f"srouter health: {result['status'].upper()}\n")
    for c in result["checks"]:
        # info — ось «не участвует в агрегации вердикта» (drivers ниже), ОРТОГОНАЛЬНАЯ оси
        # «прошло/не прошло». ok читается ПЕРВЫМ: иначе info перекрывает его и успешные проверки
        # («DNS резолвит», «сеть активна») рисуются жёлтым — шум, в котором тонут реальные ❌.
        # ⚠️ = не-driver требует внимания (намеренный tradeoff #189, PF-lease «по выбору»), не «сломано».
        if c["ok"]:
            mark = "✅"
        else:
            mark = "⚠️" if c.get("info") else "❌"
        detail = f" ({c['detail']})" if c.get("detail") else ""
        print(f"  {mark} {c['name']}{detail}")
    for line in throughput.lines(cached_throughput()):
        print("  " + line)
    if result.get("routes"):
        import proxy_registry
        print("\nМаршруты клиентов (ожидается → наблюдается · выход Xray · доставка)")
        for row in result["routes"]:
            print("  " + proxy_registry.route_summary(row))
    # #396 ответ на первый взгляд: «что тормозит» — класс-вердикт из окна 10м
    # (provider / chain-wedge / tunnel / site / channel), свежестью ≤5м. unknown/нет
    # данных → строка не печатается (fail-open, не гадаем).
    attr = cached_attribution()
    # ok тоже молчим: строка «что тормозит: ok» читается как оксюморон (ревью #397);
    # зелёный ok виден в UI-панели, doctor резервирует строку под проблему.
    if isinstance(attr, dict) and attr.get("verdict") not in (None, "unknown", "ok"):
        _v, _c, _d = attr.get("verdict"), attr.get("culprit") or "", attr.get("detail") or ""
        line = f"\nЧто тормозит: {_v}" + (f" — {_c}" if _c else "") + (f" ({_d})" if _d else "")
        print(line)
        if _v in ("chain-wedge", "tunnel"):
            # #411: дискриминатор «узел/путь vs локальный стек» ДО любых рестартов.
            # probe-порт узла (nodes[].probe.socks_port) маршрутизируется по inboundTag
            # → probe-out (gen_xray_config): ЛЮБОЙ домен через него ездит до узла,
            # минуя privoxy и whitelist. Ревью #443: outer-SNI/dest у reality-out и
            # probe-out одного узла ОДНИ — DPI их НЕ различает, поэтому живой probe
            # при мёртвом основном пути указывает на плечо только основного пути
            # (privoxy), а НЕ на DPI-окно; мёртвый probe сам по себе «узел мёртв»
            # не доказывает (зависший xray молчит на всех inbound'ах, та же rc28) —
            # его делят с прямым TCP-зондом doctor'а (чек «upstream VPS»).
            print("  Дискриминатор до рестартов (#411):")
            print("    curl -x socks5h://127.0.0.1:<probe.socks_port узла> https://api.ip.sb/ip")
            print("    • отвечает IP узла → путь до узла жив; мёртвый основной путь = плечо,")
            print("      которого у probe-пути нет: privoxy (8118)/основной inbound+правило —")
            print("      srouter privoxy status / launchctl print, затем рестарт privoxy")
            print("      (асимметрия reality-out/probe-out из #411 осталась без объяснения;")
            print("      рестарт xray пересоздаёт Reality-сессии — запасной вариант)")
            print("    • молчит и probe-порт → сверь с чеком «upstream VPS» (прямой TCP-зонд")
            print("      до узла): TCP мёртв → узел/путь, локальный стек ни при чём — рестарты")
            print("      не нужны (ждать окна/сменить узел вручную); TCP жив, а probe молчит →")
            print("      зависший xray (та же rc28-сигнатура) или DPI дрампит Reality-хендшейк —")
            print("      рестарт xray пересоздаёт Reality-сессии: лечит первое, при DPI-окне")
            print("      бесполезен (окно закрывается само)")
            print("    нет probe-порта → жёстко блокированный домен из routing.active через 8118:")
            print("      ответ/204 подтверждает доставку, выход проверяйте по access-логу Xray")
            print("  Ловушка: api.ip.sb НЕ в whitelist — через 8118/10808 идёт direct и отвечает")
            print("    локальным IP: это НЕ индикатор туннеля (exit-IP — только probe-порт или")
            print("    whitelisted-домен)")
    if result["status"] != "ok":
        print("\nЧто проверить:")
        failed_names = " ".join(c["name"] for c in result["checks"] if not c["ok"] and not c.get("info"))
        if "сеть" in failed_names:
            # #203: нет активного интерфейса/маршрута — самая первичная причина (до VPS/прокси).
            # Не «VPS мёртв» и не «локальный прокси» — подключи интернет. Чинить первым.
            print("  • сеть: нет активного сетевого интерфейса/маршрута — подключи интернет (Wi-Fi/eth).")
            print("    Это НЕ «VPS мёртв» и НЕ «локальный прокси упал» — сначала восстановь сеть.")
        if f"privoxy ({PRIVOXY_PORT})" in failed_names:
            if privoxy_system.protection_present():
                print("  • Privoxy защищён: выполни `srouter privoxy status`, затем вручную "
                      "`srouter privoxy restart` (потребуется подтверждение)")
            else:
                print("  • privoxy: brew services restart privoxy  (или srouter install)")
        if f"xray ({XRAY_PORT})" in failed_names:
            hint = next((c["xray_hint"] for c in result["checks"] if c.get("xray_hint")),
                        "brew services restart xray  (или srouter install)")
            print(f"  • xray: {hint}")
        if "туннель" in failed_names:
            # #207: vendor outage (оба вендора 5xx, канал/узел/VPS живы) → совет ждать вендора,
            # не чинить узел. Канон: verify-dont-guess (5xx доказывает ответ через туннель, не
            # источник; но при живых VPS/local-proxy вероятен вендор), noisy-log-better-than-no-log.
            tun_check = next((c for c in result["checks"] if "туннель" in c["name"]), None)
            if tun_check and tun_check.get("category") == "vendor-outage":
                print("  • туннель: vendor outage — оба вендора (Anthropic + OpenAI) отвечают 5xx, "
                      "при живых узле/VPS/локальном прокси. Вероятно, лежит сам вендор (не ваша "
                      "инфраструктура).")
                print("    Проверь статусные страницы (status.anthropic.com / status.openai.com), "
                      "подожди восстановления. Узел и локальный прокси трогать не нужно.")
            elif f"privoxy ({PRIVOXY_PORT})" in failed_names:
                print("  • туннель: сначала восстанови privoxy — порт HTTP bridge закрыт")
            else:
                print("  • туннель: проверь узел (srouter status / дашборд nodes), возможно узел недоступен")
            # Атрибуция «почему тормозит» (Wi-Fi/провайдер/транзит/VPS/DPI): ручной
            # doctor — тяжёлый сбор оправдан; None (мало данных) — строки нет.
            segment_note = _tunnel_parameter_note()
            if segment_note:
                print(f"  • {segment_note}")
        if "DNS" in failed_names:
            # #205: DNS точно сломан (getaddrinfo не резолвил) — НЕ чинить VPS/локальный прокси,
            # проблема в резолвере. Домены не разрешаются = всё выглядит connection-failed.
            print("  • DNS: домены не резолвятся — проверь dnsmasq/resolver (это НЕ «VPS мёртв»).")
            print("    Проверь: запущен ли dnsmasq (brew services restart dnsmasq), /etc/resolv.conf, системный DNS")
        if "upstream VPS" in failed_names:
            # #194: VPS точно мёртв (прямой TCP-probe не прошёл) — НЕ чинить локальный прокси,
            # проблема не в нём. VPS-смерть = critical-infra DOWN.
            print("  • upstream VPS: прямой TCP-зонд до endpoint не прошёл — VPS мёртв (не локальный прокси!).")
            print("    Проверь: заплачен/запущен ли VPS, не упал ли хостинг, верный ли endpoint_host:port в узле")
        # #206: GFW режет домен избирательно. Чек info-only (не driver) → не в failed_names; сканируем
        # checks напрямую по имени + category=="gfw". Гейт именно на category, НЕ на ok=False: ok
        # у info-чеков означает «подтверждено здоровым», и «контрольный домен недоступен» (info —
        # проба явно говорит «не GFW») тоже даёт ok=False. Совет по нему был бы ложью («контрольный
        # домен отвечает» при мёртвой сети) и уводил бы от настоящей причины. GFW — scoped-диагностика домена:
        # VPS/прокси НЕ виноваты, режущийся домен блокируется по TLS-fingerprint. Подсказка — прокси/VPS
        # для домена. Конкретные имена доменов НЕ хардкодим тут (как раньше «github»): detail чека уже
        # generic по GFW_PROBE_DOMAINS — если список расширится (anthropic и др.), совет останется верным.
        # Канон: verify-dont-guess (точная причина — прямой curl: target режется, контрольный z.ai ок).
        gfw_check = next((c for c in result["checks"] if "GFW per-domain" in c["name"]), None)
        if gfw_check and gfw_check.get("category") == "gfw":
            print(f"  • GFW режет домен: {gfw_check.get('detail', 'домен')} — это НЕ «VPS мёртв» и НЕ "
                  f"«локальный прокси» (GFW избирательно блокирует по TLS, контрольный домен отвечает).")
            print("    Решение: гони режущийся домен через прокси/VPS (gh: env -u снимает scoped git-proxy; "
                  "git: git -c http.https://github.com.proxy=).")
        if "dashboard" in failed_names:
            print("  • дашборд: srouter restart")
        if "claude-proxy" in failed_names:
            print("  • Claude Code proxy: включи в дашборде (карточка Claude Code proxy) и ПЕРЕЗАПУСТИ Claude Code")
        if "Claude Code transport" in failed_names:
            print("  • Claude Code transport: используй HTTP bridge http://127.0.0.1:8118; "
                  "SOCKS TCP-соединение само по себе не доказывает работу API")
        if "codex-proxy" in failed_names:
            print("  • Codex TUI: перезапусти в НОВОМ терминале (exec zsh -l) — старая сессия не подхватила SOCKS5;")
            print("    через privoxy 8118 long-lived WS рвётся (#120); нужен SOCKS5 10808 (~/bin/codex-srouter)")


def _print_degradation_legend():
    """Легенда модели деградации для doctor (srouter doctor): что пушится, с какой
    частотой, чем регулируется — «что вообще база деградации» отвечает документация
    рядом с выводом, без чтения исходников (#315-серия)."""
    print("\nПуши деградации (watchdog), формат под баннер (~90 симв. видимых):")
    print("  • «Упало: …» (Basso) — всё мертво; «Восстановлено» и «Деградация прошла "
          "(было: …)» (Glass) — возврат в ok; второй — только если деградация была "
          "уведомлена пушем.")
    print("  • «Деградация N/M: имена — спец» (Ping) — упали driver-проверки (порты/"
          "туннель/маршруты), а не метрика скорости; спец = kind отказа, rc, окно "
          "фейлов; при смене состава: «+X, −Y; деградируют: …»; cooldown 900с и "
          "гистерезис 2 пробы против флапа.")
    print("  • «; сегмент (evidence)» — атрибуция «почему тормозит» (Wi-Fi/провайдер/"
          "транзит/VPS/DPI); полный разбор — srouter netprobe report, форензика — "
          f"{WATCHDOG_STATUS_LOG.name}")
    print("  • env-ручки: SROUTER_WATCHDOG_DEGRADED_COOLDOWN, _CONFIRM, "
          "SROUTER_WATCHDOG_TUNNEL_FAIL_RATE (README: «Пуши деградации»).")


def _degraded_notify_cooldown_sec():
    """Cooldown degraded-класса нотификаций из env (#315): 0..86400с, мусор → дефолт."""
    raw = os.environ.get(_DEGRADED_NOTIFY_COOLDOWN_ENV)
    if raw is None:
        return _DEGRADED_NOTIFY_COOLDOWN_DEFAULT_SEC
    try:
        return max(0, min(86400, int(raw)))
    except ValueError:
        return _DEGRADED_NOTIFY_COOLDOWN_DEFAULT_SEC


def _down_notify_cooldown_sec():
    """Cooldown пары «Упало/Восстановлено» из env: 0..86400с, мусор → дефолт."""
    raw = os.environ.get(_DOWN_NOTIFY_COOLDOWN_ENV)
    if raw is None:
        return _DOWN_NOTIFY_COOLDOWN_DEFAULT_SEC
    try:
        return max(0, min(86400, int(raw)))
    except ValueError:
        return _DOWN_NOTIFY_COOLDOWN_DEFAULT_SEC


def _env_seconds(name, default, lo, hi):
    """Секунды из env: clamp [lo, hi], мусор/отсутствие → дефолт (#445, канон more-options-better)."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        return default


def _watchdog_heartbeat_stale_sec():
    """Порог «heartbeat протух» (#445): 60..3600с, дефолт 300 (5 мин — «дольше N минут»
    из issue; тик watchdog'а 20с, throttle метрик 60с → 300с = 15 пропущенных тиков)."""
    return _env_seconds(_WATCHDOG_HEARTBEAT_STALE_ENV,
                        _WATCHDOG_HEARTBEAT_STALE_DEFAULT_SEC, 60, 3600)


def _keeper_cooldown_sec():
    """Cooldown повторных «Упало: watchdog» keeper'а: 0..86400с, дефолт 900 (как degraded)."""
    return _env_seconds(_KEEPER_DOWN_COOLDOWN_ENV,
                        _KEEPER_DOWN_COOLDOWN_DEFAULT_SEC, 0, 86400)


def _keeper_max_silence_sec():
    """Порог молчания keeper'а для doctor-чека: 300..86400с, дефолт 1800."""
    return _env_seconds(_KEEPER_MAX_SILENCE_ENV,
                        _KEEPER_MAX_SILENCE_DEFAULT_SEC, 300, 86400)


def _heartbeat_age_sec(path, now):
    """Возраст heartbeat-файла в секундах или None (нет файла/не читается). Не бросает."""
    try:
        return max(0.0, now - Path(path).stat().st_mtime)
    except OSError:
        return None


def _degraded_confirm_probes():
    """Гистерезис смены состава (#358 п.2) из env: сколько проб подряд должен держаться
    новый состав до пуша. Clamp [1, 10]: 1 — легаси-поведение (немедленный пуш),
    мусор/отсутствие → дефолт 2 (~40с при probe-интервале ~20с)."""
    raw = os.environ.get(_DEGRADED_CONFIRM_ENV)
    if raw is None:
        return _DEGRADED_CONFIRM_DEFAULT
    try:
        return max(1, min(10, int(raw)))
    except ValueError:
        return _DEGRADED_CONFIRM_DEFAULT


def _truncate_reason_text(text, limit):
    """Обрезка причины по словам с «…» (#362 п.3): не посреди токена и не с висячей
    открывающей скобкой («(PID 10» — мусор в пуше). Нет пробела в пределах лимита
    (один длинный токен) — жёсткий срез."""
    text = str(text)
    if len(text) <= limit:
        return text
    cut = text[:limit]
    space = cut.rfind(" ")
    if space > 0:
        cut = cut[:space]
    # многоходовая стрижка: вложенная незакрытая «(» (rc-суффикс «(curl: (56 …)» с обрывом
    # внутри) тоже снимается; пустой результат не допускаем — жёсткий срез лучше пустоты.
    while cut.count("(") > cut.count(")"):
        trimmed = cut[:cut.rfind("(")]
        if not trimmed.strip():
            break
        cut = trimmed
    return cut.rstrip().rstrip(",;—-") + "…"


def _short_check_name(name):
    """Имя чека без хвостовой скобки-описания: «туннель (api.anthropic.com через прокси)»
    → «туннель» — для текста пуша (бюджет баннера ~90 симв.). Полные имена остаются
    в audit-JSONL и report. Не бросает."""
    return re.sub(r"\s*\([^)]*\)\s*$", "", str(name or "")).strip()


def _compact_reason(detail):
    """Тех. характеристики деградации одной строкой: kind отказа, rc=NN + err-фраза
    (≤25 симв.), окно «6/12 фейлов/15м». Структурный парсинг — только для гейт-формата
    («{kind} — N/M фейлов за Nм, rc=NN (err)»); произвольный detail — обрезка по
    словам до 60, без выдуманного разбора. Не бросает."""
    text = str(detail or "").strip()
    if not text:
        return ""
    win = re.search(r"\b(\d+/\d+) фейлов за (\d+)м", text)
    if not win:
        return _truncate_reason_text(text, 60)
    rc = re.search(r"\brc=(\d+)(?: \((?:curl: \(\d+\) )?([^)]+))?", text)
    parts = []
    kind = _short_check_name(text.split(" — ")[0])
    if kind:
        parts.append(kind)
    if rc:
        err = (rc.group(2) or "").strip()
        if len(err) > 25:
            err = err[:25].rstrip() + "…"
        parts.append(f"rc={rc.group(1)}" + (f" {err}" if err else ""))
    parts.append(f"{win.group(1)} фейлов/{win.group(2)}м")
    return ", ".join(parts)


def _segment_short(note):
    """«транзит до VPS (RTT до VPS ×3.1)» — компактный суффикс из полной заметки
    «сегмент: {suspect} — {evidence}» (_tunnel_parameter_note): главный параметр
    атрибуции, остальное — в netprobe report. Не бросает."""
    body = note.removeprefix("сегмент: ") if isinstance(note, str) else ""
    suspect, _, evidence = body.partition(" — ")
    if not suspect:
        return ""
    if not evidence.strip():
        return suspect
    return f"{suspect} ({_truncate_reason_text(evidence.split(', ')[0], 30)})"


def _read_watchdog_prev_state():
    """Prev-state watchdog'а: JSON-dict | legacy-строка | None. Не бросает.

    #315: state мигрировал с голой строки («ok») на JSON {status, failed, last_degraded_push}
    ради детекта смены СОСТАВА упавших драйверов (п.3) и cooldown-троттлинга (п.1).
    Legacy-строка → failed=None («набор неизвестен»): смену состава не детектим, но
    статус-переходы работают — старый state-файл после апгрейда не ломает watchdog.
    None = файла нет/пустой (fresh: первый прогон).
    """
    try:
        raw = WATCHDOG_STATE.read_text().strip() if WATCHDOG_STATE.exists() else ""
    except (OSError, UnicodeError) as exc:
        _log.debug("watchdog state read failed: %s — считаем fresh (пустой prev)", exc)
        return None
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        status = parsed.get("status")
        try:
            last_push = float(parsed.get("last_degraded_push") or 0.0)
        except (TypeError, ValueError):
            last_push = 0.0
        # Кламп [0, now] (PR #326 review P3): nan/inf/отрицательный из битого state
        # навсегда глушат degraded-класс (сравнение с nan всегда False) — сбрасываем в 0.
        if not (0.0 <= last_push <= time.time()):
            last_push = 0.0
        try:
            last_down_push = float(parsed.get("last_down_push") or 0.0)
        except (TypeError, ValueError):
            last_down_push = 0.0
        if not (0.0 <= last_down_push <= time.time()):
            last_down_push = 0.0
        # Миграция: state старой версии не писал down_push_sent, но старый код пушил
        # «Упало» безусловно → живой down-эпизод считается уведомлённым (иначе апгрейд
        # заглушил бы «Восстановлено» уже идущего падения).
        down_push_sent = (bool(parsed["down_push_sent"])
                          if "down_push_sent" in parsed else status == "down")

        def _canon_names(value):
            # sorted-канонизация набора имён (round 4 P2: перестановка — не смена
            # состава). Не-строки из битого state отбрасываем, а не роняем парсер:
            # sorted([3, 'x']) — TypeError ДО записи state = crash-loop каждого тика
            # (/tmp world-writable), нотификации мертвы до ручной чистки (review P3).
            if not isinstance(value, list):
                return None
            return sorted(x for x in value if isinstance(x, str))

        # #358 п.2: pending_failed/pending_streak — гистерезис смены состава (кандидат
        # и сколько проб подряд он держится). Отсутствуют (state от старой версии) →
        # None/0: миграция без ложного пуша — первый прогон считает пробу №1.
        try:
            pending_streak = max(0, min(1_000_000, int(parsed.get("pending_streak") or 0)))
        except (TypeError, ValueError):
            pending_streak = 0
        wifi_streak = parsed.get("chatgpt_wifi_streak")
        return {
            "status": status if isinstance(status, str) else "",
            "failed": _canon_names(parsed.get("failed")),
            "transition": parsed.get("transition"),
            "down_reserved": parsed.get("down_reserved") is True,
            "recovery_streak": parsed.get("recovery_streak") if type(parsed.get("recovery_streak")) is int else 0,
            "pending_status": parsed.get("pending_status"),
            "announced": parsed.get("announced", down_push_sent or bool(_canon_names(parsed.get("notified_failed")))) is True,
            # gated — вырезанный флап-гейтом состав (диагноз 2026-10-04): живёт через
            # эпизод, recovery-событие несёт previous.gated. Legacy без ключа → None.
            "gated": _canon_names(parsed.get("gated")),
            # notified_failed — последний УВЕДОМЛЁННЫЙ состав (Codex P1-1 round 2): при
            # подавлении cooldown'ом НЕ продвигается, чтобы событие не терялось навсегда.
            "notified_failed": _canon_names(parsed.get("notified_failed")),
            "last_degraded_push": last_push,
            "last_down_push": last_down_push,
            "down_push_sent": down_push_sent,
            "pending_failed": _canon_names(parsed.get("pending_failed")),
            "pending_streak": pending_streak,
            "chatgpt_wifi_streak": wifi_streak if type(wifi_streak) is int and 0 <= wifi_streak <= 10 else 0,
        }
    # Legacy: голая строка статуса (в т.ч. закавыченная валидным JSON — тоже строка).
    legacy = parsed if isinstance(parsed, str) else raw
    legacy_status = legacy.strip()
    return {"status": legacy_status, "failed": None, "notified_failed": None,
            "last_degraded_push": 0.0, "last_down_push": 0.0,
            "down_push_sent": legacy_status == "down",
            "pending_failed": None, "pending_streak": 0}


def _append_watchdog_status_event(previous, current, reasons=None, segment=None):
    """Audit-JSONL статуса (#315 п.2): событие при изменении {status, failed}.

    Канон _record_watchdog_lifecycle: best-effort (сбой записи не роняет watchdog),
    без изменения — не пишем (не раздуваем лог на каждом тике).
    segment — заметка-атрибуция деградации туннеля (см. _tunnel_parameter_note):
    пишется в событие, чтобы форензика отвечала «какой сегмент виноват» без
    пересчёта (пуш-текст в notify.log её мог обрезать).
    """
    if previous == current:
        return
    try:
        from datetime import datetime

        # #353 п.3: событие смены состава несёт разницу явно (added/removed) —
        # не восстановимую ретроспективой. None-сторона (legacy/битый state) → без diff.
        prev_failed = previous.get("failed") if isinstance(previous, dict) else None
        cur_failed = current.get("failed") if isinstance(current, dict) else None
        diff: "dict | None" = None  # added/removed — списки, added_details ниже — dict: разнотипно
        if isinstance(prev_failed, list) and isinstance(cur_failed, list):
            diff = {
                "added": sorted(set(cur_failed) - set(prev_failed)),
                "removed": sorted(set(prev_failed) - set(cur_failed)),
            }
            # #358 п.1: detail добавившихся — форензика в полном виде, без пуш-обрезки;
            # ключ только когда есть хоть одна причина (старый reader без ключа не ломается).
            added_details = {name: reasons[name] for name in diff["added"]
                             if reasons and isinstance(reasons.get(name), str) and reasons[name]}
            if added_details:
                diff["added_details"] = added_details
        # Диагноз 2026-10-04: пустой gated не сериализуем (канон «нет ключа — старый
        # reader не ломается», как net/segment); причины gated — отдельным ключом
        # gated_details: previous/current несут только имена (дедуп по составу), reasons
        # — деталь текущего тика с вердиктом гейта («N/M фейлов… ниже порога (флап)»).
        prev_out = dict(previous) if isinstance(previous, dict) else previous
        cur_out = dict(current) if isinstance(current, dict) else current
        for side in (prev_out, cur_out):
            if isinstance(side, dict) and not side.get("gated"):
                side.pop("gated", None)
        gated_details = {}
        if isinstance(current, dict) and reasons:
            for name in (current.get("gated") or []):
                if isinstance(reasons.get(name), str) and reasons[name]:
                    gated_details[name] = reasons[name]
        WATCHDOG_STATUS_LOG.parent.mkdir(parents=True, exist_ok=True)
        event = {
            "timestamp": datetime.now().astimezone().isoformat(),
            "previous": prev_out,
            "current": cur_out,
        }
        if diff is not None:
            event["diff"] = diff
        if gated_details:
            event["gated_details"] = gated_details
        if segment:
            event["segment"] = segment
        # #384: в какой сети случился переход (статус-события редки — цена резолвера
        # несущественна); не определилась — ключа нет, старые reader'ы не ломаются.
        net = diag_netprobe.current_net()
        if isinstance(net, str) and net:
            event["net"] = net
        with open(WATCHDOG_STATUS_LOG, "a", encoding="utf-8") as log_file:
            log_file.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
    except OSError as exc:
        _log.warning("watchdog status-log write failed: %s — событие не записано", exc)


# Только фиксированные идентификаторы. Не экспортируем detail, имена служб,
# адреса, настройки, PID или произвольные поля диагностического журнала.
_COMPONENTS = {
    "privoxy": "privoxy", "xray": "xray", "dashboard": "dashboard", "туннель": "tunnel",
    "сеть": "network", "DNS": "dns", "upstream VPS": "vps", "локальный прокси": "local-proxy",
    "watchdog": "watchdog", "watchdog-keeper": "watchdog-keeper", "endpoint": "endpoint",
    "claude-proxy": "claude-proxy", "proxy-env": "proxy-env", "codex-proxy": "codex-proxy",
    "codex-app-proxy": "codex-app-proxy", "ChatGPT.app": "chatgpt", "proxy-policy": "policy",
    "Claude Code transport": "claude-transport", "git github-proxy": "git", "gui-wrappers": "wrappers",
    "codenv LaunchAgent": "codenv", "desktop proxy": "desktop",
}
_STATUSES = ("ok", "degraded", "down", "unknown")
_PATHS = ("direct", "xray", "privoxy")


def health_transition(result, now, previous=None):
    """Последний переход + время последнего замера, независимо от гейтов пушей."""
    previous = previous if isinstance(previous, dict) else {}
    # Недоступная панель остаётся в снимке сбоев, но не меняет сетевой статус.
    failed = {_COMPONENTS.get(_short_check_name(c["name"]), "other")
              for c in result["checks"] if not c["ok"]
              and (not c.get("info") or _short_check_name(c["name"]) == "dashboard")}
    routes = {}
    for row in result.get("routes", []):
        paths = {s["path"] for p in row.get("processes", []) for s in p["sockets"]
                 if s.get("state") in ("ESTABLISHED", "UDP") and s.get("path") in _PATHS}
        if paths and row["id"] in proxy_routes.EXPECTED:
            routes[row["id"]] = sorted(paths)
    status = result["status"] if result["status"] in _STATUSES else "unknown"
    event = {"status": status, "failed": sorted(failed), "observed_paths": routes,
             "default_route": result.get("default_route", "unknown"),
             "vpn_warning": bool(result.get("vpn_warning") or any(
                 c["name"] == "macOS SOCKS (VPN)" for c in result["checks"]))}
    changed = any(previous.get(k) != v for k, v in event.items())
    before = previous.get("status" if changed else "previous")
    return dict(event, checked_at=now, fresh=True,
                changed_at=now if changed else previous.get("changed_at", now),
                previous=before if before in _STATUSES else "unknown")


def cached_health_transition():
    """Без запуска проб. Битый, будущий или протухший heartbeat не означает OK."""
    event = _read_watchdog_state(WATCHDOG_STATE).get("transition")
    unknown = {"status": "unknown", "fresh": False}
    if not isinstance(event, dict):
        return unknown
    checked, changed = event.get("checked_at"), event.get("changed_at")
    paths, failed = event.get("observed_paths"), event.get("failed")
    if not (type(checked) in (float, int) and type(changed) in (float, int)
            and 0 < changed <= checked <= time.time()
            and event.get("status") in _STATUSES and event.get("previous") in _STATUSES
            and event.get("default_route") in ("unknown", "vpn", "other")
            and isinstance(event.get("vpn_warning"), bool)
            and isinstance(failed, list) and all(f == "other" or f in _COMPONENTS.values() for f in failed)
            and isinstance(paths, dict) and all(k in proxy_routes.EXPECTED and isinstance(v, list)
                                               and all(p in _PATHS for p in v) for k, v in paths.items())):
        return unknown
    if time.time() - checked > _watchdog_heartbeat_stale_sec():
        return dict(unknown, checked_at=checked)
    return dict(fresh=True, **{k: event[k] for k in ("status", "previous", "changed_at", "checked_at",
                                                    "default_route", "vpn_warning", "observed_paths", "failed")})


def cmd_watchdog():
    """Один прогон watchdog'а (запускается launchd раз в ~20с).

    Подтверждаем сбой и восстановление серией проб. Внутри эпизода сообщаем
    только о новых драйверах и первой эскалации до DOWN. Аудит без задержки.

    Split-route НЕ делается тут — это ответственность ppp-hook (/etc/ppp/ip-up, мгновенно при VPN
    up, от root без osascript). Watchdog только детектит падение туннеля и нотифицирует. Если
    ppp-hook не сработал (utun-VPN) — пользователь видит нотификацию и手动но ensure-split-route-root.
    """
    result = check_all(active_claude=False)
    cur = result["status"]

    # Межпроцессный lock (Codex P1-2/P1-3, round 2): launchd-тик + ручной прогон могут
    # идти параллельно — без lock оба читают один prev (дубли пушей/аудита, потеря state,
    # double-write metrics). Занят → тик пропускаем: следующий через ~20с, потеря недопустима.
    # Без блокировки нельзя гарантировать однократное уведомление.
    lock_file = None
    try:
        lock_path = Path(str(WATCHDOG_STATE) + ".lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_file = open(lock_path, "w")
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            _log.debug("watchdog: параллельный прогон держит lock — тик пропущен")
            lock_file.close()
            lock_file = None
            return 0 if cur == "ok" else 1
    except OSError as exc:
        if lock_file is not None:
            lock_file.close()
            lock_file = None
        _log.warning("watchdog: lock-файл недоступен (%s) — тик пропущен", exc)
        return 1
    try:
        return _cmd_watchdog_locked(result)
    finally:
        if lock_file is not None:
            lock_file.close()  # освобождает flock


def _chatgpt_wifi_failure(result):
    """Не тревожим при намеренно отключённом SOCKS, пока нет признаков сбоя."""
    if not any(check.get("wifi_socks_off") for check in result["checks"]):
        return False
    for row in result["routes"]:
        if row["id"] == "desktop" and row["delivery"] == "down":
            return True
        if row["id"] == "chromium" and any(
                sock["path"] == "direct" and sock["state"] == "SYN_SENT"
                for process in row["processes"] for sock in process["sockets"]):
            return True
    return False


def _cmd_watchdog_locked(result):
    """Критическая секция watchdog'а — вызывается только под flock (см. cmd_watchdog)."""
    _record_watchdog_lifecycle()
    _record_watchdog_metrics(result)
    cur = result["status"]
    # Канонический вид набора (round 4 P2): sorted — порядок перечисления драйверов не
    # событие, иначе перестановка [a,b]→[b,a] давала ложный Ping и ложный audit-diff.
    failed = sorted({c["name"] for c in result["checks"] if not c["ok"] and not c.get("info")})
    # #362 п.2: notify-состав. Туннель ниже флап-порога (единичный/редкий провал, не
    # устойчивый) не входит в состав пушей — пары «+»/«−» молчат; вердикт check_all
    # (status + detail с цифрами окна) остаётся честным для doctor//health (cycle-review:
    # гейт не меняет общий вердикт, только нотификации). Fail-open: нет данных окна →
    # состав как есть; vendor-outage (#207) гейту не подлежит.
    tun_check = next((c for c in result["checks"] if c.get("id") == "tunnel"), None)
    # Диагноз 2026-10-04 (эпизод 14:51–15:08: 6 однотиковых флапов, все события с
    # failed=[]): гейт вырезает туннель из notify-состава (пуши молчат — верно), но
    # статус-событие теряло виновника. gated — вырезанный состав ИМЕНАМИ: детали
    # («2/11 фейлов…») меняются каждый тик и сломали бы дедуп события.
    gated = []
    if (tun_check is not None and not tun_check["ok"] and not tun_check.get("info")
            and tun_check.get("category") != "vendor-outage"):
        # #362 review (тред 4): stats кладёт _apply_tunnel_window_gate (одно чтение окна
        # на тик); ключа нет (vendor-outage/живой туннель/битые метрики) — fail-open.
        stats = tun_check.get("window_stats")
        if (stats and stats["samples"] >= metrics_store.MIN_WINDOW_SAMPLES
                and stats["rate"] < _tunnel_fail_rate_threshold()):
            gated = [tun_check["name"]]
            failed = [name for name in failed if name != tun_check["name"]]
    prev = _read_watchdog_prev_state()
    prev_status = prev["status"] if prev else ""
    prev_failed = prev["failed"] if prev else None
    # legacy-prev без ключа (до 2026-10-04) → [] (одноразовое лишнее событие при
    # апгрейде допустимо; дальше дедуп симметричен по именам)
    prev_gated = (prev.get("gated")
                  if isinstance(prev, dict) and isinstance(prev.get("gated"), list) else [])
    # notified_failed — уже объявленные сбои эпизода. Не продвигается при
    # подавленном cooldown'ом событии, иначе подавленная смена состава терялась бы навсегда.
    notified_failed = prev["notified_failed"] if prev else None
    # #358 п.2: гистерезис — кандидат нового состава и сколько проб подряд он держится.
    pending_failed = prev["pending_failed"] if prev else None
    pending_streak = prev["pending_streak"] if prev else 0
    # #358 п.1: причины деградации добавившихся — detail пробы (info-чеки не в failed,
    # но гвард дешёвый и явный). O(1) по состоянию, новых проб нет.
    reasons = {c["name"]: proxy_routes.safe_detail(c["detail"]) for c in result["checks"]
               if not c["ok"] and not c.get("info") and isinstance(c.get("detail"), str)
               and c["detail"]}
    # Атрибуция «почему тормозит» — только когда туннель в notify-составе (driver,
    # тот же structural-key, что у флап-гейта). События статуса редки (audit пишет
    # только изменения, флап-гейт фильтрует осцилляцию) → тяжёлое чтение метрик-
    # и netprobe-хвостов здесь приемлемо; пуш ниже переиспользует заметку.
    tun_driver = any(c.get("id") == "tunnel" and not c["ok"] and not c.get("info")
                     for c in result["checks"])
    segment_note = _tunnel_parameter_note() if tun_driver else None
    # #396: класс-вердикт приоритетнее легаси netprobe-заметки — он разделяет
    # провайдер/залип стека/туннель/сайт/потери, а считается бесплатно на том же
    # write-тике (sidecar). unknown/ok/нет данных → легаси-заметка (fail-open).
    _attr = cached_attribution()
    if (tun_driver and isinstance(_attr, dict)
            and _attr.get("verdict") not in (None, "unknown", "ok")):
        segment_note = (f"{_attr['verdict']}: {_attr.get('culprit')} — {_attr.get('detail')}"
                        )[:_SEGMENT_NOTE_MAX]
    # M для счётчика «N из M проверок» — все driver-чеки пробы (не только упавшие).
    driver_total = sum(1 for c in result["checks"] if not c.get("info"))

    # Audit-JSONL статуса (#315 п.2): ДО нотификаций и без cooldown — форензика полная,
    # даже когда звук затроттлен. Fresh-прогон (prev=None) — тихий baseline, как lifecycle.
    if prev is not None:
        _append_watchdog_status_event(
            {"status": prev_status, "failed": prev_failed, "gated": prev_gated},
            {"status": cur, "failed": failed, "gated": gated},
            reasons=reasons, segment=segment_note)

    # #509: notified_failed — объединение объявленных драйверов до устойчивого OK.
    # Уход и возврат части того же сбоя видны в аудите, но не создают новую пару.
    old = prev or {}
    announced = old.get("announced", old.get("down_push_sent", False))
    now = time.time()
    down_reserved = old.get("down_reserved", False)
    last_event = old.get("transition")
    if isinstance(last_event, dict):
        age = now - _state_float(last_event, "checked_at")
        if not 0 <= age <= _watchdog_heartbeat_stale_sec():
            # После сна/ребута подтверждаем заново, но не забываем сам эпизод.
            pending_failed, pending_streak = None, 0
            old["recovery_streak"] = 0
            if old.get("chatgpt_wifi_streak", 0) < _degraded_confirm_probes():
                old["chatgpt_wifi_streak"] = 0
    notice = None
    last_push = prev["last_degraded_push"] if prev else 0.0
    # После предупреждения не повторяем его при исчезновении SYN_SENT между попытками.
    threshold = _degraded_confirm_probes()
    wifi_streak = (prev or {}).get("chatgpt_wifi_streak", 0)
    wifi_alert = False
    if wifi_streak >= threshold:
        if any(row["id"] == "system" and row.get("xray_socks_enabled") for row in result.get("routes", [])):
            wifi_streak = 0
    elif cur == "degraded" and _chatgpt_wifi_failure(result):
        wifi_streak += 1
        wifi_alert = wifi_streak == threshold
    else:
        wifi_streak = 0
    last_down_push = prev["last_down_push"] if prev else 0.0
    down_push_sent = bool(prev["down_push_sent"]) if prev else False
    recovery = old.get("recovery_streak", 0) + 1 if cur == "ok" else 0
    candidate = cur in ("degraded", "down") and bool(failed) and (
        (cur == "down" and not down_push_sent and not down_reserved and prev_status in ("", "ok", "degraded", "down"))
        or (cur == "degraded" and prev_status in ("", "ok") and not announced)
        or (notified_failed is not None and bool(set(failed) - set(notified_failed))))
    if candidate:
        same = pending_failed == failed and old.get("pending_status", cur) == cur
        pending_streak = pending_streak + 1 if same else 1
        pending_failed = failed
    else:
        pending_failed, pending_streak = None, 0
    confirmed = pending_streak >= threshold
    reported = failed
    if recovery >= threshold:
        down_reserved = False
        if down_push_sent:
            notice = ("Восстановлено", "Glass")
        elif announced and notified_failed:
            names = ", ".join(_short_check_name(n) for n in notified_failed)
            notice = (f"Деградация прошла (было: {names})", "Glass")
        announced, down_push_sent, notified_failed = False, False, []
        recovery = 0
    elif wifi_alert:
        notice = ("ChatGPT не подключается. Включи SOCKS в «Wi-Fi → Подробнее → Прокси».", "Ping")
        reported = {_CHATGPT_CHROMIUM_CHECK, _CHATGPT_WORKSPACE_CHECK}.intersection(failed)
    elif confirmed and cur == "down" and not down_push_sent:
        if now - last_down_push >= _down_notify_cooldown_sec():
            notice = (f"Упало: {', '.join(_short_check_name(n) for n in failed)}", "Basso")
    elif confirmed and now - last_push >= _degraded_notify_cooldown_sec():
        # Формат под баннер macOS (~90 видимых симв., 2 строки): тех. характеристики
        # — вперёд; дубль имён/причин и скобки-описания имён — долой. Вход в
        # деградацию: состав + спец; смена состава: delta + текущий состав + спец.
        label = f"Деградация {len(failed)}/{driver_total}" if driver_total else "Деградация"
        short_failed = [_short_check_name(n) for n in failed]
        if prev_status in ("", "ok") or notified_failed in (None, []):
            # #353 п.2: вход в деградацию — весь состав виден целиком; #358: при
            # гистерезисном подтверждении notified=[] — это вход, не смена.
            body = ", ".join(short_failed)
        else:
            diff_added = sorted(set(failed) - set(notified_failed))
            diff_removed = sorted(set(notified_failed) - set(failed))
            delta = []
            if diff_added:
                delta.append("+" + ", +".join(_short_check_name(n) for n in diff_added))
            if diff_removed:
                delta.append("−" + ", −".join(_short_check_name(n) for n in diff_removed))
            body = "; ".join(delta) + f"; деградируют: {', '.join(short_failed)}"
        # Тех. характеристики: компакт detail'а первого (sorted) driver'а с причиной —
        # kind отказа, rc=NN + err-фраза, окно «6/12 фейлов/15м» (#кампания-2026-09).
        spec = ""
        for name in sorted(failed):
            if reasons.get(name):
                spec = _compact_reason(reasons[name])
                break
        msg = f"{label}: {body}"
        if spec:
            msg += f" — {spec}"
        if segment_note:
            msg += f"; {_segment_short(segment_note)}"
        notice = (msg, "Ping")

    if result.get("default_route") == "vpn":
        result["vpn_warning"] = bool(_vpn_socks_note())
    transition = health_transition(result, now, old.get("transition"))
    state = {
        "status": cur, "failed": failed, "gated": gated, "transition": transition,
        "notified_failed": notified_failed if notified_failed is not None else (failed if prev and prev_status == cur else []),
        "announced": announced, "down_push_sent": down_push_sent, "down_reserved": down_reserved,
        "last_degraded_push": last_push, "last_down_push": last_down_push,
        "pending_failed": pending_failed, "pending_streak": pending_streak,
        "pending_status": cur, "recovery_streak": recovery, "chatgpt_wifi_streak": wifi_streak,
    }
    # Фиксируем намерение ДО вызова osascript. При аварийном выходе между
    # вызовом и его подтверждением не повторяем пуш и не обещаем восстановление.
    reserved = dict(state)
    if notice and notice[1] != "Glass":
        reserved.update(notified_failed=sorted(set(notified_failed or []) | set(reported)),
                        pending_failed=None, pending_streak=0)
        if notice[1] == "Basso":
            reserved["down_reserved"] = True
            reserved["last_down_push"] = now
        elif not wifi_alert:
            reserved["last_degraded_push"] = now
    if not _write_watchdog_state(WATCHDOG_STATE, reserved):
        _log.warning("watchdog state write failed; notification skipped")
        return 1
    if notice:
        sent = _notify(*notice) is not False
        if sent and notice[1] != "Glass":
            reserved.update(announced=True, down_push_sent=down_push_sent or notice[1] == "Basso")
        elif not sent:
            reserved = state
            if notice[1] == "Glass":
                reserved.update(announced=True, down_push_sent=old["down_push_sent"],
                                notified_failed=old["notified_failed"])
            elif wifi_alert:
                reserved["chatgpt_wifi_streak"] = 0
        if not _write_watchdog_state(WATCHDOG_STATE, reserved):
            _log.warning("watchdog notification result write failed")
    return 0 if cur == "ok" else 1


# ============================ #445: keeper watchdog'а ============================
def _watchdog_keeper_verdict(now, *, heartbeat_mtime, snapshot, prev,
                             stale_sec, grace_sec, cooldown_sec):
    """Чистый вердикт keeper'а (#445): push «Упало: watchdog» при доказанной смерти.

    Доказательство смерти (все три условия): heartbeat протух И это не первый прогон
    keeper'а (baseline — тихий, как lifecycle/status fresh-прогоны) И sleep-guard не
    спасает (heartbeat не старше пропуска keeper'а + grace — иначе машина спала, keeper
    тоже не тикал, тик watchdog'а догонит после пробуждения). Диагноз — по launchd-
    снапшоту (verify-dont-guess): не загружена / тики идут при молчащем heartbeat
    (crash-loop импорта — эмпирия 02.11: окно git-merge в live-чекауте валит
    `from health_probes import *`; hang даёт ту же картину первым тиком) / тиков нет
    (launchd не респавнит). Канон #315/#380: recovery («Восстановлено») только после
    прозвучавшего «Упало»; повторное «Упало» в окне cooldown молчит и НЕ двигает
    down_notified (подавленный пуш эпизод не закрывает — recovery донесёт).

    Возвращает {action, msg, sound, reason, down_notified, last_down_push}: action ∈
    {alive, baseline, wait, down, down-suppressed}; msg/sound — что пушить (None = тишина).
    """
    prev_run_ts = _state_float(prev, "prev_run_ts")
    hb_age = None if heartbeat_mtime is None else max(0.0, now - heartbeat_mtime)
    last_down_push = _state_float(prev, "last_down_push")
    if hb_age is not None and hb_age <= stale_sec:
        if prev.get("down_notified"):
            return {"action": "alive", "msg": "Восстановлено: watchdog", "sound": "Glass",
                    "reason": None, "down_notified": False, "last_down_push": last_down_push}
        return {"action": "alive", "msg": None, "sound": None, "reason": None,
                "down_notified": False, "last_down_push": last_down_push}
    if prev_run_ts <= 0.0:
        return {"action": "baseline", "msg": None, "sound": None, "reason": None,
                "down_notified": False, "last_down_push": 0.0}
    if hb_age is not None and hb_age <= max(0.0, now - prev_run_ts) + grace_sec:
        # Сон/загрузка: keeper сам не тикал, watchdog не обязан был — смерть не доказана.
        return {"action": "wait", "msg": None, "sound": None, "reason": "catchup",
                "down_notified": bool(prev.get("down_notified")),
                "last_down_push": last_down_push}
    runs = snapshot.get("runs")
    if not snapshot.get("loaded"):
        reason, msg = "unloaded", ("Упало: watchdog — джоба не загружена в launchd; "
                                   "ремонт: srouter install")
    elif prev.get("prev_runs") is not None and isinstance(runs, int) \
            and runs > prev.get("prev_runs"):
        reason, msg = "crash-loop", ("Упало: watchdog — тики идут, heartbeat не пишется "
                                     "(crash-loop импорта или файл удалён); смотри "
                                     "stderr-лог watchdog'а")
    else:
        age_txt = f"{int(hb_age)}с" if hb_age is not None else "heartbeat-файла нет"
        reason, msg = "no-ticks", (f"Упало: watchdog — тиков нет ({age_txt} без heartbeat; "
                                   "launchd не респавнит или прогон завис)")
    if prev.get("down_notified") or 0 < last_down_push <= now < last_down_push + cooldown_sec:
        return {"action": "down-suppressed", "msg": None, "sound": None, "reason": reason,
                "down_notified": bool(prev.get("down_notified")), "last_down_push": last_down_push}
    return {"action": "down", "msg": msg, "sound": "Basso", "reason": reason,
            "down_notified": True, "last_down_push": now}


def cmd_watchdog_keeper():
    """Один прогон keeper'а watchdog'а (launchd com.srouter.watchdog-keeper, раз в 300с).

    Машина без установленного watchdog'а — no-op (keeper без объекта мониторинга
    бессмыслен, иначе вечный «не загружена» каждые cooldown). Сеть не трогает: stat +
    launchctl print + osascript-push. Возвращает 0 (жив/baseline/wait) или 1 (down —
    как cmd_watchdog, для ручных прогонов).
    """
    if not WATCHDOG_PLIST.exists():
        return 0
    # Межпроцессный lock (ревью #449, паттерн cmd_watchdog Codex P1-2/P1-3): тик launchd +
    # ручной прогон могут идти параллельно — без lock оба читают один prev (дубли пушей,
    # инвертированный порядок «Упало/Восстановлено», лишний/потерянный recovery). Занят →
    # тик пропускаем: работу делает держатель, следующий тик через 300с. LOCK_NB: keeper
    # не должен висеть на чужом прогоне.
    lock_file = None
    try:
        lock_path = Path(str(WATCHDOG_KEEPER_STATE) + ".lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_file = open(lock_path, "w")
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            _log.debug("watchdog-keeper: параллельный прогон держит lock — тик пропущен")
            lock_file.close()
            lock_file = None
            return 0
    except OSError as exc:
        if lock_file is not None:
            lock_file.close()
            lock_file = None
        _log.warning("watchdog-keeper: lock-файл недоступен (%s) — тик пропущен", exc)
        return 1
    try:
        now = time.time()
        prev = _read_watchdog_state(WATCHDOG_KEEPER_STATE)
        try:
            heartbeat_mtime = WATCHDOG_STATE.stat().st_mtime
        except OSError:
            heartbeat_mtime = None
        snapshot = _launchd_job_snapshot(WATCHDOG_LABEL)
        verdict = _watchdog_keeper_verdict(
            now, heartbeat_mtime=heartbeat_mtime, snapshot=snapshot, prev=prev,
            stale_sec=_watchdog_heartbeat_stale_sec(),
            grace_sec=_WATCHDOG_KEEPER_GRACE_SEC,
            cooldown_sec=_keeper_cooldown_sec())
        # State пишется каждым прогоном (включая baseline/wait) — heartbeat самого keeper'а
        # для doctor-чека (_watchdog_keeper_liveness_check).
        state = {"prev_run_ts": now, "prev_runs": snapshot.get("runs"),
                 "down_notified": verdict["down_notified"], "last_down_push": verdict["last_down_push"]}
        if not _write_watchdog_state(WATCHDOG_KEEPER_STATE, dict(
                state, down_notified=False) if verdict["msg"] else state):
            return 1
        if verdict["msg"]:
            if _notify(verdict["msg"], verdict["sound"]) is False:
                state.update(down_notified=bool(prev.get("down_notified")),
                             last_down_push=prev.get("last_down_push", 0.0))
            if not _write_watchdog_state(WATCHDOG_KEEPER_STATE, state):
                return 1
        return 0 if verdict["action"] in ("alive", "baseline", "wait") else 1
    finally:
        if lock_file is not None:
            lock_file.close()  # освобождает flock


def main(argv=None):
    """CLI: check (отчёт) | watchdog (нотификация при переходе)."""
    import argparse
    p = argparse.ArgumentParser(prog="health", description="Health-проверки стека srouter.")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("check", help="Разовый прогон проверок, отчёт ✅/❌.")
    sub.add_parser("watchdog", help="Один прогон watchdog'а (для launchd): нотификация при переходе.")
    sub.add_parser("watchdog-keeper",
                   help="Один прогон keeper'а (#445): пуш «Упало: watchdog» при потере heartbeat.")
    sub.add_parser("ensure-split-route-root", help="Split-route при VPN up (ppp-hook, от root).")
    args = p.parse_args(argv)

    if args.cmd == "watchdog":
        return cmd_watchdog()
    if args.cmd == "watchdog-keeper":
        return cmd_watchdog_keeper()
    if args.cmd == "ensure-split-route-root":
        # ppp-hook (/etc/ppp/ip-up) — от root, route add напрямую (без osascript).
        import node_selector
        r = node_selector.ensure_split_route()
        return 0 if r.get("enabled") else 1
    # default / "check"
    result = check_all(active_claude=True)
    _print_report(result)
    return 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
