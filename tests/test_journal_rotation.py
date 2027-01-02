"""PR-4 #339: ротация journals (D2) + count-only отчёт root-snapshots (A5).

Контракт §3: D2/D3 — к примитиву rotate_metrics_log с индивидуальными дефолтами;
A5 — «чистить каталоги без manifest-ссылки старше N», но v2 §5: первая итерация —
«только считаем», удаление — отдельное явное решение оператора.

ГРАНИЦА СОГЛАСИЯ (прямое указание автора, PR-4): НИЧЕГО не удалять без явного
согласия — ротация watchdog-журналов ВЫКЛЮЧЕНА по умолчанию (env
SROUTER_WATCHDOG_LOG_ROTATE=1 включает), root-snapshots — только подсчёт/доклад.
"""
import json
import os
from datetime import datetime, timedelta, timezone

import metrics_store


# ============================ примитив: rotate_journal (обобщение rotate_metrics_log) ============================
def _write_lines(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(l + "\n" for l in lines), encoding="utf-8")


def test_rotate_journal_drops_stale_iso_timestamp_lines(tmp_path):
    """status/lifecycle-формат: JSONL с ISO 'timestamp' (не epoch 'ts' метрик) —
    обобщённый примитет обязан понимать оба через ts_of_line."""
    log = tmp_path / "status.jsonl"
    old = datetime(2026, 8, 1, tzinfo=timezone.utc)
    fresh = datetime(2026, 9, 6, tzinfo=timezone.utc)
    _write_lines(log, [
        json.dumps({"timestamp": old.isoformat(), "current": {"status": "down"}}),
        json.dumps({"timestamp": fresh.isoformat(), "current": {"status": "ok"}}),
    ])

    ok = metrics_store.rotate_journal(
        log, retention_days=14, max_bytes=1024 * 1024,
        now=datetime(2026, 9, 6, 12, tzinfo=timezone.utc),
        ts_of_line=metrics_store.iso_timestamp_ts)

    assert ok is True
    kept = [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines()]
    assert [e["current"]["status"] for e in kept] == ["ok"], "протухшее событие вырезано"


def test_rotate_journal_text_iso_prefix(tmp_path):
    """notify.log-формат: plain-text строка с ISO-префиксом ('<iso> [Sound] msg')."""
    log = tmp_path / "notify.log"
    _write_lines(log, [
        "2026-08-01T00:00:00+07:00 [Basso] упал",
        "2026-09-06T00:00:00+07:00 [Glass] восстановлен",
    ])

    ok = metrics_store.rotate_journal(
        log, retention_days=14, max_bytes=1024 * 1024,
        now=datetime(2026, 9, 6, 12, tzinfo=timezone.utc),
        ts_of_line=metrics_store.iso_prefix_ts)

    assert ok is True
    lines = log.read_text(encoding="utf-8").splitlines()
    assert lines == ["2026-09-06T00:00:00+07:00 [Glass] восстановлен"]


def test_rotate_journal_keeps_fresh_file_untouched(tmp_path):
    """Fresh-голова + размер в лимите → early-exit, файл не переписывается (inode/контент)."""
    log = tmp_path / "status.jsonl"
    fresh = datetime(2026, 9, 6, tzinfo=timezone.utc)
    content = json.dumps({"timestamp": fresh.isoformat()}) + "\n"
    log.write_text(content, encoding="utf-8")
    before = log.stat().st_mtime_ns

    ok = metrics_store.rotate_journal(
        log, retention_days=14, max_bytes=1024 * 1024,
        now=datetime(2026, 9, 6, 12, tzinfo=timezone.utc),
        ts_of_line=metrics_store.iso_timestamp_ts)

    assert ok is True
    assert log.read_text(encoding="utf-8") == content
    assert log.stat().st_mtime_ns == before, "ничего не удалялось — rewrite не нужен"


def test_rotate_journal_broken_line_is_dropped_like_metrics(tmp_path):
    """Семантика rotate_metrics_log сохранена: битая строка (ts не читается) — вырезается."""
    log = tmp_path / "status.jsonl"
    _write_lines(log, ["garbage-not-json", '{"timestamp": "2026-09-06T00:00:00+00:00"}'])

    ok = metrics_store.rotate_journal(
        log, retention_days=14, max_bytes=1024 * 1024,
        now=datetime(2026, 9, 6, 12, tzinfo=timezone.utc),
        ts_of_line=metrics_store.iso_timestamp_ts)

    assert ok is True
    assert log.read_text(encoding="utf-8").splitlines() == ['{"timestamp": "2026-09-06T00:00:00+00:00"}']


def test_rotate_metrics_log_still_delegates_canon(tmp_path):
    """rotate_metrics_log — прежняя семантика (epoch 'ts'), реализована через обобщение."""
    log = tmp_path / "metrics.jsonl"
    _write_lines(log, [
        json.dumps({"ts": 1750000000.0, "status": "ok"}),   # ~58д старше now — вырезается
        json.dumps({"ts": 1755000000.0, "status": "ok"}),
    ])

    ok = metrics_store.rotate_metrics_log(
        log, retention_days=14, max_bytes=1024 * 1024, now=1755000600.0)

    assert ok is True
    kept = [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines()]
    assert [e["ts"] for e in kept] == [1755000000.0]


# ============================ health: ротация watchdog-журналов — выключена по умолчанию ============================
def test_watchdog_journal_rotation_off_by_default(tmp_path, monkeypatch):
    """ГРАНИЦА СОГЛАСИЯ: без SROUTER_WATCHDOG_LOG_ROTATE=1 журналы НЕ трогаются —
    удаление содержимого логов только с явного согласия оператора."""
    import health

    log = tmp_path / "status.jsonl"
    _write_lines(log, ['{"timestamp": "2026-08-01T00:00:00+00:00"}'])
    monkeypatch.delenv("SROUTER_WATCHDOG_LOG_ROTATE", raising=False)
    monkeypatch.setattr(health, "WATCHDOG_STATUS_LOG", log)

    health._rotate_watchdog_journals()

    assert log.read_text(encoding="utf-8") == '{"timestamp": "2026-08-01T00:00:00+00:00"}\n'


def test_watchdog_journal_rotation_enabled_by_env(tmp_path, monkeypatch):
    """SROUTER_WATCHDOG_LOG_ROTATE=1 — осознанный opt-in: протухшие строки вырезаются.

    Канон wall-clock (PR #263): fixture-даты относительно ЗАФИКСИРОВАННОГО now
    (metrics_store._now), не живого календаря — иначе тест краснеет сам собой,
    когда даты стареют за retention (случилось 2026-09-20: 2026-09-06 вышло из 14d).
    """
    import health
    from datetime import datetime, timezone

    status = tmp_path / "status.jsonl"
    lifecycle = tmp_path / "lifecycle.jsonl"
    notify = tmp_path / "notify.log"
    _write_lines(status, [
        '{"timestamp": "2026-08-01T00:00:00+00:00"}',
        '{"timestamp": "2026-09-06T00:00:00+00:00"}',
    ])
    _write_lines(lifecycle, ['{"timestamp": "2026-08-01T00:00:00+00:00"}'])
    _write_lines(notify, ["2026-09-06T00:00:00+07:00 [Glass] восстановлен"])
    monkeypatch.setenv("SROUTER_WATCHDOG_LOG_ROTATE", "1")
    monkeypatch.setattr(health, "WATCHDOG_STATUS_LOG", status)
    monkeypatch.setattr(health, "WATCHDOG_LIFECYCLE_LOG", lifecycle)
    monkeypatch.setattr(health, "WATCHDOG_NOTIFY_LOG", notify)
    # frozen now = 2026-09-10: cutoff retention(14d) = 2026-08-27 → 2026-08-01 протух,
    # 2026-09-06 свеж.
    monkeypatch.setattr(metrics_store, "_now",
                        lambda now=None: datetime(2026, 9, 10, tzinfo=timezone.utc).timestamp())

    health._rotate_watchdog_journals()

    assert status.read_text(encoding="utf-8").splitlines() == ['{"timestamp": "2026-09-06T00:00:00+00:00"}']
    assert lifecycle.read_text(encoding="utf-8") == "", "протухший lifecycle вырезан целиком"
    assert notify.read_text(encoding="utf-8").splitlines() == ["2026-09-06T00:00:00+07:00 [Glass] восстановлен"]


def test_metrics_hourly_gate_calls_journal_rotation(tmp_path, monkeypatch):
    """Интеграция: journal-ротация висит на том же hourly-гейте, что и metrics-ротация
    (не отдельный таймер; при выключенной ручке — дешёвый no-op)."""
    import health

    calls = []
    monkeypatch.setattr(health, "_rotate_watchdog_journals", lambda: calls.append(1))
    monkeypatch.delenv("SROUTER_WATCHDOG_LOG_ROTATE", raising=False)
    # честный прогон _record_watchdog_metrics с fresh-write и истёкшим last_rotate
    state_path = tmp_path / "metrics-state.json"
    monkeypatch.setattr(health, "WATCHDOG_METRICS_STATE", state_path)
    tun_check = {"id": "tunnel", "ok": True,
                 "timing": {"connect_ms": 1, "tls_ms": 2, "ttfb_ms": 3, "total_ms": 4}}
    metrics_log = tmp_path / "metrics.jsonl"
    monkeypatch.setattr(metrics_store, "METRICS_LOG", metrics_log)
    # Форма опций — из настоящей _metrics_probe_options: ручная заглушка отстала от контракта
    # (health читает opts["bulk_bytes"] до часового гейта, KeyError глотался внешним
    # fail-soft, и ротация не вызывалась). Здесь меняются только ручки самого гейта.
    real_options = health._metrics_probe_options
    monkeypatch.setattr(health, "_metrics_probe_options", lambda: {
        **real_options(), "enabled": True, "interval_sec": 60, "retention_days": 7})
    # Классы direct/bulk — настоящие сетевые пробы; для гейта достаточно пустого результата.
    monkeypatch.setattr(health, "_direct_up", lambda **_: (None, None, []))
    monkeypatch.setattr(health, "_bulk_probe", lambda **_: None)

    health._record_watchdog_metrics({"checks": [tun_check]})

    assert calls == [1], "hourly-гейт метрик дёрнул и journal-ротацию"


# ============================ A5: count-only отчёт root-snapshots ============================
def _layout(tmp_path, *, backup_root=None, manifest_path=None):
    import privoxy_system

    root = backup_root or tmp_path / "backups" / "privoxy"
    return privoxy_system.ProtectedLayout(
        manifest_path=manifest_path or tmp_path / "privoxy" / "manifest.json",
        backup_root=root,
    ), root


def _make_snapshot(backup_root, name, age_days):
    d = backup_root / name
    d.mkdir(parents=True)
    stamp = datetime.now(timezone.utc) - timedelta(days=age_days)
    os.utime(d, (stamp.timestamp(), stamp.timestamp()))
    return d


def test_snapshot_report_counts_unreferenced_old_dirs(tmp_path):
    """A5 (контракт §3/v2 §5): count-only — старые каталоги без manifest-ссылки
    перечисляются, но НЕ удаляются (удаление — отдельное явное решение оператора)."""
    import privoxy_system

    layout, backup_root = _layout(tmp_path)
    referenced = _make_snapshot(backup_root, "2026-08-01T000000Z-aaa", age_days=40)
    previous = _make_snapshot(backup_root, "2026-08-05T000000Z-bbb", age_days=35)
    stale = _make_snapshot(backup_root, "2026-08-10T000000Z-ccc", age_days=30)
    fresh_unref = _make_snapshot(backup_root, "2026-09-05T000000Z-ddd", age_days=1)
    layout.manifest_path.parent.mkdir(parents=True, exist_ok=True)
    layout.manifest_path.write_text(json.dumps({
        "backup_dir": str(referenced),
        "previous_protection_backup_dir": str(previous),
    }), encoding="utf-8")

    report = privoxy_system.snapshot_accumulation_report(layout=layout, older_than_days=28)

    assert report["old_unreferenced"] == [str(stale)], report
    assert set(report["referenced"]) == {str(referenced), str(previous)}
    # НИЧЕГО не удалено (count-only)
    assert stale.exists() and fresh_unref.exists() and referenced.exists() and previous.exists()


def test_snapshot_report_protects_any_manifest_path_inside_backup_root(tmp_path):
    """#360: protect наследует из previous-манифеста user_plist_backup — путь ВНУТРИ
    снапшота на две генерации старше previous_protection_backup_dir. Защита — белый
    список путей из ВСЕХ манифест-значений внутри backup_root, а не хардкод двух ключей:
    иначе report считает живой источник restore'а кандидатом на чистку (doctor врёт)."""
    import privoxy_system

    layout, backup_root = _layout(tmp_path)
    gen_a = _make_snapshot(backup_root, "2026-08-01T000000Z-aaa", age_days=40)
    gen_b = _make_snapshot(backup_root, "2026-08-05T000000Z-bbb", age_days=35)
    gen_c = _make_snapshot(backup_root, "2026-08-10T000000Z-ccc", age_days=30)
    stale = _make_snapshot(backup_root, "2026-08-12T000000Z-ddd", age_days=28.5)
    plist_backup = gen_a / "user" / "homebrew.mxcl.privoxy.plist"
    plist_backup.parent.mkdir(parents=True)
    plist_backup.write_bytes(b"original-launchagent")
    # файл внутри каталога поднимает его mtime — возвращаем возраст генерации
    stamp = datetime.now(timezone.utc) - timedelta(days=40)
    os.utime(gen_a, (stamp.timestamp(), stamp.timestamp()))
    layout.manifest_path.parent.mkdir(parents=True, exist_ok=True)
    layout.manifest_path.write_text(json.dumps({
        "backup_dir": str(gen_c),
        "previous_protection_backup_dir": str(gen_b),
        "user_plist_backup": str(plist_backup),
    }), encoding="utf-8")

    report = privoxy_system.snapshot_accumulation_report(layout=layout, older_than_days=28)

    assert set(report["referenced"]) == {str(gen_a), str(gen_b), str(gen_c)}, report
    assert report["old_unreferenced"] == [str(stale)], report
    # rotate по тому же отчёту не удаляет A, пока манифест ссылается на его содержимое
    result = privoxy_system.rotate_old_snapshots(layout=layout, older_than_days=28,
                                                 enforce_root=False)
    assert result["ok"] is True, result
    assert result["deleted"] == [str(stale)], result
    assert plist_backup.exists(), "живая user_plist_backup-ссылка удалена ротацией (#360)"


def test_snapshot_report_no_manifest_marks_all_old_as_candidates(tmp_path):
    """Manifest отсутствует → все старые каталоги кандидаты, но опять же БЕЗ удаления
    (fail-closed: manifest_missing мы не знаем, что уже не нужно)."""
    import privoxy_system

    layout, backup_root = _layout(tmp_path)
    old = _make_snapshot(backup_root, "2026-08-01T000000Z-aaa", age_days=40)

    report = privoxy_system.snapshot_accumulation_report(layout=layout, older_than_days=28)

    assert report["old_unreferenced"] == [str(old)]
    assert report["manifest_missing"] is True
    assert old.exists()


def test_snapshot_report_unreadable_root_is_fail_soft(tmp_path):
    """0700 root-каталог из user-процесса → error-поле, не исключение (doctor-грань)."""
    import privoxy_system

    layout, _ = _layout(tmp_path, backup_root=tmp_path / "nonexistent-root",
                        manifest_path=tmp_path / "nonexistent-root-manifest.json")

    report = privoxy_system.snapshot_accumulation_report(layout=layout)

    assert report["old_unreferenced"] == []
    assert report["error"], "сбой чтения отражён в report, не брошен"


def test_doctor_edge_warns_on_root_snapshot_accumulation(tmp_path, monkeypatch):
    """Doctor-грань (PR-3 health_backups) подхватывает A5-отчёт: старые каталоги без
    manifest-ссылки → warn «накопление root-snapshots» (count-only, без удаления)."""
    import health_backups
    import privoxy_system

    state = tmp_path / "srouter.local.json"
    state.write_text(json.dumps({"schema_version": 1, "detected_environment": {}}),
                     encoding="utf-8")
    monkeypatch.setattr(
        privoxy_system, "snapshot_accumulation_report",
        lambda *a, **kw: {"error": "", "older_than_days": 28,
                          "old_unreferenced": ["/Library/.../2026-08-01T000000Z-aaa"]})

    result = health_backups.check_backup_slots(state_path=state)

    assert any("root-snapshots" in f for f in result["findings"]), result["findings"]


# ============================ A5: opt-in удаление stale root-snapshots ============================
# Вторая итерация контракта §3/v2 §5: count-only итерация состоялась (#354) — теперь
# удаление, но по-прежнему только явное решение оператора (opt-in), с fail-closed
# инвариантами PR-2: manifest-поинтеры protected, окно хранит свежих, сбой — best-effort.

def test_rotate_old_snapshots_deletes_only_old_unreferenced(tmp_path):
    """Удаляются ТОЛЬКО каталоги без manifest-ссылки старше N. Manifest-поинтеры
    (backup_dir/previous_protection_backup_dir) — protected, как state-поинтеры в
    PR-2; не-referenced моложе окна переживают ротацию."""
    import privoxy_system

    layout, backup_root = _layout(tmp_path)
    referenced = _make_snapshot(backup_root, "2026-08-01T000000Z-aaa", age_days=40)
    previous = _make_snapshot(backup_root, "2026-08-05T000000Z-bbb", age_days=35)
    stale = _make_snapshot(backup_root, "2026-08-10T000000Z-ccc", age_days=30)
    fresh_unref = _make_snapshot(backup_root, "2026-09-05T000000Z-ddd", age_days=1)
    layout.manifest_path.parent.mkdir(parents=True, exist_ok=True)
    layout.manifest_path.write_text(json.dumps({
        "backup_dir": str(referenced),
        "previous_protection_backup_dir": str(previous),
    }), encoding="utf-8")

    result = privoxy_system.rotate_old_snapshots(layout=layout, older_than_days=28,
                                                 enforce_root=False)

    assert result["ok"] is True
    assert result["deleted"] == [str(stale)]
    assert result["failed"] == []
    assert referenced.exists() and previous.exists() and fresh_unref.exists()


def test_rotate_old_snapshots_manifest_missing_deletes_nothing(tmp_path):
    """Fail-closed: manifest отсутствует/бит → неизвестно, что уже не нужно → НИЧЕГО
    не удаляется (тот же инвариант, что у count-only отчёта, только для удаления)."""
    import privoxy_system

    layout, backup_root = _layout(tmp_path)
    old = _make_snapshot(backup_root, "2026-08-01T000000Z-aaa", age_days=40)

    result = privoxy_system.rotate_old_snapshots(layout=layout, older_than_days=28,
                                                 enforce_root=False)

    assert result["ok"] is True
    assert result["deleted"] == []
    assert result["reason"] == "manifest_missing"
    assert old.exists()


def test_rotate_old_snapshots_best_effort_on_failure(tmp_path):
    """Сбой удаления одного каталога не останавливает остальные — best-effort report
    (канон PR-2: «сбой unlink — best-effort report»)."""
    import privoxy_system

    layout, backup_root = _layout(tmp_path)
    first = _make_snapshot(backup_root, "2026-08-01T000000Z-aaa", age_days=40)
    second = _make_snapshot(backup_root, "2026-08-02T000000Z-bbb", age_days=39)
    layout.manifest_path.parent.mkdir(parents=True, exist_ok=True)
    layout.manifest_path.write_text(json.dumps({"backup_dir": ""}), encoding="utf-8")

    real_rmtree = privoxy_system.shutil.rmtree

    def flaky_rmtree(path, *args, **kwargs):
        if str(path) == str(first):
            raise OSError("EBUSY: snapshot busy")
        return real_rmtree(path, *args, **kwargs)

    result = privoxy_system.rotate_old_snapshots(layout=layout, older_than_days=28,
                                                 enforce_root=False, rmtree=flaky_rmtree)

    assert result["deleted"] == [str(second)]
    assert result["failed"] == [{"path": str(first), "error": "EBUSY: snapshot busy"}]
    assert first.exists() and not second.exists()


def test_rotate_old_snapshots_requires_root(tmp_path, monkeypatch):
    """0700 root-каталог чистит только root: не-root → root_required, ничего не удалено."""
    import privoxy_system

    layout, backup_root = _layout(tmp_path)
    old = _make_snapshot(backup_root, "2026-08-01T000000Z-aaa", age_days=40)
    layout.manifest_path.parent.mkdir(parents=True, exist_ok=True)
    layout.manifest_path.write_text(json.dumps({"backup_dir": ""}), encoding="utf-8")
    monkeypatch.setattr(privoxy_system.os, "geteuid", lambda: 501)

    result = privoxy_system.rotate_old_snapshots(layout=layout, older_than_days=28)

    assert result["ok"] is False
    assert result["error"] == "root_required"
    assert old.exists()


def test_helper_main_maps_snapshot_rotation_flags(monkeypatch):
    """A5 opt-in доходит до protect_as_root явным флагом: env НЕ переходит границу
    sudo (канон привилегированной границы — явные args, не ambient-env)."""
    import privoxy_system

    captured = []

    def fake_protect(**kwargs):
        captured.append(kwargs)
        return {"ok": True}

    monkeypatch.setattr(privoxy_system, "protect_as_root", fake_protect)
    base = ["protect", "--username", "axisrow", "--uid", "501",
            "--prefix", "/opt/homebrew", "--config", "/tmp/staged-config"]

    privoxy_system.helper_main(base + ["--rotate-snapshots", "--snapshot-older-than-days", "14"])
    privoxy_system.helper_main(list(base))

    assert captured[0]["rotate_snapshots"] is True
    assert captured[0]["snapshot_older_than_days"] == 14
    assert captured[1]["rotate_snapshots"] is False
    assert captured[1]["snapshot_older_than_days"] is None
