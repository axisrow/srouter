import json
from pathlib import Path

import install_lib
import install_plist
import sys_probe


class FakeRunner:
    def __init__(self, responses=None):
        self.responses = responses or {}
        self.calls = []
        self.dns = {}

    def __call__(self, cmd, timeout):
        self.calls.append(list(cmd))
        key = tuple(cmd)
        if key in self.responses:
            return self.responses[key]
        if cmd[0] == install_lib.NETWORKSETUP and cmd[1] == "-getdnsservers":
            servers = self.dns.get(cmd[2], [])
            return {"rc": 0, "out": "\n".join(servers) if servers else "There aren't any DNS Servers set on Wi-Fi.\n",
                    "err": "", "timeout": False}
        if cmd[0] == install_lib.NETWORKSETUP and cmd[1] == "-setdnsservers":
            self.dns[cmd[2]] = [] if cmd[3:] == ["Empty"] else cmd[3:]
        # `launchctl print <domain>/<label>` по умолчанию → rc=113 (service-not-found = НЕ загружен):
        # в install-окружении реальный агент не поднят. Иначе default rc=0 читался бы как «загружен»
        # → poll _launchd_unload крутил бы полный settle (домен-осознанная проверка, cycle-review #93).
        if len(cmd) > 1 and cmd[1] == "print":
            return {"rc": 113, "out": "", "err": "Could not find service", "timeout": False}
        return {"rc": 0, "out": "", "err": "", "timeout": False}


def _env(tmp_path):
    return install_lib.InstallEnv(
        root=Path(__file__).resolve().parent.parent,
        prefix=tmp_path / "homebrew",
        state_path=tmp_path / "srouter.local.json",
        launchagent_dir=tmp_path / "LaunchAgents",
        now="2026-06-29T00:00:00Z",
    )


def _port_checker_managed_up(calls):
    """port_checker, правдиво моделирующий реальный сервис для apply-тестов (issue #115).

    После фикса #115 _restart_component делает stop→poll освобождения→start→poll поднятия: успех
    рестарта подтверждается поднятием порта (verify-dont-guess, не фиксированный sleep). Прежний
    `lambda *_: False` означал «порт никогда не поднят» → restart_failed. Этот probe читает ленту
    вызовов runner (список calls): до `brew services start <name>` порт свободен (нет foreign_port
    в build_plan), после — поднят.
    """
    def check(host, port, _timeout=0.5):
        for cmd in calls:
            if "services" in cmd and "start" in cmd[cmd.index("services"):]:
                name = cmd[cmd.index("services") + 2]
                _, svc_port = install_lib.PORTS[name]
                if svc_port == port:
                    return True
        return False
    return check


def test_plan_does_not_write_local_state(tmp_path):
    env = _env(tmp_path)

    plan = install_lib.build_plan(env=env, runner=FakeRunner(), port_checker=lambda *_: False)

    assert plan["mode"] == "plan"
    assert not env.state_path.exists()


def test_install_lib_reuses_shared_probe_helpers():
    assert install_lib.run is sys_probe.run
    assert install_lib.port_open is sys_probe.port_open
    assert install_lib._parse_brew_services is sys_probe.parse_brew_services


def test_conflict_detection_reports_foreign_config_and_port_owner(tmp_path):
    env = _env(tmp_path)
    config_path = env.component_paths("privoxy")["config"]
    config_path.parent.mkdir(parents=True)
    config_path.write_text("listen-address 127.0.0.1:8118\n", encoding="utf-8")
    lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nforeign 123 me 5u IPv4 0t0 TCP 127.0.0.1:8118 (LISTEN)\n"
    runner = FakeRunner({(install_lib.LSOF, "-nP", "-iTCP:8118", "-sTCP:LISTEN"): {"rc": 0, "out": lsof, "err": "", "timeout": False}})

    plan = install_lib.build_plan(env=env, runner=runner, port_checker=lambda host, port, timeout=0.5: port == 8118)
    privoxy = plan["components"]["privoxy"]

    assert privoxy["conflict"] is True
    assert "foreign_config" in privoxy["conflicts"]
    assert "foreign_port" in privoxy["conflicts"]
    assert privoxy["port_owner"]["pid"] == "123"


def test_apply_blocks_without_confirm_and_without_writing_state(tmp_path):
    env = _env(tmp_path)

    result = install_lib.apply_install(env=env, confirm=False, choices={}, runner=FakeRunner(), port_checker=lambda *_: False)

    assert result["ok"] is False
    assert result["blocked"] == ["confirmation_required"]
    assert not env.state_path.exists()


# ============================ issue #416: авто-дефолт вместо квиза adopt/overwrite/skip ============================
# Прежний контракт: foreign_config/foreign_port без явного выбора БЛОКИРОВАЛИ apply (квиз из трёх
# слов в TTY, rc=2 в non-TTY). Инцидент 2026-10-10: uninstall → install после сбоя стека упирался в
# квиз. Новый контракт: дефолтный путь — backup (.srouter-backup-<ts>) → перегенерация → рестарт,
# без единого слова от пользователя; adopt/skip — только флагами для скриптов/edge-кейсов.
def test_apply_auto_overwrites_foreign_config_with_backup(tmp_path):
    """#416: foreign_config без выбора → авто-путь: backup оригинала → конфиг с маркером → rc=ok.

    Раньше: blocked=['privoxy']. Теперь: apply молча проходит дефолтным путём, оригинал
    сохранён в .srouter-backup-*, action несёт ссылку на backup (отчёт «что перезаписано, где backup»).
    """
    env = _env(tmp_path)
    config_path = env.component_paths("privoxy")["config"]
    config_path.parent.mkdir(parents=True)
    config_path.write_text("foreign config\n", encoding="utf-8")

    runner = FakeRunner()
    result = install_lib.apply_install(env=env, confirm=True, choices={},
                                       runner=runner, port_checker=_port_checker_managed_up(runner.calls))

    assert result["ok"] is True, f"foreign_config авторазрешается дефолтным путём с backup: {result}"
    backup_path = config_path.with_name("config.srouter-backup-2026-06-29T000000Z")
    assert backup_path.read_text(encoding="utf-8") == "foreign config\n", "оригинал сохранён в backup"
    assert install_lib.MARKER in config_path.read_text(encoding="utf-8"), "конфиг перегенерирован"
    state = json.loads(env.state_path.read_text(encoding="utf-8"))
    assert state["detected_environment"]["privoxy"]["management"]["provenance"] == "overwrote"
    action = next(a for a in result["actions"] if a["component"] == "privoxy")
    assert action["backup"] == str(backup_path), "action несёт backup для отчёта оператору"


def test_apply_auto_resolves_foreign_port_without_choice(tmp_path):
    """#416: foreign_port (порт занят чужим слушателем, конфига нет) — тоже авто-путь, не блок.

    Перезапись не создаёт backup (файла не было); рестарт остаётся fail-closed (порт не освободился
    → restart_failed), но это сбой рестарта, а не «выбор обязателен».
    """
    env = _env(tmp_path)
    lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nforeign 123 me 5u IPv4 0t0 TCP 127.0.0.1:10808 (LISTEN)\n"
    runner = FakeRunner({(install_lib.LSOF, "-nP", "-iTCP:10808", "-sTCP:LISTEN"):
                         {"rc": 0, "out": lsof, "err": "", "timeout": False}})

    result = install_lib.apply_install(env=env, confirm=True, choices={},
                                       runner=runner, port_checker=_port_checker_managed_up(runner.calls))

    assert result["ok"] is True, f"foreign_port авторазрешается: {result}"
    assert "xray" not in (result.get("blocked") or [])


def test_apply_still_blocks_non_brew_binary_without_explicit_choice(tmp_path, monkeypatch):
    """#416 граница: non_brew_binary НЕ входит в авто-дефолт — чужой бинарник рядом это не «чужой
    конфиг», перезапись конфига его не решает; install при живом чужом бинарнике = конкуренция.
    Требует явного флага (--privoxy adopt|overwrite|skip), квиз больше не спрашивает.
    """
    env = _env(tmp_path)
    config_path = env.component_paths("privoxy")["config"]
    config_path.parent.mkdir(parents=True)
    config_path.write_text("foreign config\n", encoding="utf-8")
    fake_non_brew = tmp_path / "foreign-bin" / "privoxy"
    fake_non_brew.parent.mkdir(parents=True)
    fake_non_brew.write_text("#!/bin/sh\n", encoding="utf-8")
    original_paths = env.component_paths

    def paths_with_non_brew(name):
        paths = dict(original_paths(name))
        paths["non_brew"] = [fake_non_brew]
        return paths

    monkeypatch.setattr(env, "component_paths", paths_with_non_brew)

    result = install_lib.apply_install(env=env, confirm=True, choices={}, runner=FakeRunner(),
                                       port_checker=lambda *_: False)

    assert result["ok"] is False, "non_brew_binary без флага — блок, не авто-путь"
    assert "privoxy" in result["blocked"]
    assert config_path.read_text(encoding="utf-8") == "foreign config\n", "конфиг не тронут"


def test_apply_blocks_invalid_traffic_guard_before_writing_xray_config(tmp_path):
    env = _env(tmp_path)
    env.state_path.write_text(
        json.dumps({"traffic_guard": {"mode": "on", "domains": {"example.com": "block", "api.example.com": "allow"}}}),
        encoding="utf-8",
    )

    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={},
        runner=FakeRunner(),
        port_checker=lambda *_: False,
        install_launchagent=False,
    )

    assert result["ok"] is False
    assert result["blocked"] == ["traffic_guard_invalid"]
    assert "traffic_guard" in result["error"]
    assert "api.example.com" in result["error"]
    assert not env.component_paths("xray")["config"].exists()


def test_apply_allows_invalid_traffic_guard_when_xray_is_skipped(tmp_path):
    env = _env(tmp_path)
    env.state_path.write_text(
        json.dumps({"traffic_guard": {"mode": "auto", "domains": {"video.example.com": "block"}}}),
        encoding="utf-8",
    )

    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"xray": "skip", "privoxy": "skip", "dnsmasq": "skip"},
        runner=FakeRunner(),
        port_checker=lambda *_: False,
        install_launchagent=False,
    )

    assert result["ok"] is True
    assert all(action["mode"] == "skipped" for action in result["actions"])
    assert not env.component_paths("xray")["config"].exists()


def test_adopt_conflict_marks_component_unmanaged_and_does_not_write_config(tmp_path):
    env = _env(tmp_path)
    config_path = env.component_paths("privoxy")["config"]
    config_path.parent.mkdir(parents=True)
    config_path.write_text("foreign config\n", encoding="utf-8")

    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"privoxy": "adopt", "xray": "skip", "dnsmasq": "skip"},
        runner=FakeRunner(),
        port_checker=lambda *_: False,
    )

    assert result["ok"] is True
    assert config_path.read_text(encoding="utf-8") == "foreign config\n"
    state = json.loads(env.state_path.read_text(encoding="utf-8"))
    assert state["detected_environment"]["privoxy"]["management"] == {"mode": "adopted", "managed": False}


# ============================ #200: защита apply от перезаписи рабочего xray placeholder'ом ============================
# srouter.local.json (active_node) держит placeholder test-IP 203.0.113.x, а существующий xray config
# (managed, от прошлой генерации) держит РЕАЛЬНЫЙ VPS-address. gen_xray_config.generate_config генерит
# из local_state.active_node() → apply перезаписал бы рабочий xray placeholder'ом и сломал прокси
# (когда VPS оживёт). Защита: detect drift (placeholder + реальный в xray) → BLOCK до записи config.

def _write_managed_xray_with_vless(config_path, address):
    """Managed xray config (с srouter.marker) + vless-outbound на address — как gen_xray_config пишет.

    managed-маркер => build_plan НЕ считает foreign-conflict (apply доходит до write_config).
    """
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(json.dumps({
        "srouter": {"marker": install_lib.MARKER, "managed": True},
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "active", "protocol": "vless",
             "settings": {"vnext": [{"address": address, "port": 443}]}},
        ],
    }), encoding="utf-8")


def test_apply_blocks_placeholder_overwrite_of_real_xray_config(tmp_path):
    """ТДД #200-4: apply НЕ перезаписывает рабочий xray config (реальный address) placeholder'ом.

    Существующий xray config managed с реальным VPS 85.136.181.198; state — placeholder 203.0.113.10.
    Apply обязан BLOCK с понятной причиной, НЕ трогая рабочий config (srouter-critical-infra-24-7).
    """
    env = _env(tmp_path)
    xray_cfg = env.component_paths("xray")["config"]
    _write_managed_xray_with_vless(xray_cfg, "85.136.181.198")
    env.state_path.write_text(json.dumps({
        "nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                   "route_ip": "203.0.113.10", "enabled": True}],
        "active_node": {"name": "sg-1", "pending": None},
    }), encoding="utf-8")

    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"privoxy": "skip", "dnsmasq": "skip"},
        runner=FakeRunner(),
        port_checker=lambda *_: False,
        install_launchagent=False,
    )

    assert result["ok"] is False
    assert "xray_endpoint_overwrite_blocked" in result["blocked"]
    # РАБОЧИЙ xray config НЕ тронут — реальный address на месте
    cfg = json.loads(xray_cfg.read_text(encoding="utf-8"))
    vnext = [o for o in cfg["outbounds"] if o.get("protocol") == "vless"][0]["settings"]["vnext"]
    assert vnext[0]["address"] == "85.136.181.198"


def test_apply_allows_placeholder_when_no_real_xray_config(tmp_path):
    """Свежая инсталляция: xray config отсутствует → apply генерит из placeholder (нечего ломать).

    Блок защиты НЕ срабатывает без существующего рабочего config (fresh install — норма).
    """
    env = _env(tmp_path)
    # xray config НЕ существует
    env.state_path.write_text(json.dumps({
        "nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                   "route_ip": "203.0.113.10", "enabled": True}],
        "active_node": {"name": "sg-1", "pending": None},
    }), encoding="utf-8")

    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"privoxy": "skip", "dnsmasq": "skip"},
        runner=runner,
        port_checker=_port_checker_managed_up(runner.calls),
        install_launchagent=False,
    )

    assert result["ok"] is True, result
    # config сгенерирован (placeholder допустим — нет рабочего config для защиты)
    assert env.component_paths("xray")["config"].exists()


def test_apply_allows_overwrite_when_endpoints_synced(tmp_path):
    """local.json endpoint == xray address → synced, apply НЕ блокирует (регенерация безопасна)."""
    env = _env(tmp_path)
    xray_cfg = env.component_paths("xray")["config"]
    _write_managed_xray_with_vless(xray_cfg, "85.136.181.198")
    env.state_path.write_text(json.dumps({
        "nodes": [{"name": "sg-1", "endpoint_host": "85.136.181.198",
                   "route_ip": "85.136.181.198", "enabled": True}],
        "active_node": {"name": "sg-1", "pending": None},
    }), encoding="utf-8")

    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"privoxy": "skip", "dnsmasq": "skip"},
        runner=runner,
        port_checker=_port_checker_managed_up(runner.calls),
        install_launchagent=False,
    )

    assert result["ok"] is True, result


def test_apply_force_overrides_placeholder_block(tmp_path):
    """--force / force=True обходит блок (пользователь осознанно перезаписывает рабочий config).

    Канон more-options-better: блокировка — не абсолют, escape-hatch через явный flag (как adopt).
    """
    env = _env(tmp_path)
    xray_cfg = env.component_paths("xray")["config"]
    _write_managed_xray_with_vless(xray_cfg, "85.136.181.198")
    env.state_path.write_text(json.dumps({
        "nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                   "route_ip": "203.0.113.10", "enabled": True}],
        "active_node": {"name": "sg-1", "pending": None},
    }), encoding="utf-8")

    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"privoxy": "skip", "dnsmasq": "skip"},
        runner=runner,
        port_checker=_port_checker_managed_up(runner.calls),
        install_launchagent=False,
        force_endpoint_overwrite=True,
    )

    assert result["ok"] is True, result


def test_overwrite_conflict_backs_up_and_writes_managed_config(tmp_path):
    env = _env(tmp_path)
    config_path = env.component_paths("privoxy")["config"]
    config_path.parent.mkdir(parents=True)
    config_path.write_text("foreign config\n", encoding="utf-8")

    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"privoxy": "overwrite", "xray": "skip", "dnsmasq": "skip"},
        runner=runner,
        port_checker=_port_checker_managed_up(runner.calls),
    )

    assert result["ok"] is True
    assert install_lib.MARKER in config_path.read_text(encoding="utf-8")
    backup_path = config_path.with_name("config.srouter-backup-2026-06-29T000000Z")
    assert backup_path.read_text(encoding="utf-8") == "foreign config\n"
    state = json.loads(env.state_path.read_text(encoding="utf-8"))
    assert state["detected_environment"]["privoxy"]["backup"] == str(backup_path)


def test_apply_blocks_broken_existing_state_without_overwriting(tmp_path):
    env = _env(tmp_path)
    broken = '{ "nodes": [{"name": "real-secret-node"}], '
    env.state_path.write_text(broken, encoding="utf-8")

    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"xray": "skip", "privoxy": "skip", "dnsmasq": "skip"},
        runner=FakeRunner(),
        port_checker=lambda *_: False,
    )

    assert result["ok"] is False
    assert result["blocked"] == ["state_unreadable"]
    assert env.state_path.read_text(encoding="utf-8") == broken


def test_foreign_config_with_marker_substring_is_still_foreign_and_auto_overwritten(tmp_path):
    """Подстрока 'srouter-managed' в комментарии ≠ маркер: whole-line-контракт _has_marker.

    До #416: foreign → блок без выбора. Теперь: foreign → авто-перезапись, НО оригинал обязан
    сохраниться в backup — классификация «чужой» (не «наш по подстроке») остаётся краеугольной.
    """
    env = _env(tmp_path)
    config_path = env.component_paths("privoxy")["config"]
    config_path.parent.mkdir(parents=True)
    original = "# my own notes about srouter-managed alternatives\nlisten-address 127.0.0.1:8118\n"
    config_path.write_text(original, encoding="utf-8")

    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"xray": "skip", "dnsmasq": "skip"},
        runner=runner,
        port_checker=_port_checker_managed_up(runner.calls),
    )

    assert result["ok"] is True
    backups = list(config_path.parent.glob("config.srouter-backup-*"))
    assert backups and backups[0].read_text(encoding="utf-8") == original, \
        "оригинал (с подстрокой, но не маркером) сохранён в backup при авто-перезаписи"
    assert install_lib.MARKER in config_path.read_text(encoding="utf-8")


def test_foreign_config_with_marker_like_header_is_still_foreign_and_auto_overwritten(tmp_path):
    """'# srouter-managed: ...' — ПОХОЖАЯ на маркер первая строка, но не равная ему whole-line.

    Тот же контракт, что выше: авто-перезапись с backup (#416), классификация «чужой» сохранена.
    """
    env = _env(tmp_path)
    config_path = env.component_paths("privoxy")["config"]
    config_path.parent.mkdir(parents=True)
    original = "# srouter-managed: not generated by srouter\nlisten-address 127.0.0.1:8118\n"
    config_path.write_text(original, encoding="utf-8")

    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"xray": "skip", "dnsmasq": "skip"},
        runner=runner,
        port_checker=_port_checker_managed_up(runner.calls),
    )

    assert result["ok"] is True
    backups = list(config_path.parent.glob("config.srouter-backup-*"))
    assert backups and backups[0].read_text(encoding="utf-8") == original
    assert install_lib.MARKER in config_path.read_text(encoding="utf-8")


def test_real_text_templates_have_exact_managed_marker():
    root = Path(__file__).resolve().parent.parent

    assert install_lib._has_marker(root / "templates" / "privoxy.config") is True
    assert install_lib._has_marker(root / "templates" / "dnsmasq.conf") is True


# ============================ #416: формат плана вместо «выбор обязателен» ============================

def test_format_plan_auto_conflict_announces_backup_overwrite(tmp_path):
    """#416: авто-конфликт (foreign_config, файл существует) — объявление перезаписи с backup."""
    plan = {"state_path": "/tmp/s.json", "homebrew": {"available": True},
            "components": {"privoxy": {"conflict": True, "conflicts": ["foreign_config"],
                                       "config_present": True,
                                       "config_path": "/opt/homebrew/etc/privoxy/config",
                                       "config_managed": False, "service": "none", "port_owner": None}},
            "launchagent": {}, "state_sections_to_write": [], "backup_suffix": ".srouter-backup-<ts>"}

    text = install_lib.format_plan(plan)

    assert "apply перезапишет с backup /opt/homebrew/etc/privoxy/config.srouter-backup-<ts>" in text
    assert "выбор обязателен" not in text


def test_format_plan_non_auto_conflict_requires_flag(tmp_path):
    """#416: non_brew_binary в плане — «требуется флаг», без интерактивного выбора."""
    plan = {"state_path": "/tmp/s.json", "homebrew": {"available": True},
            "components": {"privoxy": {"conflict": True, "conflicts": ["non_brew_binary"],
                                       "config_path": "/opt/homebrew/etc/privoxy/config",
                                       "config_managed": False, "service": "none", "port_owner": None}},
            "launchagent": {}, "state_sections_to_write": [], "backup_suffix": ".srouter-backup-<ts>"}

    text = install_lib.format_plan(plan)

    assert "требуется флаг --privoxy adopt|overwrite|skip" in text
    assert "non_brew_binary" in text


def test_format_plan_port_conflict_without_config_does_not_promise_backup(tmp_path):
    """#416 (review PR #442): foreign_port БЕЗ конфига — план не обещает backup (файла нет,
    needs_backup не сработает), а честно сообщает рестарт на занятом порту.

    План — поверхность согласия для y/N: обещание несуществующего backup = ложное согласие.
    """
    plan = {"state_path": "/tmp/s.json", "homebrew": {"available": True},
            "components": {"privoxy": {"conflict": True, "conflicts": ["foreign_port"],
                                       "config_present": False,
                                       "config_path": "/opt/homebrew/etc/privoxy/config",
                                       "config_managed": False, "service": "none", "port_owner": None}},
            "launchagent": {}, "state_sections_to_write": [], "backup_suffix": ".srouter-backup-<ts>"}

    text = install_lib.format_plan(plan)

    assert "перезапишет" not in text, "файла нет — обещать backup нельзя"
    # строка-сабтайтл компонента (два пробела отступа) — именно она поверхность согласия
    sublines = [line for line in text.splitlines() if line.startswith("  ") and "apply" in line]
    assert len(sublines) == 1, text
    assert "srouter-backup" not in sublines[0], f"строка компонента без backup-обещания: {sublines[0]}"
    assert "рестарт" in sublines[0] and "порт" in sublines[0], f"честный текст про рестарт: {sublines[0]}"


# ============================ issue #110 Дефект 2: stale-managed = reclaimable (не foreign) ============================
# install через _inspect_component считает компонент foreign ТОЛЬКО по маркеру в файле (стр.386):
#   managed = config_path.exists() and _has_marker(config_path)
# State-память (detected_environment[name].management.managed, которую сам install пишет через
# _write_state_after_apply) ИГНОРИРУЕТСЯ. Поэтому «свой старый» конфиг (install ставил → state.managed=True,
# но маркер пропал при смене версии/правке) = foreign_config → конфликт → non-TTY install падает rc=2 сразу
# после uninstall. Корень #110: двойное определение managed (uninstall верит state, install верит файлу).
#
# Фикс: _inspect_component получает явный параметр prior_detected, отличает reclaimable (state.managed=True,
# маркера нет — «свой старый», авторазрешается с backup) от foreign (нет ни маркера, ни state).
# mode:"restored" — легально возвращённый uninstall'ом чужой → НЕ reclaimable (остаётся foreign).
def _write_config_without_marker(env, name, content="foreign config\n"):
    """Конфиг БЕЗ srouter-маркера (как «свой старый» после потери маркера, или истинно чужой)."""
    config_path = env.component_paths(name)["config"]
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(content, encoding="utf-8")
    return config_path


def _detected(env, name, *, mode, managed):
    """detected_environment-entry как его пишет install/uninstall (management.mode + managed)."""
    return {
        name: {
            "config_path": str(env.component_paths(name)["config"]),
            "management": {"mode": mode, "managed": managed},
        }
    }


def test_inspect_component_reclaimable_when_state_managed_but_no_marker(tmp_path):
    """Дефект 2: state mode=managed/managed=True, маркер пропал → reclaimable=True, НЕ foreign, НЕ conflict.

    На СТАРОМ коде (стр.386 — только маркер) config без маркера = managed=False → foreign_config →
    conflict=True. Фикс: prior_detected подключён, state_managed=True → managed=True, reclaimable=True.
    Тест падает TypeError (нет параметра prior_detected) → потом assert (не foreign) → потом зелёный.
    """
    env = _env(tmp_path)
    _write_config_without_marker(env, "privoxy")
    detected = _detected(env, "privoxy", mode="managed", managed=True)

    item = install_lib._inspect_component(
        "privoxy", env, FakeRunner(), lambda *_a, **_kw: False, prior_detected=detected)

    assert item["reclaimable"] is True, "state.managed=True + нет маркера → «свой старый», reclaimable"
    assert "foreign_config" not in item["conflicts"], "reclaimable НЕ foreign_config"
    assert item["conflict"] is False, "reclaimable НЕ блокирует install"


def test_inspect_component_foreign_when_no_state_no_marker(tmp_path):
    """Граница: true-foreign (entry нет в state, маркера нет) → foreign_config, конфликт, НЕ reclaimable.

    «Чужой конфиг рядом» (srouter никогда не ставил) — это легитимное состояние, но для install это
    конфликт, требующий adopt/overwrite/skip. reclaimable=False — НЕ авторазрешается.
    """
    env = _env(tmp_path)
    _write_config_without_marker(env, "privoxy")

    item = install_lib._inspect_component(
        "privoxy", env, FakeRunner(), lambda *_a, **_kw: False, prior_detected={})

    assert item["reclaimable"] is False
    assert "foreign_config" in item["conflicts"]
    assert item["conflict"] is True


def test_inspect_component_restored_is_foreign_not_reclaimable(tmp_path):
    """mode=restored — легально возвращённый uninstall'ом чужой конфиг → НЕ reclaimable, остаётся foreign.

    Uninstall при restore кладёт бывший пользовательский конфиг (без маркера) обратно и пишет
    mode:'restored' (install_lib._mark_component_restored:888). Install НЕ должен молча перезаписать
    его как «свой старый» — restored = чужой, требует явного решения. Только mode=managed даёт reclaimable.
    """
    env = _env(tmp_path)
    _write_config_without_marker(env, "privoxy")
    detected = _detected(env, "privoxy", mode="restored", managed=False)

    item = install_lib._inspect_component(
        "privoxy", env, FakeRunner(), lambda *_a, **_kw: False, prior_detected=detected)

    assert item["reclaimable"] is False, "restored = легальный чужой, НЕ reclaimable"
    assert "foreign_config" in item["conflicts"], "restored остаётся foreign (требует явного решения)"


def test_apply_install_reclaimable_creates_backup_then_overwrites(tmp_path):
    """Дефект 2 ядро: reclaimable → backup создаётся (старый конфиг сохранён), конфиг перезаписан с маркером.

    КРИТИЧНО (находка Plan-агента): просто убрать conflict для state-managed — недостаточно. apply_install
    (стр.700) делает backup ТОЛЬКО при choice=='overwrite'. Без явного backup reclaimable перезапишется
    БЕЗ бэкапа → молчаливая потеря, если state устарел (под «своим старым» чужой). Фикс: reclaimable
    ВСЕГДА получает backup (needs_backup = overwrite OR reclaimable), затем перезапись с маркером.
    """
    env = _env(tmp_path)
    config_path = _write_config_without_marker(env, "privoxy", content="my old managed config\n")
    env.state_path.write_text(
        json.dumps({
            "schema_version": 1, "nodes": [], "active_node": {"name": None, "pending": None},
            "probes": {}, "network": {"channels": {"wifi_service": "Wi-Fi"}},
            "traffic_guard": {"mode": "off", "domains": {}},
            "detected_environment": _detected(env, "privoxy", mode="managed", managed=True),
            "runtime": {},
        }),
        encoding="utf-8")

    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env, confirm=True, choices={"xray": "skip", "dnsmasq": "skip"},
        runner=runner, port_checker=_port_checker_managed_up(runner.calls))

    assert result["ok"] is True, f"reclaimable авторазрешается (с backup), не блокирует: {result}"
    # Старый конфиг сохранён в backup (.srouter-backup-*).
    backups = list(config_path.parent.glob("config.srouter-backup-*"))
    assert backups, "reclaimable ВСЕГДА создаёт backup перед перезаписью (канон fail-closed)"
    assert backups[0].read_text(encoding="utf-8") == "my old managed config\n", "backup = прежний конфиг"
    # Новый конфиг имеет srouter-маркер (перезаписан как managed).
    assert install_lib.MARKER in config_path.read_text(encoding="utf-8"), "конфиг перезаписан с маркером"


def test_install_retries_bootstrap_when_domain_busy(monkeypatch, tmp_path):
    """apply_install выживает при гонке занятого домена: первый bootstrap rc=5, второй rc=0 → ok.

    Без _launchd_reload install падал бы: один bootstrap rc=5 → fallback load -w (или ошибка).
    Теперь retry доводит до успеха. Канон always-tdd.
    """
    # Зануляем интервалы — мгновенный тест без реальных слипов.
    monkeypatch.setattr(install_plist, "_BOOTSTRAP_RETRY_DELAY", 0)
    monkeypatch.setattr(install_plist, "_BOOTOUT_POLL_INTERVAL", 0)
    env = _env(tmp_path)

    calls = []

    def runner(cmd, timeout):
        calls.append(list(cmd))
        sub = cmd[1] if len(cmd) > 1 else ""
        if sub == "bootstrap":
            n = sum(1 for c in calls if c[1] == "bootstrap")
            return {"rc": 5 if n == 1 else 0, "out": "", "err": "", "timeout": False}
        # print (для _launchd_is_loaded / poll) → rc=113 (service-not-found = не загружен, выгрузился
        # сразу). Домен-осознанная проверка через `launchctl print` (cycle-review #93).
        if sub == "print":
            return {"rc": 113, "out": "", "err": "Could not find service", "timeout": False}
        return {"rc": 0, "out": "", "err": "", "timeout": False}

    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"xray": "skip", "dnsmasq": "skip"},
        runner=runner,
        port_checker=_port_checker_managed_up(calls),
    )
    bootstraps = [c for c in calls if c[1] == "bootstrap"]
    assert result["ok"] is True, f"apply должен выстоять при гонке: {result}"
    assert len(bootstraps) >= 2, "первый bootstrap rc=5 → нужна retry-попытка"


# ============================ cycle-review #111 cycle 1: adversarial findings (Codex) ============================
# Два finding от Codex adversarial review (confidence 0.99), оба реальны. Чиним через ТДД.

# Finding 1 (HIGH): persisted ownership НЕ привязан к записанному config_path.
# _inspect_component давал reclaimable по state.managed=True, не сравнивая prior["config_path"] с текущим
# config_path. Сценарий: смена --prefix (напр. /opt/homebrew → /usr/local) → state от старого prefix
# делает чужой markerless-конфиг по НОВОМУ пути reclaimable → install молча перезаписывает его (даже с
# backup — service disruption) без adopt/overwrite/skip. Фикс: reclaimable только при совпадении путей.
def test_inspect_component_reclaimable_requires_matching_config_path(tmp_path):
    """Finding 1: state.managed=True, НО config_path в state ≠ текущий → НЕ reclaimable (foreign).

    Смена prefix: state хранит старый путь, текущий config_path — новый. Чужой конфиг по новому пути
    НЕ должен стать «своим старым» только по записи state.managed. Привязка ownership к совпадению пути.
    """
    env = _env(tmp_path)
    _write_config_without_marker(env, "privoxy")
    # state хранит ДРУГОЙ config_path (как при смене prefix — старое расположение).
    detected = {"privoxy": {
        "config_path": str(tmp_path / "old-prefix" / "privoxy" / "config"),
        "management": {"mode": "managed", "managed": True},
    }}

    item = install_lib._inspect_component(
        "privoxy", env, FakeRunner(), lambda *_a, **_kw: False, prior_detected=detected)

    assert item["reclaimable"] is False, "state от ДРУГОГО пути не авторизует reclaimable"
    assert "foreign_config" in item["conflicts"], "несовпадение пути → foreign (требует явного выбора)"


# Finding 2 (MEDIUM): reclaimable подавляет НЕ связанные conflict-типы (non_brew_binary).
# unresolved-блок exempted ВЕСЬ компонент при reclaimable, хотя reclaimable computed независимо от
# conflicts. Сценарий: stale-managed компонент + рядом чужой non-Homebrew бинарник → non_brew_binary
# молча поглощён → install/restart brew-сервиса при живом чужом бинарнике → конкуренция/падение.
# Фикс: reclaimable авто-разрешает ТОЛЬКО foreign_config/foreign_port, не non_brew_binary.
def test_inspect_component_non_brew_binary_blocks_even_when_reclaimable(tmp_path, monkeypatch):
    """Finding 2 (downstream): reclaimable + non_brew_binary → apply_install ДОЛЖЕН блокировать.

    В _inspect_component reclaimable-компонент с non_brew_binary правильно остаётся conflict=True
    (foreign_config/foreign_port погашены managed, но non_brew_binary добавлен отдельно). Дыра — в
    downstream-фильтрах (apply_install unresolved, cmd_install interactive): `conflict and not
    reclaimable` exempted ВЕСЬ компонент, поглощая non_brew_binary. Сценарий: чужой non-Homebrew
    бинарник рядом со stale-managed конфигом → install молча ставит brew-сервис → конкуренция/падение.
    Фикс: exempted только если ЕДИНСТВЕННЫЕ конфликты — foreign_config/foreign_port (покрыты reclaimable).
    """
    env = _env(tmp_path)
    config_path = _write_config_without_marker(env, "privoxy")
    env.state_path.write_text(
        json.dumps({
            "schema_version": 1, "nodes": [], "active_node": {"name": None, "pending": None},
            "probes": {}, "network": {"channels": {"wifi_service": "Wi-Fi"}},
            "traffic_guard": {"mode": "off", "domains": {}},
            "detected_environment": _detected(env, "privoxy", mode="managed", managed=True),
            "runtime": {},
        }),
        encoding="utf-8")
    # non_brew_binary: подменяем component_paths → существующий чужой non-Homebrew бинарник.
    fake_non_brew = tmp_path / "foreign-bin" / "privoxy"
    fake_non_brew.parent.mkdir(parents=True)
    fake_non_brew.write_text("#!/bin/sh\n", encoding="utf-8")
    original_paths = env.component_paths

    def paths_with_non_brew(name):
        paths = dict(original_paths(name))
        paths["non_brew"] = [fake_non_brew]
        return paths

    monkeypatch.setattr(env, "component_paths", paths_with_non_brew)

    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env, confirm=True, choices={"xray": "skip", "dnsmasq": "skip"},
        runner=runner, port_checker=_port_checker_managed_up(runner.calls))

    # reclaimable НЕ должен авторазрешать компонент с non_brew_binary — отдельная угроза требует решения.
    assert result["ok"] is False, ("non_brew_binary при reclaimable НЕ должен авто-разрешаться: "
                                   "install должен блокировать и требовать явного решения")
    assert "privoxy" in result["blocked"], "privoxy в blocked (non_brew_binary не поглощён reclaimable)"


def test_inspect_component_foreign_port_blocks_even_when_reclaimable(tmp_path, monkeypatch):
    """cycle-review #111 cycle 2 finding D: reclaimable НЕ должен гасить foreign_port.

    reclaimable-компонент (state managed, маркер пропал) с ЧУЖИМ процессом на порту: `if owner and not
    managed` НЕ добавляет foreign_port (managed=True от state). Значит reclaimable молча авто-применяется
    при живом чужом процессе → brew restart поверх чужого → конкуренция/падение. Симметрично finding 2
    (non_brew_binary), но про port. Фикс: foreign_port добавляется при чужом owner даже для stale-managed
    (маркера нет → мы не уверены, что слушатель наш).
    """
    env = _env(tmp_path)
    config_path = _write_config_without_marker(env, "privoxy")
    detected = _detected(env, "privoxy", mode="managed", managed=True)
    # Чужой процесс на порту 8118: _port_owner зовёт lsof, возвращаем чужой вывод.
    lsof_out = "COMMAND PID USER FD TYPE DEVICE NODE NAME\nforeignd 999 me 5u IPv4 0t0 TCP 127.0.0.1:8118 (LISTEN)\n"
    runner = FakeRunner({(install_lib.LSOF, "-nP", "-iTCP:8118", "-sTCP:LISTEN"):
                         {"rc": 0, "out": lsof_out, "err": "", "timeout": False}})

    item = install_lib._inspect_component(
        "privoxy", env, runner, lambda *_a, **_kw: True, prior_detected=detected)

    assert item["reclaimable"] is True, "stale-managed → reclaimable"
    assert "foreign_port" in item["conflicts"], ("чужой процесс на порту → foreign_port, даже при "
                                                 "reclaimable (маркера нет → слушатель может быть чужим)")
    assert item["conflict"] is True, "foreign_port блокирует reclaimable (не авто-применение при чужом процессе)"


# ============================ issue #112 Часть 1: provenance в state ============================
# install пишет detected_environment[name].management.provenance = 'created' | 'overwrote'.
# created = config_path НЕ существовал до install (нет backup — нечего бэкапить).
# overwrote = существовал, есть backup. Uninstall (Часть 2) различает: created → удалить, overwrote →
# restore. Без явного provenance uninstall restore-only (Дефект #110 follow-up).
#
# Инвариант: backups[name] truthy ⟺ config существовал до install (needs_backup на стр.767 требует
# config_path.exists()). Значит provenance выводится из backups.get(name) в _write_state_after_apply —
# без нового параметра сквозь apply_install (минимально-инвазивно, no-hidden-magic).
def test_install_records_provenance_created(tmp_path):
    """Часть 1: fresh install (config_path НЕ существовал) → management.provenance == 'created'.

    created = srouter создал конфиг с нуля (нет backup — нечего бэкапить). Uninstall должен УДАЛИТЬ
    такой конфиг (Часть 2). Без provenance uninstall restore-only → конфиг остаётся навсегда (Дефект #110).
    """
    env = _env(tmp_path)

    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"xray": "skip", "privoxy": "skip"},  # только dnsmasq → fresh config_path
        runner=runner,
        port_checker=_port_checker_managed_up(runner.calls),
    )

    assert result["ok"] is True, f"fresh install должен пройти: {result}"
    state = json.loads(env.state_path.read_text(encoding="utf-8"))
    assert state["detected_environment"]["dnsmasq"]["management"]["provenance"] == "created", \
        "fresh install (config_path не существовал) → provenance='created'"


def test_install_records_provenance_overwrote(tmp_path):
    """Часть 1: overwrite (config_path существовал) → management.provenance == 'overwrote'.

    overwrote = srouter перезаписал чужой конфиг (есть backup). Uninstall должен RESTORE из backup
    (Часть 2). provenance='overwrote' ⟺ backups[name] truthy (инвариант needs_backup на стр.767).
    """
    env = _env(tmp_path)
    config_path = env.component_paths("privoxy")["config"]
    config_path.parent.mkdir(parents=True)
    config_path.write_text("foreign config\n", encoding="utf-8")

    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"privoxy": "overwrite", "xray": "skip", "dnsmasq": "skip"},
        runner=runner,
        port_checker=_port_checker_managed_up(runner.calls),
    )

    assert result["ok"] is True, f"overwrite должен пройти: {result}"
    state = json.loads(env.state_path.read_text(encoding="utf-8"))
    assert state["detected_environment"]["privoxy"]["management"]["provenance"] == "overwrote", \
        "overwrite (config_path существовал, есть backup) → provenance='overwrote'"
    assert "backup" in state["detected_environment"]["privoxy"], "overwrote имеет backup в state"


def test_install_skipped_has_no_provenance(tmp_path):
    """Часть 1 граница: skip → provenance отсутствует (srouter не перезаписывал, semantics не применима).

    adopted/skipped/restored — provenance не имеет смысла (нет created/overwrote действия).
    Не пишем поле вообще (None в _management_for опускается) — uninstall "left untouched" для skip.
    """
    env = _env(tmp_path)

    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env,
        confirm=True,
        choices={"xray": "skip", "privoxy": "skip", "dnsmasq": "skip"},
        runner=runner,
        port_checker=_port_checker_managed_up(runner.calls),
    )

    assert result["ok"] is True
    state = json.loads(env.state_path.read_text(encoding="utf-8"))
    for name in ("xray", "privoxy", "dnsmasq"):
        assert "provenance" not in state["detected_environment"][name]["management"], \
            f"{name} skipped → provenance отсутствует (не применимо)"


# ============================ cycle-review cloud (@bbc356a, чистое ядро): preserve на idempotent reinstall ============================
# P1: past install overwrote foreign config → state: backup=foreign, provenance='overwrote'. Idempotent
# reinstall (target marker-managed, нет нового backup) → _write_state_after_apply перезаписывает entry →
# provenance='created', backup ДРОПАЕТСЯ → uninstall удаляет srouter-config вместо restore оригинала.
# Это баг Части 1 (не WAL): provenance выводится из backups[name] этого apply, игнорируя prev entry.
def test_idempotent_reinstall_preserves_overwrote_backup_provenance(tmp_path):
    """P1: idempotent reinstall после overwrite СОХРАНЯЕТ backup/provenance='overwrote'.

    Сценарий: прошлое install overwrote privoxy → state: backup=foreign-оригинал, provenance='overwrote'.
    Повторный install: target marker-managed → no new backup → provenance='created', backup потерян.
    Следующий uninstall: created → УДАЛИТ srouter-config вместо restore пользовательского оригинала. ПОТЕРЯ.
    Фикс: для already-managed entry без нового backup — preserve существующих backup/provenance из prev.
    """
    env = _env(tmp_path)
    config_path = env.component_paths("privoxy")["config"]
    config_path.parent.mkdir(parents=True)
    # target = srouter-managed (как после прошлого install).
    config_path.write_text("# srouter-managed-config-v1\nlisten-address 127.0.0.1:8118\n", encoding="utf-8")
    # state: прошлое install overwrote → backup=foreign-оригинал, provenance='overwrote'.
    backup_of_original = config_path.with_name("config.srouter-backup-reinstall")
    backup_of_original.write_text("foreign config\n", encoding="utf-8")
    env.state_path.write_text(json.dumps({
        "schema_version": 1, "nodes": [], "active_node": {"name": None, "pending": None},
        "probes": {}, "network": {"channels": {"wifi_service": "Wi-Fi"}},
        "traffic_guard": {"mode": "off", "domains": {}},
        "detected_environment": {"privoxy": {
            "config_path": str(config_path),
            "backup": str(backup_of_original),
            "management": {"mode": "managed", "managed": True, "provenance": "overwrote"},
        }},
        "runtime": {},
    }), encoding="utf-8")

    # idempotent reinstall БЕЗ overwrite-choice (target managed, не конфликт).
    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env, confirm=True, choices={"xray": "skip", "dnsmasq": "skip"},
        runner=runner, port_checker=_port_checker_managed_up(runner.calls))
    assert result["ok"] is True, f"idempotent reinstall должен пройти: {result}"

    state = json.loads(env.state_path.read_text(encoding="utf-8"))
    entry = state["detected_environment"]["privoxy"]
    assert entry.get("backup") == str(backup_of_original), \
        "idempotent reinstall сохраняет backup оригинала — иначе uninstall удалит вместо restore"
    assert entry["management"].get("provenance") == "overwrote", \
        "idempotent reinstall сохраняет provenance='overwrote' — не деградирует до 'created'"

    # Доказательство потери БЕЗ фикса: последующий uninstall должен RESTORE (overwrote), не DELETE (created).
    un = install_lib.apply_uninstall(
        env=env, confirmations={"configs": True}, runner=FakeRunner())
    assert un["ok"] is True
    assert config_path.read_text(encoding="utf-8") == "foreign config\n", \
        "uninstall после idempotent reinstall восстанавливает оригинал (overwrote→restore), не удаляет"


def test_reinstall_does_not_carry_backup_across_config_paths(tmp_path, monkeypatch):
    """P1 round 2 (@307bb34): preserve backup ТОЛЬКО при совпадении config_path (path-ownership guard).

    Сценарий: компонент ставился с --prefix A (backup foreign-конфига A, provenance='overwrote'). Потом
    install с --prefix B → fresh write at B, backups[name] пуст. До фикса preserve переносил A's backup в
    B-запись → uninstall трактует B как overwrote и restore'ит A's backup В B (foreign-конфиг A по пути B!),
    пока оригинал A не восстанавливается. Это обход path-ownership guard (cycle-review #111 finding 1:
    ownership привязан к пути). Фикс: preserve только когда prev.config_path == item.config_path.
    """
    env = _env(tmp_path)
    new_config_path = env.component_paths("privoxy")["config"]
    new_config_path.parent.mkdir(parents=True)
    # target B = srouter-managed (fresh write при смене prefix).
    new_config_path.write_text("# srouter-managed-config-v1\nlisten-address 127.0.0.1:8118\n", encoding="utf-8")
    # state: prev под ДРУГИМ config_path (prefix A) — backup foreign-конфига A, provenance='overwrote'.
    old_config_path = tmp_path / "old-prefix" / "privoxy" / "config"
    backup_of_old = tmp_path / "old-prefix-backup"
    backup_of_old.write_text("foreign config from prefix A\n", encoding="utf-8")
    env.state_path.write_text(json.dumps({
        "schema_version": 1, "nodes": [], "active_node": {"name": None, "pending": None},
        "probes": {}, "network": {"channels": {"wifi_service": "Wi-Fi"}},
        "traffic_guard": {"mode": "off", "domains": {}},
        "detected_environment": {"privoxy": {
            "config_path": str(old_config_path),  # ДРУГОЙ путь (prefix A), ≠ текущий B
            "backup": str(backup_of_old),
            "management": {"mode": "managed", "managed": True, "provenance": "overwrote"},
        }},
        "runtime": {},
    }), encoding="utf-8")

    # install при prefix B (target marker-managed, нет нового backup, prev.config_path != item.config_path).
    runner = FakeRunner()
    result = install_lib.apply_install(
        env=env, confirm=True, choices={"xray": "skip", "dnsmasq": "skip"},
        runner=runner, port_checker=_port_checker_managed_up(runner.calls))
    assert result["ok"] is True, f"install при смене prefix должен пройти: {result}"

    state = json.loads(env.state_path.read_text(encoding="utf-8"))
    entry = state["detected_environment"]["privoxy"]
    # A's backup НЕ переносится на путь B (path-ownership guard) — иначе uninstall restore'ит чужой A в B.
    assert entry.get("backup") != str(backup_of_old), \
        "backup с ДРУГОГО config_path НЕ preserve'ится (path-ownership) — иначе cross-path restore"
    assert entry["management"].get("provenance") != "overwrote", \
        "provenance не наследуется с другого пути (path-ownership) — это fresh created по пути B"


# ============================ #136: routing_apply → _restart_component("xray") ============================
def test_routing_apply_calls_xray_restart(tmp_path):
    """После патча routing-доменов в config.json вызывается restart xray (stop→start), фикс #136."""
    import local_state
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    domains = ["domain:anthropic.com", "domain:github.com"]
    xray_p.write_text(json.dumps({
        "outbounds": [{"tag": "reality-out", "protocol": "vless"}],
        "routing": {"rules": [{"type": "field", "outboundTag": "reality-out",
                               "domain": domains}]},
    }), encoding="utf-8")
    state_p.write_text(json.dumps({"nodes": []}), encoding="utf-8")
    runner = FakeRunner()
    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=True,
        config_path=str(xray_p), state_path=state_p,
        runner=runner, port_checker=_port_checker_managed_up(runner.calls),
    )
    assert r["ok"] is True, r
    # brew services stop xray + start xray в calls
    cmds = [" ".join(c) for c in runner.calls]
    assert any("services stop xray" in c for c in cmds), f"stop xray не вызвался: {cmds}"
    assert any("services start xray" in c for c in cmds), f"start xray не вызвался: {cmds}"


def test_dns_preflight_before_packages(tmp_path):
    env = _env(tmp_path)
    runner = FakeRunner({(install_lib.NETWORKSETUP, "-listallnetworkservices"): {"rc": 0, "out": "Wi-Fi"}})
    runner.dns["Wi-Fi"] = ["192.0.2.53.."]
    for confirm in (False, True):
        result = install_lib.apply_install(env=env, runner=runner, confirm=confirm,
                                           choices={}, port_checker=lambda *_: False)
        assert not result["ok"]
        assert not env.state_path.exists()
        assert not env.prefix.exists()
        assert not any(set(cmd) & {"install", "start", "-setdnsservers", "-setsocksfirewallproxy"}
                       for cmd in runner.calls)
    assert result["blocked"] == ["dns_read_failed"]


def test_dns_dotted_output_and_partial_rollback(tmp_path):
    import install_cleanup
    import install_config

    env = _env(tmp_path)
    runner = FakeRunner()
    plan = {"network": {"channels": {"wifi_service": "Wi-Fi"}},
            "components": [{"name": "dnsmasq", "managed": True}]}
    runner.dns["Wi-Fi"] = ["192.0.2.53."]
    assert install_cleanup._restore_dns(plan, runner)["rc"] == 0  # interrupted before lease
    assert install_config._apply_dns(env, plan, runner)["rc"] == 0
    network = json.loads(env.state_path.read_text())["network"]
    assert network["dns_restore"]["Wi-Fi"]["servers"] == ["192.0.2.53"]
    runner.dns["Wi-Fi"] = ["127.0.0.1."]
    assert install_config._apply_dns(env, plan, runner)["rc"] == 0
    plan["network"] = network
    assert install_cleanup._restore_dns(plan, runner)["rc"] == 0
    assert runner.dns["Wi-Fi"] == ["192.0.2.53"]
    runner.dns["Wi-Fi"] = ["192.0.2.53."]
    assert install_cleanup._restore_dns(plan, runner)["rc"] == 0
    assert [cmd[3:] for cmd in runner.calls if "-setdnsservers" in cmd] == [["127.0.0.1"], ["192.0.2.53"]]

def test_dns_restore_preflight_rejects_unsafe_existing_lease(tmp_path):
    import install_config

    cases = (
        ("malformed", {"servers": ["invalid"]}, ["127.0.0.1."], "dns_backup_invalid"),
        ("numeric", {"servers": [1]}, ["127.0.0.1"], "dns_backup_invalid"),
        ("missing_servers", {}, ["192.0.2.53"], "dns_backup_invalid"),
        ("null_lease", None, ["192.0.2.53"], "dns_backup_invalid"),
        ("sole_loopback_lease", {"servers": ["127.0.0.1"]}, ["127.0.0.1."], "dns_backup_invalid"),
        ("external_change", {"servers": ["192.0.2.53"]}, ["192.0.2.54"], "dns_changed_externally"),
    )
    for name, lease, dns, expected in cases:
        root = tmp_path / name
        root.mkdir()
        env = _env(root)
        state_bytes = json.dumps({"network": {"dns_restore": {"Wi-Fi": lease}}}).encode()
        env.state_path.write_bytes(state_bytes)
        runner = FakeRunner({(install_lib.NETWORKSETUP, "-listallnetworkservices"): {"rc": 0, "out": "Wi-Fi"}})
        runner.dns["Wi-Fi"] = dns[:]
        result = install_lib.apply_install(env=env, runner=runner, confirm=True,
                                           choices={}, port_checker=lambda *_: False)
        assert not result["ok"] and result["blocked"] == [expected], name
        assert result["actions"] == []
        assert env.state_path.read_bytes() == state_bytes
        assert not env.prefix.exists()
        assert runner.dns["Wi-Fi"] == dns
        assert not any(set(cmd) & {"install", "start", "-setdnsservers", "-setsocksfirewallproxy"}
                       for cmd in runner.calls)
        plan = {"network": {"channels": {"wifi_service": "Wi-Fi"}}}
        assert install_config._apply_dns(env, plan, runner)["err"] == expected
        assert env.state_path.read_bytes() == state_bytes
        assert runner.dns["Wi-Fi"] == dns
