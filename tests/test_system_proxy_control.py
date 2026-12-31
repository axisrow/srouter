"""TDD: explicit macOS SOCKS repair/restore for normal ChatGPT.app Dock launches."""
import fcntl
import json
import os
import threading

from types import SimpleNamespace

import pytest

import local_state
import system_proxy_control


ROUTE_EN0 = "   route to: default\n  interface: en0\n"
SERVICE_ORDER = """An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)
(2) iPhone USB
(Hardware Port: iPhone USB, Device: en8)
"""


class ProxyRunner:
    def __init__(self, *, enabled=False, server="127.0.0.1", port=10808,
                 authenticated=False, fail_on=None):
        self.enabled = enabled
        self.server = server
        self.port = port
        self.authenticated = authenticated
        self.fail_on = fail_on
        self.calls = []

    def mutations(self):
        return [c for c in self.calls if len(c) > 1 and c[1].startswith("-set")]

    def __call__(self, cmd, timeout):
        self.calls.append(list(cmd))
        if self.fail_on and cmd[1] == self.fail_on:
            return {"rc": 1, "out": "", "err": "forced failure", "timeout": False}
        if cmd == [system_proxy_control.ROUTE, "-n", "get", "default"]:
            return {"rc": 0, "out": ROUTE_EN0, "err": "", "timeout": False}
        if cmd[1:] == ["-listnetworkserviceorder"]:
            return {"rc": 0, "out": SERVICE_ORDER, "err": "", "timeout": False}
        if cmd[1:3] == ["-getsocksfirewallproxy", "Wi-Fi"]:
            out = (f"Enabled: {'Yes' if self.enabled else 'No'}\n"
                   f"Server: {self.server}\nPort: {self.port}\n"
                   f"Authenticated Proxy Enabled: {1 if self.authenticated else 0}\n")
            return {"rc": 0, "out": out, "err": "", "timeout": False}
        if cmd[1:3] == ["-setsocksfirewallproxystate", "Wi-Fi"]:
            self.enabled = cmd[3] == "on"
            return {"rc": 0, "out": "", "err": "", "timeout": False}
        if cmd[1:3] == ["-setsocksfirewallproxy", "Wi-Fi"]:
            self.server, self.port = cmd[3], int(cmd[4])
            self.authenticated = False
            return {"rc": 0, "out": "", "err": "", "timeout": False}
        return {"rc": 1, "out": "", "err": f"unexpected: {cmd}", "timeout": False}


def _args(tmp_path, action):
    return SimpleNamespace(system_proxy_action=action, state=str(tmp_path / "state.json"))


ROUTE_EN1 = "   route to: default\n  interface: en1\n"
SERVICE_ORDER_EN1_EN10 = """An asterisk (*) denotes that a network service is disabled.
(1) USB 10G LAN
(Hardware Port: USB 10G LAN, Device: en10)
(2) Thunderbolt Ethernet
(Hardware Port: Thunderbolt Ethernet, Device: en1)
"""


def test_service_for_interface_does_not_substring_match_en1_into_en10():
    """codex-review (Codex rescue, PR #314): _service_for_interface матчит `Device: {iface}` подстрокой
    — default interface 'en1' матчит и строку 'Device: en10)', если en10 идёт РАНЬШЕ en1 в service order.
    repair() тогда мутирует SOCKS не того адаптера (en10, не активный en1) — привилегированная операция
    на неверном канале, живой канал остаётся без прокси, а лог заявляет успех.
    """
    def runner(cmd, timeout):
        if cmd == [system_proxy_control.ROUTE, "-n", "get", "default"]:
            return {"rc": 0, "out": ROUTE_EN1, "err": "", "timeout": False}
        if cmd[1:] == ["-listnetworkserviceorder"]:
            return {"rc": 0, "out": SERVICE_ORDER_EN1_EN10, "err": "", "timeout": False}
        return {"rc": 1, "out": "", "err": f"unexpected: {cmd}", "timeout": False}

    service = system_proxy_control._service_for_interface("en1", runner)
    assert service == "Thunderbolt Ethernet", (
        f"'en1' должен матчить ТОЛЬКО точный Device: en1, не 'en10' по substring; got {service!r}"
    )


def test_status_resolves_active_service_from_default_interface():
    runner = ProxyRunner(enabled=False)
    st = system_proxy_control.status(runner=runner)
    assert st["status"] == "ok"
    assert st["interface"] == "en0"
    assert st["service"] == "Wi-Fi"
    assert st["socks"] == {
        "enabled": False, "server": "127.0.0.1", "port": 10808, "authenticated": False,
    }
    assert st["target"] is False


def test_repair_enables_existing_target_without_install_or_app_restart(tmp_path):
    runner = ProxyRunner(enabled=False)
    res = system_proxy_control.repair(path=tmp_path / "state.json", runner=runner)
    assert res["ok"] is True
    assert runner.enabled is True
    mutations = [c for c in runner.calls if c[1].startswith("-set")]
    assert mutations == [[system_proxy_control.NETWORKSETUP,
                          "-setsocksfirewallproxystate", "Wi-Fi", "on"]]
    saved = local_state.load_state(tmp_path / "state.json")["runtime"]["system_proxy"]
    assert saved["leases"]["Wi-Fi"]["previous"]["enabled"] is False  # leases-формат (#316)


def test_repair_backs_up_disabled_foreign_endpoint_then_sets_target(tmp_path):
    runner = ProxyRunner(enabled=False, server="old.proxy", port=1080)
    res = system_proxy_control.repair(path=tmp_path / "state.json", runner=runner)
    assert res["ok"] is True
    assert (runner.server, runner.port, runner.enabled) == ("127.0.0.1", 10808, True)
    active = local_state.load_state(tmp_path / "state.json")["runtime"]["system_proxy"]["leases"]["Wi-Fi"]
    assert active["previous"]["server"] == "old.proxy"
    assert active["previous"]["port"] == 1080


def test_repair_refuses_enabled_foreign_proxy_without_mutation(tmp_path):
    runner = ProxyRunner(enabled=True, server="corp.proxy", port=1080)
    res = system_proxy_control.repair(path=tmp_path / "state.json", runner=runner)
    assert res["ok"] is False
    assert res["conflict"] is True
    assert not [c for c in runner.calls if c[1].startswith("-set")]


def test_repair_refuses_authenticated_proxy_without_mutation(tmp_path):
    runner = ProxyRunner(enabled=False, server="corp.proxy", port=1080, authenticated=True)
    res = system_proxy_control.repair(path=tmp_path / "state.json", runner=runner)
    assert res["ok"] is False
    assert not [c for c in runner.calls if c[1].startswith("-set")]


def test_repair_rolls_back_endpoint_when_enable_fails(tmp_path):
    runner = ProxyRunner(enabled=False, server="old.proxy", port=1080,
                         fail_on="-setsocksfirewallproxystate")
    res = system_proxy_control.repair(path=tmp_path / "state.json", runner=runner)
    assert res["ok"] is False
    assert (runner.server, runner.port, runner.enabled) == ("old.proxy", 1080, False)
    saved = local_state.load_state(tmp_path / "state.json")["runtime"]["system_proxy"]
    assert saved["leases"] == {}  # успешный rollback => pending расчищен (restore-инвариант #316)


def test_restore_returns_previous_state_and_clears_lease(tmp_path):
    runner = ProxyRunner(enabled=False, server="old.proxy", port=1080)
    assert system_proxy_control.repair(path=tmp_path / "state.json", runner=runner)["ok"]
    res = system_proxy_control.restore(path=tmp_path / "state.json", runner=runner)
    assert res["ok"] is True
    assert (runner.server, runner.port, runner.enabled) == ("old.proxy", 1080, False)
    saved = local_state.load_state(tmp_path / "state.json")["runtime"]["system_proxy"]
    assert saved["leases"] == {}  # restore расчистил lease


def test_restore_refuses_external_drift(tmp_path):
    runner = ProxyRunner(enabled=False)
    assert system_proxy_control.repair(path=tmp_path / "state.json", runner=runner)["ok"]
    runner.server = "changed.externally"
    res = system_proxy_control.restore(path=tmp_path / "state.json", runner=runner)
    assert res["ok"] is False
    assert res["conflict"] is True
    assert runner.server == "changed.externally"


def test_repair_fails_closed_when_active_service_unresolved(tmp_path):
    runner = ProxyRunner()

    def no_route(cmd, timeout):
        if cmd[0] == system_proxy_control.ROUTE:
            return {"rc": 1, "out": "", "err": "no route", "timeout": False}
        return runner(cmd, timeout)

    res = system_proxy_control.repair(path=tmp_path / "state.json", runner=no_route)
    assert res["ok"] is False
    assert not [c for c in runner.calls if len(c) > 1 and c[1].startswith("-set")]


# ==========================================================================
# issue #316: atomicity/durability lease (4 находки cycle-review #314)
# ==========================================================================

CORP_PREVIOUS = {"enabled": False, "server": "corp.proxy", "port": 1080, "authenticated": False}

SERVICE_ORDER_TWO = """An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)
(2) Thunderbolt Ethernet
(Hardware Port: Thunderbolt Ethernet, Device: en1)
"""


def _seed_sp(path, section):
    """Записать runtime.system_proxy напрямую (новый leases- или legacy active-формат)."""
    state = local_state.load_state(path)
    state.setdefault("runtime", {})["system_proxy"] = section
    assert local_state.save_state(state, path) is not None


def _sp_section(path):
    return local_state.load_state(path)["runtime"]["system_proxy"]


@pytest.mark.parametrize("enabled", [True, False])
def test_socks_userinfo_never_reaches_status_or_repair(tmp_path, monkeypatch, capsys, caplog, enabled):
    import srouter_cli

    runner = ProxyRunner(enabled=enabled, server="socks5://owner:synthetic-token@proxy.example")
    monkeypatch.setattr(srouter_cli, "make_privileged_runner", lambda run: runner)
    assert srouter_cli.cmd_system_proxy(_args(tmp_path, "status")) == 1
    result = system_proxy_control.repair(path=tmp_path / "state.json", runner=runner)
    output = capsys.readouterr()
    assert "synthetic-token" not in output.out + output.err + caplog.text + repr(result)
    assert not result["ok"]
    assert not runner.mutations()
    assert not (tmp_path / "state.json").exists()


def test_restore_refuses_old_socks_userinfo_before_building_argv(tmp_path, monkeypatch):
    runner = ProxyRunner(enabled=True)
    previous = dict(CORP_PREVIOUS, server="owner:synthetic-token@proxy.example")
    leases = {"Wi-Fi": {"phase": "active", "service": "Wi-Fi", "previous": previous}}
    monkeypatch.setattr(system_proxy_control, "_load_leases", lambda path: leases)
    result = system_proxy_control.restore(path=tmp_path / "state.json", runner=runner)
    assert not result["ok"]
    assert not runner.mutations()
    assert "synthetic-token" not in repr(result)
    assert leases["Wi-Fi"]["phase"] == "active"


class MultiServiceRunner:
    """Два network service с независимым SOCKS-состоянием (находка 3, сценарий B:
    Wi-Fi <-> Ethernet между вызовами repair). Активный интерфейс переключается на лету."""

    def __init__(self, *, default_iface="en0"):
        self.default_iface = default_iface
        self.socks = {
            "Wi-Fi": {"enabled": False, "server": "old.proxy", "port": 1080, "authenticated": False},
            "Thunderbolt Ethernet": {"enabled": False, "server": "", "port": None,
                                     "authenticated": False},
        }
        self.calls = []
        self.fail_on = None

    def set_default_iface(self, iface):
        self.default_iface = iface

    def mutations(self):
        return [c for c in self.calls if len(c) > 1 and c[1].startswith("-set")]

    def __call__(self, cmd, timeout):
        self.calls.append(list(cmd))
        if self.fail_on and len(cmd) > 1 and cmd[1] == self.fail_on:
            return {"rc": 1, "out": "", "err": "forced failure", "timeout": False}
        if cmd == [system_proxy_control.ROUTE, "-n", "get", "default"]:
            return {"rc": 0, "out": f"   route to: default\n  interface: {self.default_iface}\n",
                    "err": "", "timeout": False}
        if cmd[1:] == ["-listnetworkserviceorder"]:
            return {"rc": 0, "out": SERVICE_ORDER_TWO, "err": "", "timeout": False}
        if len(cmd) > 2 and cmd[1] in ("-getsocksfirewallproxy", "-setsocksfirewallproxy",
                                       "-setsocksfirewallproxystate"):
            service = cmd[2]
            if service not in self.socks:
                return {"rc": 1, "out": "", "err": f"unknown service {service}", "timeout": False}
            s = self.socks[service]
            if cmd[1] == "-getsocksfirewallproxy":
                out = (f"Enabled: {'Yes' if s['enabled'] else 'No'}\nServer: {s['server']}\n"
                       f"Port: {s['port']}\n"
                       f"Authenticated Proxy Enabled: {1 if s['authenticated'] else 0}\n")
                return {"rc": 0, "out": out, "err": "", "timeout": False}
            if cmd[1] == "-setsocksfirewallproxystate":
                s["enabled"] = cmd[3] == "on"
                return {"rc": 0, "out": "", "err": "", "timeout": False}
            s["server"], s["port"] = cmd[3], int(cmd[4])
            s["authenticated"] = False
            return {"rc": 0, "out": "", "err": "", "timeout": False}
        return {"rc": 1, "out": "", "err": f"unexpected: {cmd}", "timeout": False}


# --- Находка 1: backup сохраняется ПОСЛЕ мутации; возврат _save_lease игнорируется ---


def test_repair_persists_previous_before_first_mutation(tmp_path):
    """#316-1 (write-preflight): backup предыдущего endpoint обязан быть на диске ДО первой
    networksetup-мутации. Иначе SIGKILL/ENOSPC между мутацией и записью lease = система
    изменена, backup прежнего прокси нигде не сохранён, restore никогда не сработает."""
    state_file = tmp_path / "state.json"
    runner = ProxyRunner(enabled=False, server="old.proxy", port=1080)

    def spying(cmd, timeout):
        if len(cmd) > 2 and cmd[1] == "-setsocksfirewallproxy" and cmd[2] == "Wi-Fi":
            data = json.loads(state_file.read_text())  # момент ПЕРЕД первой мутацией
            return_plain = data["runtime"]["system_proxy"]["leases"]["Wi-Fi"]["previous"]
            assert return_plain["server"] == "old.proxy", (
                "backup previous обязан быть записан на диск ДО первой мутации (write-preflight)")
        return runner(cmd, timeout)

    res = system_proxy_control.repair(path=state_file, runner=spying)
    assert res["ok"] is True
    lease = _sp_section(state_file)["leases"]["Wi-Fi"]
    assert lease["previous"]["server"] == "old.proxy"


def test_repair_refuses_when_state_unwritable_before_any_mutation(tmp_path):
    """#316-1: сбой записи lease был проглочен (_save_lease -> False игнорировался) — repair
    применял мутацию без backup и возвращал ok=True. Теперь отказ ДО любой мутации."""
    state_dir = tmp_path / "state.json"
    state_dir.mkdir()  # каталог: load_state_checked -> readable=False
    runner = ProxyRunner(enabled=False, server="old.proxy", port=1080)
    res = system_proxy_control.repair(path=state_dir, runner=runner)
    assert res["ok"] is False
    assert not [c for c in runner.calls if c[1].startswith("-set")], (
        "недоказуемый backup = ноль мутаций (fail-closed)")


def test_repair_crash_after_enable_recovers_on_next_repair(tmp_path):
    """#316-1 (SIGKILL-инъекция): crash между последней мутацией и promote — на диске остаётся
    repairing-lease с НАСТОЯЩИМ previous. Следующий repair подтверждает lease в active и НЕ
    перезаписывает previous нашим endpoint'ом; restore после этого возвращает чужой прокси."""
    state_file = tmp_path / "state.json"
    _seed_sp(state_file, {"leases": {"Wi-Fi": {
        "phase": "repairing", "service": "Wi-Fi", "previous": dict(CORP_PREVIOUS)}}})
    runner = ProxyRunner(enabled=False, server="127.0.0.1", port=10808)  # target, выключен
    res = system_proxy_control.repair(path=state_file, runner=runner)
    assert res["ok"] is True
    lease = _sp_section(state_file)["leases"]["Wi-Fi"]
    assert lease["phase"] == "active"
    assert lease["previous"] == CORP_PREVIOUS, "stale pending не должен затираться нашим endpoint'ом"
    res = system_proxy_control.restore(path=state_file, runner=runner)
    assert res["ok"] is True
    assert (runner.server, runner.port, runner.enabled) == ("corp.proxy", 1080, False)


def test_repair_stale_pending_dropped_when_system_moved_on(tmp_path):
    """#316-1: repairing-lease остался, а система НЕ содержит нашего endpoint (crash до первой
    мутации или внешний откат) — stale pending сбрасывается, repair работает как обычно со
    свежим backup реального pre-repair состояния."""
    state_file = tmp_path / "state.json"
    _seed_sp(state_file, {"leases": {"Wi-Fi": {
        "phase": "repairing", "service": "Wi-Fi", "previous": dict(CORP_PREVIOUS)}}})
    runner = ProxyRunner(enabled=False, server="other.proxy", port=3128)
    res = system_proxy_control.repair(path=state_file, runner=runner)
    assert res["ok"] is True
    lease = _sp_section(state_file)["leases"]["Wi-Fi"]
    assert lease["previous"]["server"] == "other.proxy"
    assert (runner.server, runner.port) == ("127.0.0.1", 10808)


# --- Находка 2: restore меняет endpoint раньше, чем выключает канал ---


def test_restore_disables_channel_before_touching_endpoint(tmp_path):
    """#316-2 (off-first): restore обязан СНАЧАЛА выключить канал, потом менять endpoint, затем
    восстанавливать state по previous.enabled. Выключенный канал с любым endpoint не может
    направить трафик ОС на чужой прокси (канон fail-closed-proxy-down)."""
    runner = ProxyRunner(enabled=False, server="old.proxy", port=1080)
    state_file = tmp_path / "state.json"
    assert system_proxy_control.repair(path=state_file, runner=runner)["ok"]
    order = []

    def spying(cmd, timeout):
        if len(cmd) > 1 and cmd[1].startswith("-set"):
            order.append(cmd[1])
        return runner(cmd, timeout)

    res = system_proxy_control.restore(path=state_file, runner=spying)
    assert res["ok"] is True
    assert order == ["-setsocksfirewallproxystate", "-setsocksfirewallproxy",
                     "-setsocksfirewallproxystate"]


def test_restore_endpoint_failure_never_leaves_foreign_endpoint_enabled(tmp_path):
    """#316-2 сценарий отказа: запись endpoint падает (например, отменён admin-диалог) — при
    off-first канал УЖЕ выключен, чужой endpoint не может остаться ВКЛЮЧЁННЫМ на системном
    уровне; lease не расчищен — retry дочитывает."""
    runner = ProxyRunner(enabled=False, server="old.proxy", port=1080)
    state_file = tmp_path / "state.json"
    assert system_proxy_control.repair(path=state_file, runner=runner)["ok"]
    runner.fail_on = "-setsocksfirewallproxy"
    res = system_proxy_control.restore(path=state_file, runner=runner)
    assert res["ok"] is False
    assert runner.enabled is False, (
        "чужой/непроверенный endpoint не имеет права остаться включённым после сбоя restore")
    assert _sp_section(state_file)["leases"]["Wi-Fi"]["phase"] == "restoring"


def test_restore_resumes_after_crash_mid_restore(tmp_path):
    """#316-2 (SIGKILL-инъекция): crash в restore после off+endpoint, до финального state —
    backup НЕ теряется и не залипает в conflict: следующий restore дочитывает финальный state
    по previous.enabled и расчищает lease."""
    state_file = tmp_path / "state.json"
    previous = {"enabled": True, "server": "corp.proxy", "port": 1080, "authenticated": False}
    _seed_sp(state_file, {"leases": {"Wi-Fi": {
        "phase": "restoring", "service": "Wi-Fi", "previous": previous}}})
    # Система: endpoint уже вернули на corp.proxy, канал off (crash перед финальным state on).
    runner = ProxyRunner(enabled=False, server="corp.proxy", port=1080)
    res = system_proxy_control.restore(path=state_file, runner=runner)
    assert res["ok"] is True
    assert runner.enabled is True
    assert "Wi-Fi" not in _sp_section(state_file)["leases"]


def test_restore_clears_lease_when_already_fully_restored(tmp_path):
    """#316-2: crash ПОСЛЕ последней мутации, до расчистки lease — следующий restore видит
    completed-состояние и чистит lease БЕЗ единой мутации (без залипания в conflict)."""
    state_file = tmp_path / "state.json"
    previous = {"enabled": True, "server": "corp.proxy", "port": 1080, "authenticated": False}
    _seed_sp(state_file, {"leases": {"Wi-Fi": {
        "phase": "restoring", "service": "Wi-Fi", "previous": previous}}})
    runner = ProxyRunner(enabled=True, server="corp.proxy", port=1080)
    res = system_proxy_control.restore(path=state_file, runner=runner)
    assert res["ok"] is True
    assert not runner.mutations()
    assert "Wi-Fi" not in _sp_section(state_file)["leases"]


# --- Находка 3: повторный repair затирает backup первого чужого прокси ---


def test_repair_enable_branch_keeps_existing_backup(tmp_path):
    """#316-3 сценарий A: повторный repair при нашем endpoint (ветка включения канала) НЕ имеет
    права перезаписывать существующий lease — иначе corp.proxy backup теряется навсегда."""
    state_file = tmp_path / "state.json"
    _seed_sp(state_file, {"leases": {"Wi-Fi": {
        "phase": "active", "service": "Wi-Fi", "previous": dict(CORP_PREVIOUS)}}})
    runner = ProxyRunner(enabled=False)  # наш endpoint, канал выключен
    res = system_proxy_control.repair(path=state_file, runner=runner)
    assert res["ok"] is True
    assert runner.enabled is True
    lease = _sp_section(state_file)["leases"]["Wi-Fi"]
    assert lease["previous"] == CORP_PREVIOUS, (
        "чужой backup пользователя неприкосновенен (канон rollback-byte-exact)")


def test_per_service_leases_survive_wifi_ethernet_switch(tmp_path):
    """#316-3 сценарий B: repair на втором сервисе не затирает lease первого (per-service
    leases); restore возвращает ОБА сервиса и чистит оба lease."""
    runner = MultiServiceRunner(default_iface="en0")
    state_file = tmp_path / "state.json"
    assert system_proxy_control.repair(path=state_file, runner=runner)["ok"]
    runner.set_default_iface("en1")
    runner.socks["Thunderbolt Ethernet"] = {
        "enabled": False, "server": "eth.proxy", "port": 3128, "authenticated": False}
    assert system_proxy_control.repair(path=state_file, runner=runner)["ok"]
    leases = _sp_section(state_file)["leases"]
    assert leases["Wi-Fi"]["previous"]["server"] == "old.proxy"
    assert leases["Thunderbolt Ethernet"]["previous"]["server"] == "eth.proxy"
    res = system_proxy_control.restore(path=state_file, runner=runner)
    assert res["ok"] is True
    assert (runner.socks["Wi-Fi"]["server"], runner.socks["Wi-Fi"]["enabled"]) == ("old.proxy", False)
    assert (runner.socks["Thunderbolt Ethernet"]["server"],
            runner.socks["Thunderbolt Ethernet"]["enabled"]) == ("eth.proxy", False)
    assert _sp_section(state_file)["leases"] == {}


def test_legacy_single_slot_lease_migrates_on_restore(tmp_path):
    """#316-3: миграция формата state с обратной совместимостью (прецедент #326): legacy
    {active: {...}} с дисков уже установленных машин восстанавливается, файл переписывается в
    leases-формат."""
    state_file = tmp_path / "state.json"
    _seed_sp(state_file, {"active": {"service": "Wi-Fi", "previous": dict(CORP_PREVIOUS)}})
    runner = ProxyRunner(enabled=True)  # наш target включён — как после старого repair
    res = system_proxy_control.restore(path=state_file, runner=runner)
    assert res["ok"] is True
    assert (runner.server, runner.port, runner.enabled) == ("corp.proxy", 1080, False)
    sp = _sp_section(state_file)
    assert sp["leases"] == {}
    assert "active" not in sp


# --- Находка 4: нет межпроцессной блокировки repair/restore ---


def test_repair_busy_lock_refuses_then_proceeds_after_release(tmp_path):
    """#316-4: чужой flock на state-lock файле -> вторая команда отказывает (busy) с нулём
    мутаций; после отпускания лока — проходит (bounded-wait, не мгновенный отказ)."""
    state_file = tmp_path / "state.json"
    lock_path = tmp_path / "state.json.system_proxy.lock"
    acquired = threading.Event()
    release = threading.Event()

    def holder():
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            acquired.set()
            release.wait(5)
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    t = threading.Thread(target=holder)
    t.start()
    assert acquired.wait(5)
    runner = ProxyRunner(enabled=False, server="old.proxy", port=1080)
    res = system_proxy_control.repair(path=state_file, runner=runner, lock_timeout=0.3)
    assert res["ok"] is False
    assert res.get("busy") is True
    assert not runner.mutations(), "busy = ноль networksetup-мутаций (иначе lost update lease)"
    release.set()
    t.join(5)
    res = system_proxy_control.repair(path=state_file, runner=runner, lock_timeout=10)
    assert res["ok"] is True


def test_restore_busy_lock_refuses_without_mutation(tmp_path):
    """#316-4: restore под чужим flock тоже отказывает без мутаций — сериализация нужна всей
    транзакции read->mutate->save, а не только записи state."""
    state_file = tmp_path / "state.json"
    lock_path = tmp_path / "state.json.system_proxy.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)  # держим из этого же процесса (flock per-file-description)
        # lease готовим напрямую в state — живой repair тоже под локом, seed надёжнее:
        _seed_sp(state_file, {"leases": {"Wi-Fi": {
            "phase": "active", "service": "Wi-Fi", "previous": dict(CORP_PREVIOUS)}}})
        runner2 = ProxyRunner(enabled=True)
        res = system_proxy_control.restore(path=state_file, runner=runner2, lock_timeout=0.3)
        assert res["ok"] is False
        assert res.get("busy") is True
        assert not runner2.mutations()
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


# --- cycle-review PR #334: раздельная диагностика busy vs недоступный лок ---


def test_lock_unavailable_is_not_reported_as_busy(tmp_path):
    """cycle-review #334 (1): lock-файл физически недоступен (родительский каталог занят
    регулярным файлом) — это НЕ 'чужая операция держит лок'. Диагностика обязана называть
    I/O-причину; busy остаётся только для реально удерживаемого flock."""
    blocker = tmp_path / "blocker"
    blocker.write_text("regular file, mkdir под ним невозможен")
    state_file = blocker / "state.json"
    runner = ProxyRunner(enabled=False, server="old.proxy", port=1080)
    res = system_proxy_control.repair(path=state_file, runner=runner, lock_timeout=0.3)
    assert res["ok"] is False
    assert res.get("busy") is not True, "I/O-сбой лока не имеет права маскироваться под busy"
    assert "недоступен" in res["err"] and "сериализация" in res["err"]
    assert not runner.mutations()

    runner2 = ProxyRunner(enabled=True)
    res = system_proxy_control.restore(path=state_file, runner=runner2, lock_timeout=0.3)
    assert res["ok"] is False
    assert res.get("busy") is not True
    assert not runner2.mutations()


# --- cycle-review PR #334 (2): мусорный/отрицательный lock-таймаут -> безопасный дефолт ---


def test_lock_timeout_invalid_falls_back_to_default(monkeypatch):
    """cycle-review #334 (2): отрицательный таймаут делал дедлайн 'уже просроченным' — мгновенный
    busy с нулевым ожиданием вместо честной работы. Канон more-options-better (эталон
    lock_hierarchy._default_timeout_sec): мусор -> безопасный дефолт; 0 = вечно — сохраняется."""
    spc = system_proxy_control
    assert spc._lock_timeout_sec(-1) == spc._LOCK_TIMEOUT_DEFAULT_SEC
    assert spc._lock_timeout_sec(-0.001) == spc._LOCK_TIMEOUT_DEFAULT_SEC
    assert spc._lock_timeout_sec(0) == 0
    assert spc._lock_timeout_sec(2.5) == 2.5
    monkeypatch.setenv("SROUTER_SYSTEM_PROXY_LOCK_TIMEOUT_SEC", "-5")
    assert spc._lock_timeout_sec(None) == spc._LOCK_TIMEOUT_DEFAULT_SEC
    monkeypatch.setenv("SROUTER_SYSTEM_PROXY_LOCK_TIMEOUT_SEC", "мусор")
    assert spc._lock_timeout_sec(None) == spc._LOCK_TIMEOUT_DEFAULT_SEC
    monkeypatch.setenv("SROUTER_SYSTEM_PROXY_LOCK_TIMEOUT_SEC", "7")
    assert spc._lock_timeout_sec(None) == 7.0


# --- cycle-review AO (review 5110061682): контракт previous и preflight restoring ---


def test_repair_idempotent_then_restore_is_non_destructive(tmp_path):
    """AO-review (1): repair на уже настроенной машине (наш endpoint ВКЛЮЧЁН, лиза нет) не имеет
    права создавать lease с previous={} — restore из такого lease выполнял state off ->
    endpoint "" 0 -> state off, обнуляя и выключая системный SOCKS (регрессия vs main, где
    repair при enabled+target lease не писал вовсе). Честный previous = текущее состояние."""
    state_file = tmp_path / "state.json"
    runner = ProxyRunner(enabled=True)  # install уже настроил: target + enabled
    res = system_proxy_control.repair(path=state_file, runner=runner)
    assert res["ok"] is True
    assert res["changed"] is False
    res = system_proxy_control.restore(path=state_file, runner=runner)
    assert res["ok"] is True
    assert (runner.server, runner.port, runner.enabled) == ("127.0.0.1", 10808, True), (
        "restore идемпотентного repair обязан быть no-op, а не обнуление SOCKS")


def test_restore_from_repairing_preflights_restoring_phase(tmp_path):
    """AO-review (2): restore из repairing-фазы обязан preflight'ом перевести lease в restoring
    ДО мутаций (как active-ветка). Иначе сбой после endpoint-шага оставляет repairing, и retry
    уходит в stale-сброс «восстанавливать нечего» вместо докрутки — спасал только неявный
    инвариант previous.enabled=False, никак не защищённый."""
    state_file = tmp_path / "state.json"
    previous = {"enabled": True, "server": "corp.proxy", "port": 1080, "authenticated": False}
    _seed_sp(state_file, {"leases": {"Wi-Fi": {
        "phase": "repairing", "service": "Wi-Fi", "previous": previous}}})
    runner = ProxyRunner(enabled=True, fail_on="-setsocksfirewallproxy")
    res = system_proxy_control.restore(path=state_file, runner=runner)
    assert res["ok"] is False
    assert _sp_section(state_file)["leases"]["Wi-Fi"]["phase"] == "restoring", (
        "после сбоя mid-restore lease обязан быть в restoring, а не в repairing")
    runner.fail_on = None
    res = system_proxy_control.restore(path=state_file, runner=runner)
    assert res["ok"] is True
    assert (runner.server, runner.port, runner.enabled) == ("corp.proxy", 1080, True)
    assert "Wi-Fi" not in _sp_section(state_file)["leases"]


def test_restore_aggregates_per_service_warnings(tmp_path, monkeypatch):
    """AO-review (3): верхний warning у restore был мёртвым — _restore_locked его не собирал.
    Per-service warning'и (self-heal расчистки lease) обязаны всплывать наверх (канон
    noisy-log-better-than-no-log)."""
    def fake_one(path, leases, service, runner):
        leases.pop(service, None)
        return {"ok": True, "warning": "restore применён, но расчистить lease не удалось"}

    monkeypatch.setattr(system_proxy_control, "_restore_one", fake_one)
    state_file = tmp_path / "state.json"
    _seed_sp(state_file, {"leases": {"Wi-Fi": {
        "phase": "active", "service": "Wi-Fi", "previous": dict(CORP_PREVIOUS)}}})
    res = system_proxy_control.restore(path=state_file, runner=ProxyRunner(enabled=True))
    assert res["ok"] is True
    assert res.get("warning") == "restore применён, но расчистить lease не удалось"


def test_cli_restore_prints_per_service_warning(tmp_path, monkeypatch, capsys):
    """AO-review (3): CLI печатал из results только err — warning терялся. Обязан печататься
    (в stderr, не роняя exit-code), как обещает PR-описание."""
    import srouter_cli

    warning = "restore применён, но расчистить lease не удалось"
    monkeypatch.setattr(system_proxy_control, "restore", lambda **kw: {
        "ok": True, "conflict": False, "warning": warning,
        "results": [{"service": "Wi-Fi", "ok": True, "warning": warning}]})
    args = SimpleNamespace(system_proxy_action="restore", state=str(tmp_path / "state.json"),
                           system_proxy_service=None)
    rc = srouter_cli.cmd_system_proxy(args)
    captured = capsys.readouterr()
    assert rc == 0
    # per-service формат — top-level warning печатался и до фикса, per-service терялся:
    assert f"system-proxy: Wi-Fi: warning — {warning}" in captured.err


# ==========================================================================
# issue #439: default route через VPN-интерфейс (ipsec0/utunN) — Device-матча нет
# ==========================================================================

# Живой захват с машины issue #439 (2026-11-01): VPN-сервисы присутствуют в service order
# именем, но Device не отдают ("(Hardware Port: L2TP, Device: )") — точный Device-матч
# по ipsec0 невозможен, а сам туннель держит ephemeral-сервис, networksetup-невидимый.
SERVICE_ORDER_VPN = """An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)
(2) HitVPN
(Hardware Port: production.hitvpn, Device: )
(3) fastvpn
(Hardware Port: L2TP, Device: )
"""


class VpnServiceRunner:
    """default route через VPN-интерфейс; в service order — физический Wi-Fi и два
    VPN-сервиса с пустым Device (живой формат #439). Независимое SOCKS-состояние
    per-service, как MultiServiceRunner."""

    def __init__(self, *, default_iface="ipsec0", service_order=None):
        self.default_iface = default_iface
        self.service_order = service_order or SERVICE_ORDER_VPN
        self.socks = {
            "Wi-Fi": {"enabled": False, "server": "old.proxy", "port": 1080, "authenticated": False},
            "HitVPN": {"enabled": False, "server": "", "port": None, "authenticated": False},
            "fastvpn": {"enabled": False, "server": "", "port": None, "authenticated": False},
        }
        self.calls = []

    def set_default_iface(self, iface):
        self.default_iface = iface

    def mutations(self, service=None):
        return [c for c in self.calls if len(c) > 1 and c[1].startswith("-set")
                and (service is None or c[2] == service)]

    def __call__(self, cmd, timeout):
        self.calls.append(list(cmd))
        if cmd == [system_proxy_control.ROUTE, "-n", "get", "default"]:
            return {"rc": 0, "out": f"   route to: default\n  interface: {self.default_iface}\n",
                    "err": "", "timeout": False}
        if cmd[1:] == ["-listnetworkserviceorder"]:
            return {"rc": 0, "out": self.service_order, "err": "", "timeout": False}
        if len(cmd) > 2 and cmd[1] in ("-getsocksfirewallproxy", "-setsocksfirewallproxy",
                                       "-setsocksfirewallproxystate"):
            service = cmd[2]
            if service not in self.socks:
                return {"rc": 1, "out": "", "err": f"unknown service {service}", "timeout": False}
            s = self.socks[service]
            if cmd[1] == "-getsocksfirewallproxy":
                out = (f"Enabled: {'Yes' if s['enabled'] else 'No'}\nServer: {s['server']}\n"
                       f"Port: {s['port']}\n"
                       f"Authenticated Proxy Enabled: {1 if s['authenticated'] else 0}\n")
                return {"rc": 0, "out": out, "err": "", "timeout": False}
            if cmd[1] == "-setsocksfirewallproxystate":
                s["enabled"] = cmd[3] == "on"
                return {"rc": 0, "out": "", "err": "", "timeout": False}
            s["server"], s["port"] = cmd[3], int(cmd[4])
            s["authenticated"] = False
            return {"rc": 0, "out": "", "err": "", "timeout": False}
        return {"rc": 1, "out": "", "err": f"unexpected: {cmd}", "timeout": False}


def test_services_for_interface_vpn_fanout_converges_all_services():
    """Конвергенция (#439 follow-up): ipsec0 не матчится по Device (VPN-сервисы его не
    отдают) — резолв обязан фан-аутиться на ВСЕ network service (физический Wi-Fi +
    VPN-сервисы). Узкий фан-аут #439 (только пусто-Device) оставлял физический сервис
    вне fan-out: после пересоздания VPN-профиля или утраты посева один repair под VPN
    не конвергировал систему, снапшот снова зависел от того, кто primary."""
    runner = VpnServiceRunner()
    assert system_proxy_control._services_for_interface("ipsec0", runner) == [
        "Wi-Fi", "HitVPN", "fastvpn"]
    assert system_proxy_control._services_for_interface("utun3", runner) == [
        "Wi-Fi", "HitVPN", "fastvpn"]


def test_services_for_interface_exact_device_match_beats_vpn_fanout():
    """#439: точный Device-матч (en0 → Wi-Fi) приоритетнее фан-аута — физический default
    не должен трогать VPN-сервисы."""
    runner = VpnServiceRunner()
    assert system_proxy_control._services_for_interface("en0", runner) == ["Wi-Fi"]


def test_services_for_interface_non_vpn_unknown_iface_gets_no_fanout():
    """#439: фан-аут ТОЛЬКО для VPN-паттернов (ipsecN/utunN/pppN) — прочий неизвестный
    iface честно не резолвится (fail-closed, без мутаций чужих сервисов)."""
    runner = VpnServiceRunner()
    assert system_proxy_control._services_for_interface("gif0", runner) == []


def test_services_for_interface_vpn_iface_with_only_device_services():
    """Конвергенция-край: VPN-интерфейс в default route, а в order одни физические сервисы —
    фан-аут возвращает их (это единственные кандидаты в primary при toggle VPN; endpoint
    локальный, посев на них безопасен). Честный отказ остаётся только когда сервисов
    нет вовсе."""
    order_no_vpn = """An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)
"""
    runner = VpnServiceRunner(default_iface="utun5", service_order=order_no_vpn)
    assert system_proxy_control._services_for_interface("utun5", runner) == ["Wi-Fi"]
    assert system_proxy_control._services_for_interface(
        "utun5", VpnServiceRunner(default_iface="utun5", service_order="An asterisk (*) "
                                  "denotes that a network service is disabled.\n")) == []


def test_status_under_vpn_resolves_all_services_with_explicit_fallback_detail():
    """#439 («явно логировать fallback, не молча») + конвергенция: status под VPN-default
    обязан резолвить ВСЕ сервисы (Wi-Fi + VPN), показывать per-service состояние и
    называть механизм — иначе диагностика «401 из ниоткуда» снова маскирует причину."""
    runner = VpnServiceRunner()
    st = system_proxy_control.status(runner=runner)
    assert st["status"] == "ok"
    assert st["interface"] == "ipsec0"
    assert st["service"] == "Wi-Fi, HitVPN, fastvpn"
    assert st["target"] is False
    assert [e["service"] for e in st["services"]] == ["Wi-Fi", "HitVPN", "fastvpn"]
    assert "VPN" in st["detail"] and "HitVPN" in st["detail"] and "fastvpn" in st["detail"]


def test_vpn_effective_socks_is_separate_from_saved_services(monkeypatch, capsys):
    import srouter_cli

    vpn = VpnServiceRunner()
    vpn.socks["Wi-Fi"].update(enabled=True, server="127.0.0.1", port=10808)
    config = system_proxy_control.status(runner=vpn)
    assert not config["target"]  # Только у физической службы корректный SOCKS.

    def snapshot(out, rc=0):
        def run(cmd, timeout):
            assert cmd == ["/usr/sbin/scutil", "--proxy"]
            return {"out": "<dictionary> {\n" + out + "\n}", "rc": rc}
        return run

    missing = snapshot("  HTTPEnable : 1")
    note = system_proxy_control.vpn_socks_note(config, runner=missing)
    assert "Wi-Fi" in note and "ipsec0" in note and "не показывает активного SOCKS" in note
    assert "repair" not in note and "напрямую" not in note
    enabled = "  SOCKSEnable : 1\n  SOCKSProxy : 127.0.0.1\n  SOCKSPort : "
    assert system_proxy_control.vpn_socks_note(config, runner=snapshot(enabled + "10808")) == ""
    assert "другой SOCKS" in system_proxy_control.vpn_socks_note(config, runner=snapshot(enabled + "1080"))
    assert "Не удалось" in system_proxy_control.vpn_socks_note(config, runner=snapshot("", rc=1))
    assert not system_proxy_control.vpn_socks_note({**config, "interface": "en0"}, runner=missing)
    assert not system_proxy_control.vpn_socks_note({**config, "status": "unknown"}, runner=missing)

    monkeypatch.setattr(system_proxy_control, "status", lambda **kw: config)
    monkeypatch.setattr(srouter_cli, "make_privileged_runner", lambda *args: missing)
    assert srouter_cli.cmd_system_proxy(SimpleNamespace(system_proxy_action="status")) == 1
    assert note in capsys.readouterr().out


def test_status_target_under_vpn_requires_all_services():
    """#439 + конвергенция: какой сервис primary — из networksetup не видно, поэтому target
    только когда наш endpoint включён на ВСЕХ (Wi-Fi + оба VPN; частичная настройка ≠
    гарантия — любой может стать primary после toggle)."""
    runner = VpnServiceRunner()
    runner.socks["HitVPN"] = {"enabled": True, "server": "127.0.0.1", "port": 10808,
                              "authenticated": False}
    runner.socks["fastvpn"] = {"enabled": True, "server": "127.0.0.1", "port": 10808,
                               "authenticated": False}
    assert system_proxy_control.status(runner=runner)["target"] is False, (
        "Wi-Fi вне target — конвергенция не завершена")
    runner.socks["Wi-Fi"] = {"enabled": True, "server": "127.0.0.1", "port": 10808,
                             "authenticated": False}
    assert system_proxy_control.status(runner=runner)["target"] is True


def test_repair_under_vpn_converges_all_services_including_device_wifi(tmp_path):
    """#439 (симптом) + конвергенция: repair при default route через ipsec0 обязан
    настраивать системный SOCKS на ВСЕХ сервисах — и VPN, и физическом Wi-Fi.
    Прокси-эндпоинт локальный — работа не зависит от дефолтного интерфейса; один repair
    накрывает любые переключения primary (узкий фан-аут #439 Wi-Fi пропускал)."""
    state_file = tmp_path / "state.json"
    runner = VpnServiceRunner()
    res = system_proxy_control.repair(path=state_file, runner=runner)
    assert res["ok"] is True
    for svc in ("Wi-Fi", "HitVPN", "fastvpn"):
        s = runner.socks[svc]
        assert (s["server"], s["port"], s["enabled"]) == ("127.0.0.1", 10808, True), svc
    leases = _sp_section(state_file)["leases"]
    assert set(leases) == {"Wi-Fi", "HitVPN", "fastvpn"}
    assert leases["HitVPN"]["previous"] == {"enabled": False, "server": "", "port": None,
                                            "authenticated": False}
    assert leases["Wi-Fi"]["previous"] == {"enabled": False, "server": "old.proxy",
                                           "port": 1080, "authenticated": False}, (
        "previous Wi-Fi — честный снимок до посева (канон rollback-byte-exact)")


def test_repair_under_vpn_conflict_on_one_service_still_repairs_other(tmp_path):
    """#439-край: у одного VPN-сервиса включён чужой прокси (fail-closed отказ для
    него), второй чистый — ремонт продолжается на втором, агрегат честно несёт
    conflict=True и err с именем отказавшего сервиса."""
    state_file = tmp_path / "state.json"
    runner = VpnServiceRunner()
    runner.socks["fastvpn"] = {"enabled": True, "server": "corp.vpn.proxy", "port": 1080,
                               "authenticated": False}
    res = system_proxy_control.repair(path=state_file, runner=runner)
    assert res["ok"] is False
    assert res["conflict"] is True
    assert "fastvpn" in res["err"]
    s = runner.socks["HitVPN"]
    assert (s["server"], s["port"], s["enabled"]) == ("127.0.0.1", 10808, True)
    assert (runner.socks["Wi-Fi"]["server"], runner.socks["Wi-Fi"]["enabled"]) == (
        "127.0.0.1", True), "конфликт на одном сервисе не останавливает конвергенцию остальных"
    assert (runner.socks["fastvpn"]["server"],
            runner.socks["fastvpn"]["enabled"]) == ("corp.vpn.proxy", True), (
        "чужой включённый прокси неприкосновенен")
    assert set(_sp_section(state_file)["leases"]) == {"HitVPN", "Wi-Fi"}


def test_restore_after_vpn_repair_returns_all_services(tmp_path):
    """#439 + конвергенция: per-service leases (#316-3) накрывают фан-аут — restore
    возвращает ВСЕ сервисы (Wi-Fi — на его честный previous old.proxy, VPN — на пустой)
    и чистит все lease."""
    state_file = tmp_path / "state.json"
    runner = VpnServiceRunner()
    assert system_proxy_control.repair(path=state_file, runner=runner)["ok"] is True
    res = system_proxy_control.restore(path=state_file, runner=runner)
    assert res["ok"] is True
    for svc in ("HitVPN", "fastvpn"):
        s = runner.socks[svc]
        assert (s["server"], s["enabled"]) == ("", False), svc
    assert (runner.socks["Wi-Fi"]["server"], runner.socks["Wi-Fi"]["enabled"]) == (
        "old.proxy", False), "Wi-Fi возвращается в свой previous, а не обнуляется"
    assert _sp_section(state_file)["leases"] == {}


def test_repair_non_vpn_unknown_iface_still_refuses_without_mutation(tmp_path):
    """#439-регрессия: фан-аут не должен превращать любой неизвестный iface в
    «настроим все VPN-сервисы» — не-VPN iface без Device-матча остаётся honest-отказом."""
    state_file = tmp_path / "state.json"
    runner = VpnServiceRunner(default_iface="gif0")
    res = system_proxy_control.repair(path=state_file, runner=runner)
    assert res["ok"] is False
    assert "gif0" in res["err"]
    assert runner.mutations() == []


def test_cli_status_under_vpn_prints_fallback_detail_and_per_service(tmp_path,
                                                                     monkeypatch, capsys):
    """#439: CLI status печатает диагностику VPN-fallback и per-service строки —
    «явно логировать fallback, не молча» (issue)."""
    import srouter_cli

    st = system_proxy_control.status(runner=VpnServiceRunner())
    monkeypatch.setattr(system_proxy_control, "status", lambda **kw: st)
    monkeypatch.setattr(srouter_cli, "make_privileged_runner", lambda run: None)
    args = SimpleNamespace(system_proxy_action="status", state=str(tmp_path / "state.json"))
    rc = srouter_cli.cmd_system_proxy(args)
    captured = capsys.readouterr()
    assert rc == 1  # target ещё не наш — exit 1 как раньше
    assert "Wi-Fi, HitVPN, fastvpn" in captured.out
    assert "ipsec0" in captured.out
    assert st["detail"] in captured.out, "fallback обязан быть назван явно"
    assert all(f"{svc}:" in captured.out for svc in ("Wi-Fi", "HitVPN", "fastvpn")), (
        "per-service строки — не только сводный SOCKS первого")


# ==========================================================================
# #454: батч-мутации — ОДИН admin-диалог на транзакцию (make_privileged_runner
# помечает runner batch_capable; system_proxy_control клеит мутации в один osascript)
# ==========================================================================

import privileged_ops
import srouter_privileged


def test_make_privileged_runner_batch_capable_flag(monkeypatch):
    """Флаг batch_capable: не-root runner — True (батч = один диалог), root — False
    (прямые вызовы, батч-мост избыточен)."""
    noop = lambda cmd, timeout: {"rc": 0, "out": "", "err": "", "timeout": False}
    monkeypatch.setattr("os.geteuid", lambda: 501)
    assert getattr(srouter_privileged.make_privileged_runner(noop), "batch_capable", False) is True
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert getattr(srouter_privileged.make_privileged_runner(noop), "batch_capable", False) is False


def _batch_underlying(base_runner, osascript_outputs):
    """make_privileged_runner поверх fake-underlying: osascript-батч (cmd[0]==OSASCRIPT)
    отвечает заготовками по порядку вызовов — строка = rc-маркеры с rc=0 (батч исполнен),
    int = прямой rc скрипта (отмена/сбой osascript, маркеров нет); остальное — base_runner."""
    calls = []
    scripted = list(osascript_outputs)

    def fake(cmd, timeout):
        calls.append(list(cmd))
        if cmd[0] == privileged_ops.OSASCRIPT:
            script = scripted.pop(0) if scripted else ""
            if isinstance(script, int):
                return {"rc": script, "out": "", "err": "forced batch failure", "timeout": False}
            return {"rc": 0, "out": script, "err": "", "timeout": False}
        return base_runner(cmd, timeout)

    return fake, calls


def test_repair_under_vpn_batch_runner_single_admin_dialog(tmp_path):
    """#454 (головной сценарий): repair под ipsec0 при батч-раннере = РОВНО ОДИН
    osascript-диалог на всю транзакцию (6 мутаций: endpoint+enable на Wi-Fi, HitVPN
    и fastvpn — фан-аут конвергенции #453), leases промоутятся в active."""
    state_file = tmp_path / "state.json"
    runner = VpnServiceRunner()
    fake, calls = _batch_underlying(
        runner, ["".join(f"SROUTER_RC_{i}:0\n" for i in range(1, 7))])
    batched = srouter_privileged.make_privileged_runner(fake)
    res = system_proxy_control.repair(path=state_file, runner=batched)
    osa_calls = [c for c in calls if c[0] == privileged_ops.OSASCRIPT]
    assert len(osa_calls) == 1, (
        f"один admin-диалог на транзакцию, а не {len(osa_calls)}; вызовы: {osa_calls}")
    assert res["ok"] is True
    leases = _sp_section(state_file)["leases"]
    assert set(leases) == {"Wi-Fi", "HitVPN", "fastvpn"}
    assert all(l["phase"] == "active" for l in leases.values())


def test_repair_batch_partial_enable_failure_triggers_rollback_batch(tmp_path):
    """enable-fail в батче: finalize гонит rollback-команды вторым батчем (второй диалог
    только на failure-пути); после успешного отката lease расчищен, aggregate несёт err."""
    state_file = tmp_path / "state.json"
    runner = VpnServiceRunner()
    # Батч 1 (6 команд): Wi-Fi и HitVPN endpoint+enable ok; fastvpn endpoint ok (5),
    # enable fail (6). Батч 2: rollback endpoint fastvpn.
    fake, calls = _batch_underlying(
        runner, ["SROUTER_RC_1:0\nSROUTER_RC_2:0\nSROUTER_RC_3:0\nSROUTER_RC_4:0\n"
                 "SROUTER_RC_5:0\nSROUTER_RC_6:1\n",
                 "SROUTER_RC_1:0\n"])
    batched = srouter_privileged.make_privileged_runner(fake)
    res = system_proxy_control.repair(path=state_file, runner=batched)
    osa_calls = [c for c in calls if c[0] == privileged_ops.OSASCRIPT]
    assert len(osa_calls) == 2, "первый батч мутаций + второй батч отката"
    assert res["ok"] is False and "fastvpn" in res["err"]
    leases = _sp_section(state_file)["leases"]
    assert set(leases) == {"Wi-Fi", "HitVPN"}, "fastvpn: успешный rollback расчистил lease"
    assert all(l["phase"] == "active" for l in leases.values())


def test_repair_batch_rollback_failure_keeps_lease_for_reconcile(tmp_path):
    """Откат тоже не удался: lease остаётся (единственная копия previous), err называет
    оба сбоя — reconcile дочитает при следующем repair (канон #316-1)."""
    state_file = tmp_path / "state.json"
    runner = VpnServiceRunner()
    # Батч 1 (6 команд): Wi-Fi и HitVPN — успех, fastvpn — enable fail (позиция 6);
    # батч 2 (rollback, одиночная команда идёт per-cmd через osascript-обёртку) — прямой rc=1.
    fake, calls = _batch_underlying(
        runner, ["SROUTER_RC_1:0\nSROUTER_RC_2:0\nSROUTER_RC_3:0\nSROUTER_RC_4:0\n"
                 "SROUTER_RC_5:0\nSROUTER_RC_6:1\n", 1])
    batched = srouter_privileged.make_privileged_runner(fake)
    res = system_proxy_control.repair(path=state_file, runner=batched)
    assert res["ok"] is False
    assert "откат endpoint тоже не удался" in res["err"]
    leases = _sp_section(state_file)["leases"]
    assert set(leases) == {"Wi-Fi", "HitVPN", "fastvpn"}
    assert all(leases[s]["phase"] == "active" for s in ("Wi-Fi", "HitVPN"))
    assert leases["fastvpn"]["phase"] == "repairing", (
        "lease остаётся — единственная копия previous сохранена для докрутки")


def test_repair_batch_cancelled_leaves_repairing_leases_zero_mutations(tmp_path):
    """Отмена диалога (-128): скрипт не исполнялся — ни одна мутация не прошла,
    repairing-leases на диске (preflight), reconcile дочитывает. Строго лучше
    прежнего пошагового частичного применения до отмены."""
    state_file = tmp_path / "state.json"
    runner = VpnServiceRunner()
    calls = []

    def fake(cmd, timeout):
        calls.append(list(cmd))
        if cmd[0] == privileged_ops.OSASCRIPT:
            return {"rc": -128, "out": "", "err": "User canceled.", "timeout": False}
        return runner(cmd, timeout)

    batched = srouter_privileged.make_privileged_runner(fake)
    res = system_proxy_control.repair(path=state_file, runner=batched)
    assert res["ok"] is False
    assert "отмен" in res["err"].lower()
    assert _sp_section(state_file)["leases"] == {}, (
        "скрипт не исполнялся — система не тронута, pending-lease не нужен "
        "(канон прежнего per-cmd поведения: сбой endpoint = drop lease)")
    osa_calls = [c for c in calls if c[0] == privileged_ops.OSASCRIPT]
    assert len(osa_calls) == 1, "отменённый батч — один диалог, повторов нет"


def test_restore_batch_runner_single_admin_dialog(tmp_path):
    """restore active-lease при батч-раннере = один osascript-диалог (off/endpoint/on),
    lease расчищен, система восстановлена."""
    state_file = tmp_path / "state.json"
    _seed_sp(state_file, {"leases": {"Wi-Fi": {
        "phase": "active", "service": "Wi-Fi", "previous": dict(CORP_PREVIOUS)}}})
    runner = ProxyRunner(enabled=True)  # наш target включён — как после repair
    fake, calls = _batch_underlying(
        runner, ["SROUTER_RC_1:0\nSROUTER_RC_2:0\nSROUTER_RC_3:0\n"])
    batched = srouter_privileged.make_privileged_runner(fake)
    res = system_proxy_control.restore(path=state_file, runner=batched)
    osa_calls = [c for c in calls if c[0] == privileged_ops.OSASCRIPT]
    assert len(osa_calls) == 1, f"один admin-диалог на restore, а не {len(osa_calls)}"
    assert res["ok"] is True
    assert _sp_section(state_file)["leases"] == {}



def test_vpn_effective_socks_transition_keeps_saved_settings():
    vpn = VpnServiceRunner(default_iface="utun7")
    vpn.socks["Wi-Fi"].update(enabled=True, server="127.0.0.1", port=10808)
    saved = system_proxy_control.status(runner=vpn)
    original = json.dumps(saved, sort_keys=True)
    enabled = "  SOCKSEnable : 1\n  SOCKSProxy : 127.0.0.1\n  SOCKSPort : 10808"
    for snapshot, expected in (
        ({"out": f"<dictionary> {{\n{enabled}\n}}"}, ""),
        ({"out": "<dictionary> {\n}"}, "не показывает активного SOCKS"),
        ({"out": "unavailable"}, "Не удалось"),
        ({"timeout": True, "out": ""}, "Не удалось"),
        ({"out": f"<dictionary> {{\n{enabled}\n}}"}, ""),
    ):
        def read(cmd, timeout):
            assert cmd == ["/usr/sbin/scutil", "--proxy"]
            return snapshot

        note = system_proxy_control.vpn_socks_note(saved, runner=read)
        if expected:
            assert "utun7" in note and expected in note
        else:
            assert note == ""
        assert json.dumps(saved, sort_keys=True) == original


def test_vpn_effective_socks_note_only_in_doctor(monkeypatch, offline_proxy_audit):
    import health
    from test_health import _all_up_monkey

    real_note = health._vpn_socks_note
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codenv_job_check", lambda: {"status": "ok", "detail": "mock"})
    vpn = VpnServiceRunner()
    vpn.socks["Wi-Fi"].update(enabled=True, server="127.0.0.1", port=10808)
    saved = system_proxy_control.status(runner=vpn)
    calls = []

    def detector():
        calls.append("detector")
        return real_note()

    def configured(**kwargs):
        calls.append("networksetup")
        return saved

    monkeypatch.setattr(health, "_vpn_socks_note", detector)
    monkeypatch.setattr(system_proxy_control, "status", configured)
    monkeypatch.setattr(system_proxy_control.system_proxy, "status",
                        lambda **kw: {"status": "ok", "socks": {"enabled": False}})
    light = health.check_all(active_claude=False)
    assert not calls
    assert not any(c["name"] == "macOS SOCKS (VPN)" for c in light["checks"])
    full = health.check_all(active_claude=True)
    assert calls == ["detector", "networksetup"]
    note, = [c for c in full["checks"] if c["name"] == "macOS SOCKS (VPN)"]
    assert note["info"] and "Chromium" in note["detail"]
    assert full["status"] == light["status"] == "ok"


# Живой захват `scutil --proxy` при ipsec0 в default route (2026-12-17, #470): ключей SOCKS нет.
SNAPSHOT_NO_SOCKS = "  FTPPassive : 1"


@pytest.mark.parametrize("seeded, snapshot, exit_code, advisory", [
    (("Wi-Fi", "HitVPN", "fastvpn"),
     "  SOCKSEnable : 1\n  SOCKSProxy : 127.0.0.1\n  SOCKSPort : 10808", 0, False),
    (("Wi-Fi",), "  SOCKSEnable : 1\n  SOCKSProxy : 127.0.0.1\n  SOCKSPort : 10808", 1, False),
    ((), SNAPSHOT_NO_SOCKS, 1, False),
    (("Wi-Fi", "HitVPN", "fastvpn"), SNAPSHOT_NO_SOCKS, 0, True),
    (("Wi-Fi", "HitVPN", "fastvpn"), None, 0, True),
], ids=["all-seeded-snapshot-confirms-xray", "partial-seed-snapshot-alive",
        "no-seed-snapshot-empty", "snapshot-empty", "scutil-unavailable"])
def test_vpn_socks_note_is_advisory_at_entry_points(monkeypatch, capsys, offline_proxy_audit,
                                                    seeded, snapshot, exit_code, advisory):
    """Живые состояния не деградируют (#470): подсказка не меняет exit code `system-proxy
    status` и `doctor`, не мутирует службы, а «scutil недоступен» не выдаётся за «SOCKS выключен»."""
    import health
    import srouter_cli
    from test_health import _all_up_monkey

    vpn = VpnServiceRunner(default_iface="utun7")
    for name, socks in vpn.socks.items():
        socks.update(enabled=name in seeded, server="127.0.0.1", port=10808)

    def runner(cmd, timeout):
        if cmd == ["/usr/sbin/scutil", "--proxy"]:
            return {"out": "<dictionary> {\n" + (snapshot or "") + "\n}",
                    "rc": 0 if snapshot is not None else 1}
        return vpn(cmd, timeout)

    note = system_proxy_control.vpn_socks_note(system_proxy_control.status(runner=vpn), runner=runner)
    assert bool(note) is advisory
    if snapshot is None:
        assert "Не удалось" in note and "не показывает" not in note

    monkeypatch.setattr(srouter_cli, "make_privileged_runner", lambda *args: runner)
    assert srouter_cli.cmd_system_proxy(SimpleNamespace(system_proxy_action="status")) == exit_code
    out = capsys.readouterr().out
    assert [line for line in out.splitlines() if line.startswith("  ⚠️")] == (
        [f"  ⚠️ {note}"] if advisory else [])
    assert not vpn.mutations()

    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codenv_job_check", lambda: {"status": "ok", "detail": "mock"})
    saved = system_proxy_control.status(runner=vpn)
    monkeypatch.setattr(health, "_vpn_socks_note",
                        lambda: system_proxy_control.vpn_socks_note(saved, runner=runner))
    assert srouter_cli.cmd_doctor(SimpleNamespace()) == 0
    out = capsys.readouterr().out
    assert "srouter health: OK" in out
    assert [line for line in out.splitlines() if "macOS SOCKS (VPN)" in line] == (
        [f"  ⚠️ macOS SOCKS (VPN) ({note})"] if advisory else [])
