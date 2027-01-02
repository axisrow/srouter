"""Контракт #466: одинаковые решения в диагностике и на изолированном стенде."""
import json
from pathlib import Path

import pytest

import gen_xray_config
import health
import proxy_policy
import proxy_registry
import proxy_routes
import srouter_cli
from test_health import _all_up_monkey
from test_proxy_routes import ARGS, DIRECT, PROCESSES, SOCKS, _sample


GRANT = {"client": "codex-ao", "host": "example.org", "port": 443, "protocol": "tcp", "via": "xray"}


def _state(tmp_path, rules):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"proxy_policy": {"mode": "audit", "rules": rules}}))
    return path


# Ответ sys_probe.run при сбое запуска процесса (нет бинаря, EACCES, fork/ENOMEM): rc=None, таймаута не было.
NOT_STARTED = {"rc": None, "out": "", "err": "FileNotFoundError: [Errno 2] No such file or directory",
               "timeout": False}


def _not_started(monkeypatch, tool, sockets=SOCKS):
    """#487: `tool` (префикс argv) не стартовал, остальные команды отдают обычный снимок."""
    _sample(monkeypatch, sockets)
    runner = proxy_routes.sys_probe.run

    def run(cmd, timeout):
        return dict(NOT_STARTED) if cmd[:len(tool)] == list(tool) else runner(cmd, timeout)

    monkeypatch.setattr(proxy_routes.sys_probe, "run", run)


def test_exact_scope_host_port_and_path(tmp_path):
    policy = proxy_policy.load(_state(tmp_path, [GRANT]))
    assert policy.decide(**GRANT) == {"decision": "allow", "reason": "matched", "rule": 1}
    assert policy.decide(**dict(GRANT, host="EXAMPLE.ORG."))["decision"] == "allow"
    for field, value in (("client", "codex"), ("client", "unknown"), ("via", "direct"),
                         ("client", "codex-ao-server"), ("client", "codex-ao-daemon"),
                         ("client", "desktop-node"), ("client", "codex-ao-exec"),
                         ("host", "sub.example.org"), ("host", "example.org.invalid"),
                         ("host", "192.0.2.1"), ("port", 444), ("protocol", "udp")):
        assert policy.decide(**{**GRANT, field: value})["decision"] == "deny"


@pytest.mark.parametrize(("field", "value"), [
    ("client", "*"), ("client", "unknown"), ("port", True), ("port", "443"),
    ("port", 0), ("port", 65536), ("protocol", "udp"), ("protocol", "any"),
    ("via", "direct"), ("via", "local"), ("host", "*.example.org"),
    ("host", "example.org/path"), ("host", "127.0.0.1"), ("host", "example.org\n"),
    ("host", "domain:example.org"), ("host", "a..org"), ("host", "2130706433"),
    ("host", "a.org.."), ("extra", True),
])
def test_one_invalid_grant_invalidates_all(tmp_path, field, value):
    policy = proxy_policy.load(_state(tmp_path, [GRANT, {**GRANT, field: value}]))
    assert policy.status == "invalid"
    assert policy.decide(**GRANT)["decision"] == "deny"
    assert not policy.rules


def test_unreadable_empty_or_unsupported_policy_is_closed(tmp_path):
    state = tmp_path / "policy.json"
    for payload in (None, "{", "{}", "[]", '{"proxy_policy":null}',
                    '{"proxy_policy":{"mode":"enforce","rules":[]}}',
                    '{"proxy_policy":{"mode":"audit","rules":[]}}'):
        if payload is not None:
            state.write_text(payload)
        policy = proxy_policy.load(state)
        assert not policy.rules
        assert policy.decide(**GRANT)["decision"] == "deny"


def test_loopback_service_is_exact_and_never_grants_proxy_access(tmp_path):
    local = dict(GRANT, via="local", host="::1", port=9876)
    policy = proxy_policy.load(_state(tmp_path, [local]))
    assert policy.decide(**local)["decision"] == "allow"
    for host in ("127.0.0.1", "localhost", "10.1.1.1"):
        assert policy.decide(**dict(local, host=host))["decision"] == "deny"
    for port in (8118, 10808):
        assert not proxy_policy.load(_state(tmp_path, [dict(local, port=port)])).rules


def test_proxy_alone_does_not_authorize_an_endpoint(tmp_path):
    policy = proxy_policy.load(_state(tmp_path, [GRANT]))
    conn = {"peer": "127.0.0.1", "port": 10808, "path": "xray", "protocol": "tcp",
            "state": "ESTABLISHED", "outbound": "tunnel", "destination": "example.org:443"}
    assert policy.socket("codex-ao", conn)["decision"] == "allow"
    for change in ({"outbound": "direct"}, {"outbound": "unknown"}, {"destination": None},
                   {"destination": "evil.invalid:443"}, {"protocol": "udp"}, {"port": 8118}):
        assert policy.socket("codex-ao", {**conn, **change})["decision"] == "deny"


def test_parent_scope_and_udp_failures_are_visible(monkeypatch, tmp_path):
    processes = ("10 1 /bin/ao\n100 10 /bin/codex\n200 100 /usr/bin/python3\n"
                 "300 200 /usr/bin/git\n400 1 /usr/bin/git\n")
    udp = "python3 200 user 6u IPv4 UDP 10.1.1.1:53200->192.0.2.1:53\n"
    _sample(monkeypatch, DIRECT + udp, processes, "")
    monkeypatch.setattr(proxy_policy.local_state, "_DEFAULT_PATH", _state(tmp_path, [GRANT]))
    rows = {row["id"]: row for row in proxy_registry.overview()["consumers"]}
    assert rows["codex"]["processes"][0]["profile"] == "codex-ao"
    child = next(proc for proc in rows["tools"]["processes"] if proc["pid"] == "200")
    assert child["profile"] == "unknown"
    assert child["sockets"][0]["protocol"] == "udp"
    assert child["sockets"][0]["policy"]["decision"] == "deny"
    git = {proc["pid"]: proc for proc in rows["git"]["processes"]}
    assert git["300"]["profile"] == "tool-git"
    assert "profile" not in git["400"]
    assert rows["tools"]["policy"]["enforced"] is False


AO_DAEMON = "/Applications/Agent Orchestrator.app/Contents/Resources/daemon/ao"
CODEX_BIN = ("/opt/homebrew/lib/node_modules/@openai/codex/node_modules/"
             "@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex")


def test_ao_direct_socket_is_exempt_but_codex_ao_child_raises_bypass(monkeypatch, tmp_path):
    """#491: право самого AO на прямой сокет не переносится на потомка.

    Прямой сокет процесса ao — инвентарь без тревоги обхода (решение владельца
    2026-12-18 по #486: scmProxyUrl покрывает только SCM-клиенты демона, прочие его
    исходящие, например телеметрия, идут напрямую всегда). Тот же прямой сокет у
    дочернего Codex (родительская цепочка ведёт к ao) остаётся bypass в строке codex
    с профилем codex-ao — разрешённый выход AO не может скрыть попытку потомка.
    """
    monkeypatch.setattr(proxy_policy.local_state, "_DEFAULT_PATH", _state(tmp_path, [GRANT]))
    _sample(monkeypatch,
            f"ao 10 user 6u IPv4 TCP 127.0.0.1:50101->203.0.113.9:443 (SYN_SENT)\n{DIRECT}",
            f"10 1 {AO_DAEMON}\n100 10 {CODEX_BIN}\n",
            f"10 {AO_DAEMON}\n100 {CODEX_BIN} resume 01a2b3c4\n")
    consumers = proxy_registry.overview()["consumers"]
    rows = {row["id"]: row for row in consumers}
    ao_row = rows["ao"]
    assert [proc["pid"] for proc in ao_row["processes"]] == ["10"]
    assert ao_row["processes"][0]["profile"] == "ao"
    assert ao_row["processes"][0]["sockets"][0]["policy"]["decision"] == "deny"
    assert ao_row["policy"]["bypass"] == []
    assert not ao_row["mismatch"]
    assert proxy_policy.inventory(consumers)["ao"]["decisions"]["direct_forbidden"] == 1
    codex_row = rows["codex"]
    assert codex_row["processes"][0]["profile"] == "codex-ao"
    assert codex_row["processes"][0].get("origin") == "ao"
    assert any("PID 100" in entry and "SYN_SENT" in entry
               for entry in codex_row["policy"]["bypass"])
    assert codex_row["mismatch"]


def test_partial_lsof_cannot_hide_a_direct_attempt(monkeypatch):
    _sample(monkeypatch, DIRECT)
    runner = proxy_routes.sys_probe.run

    def partial(cmd, timeout):
        result = runner(cmd, timeout)
        if cmd[0] == "/usr/sbin/lsof":
            result["rc"] = 1
        return result

    monkeypatch.setattr(proxy_routes.sys_probe, "run", partial)
    with proxy_routes.audit_session():
        observed = proxy_routes.snapshot()
        assert observed.partial
        assert health._codex_app_proxy_check()["status"] == "down"
        assert health._codex_app_chromium_proxy_check()["status"] == "unknown"
    assert proxy_registry.overview()["proxy_policy"]["partial"]


def test_sandboxed_tool_direct_attempt_degrades_independently(monkeypatch):
    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    _sample(monkeypatch, DIRECT.replace("100 user", "300 user") + SOCKS, PROCESSES + "300 100 /usr/bin/tool\n", ARGS)
    result = health.check_all()
    assert result["status"] == "degraded"
    assert any("SYN_SENT" in check["detail"] and "300" in check["detail"]
               for check in result["checks"] if not check.get("info") and not check["ok"])


@pytest.mark.parametrize("peer", ["10.1.1.5", "[fc00::5]"])
def test_private_syn_sent_is_a_violation_even_with_xray(monkeypatch, tmp_path, peer):
    """Частный IPv4/IPv6 SYN_SENT — прямой обход (policy: direct_forbidden). Аудит
    помечает bypass и mismatch; health деградирует даже при подтверждённом Xray."""
    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    monkeypatch.setattr(proxy_policy.local_state, "_DEFAULT_PATH", _state(tmp_path, [GRANT]))
    _sample(monkeypatch, SOCKS.replace("200 user", "100 user") + DIRECT.replace("[2001:db8::11]", peer))
    rows = {row["id"]: row for row in proxy_registry.overview()["consumers"]}
    desktop = rows["desktop"]
    assert desktop["runtime"] == "ok"  # probe частную сеть не оценивает — решает аудит
    assert desktop["mismatch"]
    assert any("SYN_SENT" in entry for entry in desktop["policy"]["bypass"])
    verdict = next(conn["policy"] for proc in desktop["processes"] for conn in proc["sockets"]
                   if conn["path"] == "private")
    assert verdict["decision"] == "deny" and verdict["reason"] == "direct_forbidden"
    result = health.check_all()
    assert result["status"] == "degraded"
    assert any(not check.get("info") and not check["ok"] and "SYN_SENT" in check["detail"]
               for check in result["checks"])


def test_private_udp_attempt_degrades(monkeypatch, tmp_path):
    """UDP в частную сеть — тот же прямой обход; политика даёт direct_forbidden."""
    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    monkeypatch.setattr(proxy_policy.local_state, "_DEFAULT_PATH", _state(tmp_path, [GRANT]))
    _sample(monkeypatch, "Helper 100 user 6u IPv4 UDP [::1]:50100->10.1.1.5:53\n")
    rows = {row["id"]: row for row in proxy_registry.overview()["consumers"]}
    desktop = rows["desktop"]
    assert desktop["runtime"] == "unknown"  # probe UDP не оценивает — решает аудит
    assert desktop["mismatch"]
    assert any("UDP" in entry for entry in desktop["policy"]["bypass"])
    verdict = desktop["processes"][0]["sockets"][0]["policy"]
    assert verdict["decision"] == "deny" and verdict["reason"] == "direct_forbidden"
    result = health.check_all()
    assert result["status"] == "degraded"
    assert any(not check.get("info") and not check["ok"] and "UDP" in check["detail"]
               for check in result["checks"])


@pytest.mark.parametrize("mode", [{"timeout": True}, {"rc": 1}, NOT_STARTED])
def test_observed_marks_partial_when_roles_ps_degrades(monkeypatch, mode):
    """Таймаут, rc=1 или незапуск (rc=None без таймаута, #487) второго ps — неполный снимок: partial,
    роли не подтверждены, уже собранные сокеты сохраняются (не превращаются в тихий «пусто»)."""
    _sample(monkeypatch, SOCKS)
    runner = proxy_routes.sys_probe.run

    def degraded(cmd, timeout):
        result = runner(cmd, timeout)
        if cmd[:2] == ["/bin/ps", "-wwE"]:
            result.update(mode)
        return result

    monkeypatch.setattr(proxy_routes.sys_probe, "run", degraded)
    monkeypatch.setattr(proxy_routes, "_xray_destinations", lambda: {})
    snap = proxy_routes.snapshot()
    assert snap.partial and snap.roles_confirmed is False and snap.error == ""
    assert proxy_policy.observed(snap), "сокеты частичного снимка сохраняются"


def test_roles_ps_failure_does_not_falsely_report_lsof_breakage(monkeypatch):
    """Второй ps rc=1 при рабочем lsof без сокетов: partial без лже-«lsof недоступен»."""
    _sample(monkeypatch, "")
    runner = proxy_routes.sys_probe.run

    def ps_partial(cmd, timeout):
        result = runner(cmd, timeout)
        if cmd[:2] == ["/bin/ps", "-wwE"]:
            result["rc"] = 1
        return result

    monkeypatch.setattr(proxy_routes.sys_probe, "run", ps_partial)
    snap = proxy_routes.snapshot()
    assert snap.partial and snap.roles_confirmed is False
    assert snap.error == "" and proxy_policy.observed(snap) == []


def test_observed_preserves_sockets_on_lsof_timeout(monkeypatch):
    _sample(monkeypatch, SOCKS)
    runner = proxy_routes.sys_probe.run

    def degraded(cmd, timeout):
        result = runner(cmd, timeout)
        if cmd[0] == "/usr/sbin/lsof":
            result["timeout"] = True
        return result

    monkeypatch.setattr(proxy_routes.sys_probe, "run", degraded)
    snap = proxy_routes.snapshot()
    assert snap.error == "timeout lsof" and snap.partial
    assert proxy_policy.observed(snap), "сокеты из частичного вывода lsof сохраняются"


def test_lsof_partial_without_sockets_is_an_error(monkeypatch):
    """lsof деградировал и сокетов нет: утверждать пустоту нельзя — error уводит пробы в unknown."""
    _sample(monkeypatch, "")
    runner = proxy_routes.sys_probe.run

    def partial(cmd, timeout):
        result = runner(cmd, timeout)
        if cmd[0] == "/usr/sbin/lsof":
            result["rc"] = 1
        return result

    monkeypatch.setattr(proxy_routes.sys_probe, "run", partial)
    snap = proxy_routes.snapshot()
    assert snap.partial and snap.error and proxy_policy.observed(snap) == []


def test_observed_ps_failure_is_reported_not_empty(monkeypatch):
    _sample(monkeypatch, "")
    runner = proxy_routes.sys_probe.run

    def dead(cmd, timeout):
        result = runner(cmd, timeout)
        if cmd[0] == "/bin/ps":
            result["timeout"] = True
        return result

    monkeypatch.setattr(proxy_routes.sys_probe, "run", dead)
    snap = proxy_routes.snapshot()
    assert snap.error and proxy_policy.observed(snap) == []


def test_ps_not_started_is_reported_not_empty(monkeypatch, tmp_path, capsys):
    """#487: первый ps не стартовал — это не «ничего не запущено» и не полный пустой снимок."""
    _not_started(monkeypatch, ("/bin/ps", "-axo"))
    snap = proxy_routes.snapshot()
    assert snap.error == "ps недоступен" and not snap.ps_ok and not snap.roles_confirmed
    assert proxy_routes.probe(("chromium",), "mock") == {"status": "unknown", "source": "n/a",
                                                        "detail": "ps недоступен"}
    result = proxy_registry.overview()
    assert result["proxy_policy"]["partial"]
    assert {row["running"] for row in result["consumers"] if row["id"] not in ("system", "gui")} == {None}
    assert srouter_cli.main(["proxy-policy", "observed", "--state", str(_state(tmp_path, []))]) == 1
    assert json.loads(capsys.readouterr().out)["observation_error"] == "ps недоступен"


@pytest.mark.parametrize("sockets", ["", SOCKS])
def test_roles_ps_not_started_is_reported_without_discarding_sockets(monkeypatch, tmp_path, capsys, sockets):
    """#487: второй ps не стартовал; роли неизвестны, сокеты всё ещё наблюдаем."""
    _not_started(monkeypatch, ("/bin/ps", "-wwE"), sockets=sockets)
    snap = proxy_routes.snapshot()
    assert snap.ps_ok and snap.partial and not snap.roles_confirmed
    assert snap.error == "ps (роли) недоступен"
    rows = proxy_policy.observed(snap)
    assert bool(rows) == bool(sockets)
    assert proxy_routes.probe(("chromium",), "mock")["detail"] == snap.error
    assert srouter_cli.main(["proxy-policy", "observed", "--state", str(_state(tmp_path, []))]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["observation_error"] == snap.error and report["partial"] and not report["roles_confirmed"]
    assert report["observed"] == rows


def test_lsof_not_started_is_reported_not_zero_sockets(monkeypatch, tmp_path, capsys):
    """#487: lsof не стартовал — пустой вывод не доказывает «сокетов нет»: снимок с ошибкой, а не
    полный и пустой. Отдельно от таймаута (#483): error без partial, сокетов нет вовсе."""
    _not_started(monkeypatch, ("/usr/sbin/lsof",))
    snap = proxy_routes.snapshot()
    assert snap.error == "lsof недоступен" and snap.roles_confirmed and not snap.partial
    assert proxy_policy.observed(snap) == []
    assert proxy_routes.probe(("desktop",), "mock")["detail"] == "lsof недоступен"
    rows = {row["id"]: row for row in proxy_registry.overview()["consumers"]}
    assert rows["desktop"]["running"] is True and rows["desktop"]["partial"]
    assert rows["desktop"]["runtime"] == "unknown" and "lsof недоступен" in rows["desktop"]["detail"]
    assert srouter_cli.main(["proxy-policy", "observed", "--state", str(_state(tmp_path, []))]) == 1
    assert json.loads(capsys.readouterr().out)["observation_error"] == "lsof недоступен"


def test_observed_empty_snapshot_is_not_a_failure(monkeypatch):
    _sample(monkeypatch, "")
    snap = proxy_routes.snapshot()
    assert snap.error == "" and not snap.partial and snap.roles_confirmed
    assert proxy_policy.observed(snap) == []


def test_cli_observed_failure_and_empty_exit_codes(monkeypatch, tmp_path, capsys):
    state = _state(tmp_path, [])
    _sample(monkeypatch, "")
    runner = proxy_routes.sys_probe.run

    def dead(cmd, timeout):
        result = runner(cmd, timeout)
        if cmd[0] == "/bin/ps":
            result["timeout"] = True
        return result

    monkeypatch.setattr(proxy_routes.sys_probe, "run", dead)
    assert srouter_cli.main(["proxy-policy", "observed", "--state", str(state)]) == 1
    assert json.loads(capsys.readouterr().out)["observation_error"]
    monkeypatch.setattr(proxy_routes.sys_probe, "run", runner)
    assert srouter_cli.main(["proxy-policy", "observed", "--state", str(state)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["observed"] == [] and not report["observation_error"]
    assert not report["partial"] and report["roles_confirmed"]


def test_cli_candidates_are_read_only(tmp_path, capsys):
    state = _state(tmp_path, [])
    before = state.read_bytes()
    assert srouter_cli.main(["proxy-policy", "candidates", "--state", str(state)]) == 0
    candidates = json.loads(capsys.readouterr().out)
    assert candidates["enforced"] is False and candidates["candidates"]
    assert {rule["client"] for rule in candidates["candidates"]} >= {"codex-ao", "desktop", "chromium"}
    assert srouter_cli.main(["proxy-policy", "check", "--state", str(state)]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["rule_count"] == 0 and summary["default"] == "deny"
    assert state.read_bytes() == before


def test_observed_targets_are_component_scoped_and_mask_direct_ips():
    class Snapshot:
        roles_confirmed = True
        processes = {
            "1": {"profile": "desktop-node", "component": "NodeService"},
            "2": {"profile": "codex", "component": "CLI"},
        }
        connections = [
            {"pid": "1", "path": "xray", "destination": "api.example.org:443",
             "outbound": "tunnel", "protocol": "tcp", "port": 10808, "state": "ESTABLISHED"},
            {"pid": "2", "path": "direct", "peer": "203.0.113.8", "protocol": "tcp",
             "port": 443, "state": "SYN_SENT"},
        ]

    assert proxy_policy.observed(Snapshot()) == [
        {"client": "codex", "component": "CLI", "host": "<ipv4>", "protocol": "tcp",
         "port": 443, "via": "direct", "state": "SYN_SENT"},
        {"client": "desktop-node", "component": "NodeService", "host": "api.example.org",
         "protocol": "tcp", "port": 443, "via": "tunnel", "state": "ESTABLISHED"},
    ]


def test_isolated_config_separates_profiles_and_closes_every_fallback(tmp_path):
    policy = proxy_policy.load(_state(tmp_path, [GRANT]))
    ports = {"codex": 30201, "codex-ao": 30202}
    config = gen_xray_config.policy_test_config(policy, ports, 30203)
    assert config["outbounds"][0]["protocol"] == "blackhole"
    assert all(item["listen"] == "127.0.0.1" and not item["settings"]["udp"] for item in config["inbounds"])
    assert "freedom" not in json.dumps(config)
    allowed, fallback = config["routing"]["rules"]
    assert allowed["domain"] == ["full:example.org"]
    assert allowed["network"] == "tcp" and allowed["port"] == 443
    assert allowed["inboundTag"] == [config["inbounds"][1]["tag"]]
    assert fallback["outboundTag"] == config["outbounds"][0]["tag"]
    assert set(fallback["inboundTag"]) == {item["tag"] for item in config["inbounds"]}
    with pytest.raises(ValueError):
        gen_xray_config.policy_test_config(policy, dict.fromkeys(ports, 30201), 30203)
    empty = proxy_policy.load(_state(tmp_path, []))
    assert len(gen_xray_config.policy_test_config(empty, ports, 30203)["routing"]["rules"]) == 1


DIRECT_RULE = dict(GRANT, client="desktop", host="2001:db8::11", protocol="tcp", via="direct")


def test_granted_direct_is_not_ok_on_partial_snapshot(monkeypatch, tmp_path):
    """lsof обрезан (rc=1): видимый direct-сокет разрешён, но туннель не подтверждён — unknown, не ok."""
    with proxy_routes.audit_session():
        proxy_routes.select_policy(_state(tmp_path, [DIRECT_RULE]))
        _sample(monkeypatch, DIRECT.replace("SYN_SENT", "ESTABLISHED"))
        runner = proxy_routes.sys_probe.run

        def partial(cmd, timeout):
            result = runner(cmd, timeout)
            if cmd[0] == "/usr/sbin/lsof":
                result["rc"] = 1
            return result

        monkeypatch.setattr(proxy_routes.sys_probe, "run", partial)
        assert proxy_routes.snapshot().partial
        assert proxy_routes.probe(("desktop",), "mock")["status"] == "unknown"


def test_probe_reads_policy_once_per_report(monkeypatch, tmp_path):
    state = _state(tmp_path, [DIRECT_RULE])
    with proxy_routes.audit_session():
        _sample(monkeypatch, DIRECT.replace("SYN_SENT", "ESTABLISHED"))
        loads = []
        real = proxy_policy.load
        monkeypatch.setattr(proxy_policy, "load", lambda path=None: (loads.append(path), real(path))[1])
        proxy_routes.select_policy(state)
        assert proxy_routes.probe(("desktop",), "mock")["status"] == "ok"
        assert proxy_routes.probe(("desktop",), "mock")["status"] == "ok"
        assert loads == [state]


def test_audit_rows_feeds_policy_path_to_nested_probes(monkeypatch, tmp_path):
    """Один контракт doctor, /health, watchdog и панели: вложенные пробы видят тот же файл, что аудит."""
    state = _state(tmp_path, [DIRECT_RULE])
    with proxy_routes.audit_session():
        _sample(monkeypatch, DIRECT.replace("SYN_SENT", "ESTABLISHED"))
        loads = []
        real = proxy_policy.load
        monkeypatch.setattr(proxy_policy, "load", lambda path=None: (loads.append(path), real(path))[1])
        rows = proxy_registry.audit_rows(proxy_routes.snapshot(), policy_path=state)
        assert loads and None not in loads
        assert next(row for row in rows if row["id"] == "desktop")["runtime"] == "ok"


def test_doctor_state_reaches_every_nested_probe(monkeypatch, tmp_path):
    """doctor --state: и ранние пробы, и пробы строк отчёта читают --state; без него — degraded."""
    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    _sample(monkeypatch, DIRECT.replace("SYN_SENT", "ESTABLISHED"))
    state = _state(tmp_path, [DIRECT_RULE])
    loads = []
    real = proxy_policy.load
    monkeypatch.setattr(proxy_policy, "load", lambda path=None: (loads.append(path), real(path))[1])
    assert health.check_all(policy_path=state)["status"] != "degraded"
    assert loads and None not in loads
    assert health.check_all()["status"] == "degraded"


def test_ambient_local_state_cannot_change_verdicts():
    """Гвард: реальные direct-правила из srouter.local.json машины разработчика не влияют на тесты."""
    import local_state

    assert local_state._DEFAULT_PATH != Path(local_state.__file__).resolve().parent / "srouter.local.json"
