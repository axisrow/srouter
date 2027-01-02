"""Регрессии #464. Все процессы и журналы в тестах искусственные."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

import health
import system_proxy
import system_proxy_control
import proxy_registry
import proxy_routes
from test_health import _all_up_monkey


RUST = "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
CHROMIUM = "/Applications/ChatGPT.app/Contents/Frameworks/Helpers/ChatGPT Helper.app/Contents/MacOS/ChatGPT Helper"
MAIN = "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"
PROCESSES = f"100 1 {RUST}\n200 1 {CHROMIUM}\n"
ARGS = (f"100 {RUST} app-server HTTP_PROXY=socks5h://user:fake-secret@127.0.0.1:10808/test?key=hidden\n"
        f"200 {CHROMIUM} --utility-sub-type=network.mojom.NetworkService\n")
SOCKS = "Helper 200 user 3u IPv4 TCP 127.0.0.1:50200->127.0.0.1:10808 (ESTABLISHED)\n"
DIRECT = "codex 100 user 5u IPv6 TCP [::1]:50100->[2001:db8::11]:443 (SYN_SENT)\n"


def _sample(monkeypatch, sockets, processes=PROCESSES, args=ARGS):
    calls = []

    def run(cmd, timeout):
        calls.append(cmd)
        if cmd[0] == "/bin/ps":
            output = processes if cmd[1] == "-axo" else args
        elif cmd[0] == "/usr/sbin/lsof":
            output = sockets
        else:
            output = ""
        return {"out": output, "timeout": False, "rc": 0}

    monkeypatch.setattr(proxy_routes.sys_probe, "run", run)
    monkeypatch.setattr(proxy_routes, "_xray_destinations", lambda: {})
    monkeypatch.setattr(proxy_registry, "_stack", lambda: {"privoxy": True, "xray": True})
    monkeypatch.setattr(proxy_registry, "_workspace_result", lambda observed: "unknown")
    return calls


def test_overview_passive_split_routes_and_redaction(monkeypatch):
    calls = _sample(monkeypatch, SOCKS + DIRECT)
    monkeypatch.setattr(proxy_registry.git_proxy, "status", lambda: {
        "enabled": False, "state": "foreign", "proxy": "https://user:fake-secret@host.invalid:8080/a?key=hidden"})
    monkeypatch.setattr(proxy_registry, "_effective", lambda: pytest.fail("active probe"))
    result = proxy_registry.overview()
    rows = {row["id"]: row for row in result["consumers"]}
    assert {"git", "gh", "go", "ssh", "ao", "cursor", "vscode", "codex", "codex-server",
            "codex-ide", "desktop", "desktop-helpers", "chromium", "claude-app", "claude"} <= rows.keys()
    assert rows["desktop"]["runtime"] == "down"
    assert rows["desktop"]["mismatch"]
    assert rows["desktop"]["processes"][0]["sockets"][0]["state"] == "SYN_SENT"
    assert rows["desktop"]["processes"][0]["settings"]["HTTP_PROXY"] == "socks5h://127.0.0.1:10808"
    assert rows["chromium"]["runtime"] == "ok"
    assert rows["chromium"]["delivery"] == rows["chromium"]["outbound"] == "unknown"
    assert rows["git"]["proxy"] == "https://host.invalid:8080"
    assert "fake-secret" not in json.dumps(result) and "hidden" not in json.dumps(result)
    assert any("Rust" in warning for warning in result["warnings"])
    assert sum(cmd[0] == "/usr/sbin/lsof" for cmd in calls) == 1


def test_check_all_immediately_degrades_on_direct_syn(monkeypatch):
    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    _sample(monkeypatch, SOCKS + DIRECT)
    result = health.check_all()
    assert result["status"] == "degraded"
    failed = [check for check in result["checks"] if not check.get("info") and not check["ok"]]
    assert len(failed) == 1
    assert "SYN_SENT" in failed[0]["detail"]
    assert "100" in failed[0]["detail"]


# Форма живого снимка 2026-12-18 (issue #490): у одного NetworkService девять соединений
# с Xray, один прямой TCP IPv6:443 и один подключённый прямой UDP. Адреса — документационные.
_CHROMIUM_APP = (f"300 1 {MAIN}\n200 300 {CHROMIUM}\n")
_CHROMIUM_ARGS = (f"300 {MAIN}\n"
                  f"200 {CHROMIUM} --type=utility --utility-sub-type=network.mojom.NetworkService\n")
_XRAY_POOL = "".join(
    f"Helper 200 user {fd}u IPv4 TCP 127.0.0.1:{port}->127.0.0.1:10808 (ESTABLISHED)\n"
    for fd, port in zip(range(23, 32), range(50200, 50209)))
_DIRECT_V6 = "Helper 200 user 44u IPv6 TCP [2001:db8::a]:50495->[2001:db8::11]:443 (ESTABLISHED)\n"
_DIRECT_UDP = "Helper 200 user 57u IPv4 UDP 192.168.3.170:55415->198.51.100.7:443\n"


def _empty_snapshot_mocks(monkeypatch, *, enabled):
    """Снапшот scutil: empty (VPN-окно #470) или живой (SOCKS на Xray). Seed в именном
    сервисе остаётся включённым в обоих случаях — как на машине 2026-12-18. Форма
    system_proxy_control.status — живая (system_proxy_control.py): target=True,
    services per-service."""
    monkeypatch.setattr(system_proxy, "status", lambda: {
        "status": "ok", "any_enabled": enabled, "detail": "mock"})
    socks = {"enabled": True, "server": "127.0.0.1", "port": 10808}
    monkeypatch.setattr(system_proxy_control, "status", lambda *a, **k: {
        "status": "ok", "service": "Wi-Fi", "interface": "en0",
        "services": [{"service": "Wi-Fi", "socks": socks}],
        "socks": socks, "target": True})


def test_chromium_mixed_route_signals_despite_healthy_xray_pool(monkeypatch):
    """#490: прямой сокет NetworkService даёт сигнал при живом пуле Xray-соединений.

    Сценарий 2026-12-18: приложение из Dock без --proxy-server, в окне пустого
    системного снапшота Chromium открыл новый сокет напрямую (IPv6:443), при этом
    старые соединения через Xray остались ESTABLISHED. Исправные соединения не
    маскируют обход: статус mixed, детализация показывает ОБА маршрута одного PID,
    деталь называет пустой снапшот и путь починки через ~/bin/codex-app-proxy.
    """
    _sample(monkeypatch, _XRAY_POOL + _DIRECT_V6 + _DIRECT_UDP, _CHROMIUM_APP, _CHROMIUM_ARGS)
    _empty_snapshot_mocks(monkeypatch, enabled=False)
    result = health._codex_app_chromium_proxy_check()
    assert result["status"] == "mixed" and result["has_direct"] is True
    assert "Xray 10808 ESTABLISHED PID 200" in result["detail"]
    assert "напрямую (direct) ESTABLISHED PID 200" in result["detail"]
    assert "напрямую (direct) UDP PID 200" in result["detail"]
    assert "Эффективный системный прокси пуст" in result["detail"]
    assert "codex-app-proxy" in result["detail"]
    assert "srouter wrappers codex-app install" in result["detail"]


def test_chromium_direct_socket_still_signals_when_snapshot_recovers(monkeypatch):
    """#490: старый прямой сокет после восстановления снапшота не «заживляется» обратно.

    Отличить старый сокет от нового обхода по снимку нельзя, поэтому сигнал mixed
    обязан оставаться и при живом SOCKS — исчезнуть он может только вместе с сокетом."""
    _sample(monkeypatch, _XRAY_POOL + _DIRECT_V6, _CHROMIUM_APP, _CHROMIUM_ARGS)
    _empty_snapshot_mocks(monkeypatch, enabled=True)
    result = health._codex_app_chromium_proxy_check()
    assert result["status"] == "mixed" and result["has_direct"] is True
    assert "Эффективный системный прокси пуст" not in result["detail"]
    assert "выключен или задан неверно" not in result["detail"]
    assert "Xray 10808 ESTABLISHED PID 200" in result["detail"]


def test_check_all_mixed_chromium_route_degrades(monkeypatch):
    """#490: смешанный маршрут Chromium — driver: watchdog обязан уйти в degraded."""
    probe = health._codex_app_chromium_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_chromium_proxy_check", probe)
    monkeypatch.setattr(health, "cached_attribution", lambda *a, **k: None)
    _sample(monkeypatch, _XRAY_POOL + _DIRECT_V6, _CHROMIUM_APP, _CHROMIUM_ARGS)
    _empty_snapshot_mocks(monkeypatch, enabled=False)
    result = health.check_all()
    assert result["status"] == "degraded"
    failed = [check for check in result["checks"]
              if not check.get("info") and not check["ok"]
              and check["name"] == health._CHATGPT_CHROMIUM_CHECK]
    assert len(failed) == 1
    assert "напрямую (direct)" in failed[0]["detail"]
    assert "Эффективный системный прокси пуст" in failed[0]["detail"]


@pytest.mark.usefixtures("offline_proxy_audit")
@pytest.mark.parametrize("peer, expected, limited", [
    ("127.0.0.1:10808", "mixed", False),
    ("192.0.2.10:443", "warn", True),
])
def test_claude_mixed_routes_in_doctor_health_and_panel(monkeypatch, peer, expected, limited):
    import dashboard
    import srouter_cli

    probe = health._claude_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_claude_app_proxy_check", probe)
    monkeypatch.setattr(health, "cached_attribution", lambda: None)
    ps = "100 1 /Applications/Claude.app/Contents/MacOS/Claude\n"
    sockets = ("Claude 100 user 3u IPv4 TCP 127.0.0.1:50001->127.0.0.1:8118 (ESTABLISHED)\n"
               f"Claude 100 user 4u IPv4 TCP 127.0.0.1:50002->{peer} (ESTABLISHED)\n")
    calls = _sample(monkeypatch, sockets, ps, ps)
    client = dashboard.app.test_client()
    response = client.get("/health")
    assert response.status_code == (200 if limited else 503)
    assert response.get_json()["status"] == ("ok" if limited else "degraded")
    assert srouter_cli.cmd_doctor(None) == (0 if limited else 1)

    panel = client.get("/api/proxy/overview").get_json()
    row = next(r for r in panel["consumers"] if r["id"] == "claude-app")
    assert row["runtime"] == expected
    assert row["known_limitation"] is limited
    assert row["mismatch"] is not limited
    assert any("Claude.app" in message for message in panel["warnings"]) is not limited
    assert sum(cmd[0] == "/usr/sbin/lsof" for cmd in calls) == 3


def test_specific_roles_and_address_boundaries(monkeypatch):
    cli = "/usr/local/bin/codex"
    processes = (f"21 1 {cli}\n22 1 {cli}\n23 1 {cli}\n24 1 {cli}\n"
                 "25 1 /Applications/Cursor.app/Contents/MacOS/Cursor\n"
                 f"26 25 {cli}\n27 1 /usr/bin/ssh\n28 27 /usr/bin/nc\n29 1 /usr/bin/nc\n")
    args = f"21 {cli} resume\n22 {cli} exec\n23 {cli} app-server --listen unix://\n24 {cli} app-server\n"
    sockets = ("codex 21 user 3u IPv6 TCP [::1]:50001->[::1]:10808 (ESTABLISHED)\n"
               "codex 22 user 4u IPv4 TCP 127.0.0.1:50002->127.0.0.1:81180 (ESTABLISHED)\n"
               "codex 23 user 5u IPv4 TCP 10.1.1.1:50003->10.1.1.2:443 (SYN_SENT)\n"
               "codex 24 user 6u IPv4 TCP 10.1.1.1:50004->127.0.0.1:10808 (SYN_SENT)\n")
    _sample(monkeypatch, sockets, processes, args)
    observed = proxy_routes.snapshot()
    assert [proc["component"] for proc in observed.rows("codex")] == ["resume", "exec"]
    assert [proc["component"] for proc in observed.rows("codex-server")] == ["daemon", "app-server"]
    assert observed.pids("codex-ide") == {"26"}
    assert observed.pids("ssh") == {"27", "28"}
    assert len(observed.sockets("codex")) == 1
    assert proxy_routes.probe(("codex-server",), "daemon", observed=observed)["status"] == "unknown"


def test_command_tools_do_not_inherit_the_desktop_verdict(monkeypatch):
    tool = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl"
    processes = f"100 1 {tool}\n200 1 {RUST}\n300 100 {RUST}\n"
    args = f"100 {tool}\n200 {RUST} app-server\n300 {RUST} sandbox macos\n"
    _sample(monkeypatch, SOCKS + DIRECT, processes, args)
    with proxy_routes.audit_session():
        observed = proxy_routes.snapshot()
        assert observed.pids("tools") == {"100", "300"}
        assert observed.pids("desktop") == {"200"}
        assert health._codex_app_proxy_check()["status"] == "ok"


def test_ao_origin_survives_shell_and_server_role(monkeypatch):
    cli = "/home/example/.ao/bin/codex"
    ps = ("10 1 /bin/ao\n20 10 /bin/zsh\n"
          + "".join(f"{pid} 20 {cli}\n" for pid in (100, 101, 102, 103))
          + f"104 1 {cli}\n105 101 /usr/bin/git\n")
    args = (f"100 {cli} resume\n101 {cli} app-server\n102 {cli} app-server --listen unix://\n"
            f"103 {cli} exec-server\n104 {cli} app-server\n")
    _sample(monkeypatch, DIRECT.replace("100 user", "101 user"), ps, args)
    observed = proxy_routes.snapshot()
    assert [observed.processes[str(i)]["profile"] for i in range(100, 106)] == [
        "codex-ao", "codex-ao-server", "codex-ao-daemon", "codex-ao-exec", "unknown", "tool-git"]
    row = next(r for r in proxy_registry.audit_rows(observed) if r["id"] == "codex-server")
    assert row["mismatch"] and "AO · app-server PID 101" in proxy_registry.route_summary(row)
    assert not proxy_routes._ao_origin("1", {"1": "2", "2": "1"}, {"2": "/bin/sh"})


def test_ao_origin_passes_through_codex_wrappers_without_granting_plain_rights(monkeypatch, tmp_path):
    """ao → codex exec → codex app-server: обёртка codex/оболочка между ao и app-server
    не возвращает потомку профиль обычного сервера — чужие разрешения не наследуются."""
    cli = "/usr/local/bin/codex"
    ps = ("10 1 /bin/ao\n20 10 /bin/zsh\n"
          + "".join(f"{pid} 20 {cli}\n" for pid in (30, 31))
          + f"32 30 /bin/zsh\n33 32 {cli}\n"
          + f"40 1 /bin/zsh\n41 40 {cli}\n42 41 {cli}\n")
    args = (f"30 {cli} exec\n31 {cli} app-server\n33 {cli} app-server --listen unix://\n"
            f"41 {cli} exec\n42 {cli} app-server\n")
    _sample(monkeypatch,
            "codex 31 user 5u IPv4 TCP 127.0.0.1:50310->127.0.0.1:10808 (ESTABLISHED)\n"
            "codex 42 user 6u IPv4 TCP 127.0.0.1:50311->127.0.0.1:10808 (ESTABLISHED)\n",
            ps, args)
    destinations = {proxy_routes._endpoint("127.0.0.1:50310"): ("chatgpt.com:443", "tunnel"),
                    proxy_routes._endpoint("127.0.0.1:50311"): ("chatgpt.com:443", "tunnel")}
    monkeypatch.setattr(proxy_routes, "_xray_destinations", lambda: destinations)
    observed = proxy_routes.snapshot()
    assert [observed.processes[str(i)]["profile"] for i in (30, 31, 33)] == [
        "codex-ao", "codex-ao-server", "codex-ao-daemon"]
    assert [observed.processes[str(i)]["profile"] for i in (41, 42)] == ["codex", "codex-server"]
    state = tmp_path / "policy.json"
    state.write_text(json.dumps({"proxy_policy": {"mode": "audit", "rules": [
        {"client": "codex-server", "host": "chatgpt.com", "port": 443, "protocol": "tcp",
         "via": "xray"}]}}))
    rows = {r["id"]: r for r in proxy_registry.audit_rows(observed, policy_path=str(state))}
    verdicts = {p["pid"]: s["policy"] for p in rows["codex-server"]["processes"]
                for s in p["sockets"]}
    assert verdicts["42"]["decision"] == "allow"
    assert verdicts["31"]["decision"] == "deny" and verdicts["31"]["reason"] == "no_match"


def test_same_helper_binary_distinguishes_node_network_and_unknown(monkeypatch):
    helper = CHROMIUM.replace("ChatGPT Helper", "Codex (Aperitif)")
    ps = "".join(f"{pid} 1 {helper}\n" for pid in range(100, 105))
    args = (f"100 {helper} --type=utility --utility-sub-type=node.mojom.NodeService NODE_USE_ENV_PROXY=1\n"
            f"101 {helper} --type=utility --utility-sub-type=network.mojom.NetworkService\n"
            f"102 {helper} --type=gpu-process\n103 {helper} --type=renderer\n"
            f"104 {helper} --utility-sub-type=network.mojom.NetworkServiceOther\n")
    _sample(monkeypatch, DIRECT + SOCKS.replace("200 user", "101 user"), ps, args)
    observed = proxy_routes.snapshot()
    assert [observed.processes[str(i)]["profile"] for i in range(100, 105)] == [
        "desktop-node", "chromium", "desktop-gpu", "desktop-renderer", "unknown"]
    rows = {r["id"]: r for r in proxy_registry.audit_rows(observed)}
    assert rows["chromium"]["runtime"] == "ok"
    assert rows["desktop-helpers"]["mismatch"]
    assert "NODE_USE_ENV_PROXY=1" in proxy_registry.route_summary(rows["desktop-helpers"])
    assert "NodeService PID 100" in proxy_registry.route_summary(rows["desktop-helpers"])


def test_direct_provider_is_separate_from_forbidden_attempt(monkeypatch):
    ps = "100 1 /usr/bin/claude\n"
    monkeypatch.setattr(health, "_read_endpoint_config", lambda: {
        "base_url": "https://api.z.ai/provider?secret=hidden", "no_proxy": ".Z.AI", "source": "settings.json"})
    _sample(monkeypatch, DIRECT, ps, "")
    rows = proxy_registry.overview()["consumers"]
    claude = next(row for row in rows if row["id"] == "claude")
    assert claude["direct_exceptions"] == ["api.z.ai"]
    assert not claude["mismatch"] and "hidden" not in json.dumps(claude)
    monkeypatch.setattr("health_claude.ANTHROPIC_SUBNETS", ("2001:db8::/32",))
    _sample(monkeypatch, DIRECT, ps, "")
    result = health._claude_proxy_probe()
    assert result["status"] == "down" and "SYN_SENT" in result["detail"]


def test_channel_success_cannot_mask_account_failure(monkeypatch):
    _sample(monkeypatch, SOCKS + SOCKS.replace("200 user", "100 user"))
    monkeypatch.setattr(proxy_registry, "_workspace_result", lambda observed: "down")
    monkeypatch.setattr(proxy_registry, "_diagnose_config", lambda *args: None)
    monkeypatch.setattr(proxy_registry, "_effective", lambda: {"status": "ok"})
    monkeypatch.setattr(proxy_registry, "_git_verified", lambda: {"status": "ok"})
    monkeypatch.setattr(proxy_routes.sys_probe, "socks_probe", lambda *args, **kwargs: {"kind": "ok"})
    result = proxy_registry.overview(probe=True)
    desktop = next(row for row in result["consumers"] if row["id"] == "desktop")
    assert desktop["runtime"] == "ok" and desktop["channel_probe"]["kind"] == "ok"
    assert desktop["mismatch"] and desktop["delivery"] == "down"
    assert any("account/read" in warning for warning in result["warnings"])


@pytest.mark.parametrize(("exit_tag", "expected"), [("reality", "tunnel"), ("direct", "direct")])
def test_outbound_requires_recent_unique_access_record(monkeypatch, tmp_path, exit_tag, expected):
    config = tmp_path / "config.json"
    access = tmp_path / "access.log"
    config.write_text(json.dumps({
        "log": {"access": str(access)}, "inbounds": [{"tag": "entry", "port": 10808}],
        "outbounds": [{"tag": "reality", "protocol": "vless"}, {"tag": "direct", "protocol": "freedom"}],
    }))
    monkeypatch.setattr(proxy_routes.local_state, "XRAY_CONFIG_PATH", str(config))
    stamp = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
    line = f"{stamp} from tcp:127.0.0.1:50200 accepted tcp:example.org:443 [entry -> {exit_tag}]\n"
    access.write_text(line + line.replace("50200", "50201").replace(stamp, "2000/01/01 00:00:00"))
    matches = proxy_routes._xray_destinations()
    source = proxy_routes._endpoint("127.0.0.1:50200")
    assert matches == {source: ("example.org:443", expected)}
    access.write_text(line + line)
    assert proxy_routes._xray_destinations()[source] is None


@pytest.mark.parametrize(("suffix", "accepted"), [
    ("", False), (".249999", False), (".250000", False), (".250001", True),
    (".500000000", True), (".900000", False),
])
def test_probe_access_requires_strict_post_start_time(monkeypatch, tmp_path, suffix, accepted):
    instant = datetime(2026, 12, 16, 14, 5, 45)
    second = instant.timestamp()
    monkeypatch.setattr(proxy_routes, "time", SimpleNamespace(time=lambda: second + 0.75))
    access = tmp_path / "access.log"
    config = {"log": {"access": str(access)}, "inbounds": [{"tag": "entry", "port": 10808}],
              "outbounds": [{"tag": "reality", "protocol": "vless"}]}
    stamp = instant.strftime("%Y/%m/%d %H:%M:%S") + suffix
    line = f"{stamp} from 127.0.0.1:50200 accepted tcp:example.org:443 [entry -> reality]\n"
    access.write_text(line)
    matches = proxy_routes._xray_destinations(config=config, since=second + 0.25, include_tag=True)
    source = proxy_routes._endpoint("127.0.0.1:50200")
    assert matches == ({source: ("example.org:443", "tunnel", "reality")} if accepted else {})
    if accepted:
        access.write_text(line + line)
        assert proxy_routes._xray_destinations(config=config, since=second + 0.25)[source] is None


def _still_log_clock(monkeypatch):
    """Часы _workspace_result стоят: каталог дня и штамп не разъезжаются на границе суток UTC."""
    instant = datetime(2026, 12, 16, 14, 5, 45, tzinfo=timezone.utc)
    monkeypatch.setattr(proxy_registry, "datetime", SimpleNamespace(
        now=lambda tz=None: instant, fromisoformat=datetime.fromisoformat))
    return instant


@pytest.mark.parametrize(("fields", "expected"), [
    ("", "ok"),
    ("errorCode=null", "ok"),
    ("hasError=false errorCode=null targetDestroyed=false", "ok"),
    ("hasError=false", "ok"),
    ("errorCode=null hasError=true", "down"),
    ("errorCode=-32001 hasError=false", "down"),
    ("hasError=true", "down"),
    ("errorCode=401", "down"),
    ("errorCode=nullified", "down"),
    ("errorCode=null errorCode=500", "down"),
    ("other=errorCode=500 otherhasError=true", "ok"),
])
def test_workspace_account_read_error_fields(monkeypatch, tmp_path, fields, expected):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    now = _still_log_clock(monkeypatch)
    root = tmp_path / "Library/Logs/com.openai.codex" / now.strftime("%Y/%m/%d")
    root.mkdir(parents=True)
    path = root / "codex-desktop-test-100-t0-i1.log"
    path.write_text(f"{now.isoformat()} response_routed {fields} method=account/read\n")
    with monkeypatch.context() as context:
        _sample(context, SOCKS)
        observed = proxy_routes.snapshot()
    assert proxy_registry._workspace_result(observed) == expected


def test_workspace_same_instant_failure_wins_over_success(monkeypatch, tmp_path):
    """Cycle-review #480: два ответа с одним таймстампом не должны скрывать сбой (fail-closed);
    действительно поздний успех по-прежнему побеждает."""
    with monkeypatch.context() as context:
        _sample(context, SOCKS)
        observed = proxy_routes.snapshot()
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    now = _still_log_clock(monkeypatch)
    root = tmp_path / "Library/Logs/com.openai.codex" / now.strftime("%Y/%m/%d")
    root.mkdir(parents=True)
    path = root / "codex-desktop-test-100-t0-i1.log"
    stamp = (now - timedelta(seconds=1)).isoformat()
    path.write_text(f"{stamp} response_routed errorCode=null method=account/read\n"
                    f"{stamp} response_routed errorCode=-32603 method=account/read\n")
    assert proxy_registry._workspace_result(observed) == "down"
    later = now.isoformat()
    path.write_text(f"{stamp} response_routed errorCode=null method=account/read\n"
                    f"{stamp} response_routed errorCode=-32603 method=account/read\n"
                    f"{later} response_routed errorCode=null method=account/read\n")
    assert proxy_registry._workspace_result(observed) == "ok"


@pytest.mark.parametrize(("code", "expected"), [
    ("errorCode=null", "ok"),
    ("errorCode=-32603", "degraded"),
])
def test_workspace_error_fields_reach_the_chatgpt_verdict(monkeypatch, tmp_path, code, expected):
    """Симптом #480: успешный errorCode=null не даёт ложный degraded, сбой — обязан.

    Строка — живой захват журнала ChatGPT.app (2026-12-16), идентификаторы заменены: поля идут
    по алфавиту, errorCode стоит раньше method, идентификаторы запроса — до и после этого промежутка.
    """
    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    workspace_result = proxy_registry._workspace_result
    _sample(monkeypatch, SOCKS)
    monkeypatch.setattr(proxy_registry, "_workspace_result", workspace_result)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    now = _still_log_clock(monkeypatch)
    root = tmp_path / "Library/Logs/com.openai.codex" / now.strftime("%Y/%m/%d")
    root.mkdir(parents=True)
    path = root / "codex-desktop-test-100-t0-i1.log"
    path.write_text(f"{now.strftime('%Y-%m-%dT%H:%M:%S.000Z')} info [AppServerConnection] response_routed "
                    f"broadcastFallback=false conversationId=conv-test durationMs=4 {code} "
                    f"hadInternalHandler=false hadPending=true method=account/read originWebcontentsId=1 "
                    f"queueWaitMs=0 requestId=req-test targetDestroyed=null\n")
    verdict = health.check_all()
    workspace = next(check for check in verdict["checks"] if check["name"] == health._CHATGPT_WORKSPACE_CHECK)
    assert workspace["ok"] is (expected == "ok")
    assert verdict["status"] == expected


def test_workspace_requires_current_process_and_recent_reply(monkeypatch, tmp_path):
    with monkeypatch.context() as context:
        _sample(context, SOCKS)
        observed = proxy_routes.snapshot()
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    now = _still_log_clock(monkeypatch)
    root = tmp_path / "Library/Logs/com.openai.codex" / now.strftime("%Y/%m/%d")
    root.mkdir(parents=True)
    path = root / "codex-desktop-test-100-t0-i1.log"
    stamp = now.isoformat()
    path.write_text("2000-01-01T10:00:00Z response_routed method=account/read\n")
    assert proxy_registry._workspace_result(observed) == "unknown"
    path.write_text(f"{stamp} warning workspace routing discovery timed out\n")
    assert proxy_registry._workspace_result(observed) == "down"
    path.write_text(f"{stamp} response_routed method=account/readOther errorCode=401\n")
    assert proxy_registry._workspace_result(observed) == "unknown"
    path.write_text(f"{stamp} response_routed method=account/read\n")
    assert proxy_registry._workspace_result(observed) == "ok"
    path.rename(path.with_name("codex-desktop-test-555-t0-i1.log"))
    assert proxy_registry._workspace_result(observed) == "unknown"


def test_ao_reports_separate_codex_and_scm_settings_with_one_read(monkeypatch):
    ao = proxy_registry.ao_proxy
    calls = []

    def settings(method, url, timeout):
        calls.append((method, url))
        return {"status": 200, "data": {"scmProxyUrl": "", "codexProxyUrl": ao.PROXY}}

    monkeypatch.setattr(ao, "_daemon_base_url", lambda: "http://127.0.0.1:12345")
    monkeypatch.setattr(ao, "_request", settings)
    monkeypatch.setattr(ao, "desired_url", lambda: "")
    row = {}
    spec = next(item for item in proxy_registry.CONSUMERS if item.id == "ao")
    proxy_registry._diagnose_config(spec, row, True, {})
    assert calls == [("GET", "http://127.0.0.1:12345/api/v1/settings")]
    assert row["configured"] is False
    assert row["codex_proxy"] == "configured"


# Живой захват #500 (ps; из env оставлены только прокси-ключи): общий daemon — ребёнок
# супервизора pid-update-loop (ppid 1), env обоих одинаковый и конфликтный.
DAEMON_ARGV = "app-server --listen unix:// --analytics-default-enabled --managed-daemon"
DAEMON_ENV = ("ALL_PROXY=socks5h://127.0.0.1:10808 HTTPS_PROXY=socks5h://127.0.0.1:10808 "
              "HTTP_PROXY=socks5h://127.0.0.1:10808 NODE_USE_ENV_PROXY=1 all_proxy=socks5h://127.0.0.1:10808 "
              "http_proxy=socks5h://127.0.0.1:10808 https_proxy=socks5h://127.0.0.1:10808")


@pytest.mark.parametrize("env, expected", [
    (DAEMON_ENV, ["http_proxy", "https_proxy"]),
    ("NODE_USE_ENV_PROXY=1 HTTP_PROXY=socks5h://127.0.0.1:10808", ["HTTP_PROXY"]),
    ("NODE_USE_ENV_PROXY=1 HTTPS_PROXY=http://127.0.0.1:10808 https_proxy=socks5://127.0.0.1:10808", ["https_proxy"]),
    ("NODE_USE_ENV_PROXY=1 HTTP_PROXY=socks5h://127.0.0.1:10808 http_proxy=", []),
    ("NODE_USE_ENV_PROXY=1 HTTP_PROXY=socks5h://127.0.0.1:10808 http_proxy=http://127.0.0.1:10808", []),
    ("NODE_USE_ENV_PROXY=1 HTTP_PROXY=http://127.0.0.1:10808 ALL_PROXY=socks5h://127.0.0.1:10808", []),
    ("NODE_USE_ENV_PROXY=0 HTTP_PROXY=socks5h://127.0.0.1:10808", []),
    ("HTTP_PROXY=socks5h://127.0.0.1:10808", []),
])
def test_codex_daemon_node_proxy_env(monkeypatch, env, expected):
    cli = "/usr/local/bin/codex"
    args = f"100 {cli} {DAEMON_ARGV} {env}\n"
    _sample(monkeypatch, SOCKS.replace("200 user", "100 user"), f"100 1 {cli}\n", args)
    observed = proxy_routes.snapshot()
    row = next(r for r in proxy_registry.audit_rows(observed) if r["id"] == "codex-server")
    assert row["runtime"] == "ok"  # Xray alive is not proof that Node starts.
    assert row["processes"][0].get("node_proxy_conflict", []) == expected
    assert bool(row.get("node_proxy_conflict")) == bool(expected)
    assert row["mismatch"] == bool(expected)
    if expected:
        assert "PID 100 daemon (" in row["detail"]
        # Супервизора в списке нет: daemon уже запущен, start — тот же no-op.
        assert "app-server daemon restart" in row["detail"] and "daemon start" not in row["detail"]
        assert "переустановки обёртки" in row["detail"], "старая обёртка воспроизведёт тот же контракт"
        assert any("NODE_USE_ENV_PROXY=1" in w for w in proxy_registry._warnings([row], {"xray": True, "privoxy": True}, None))


@pytest.mark.parametrize("argv, role, step", [
    # Запущен напрямую, без --managed-daemon: это daemon, а не клиентский app-server.
    ("app-server --listen unix://", "daemon", "app-server daemon restart"),
    # Живой захват: клиентский app-server --stdio (его запускает внешний клиент), общий daemon на
    # него не влияет. codex exec app-server не порождает (0.180.0: in-process) — в примере его нет.
    ("app-server --stdio", "app-server", "перезапустите клиент"),
])
def test_codex_app_server_conflict_step_follows_process_role(monkeypatch, argv, role, step):
    cli = "/usr/local/bin/codex"
    args = f"100 {cli} {argv} {DAEMON_ENV}\n"
    _sample(monkeypatch, SOCKS.replace("200 user", "100 user"), f"100 1 {cli}\n", args)
    row = next(r for r in proxy_registry.audit_rows(proxy_routes.snapshot()) if r["id"] == "codex-server")
    assert f"PID 100 {role} (http_proxy, https_proxy)" in row["detail"] and step in row["detail"]
    # Шаг чужой роли к этому PID не относится.
    assert ("daemon restart" in row["detail"]) == (role == "daemon")
    assert "daemon stop" not in row["detail"] and "~/bin/codex-srouter" in row["detail"]
    assert "codex exec" not in row["detail"], "подсказка не приписывает codex exec дочерний app-server"
    assert "переустановки обёртки" in row["detail"], "старая обёртка воспроизведёт тот же контракт"


@pytest.mark.parametrize("argv, role", [
    ("exec --json задача", "exec"),
    ("--no-daemon", "tui --no-daemon"),
    ("resume --no-daemon 1a2b", "tui --no-daemon"),
    # Полезная нагрузка после -- не разбирается: роль exec, флаг в ней не считается.
    ("exec -- app-server --no-daemon", "exec"),
])
def test_codex_cli_hook_trees_report_node_proxy_conflict(monkeypatch, argv, role):
    """#499: exec и TUI --no-daemon исполняют app-server в своём процессе и держат Node-хуки — конфликт
    ищется и в них (мимо обёртки они падают молча), в строке codex с шагом через ~/bin/codex-srouter."""
    cli = "/usr/local/bin/codex"
    _sample(monkeypatch, SOCKS.replace("200 user", "100 user"), f"100 1 {cli}\n",
            f"100 {cli} {argv} {DAEMON_ENV}\n")
    observed = proxy_routes.snapshot()
    process = observed.processes["100"]
    assert (process["node_proxy_conflict"], process["daemon_role"]) == (["http_proxy", "https_proxy"], role)
    rows = {row["id"]: row for row in proxy_registry.audit_rows(observed)}
    detail = rows["codex"]["node_proxy_conflict"]
    assert f"PID 100 {role} (http_proxy, https_proxy)" in detail and rows["codex"]["mismatch"]
    assert "перезапустите клиент через ~/bin/codex-srouter" in detail and "переустановки обёртки" in detail
    # Шаги общего daemon к клиентскому дереву не относятся, и наоборот.
    assert "daemon stop" not in detail and "daemon restart" not in detail
    assert not rows["codex-server"].get("node_proxy_conflict")


@pytest.mark.parametrize("argv", ["resume 1a2b", "--dangerously-bypass-approvals-and-sandbox",
                                  "resume 1a2b -- --no-daemon"])
def test_codex_tui_on_shared_daemon_is_not_a_hook_tree(monkeypatch, argv):
    """TUI с общим daemon сам Node-хуков не держит (они в daemon): конфликтный env не помечается."""
    cli = "/usr/local/bin/codex"
    _sample(monkeypatch, SOCKS.replace("200 user", "100 user"), f"100 1 {cli}\n",
            f"100 {cli} {argv} {DAEMON_ENV}\n")
    observed = proxy_routes.snapshot()
    assert "node_proxy_conflict" not in observed.processes["100"]


def test_doctor_reports_cli_hook_tree_node_proxy_conflict(monkeypatch):
    """#499: exec мимо обёртки — отдельный чек doctor с шагом через ~/bin/codex-srouter."""
    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    cli = "/usr/local/bin/codex"
    _sample(monkeypatch, SOCKS.replace("200 user", "100 user"), f"100 1 {cli}\n",
            f"100 {cli} exec --json задача {DAEMON_ENV}\n")
    report = health.check_all()
    assert report["status"] == "degraded"
    check = next(c for c in report["checks"] if c["name"] == "Codex CLI: Node proxy env")
    assert not check["ok"] and not check.get("info")
    assert "PID 100 exec (http_proxy, https_proxy)" in check["detail"]
    assert "перезапустите клиент через ~/bin/codex-srouter" in check["detail"]


def test_doctor_names_daemon_supervisor_and_how_to_recreate_it(monkeypatch):
    """#500: daemon — ребёнок супервизора pid-update-loop; doctor называет оба PID и путь."""
    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    cli = "/usr/local/bin/codex"
    processes = f"42606 74037 {cli}\n74037 1 {cli}\n"
    args = (f"42606 {cli} {DAEMON_ARGV} {DAEMON_ENV}\n"
            f"74037 {cli} app-server daemon pid-update-loop {DAEMON_ENV}\n")
    _sample(monkeypatch, SOCKS.replace("200 user", "42606 user"), processes, args)
    row = next(r for r in proxy_registry.audit_rows(proxy_routes.snapshot()) if r["id"] == "codex-server")
    assert "PID 42606 daemon (http_proxy, https_proxy)" in row["detail"]
    assert "PID 74037 pid-update-loop (http_proxy, https_proxy)" in row["detail"]
    report = health.check_all()
    assert report["status"] == "degraded"
    check = next(c for c in report["checks"] if c["name"] == "Codex app-server: Node proxy env")
    assert not check["ok"] and not check.get("info")
    assert check["detail"] == row["node_proxy_conflict"]
    # Путь — stop, затем start (пересоздаёт супервизор), а не start/restart одного демона.
    _, _, after_stop = check["detail"].partition("app-server daemon stop")
    assert after_stop.startswith(", затем ~/bin/codex-srouter app-server daemon start")
    assert "start/restart" not in check["detail"]
    # Пока супервизор держит env, restart одного демона в подсказке не предлагают.
    assert "daemon restart" not in check["detail"]
    # Старая обёртка при пересоздании воспроизвела бы прежний контракт: сначала её переустановка.
    assert check["detail"].index("переустановки обёртки") < check["detail"].index("app-server daemon stop")
    # Подсказка проверяемая: после перезапуска смотрим doctor.
    _, _, after_doctor = after_stop.partition("srouter doctor")
    assert "pid-update-loop" in after_doctor
