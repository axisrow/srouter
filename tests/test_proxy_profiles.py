"""Одна политика и одна роль на наблюдаемый процесс, даже когда в одном приложении несколько клиентов."""
import json

import pytest

import health
import proxy_policy
import proxy_profiles
import proxy_registry
import proxy_routes
import srouter_cli
from test_proxy_policy import GRANT, _state
from test_proxy_routes import ARGS, DIRECT, PROCESSES, RUST, SOCKS, _sample
from test_health import _all_up_monkey


@pytest.mark.parametrize("kind,args,ao,expected", [
    ("codex", ["exec", "app-server", "daemon"], False, "codex"),
    ("codex", ["resume", "sandbox"], True, "codex-ao"),
    ("codex", ["--", "app-server"], False, "codex"),
    ("codex", ["app-server", "--listen", "unix:///tmp/test"], True, "codex-ao-daemon"),
    ("codex", ["app-server", "--listen=unix:///tmp/test"], False, "codex-daemon"),
    ("codex", ["exec-server"], True, "codex-ao-exec"),
    ("codex", ["exec-server"], False, "unknown"),
    ("codex-ao", [], True, "unknown"),
    ("codex", ["app-server", "sandbox"], True, "unknown"),
    ("desktop-helpers", ["--type=renderer", "--type=gpu-process"], False, "unknown"),
    ("desktop", ["sandbox"], False, "tool-sandbox"),
    ("tool-node_repl", [], True, "tool-node_repl"),
    ("unexpected", [], False, "unknown"),
])
def test_role_boundaries(kind, args, ao, expected):
    assert proxy_profiles.resolve(kind, proxy_profiles.flags(args), ao=ao) == expected


def test_inventory_covers_ao_tools_and_unknown_children_without_endpoints(monkeypatch, tmp_path, capsys):
    state = _state(tmp_path, [GRANT])
    tool = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl"
    ps = f"10 1 /bin/ao\n11 10 /bin/codex\n12 11 /usr/bin/python3\n100 1 {tool}\n200 1 /usr/bin/git\n"
    args = f"11 /bin/codex exec app-server daemon\n100 {tool} HTTPS_PROXY=http://user:secret@example.org:8080\n"
    _sample(monkeypatch, DIRECT + SOCKS, ps, args)
    before = state.read_bytes()
    assert srouter_cli.main(["proxy-policy", "inventory", "--state", str(state)]) == 0
    text = capsys.readouterr().out
    assert "secret" not in text and "example.org" not in text and "2001:db8" not in text
    data = json.loads(text)
    assert set(data["sources"]) == proxy_profiles.PROFILES
    assert {c["id"] for c in data["consumers"]} == {c.id for c in proxy_registry.CONSUMERS}
    assert set(data["profiles"]) == {"ao", "codex-ao", "tool-node_repl", "unknown"}
    tool_stats = data["profiles"]["tool-node_repl"]
    assert tool_stats["paths"] == {"direct/SYN_SENT": 1}
    assert tool_stats["decisions"] == {"direct_forbidden": 1}
    assert tool_stats["with_proxy_setting"] == 1
    assert data["profiles"]["codex-ao"]["source"] == "codexProxyUrl"
    assert not data["enforced"] and state.read_bytes() == before


def test_one_policy_read_per_report_and_explicit_change(monkeypatch, tmp_path):
    a = _state(tmp_path, [GRANT])
    b = tmp_path / "empty.json"
    b.write_text(json.dumps({"proxy_policy": {"mode": "audit", "rules": []}}))
    _sample(monkeypatch, DIRECT, PROCESSES, ARGS)
    load = proxy_policy.load
    calls = []

    def counted(path):
        calls.append(path)
        return load(path)

    monkeypatch.setattr(proxy_policy, "load", counted)
    with proxy_routes.audit_session():
        first = proxy_routes.select_policy(a)
        a.write_text("{")
        rows = proxy_registry.audit_rows(proxy_routes.snapshot(), policy_path=a)
        report = proxy_policy.summary(rows)
        assert report is not None and report["status"] == "ready"
        assert proxy_routes.current_policy() is first
        assert proxy_routes.select_policy(b).status == "empty"
    with proxy_routes.audit_session():
        assert proxy_routes.select_policy(a).status == "unreadable"
    assert calls == [a, b, a]


def test_standalone_audit_binds_nested_checks_to_the_supplied_snapshot(monkeypatch, tmp_path):
    calls = _sample(monkeypatch, SOCKS)
    snap = proxy_routes.snapshot()
    seen = []

    def check():
        seen.append((proxy_routes.snapshot(), proxy_routes.current_policy().rules))
        return {"status": "ok"}

    monkeypatch.setattr(health, "_codex_app_proxy_check", check)
    proxy_registry.audit_rows(snap, policy_path=_state(tmp_path, [GRANT]))
    assert len(seen) == 1 and seen[0][0] is snap and len(seen[0][1]) == 1
    assert sum(cmd[0] == "/usr/sbin/lsof" for cmd in calls) == 1
    assert proxy_routes.sampled() is None


def test_unconfirmed_role_cannot_authorize_tunnel(monkeypatch, tmp_path):
    grant = dict(GRANT, client="chromium")
    _sample(monkeypatch, SOCKS)
    snap = proxy_routes.snapshot()
    snap.roles_confirmed = False
    snap.partial = True
    snap.connections[0].update(destination="example.org:443", outbound="tunnel")
    rows = proxy_registry.audit_rows(snap, policy_path=_state(tmp_path, [grant]))
    report = proxy_policy.summary(rows)
    assert report is not None
    assert report["partial"] and report["allowed"] == 0
    assert report["profiles"]["unknown"]["decisions"] == {"unknown_client": 1}


def test_route_summary_names_the_profile_the_verdict_was_computed_for(monkeypatch, tmp_path):
    """Строка отчёта подписывает вердикт тем профилем, для которого он посчитан, — как и bypass."""
    _sample(monkeypatch, DIRECT)
    snap = proxy_routes.snapshot()
    snap.roles_confirmed = False
    snap.partial = True
    rows = proxy_registry.audit_rows(snap, policy_path=_state(tmp_path, [GRANT]))
    desktop = next(row for row in rows if row["id"] == "desktop")
    assert desktop["policy"]["bypass"] == ["unknown PID 100 SYN_SENT"]
    summary = proxy_registry.route_summary(desktop)
    assert "audit unknown deny direct_forbidden" in summary and "desktop deny" not in summary


def test_app_binary_and_ide_keep_their_own_role(monkeypatch):
    """Исполняемый файл приложения и IDE не получают профиль CLI или обычного сервера:
    exec и resume не меняют их роль, app-server под родителем cua_node остаётся неизвестной ролью."""
    cli = "/usr/local/bin/codex"
    node = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node"
    processes = (f"25 1 /Applications/Cursor.app/Contents/MacOS/Cursor\n26 25 {cli}\n27 25 {cli}\n"
                 f"60 1 {node}\n61 60 {RUST}\n62 1 {RUST}\n")
    args = f"26 {cli} exec\n27 {cli} app-server\n61 {RUST} app-server\n62 {RUST} resume\n"
    _sample(monkeypatch, "", processes, args)
    observed = proxy_routes.snapshot()
    assert [(observed.processes[pid]["client"], observed.processes[pid]["profile"])
            for pid in ("26", "27", "61", "62")] == [
        ("codex-ide", "codex-ide"), ("codex-ide", "codex-ide"), ("codex-server", "unknown"),
        ("desktop", "desktop")]


def test_unconfirmed_role_is_not_granted_by_a_nested_probe(monkeypatch, tmp_path):
    """Второй ps потерял строку процесса, а его direct-сокет снят: правило прямого исключения
    не разрешает выход неподтверждённой ролью — проба строки и аудит обязаны сойтись."""
    grant = dict(GRANT, client="desktop", host="2001:db8::11", port=443, protocol="tcp", via="direct")
    state = _state(tmp_path, [grant])
    _sample(monkeypatch, DIRECT.replace("SYN_SENT", "ESTABLISHED"))
    runner = proxy_routes.sys_probe.run

    def lost_line(cmd, timeout):
        result = runner(cmd, timeout)
        if cmd[0] == "/bin/ps" and cmd[1] != "-axo":
            result["out"] = "".join(line for line in result["out"].splitlines(keepends=True)
                                    if not line.startswith("100 "))
        return result

    monkeypatch.setattr(proxy_routes.sys_probe, "run", lost_line)
    with proxy_routes.audit_session():
        proxy_routes.select_policy(state)
        observed = proxy_routes.snapshot()
        assert observed.roles_confirmed and observed.processes["100"]["role_unconfirmed"]
        assert proxy_routes.probe(("desktop",), "mock")["status"] == "down"
        row = next(r for r in proxy_registry.audit_rows(observed, policy_path=state) if r["id"] == "desktop")
        assert row["runtime"] == "down" and row["policy"]["bypass"] == ["unknown PID 100 ESTABLISHED"]


def test_watchdog_identifies_the_actual_tool(monkeypatch):
    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    tool = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl"
    _sample(monkeypatch, DIRECT, f"100 1 {tool}\n", f"100 {tool}\n")
    report = health.check_all()
    assert report["status"] == "degraded"
    assert any("tool-node_repl PID 100 SYN_SENT" in check.get("detail", "")
               for check in report["checks"] if not check.get("info") and not check["ok"])


@pytest.mark.parametrize("kind,flags,profile", [
    (kind, flags, profile) for kind, modes in proxy_profiles.ROLES.items() for flags, profile in modes.items()
])
def test_audit_resolves_every_catalog_entry(kind, flags, profile):
    """Фильтр проверяет каждую запись каталога в Swift; аудит читает тот же каталог."""
    assert proxy_profiles.resolve("codex" if kind == "codex-ao" else kind, flags.split(),
                                  ao=kind == "codex-ao") == profile


def test_ao_own_direct_socket_is_reported_without_bypass_alarm(monkeypatch):
    """AO без scmProxyUrl ходит в SCM напрямую (#199, #473): собственный сокет AO — не обход туннеля."""
    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    tool = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl"
    own = "ao 10 user 9u IPv4 TCP 192.0.2.1:55555->203.0.113.9:443 (ESTABLISHED)\n"
    _sample(monkeypatch, own + DIRECT, f"10 1 /bin/ao\n100 1 {tool}\n", f"10 /bin/ao\n100 {tool}\n")
    report = health.check_all()
    failed = [check["name"] + " · " + check["detail"] for check in report["checks"]
              if not check.get("info") and not check["ok"]]
    assert any("tool-node_repl PID 100 SYN_SENT" in line for line in failed)  # инструмент клиента — как раньше
    assert not any("Agent Orchestrator" in line for line in failed)
    rows = {row["id"]: row for row in report["routes"]}
    assert rows["ao"]["policy"]["bypass"] == [] and not rows["ao"]["mismatch"]
    assert report["proxy_policy"]["profiles"]["ao"]["decisions"] == {"direct_forbidden": 1}


def test_client_tool_in_its_own_row_still_raises_bypass(monkeypatch):
    """Инструмент клиента лежит в строке своего типа (git, gh, go, ssh), а не в tools:
    его прямой сокет — обход туннеля, как и раньше. Исключение только одно — сам AO."""
    probe = health._codex_app_proxy_check
    _all_up_monkey(monkeypatch)
    monkeypatch.setattr(health, "_codex_app_proxy_check", probe)
    monkeypatch.setattr(proxy_registry.git_proxy, "status",
                        lambda: {"enabled": False, "state": "off", "proxy": ""})
    own = "ao 10 user 9u IPv4 TCP 192.0.2.1:55555->203.0.113.9:443 (ESTABLISHED)\n"
    child = "git 200 user 5u IPv4 TCP 192.0.2.1:55556->203.0.113.9:443 (SYN_SENT)\n"
    _sample(monkeypatch, own + child, "10 1 /bin/ao\n100 1 /bin/codex\n200 100 /usr/bin/git\n",
            "10 /bin/ao\n100 /bin/codex\n200 /usr/bin/git\n")
    report = health.check_all()
    failed = [check["name"] + " · " + check["detail"] for check in report["checks"]
              if not check.get("info") and not check["ok"]]
    assert "proxy-policy (git → github) · Прямой выход · tool-git PID 200 SYN_SENT" in failed
    assert not any("Agent Orchestrator" in line for line in failed)
    rows = {row["id"]: row for row in report["routes"]}
    assert rows["git"]["mismatch"] and rows["ao"]["policy"]["bypass"] == []


def test_ide_app_server_started_by_a_cua_tool_has_no_confirmed_role(monkeypatch):
    """Паритет с фильтром (ProcessRole.toolLaunch): app-server бинарника IDE (маркер IDE в его собственном
    пути — так его закрепляет стенд), запущенный инструментом из cua_node, роли не подтверждает —
    как и app-server Rust-бинарника. Запущенный самой IDE — подтверждает."""
    ide = "/Applications/Visual Studio Code.app/Contents/Resources/app/extensions/openai.chatgpt/bin/codex"
    node = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node"
    code = "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"
    _sample(monkeypatch, "", f"25 1 {code}\n26 25 {ide}\n60 1 {node}\n61 60 {ide}\n",
            f"26 {ide} app-server\n61 {ide} app-server\n")
    observed = proxy_routes.snapshot()
    assert [(observed.processes[pid]["client"], observed.processes[pid]["profile"])
            for pid in ("26", "61")] == [("codex-ide", "codex-ide"), ("codex-server", "unknown")]


@pytest.mark.parametrize("failure", ["missing_pid", "ps_error", "lsof_timeout"])
def test_cli_partial_routes_keep_attempt_and_match_inventory(
        monkeypatch, tmp_path, capsys, offline_proxy_audit, failure):
    import srouter

    state = _state(tmp_path, [GRANT])
    args = ARGS.splitlines()[1] if failure == "missing_pid" else ARGS
    _sample(monkeypatch, DIRECT + SOCKS, PROCESSES, args)
    runner = proxy_routes.sys_probe.run

    def degraded(cmd, timeout):
        result = runner(cmd, timeout)
        if failure == "ps_error" and cmd[:2] == ["/bin/ps", "-wwE"]:
            result["rc"] = 1
        if failure == "lsof_timeout" and cmd[0] == "/usr/sbin/lsof":
            result["timeout"] = True
        return result

    monkeypatch.setattr(proxy_routes.sys_probe, "run", degraded)

    def report(action):
        rc = srouter.main(["proxy-policy", action, "--state", str(state)])
        assert rc == (1 if failure == "lsof_timeout" else 0)
        data = json.loads(capsys.readouterr().out)
        assert data["partial"]
        return data

    profiles = report("inventory")["profiles"]
    observed = report("observed")["observed"]
    client = "desktop" if failure == "lsof_timeout" else "unknown"
    assert profiles[client]["decisions"]["direct_forbidden"] == 1
    assert {(row["client"], row["via"], row["state"]) for row in observed} == {
        (client, "direct", "SYN_SENT"),
        ("unknown" if failure == "ps_error" else "chromium", "xray", "ESTABLISHED"),
    }


def test_cli_inventory_rechecks_first_hop_after_reconnect(monkeypatch, tmp_path, capsys, offline_proxy_audit):
    import srouter

    state = _state(tmp_path, [GRANT])
    for sockets, expected in (
        (SOCKS, {"xray/ESTABLISHED": 1}),
        (SOCKS.replace("ESTABLISHED", "SYN_SENT"), {"xray/SYN_SENT": 1}),
        ("", {}),
        (SOCKS, {"xray/ESTABLISHED": 1}),
    ):
        _sample(monkeypatch, sockets)
        assert srouter.main(["proxy-policy", "inventory", "--state", str(state)]) == 0
        data = json.loads(capsys.readouterr().out)
        assert data["profiles"]["chromium"]["paths"] == expected
