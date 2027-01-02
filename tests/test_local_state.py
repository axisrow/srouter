import json
import os
from pathlib import Path

import local_state
import local_state_routing


def _write_state(p, state):
    p.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")


def test_host_regex_accepts_valid():
    assert local_state._is_valid_host("203.0.113.10")
    assert local_state._is_valid_host("node-1.example.com")
    assert local_state._is_valid_host("vps.local")


def test_host_regex_rejects_shell_metachars():
    # D2: shell-метасимволы запрещены в endpoint_host/route_ip
    for bad in ["a;rm -rf /", "$(reboot)", "host|cat", "a b", "x`y", "';--"]:
        assert not local_state._is_valid_host(bad), bad


def test_host_regex_rejects_trailing_newline():
    assert not local_state._is_valid_host("1.2.3.4\n")


def test_default_state_has_sections():
    for key in (
        "nodes",
        "active_node",
        "probes",
        "network",
        "traffic_guard",
        "detected_environment",
        "runtime",
    ):
        assert key in local_state._DEFAULT_STATE


def test_load_state_missing_file_returns_default(tmp_path):
    p = tmp_path / "missing.json"
    state = local_state.load_state(path=p)
    assert state["nodes"] == []
    assert state["active_node"] == {"name": None, "pending": None}


def test_load_state_broken_json_returns_default(tmp_path):
    p = tmp_path / "broken.json"
    p.write_text("{ not json", encoding="utf-8")
    state = local_state.load_state(path=p)
    assert state["nodes"] == []  # деградация, не исключение


def test_load_state_checked_distinguishes_missing_from_broken(tmp_path):
    missing = tmp_path / "missing.json"
    missing_state, missing_readable = local_state.load_state_checked(path=missing)
    assert missing_readable is True
    assert missing_state["nodes"] == []

    broken = tmp_path / "broken.json"
    broken.write_text("{ not json", encoding="utf-8")
    broken_state, broken_readable = local_state.load_state_checked(path=broken)
    assert broken_readable is False
    assert broken_state["nodes"] == []


def test_load_state_non_object_returns_default(tmp_path):
    p = tmp_path / "arr.json"
    p.write_text("[1,2,3]", encoding="utf-8")  # валидный JSON, но не dict
    state = local_state.load_state(path=p)
    assert isinstance(state, dict) and state["nodes"] == []


def test_load_state_valid(tmp_path):
    p = tmp_path / "ok.json"
    p.write_text('{"nodes": [{"name": "x"}], "active_node": {"name": "x"}}', encoding="utf-8")
    state = local_state.load_state(path=p)
    assert state["nodes"][0]["name"] == "x"


def test_save_then_load_roundtrip(tmp_path):
    p = tmp_path / "rt.json"
    local_state.save_state({"nodes": [{"name": "y"}], "active_node": {"name": "y"}}, path=p)
    again = local_state.load_state(path=p)
    assert again["nodes"][0]["name"] == "y"


def test_save_state_atomic_creates_file(tmp_path):
    p = tmp_path / "new.json"
    local_state.save_state({"nodes": []}, path=p)
    assert p.exists()


def test_save_state_unserializable_returns_none_and_cleans_tmp(tmp_path):
    p = tmp_path / "bad.json"
    result = local_state.save_state({"nodes": {object()}}, path=p)
    assert result is None
    assert not p.exists()
    assert not (tmp_path / "bad.json.tmp").exists()


def test_preflight_state_write_uses_real_save_path(tmp_path, monkeypatch):
    """Issue #68: readable JSON ещё не значит, что atomic-write/replace проходит."""
    p = tmp_path / "srouter.local.json"
    p.write_text(json.dumps({"nodes": []}), encoding="utf-8")
    calls = []

    def fake_save_state(state, path=None):
        calls.append((state, path))
        return None

    monkeypatch.setattr(local_state, "save_state", fake_save_state)

    assert local_state.preflight_state_write(path=p) is False
    assert calls and calls[0][1] == p


def test_load_nodes_drops_invalid(tmp_path):
    p = tmp_path / "n.json"
    p.write_text(
        json.dumps(
            {
                "nodes": [
                    {"name": "ok", "endpoint_host": "203.0.113.10", "route_ip": "203.0.113.10", "enabled": True},
                    {"name": "bad_host", "endpoint_host": "a;rm", "route_ip": "a;rm", "enabled": True},
                    "not-a-dict",
                    {"name": "no_host", "enabled": True},
                ]
            }
        ),
        encoding="utf-8",
    )
    names = [n["name"] for n in local_state.load_nodes(path=p)]
    assert names == ["ok"]


def test_enabled_nodes_strict_true(tmp_path):
    p = tmp_path / "n.json"
    p.write_text(
        json.dumps(
            {
                "nodes": [
                    {"name": "a", "endpoint_host": "203.0.113.10", "route_ip": "203.0.113.10", "enabled": True},
                    {"name": "b", "endpoint_host": "203.0.113.20", "route_ip": "203.0.113.20", "enabled": False},
                    {"name": "c", "endpoint_host": "203.0.113.30", "route_ip": "203.0.113.30"},
                ]
            }
        ),
        encoding="utf-8",
    )
    names = [n["name"] for n in local_state.enabled_nodes(path=p)]
    assert names == ["a"]  # строго enabled is True


def test_get_node_returns_dict_or_empty(tmp_path):
    p = tmp_path / "n.json"
    p.write_text(
        json.dumps(
            {
                "nodes": [
                    {"name": "a", "endpoint_host": "203.0.113.10", "route_ip": "203.0.113.10", "enabled": True},
                ]
            }
        ),
        encoding="utf-8",
    )
    assert local_state.get_node("a", path=p)["name"] == "a"
    assert local_state.get_node("missing", path=p) == {}


def _write(p, state):
    p.write_text(json.dumps(state), encoding="utf-8")


def _base_state(p):
    _write(
        p,
        {
            "nodes": [
                {"name": "a", "endpoint_host": "203.0.113.10", "route_ip": "203.0.113.10", "enabled": True},
                {"name": "b", "endpoint_host": "203.0.113.20", "route_ip": "203.0.113.20", "enabled": True},
            ]
        },
    )


def test_active_node_resolves_enabled(tmp_path):
    p = tmp_path / "n.json"
    _base_state(p)
    _write(p, json.loads(p.read_text(encoding="utf-8")) | {"active_node": {"name": "b", "pending": None}})
    assert local_state.active_node(path=p)["name"] == "b"


def test_active_node_fallback_first_enabled_when_disabled(tmp_path):
    p = tmp_path / "n.json"
    _base_state(p)
    _write(p, json.loads(p.read_text(encoding="utf-8")) | {"active_node": {"name": "b", "pending": None}})
    # запретим b
    st = json.loads(p.read_text(encoding="utf-8"))
    st["nodes"][1]["enabled"] = False
    _write(p, st)
    assert local_state.active_node(path=p)["name"] == "a"  # fallback на первый enabled


def test_active_node_empty_when_no_enabled(tmp_path):
    p = tmp_path / "n.json"
    _write(p, {"nodes": []})
    assert local_state.active_node(path=p) == {}


def test_begin_writes_pending_only_for_valid_enabled(tmp_path):
    p = tmp_path / "n.json"
    _base_state(p)
    local_state.begin_active_node_change("b", path=p)
    st = local_state.load_state(path=p)
    assert st["active_node"]["pending"] == "b"
    assert st["active_node"]["name"] != "b"  # ещё не промотирован


def test_begin_rejects_unknown_node(tmp_path):
    p = tmp_path / "n.json"
    _base_state(p)
    local_state.begin_active_node_change("ghost", path=p)
    assert local_state.load_state(path=p)["active_node"].get("pending") is None


def test_begin_preserves_existing_broken_state_file(tmp_path):
    p = tmp_path / "n.json"
    broken = '{ "nodes": [{"name": "a"}], '
    p.write_text(broken, encoding="utf-8")
    local_state.begin_active_node_change("a", path=p)
    assert p.read_text(encoding="utf-8") == broken


def test_commit_promotes_after_success(tmp_path):
    p = tmp_path / "n.json"
    _base_state(p)
    local_state.begin_active_node_change("b", path=p)
    local_state.commit_active_node_change("b", path=p)
    st = local_state.load_state(path=p)
    assert st["active_node"]["name"] == "b"
    assert st["active_node"]["pending"] is None


def test_commit_does_not_promote_on_mismatch(tmp_path):
    p = tmp_path / "n.json"
    _base_state(p)
    local_state.begin_active_node_change("b", path=p)
    local_state.commit_active_node_change("a", path=p)  # другой name — не продвигаем
    st = local_state.load_state(path=p)
    assert st["active_node"]["name"] != "a"


def test_clear_pending(tmp_path):
    p = tmp_path / "n.json"
    _base_state(p)
    local_state.begin_active_node_change("b", path=p)
    local_state.clear_pending(path=p)
    assert local_state.load_state(path=p)["active_node"]["pending"] is None


def test_resolve_route_ip_ip_passthrough(tmp_path):
    p = tmp_path / "n.json"
    _write(p, {"nodes": []})  # state должен существовать для path-контракта
    assert local_state.resolve_route_ip({"name": "a", "endpoint_host": "203.0.113.10"}, path=p) == "203.0.113.10"


def test_resolve_route_ip_hostname_falls_back_when_offline(monkeypatch, tmp_path):
    # Имитируем offline: socket.gethostbyname бросает -> fallback на endpoint_host
    p = tmp_path / "n.json"
    _write(p, {"nodes": []})
    import socket as _s

    def _boom(host):
        raise _s.gaierror("offline")

    monkeypatch.setattr(_s, "gethostbyname", _boom)
    out = local_state.resolve_route_ip({"name": "a", "endpoint_host": "node.example.com"}, path=p)
    assert out == "node.example.com"  # D1: fallback на endpoint_host, не исключение


def test_resolve_route_ip_empty_for_invalid_node(tmp_path):
    p = tmp_path / "n.json"
    _write(p, {"nodes": []})
    assert local_state.resolve_route_ip({}, path=p) == ""
    assert local_state.resolve_route_ip("not-a-node", path=p) == ""


def test_resolve_route_ip_prefers_existing_route_ip(tmp_path):
    p = tmp_path / "n.json"
    _write(p, {"nodes": []})
    node = {"name": "a", "endpoint_host": "host.example.com", "route_ip": "203.0.113.77"}
    # route_ip уже задан и валиден -> используем его без DNS
    assert local_state.resolve_route_ip(node, path=p) == "203.0.113.77"


def test_looks_like_ip_rejects_ipv4_leading_zero_octet():
    assert not local_state._looks_like_ip("1.2.3.04")
    assert local_state._looks_like_ip("1.2.3.4")
    assert local_state._looks_like_ip("0.2.3.4")


def test_example_json_loads_and_has_enabled_node():
    """srouter.local.example.json — committed шаблон: парсится, 2 узла, ровно 1 enabled."""
    example = Path(__file__).resolve().parent.parent / "srouter.local.example.json"
    nodes = local_state.load_nodes(path=example)
    assert len(nodes) == 2
    assert len(local_state.enabled_nodes(path=example)) == 1


def test_example_json_active_resolves():
    """active_node example разрешается в enabled узел."""
    example = Path(__file__).resolve().parent.parent / "srouter.local.example.json"
    assert local_state.active_node(path=example)["name"] == "sg-1"


def test_traffic_guard_validation_accepts_auto_channel_domains():
    guard = {
        "mode": "auto",
        "domains": {
            "wifi": {"video.example.com": "allow"},
            "usb_tether": {"video.example.com": "block"},
            "metered": {"heavy.example.com": "block"},
        },
    }

    assert local_state.validate_traffic_guard(guard) == []

    cfg = local_state.traffic_guard_config(state={"traffic_guard": guard}, channel="usb")

    assert cfg["mode"] == "auto"
    assert cfg["channel"] == "usb_tether"
    assert cfg["domains"] == {"video.example.com": "block"}
    assert cfg["channels"]["wifi"] == {"video.example.com": "allow"}


def test_traffic_guard_validation_rejects_invalid_auto_channel_domains():
    errors = local_state.validate_traffic_guard(
        {
            "mode": "auto",
            "domains": {
                "wifi": ["video.example.com"],
                "bluetooth": {"music.example.com": "block"},
            },
        }
    )

    assert any("wifi" in error and "object" in error for error in errors)
    assert any("channel" in error and "bluetooth" in error for error in errors)


def test_traffic_guard_validation_rejects_null_auto_channel_domains():
    errors = local_state.validate_traffic_guard({"mode": "auto", "domains": {"wifi": None}})

    assert errors == ["traffic_guard.domains.wifi must be an object"]


def test_traffic_guard_validation_rejects_empty_auto_channel_policy_map():
    errors = local_state.validate_traffic_guard({"mode": "auto", "domains": {"wifi": {}}})

    assert errors == ["traffic_guard.domains.wifi must define at least one policy"]


def test_traffic_guard_validation_rejects_empty_auto_domains():
    cases = [
        {"mode": "auto"},
        {"mode": "auto", "domains": None},
        {"mode": "auto", "domains": {}},
    ]

    for guard in cases:
        errors = local_state.validate_traffic_guard(guard)
        assert errors == ["traffic_guard.domains must define channel policies for auto mode"]


def test_traffic_guard_validation_allows_legacy_missing_or_null_domains():
    assert local_state.validate_traffic_guard({"mode": "on"}) == []
    assert local_state.validate_traffic_guard({"mode": "on", "domains": None}) == []
    assert local_state.validate_traffic_guard({"mode": "off"}) == []
    assert local_state.validate_traffic_guard({"mode": "off", "domains": None}) == []

    cfg = local_state.traffic_guard_config(state={"traffic_guard": {"mode": "on", "domains": None}})

    assert cfg["valid"] is True
    assert cfg["domains"] == {}


def test_traffic_guard_validation_rejects_auto_parent_child_conflict_per_channel():
    errors = local_state.validate_traffic_guard(
        {
            "mode": "auto",
            "domains": {
                "wifi": {"example.com": "block", "api.example.com": "allow"},
                "usb_tether": {"example.com": "block", "api.example.com": "block"},
            },
        }
    )

    assert any("wifi" in error and "example.com" in error and "api.example.com" in error for error in errors)


def test_traffic_guard_validation_rejects_throttle_policy():
    errors = local_state.validate_traffic_guard(
        {"mode": "on", "domains": {"video.example.com": "throttle"}}
    )

    assert any("throttle" in error for error in errors)


def test_traffic_guard_validation_rejects_non_string_policy_without_throwing():
    errors = local_state.validate_traffic_guard({"mode": "on", "domains": {"video.example.com": ["block"]}})

    assert any("video.example.com" in error for error in errors)


def test_traffic_guard_validation_rejects_parent_child_policy_conflict():
    errors = local_state.validate_traffic_guard(
        {"mode": "on", "domains": {"example.com": "block", "api.example.com": "allow"}}
    )

    assert any("example.com" in error and "api.example.com" in error for error in errors)


def test_traffic_guard_domain_match_exact_and_subdomain():
    assert local_state._traffic_guard_domain_matches("example.com", "example.com")
    assert local_state._traffic_guard_domain_matches("api.example.com", "example.com")
    assert not local_state._traffic_guard_domain_matches("badexample.com", "example.com")


def test_traffic_guard_validation_rejects_unsafe_domain():
    errors = local_state.validate_traffic_guard(
        {"mode": "on", "domains": {"safe.example.com;touch": "block"}}
    )

    assert any("domain" in error for error in errors)


# ============================ throttle runtime-lease (#13/#22) ============================
def test_validate_throttle_request_accepts_valid():
    domain, rate = local_state.validate_throttle_request("Video.Example.com.", 512)
    assert domain == "video.example.com"  # нормализован (lower, trailing dot снят)
    assert rate == 512


def test_validate_throttle_request_accepts_digit_string_rate():
    domain, rate = local_state.validate_throttle_request("cdn.example.net", "1500")
    assert domain == "cdn.example.net"
    assert rate == 1500


def test_validate_throttle_request_rejects_bad_rate():
    for bad in (0, -1, 1.5, "abc", "10Kbit", True, False, None, "10.5"):
        domain, rate = local_state.validate_throttle_request("example.com", bad)
        assert (domain, rate) == (None, None), bad


def test_validate_throttle_request_rejects_unsafe_domain():
    for bad in ("bad;touch.example.com", "", "..x", ".leading", "host:port", None, 123):
        domain, rate = local_state.validate_throttle_request(bad, 512)
        assert (domain, rate) == (None, None), bad


def test_save_and_load_active_throttle_roundtrip(tmp_path):
    p = tmp_path / "srouter.local.json"
    entry = {"domain": "video.example.com", "rate": 512, "token": "5", "applied_at": 1000}
    saved = local_state.save_active_throttle(entry, path=p)
    assert saved is not None
    loaded = local_state.load_active_throttle(path=p)
    # needs_cleanup=False по умолчанию (активный lease, не cleanup-lease).
    assert loaded == {
        "domain": "video.example.com", "rate": 512, "token": "5",
        "applied_at": 1000, "needs_cleanup": False,
    }


def test_save_active_throttle_preserves_other_sections(tmp_path):
    p = tmp_path / "srouter.local.json"
    base = {"schema_version": 1, "nodes": [{"name": "n1"}], "traffic_guard": {"mode": "on", "domains": {}}}
    p.write_text(json.dumps(base), encoding="utf-8")
    local_state.save_active_throttle(
        {"domain": "x.example.com", "rate": 256, "token": "9"}, path=p
    )
    state = json.loads(p.read_text(encoding="utf-8"))
    # Другие секции не затёрты.
    assert state["nodes"] == [{"name": "n1"}]
    assert state["traffic_guard"] == {"mode": "on", "domains": {}}
    assert state["runtime"]["active_throttle"]["token"] == "9"


def test_save_active_throttle_normalizes_int_token_to_string(tmp_path):
    p = tmp_path / "srouter.local.json"
    local_state.save_active_throttle({"domain": "x.example.com", "rate": 256, "token": 7}, path=p)
    loaded = local_state.load_active_throttle(path=p)
    assert loaded["token"] == "7"  # token хранится строкой (идёт в pfctl -X)


def test_save_active_throttle_rejects_invalid_entry(tmp_path):
    p = tmp_path / "srouter.local.json"
    # Битый token — не число: не пишем (иначе clear отдаст мусор в pfctl -X).
    assert local_state.save_active_throttle(
        {"domain": "x.example.com", "rate": 256, "token": "abc"}, path=p
    ) is None
    assert local_state.load_active_throttle(path=p) is None
    # Отрицательный rate.
    assert local_state.save_active_throttle(
        {"domain": "x.example.com", "rate": -1, "token": "5"}, path=p
    ) is None


def test_load_active_throttle_none_when_absent(tmp_path):
    p = tmp_path / "srouter.local.json"
    assert local_state.load_active_throttle(path=p) is None  # missing file -> default runtime, None


def test_load_active_throttle_none_for_corrupt_entry(tmp_path):
    p = tmp_path / "srouter.local.json"
    base = {"runtime": {"active_throttle": {"domain": "x.example.com", "token": "5"}}}  # нет rate
    p.write_text(json.dumps(base), encoding="utf-8")
    assert local_state.load_active_throttle(path=p) is None


def test_clear_active_throttle_resets_to_none(tmp_path):
    p = tmp_path / "srouter.local.json"
    local_state.save_active_throttle({"domain": "x.example.com", "rate": 256, "token": "5"}, path=p)
    assert local_state.load_active_throttle(path=p) is not None
    assert local_state.clear_active_throttle(path=p) is True
    assert local_state.load_active_throttle(path=p) is None
    state = json.loads(p.read_text(encoding="utf-8"))
    assert state["runtime"]["active_throttle"] is None


def test_clear_active_throttle_idempotent_when_already_none(tmp_path):
    p = tmp_path / "srouter.local.json"
    assert local_state.clear_active_throttle(path=p) is True  # missing file readable -> writes None
    assert local_state.load_active_throttle(path=p) is None


def test_save_active_throttle_refuses_unreadable_state(tmp_path):
    p = tmp_path / "srouter.local.json"
    p.write_text("{ broken json", encoding="utf-8")  # существует, но битый -> readable=False
    assert local_state.save_active_throttle(
        {"domain": "x.example.com", "rate": 256, "token": "5"}, path=p
    ) is None


def test_save_active_throttle_applied_at_optional(tmp_path):
    """applied_at отсутствует -> lease валиден (метка времени необязательна)."""
    p = tmp_path / "srouter.local.json"
    saved = local_state.save_active_throttle(
        {"domain": "x.example.com", "rate": 256, "token": "5"}, path=p  # без applied_at
    )
    assert saved is not None
    loaded = local_state.load_active_throttle(path=p)
    assert loaded["applied_at"] is None


def test_save_active_throttle_applied_at_must_be_scalar(tmp_path):
    """applied_at при наличии обязан быть числом/строкой (не dict/list) — docstring↔код."""
    p = tmp_path / "srouter.local.json"
    for bad in ({"x": 1}, [1, 2]):
        assert local_state.save_active_throttle(
            {"domain": "x.example.com", "rate": 256, "token": "5", "applied_at": bad}, path=p
        ) is None, bad
        assert local_state.load_active_throttle(path=p) is None, bad


def test_save_active_throttle_accepts_int_and_string_applied_at(tmp_path):
    p = tmp_path / "srouter.local.json"
    local_state.save_active_throttle(
        {"domain": "x.example.com", "rate": 256, "token": "5", "applied_at": 1700000000}, path=p
    )
    assert local_state.load_active_throttle(path=p)["applied_at"] == 1700000000


# ============================ sync route_ip из xray-конфига (Часть A) ============================
def _write_xray_config(p, address):
    """Минимальный xray-конфиг с АКТИВНЫМ vless-outbound на address (как gen_xray_config пишет).

    gen_xray_config._vless_outbound(active, "active") → tag="active" (НЕ "proxy", НЕ первый vless).
    cycle-review round 1: reader выбирает по tag=active, поэтому тестовый config обязан иметь active-tag.
    """
    p.write_text(json.dumps({
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "active", "protocol": "vless", "settings": {"vnext": [{"address": address, "port": 443}]}},
        ]
    }), encoding="utf-8")


def test_sync_route_ip_from_xray_updates_node(tmp_path):
    """xray-конфиг держит address (198.51.100.20), state — другой placeholder → sync обновляет route_ip."""
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config(xray_p, "198.51.100.20")
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                                 "route_ip": "203.0.113.10", "enabled": True}]})
    r = local_state.sync_route_ip_from_xray("sg-1", xray_config_path=str(xray_p), path=state_p)
    assert r["ok"] is True
    assert r["route_ip"] == "198.51.100.20"
    # state обновлён:
    node = local_state.get_node("sg-1", path=state_p)
    assert node["route_ip"] == "198.51.100.20"


def test_sync_route_ip_from_xray_recognizes_adopt_mode_outbound_tag(tmp_path):
    """#136/#200: sync_route_ip_from_xray в adopt-режиме тоже обязана читать по routing.outbound.

    Как и sync_endpoint_from_xray, эта функция вызывает _read_xray_vless_address без tag → жёстко
    ищет "active". В adopt-режиме тега "active" нет (реальный тег из routing.outbound) → sync
    молча отказывает (ok=False), хотя compare/doctor видят рассинхрон (Codex review PR #313).
    """
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    xray_p.write_text(json.dumps({
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "reality-out", "protocol": "vless",
             "settings": {"vnext": [{"address": "198.51.100.20", "port": 443}]}},
        ]
    }), encoding="utf-8")
    _write(state_p, {
        "nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                   "route_ip": "203.0.113.10", "enabled": True}],
        "routing": {"outbound": "reality-out", "active": ["domain:example.com"]},
    })
    r = local_state.sync_route_ip_from_xray("sg-1", xray_config_path=str(xray_p), path=state_p)
    assert r["ok"] is True, r
    assert r["route_ip"] == "198.51.100.20", r
    node = local_state.get_node("sg-1", path=state_p)
    assert node["route_ip"] == "198.51.100.20"


def test_sync_route_ip_idempotent(tmp_path):
    """route_ip уже = xray address → no-op (ok, unchanged)."""
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config(xray_p, "203.0.113.10")
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                                 "route_ip": "203.0.113.10", "enabled": True}]})
    r = local_state.sync_route_ip_from_xray("sg-1", xray_config_path=str(xray_p), path=state_p)
    assert r["ok"] is True
    assert r["route_ip"] == "203.0.113.10"


def test_sync_route_ip_no_xray_config_returns_false(tmp_path):
    """xray-конфига нет → ok:False (fail-soft), state не тронут."""
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "missing-config.json"
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10", "route_ip": "203.0.113.10", "enabled": True}]})
    r = local_state.sync_route_ip_from_xray("sg-1", xray_config_path=str(xray_p), path=state_p)
    assert r["ok"] is False
    assert local_state.get_node("sg-1", path=state_p)["route_ip"] == "203.0.113.10"  # не изменился


def test_sync_route_ip_unknown_node_returns_false(tmp_path):
    """Узла с таким name нет → ok:False."""
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config(xray_p, "203.0.113.10")
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10", "route_ip": "203.0.113.10", "enabled": True}]})
    r = local_state.sync_route_ip_from_xray("other", xray_config_path=str(xray_p), path=state_p)
    assert r["ok"] is False


def test_sync_route_ip_broken_xray_config_returns_false(tmp_path):
    """xray-конфиг битый (не JSON) → ok:False (fail-soft)."""
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    xray_p.write_text("{ not valid json", encoding="utf-8")
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10", "route_ip": "203.0.113.10", "enabled": True}]})
    r = local_state.sync_route_ip_from_xray("sg-1", xray_config_path=str(xray_p), path=state_p)
    assert r["ok"] is False


# ============================ auto_route_sync в _DEFAULT_STATE (Часть B) ============================
def test_default_state_has_auto_route_sync_true():
    """auto_route_sync включён по умолчанию (новые инсталляции — с автосинком split-route)."""
    assert local_state._DEFAULT_STATE.get("auto_route_sync") is True


# ============================ #197: direct_domains в _DEFAULT_STATE (direct-first NO_PROXY) ============================
def test_default_state_has_direct_domains_section():
    """direct_domains — opt-in список user-доменов для direct_first.candidate_domains (пустой по
    умолчанию — BUILTIN z.ai всегда добавляется в direct_first, не отсюда)."""
    assert local_state._DEFAULT_STATE.get("direct_domains") == []


def test_load_state_missing_direct_domains_key_defaults_to_empty(tmp_path):
    """Старый srouter.local.json (до #197, без ключа direct_domains) → загрузка не падает,
    секция подставляется дефолтом (обратная совместимость, schema_version остаётся 1)."""
    p = tmp_path / "old.json"
    p.write_text(json.dumps({"schema_version": 1, "nodes": []}), encoding="utf-8")
    state = local_state.load_state(path=p)
    assert state["direct_domains"] == []


# ============================ #136: routing-domains в production xray-config (hybrid adopt) ============================
# srouter управляет routing.rules секцией reality-out: adopt существующего rule (маркер _srouter_managed),
# домены хранит в state (active+hash), two-phase apply (backup→validate→restart→promote). НЕ захватывает
# весь foreign-конфиг. Эталон read-xray: sync_route_ip_from_xray; atomic-save: save_state.

def _write_xray_routing_config(p, domains, outbound="reality-out", managed=False, ips=None,
                               ips_only_rule=None):
    """Минимальный xray-config с routing.rules[0]={outboundTag, domain} — как production.

    managed=True → правило помечено _srouter_managed (после adopt). Имитирует текущий foreign
    production-конфиг (28 доменов, БЕЗ маркера) при managed=False.
    ips — legacy ip-матчеры В managed-правиле (xray соединяет матчеры одного rule через AND →
    для сырых IP мертвы; форма живой машины до миграции).
    ips_only_rule — отдельное ip-only правило сразу после managed (целевой канон, маркер
    _srouter_managed_ips — как хирургия 2026-10-19 на живой машине).
    """
    rule = {"type": "field", "outboundTag": outbound, "domain": list(domains)}
    if ips:
        rule["ip"] = list(ips)
    if managed:
        rule["_srouter_managed"] = True
    rules = [rule]
    if ips_only_rule:
        rules.append({"type": "field", "outboundTag": outbound,
                      "ip": list(ips_only_rule), "_srouter_managed_ips": True})
    rules.append({"type": "field", "outboundTag": "direct"})
    p.write_text(json.dumps({
        "outbounds": [{"tag": outbound, "protocol": "vless"}],
        "routing": {"rules": rules},
    }), encoding="utf-8")


def _ok_runner(calls):
    """FakeRunner: записывает команды в calls, всегда rc=0 (для restart-тестов)."""
    def run(cmd, timeout):
        calls.append(list(cmd))
        return {"rc": 0, "out": "", "err": "", "timeout": False}
    return run


def _port_checker_settle_then_up():
    """port_checker по контракту _restart_component: settle → False (порт свободен), start → True.

    _restart_component зовёт port_checker дважды: (1) poll освобождения порта (ждёт False),
    (2) poll поднятия (ждёт True). Лента чередуется: первый вызов — busy (проверка settle на
    занятом), но settle-цикл хочет увидеть освобождение. Простейшая корректная лента для успешного
    рестарта: settle видит свободен (False), start видит поднят (True)."""
    calls = {"n": 0}

    def checker(host, port, timeout):
        calls["n"] += 1
        # нечётный вызов (settle-busy проверка) → False (порт свободен, можно стартовать);
        # чётный (post-start поднятие) → True (поднят)
        return calls["n"] % 2 == 0
    return checker


BASELINE_DOMAINS = ["domain:anthropic.com", "domain:github.com", "domain:youtube.com"]


def test_routing_plan_add_domain():
    """routing_plan строит новый домен-список (add), БЕЗ записи в config/state."""
    new = local_state.routing_plan(BASELINE_DOMAINS, ["telegram.org"], action="add")
    assert "domain:telegram.org" in new
    assert "domain:anthropic.com" in new  # baseline сохранён
    assert len(new) == len(BASELINE_DOMAINS) + 1


def test_routing_plan_add_idempotent():
    """Домен уже в списке → routing_plan no-op (не дублирует)."""
    with_tg = BASELINE_DOMAINS + ["domain:telegram.org"]
    new = local_state.routing_plan(with_tg, ["telegram.org"], action="add")
    assert new.count("domain:telegram.org") == 1


def test_routing_plan_remove_domain():
    """routing_plan remove убирает домен."""
    with_tg = BASELINE_DOMAINS + ["domain:telegram.org"]
    new = local_state.routing_plan(with_tg, ["telegram.org"], action="remove")
    assert "domain:telegram.org" not in new
    assert "domain:anthropic.com" in new


def test_routing_has_managed_marker_detects_adopt_config(tmp_path):
    """Живой конфиг с managed-правилом = hybrid-adopt (#136/#313). Фейл-софт: отсутствующий/
    битый конфиг → False; несколько managed-правил (ambiguous) → True (adopt тем более)."""
    def _cfg(rules):
        path = tmp_path / "config.json"
        path.write_text(json.dumps({"routing": {"rules": rules}}), encoding="utf-8")
        return str(path)

    marker = {"_srouter_managed": True, "outboundTag": "reality-out",
              "domain": ["domain:example.com"]}
    assert local_state.routing_has_managed_marker(_cfg([marker])) is True
    assert local_state.routing_has_managed_marker(
        _cfg([marker, dict(marker)])) is True, "ambiguous — adopt тем более"
    assert local_state.routing_has_managed_marker(
        _cfg([{"outboundTag": "direct", "network": "tcp,udp"}])) is False
    assert local_state.routing_has_managed_marker(
        str(tmp_path / "absent.json")) is False
    broken = tmp_path / "broken.json"
    broken.write_text("{нет json", encoding="utf-8")
    assert local_state.routing_has_managed_marker(str(broken)) is False


def test_routing_apply_adopt_captures_existing_and_adds(tmp_path):
    """adopt foreign-config: захватывает существующие домены + добавляет telegram, ставит маркер,
    пишет state (active+hash), restart xray. adopt — первый раз."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=False)  # foreign, без маркера
    _write(state_p, {"nodes": []})
    calls = []
    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=True,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True, r
    # config обновлён: telegram добавлен, правило помечено, baseline сохранён
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    rule = cfg["routing"]["rules"][0]
    assert rule.get("_srouter_managed") is True
    assert "domain:telegram.org" in rule["domain"]
    assert "domain:anthropic.com" in rule["domain"]
    # restart xray вызвался (stop + start)
    assert ["stop", "xray"] in [c[3:5] for c in calls] or any("stop" in c and "xray" in c for c in calls)
    assert any("start" in c and "xray" in c for c in calls)


def test_routing_apply_refuses_foreign_without_adopt(tmp_path):
    """foreign-config без маркера И без adopt → ok:False (fail-closed, не захватывать чужое)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=False)
    _write(state_p, {"nodes": []})
    calls = []
    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    # config НЕ тронут
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    assert cfg["routing"]["rules"][0].get("_srouter_managed") is not True
    assert calls == []  # restart не звался


def test_routing_apply_idempotent_after_adopt(tmp_path):
    """После adopt повторный add того же домена → changed:False, restart не нужен."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS + ["domain:telegram.org"], managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS + ["domain:telegram.org"],
                                              "outbound": "reality-out"}})
    calls = []
    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True
    assert r["changed"] is False
    assert calls == []  # ничего не менялось → restart не нужен


def _managed_state(p, domains, ips=None):
    """state с routing-секцией, хеш которой соответствует текущему составу правила."""
    rt = {"active": list(domains), "outbound": "reality-out",
          "last_applied_hash": local_state._routing_domains_hash(domains, ips)}
    if ips is not None:
        rt["active_ips"] = list(ips)
    _write(p, {"nodes": [], "routing": rt})


def test_routing_apply_add_ip_commits_state_and_restarts(tmp_path):
    """add-ip: ip-состав в ip-only правиле, state.active_ips + расширенный hash пишутся,
    xray перезапущен (транзакционный контракт #136 в каноне двух правил)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _managed_state(state_p, BASELINE_DOMAINS)
    calls = []
    r = local_state.routing_apply(
        None, ips=["78.47.183.125"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True, r
    assert r["changed"] is True
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    managed = [x for x in cfg["routing"]["rules"] if x.get("_srouter_managed") is True]
    assert managed[0]["domain"] == BASELINE_DOMAINS
    assert _ip_rules(cfg)[0]["ip"] == ["78.47.183.125"]
    rt = json.loads(state_p.read_text(encoding="utf-8"))["routing"]
    assert rt["active_ips"] == ["78.47.183.125"]
    assert any("start" in c and "xray" in c for c in calls)


def test_routing_apply_add_ip_idempotent(tmp_path):
    """ip уже в ip-правиле и в state (каноническая форма) → changed:False, restart не нужен."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True,
                               ips_only_rule=["78.47.183.125"])
    _managed_state(state_p, BASELINE_DOMAINS, ips=["78.47.183.125"])
    calls = []
    r = local_state.routing_apply(
        None, ips=["78.47.183.125"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True
    assert r["changed"] is False
    assert calls == []


def test_routing_apply_remove_ip_last_pops_key(tmp_path):
    """remove-ip последнего ip → ключ ip из правила убирается (каноническое правило без пустого ip)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True, ips=["78.47.183.125"])
    _managed_state(state_p, BASELINE_DOMAINS, ips=["78.47.183.125"])
    calls = []
    r = local_state.routing_apply(
        None, ips=["78.47.183.125"], ip_action="remove",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True, r
    assert r["changed"] is True
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    managed = [x for x in cfg["routing"]["rules"] if x.get("_srouter_managed") is True]
    assert "ip" not in managed[0]
    assert managed[0]["domain"] == BASELINE_DOMAINS
    rt = json.loads(state_p.read_text(encoding="utf-8"))["routing"]
    assert rt["active_ips"] == []


def test_routing_apply_invalid_ip_refused(tmp_path):
    """Невалидный ip (geoip:/мусор/999.x) → отказ ДО любых мутаций: конфаг и state не тронуты,
    restart не звался (loose-validator = утечка, строгий ipaddress-парсер)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _managed_state(state_p, BASELINE_DOMAINS)
    calls = []
    for bad in ("geoip:cn", "999.1.1.1", "example.com", "78.47.183.125/64"):
        r = local_state.routing_apply(
            None, ips=[bad], action="add",
            config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
            port_checker=_port_checker_settle_then_up(),
        )
        assert r["ok"] is False, bad
        assert "invalid_ip" in r.get("err", "")
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    managed = [x for x in cfg["routing"]["rules"] if x.get("_srouter_managed") is True]
    assert "ip" not in managed[0]
    assert calls == []  # ни одного restart


def test_routing_hash_legacy_compat_no_ips(tmp_path):
    """Миграция: state со старым domain-only hash + правило без ip → domain-apply проходит
    без ложного drift. Золотые значения захардкожены (не вычисляются тестируемой функцией —
    иначе мутация формулы сдвигает обе стороны синхронно и не ловится)."""
    GOLDEN3 = "4634ea5cb882eb2c"  # sha256(sorted(BASELINE_DOMAINS), legacy-формула)
    GOLDEN4 = "e15a890faa5a086e"  # то же + domain:telegram.org
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS,
                                              "outbound": "reality-out",
                                              "last_applied_hash": GOLDEN3}})
    calls = []
    r = local_state.routing_apply(
        ["domain:telegram.org"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True, r
    rt = json.loads(state_p.read_text(encoding="utf-8"))["routing"]
    assert "domain:telegram.org" in rt["active"]
    # после apply без ip хеш остаётся в legacy-формуле (байт-в-байт)
    assert rt["last_applied_hash"] == GOLDEN4


def test_routing_apply_ip_drift_detected(tmp_path):
    """После ip-apply внешняя правка ip-состава правила ловится drift-детектором (расширенный хеш)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True, ips=["78.47.183.125"])
    _managed_state(state_p, BASELINE_DOMAINS, ips=["78.47.183.125"])
    # руками меняем ip в конфиге мимо srouter
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    cfg["routing"]["rules"][0]["ip"] = ["1.2.3.4"]
    xray_p.write_text(json.dumps(cfg), encoding="utf-8")
    calls = []
    r = local_state.routing_apply(
        ["domain:telegram.org"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert "drift" in r.get("err", "").lower()
    assert calls == []


def test_routing_apply_drift_catches_externally_added_ip(tmp_path):
    """state со СТАРЫМ domain-only hash (до введения ip); в managed-правило руками вписали ip
    мимо srouter → domain-apply отказывает по drift: внешнюю правку не затираем молча."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True, ips=["78.47.183.125"])
    # state помнит только домены — хеш старой формулой, ip-состав ему неизвестен
    legacy_hash = local_state._routing_domains_hash(BASELINE_DOMAINS)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS,
                                              "outbound": "reality-out",
                                              "last_applied_hash": legacy_hash}})
    calls = []
    r = local_state.routing_apply(
        ["domain:telegram.org"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert "drift" in r.get("err", "").lower()
    assert calls == []


def test_routing_apply_domain_and_ip_one_transaction(tmp_path):
    """Домены и ip в одном вызове → одна транзакция, один restart, оба состава применены."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _managed_state(state_p, BASELINE_DOMAINS)
    calls = []
    r = local_state.routing_apply(
        ["telegram.org"], ips=["78.47.183.125"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True, r
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    managed = [x for x in cfg["routing"]["rules"] if x.get("_srouter_managed") is True]
    assert "domain:telegram.org" in managed[0]["domain"]
    assert _ip_rules(cfg)[0]["ip"] == ["78.47.183.125"]
    starts = [c for c in calls if "start" in c and "xray" in c]
    assert len(starts) == 1, "оба изменения — один restart"


def test_routing_apply_config_ip_field_malformed_refused(tmp_path):
    """Рукописный конфиг с не-строками в ip[] (int парсится ipaddress'ом — путаница естественна):
    fail-soft отказ invalid_ip, НЕ TypeError вне контракта, конфиг не тронут, restart не звался."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _managed_state(state_p, BASELINE_DOMAINS)
    # руками портим ip-состав правила: голый int и None
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    cfg["routing"]["rules"][0]["ip"] = [3232235777, None]
    xray_p.write_text(json.dumps(cfg), encoding="utf-8")
    calls = []
    for op in (
        {"ips": ["78.47.183.125"], "ip_action": "add"},
        {"ips": None},
    ):
        kw: dict = dict(config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
                        port_checker=_port_checker_settle_then_up())  # значения разнотипны
        kw.update(op)
        r = local_state.routing_apply(None, **kw)
        assert r["ok"] is False, op
        assert "invalid_ip" in r.get("err", ""), op
    assert calls == []  # ни одного restart — отказ до мутаций


def test_routing_apply_config_ip_scalar_refused(tmp_path):
    """Скалярная строка в ip (опечатка уровня «кавычки забыли») — отказ invalid_ip_field,
    а не чар-сплит «78.47...» на 13 однобуквенных матчеров (hash-яд/конфиг-мусор)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _managed_state(state_p, BASELINE_DOMAINS)
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    cfg["routing"]["rules"][0]["ip"] = "78.47.183.125"
    xray_p.write_text(json.dumps(cfg), encoding="utf-8")
    calls = []
    r = local_state.routing_apply(
        None, ips=["78.47.183.125"], ip_action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert "invalid_ip_field" in r.get("err", "")
    assert calls == []


def test_routing_apply_ips_container_shape_refused(tmp_path):
    """Программный вызов с не-list контейнером (строка/кортеж) — отказ invalid_ips_container:
    валидатор и планировщик не должны расходиться в принятых формах (per-char «валидация»
    строки даёт бессмысленный invalid_ip:7; кортеж молча превращался в no-op)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _managed_state(state_p, BASELINE_DOMAINS)
    calls = []
    for bad in ("78.47.183.125", ("1.2.3.4",)):
        r = local_state.routing_apply(
            None, ips=bad, ip_action="add",
            config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
            port_checker=_port_checker_settle_then_up(),
        )
        assert r["ok"] is False, bad
        assert "invalid_ips_container" in r.get("err", ""), bad
    assert calls == []


def test_routing_apply_rejects_match_all_cidr(tmp_path):
    """/0 (match-all) и его опечатки («/00» парсится как 0.0.0.0/0) — отказ: правка «завернуть
    ВСЁ в прокси» не должна проходить одной командой; отказ и на входе, и в рукописном конфиге."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _managed_state(state_p, BASELINE_DOMAINS)
    calls = []
    for bad in ("0.0.0.0/0", "1.2.3.4/00", "::/0"):
        r = local_state.routing_apply(
            None, ips=[bad], ip_action="add",
            config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
            port_checker=_port_checker_settle_then_up(),
        )
        assert r["ok"] is False, bad
        assert "invalid_ip" in r.get("err", ""), bad
    # и в конфиге (руками вписали /00) → отказ до мутаций
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    cfg["routing"]["rules"][0]["ip"] = ["10.0.0.0/00"]
    xray_p.write_text(json.dumps(cfg), encoding="utf-8")
    r = local_state.routing_apply(
        ["domain:telegram.org"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert "invalid_ip" in r.get("err", "")
    assert calls == []


def test_routing_add_ip_canonicalizes_and_remove_symmetric(tmp_path):
    """Канонизация: /32 хранится как голый адрес (host-bit /24 → сетевой CIDR), эквивалентные
    написания невидимы друг для друга НЕ становятся: remove в другом написании находит матчер."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True,
                               ips_only_rule=["78.47.183.125"])
    _managed_state(state_p, BASELINE_DOMAINS, ips=["78.47.183.125"])
    calls = []
    # add в /32-написании → идемпотентно к голому 78.47.183.125 (no-op, не дубль)
    r = local_state.routing_apply(
        None, ips=["78.47.183.125/32"], ip_action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True and r["changed"] is False, r
    # host-bit /24 канонизуется в сетевой CIDR
    r = local_state.routing_apply(
        None, ips=["10.9.8.7/24"], ip_action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True and r["changed"] is True, r
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    ip_rule = _ip_rules(cfg)
    assert ip_rule[0]["ip"] == ["78.47.183.125", "10.9.8.0/24"], ip_rule[0]["ip"]
    # remove в эквивалентном написании находит и убирает
    r = local_state.routing_apply(
        None, ips=["10.9.8.100/24"], ip_action="remove",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True and r["changed"] is True, r
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    ip_rule = _ip_rules(cfg)
    assert ip_rule[0]["ip"] == ["78.47.183.125"], ip_rule[0]["ip"]


def _ip_rules(cfg):
    """ip-only правила (_srouter_managed_ips) конфига — целевой дом ip-состава."""
    return [x for x in cfg["routing"]["rules"] if x.get("_srouter_managed_ips") is True]


def test_routing_apply_add_ip_creates_ip_rule_after_managed(tmp_path):
    """add-ip: ip-состав живёт в ОТДЕЛЬНОМ ip-only правиле (_srouter_managed_ips) сразу после
    managed. xray соединяет матчеры одного rule через AND → ip рядом с domain мёртв для сырых IP
    (инцидент 2026-10-19: Telegram MTProto). Managed остаётся domain-only."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _managed_state(state_p, BASELINE_DOMAINS)
    calls = []
    r = local_state.routing_apply(
        None, ips=["78.47.183.125"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True, r
    assert r["changed"] is True
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    rules = cfg["routing"]["rules"]
    managed_idx = next(i for i, x in enumerate(rules) if x.get("_srouter_managed") is True)
    assert "ip" not in rules[managed_idx], "managed — domain-only"
    ip_rule = _ip_rules(cfg)
    assert len(ip_rule) == 1
    assert rules.index(ip_rule[0]) == managed_idx + 1, "ip-правило сразу после managed, до catch-all"
    assert ip_rule[0]["ip"] == ["78.47.183.125"]
    assert "domain" not in ip_rule[0], "ip-only: без доменного ключа (AND-семантика)"
    assert ip_rule[0]["outboundTag"] == "reality-out"
    rt = json.loads(state_p.read_text(encoding="utf-8"))["routing"]
    assert rt["active_ips"] == ["78.47.183.125"]
    assert any("start" in c and "xray" in c for c in calls)


def test_routing_apply_migrates_legacy_managed_ips_on_domain_apply(tmp_path):
    """Миграция legacy-формы (live-машина: ip[] внутри managed + state-hash от этого состава):
    обычный add-domain при ips=None переводит конфиг в канон — managed теряет ip, ip-правило
    создаётся с тем же составом (structural-gate: миграция = changed даже при неизменных ips)."""
    legacy_ips = ["78.47.183.125", "85.136.181.198"]
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True, ips=legacy_ips)
    _managed_state(state_p, BASELINE_DOMAINS, ips=legacy_ips)
    calls = []
    r = local_state.routing_apply(
        ["telegram.org"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True, r
    assert r["changed"] is True, "структурная миграция — не no-op"
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    rules = cfg["routing"]["rules"]
    managed = [x for x in rules if x.get("_srouter_managed") is True]
    assert "ip" not in managed[0]
    assert "domain:telegram.org" in managed[0]["domain"]
    ip_rule = _ip_rules(cfg)
    assert len(ip_rule) == 1
    assert ip_rule[0]["ip"] == legacy_ips, "legacy-состав переехал без потерь"
    rt = json.loads(state_p.read_text(encoding="utf-8"))["routing"]
    assert rt["active_ips"] == legacy_ips
    assert any("start" in c and "xray" in c for c in calls)


def test_routing_apply_ip_rule_idempotent_no_restart(tmp_path):
    """Канонический конфиг (ip-правило уже в целевой форме) + повторный add существующего ip →
    changed:False, рестарт не зван (structural-gate спит, содержимое не изменилось)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True,
                               ips_only_rule=["78.47.183.125"])
    _managed_state(state_p, BASELINE_DOMAINS, ips=["78.47.183.125"])
    calls = []
    r = local_state.routing_apply(
        None, ips=["78.47.183.125"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True
    assert r["changed"] is False
    assert calls == []


def test_routing_apply_empty_ips_removes_ip_rule(tmp_path):
    """remove-ip последнего ip → ip-only правило исчезает ЦЕЛИКОМ (канон «пустой состав = правила
    нет», поднятый с уровня ключа на уровень правила: правило с ip:[] — мусор)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True,
                               ips_only_rule=["78.47.183.125"])
    _managed_state(state_p, BASELINE_DOMAINS, ips=["78.47.183.125"])
    calls = []
    r = local_state.routing_apply(
        None, ips=["78.47.183.125"], ip_action="remove",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is True, r
    assert r["changed"] is True
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    assert _ip_rules(cfg) == [], "ip-правило удалено, не обнулено"
    managed = [x for x in cfg["routing"]["rules"] if x.get("_srouter_managed") is True]
    assert "ip" not in managed[0]
    rt = json.loads(state_p.read_text(encoding="utf-8"))["routing"]
    assert rt["active_ips"] == []


def test_routing_apply_drift_catches_external_ip_rule_edit(tmp_path):
    """Внешняя правка ip[] в ip-only правиле мимо srouter ловится drift-детектором
    (расширенный hash читается из ip-правила)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True,
                               ips_only_rule=["78.47.183.125"])
    _managed_state(state_p, BASELINE_DOMAINS, ips=["78.47.183.125"])
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    _ip_rules(cfg)[0]["ip"] = ["1.2.3.4"]
    xray_p.write_text(json.dumps(cfg), encoding="utf-8")
    calls = []
    r = local_state.routing_apply(
        ["domain:telegram.org"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert "drift" in r.get("err", "").lower()
    assert calls == []


def test_routing_apply_ambiguous_ip_rules_refused(tmp_path):
    """Два ip-only правила (руками навели) → отказ ambiguous_ip_rules до любых мутаций:
    writer перестраивает ip-правило при любом apply — молча выбрать первое нельзя."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True,
                               ips_only_rule=["78.47.183.125"])
    _managed_state(state_p, BASELINE_DOMAINS, ips=["78.47.183.125"])
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    cfg["routing"]["rules"].insert(1, {"type": "field", "outboundTag": "reality-out",
                                       "ip": ["10.0.0.0/24"], "_srouter_managed_ips": True})
    xray_p.write_text(json.dumps(cfg), encoding="utf-8")
    before = xray_p.read_bytes()
    calls = []
    r = local_state.routing_apply(
        ["domain:telegram.org"], action="add",
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert r["err"] == "ambiguous_ip_rules", r
    assert xray_p.read_bytes() == before, "конфиг не тронут"
    assert calls == []


def test_routing_apply_hash_drift_refuses(tmp_path):
    """Конфиг меняли руками после нашего apply (hash ≠ state) → refuse, не затереть чужие правки."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS + ["domain:telegram.org"], managed=True)
    # state говорит hash от ДРУГОГО состава → drift
    _write(state_p, {"nodes": [], "routing": {"active": ["domain:other.com"],
                                              "outbound": "reality-out",
                                              "last_applied_hash": "deadbeef"}})
    calls = []
    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert "drift" in r.get("err", "").lower() or "drift" in str(r).lower()


def test_routing_apply_corrupted_json_fail_soft(tmp_path):
    """Битый xray-config → ok:False (fail-soft), не бросает, restart не зовётся."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    xray_p.write_text("{ not valid json", encoding="utf-8")
    _write(state_p, {"nodes": []})
    calls = []
    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=True,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert calls == []


def test_routing_apply_restore_backup_on_restart_fail(tmp_path):
    """restart xray упал → backup восстановлен, state active НЕ изменился (two-phase rollback)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS, "outbound": "reality-out"}})
    original = xray_p.read_text(encoding="utf-8")

    def failing_runner(cmd, timeout):
        # brew services start xray → rc=1 (restart провалился)
        if "start" in cmd and "xray" in cmd:
            return {"rc": 1, "out": "", "err": "xray_start_failed", "timeout": False}
        return {"rc": 0, "out": "", "err": "", "timeout": False}

    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=failing_runner,
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    # config восстановлен из backup (telegram НЕ добавлен)
    assert xray_p.read_text(encoding="utf-8") == original
    # state active НЕ обновлён (promote не произошёл)
    st = json.loads(state_p.read_text(encoding="utf-8"))
    assert "domain:telegram.org" not in st.get("routing", {}).get("active", [])


def test_routing_apply_unreadable_state_refuses_without_touching_config(tmp_path):
    """Битый srouter.local.json (существующий, но невалидный JSON) → refuse ДО любых мутаций конфига
    (fail-closed): config НЕ меняется, xray НЕ трогается, state НЕ затирается дефолтом (data-loss
    недопустим — потерял бы nodes/active_node/traffic_guard/isolate пользователя)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=False)  # foreign, adopt-путь
    original_config_text = xray_p.read_text(encoding="utf-8")
    original_state_text = "{ this is broken json, not valid"
    state_p.write_text(original_state_text, encoding="utf-8")
    calls = []
    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=True,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert r.get("err") == "state_unreadable"
    # ни config, ни state не тронуты — atomic no-op при unreadable state
    assert xray_p.read_text(encoding="utf-8") == original_config_text
    assert state_p.read_text(encoding="utf-8") == original_state_text
    assert calls == []  # restart не звался


def test_routing_apply_save_state_failure_rolls_back_config_not_partial(tmp_path, monkeypatch):
    """Если save_state() проваливается (диск полон/permission) — весь apply откатывается
    транзакционно (config тоже восстановлен из backup), а не оставляет config применённым при
    несинхронизированном state (иначе — рассинхрон config↔state и ложный hash_drift при повторе)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS, "outbound": "reality-out",
                                              "last_applied_hash": local_state._routing_domains_hash(BASELINE_DOMAINS)}})
    original_config_text = xray_p.read_text(encoding="utf-8")

    monkeypatch.setattr(local_state, "save_state", lambda state, path=None: None)
    calls = []
    r1 = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r1["ok"] is False
    assert r1.get("err") == "state_write_failed"
    # config откачен к оригиналу (не оставлен применённым при непросинканном state)
    assert xray_p.read_text(encoding="utf-8") == original_config_text
    # restart НЕ звался вовсе (state-write идёт до restart)
    assert calls == []
    monkeypatch.undo()

    # повторный (легитимный) запрос после восстановления save_state — должен пройти нормально,
    # НЕ словив ложный hash_drift (config так и не менялся, state тоже не менялся — оба согласованы)
    calls2 = []
    r2 = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner(calls2),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r2["ok"] is True, r2
    assert r2["changed"] is True


def test_routing_apply_restart_fail_recovers_xray_with_restored_config(tmp_path):
    """restart с НОВЫМ конфигом падает (xray_start_failed) → config откатывается к backup, И xray
    ПЕРЕЗАПУСКАЕТСЯ со старым (восстановленным) конфигом — не остаётся stopped (Codex round 2:
    _restart_component уже сделал stop к моменту провала start; без повторного start после rollback
    рутинная неудачная операция routing add-domain превращается в постоянный простой всего прокси)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS, "outbound": "reality-out",
                                              "last_applied_hash": local_state._routing_domains_hash(BASELINE_DOMAINS)}})

    attempt = {"n": 0}

    def flaky_runner(cmd, timeout):
        if "start" in cmd and "xray" in cmd:
            attempt["n"] += 1
            if attempt["n"] == 1:
                return {"rc": 1, "out": "", "err": "xray_start_failed", "timeout": False}
            return {"rc": 0, "out": "", "err": "", "timeout": False}  # recovery start succeeds
        return {"rc": 0, "out": "", "err": "", "timeout": False}

    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=flaky_runner,
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert r.get("err", "").startswith("restart_failed")
    # xray был перезапущен СО СТАРЫМ конфигом после провала — не остался stopped
    assert attempt["n"] == 2, f"ожидался повторный start (recovery) после провала первого: {attempt}"
    # config на диске — старый (без telegram), но xray снова работает с ним
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    assert "domain:telegram.org" not in cfg["routing"]["rules"][0]["domain"]


# ============================ #139: atomic rollback + flock на xray-config ============================

def test_routing_apply_rollback_is_atomic_on_state_write_failure(tmp_path, monkeypatch):
    """Finding 1 (#139): rollback-запись при провале state-write атомарна (tmp+replace), не
    truncate+write. Два аспекта:

    (a) ENOSPC в момент rollback-replace НЕ повреждает production (валидный JSON целиком — atomic
        rollback пишет в tmp, провал os.replace не трогает оригинал);
    (b) провал rollback ОТРАЖЁН в err (Codex cycle-review P1): если rollback не удался, config
        остаётся новым, state не записан → рассинхрон. Явный err="*_rollback_failed", а не маска
        "state_write_failed" (хранитель рассинхрона в неведении). При успехе rollback — config
        фактически == backup (telegram НЕ добавлен)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS, "outbound": "reality-out",
                                              "last_applied_hash": local_state._routing_domains_hash(BASELINE_DOMAINS)}})
    monkeypatch.setattr(local_state, "save_state", lambda state, path=None: None)

    # os.replace-вызовы внутри _atomic_write_text: 1=шаг4 modify (новый конфиг), 2=rollback к backup.
    real_replace = os.replace
    replace_calls = {"n": 0}

    def flaky_replace(src, dst):
        replace_calls["n"] += 1
        if replace_calls["n"] == 2:  # rollback-replace
            raise OSError("ENOSPC")
        return real_replace(src, dst)

    monkeypatch.setattr(local_state.os, "replace", flaky_replace)
    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner([]),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    # (b) провал rollback ЯВНО в err — не маскирован под state_write_failed
    assert r.get("err") == "state_write_failed_rollback_failed", r
    # (a) production НЕ повреждён: валидный JSON целиком, не truncated/пустой
    on_disk = xray_p.read_text(encoding="utf-8")
    assert on_disk, "production xray-config пуст после провала rollback (truncate без write)"
    cfg = json.loads(on_disk)
    assert isinstance(cfg, dict) and "routing" in cfg, (
        "production xray-config повреждён rollback-записью (неатомарный truncate+write) — "
        "ENOSPC в момент rollback оставил файл в промежуточном состоянии")
    monkeypatch.setattr(local_state.os, "replace", real_replace)


def test_routing_apply_rollback_restores_backup_on_state_write_failure(tmp_path, monkeypatch):
    """Happy-rollback ветка (Codex P1 обратная сторона): при провале state-write rollback УСПЕШЕН →
    config фактически восстановлен к backup (telegram НЕ добавлен), err="state_write_failed" (без
    _rollback_failed). Доказывает, что rollback реально откатывает, а не просто не повреждает."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS, "outbound": "reality-out",
                                              "last_applied_hash": local_state._routing_domains_hash(BASELINE_DOMAINS)}})
    monkeypatch.setattr(local_state, "save_state", lambda state, path=None: None)

    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner([]),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert r.get("err") == "state_write_failed"
    # rollback откатал: telegram НЕ добавлен (config == backup по доменам)
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    assert "domain:telegram.org" not in cfg["routing"]["rules"][0]["domain"], (
        "rollback при state-write-failure не откатал config к backup (telegram остался)")


def test_routing_apply_rollback_is_atomic_on_restart_failure(tmp_path, monkeypatch):
    """Finding 1 (#139), restart-fail ветка: rollback атомарен + провал отражён в err (Codex P1).
    ENOSPC в rollback-replace → production валиден (не усечён), err содержит "rollback_failed"
    (config остался новым), state НЕ откатан (иначе рассинхрон в обратную сторону), recovery идёт
    с config как есть."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS, "outbound": "reality-out",
                                              "last_applied_hash": local_state._routing_domains_hash(BASELINE_DOMAINS)}})

    def failing_runner(cmd, timeout):
        if "start" in cmd and "xray" in cmd:
            return {"rc": 1, "out": "", "err": "xray_start_failed", "timeout": False}
        return {"rc": 0, "out": "", "err": "", "timeout": False}

    # os.replace-вызовы: 1=шаг4 modify, 2=save_state успех, 3=rollback к backup.
    real_replace = os.replace
    replace_calls = {"n": 0}

    def flaky_replace(src, dst):
        replace_calls["n"] += 1
        if replace_calls["n"] == 3:  # rollback-replace после провала restart
            raise OSError("ENOSPC")
        return real_replace(src, dst)

    monkeypatch.setattr(local_state.os, "replace", flaky_replace)
    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=failing_runner,
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    err = r.get("err", "")
    assert err.startswith("restart_failed"), err
    # (Codex P1) провал rollback ЯВНО в err — config остался новым (не откатан)
    assert "rollback_failed" in err, f"провал rollback не отражён в err: {err}"
    # production НЕ повреждён — валидный JSON (atomic rollback пишет в tmp, провал replace не трогает)
    on_disk = xray_p.read_text(encoding="utf-8")
    assert on_disk, "production xray-config пуст после провала rollback (truncate без write)"
    cfg = json.loads(on_disk)
    assert isinstance(cfg, dict) and "routing" in cfg, (
        "production xray-config повреждён rollback при restart-fail — ENOSPC оставил файл "
        "в промежуточном/truncated состоянии вместо атомарного backup или нетронутого нового")
    monkeypatch.setattr(local_state.os, "replace", real_replace)


def test_routing_apply_state_rollback_failure_signaled_on_restart_fail(tmp_path, monkeypatch):
    """Codex P1 round-2: в restart-fail ветке обратный save_state() (state→current_domains) может
    вернуть None (ENOSPC) при успешном config-rollback → config старый, state НОВЫЙ → рассинхрон.
    Раньше результат save_state игнорировался, err молчал. Теперь err содержит явный признак
    'rollback_failed_state_kept_new' (config откатан, state остался новым)."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS, "outbound": "reality-out",
                                              "last_applied_hash": local_state._routing_domains_hash(BASELINE_DOMAINS)}})

    def failing_runner(cmd, timeout):
        if "start" in cmd and "xray" in cmd:
            return {"rc": 1, "out": "", "err": "xray_start_failed", "timeout": False}
        return {"rc": 0, "out": "", "err": "", "timeout": False}

    # state-rollback теперь byte-exact через _atomic_write_text (не save_state). Считаем вызовы:
    # 1=шаг4 config-modify, 2=config-rollback (backup), 3=state-rollback (original_state_text).
    # Падение на 3-м → config откатан (старый), state остаётся НОВЫМ → рассинхрон.
    real_aw = local_state._atomic_write_text
    aw_calls = {"n": 0}

    def flaky_aw(path, text):
        aw_calls["n"] += 1
        if aw_calls["n"] == 3:  # state-rollback после успешного config-rollback
            return False
        return real_aw(path, text)

    monkeypatch.setattr(local_state, "_atomic_write_text", flaky_aw)
    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=failing_runner,
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    err = r.get("err", "")
    assert err.startswith("restart_failed"), err
    # state-rollback провален — ЯВНЫЙ признак в err (config откатан к backup, state остался новым)
    assert "rollback_failed_state_kept_new" in err, (
        f"провал state-rollback замаскирован в err (рассинхрон config↔state): {err}")
    # config-rollback УСПЕШЕН → config == backup (telegram НЕ добавлен)
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    assert "domain:telegram.org" not in cfg["routing"]["rules"][0]["domain"], (
        "config-rollback провален, хотя должен был пройти (state был отдельной ошибкой)")
    # changed=True — durable НЕ равен исходному (state остался новым)
    assert r["changed"] is True


def test_routing_apply_full_rollback_reports_changed_false_on_restart_fail(tmp_path, monkeypatch):
    """Codex P2 round-2: при ПОЛНОМ успешном rollback (config И state откатаны) durable-состояние
    совпадает с исходным → changed=False (не ложно сообщает об изменении). Контракт результата
    точен, даже если CLI сначала смотрит на ok."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS, "outbound": "reality-out",
                                              "last_applied_hash": local_state._routing_domains_hash(BASELINE_DOMAINS)}})

    def failing_runner(cmd, timeout):
        if "start" in cmd and "xray" in cmd:
            return {"rc": 1, "out": "", "err": "xray_start_failed", "timeout": False}
        return {"rc": 0, "out": "", "err": "", "timeout": False}

    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=failing_runner,
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    err = r.get("err", "")
    assert err.startswith("restart_failed"), err
    # ПОЛНЫЙ rollback (config И state) → нет rollback_failed-признаков в err
    assert "rollback_failed" not in err, f"ожидался полный rollback, но err сигнализирует провал: {err}"
    # durable == исходное (config и state откатаны) → changed=False
    assert r["changed"] is False, (
        "changed=True при полном успешном rollback — durable не изменился, контракт лжив")
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    assert "domain:telegram.org" not in cfg["routing"]["rules"][0]["domain"]


def test_routing_apply_full_rollback_restores_legacy_state_byte_exact(tmp_path):
    """Codex round-3 P2: legacy-state БЕЗ секции routing ({\"nodes\":[]}). Шаг-5 promote добавляет
    секцию routing. При restart-fail полный rollback должен восстановить state BYTE-EXACT (без
    routing-секции), а не только перезаписать routing-поля. Раньше state-rollback реконструировал
    routing, оставляя legacy-state мутированным (добавлена секция) → changed=False лжив.

    Воспроизведение: hash-drift guard не сработает (managed=True, но state без last_applied_hash —
    stored_hash пуст, проверка пропускается). promote добавляет routing; rollback восстанавливает
    исходный {\"nodes\":[]} byte-exact."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    # legacy state БЕЗ секции routing — promotes добавит её
    _write(state_p, {"nodes": []})
    original_state_text = state_p.read_text(encoding="utf-8")

    def failing_runner(cmd, timeout):
        if "start" in cmd and "xray" in cmd:
            return {"rc": 1, "out": "", "err": "xray_start_failed", "timeout": False}
        return {"rc": 0, "out": "", "err": "", "timeout": False}

    r = local_state.routing_apply(
        ["telegram.org"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=failing_runner,
        port_checker=_port_checker_settle_then_up(),
    )
    assert r["ok"] is False
    assert r.get("err", "").startswith("restart_failed")
    assert "rollback_failed" not in r.get("err", ""), r
    # КРИТИЧНО: state восстановлен byte-exact — legacy {\"nodes\":[]} без навязанной routing-секции
    assert state_p.read_text(encoding="utf-8") == original_state_text, (
        "state-rollback не восстановил legacy-state byte-exact: навязанная секция routing осталась "
        "(реконструкция полей вместо восстановления raw-снимка)")
    assert r["changed"] is False, "changed=True при полном rollback — durable == исходное"


def test_routing_apply_serializes_concurrent_apply_no_lost_update(tmp_path, monkeypatch):
    """Finding 2 (#139): process-safe flock на xray-config. Два конкурирующих apply (add A, add B)
    под блокировкой СЕРИАЛИЗУЮТСЯ — нет lost-update.

    Воспроизведение race БЕЗ lock: A читает backup (step 3), но ЕЩЁ не записал new config (step 4),
    когда B входит — B читает тот же baseline, полностью отрабатывает (записывает B.example), затем
    A дописывает свой new config (только A.example), затирая B.example → потерян B. Чтобы вскрыть
    именно окно между A.read и A.write, барьер ставим ВНУТРИ первого вызова _atomic_write_text потока
    A (его step-4 modify): A держит lock, ждёт; B заходит и должен БЛОКИРОВАТЬСЯ на flock.
    Без flock B успевает полностью выполниться в этом окне → lost-update."""
    import threading
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS, "outbound": "reality-out",
                                              "last_applied_hash": local_state._routing_domains_hash(BASELINE_DOMAINS)}})

    # Барьер: ПЕРВЫЙ _atomic_write_text (step-4 modify потока A) открывает шлагбаум для B и ждёт
    # release, держа lock. Это воспроизводит окно read→write: A прочитал backup, мутирует, но запись
    # отложена. Без flock B в этом окне успевает полностью прочитать+записать+рестартнуть → lost-update.
    a_write_entered = threading.Event()
    a_release = threading.Event()
    a_done = threading.Event()
    b_lock_attempted = threading.Event()
    real_atomic_write = local_state._atomic_write_text
    real_lock = local_state._routing_config_lock
    write_seen = {"n": 0}

    def observed_lock(path):
        import contextlib

        @contextlib.contextmanager
        def wrapped():
            if threading.current_thread().name == "apply-B":
                b_lock_attempted.set()
            with real_lock(path):
                yield

        return wrapped()

    def barrier_atomic_write(path, text):
        write_seen["n"] += 1
        if write_seen["n"] == 1:  # step-4 modify потока A
            a_write_entered.set()
            a_release.wait(timeout=5.0)  # A держит lock, B пытается войти
        return real_atomic_write(path, text)

    monkeypatch.setattr(local_state, "_atomic_write_text", barrier_atomic_write)
    monkeypatch.setattr(local_state, "_routing_config_lock", observed_lock)

    results = {}
    errors = {}

    def apply(label):
        try:
            results[label] = local_state.routing_apply(
                [f"{label}.example"], action="add", adopt=False,
                config_path=str(xray_p), state_path=state_p,
                runner=_ok_runner([]),
                port_checker=_port_checker_settle_then_up(),
            )
        except Exception as exc:  # noqa: BLE001
            errors[label] = repr(exc)
        finally:
            if label == "A":
                a_done.set()

    th_a = threading.Thread(target=apply, args=("A",), name="apply-A")
    th_b = threading.Thread(target=apply, args=("B",), name="apply-B")

    th_a.start()
    # A заходит, берёт flock, доходит до step-4 modify (a_write_entered). Теперь стартуем B.
    assert a_write_entered.wait(timeout=5.0), "A не дошёл до step-4 modify за отведённое время"
    th_b.start()
    assert b_lock_attempted.wait(timeout=1.0), "B не дошёл до попытки взять routing lock"
    th_b.join(timeout=0.01)
    # B должен БЛОКИРОВАТЬСЯ на flock (A держит lock в step-4) — не завершился и не упал.
    assert not errors, f"apply упал исключением вместо ожидания lock: {errors}"
    assert th_b.is_alive(), (
        "B не заблокировался на flock — concurrent read-modify-write выполнился без сериализации, "
        "пока A держал lock в critical section (lost-update окно не закрыто)")
    # Отпускаем A → step-4 дописывает A.example, затем restart, отпускает lock → B входит,
    # читает свежий config (с A.example) и добавляет B.example. lost-update нет.
    a_release.set()
    th_a.join(timeout=5.0)
    th_b.join(timeout=5.0)
    assert not errors, f"apply упал исключением: {errors}"

    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    domains = cfg["routing"]["rules"][0]["domain"]
    assert "domain:A.example" in domains, f"домен A потерян (lost-update): {domains}"
    assert "domain:B.example" in domains, f"домен B потерян (lost-update): {domains}"


def test_routing_apply_lock_released_after_success(tmp_path):
    """#139: flock обязан отпускаться после успешного apply — иначе следующий (последовательный)
    apply зависнет навечно, что для 24/7 CLI недопустимо. Два последовательных apply без
    перекрытия — оба завершаются за разумное время."""
    xray_p = tmp_path / "xray-config.json"
    state_p = tmp_path / "srouter.local.json"
    _write_xray_routing_config(xray_p, BASELINE_DOMAINS, managed=True)
    _write(state_p, {"nodes": [], "routing": {"active": BASELINE_DOMAINS, "outbound": "reality-out",
                                              "last_applied_hash": local_state._routing_domains_hash(BASELINE_DOMAINS)}})
    r1 = local_state.routing_apply(
        ["A.example"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner([]),
        port_checker=_port_checker_settle_then_up(),
    )
    r2 = local_state.routing_apply(
        ["B.example"], action="add", adopt=False,
        config_path=str(xray_p), state_path=state_p, runner=_ok_runner([]),
        port_checker=_port_checker_settle_then_up(),
    )
    assert r1["ok"] is True and r2["ok"] is True, (r1, r2)
    cfg = json.loads(xray_p.read_text(encoding="utf-8"))
    domains = cfg["routing"]["rules"][0]["domain"]
    assert "domain:A.example" in domains and "domain:B.example" in domains


# ============================ #200: рассинхрон endpoint local.json ↔ xray config ============================
# Единый источник правды: srouter.local.json — canonical state. Но РАБОЧИЙ xray config
# (туда gen_xray_config._vless_outbound пишет resolve_route_ip) может держать реальный VPS-адрес,
# пока local.json остался placeholder'ом (test-IP 203.0.113.x, RFC 5737). В таком окне gen_xray_config
# генерит из local_state.active_node() → `srouter apply` ПЕРЕЗАПИШЕТ рабочий xray config placeholder'ом
# и сломает реально работающий прокси. Эталон read-xray: _read_xray_vless_address / sync_route_ip_from_xray.

def test_is_testnet_placeholder_detects_203():
    """TEST-NET 203.0.113.0/24 (RFC 5737) — документационные адреса, placeholder."""
    assert local_state._is_testnet_placeholder("203.0.113.10")
    assert local_state._is_testnet_placeholder("203.0.113.250")
    # реальный адрес — НЕ placeholder
    assert not local_state._is_testnet_placeholder("85.136.181.198")
    assert not local_state._is_testnet_placeholder("1.1.1.1")
    assert not local_state._is_testnet_placeholder("vps.example.com")


def test_endpoint_xray_sync_ok_when_matching(tmp_path):
    """ТДД #200-1: local.json endpoint == xray address → synced=True (ok)."""
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config(xray_p, "85.136.181.198")
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "85.136.181.198",
                                 "route_ip": "85.136.181.198", "enabled": True}],
                     "active_node": {"name": "sg-1", "pending": None}})
    cmp = local_state.compare_endpoint_with_xray(state_path=state_p, xray_config_path=xray_p)
    assert cmp["synced"] is True
    assert cmp["local"] == "85.136.181.198"
    assert cmp["xray"] == "85.136.181.198"
    assert cmp["placeholder"] is False


def test_endpoint_xray_sync_detects_drift_local_placeholder(tmp_path):
    """ТДД #200-2: local.json placeholder + xray реальный → synced=False, drift, placeholder=True.

    Канон verify-dont-guess: реальный адрес — в xray, doctor/apply должны видеть ЕГО, не placeholder.
    """
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config(xray_p, "85.136.181.198")
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                                 "route_ip": "203.0.113.10", "enabled": True}],
                     "active_node": {"name": "sg-1", "pending": None}})
    cmp = local_state.compare_endpoint_with_xray(state_path=state_p, xray_config_path=xray_p)
    assert cmp["synced"] is False
    assert cmp["local"] == "203.0.113.10"
    assert cmp["xray"] == "85.136.181.198"
    assert cmp["placeholder"] is True  # local — test-IP


def test_endpoint_xray_sync_detects_drift_both_real_mismatch(tmp_path):
    """local реальный + xray реальный, но разные → synced=False, placeholder=False.

    Не placeholder-случай: адреса поменялись вручную в обоих местах. Тоже рассинхрон, но без
    авто-sync (оба «реальные», выбор за пользователем — detect-only, не молчаливый overwrite).
    """
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config(xray_p, "85.136.181.198")
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "93.184.216.34",
                                 "route_ip": "93.184.216.34", "enabled": True}],
                     "active_node": {"name": "sg-1", "pending": None}})
    cmp = local_state.compare_endpoint_with_xray(state_path=state_p, xray_config_path=xray_p)
    assert cmp["synced"] is False
    assert cmp["placeholder"] is False
    assert cmp["local"] == "93.184.216.34"
    assert cmp["xray"] == "85.136.181.198"


def test_endpoint_xray_sync_no_xray_config(tmp_path):
    """xray-конфига нет (нетк/битый) → synced=True (нечего сравнивать), xray=''.

    Канон: при отсутствии xray config local.json — единственный источник, блокировки apply НЕТ.
    Не бросает, не падает на fresh-инсталляции.
    """
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "missing.json"
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                                 "route_ip": "203.0.113.10", "enabled": True}],
                     "active_node": {"name": "sg-1", "pending": None}})
    cmp = local_state.compare_endpoint_with_xray(state_path=state_p, xray_config_path=xray_p)
    assert cmp["synced"] is True  # без xray — нет дрейфа
    assert cmp["xray"] == ""
    assert cmp["local"] == "203.0.113.10"


def test_endpoint_xray_sync_no_active_node(tmp_path):
    """Нет активного узла / нет endpoint_host → synced=True, local=''.

    Без узла не с чем сравнивать; apply на пустом state не блокируется.
    """
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config(xray_p, "85.136.181.198")
    _write(state_p, {"nodes": [], "active_node": {"name": None, "pending": None}})
    cmp = local_state.compare_endpoint_with_xray(state_path=state_p, xray_config_path=xray_p)
    assert cmp["synced"] is True
    assert cmp["local"] == ""


def test_endpoint_xray_sync_recognizes_adopt_mode_outbound_tag(tmp_path):
    """#136/#200: hybrid-adopt режим (routing.outbound != "active") — read по ПРАВИЛЬНОМУ тегу.

    Реальный сценарий (verify-dont-guess, воспроизведено на живой машине): пользователь усыновил
    (`srouter routing add-domain --adopt`) СТОРОННИЙ/руками настроенный xray-config через #136
    hybrid-adopt — там outbound называется не "active" (gen_xray_config-контракт #200), а как
    задано в DEFAULT_ROUTING_OUTBOUND ("reality-out") или другим именем, записанным в
    state["routing"]["outbound"]. read_xray_active_address ранее ВСЕГДА искала tag=="active" —
    в adopt-режиме такого тега никогда нет → xray_status="no_active" даже когда config полностью
    валиден и реально работает. compare_endpoint_with_xray обязана учитывать
    state["routing"]["outbound"], если он задан, вместо жёстко "active".
    """
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    xray_p.write_text(json.dumps({
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "reality-out", "protocol": "vless",
             "settings": {"vnext": [{"address": "85.136.181.198", "port": 443}]}},
        ]
    }), encoding="utf-8")
    _write(state_p, {
        "nodes": [{"name": "sg-1", "endpoint_host": "85.136.181.198",
                   "route_ip": "85.136.181.198", "enabled": True}],
        "active_node": {"name": "sg-1", "pending": None},
        "routing": {"outbound": "reality-out", "active": ["domain:example.com"]},
    })
    cmp = local_state.compare_endpoint_with_xray(state_path=state_p, xray_config_path=xray_p)
    assert cmp["xray_status"] == "ok", cmp
    assert cmp["xray"] == "85.136.181.198", cmp
    assert cmp["synced"] is True, cmp


def test_sync_endpoint_from_xray_recognizes_adopt_mode_outbound_tag(tmp_path):
    """#136/#200: sync_endpoint_from_xray в adopt-режиме должна читать по routing.outbound, не "active".

    compare_endpoint_with_xray уже учитывает routing["outbound"] (см. test_endpoint_xray_sync_
    recognizes_adopt_mode_outbound_tag), но sync_endpoint_from_xray независимо вызывает
    read_xray_active_address без tag → жёстко ищет "active". В adopt-режиме такого тега нет
    (реальный тег — "reality-out" из routing.outbound) → sync молча отказывает (ok=False), хотя
    compare/doctor уже видят рассинхрон и предлагают sync как fix. detect и fix обязаны
    соглашаться про тег (Codex review PR #313).
    """
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    xray_p.write_text(json.dumps({
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "reality-out", "protocol": "vless",
             "settings": {"vnext": [{"address": "85.136.181.198", "port": 443}]}},
        ]
    }), encoding="utf-8")
    _write(state_p, {
        "nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                   "route_ip": "203.0.113.10", "enabled": True}],
        "active_node": {"name": "sg-1", "pending": None},
        "routing": {"outbound": "reality-out", "active": ["domain:example.com"]},
    })
    r = local_state.sync_endpoint_from_xray(xray_config_path=xray_p, path=state_p)
    assert r["ok"] is True, r
    assert r["endpoint"] == "85.136.181.198", r
    node = local_state.get_node("sg-1", path=state_p)
    assert node["endpoint_host"] == "85.136.181.198"


def test_sync_endpoint_from_xray_imports_real_into_placeholder(tmp_path):
    """ТДД #200-3: srouter sync импортит реальный address из xray в local.json endpoint_host.

    Только когда local — placeholder: единый источник правды = local.json canonical, но реальный
    рабочий адрес — в xray (вписан вручную / старая генерация). sync делает local.json правдивым.
    """
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config(xray_p, "85.136.181.198")
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                                 "route_ip": "203.0.113.10", "enabled": True}],
                     "active_node": {"name": "sg-1", "pending": None}})
    r = local_state.sync_endpoint_from_xray(xray_config_path=xray_p, path=state_p)
    assert r["ok"] is True
    assert r["endpoint"] == "85.136.181.198"
    node = local_state.get_node("sg-1", path=state_p)
    assert node["endpoint_host"] == "85.136.181.198"  # local.json теперь правдив
    assert node["route_ip"] == "85.136.181.198"  # route_ip синхронно (resolve == endpoint для IP)


def test_sync_endpoint_from_xray_noop_when_already_synced(tmp_path):
    """local уже = xray → ok, changed=False (idempotent, state не тронут)."""
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config(xray_p, "85.136.181.198")
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "85.136.181.198",
                                 "route_ip": "85.136.181.198", "enabled": True}],
                     "active_node": {"name": "sg-1", "pending": None}})
    r = local_state.sync_endpoint_from_xray(xray_config_path=xray_p, path=state_p)
    assert r["ok"] is True
    assert r.get("changed") is False


def test_sync_endpoint_from_xray_refuses_when_local_real_mismatch(tmp_path):
    """local реальный (НЕ placeholder), xray другой реальный → ok=False (НЕ авто-overwrite).

    Оба «настоящие» адреса → это выбор пользователя, sync не подменяет молча. Detect-only.
    Канон privileged-boundary / no-hidden-magic: не угадываем, какой «правильнее».
    """
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config(xray_p, "85.136.181.198")
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "93.184.216.34",
                                 "route_ip": "93.184.216.34", "enabled": True}],
                     "active_node": {"name": "sg-1", "pending": None}})
    r = local_state.sync_endpoint_from_xray(xray_config_path=xray_p, path=state_p)
    assert r["ok"] is False
    # local.json НЕ тронут
    assert local_state.get_node("sg-1", path=state_p)["endpoint_host"] == "93.184.216.34"


def test_sync_endpoint_from_xray_no_xray_or_node(tmp_path):
    """xray-конфига нет / узла нет → ok=False (fail-soft), state не тронут. Не бросает."""
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "missing.json"
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                                 "route_ip": "203.0.113.10", "enabled": True}],
                     "active_node": {"name": "sg-1", "pending": None}})
    assert local_state.sync_endpoint_from_xray(xray_config_path=xray_p, path=state_p)["ok"] is False
    assert local_state.get_node("sg-1", path=state_p)["endpoint_host"] == "203.0.113.10"


# ============================ cycle-review round 1: regression на эксплуатируемые дыры ============================
# Codex adversarial-review (terra/high) + /review нашли 3 FIX. Тесты писались ДО фиксов (ТДД).

def _write_xray_config_with_probes(p, active_address, probe_address="1.1.1.1"):
    """Рабочий xray-config в РЕАЛЬНОМ порядке gen_xray_config: probe-out-* vless ПЕРЕД tag=active.

    gen_xray_config.generate_config (line 308 vs 325) эмиттит probe-outbound'ы ДО active → первый
    protocol==vless в outbounds = probe-узел, НЕ active. Reader обязан выбирать по tag=active.
    """
    p.write_text(json.dumps({"outbounds": [
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "probe-out-sg-1", "protocol": "vless",
         "settings": {"vnext": [{"address": probe_address, "port": 443}]}},
        {"tag": "active", "protocol": "vless",
         "settings": {"vnext": [{"address": active_address, "port": 443}]}},
    ]}), encoding="utf-8")


def test_read_xray_active_address_prefers_flat_settings(tmp_path):
    path = tmp_path / "config.json"
    settings = {"address": "192.0.2.1", "vnext": [{"address": "192.0.2.2"}]}
    _write_state(path, {"outbounds": [{"tag": "active", "settings": settings}]})
    assert local_state.read_xray_active_address(path) == {"status": "ok", "address": "192.0.2.1"}


def test_read_xray_vless_address_selects_active_not_probe(tmp_path):
    """FIX#1 (Codex critical 0.98): reader берёт tag=active, не первый vless (probe-out-*).

    gen_xray_config кладёт probe-out-* перед active → первый vless = probe-узел (чужой endpoint).
    Без фикса compare/sync/guard работали бы с endpoint probe-узла, не active → sync импортил бы
    чужой endpoint в active-узел. EMPIRICALLY CONFIRMED до фикса: возвращал 1.1.1.1, не active.
    """
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config_with_probes(xray_p, active_address="85.136.181.198", probe_address="1.1.1.1")
    addr = local_state._read_xray_vless_address(str(xray_p))
    assert addr == "85.136.181.198", f"должен вернуть active-endpoint, не probe; got {addr}"


def test_read_xray_vless_address_absent_vs_unreadable(tmp_path):
    """FIX#2 (Codex critical 0.94): различить absent (fresh install) от unreadable/malformed.

    _read_xray_vless_address раньше возвращал '' для обоих → apply-гард считал битый существующий
    config fresh-install'ом → fail-open (перезапись рабочего config). Теперь: absent → '', а
    unreadable/malformed → поднимается/маркируется отдельно, чтобы apply мог fail-closed.
    """
    # absent (fresh install) — читается как None/absent
    missing = tmp_path / "absent.json"
    assert local_state._read_xray_vless_address(str(missing)) == ""  # absent = fresh install = ok-пропуск

    # malformed existing (битый JSON, но файл СУЩЕСТВУЕТ) — НЕ fresh install, должен маркироваться
    malformed = tmp_path / "malformed.json"
    malformed.write_text("{ not valid json", encoding="utf-8")
    status = local_state.read_xray_active_address(str(malformed))
    assert status["status"] == "unreadable", f"битый существующий config — unreadable, не absent; got {status}"
    assert status["address"] == ""

    # existing но без vless-outbound (structurally valid, нет active) — тоже НЕ fresh install
    no_vless = tmp_path / "no_vless.json"
    no_vless.write_text(json.dumps({"outbounds": [{"tag": "direct", "protocol": "freedom"}]}), encoding="utf-8")
    status2 = local_state.read_xray_active_address(str(no_vless))
    assert status2["status"] in ("no_active", "unreadable"), f"без vless — не absent; got {status2}"

    # valid active — address
    valid = tmp_path / "valid.json"
    _write_xray_config_with_probes(valid, active_address="85.136.181.198")
    status3 = local_state.read_xray_active_address(str(valid))
    assert status3["status"] == "ok"
    assert status3["address"] == "85.136.181.198"


def test_compare_endpoint_marks_unreadable_xray_not_synced(tmp_path):
    """FIX#2 (интеграция): compare не должен считать unreadable xray 'synced' (fresh install).

    Битый существующий config + placeholder local → раньше synced=True → apply-гард пропускал →
    перезапись + restart = outage. Теперь compare должен сигнализировать, что xray unreadable,
    чтобы apply-гард мог fail-closed (block без --force).
    """
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "malformed.json"
    xray_p.write_text("{ not valid json", encoding="utf-8")
    _write(state_p, {"nodes": [{"name": "sg-1", "endpoint_host": "203.0.113.10",
                                 "route_ip": "203.0.113.10", "enabled": True}],
                     "active_node": {"name": "sg-1", "pending": None}})
    cmp = local_state.compare_endpoint_with_xray(state_path=state_p, xray_config_path=xray_p)
    # unreadable existing ≠ fresh install → НЕ synced (apply должен иметь шанс fail-closed)
    assert cmp["synced"] is False, "битый существующий xray — не fresh-install-synced"
    assert cmp["xray_status"] == "unreadable", cmp


def test_sync_endpoint_writes_to_active_node_not_disabled(tmp_path):
    """FIX#3 (/review medium): sync пишет в узел, что active_node() считает активным.

    active_node.name='disabled' (disabled-узел) + enabled-узел 'enabled-1': active_node() берёт
    enabled-1 (fallback). sync ДО фикса находил 'disabled' по имени и писал endpoint в него →
    enabled-1 оставался placeholder → apply всё ещё blocked → бесконечный цикл. EMPIRICALLY CONFIRMED.
    Теперь sync пишет в тот же узел, что compare/apply читают (active_node()).
    """
    state_p = tmp_path / "srouter.local.json"
    xray_p = tmp_path / "xray-config.json"
    _write_xray_config_with_probes(xray_p, active_address="85.136.181.198")
    _write(state_p, {"nodes": [{"name": "disabled", "endpoint_host": "203.0.113.10",
                                 "enabled": False},
                                {"name": "enabled-1", "endpoint_host": "203.0.113.20",
                                 "route_ip": "203.0.113.20", "enabled": True}],
                     "active_node": {"name": "disabled", "pending": None}})
    r = local_state.sync_endpoint_from_xray(xray_config_path=xray_p, path=state_p)
    assert r["ok"] is True, r
    # active_node() считает активным enabled-1 → его endpoint должен обновиться
    assert local_state.get_node("enabled-1", path=state_p)["endpoint_host"] == "85.136.181.198"
    # disabled-узел НЕ тронут (он не активный по active_node() семантике)
    assert local_state.get_node("disabled", path=state_p)["endpoint_host"] == "203.0.113.10"
    # compare теперь видит синхрон (active = enabled-1 = 85.136.181.198 == xray)
    cmp = local_state.compare_endpoint_with_xray(state_path=state_p, xray_config_path=xray_p)
    assert cmp["synced"] is True, cmp


# ============================ metrics_targets: мульти-таргет проба (2026-09-29) ============================

def test_default_state_has_metrics_targets():
    """Дефолтный список целей metrics-пробы: только зарубежные (через туннель).
    #396: baidu уехал в metrics_direct_targets — domestic в tunnel-классе мерял
    не то (прокси-стек вместо локальной сети)."""
    probes = local_state._DEFAULT_STATE["probes"]
    targets = probes["metrics_targets"]
    assert isinstance(targets, list) and len(targets) >= 7
    assert all(isinstance(u, str) and u.startswith("https://") for u in targets)
    assert all("baidu" not in u for u in targets), "domestic — только в direct-классе"
    assert any("anthropic" in u for u in targets), "канареечная серия остаётся в списке"
    direct = probes["metrics_direct_targets"]
    assert any("baidu" in u for u in direct), "китайский эталон меряется напрямую"
    assert any("github" in u for u in direct), "github в обоих классах — A/B оверхеда туннеля"
    assert "cloudflare" in probes["metrics_bulk_target"], "bulk — объёмная передача через туннель"


def test_normalize_http_targets_drops_junk_keeps_order():
    raw = ["https://github.com/", "ftp://x", 42, None, "https://discord.com/"]
    assert local_state.normalize_http_targets(raw, []) == \
        ["https://github.com/", "https://discord.com/"]


def test_normalize_http_targets_drops_scheme_without_host():
    """URL без хоста ("https://", "https:///path") отбрасывается: иначе в событие уходит
    target=None, а канареечные фильтры серий трактуют None как «legacy канарейка» —
    connection-fail мёртвой цели читались бы как фейлы канарейки (cycle-review PR #378)."""
    assert local_state.normalize_http_targets(["https://", "https:///path"], []) == []
    assert local_state.normalize_http_targets(
        ["https://", "https://ok.example/"], []) == ["https://ok.example/"]


def test_normalize_http_targets_empty_falls_back_to_filtered_default():
    fallback = ["https://a.com/", "junk", 7]
    assert local_state.normalize_http_targets([], fallback) == ["https://a.com/"]
    assert local_state.normalize_http_targets(None, fallback) == ["https://a.com/"]
    assert local_state.normalize_http_targets("мусор", fallback) == ["https://a.com/"]
    # и fallback целиком мусорный → пустой список (не падаем)
    assert local_state.normalize_http_targets([], ["nope"]) == []


# ============================ github-direct: три списка (эксперимент, 2026-10-11) ============================
# Инцидент: туннель флапает окнами → github умирает → агенты крутят настройки.
# github — единственный сайт с двумя путями (туннель/напрямую); Claude — только туннель
# (никогда не флипается); остальные — только туннель, не трогаем.
_GH_GITHUB = ["domain:github.com", "domain:githubusercontent.com", "domain:ghcr.io"]
_GH_ANTHROPIC = ["domain:anthropic.com", "domain:claude.ai"]
_GH_OTHER = ["domain:youtube.com", "domain:openai.com"]


def _gh_state(domains, ips=None):
    """state с актуальным hash под ДО-разделения состав (как на живой машине)."""
    from local_state_routing import _routing_domains_hash
    return {"schema_version": 1,
            "routing": {"outbound": "reality-out", "active": list(domains),
                        "active_ips": list(ips or []),
                        "last_applied_hash": _routing_domains_hash(domains, ips)}}


def test_github_direct_on_splits_rules_and_flips(tmp_path):
    from local_state_routing import _routing_domains_hash

    domains = _GH_ANTHROPIC + _GH_GITHUB + _GH_OTHER
    cfg_p = tmp_path / "config.json"
    _write_xray_routing_config(cfg_p, domains, managed=True, ips_only_rule=["203.0.113.9"])
    state_p = tmp_path / "srouter.local.json"
    _write_state(state_p, _gh_state(domains, ["203.0.113.9"]))
    calls = []

    out = local_state_routing.github_direct(
        "on", config_path=cfg_p, state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up())

    assert out["ok"] is True, out
    assert out["changed"] is True
    rules = json.loads(cfg_p.read_text(encoding="utf-8"))["routing"]["rules"]
    strict = [r for r in rules if r.get("_srouter_strict")]
    github = [r for r in rules if r.get("_srouter_github")]
    managed = [r for r in rules if r.get("_srouter_managed")]
    assert len(strict) == 1 and len(github) == 1 and len(managed) == 1
    assert set(strict[0]["domain"]) == set(_GH_ANTHROPIC), "Claude — в strict"
    assert strict[0]["outboundTag"] == "reality-out", "Claude — никогда не флипается"
    assert set(github[0]["domain"]) == set(_GH_GITHUB)
    assert github[0]["outboundTag"] == "direct", "on → github напрямую"
    assert set(managed[0]["domain"]) == set(_GH_OTHER), "остальные — не тронуты"
    assert managed[0]["outboundTag"] == "reality-out"
    idx = [rules.index(r) for r in (strict[0], github[0], managed[0])]
    assert idx == sorted(idx), "strict и github раньше managed"
    assert "ip" not in managed[0], "managed domain-only — split не возвращает ip"
    ip_rule = [r for r in rules if r.get("_srouter_managed_ips")]
    assert len(ip_rule) == 1 and ip_rule[0]["ip"] == ["203.0.113.9"], "ip-правило не тронуто"
    assert any("xray" in " ".join(c) for c in calls), "рестарт зван"
    # state-hash обновлён под rest-состав + ip-правило → следующий routing_apply не умрёт по drift
    st = json.loads(state_p.read_text(encoding="utf-8"))
    assert st["routing"]["last_applied_hash"] == _routing_domains_hash(
        sorted(_GH_OTHER), ["203.0.113.9"])


def test_github_direct_off_returns_github_to_tunnel(tmp_path):
    domains = _GH_ANTHROPIC + _GH_GITHUB + _GH_OTHER
    cfg_p = tmp_path / "config.json"
    _write_xray_routing_config(cfg_p, domains, managed=True)
    state_p = tmp_path / "srouter.local.json"
    _write_state(state_p, _gh_state(domains))
    calls = []
    local_state_routing.github_direct(
        "on", config_path=cfg_p, state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up())

    out = local_state_routing.github_direct(
        "off", config_path=cfg_p, state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up())

    assert out["ok"] is True and out["changed"] is True
    rules = json.loads(cfg_p.read_text(encoding="utf-8"))["routing"]["rules"]
    github = [r for r in rules if r.get("_srouter_github")][0]
    assert github["outboundTag"] == "reality-out", "off → github снова в туннель"
    strict = [r for r in rules if r.get("_srouter_strict")][0]
    assert strict["outboundTag"] == "reality-out", "strict не флипается ни при каком action"


def test_github_direct_status_readonly(tmp_path):
    domains = _GH_ANTHROPIC + _GH_GITHUB + _GH_OTHER
    cfg_p = tmp_path / "config.json"
    _write_xray_routing_config(cfg_p, domains, managed=True)
    before = cfg_p.read_bytes()

    pre = local_state_routing.github_direct_status(config_path=cfg_p)
    assert pre == {"ok": True, "split": False, "direct": False}
    local_state_routing.github_direct(
        "on", config_path=cfg_p, state_path=tmp_path / "srouter.local.json",
        runner=_ok_runner([]), port_checker=_port_checker_settle_then_up())
    on = local_state_routing.github_direct_status(config_path=cfg_p)

    assert on == {"ok": True, "split": True, "direct": True}
    assert cfg_p.read_bytes() != before
    status_again = local_state_routing.github_direct_status(config_path=cfg_p)
    assert status_again == on, "status — read-only, состояние не меняет"


def test_github_direct_on_twice_is_noop_without_restart(tmp_path):
    domains = _GH_GITHUB + _GH_OTHER
    cfg_p = tmp_path / "config.json"
    _write_xray_routing_config(cfg_p, domains, managed=True)
    state_p = tmp_path / "srouter.local.json"
    _write_state(state_p, _gh_state(domains))
    local_state_routing.github_direct(
        "on", config_path=cfg_p, state_path=state_p, runner=_ok_runner([]),
        port_checker=_port_checker_settle_then_up())
    before = cfg_p.read_bytes()
    calls = []

    out = local_state_routing.github_direct(
        "on", config_path=cfg_p, state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up())

    assert out["ok"] is True and out["changed"] is False, out
    assert cfg_p.read_bytes() == before
    assert calls == [], "no-op — рестарт не зван"


def test_github_direct_rollback_on_restart_failure(tmp_path, monkeypatch):
    import install_lib

    domains = _GH_ANTHROPIC + _GH_GITHUB + _GH_OTHER
    cfg_p = tmp_path / "config.json"
    _write_xray_routing_config(cfg_p, domains, managed=True, ips=["203.0.113.9"])
    state_p = tmp_path / "srouter.local.json"
    _write_state(state_p, _gh_state(domains, ["203.0.113.9"]))
    before_cfg = cfg_p.read_bytes()
    restart_calls = []

    def fake_restart(name, runner, *, port_checker=None):
        restart_calls.append(name)
        if len(restart_calls) == 1:
            return {"rc": 1, "out": "", "err": "xray_port_not_up", "timeout": False}
        return {"rc": 0, "out": "", "err": "", "timeout": False}

    monkeypatch.setattr(install_lib, "_restart_component", fake_restart)

    out = local_state_routing.github_direct(
        "on", config_path=cfg_p, state_path=state_p, runner=_ok_runner([]),
        port_checker=None)

    assert out["ok"] is False
    assert out["step"] == "restart"
    assert out["err"].startswith("restart_failed:"), out
    assert cfg_p.read_bytes() == before_cfg, "конфиг откачен byte-exact"
    assert len(restart_calls) == 2, "recovery-рестарт старым конфигом зван"


def test_github_direct_refuses_without_managed_rule(tmp_path):
    cfg_p = tmp_path / "config.json"
    _write_xray_routing_config(cfg_p, _GH_GITHUB + _GH_OTHER, managed=False)
    before = cfg_p.read_bytes()
    calls = []

    out = local_state_routing.github_direct(
        "on", config_path=cfg_p, state_path=tmp_path / "srouter.local.json",
        runner=_ok_runner(calls), port_checker=None)

    assert out["ok"] is False
    assert out["err"] == "adopt_needed", out
    assert cfg_p.read_bytes() == before
    assert calls == []


def test_routing_apply_after_github_direct_has_no_drift(tmp_path):
    """Split обновляет state-hash под rest-состав → следующий add-domain уходит в
    managed-правило без hash_drift отказа."""
    domains = _GH_ANTHROPIC + _GH_GITHUB + _GH_OTHER
    cfg_p = tmp_path / "config.json"
    _write_xray_routing_config(cfg_p, domains, managed=True)
    state_p = tmp_path / "srouter.local.json"
    _write_state(state_p, _gh_state(domains))
    local_state_routing.github_direct(
        "on", config_path=cfg_p, state_path=state_p, runner=_ok_runner([]),
        port_checker=_port_checker_settle_then_up())
    calls = []

    out = local_state_routing.routing_apply(
        ["domain:new.example"], action="add", adopt=False, outbound="reality-out",
        config_path=cfg_p, state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up())

    assert out["ok"] is True, out
    rules = json.loads(cfg_p.read_text(encoding="utf-8"))["routing"]["rules"]
    managed = [r for r in rules if r.get("_srouter_managed")][0]
    assert "domain:new.example" in managed["domain"], "новый домен — в managed-правило"


def test_github_direct_split_hash_reads_ip_rule(tmp_path):
    """Split при канонической форме (ip в отдельном правиле): hash-миграция читает ip-состав
    из ip-правила (НЕ из managed, где его после фикса нет) — иначе первый post-split
    routing_apply умрёт по drift (прецедент-комментарий в _github_direct_locked)."""
    from local_state_routing import _routing_domains_hash

    domains = _GH_ANTHROPIC + _GH_GITHUB + _GH_OTHER
    cfg_p = tmp_path / "config.json"
    _write_xray_routing_config(cfg_p, domains, managed=True, ips_only_rule=["203.0.113.9"])
    state_p = tmp_path / "srouter.local.json"
    _write_state(state_p, _gh_state(domains, ["203.0.113.9"]))
    calls = []

    out = local_state_routing.github_direct(
        "on", config_path=cfg_p, state_path=state_p, runner=_ok_runner(calls),
        port_checker=_port_checker_settle_then_up())

    assert out["ok"] is True, out
    rules = json.loads(cfg_p.read_text(encoding="utf-8"))["routing"]["rules"]
    managed = [r for r in rules if r.get("_srouter_managed")][0]
    assert "ip" not in managed, "managed domain-only — split не возвращает ip в managed"
    ip_rule = [r for r in rules if r.get("_srouter_managed_ips")]
    assert len(ip_rule) == 1 and ip_rule[0]["ip"] == ["203.0.113.9"], "ip-правило не тронуто"
    st = json.loads(state_p.read_text(encoding="utf-8"))
    assert st["routing"]["last_applied_hash"] == _routing_domains_hash(
        sorted(managed["domain"]), ["203.0.113.9"]), "hash из rest-состава + ip-правила"
