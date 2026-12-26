"""#522. All curl output, time, network and notifications are synthetic."""
from types import SimpleNamespace

import pytest

import dashboard
import dashboard_routes
import health
import metrics_store
import srouter


@pytest.fixture
def lab(monkeypatch, tmp_path):
    probes = {"metrics_min_mbps": 2, "metrics_bulk_target": "https://fixture.invalid/blob"}
    state = {"probes": probes, "nodes": [
        {"name": name, "enabled": True, "endpoint_host": name + ".invalid",
         "probe": {"socks_port": 30001 + i}} for i, name in enumerate(("a", "b"))]}
    clock = [1700000000]
    calls, notes = [], []
    monkeypatch.setattr(health, "time", SimpleNamespace(time=lambda: clock[0]))
    monkeypatch.setattr(health.local_state, "load_state", lambda path=None: state)
    for name in ("WATCHDOG_METRICS_STATE", "WATCHDOG_STATE", "WATCHDOG_STATUS_LOG"):
        monkeypatch.setattr(health, name, tmp_path / name)
    monkeypatch.setattr(metrics_store, "METRICS_LOG", tmp_path / "events")
    monkeypatch.setattr(health.diag_netprobe, "current_net", lambda: "fixture")
    monkeypatch.setattr(health, "_direct_up", lambda **kw: (True, "", []))
    monkeypatch.setattr(health, "_notify", lambda msg, *args: notes.append(msg))
    monkeypatch.setattr(health, "_record_watchdog_lifecycle", lambda: None)
    monkeypatch.setattr(health, "check_all", lambda **kw: {
        "status": "ok", "checks": [{"id": "tunnel", "name": "tunnel", "ok": True,
                                    "timing": {"status": "ok", "total_ms": 50}}]})
    monkeypatch.setattr(dashboard_routes, "_metrics_cache", dict(key=None, at=0, payload=None))
    monkeypatch.setattr(dashboard_routes.proxy_errors, "probe_error_rate",
                        lambda **kw: {"status": "disabled"})

    def tick(seconds=4, size=262144, rc=0, step=60):
        clock[0] += step

        def run(cmd, timeout):
            assert cmd[-1] == probes["metrics_bulk_target"]
            assert cmd[cmd.index("--max-filesize") + 1] == "262144"
            proxy = cmd[cmd.index("-x") + 1]
            calls.append(proxy)
            duration = seconds if proxy in (health._PROXY, "socks5h://127.0.0.1:30001") else .5
            return dict(out=f"200 .01 .10 .20 {duration} {size} 50000 .002",
                        rc=rc, timeout=False, err="")

        monkeypatch.setattr(health.sys_probe, "run", run)
        assert health.cmd_watchdog() == 0
        return health.cached_throughput()

    return SimpleNamespace(tick=tick, calls=calls, notes=notes, clock=clock, probes=probes, state=state)


def test_http_ok_but_slow_doctor_and_dashboard(lab, capsys):
    for _ in range(3):
        lab.tick()
    assert lab.calls == [health._PROXY] * 3
    assert len(lab.notes) == 1
    assert srouter.main(["doctor"]) == 0
    output = capsys.readouterr().out
    assert "HTTP 200 ok" in output and "⚠ деградация" in output
    response = dashboard.app.test_client().get("/api/metrics/tunnel")
    row = response.get_json()["throughput"]["rows"][0]
    assert row["degraded"] and row["trend"] == [.5243] * 3
    assert row["last"]["body_ms"] == 3800
    assert row["last"]["dns_ms"] == 2 and row["last"]["connect_ms"] == 8
    assert row["last"]["tls_ms"] == 90 and row["last"]["ttfb_ms"] == 100
    assert lab.tick(1)["rows"][0]["degraded"]  # above floor but within hysteresis
    assert lab.tick(.5)["rows"][0]["degraded"]
    assert not lab.tick(.5)["rows"][0]["degraded"]
    assert len(lab.notes) == 2 and "восстановилась" in lab.notes[-1]


def test_stalls_incomplete_and_gap(lab):
    lab.tick(15, 12345, 28)
    lab.tick(.5)
    row = lab.tick(15, 12345, 28)["rows"][0]
    assert row["degraded"] and row["trend"] == [None, 4.1943, None]
    assert row["last"]["status"] == "stalled" and row["last"]["bytes"] == 12345
    assert lab.tick(1, 250000)["rows"][0]["last"]["status"] == "incomplete"
    lab.clock[0] += 200
    assert health.cached_throughput()["rows"][0]["stale"]
    assert lab.tick(15, 0, 28)["rows"][0]["last"]["status"] == "timeout"
    assert len(lab.notes) == 1


def test_comparison_budget_and_recommendation(lab):
    lab.probes.update(metrics_compare_inlets=True, metrics_compare_direct=True)
    for _ in range(36):
        result = lab.tick()
    assert len(lab.calls) == 36 + 8
    assert lab.calls.count("") == 2
    assert result["recommendation"] is None  # active probe has only two samples
    for _ in range(10):
        result = lab.tick()
    assert result["recommendation"] == "b"
    assert len(result["rows"]) == 5
    assert all(len(row["trend"]) <= 5 for row in result["rows"])
    assert lab.tick(step=4000)["recommendation"] is None
    lab.state["active_node"] = {"name": "b"}
    assert len(lab.tick()["rows"]) == 1


def test_no_implicit_floor_or_extra_downloads(lab):
    lab.probes.clear()
    lab.probes.update(metrics_bulk_target="https://fixture.invalid/blob",
                      metrics_compare_direct="false", metrics_min_mbps="nan")
    for _ in range(4):
        result = lab.tick()
    assert not lab.notes and not result["floor"] and len(lab.calls) == 4
    lab.probes["metrics_bulk_bytes"] = 10**8
    assert health._metrics_probe_options()["bulk_bytes"] == 1048576
