"""Ограниченное окно синтетических загрузок watchdog, отдельно от доступности."""
import hashlib
import math
from statistics import median


def options(raw):
    try:
        floor = float(raw.get("metrics_min_mbps", 0))
    except (ValueError, TypeError, OverflowError):
        floor = 0
    return {
        "floor": floor if math.isfinite(floor) and floor > 0 else 0,
        "compare": raw.get("metrics_compare_inlets") is True,
        "direct": raw.get("metrics_compare_direct") is True,
    }


def _sample(timing, now, expected):
    size = timing.get("bytes_dl")
    total = timing.get("total_ms")
    first = timing.get("first_ms")
    body = total - first if total and first and total > first else None
    status = timing["status"]
    if status == "ok" and timing.get("code") not in ("200", "206"):
        status = "http-error"
    if status in ("ok", "connection-failed") and timing.get("rc") == 0 and size != expected:
        status = "incomplete"
    # end-to-end goodput includes setup. Keep post-first-byte rate separate.
    tcp = timing.get("connect_ms")
    dns = timing.get("dns_ms")
    if tcp is not None and dns is not None:
        tcp = max(0, tcp - dns)
    return dict(ts=now, connect_ms=tcp, status=status, code=timing.get("code"), bytes=size,
                mbps=round(size * .008 / total, 4) if size and total else None,
                body_mbps=round(size * .008 / body, 4) if size and body else None,
                body_ms=body, **{k: timing.get(k) for k in
                                 ("dns_ms", "tls_ms", "ttfb_ms", "total_ms")})


def _add(row, sample, floor, ttl):
    history = row.get("samples", [])
    if history and not 0 <= sample["ts"] - history[-1]["ts"] <= ttl:
        row.clear()
        history = []
    history = row["samples"] = history[-4:] + [sample]
    row["ttl"] = ttl
    if not floor:
        return
    was = row.get("degraded", False)
    last = history[-3:]

    def poor(s):
        if s["status"] in ("stalled", "reset", "incomplete"):
            return bool(s["bytes"]) and s["code"] in ("200", "206")
        return s["status"] == "ok" and s["mbps"] is not None and s["mbps"] < floor

    if len(last) == 3 and sum(map(poor, last)) >= 2 and poor(sample):
        row["degraded"] = True
    elif len(last) >= 2 and all(s["status"] == "ok" and (s["mbps"] or 0) >= floor * 1.2
                                for s in last[-2:]):
        row["degraded"] = False
    if was != row.get("degraded", False):
        return "Скорость загрузки через HTTP-мост восстановилась" if was else "Низкая скорость загрузки через HTTP-мост"


def record(state, timing, *, now, net, opts, active, nodes, socks_port, probe):
    """Reuse the bridge tick. At most one extra sequential transfer per five minutes."""
    policy = opts["throughput"]
    paths = {}
    if policy["compare"]:
        paths["SOCKS"] = socks_port
        for node in nodes:
            config = node.get("probe")
            port = config.get("socks_port") if isinstance(config, dict) else None
            if type(port) is int and 0 < port <= 65535 and port not in paths.values():
                paths["probe " + node["name"]] = port
    if policy["direct"]:
        paths["direct"] = None
    url = opts["metrics_bulk_target"]
    expected = opts["bulk_bytes"]
    # Don't persist URL parameters or network identifiers in the sidecar.
    context = hashlib.sha256(repr((net, active, url, expected, policy, paths)).encode()).hexdigest()
    data = state.get("throughput")
    if not isinstance(data, dict) or data.get("context") != context:
        data = state["throughput"] = dict(context=context, active=active, floor=policy["floor"],
                                         expected=expected, rows={})
    rows = data["rows"]
    interval = opts["interval_sec"]
    message = _add(rows.setdefault("HTTP", {}), _sample(timing, now, expected),
                   policy["floor"], 3 * interval)
    if paths and now - state.get("last_comparison", -300) >= 300:
        label = min(paths, key=lambda k: rows[k]["samples"][-1]["ts"] if k in rows else -1)
        port = paths[label]
        proxy = f"socks5h://127.0.0.1:{port}" if port else ""
        extra = probe(url=url, expected_bytes=expected, proxy=proxy)
        state["last_comparison"] = now
        ttl = 2 * len(paths) * (300 + interval)
        _add(rows.setdefault(label, {}), _sample(extra, now, expected), policy["floor"], ttl)
    return message


def report(data, now):
    if not data:
        return {}
    rows = []
    candidates = []
    for label, row in data["rows"].items():
        history = row["samples"]
        last = history[-1]
        age = int(now - last["ts"])
        stale = age < 0 or age > row["ttl"]
        rates = [s["mbps"] if s["status"] == "ok" else None for s in history]
        valid = [r for r in rates if r is not None]
        mid = median(valid) if valid else None
        degraded = row.get("degraded", False) and not stale
        rows.append(dict(label=label, age_sec=age, stale=stale, degraded=degraded,
                         median_mbps=mid, trend=rates, last=last))
        if (label.startswith("probe ") and label[6:] != data["active"] and not stale
                and not degraded and len(rates) >= 2 and data["floor"]
                and all((v or 0) >= 1.2 * data["floor"] for v in rates[-2:])):
            candidates.append((min(rates[-2:]), label[6:]))
    # A slow bridge alone is no reason to switch away from a fast active node.
    slow = {r["label"] for r in rows if r["degraded"]}
    active_probe = "probe " + (data["active"] or "")
    suggest = max(candidates)[1] if candidates and {"HTTP", active_probe} <= slow else None
    return dict(active=data["active"], floor=data["floor"], expected=data["expected"],
                  rows=rows, recommendation=suggest)


def lines(report):
    """Строки отчёта doctor."""
    if not report:
        return []

    def fmt(n):
        return "—" if n is None else f"{n:.3g}"

    floor = report["floor"]
    limit = f"порог {floor:g} Мбит/с" if floor else "порог выключен"
    result = [f"Синтетическая загрузка · активный узел {report['active'] or '—'} · {limit}"]
    for row in report["rows"]:
        s = row["last"]
        flag = "устарело" if row["stale"] else "⚠ деградация" if row["degraded"] else ""
        trend = " → ".join(map(fmt, row["trend"]))
        phases = "/".join(str(s[k]) if s[k] is not None else "—" for k in
                          ("dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "body_ms"))
        result.append(
            f"{row['label']} {flag} · {row['age_sec']} с назад · HTTP {s['code']} {s['status']} · "
            f"{s['bytes'] if s['bytes'] is not None else '—'}/{report['expected']} Б · "
            f"{trend} Мбит/с (медиана {fmt(row['median_mbps'])}, тело {fmt(s['body_mbps'])}) · "
            f"DNS/TCP/туннель+TLS/TTFB/тело {phases} мс")
    if report["recommendation"]:
        result.append(f"Проверьте узел {report['recommendation']} вручную (быстрее по probe).")
    result.append("Это пробы до одной цели. Маршрут, удалённый DNS и скорость приложений не подтверждены.")
    return result
