"""Дополнительные проверки doctor. Не выполняются на тиках watchdog."""

import ipaddress
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import health_probes
import local_state
import proxy_routes
import sys_probe
from health_constants import XRAY_PORT


def service_checks(targets, canaries, timings, proxy):
    """Те же измерения, что у heartbeat. Не публикуем URL с параметрами и stderr."""
    samples = {item.get("target"): item for item in (timings or []) if isinstance(item, dict)}
    primary = {health_probes._url_host(url) for url in canaries}
    for host in dict.fromkeys(health_probes._url_host(url) for url in targets):
        if not host:
            continue
        item = samples.get(host, {})
        code = str(item.get("code") or "")
        ok = item.get("status") == "ok" and code.isdigit() and 200 <= int(code) < 400
        outcome = "HTTP " + code if code.isdigit() and code != "000" else item.get("status", "нет данных")
        if item.get("rc") == 28:
            outcome = "timeout"
        elif item.get("rc"):
            outcome += f" (curl {item['rc']})"
        method = "GET" if host in primary else "HEAD"
        detail = f"{method} через {proxy} — {outcome}"
        if host == "youtube.com" or host.endswith(".youtube.com"):
            detail += ", воспроизведение не проверено"
        yield {"id": "service", "name": f"сервис {host}", "detail": detail,
               "ok": bool(ok and not item.get("rc")), "info": True}


def _matches(host, entries):
    for entry in entries:
        kind, _, value = entry.lower().partition(":")
        if kind == "domain" and (host == value or host.endswith("." + value)):
            return True
        if kind == "full" and host == value:
            return True
    return None if any(not e.startswith(("domain:", "full:")) for e in entries) else False


def _planned(config, tag, host):
    """Только однозначные правила whitelist. Не угадываем составные условия Xray."""
    for rule in config["routing"]["rules"]:
        if "inboundTag" in rule and tag not in rule["inboundTag"]:
            continue
        if "domain" in rule:
            match = _matches(host, rule["domain"])
            if match is False:
                continue
            if match is None:
                return None
        if "ip" in rule and config["routing"].get("domainStrategy", "AsIs") == "AsIs":
            continue
        if any(k not in ("type", "inboundTag", "domain", "outboundTag", "ruleTag")
               and not k.startswith("_srouter") for k in rule):
            return None
        return rule.get("outboundTag")
    return config["outbounds"][0].get("tag")


def _socks_check(config, inlet, host, expected, production):
    port, tag = inlet["port"], inlet["tag"]
    planned = _planned(config, tag, host)
    start = time.time()
    result = sys_probe.run([health_probes.CURL, "-q", "-sS", "-I", "-o", "/dev/null",
                            "--noproxy", "", "-x", f"socks5h://127.0.0.1:{port}",
                            "--max-time", "5", "-w", "%{http_code} %{local_port}",
                            f"https://{host}/"], timeout=6)
    tokens = (result.get("out") or "").split()
    observed = None
    if len(tokens) == 2:
        recent = proxy_routes._xray_destinations(config=config, inlet_port=port,
                                                since=start, include_tag=True)
        pair = recent.get(proxy_routes._endpoint("127.0.0.1:" + tokens[1]))
        if pair and pair[0] == host + ":443":
            observed = pair[1:]
    via, actual = observed or ("unknown", None)
    reached = (not result.get("timeout") and result.get("rc") == 0 and tokens
               and re.fullmatch("[234][0-9]{2}", tokens[0]))
    protocols = {o.get("tag"): o.get("protocol") for o in config["outbounds"]}
    if protocols.get(actual) in ("socks", "http"):
        via = "tunnel"
    direct = expected == "direct"

    def wrong(out):
        if not out:
            return False
        if direct:
            return protocols.get(out) not in (None, "freedom")
        return protocols.get(out) in ("blackhole", "freedom") or bool(expected and out != expected)

    mismatch = wrong(planned) or wrong(actual) or bool(not production and planned and actual and planned != actual)
    ok = bool(reached and actual and via == ("direct" if direct else "tunnel") and not mismatch)
    role = "production" if production else "diagnostic"
    intent = "direct по политике" if direct else "upstream " + (expected or planned or "?")
    http = "HTTP " + tokens[0] if reached else "нет доставки"
    return {"id": role, "name": f"SOCKS {role} {tag}:{port}",
            "ok": ok, "info": not (production and mismatch),
            "detail": f"{host}, ожидается {intent}, конфиг {planned or '?'}, "
                      f"access {actual or 'не подтверждено'} ({via}), {http}"
                      + (" — несовпадение маршрута" if mismatch else "")}


def _routes(config, routing, targets):
    hosts = [health_probes._url_host(url) for url in targets
             if re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::443)?(?:/.*)?", url)]
    host = next((h for h in hosts if _matches(h, routing["active"])), hosts[0])
    required = _matches(host, routing["active"])
    if required is None:
        raise ValueError("unsupported policy")
    expected = (routing.get("outbound") or local_state.DEFAULT_ROUTING_OUTBOUND) if required else "direct"
    if not required and routing["active"]:
        yield {"name": "SOCKS upstream", "ok": False, "info": True,
               "detail": "нет HTTPS-цели из routing.active среди проб, выход не подтверждён"}
    inlets = [i for i in config["inbounds"] if i.get("protocol") == "socks"
              and i.get("listen") == "127.0.0.1" and isinstance(i.get("port"), int)
              and 0 < i["port"] < 65536]
    main, = [i for i in inlets if i["port"] == XRAY_PORT]
    if len({i["port"] for i in inlets}) != len(inlets):
        raise ValueError("ambiguous listener")
    probe = next((i for i in inlets if i["port"] != XRAY_PORT
                  and i.get("tag", "").startswith("probe-")), None)
    with ThreadPoolExecutor(max_workers=2) as pool:
        prod = pool.submit(_socks_check, config, main, host, expected, True)
        diag = pool.submit(_socks_check, config, probe, host, None, False) if probe else None
        yield prod.result()
        if diag:
            yield diag.result()
        else:
            yield {"name": "SOCKS diagnostic", "info": True, "ok": False,
                   "detail": "нет отдельного probe-входа"}


def path_checks(state_path, config_path, targets):
    state, readable = local_state.load_state_checked(path=state_path)
    if not readable:
        yield {"name": "SOCKS/DNS", "ok": False, "info": True, "detail": "state не прочитан"}
        return
    routing = state.get("routing")
    routing = routing if isinstance(routing, dict) else {}
    if isinstance(routing.get("active"), list) and targets:
        try:
            config = json.loads(Path(config_path).read_text(encoding="utf-8"))
            yield from _routes(config, routing, targets)
        except (OSError, KeyError, TypeError, ValueError, IndexError, AttributeError):
            yield {"name": "SOCKS production", "ok": False, "info": True,
                   "detail": "маршрут не подтверждён"}
    else:
        yield {"name": "SOCKS production", "ok": False, "info": True,
               "detail": "нет routing.active или целей, выход не подтверждён"}
    network = state.get("network")
    if isinstance(network, dict) and network.get("dns_restore"):
        entries = routing.get("active")
        yield from _dns_checks(network["dns_restore"], entries if isinstance(entries, list) else [])


def _answers(cmd, os_lookup=False):
    result = sys_probe.run(cmd, timeout=4)
    if result.get("timeout"):
        return "timeout"
    if result.get("rc") != 0:
        return "ошибка"
    text = result.get("out") or ""
    if os_lookup:
        lines = re.findall(r"^\s*(?:ipv6|ip)_address:\s*(\S+)", text, re.M)
    else:
        if "status: NOERROR," not in text:
            return "ошибка DNS"
        lines = [line.split()[-1] for line in text.splitlines()
                 if not line.startswith(";") and len(line.split()) >= 5]
    addresses = set()
    for line in lines:
        try:
            addresses.add(ipaddress.ip_address(line))
        except ValueError:
            continue  # CNAME
    return addresses


def _dns_answers(host):
    with ThreadPoolExecutor(max_workers=3) as pool:
        system = pool.submit(_answers, ["/usr/bin/dscacheutil", "-q", "host", "-a", "name", host], True)
        queries = {rr: pool.submit(_answers, ["/usr/bin/dig", "@127.0.0.1", "+tries=1",
                                             "+time=2", "+noall", "+comments", "+answer", host, rr])
                   for rr in ("A", "AAAA")}
        os_ips = system.result()
        for rr, future in queries.items():
            local = future.result()
            remote = ({ip for ip in os_ips if ip.version == (4 if rr == "A" else 6)}
                      if isinstance(os_ips, set) else os_ips)

            def show(value):
                return str(len(value)) if isinstance(value, set) else value

            detail = f"macOS {show(remote)}, dnsmasq {show(local)}"
            ok = isinstance(remote, set) and isinstance(local, set) and remote == local
            if isinstance(remote, set) and isinstance(local, set):
                if remote != local:
                    detail += ", ответы различаются (возможен CDN)"
                if any(not ip.is_global for ip in remote | local):
                    ok = False
                    detail += ", непубличный ответ"
                elif not remote and not local:
                    detail += ", нет записей"
                    ok = bool(os_ips)
            yield {"name": f"DNS {host} {rr}", "detail": detail, "ok": ok, "info": True}


def _dns_snapshot_status(snapshot, iface):
    if snapshot.get("timeout") or snapshot.get("rc") != 0:
        return "нет данных"
    default, _, scoped = (snapshot.get("out") or "").partition("DNS configuration (for scoped queries)")
    scoped = scoped.partition("DNS configuration (")[0]
    primary = re.split(r"(?m)^resolver #\d+", default)[1:2]
    active = [block for block in re.split(r"(?m)^resolver #\d+", scoped)[1:]
              if f"({iface})" in block]
    if primary and "if_index" in primary[0] and f"({iface})" not in primary[0]:
        return "дрейф"
    groups = [re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", block) for block in primary + active]
    if any(group and group != ["127.0.0.1"] for group in groups):
        return "дрейф"
    if not primary or not active or not all(groups):
        return "нет данных"
    return "127.0.0.1"


def _dns_checks(leases, entries):
    import install_config
    import system_proxy_control

    iface = health_probes._route_default_interface()
    services, vpn = system_proxy_control._resolve_services(iface, sys_probe.run)
    service = services[0] if not vpn and len(services) == 1 else ""
    if not service or not isinstance(leases, dict) or service not in leases:
        yield {"name": "DNS macOS", "info": True, "ok": False,
               "detail": f"{iface or '?'} {service} — активная служба вне управления или не определена"}
        return
    configured = install_config._read_dns_servers(service, sys_probe.run)
    snapshot = sys_probe.run(["/usr/sbin/scutil", "--dns"], timeout=4)
    status = _dns_snapshot_status(snapshot, iface)
    setting = ("неизвестно" if configured is None else "DHCP" if not configured
               else "локально" if configured == ["127.0.0.1"] else "другой DNS")
    yield {"name": f"DNS macOS {service} ({iface})", "info": True,
           "ok": configured == ["127.0.0.1"] and status == "127.0.0.1",
           "detail": f"настройка {setting}, default/scoped {status}" +
                     ("" if status == "127.0.0.1" else " — см. docs/doctor-paths.md")}
    hosts = [entry.partition(":")[2] for entry in entries if isinstance(entry, str)
             and re.fullmatch(r"(?:domain|full):[a-zA-Z0-9][a-zA-Z0-9.-]{0,251}", entry)]
    for host in list(dict.fromkeys(hosts))[:2] or ["api.anthropic.com"]:
        yield from _dns_answers(host)
