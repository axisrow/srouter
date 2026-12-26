"""Read-only browser snapshot. Media evidence comes only from browser observations."""
from collections import Counter
import json
import math
from pathlib import Path

import proxy_routes
import sys_probe
import system_proxy
import system_proxy_control

ENGINES = ("chromium", "webkit")


def _engine(command):
    if "/Google Chrome.app/" in command or "/Chromium.app/" in command:
        return "chromium"
    # The networking process can also serve WebKit clients other than Safari.
    if "/Safari.app/" in command or command.endswith("/com.apple.WebKit.Networking"):
        return "webkit"
    return None


def _sockets():
    ps = sys_probe.run(["/bin/ps", "-axo", "pid=,comm="], timeout=3)
    if ps.get("timeout") or ps.get("rc") != 0:
        return "unknown", {}
    owners = {}
    for line in (ps.get("out") or "").splitlines():
        fields = line.split(None, 1)
        if len(fields) == 2 and fields[0].isdigit():
            engine = _engine(fields[1])
            if engine:
                owners[fields[0]] = engine
    if not owners:
        return "unknown", {}
    result = sys_probe.run(["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(owners),
                            "-iTCP", "-iUDP"], timeout=3)
    counts = {name: Counter() for name in set(owners.values())}
    for line in (result.get("out") or "").splitlines():
        fields = line.split(None, 2)
        match = proxy_routes._ENDPOINT.search(line)
        if not match or len(fields) < 2 or fields[1] not in owners:
            continue
        protocol, _, remote, state = match.groups()
        peer = proxy_routes._endpoint(remote)
        if peer and (protocol == "UDP" or state):
            counts[owners[fields[1]]][f"{proxy_routes._path(*peer)}/{state or 'UDP'}"] += 1
    partial = result.get("timeout") or result.get("rc") != 0
    return "partial" if partial else "sampled", counts


def _number(value):
    return type(value) in (float, int) and 0 <= value <= 1e12 and math.isfinite(value)


def _media(data):
    if not isinstance(data, dict):
        raise ValueError
    page = data.get("homepage", "unknown")
    player = data.get("player", "unknown")
    dns = data.get("dns", "unknown")
    latency = data.get("page_ms")
    times = data.get("seconds", [])
    if (page not in ("reachable", "failed", "unknown")
            or player not in ("initialized", "failed", "unknown")
            or dns not in ("system", "proxy", "secure", "unknown")
            or (latency is not None and not _number(latency))
            or not isinstance(times, list) or not all(map(_number, times))):
        raise ValueError
    playback = "unknown"
    if player == "initialized" and len(times) >= 3:
        if all(a < b for a, b in zip(times, times[1:])):
            playback = "advancing"
        elif times[-1] == times[-2]:
            playback = "stalled"
    return dict(homepage=page, page_ms=latency, player=player, playback=playback, dns=dns)


def report(filename):
    data = json.loads(Path(filename).read_text(encoding="utf-8")) if filename else {}
    if not isinstance(data, dict) or set(data) - set(ENGINES):
        raise ValueError
    observations = {name: _media(data.get(name, {})) for name in ENGINES}
    proxy = system_proxy.status()
    effective = {key: proxy[key]["enabled"] for key in ("socks", "http", "https", "pac")}
    effective["socks_xray"] = effective["socks"] and system_proxy_control._is_target_endpoint(proxy["socks"])
    status, sockets = _sockets()
    return {"effective_proxy": effective, "socket_snapshot": status,
            "sockets": {name: sockets.get(name) for name in ENGINES},
            "browser_observations": observations}
