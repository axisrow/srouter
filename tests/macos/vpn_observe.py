"""#470. Read-only samples of a disposable guest. No logs, endpoints or process arguments."""
import argparse
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import proxy_routes
import sys_probe
import system_proxy
import system_proxy_control as control


ROLES = {"chromium", "desktop-node", "desktop"}


def socks_state(socks):
    if not socks["enabled"]:
        return "off"
    return "xray" if control._is_target_endpoint(socks) else "other"


def recheck_tcp(connections):
    """lsof может вернуть 1 для всей выборки из-за соседнего процесса без сокетов."""
    if not connections:
        return Counter()
    pids = sorted({c["pid"] for c in connections})
    result = sys_probe.run(["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(pids), "-iTCP"], timeout=3)
    if result.get("timeout") or result.get("rc") != 0:
        return Counter()
    matches = Counter()
    for line in result["out"].splitlines():
        fields = line.split(None, 2)
        match = proxy_routes._ENDPOINT.search(line)
        if not match or len(fields) < 2 or match[1] != "TCP":
            continue
        peer = proxy_routes._endpoint(match[3])
        if peer:
            matches[fields[1], str(peer[0]), peer[1], match[4]] += 1
    return matches


def sample(saved, effective, observed):
    services = Counter(socks_state(s["socks"]) for s in saved.get("services", ()))
    roles = {pid: p["profile"] for pid, p in observed.processes.items() if p.get("profile") in ROLES}
    connections = [c for c in observed.connections if c["pid"] in roles and c["protocol"] == "tcp"]
    sockets = Counter()
    rechecked = Counter()
    matches = (recheck_tcp(connections) if observed.partial and observed.roles_confirmed
               and not observed.error else Counter())
    for conn in connections:
        family = ipaddress.ip_address(conn["peer"]).version
        label = f"{roles[conn['pid']]}/v{family}/{conn['path']}/{conn['state']}"
        sockets[label] += 1
        key = (conn["pid"], conn["peer"], conn["port"], conn["state"])
        if matches[key]:
            matches[key] -= 1
            rechecked[label] += 1
    return {
        "vpn_interface": control._is_vpn_iface(saved["interface"]) if saved.get("interface") else None,
        "saved": services if saved["status"] == "ok" else None,
        "effective": socks_state(effective["socks"]) if effective["status"] == "ok" else "unknown",
        "partial": bool(observed.error or observed.partial or not observed.roles_confirmed),
        "explicit_proxy": observed.app_proxy_flag,
        "roles": sorted(set(roles.values())),
        "tcp": sockets,
        "rechecked_tcp": rechecked,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=300)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 1800:
        parser.error("--seconds must be between 1 and 1800")
    if os.getenv("SROUTER_VM_ACCEPTANCE") != "1" or sys.platform != "darwin":
        raise SystemExit("Требуется тестовая macOS VM с SROUTER_VM_ACCEPTANCE=1")
    model = sys_probe.run(["/usr/sbin/sysctl", "-n", "hw.model"], 3)
    if model.get("rc") != 0 or not model["out"].startswith("VirtualMac"):
        raise SystemExit("Не удалось подтвердить виртуальную машину")

    start = time.monotonic()
    while (elapsed := time.monotonic() - start) < args.seconds:
        row = sample(control.status(), system_proxy.status(), proxy_routes.snapshot())
        print(json.dumps({"seconds": round(elapsed, 2), **row}), flush=True)
        time.sleep(1)


if __name__ == "__main__":
    main()
