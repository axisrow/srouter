"""#466. Симуляция запрета по умолчанию для Codex и ChatGPT.app."""
from dataclasses import dataclass
import ipaddress
import re

import hot_routes
import local_state
from health_constants import PRIVOXY_PORT, XRAY_PORT
from proxy_profiles import CLIENTS, PROFILES, source


_FIELDS = {"client", "host", "protocol", "port", "via"}


def candidates():
    """Подсказки для ручного отбора. Никогда не загружаются как правила."""
    return [
        {"client": client, "host": host, "protocol": "tcp", "port": 443, "via": "xray"}
        for client in sorted(CLIENTS)
        if not client.startswith("desktop-") and client != "codex-ao-exec"
        for host in (("chatgpt.com", "ws.chatgpt.com", "auth.openai.com")
                     if client == "chromium" else ("chatgpt.com",))
    ]


def _confirmed_profile(process, confirmed):
    if not confirmed or process.get("role_unconfirmed"):
        return "unknown"
    return process.get("profile", "unknown")


def observed(snapshot=None):
    """Текущие назначения по компонентам; прямые IP маскируются, данные не сохраняются."""
    if snapshot is None:
        import proxy_routes
        snapshot = proxy_routes.snapshot()
    rows = set()
    for connection in snapshot.connections:
        process = snapshot.processes.get(connection["pid"], {})
        host, port, via = "<unknown>", connection["port"], connection["path"]
        if via == "xray" and connection.get("destination"):
            target, _, target_port = connection["destination"].rpartition(":")
            port = int(target_port) if target_port.isdecimal() else port
            host = _domain(target)
            if not host:
                try:
                    host = "<ipv6>" if ipaddress.ip_address(target.strip("[]")).version == 6 else "<ipv4>"
                except ValueError:
                    host = "<unknown>"
            via = connection.get("outbound", "unknown")
        elif via == "direct":
            try:
                host = "<ipv6>" if ipaddress.ip_address(connection["peer"]).version == 6 else "<ipv4>"
            except ValueError:
                host = "<unknown>"
        elif via in ("private", "loopback"):
            host = f"<{via}>"
        profile = _confirmed_profile(process, snapshot.roles_confirmed)
        rows.add((profile, process.get("component", "unknown"), host,
                  connection["protocol"], port, via, connection["state"]))
    return [{"client": client, "component": component, "host": host, "protocol": protocol,
             "port": port, "via": via, "state": state}
            for client, component, host, protocol, port, via, state in sorted(rows)]


def _domain(host):
    if not isinstance(host, str) or not host.isascii() or not re.fullmatch(r"[a-zA-Z0-9.-]+", host):
        return None
    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if ("." not in host or not host.rsplit(".", 1)[1].isalpha()
            or not hot_routes._is_hostname(host)
            or any(label.startswith("-") or label.endswith("-") for label in host.split("."))):
        return None
    return host


def _key(client, host, protocol, port, via):
    if not isinstance(client, str) or client not in PROFILES:
        return None
    if type(port) is not int or not 1 <= port <= 65535:
        return None
    if protocol != "tcp" and not (via == "direct" and protocol == "udp"):
        return None
    if via == "direct":
        # Только конкретный IP. DNS для прямого исключения не нужен.
        if not isinstance(host, str) or "%" in host:
            return None
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return None
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
            return None
        # Встроенный IPv4 (::ffff:a.b.c.d, устаревший ::a.b.c.d): фильтр печатает адрес иначе, чем ipaddress.
        if isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped is not None or int(ip) >> 32 == 0):
            return None
        host = str(ip)
    elif via == "local":
        if host not in ("127.0.0.1", "::1") or port in (XRAY_PORT, PRIVOXY_PORT):
            return None
    elif via == "xray":
        host = _domain(host)
        if not host:
            return None
    else:
        return None
    return client, host, protocol, port, via


def _deny(reason):
    return {"decision": "deny", "reason": reason, "rule": None}


@dataclass(frozen=True)
class Policy:
    status: str
    rules: tuple = ()
    error: str = ""

    def summary(self):
        return {"mode": "audit", "enforced": False, "default": "deny", "status": self.status,
                "rule_count": len(self.rules), "error": self.error}

    def decide(self, *, client, host, protocol, port, via):
        key = _key(client, host, protocol, port, via)
        if self.status != "ready":
            return _deny(self.status)
        if key not in self.rules:
            return _deny("no_match")
        return {"decision": "allow", "reason": "matched", "rule": self.rules.index(key) + 1}

    def socket(self, client, connection):
        path = connection.get("path")
        protocol = connection.get("protocol")
        if path in ("direct", "private"):
            result = self.decide(client=client, host=connection.get("peer"), port=connection.get("port"),
                                 protocol=protocol, via="direct")
            return result if result["decision"] == "allow" else _deny("direct_forbidden")
        if connection.get("outbound") == "direct":
            # Право на прямой сокет не разрешает выход в обход туннеля внутри Xray.
            return _deny("direct_forbidden")
        if not isinstance(client, str) or client not in PROFILES:
            return _deny("unknown_client")
        if self.status != "ready":
            return _deny(self.status)
        if protocol != "tcp":
            return _deny("protocol_forbidden")
        if path == "loopback":
            return self.decide(client=client, host=connection.get("peer"), port=connection.get("port"),
                               protocol=protocol, via="local")
        if (path != "xray" or connection.get("peer") not in ("127.0.0.1", "::1")
                or connection.get("port") != XRAY_PORT):
            return _deny("wrong_proxy")
        target = connection.get("destination")
        if connection.get("state") != "ESTABLISHED" or not isinstance(target, str) or not target:
            return _deny("unknown_destination")
        host, _, port = target.rpartition(":")
        if not re.fullmatch(r"[0-9]{1,5}", port):
            return _deny("unknown_destination")
        verdict = self.decide(client=client, host=host, protocol=protocol, port=int(port), via="xray")
        if verdict["decision"] == "allow" and connection.get("outbound") != "tunnel":
            return _deny("unverified_exit")
        return verdict


def _policy_object(pairs):
    # Ни одно поле политики не допускает null. Не даём последнему значению
    # повторного ключа подменить клиента, список правил или всю секцию.
    result = {}
    for key, value in pairs:
        result[key] = None if key in result else value
    return result


def load(path=None):
    state, readable = local_state.load_state_checked(path, object_pairs_hook=_policy_object)
    if not readable:
        return Policy("unreadable", error="state")
    section = state.get("proxy_policy")
    if (not isinstance(section, dict) or set(section) != {"mode", "rules"}
            or section["mode"] != "audit" or not isinstance(section["rules"], list)):
        return Policy("invalid", error="proxy_policy")
    rules = []
    for index, rule in enumerate(section["rules"], 1):
        key = _key(**rule) if isinstance(rule, dict) and set(rule) == _FIELDS else None
        if key is None or key in rules:
            return Policy("invalid", error=f"rules[{index}]")
        rules.append(key)
    return Policy("ready" if rules else "empty", tuple(rules))


def audit(rows, *, policy, confirmed):
    for row in rows:
        decisions = []
        bypass = set()
        # Обход туннеля — прямой сокет клиента или его инструмента, в какой бы строке он ни лежал
        # (git, gh, go, ssh — строки своего типа, не tools). Исключение одно — сам AO: без scmProxyUrl
        # его SCM-трафик идёт напрямую (#199, #473) и тревогой не считается; исключение безусловное,
        # потому что scmProxyUrl по дизайну покрывает только SCM-клиенты демона (#436), а не-SCM
        # исходящие (телеметрия PostHog и т.п.) идут напрямую всегда (#491). Потомки права AO не
        # получают: прямой сокет codex-ao — обход в своей строке.
        for process in row["processes"]:
            if "profile" not in process:
                continue
            profile = _confirmed_profile(process, confirmed)
            if process.get("role_unconfirmed"):
                row["partial"] = True
            process["policy_profile"] = profile
            process["profile_source"] = source(profile)
            for connection in process["sockets"]:
                verdict = policy.socket(profile, connection)
                connection["policy"] = verdict
                decisions.append(verdict["decision"])
                # direct_forbidden покрывает public direct, частные IPv4/IPv6 и выход мимо
                # туннеля — ровно те попытки, что policy.socket запретил как прямой обход.
                if verdict["reason"] == "direct_forbidden" and row["id"] != "ao":
                    bypass.add(f"{profile} PID {process['pid']} {connection['state']}")
        if row["id"] in CLIENTS or row["id"] == "tools" or decisions:
            row["policy"] = {**policy.summary(), "denied": decisions.count("deny"),
                             "allowed": decisions.count("allow"), "bypass": sorted(bypass)}
            if bypass:
                row["mismatch"] = True


def inventory(rows):
    """Сводка по отдельным профилям, без адресов, команд и значений окружения."""
    result = {}
    for row in rows:
        for process in row["processes"]:
            profile = process.get("policy_profile")
            if not profile:
                continue
            record = result.setdefault(profile, {
                "processes": 0, "source": process["profile_source"], "paths": {}, "decisions": {},
                "with_proxy_setting": 0,
            })
            record["processes"] += 1
            record["with_proxy_setting"] += int(bool(process.get("settings")))
            for connection in process["sockets"]:
                for group, key in (("paths", connection["path"] + "/" + connection["state"]),
                                   ("decisions", connection["policy"]["reason"])):
                    record[group][key] = record[group].get(key, 0) + 1
    return result


def summary(rows):
    protected = [row["policy"] for row in rows if "policy" in row]
    if not protected:
        return None
    result = {key: value for key, value in protected[0].items() if key not in ("denied", "allowed", "bypass")}
    result["partial"] = any(row.get("partial") for row in rows)
    result["profiles"] = inventory(rows)
    for key in ("denied", "allowed"):
        result[key] = sum(record[key] for record in protected)
    return result
