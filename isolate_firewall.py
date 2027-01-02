"""PF-изоляция Proxy-доменов: прямой путь отрезается в ядре (fail-closed).

Цель: пакеты к Proxy-доменам (api.anthropic.com и др.) НЕ могут уйти через реальные
интерфейсы (en0/ppp0) — только через прокси-узел (xray→VPS). Даже если Claude Code
забудет HTTPS_PROXY или любая программа полезет напрямую — PF режет в ядре. Если
прокси упал — трафик в никуда (fail-closed), НЕ напрямую.

Двухфазная загрузка (закрывает стартовое окно гонки — между бутом и dig+pfctl):
  ФАЗА 1 (strict, при RunAtLoad): блокируем подсети Anthropic (160.79.104.0/21) —
          claude.ai отрезан с первой секунды, интернет жив. Подсети зашиты константой,
          dig не нужен.
  ФАЗА 2 (working, после dig+pfctl): блокируем КОНКРЕТНЫЕ IP Proxy-доменов — точно,
          минимально. srouter переключает, как только таблица IP собрана.
  ESCAPE-HATCH: если srouter сломался и не снял strict за N сек — launchd выгружает
          strict (чтобы не остаться без сети при падении srouter).

Механика (переиспользует паттерны traffic_shape.py — тот же osascript admin-мост,
pfctl -E/-X reference-counting, fail-fast &&-цепочка, дубль токена в stderr):
  - dig @<dns> <domain> +short  → canonical IP домена («глаза» — узнать IP).
  - pfctl -a <anchor> -t <table> -T replace <ips>  → положить IP в таблицу PF («руки»).

Модель маршрутизации (почему не мешает туннелю): xray на mac соединяется только с
IP VPS (route_ip), НЕ с IP api.anthropic.com. Значит PF-блок по destination = IP
CloudFront/Anthropic отрезает только прямой путь приложения, а легитимный прокси-путь
(loopback→xray→VPS) проходит беспрепятственно.

PF-инфраструктура: anchor com.apple/srouter_isolate (под-anchor com.apple/*, уже
объявлен в /etc/pf.conf — main ruleset НЕ трогаем). Две таблицы в anchor:
  <srouter_cloudfront_subnets> — подсети Anthropic (strict-фаза).
  <srouter_proxy_ips>           — конкретные IP Proxy-доменов (working-фаза).
Без persist (избыточен при страховке подсетями + имеет минусы: ghost-таблицы,
рассинхрон). Без dummynet/pipe (это не shaping — нет DNCTL, нет busy-probe).

Границы безопасности: shell-текст собирается ТОЛЬКО из констант (пути бинарей, флаги,
имена таблиц/anchor, подсети) и ВАЛИДИРОВАННЫХ значений (canonical IP через
ipaddress round-trip). Домены в shell НЕ попадают — dig вызывается через sys_probe.run
как список аргументов (не shell), его вывод валидируется _ip_literal перед -T replace.
Контракт публичных функций (fail-closed, issue #260): НЕ бросают — при любом сбое
возвращают структурированный dict (`ok: False` / `status: "unknown"` / `provisioned: False`).
Поэтому обработчики здесь ловят `except Exception` намеренно, а не перечислением типов:
эти функции — привилегированная граница, вызываемая launchd при буте (RunAtLoad),
Flask-роутами дашборда и codex-wrapper'ом. Ни один из вызывающих не оборачивает вызов
в try/except: непойманное исключение = PF-изоляция не поднялась / 500 вместо
структурированной ошибки / повисший pf enable-ref (token захвачен, lease не записан).
Сужение до конкретных типов (issue #240) выпустило наружу непредвиденный RuntimeError
из sys_probe.run и было откачено на этих границах — гвард: tests/test_isolate_firewall_fail_closed.py.
Внутренние хелперы (_valid_*, _*_ruleset) исключения НЕ подавляют.
"""
import ipaddress
import logging
import re

import local_state
import sys_probe
import traffic_shape  # переиспользуем osascript-мост, валидаторы, парсер токена
from dashboard_common import XRAY_SOCKS_PORT  # единый источник порта SOCKS5 (issue #155)
from dashboard_common import _applescript_text  # единый канон экранирования (issue #154)

logger = logging.getLogger("isolate_firewall")

# ============================ константы (shell-safe) ============================
PFCTL = "/sbin/pfctl"
OSASCRIPT = "/usr/bin/osascript"
DIG = "/usr/bin/dig"

# Под-anchor внутри com.apple/* (как srouter_throttle) — main pf ruleset НЕ трогаем.
ANCHOR = "com.apple/srouter_isolate"

# Две PF-таблицы в anchor: strict (подсети) и working (конкретные IP).
STRICT_TABLE = "srouter_cloudfront_subnets"
TABLE = "srouter_proxy_ips"

# Интерфейсы, где режем прямой путь: физические en*, PPP-VPN ppp* и системный IPSec-VPN ipsec*.
# ipsec* — это штатный системный VPN с ПРЯМЫМ выходом наружу (инцидент 2026-10-13: Mac на
# корпоративном IPSec-VPN, route до api.anthropic.com вёл через ipsec0, Claude Desktop ходил
# напрямую при «защите ВКЛ») — поэтому режется как en*/ppp*.
# utun НЕ включаем — это туннели (xray/WireGuard/IPv6), их блок убил бы прокси.
# lo0 не включаем — loopback (privoxy→xray локально).
DIRECT_IFACES = ("en0", "en1", "en2", "en3", "en4", "en5", "en6", "ppp0", "ppp1",
                 "ipsec0", "ipsec1", "ipsec2")

# Подсети Anthropic для strict-фазы (страховка при буте, до dig). Это собственные
# подсети Anthropic, PBC (не широкие CloudFront) — узко, минимум побочных эффектов.
# IP всех Proxy-доменов (api/console.anthropic.com, claude.ai) живут здесь.
# ОБА семейства: IPv4 (160.79.104.0/21) и IPv6 (2607:6bc0::/32) — без v6 строгая фаза
# бесполезна (curl/программы предпочитают v6 при наличии AAAA).
ANTHROPIC_SUBNETS = ("160.79.104.0/21", "2607:6bc0::/32")

# Публичные DNS для резолва (НЕ системный dnsmasq — он может отдать кэш/подмену ISP).
PUBLIC_DNS = ("8.8.8.8", "1.1.1.1", "223.5.5.5", "119.29.29.29")

# Дефолтные Proxy-домены (меняются в дашборде).
DEFAULT_DOMAINS = ("api.anthropic.com", "console.anthropic.com", "claude.ai")

# Порты блокировки: только HTTP/HTTPS (CloudFront IP хостят много доменов).
DEFAULT_PORTS = (80, 443)

# ============================ codex-изоляция (epic #166, issue #168) ============================
# PF kill-switch для codex: прямой выход codex (под системным UID 503) режется в ядре PF,
# разрешён только loopback SOCKS5 (127.0.0.1:10808 → xray → VPS). Это настоящая fail-closed
# граница — любой способ обхода wrapper'а (rename PATH, Go-exec.LookPath, foreign-wrapper)
# нерелевантен: пакет всё равно дропнется на en*. Схема B дизайна #167 (блок по source-UID).
#
# Числовой UID (НЕ имя): pfctl ОТКАЗЫВАЕТСЯ парсить `user _srouter_codex` — «unknown user»
# (имя должно существовать в системе на момент parse, verify-dont-guess). Числовой `user 503`
# pfctl парсит БЕЗ существования пользователя → ruleset можно загрузить СЕЙЧАС; он активируется
# автоматически после provisioning (создание _srouter_codex uid 503 — follow-up, как #124 из #112).
# Known-limitation: без процесса под uid 503 правила валидны, но не матчат трафик.
CODEX_USER = "503"                                # числовой UID (pfctl парсит без существования user)
CODEX_USER_NAME = "_srouter_codex"                # имя для provisioning (issue #186), НЕ в PF-правиле
CODEX_SOCKS_TABLE = "srouter_codex_loopback"      # { 127.0.0.1, ::1 } — loopback whitelist
SOCKS5_PORT = str(XRAY_SOCKS_PORT)                # "10808" — единый источник (issue #155)
# Provisioning _srouter_codex (uid 503) — issue #186. Активация PF kill-switch: правила (user 503)
# матчат трафик ТОЛЬКО когда системный пользователь с этим UID существует. Создаётся install-тайм
# через dscl + osascript admin-мост (канон _admin_run). dedicated gid == uid (канон демонов Apple:
# _assetcache uid=235 gid=235) — изолированный принцип, не даёт членства в broad-группах.
# Не-логин: UserShell=/usr/bin/false, NFSHomeDirectory=/var/empty (эталон nobody).
CODEX_USER_GID = "503"                            # PrimaryGroupID — dedicated gid == uid
CODEX_USER_REALNAME = "srouter codex"             # RealName (Системные настройки)
CODEX_USER_SHELL = "/usr/bin/false"               # не-login (эталон nobody)
CODEX_USER_HOME = "/var/empty"                    # без HOME (эталон nobody)
DSCL = "/usr/bin/dscl"                            # абсолютный путь (shell-safe, канон _admin_run)
# Удаление записи пользователя — ТОЛЬКО через sysadminctl (canon verify 2026-10-10): policy-
# прослойка macOS (accountPolicyData) отказывает сырому `dscl . -delete` даже под root
# (eDSPermissionError -14120); sysadminctl — поддерживаемый API. usage: -deleteUser <name>
# [-secure || -keepHome], НО: вызов без флагов — дефолт deleteUser home НЕ трогает
# (стирает только -secure; -keepHome дублирует дефолт и на macOS 26 отклонён
# «not available on this system» — живой запуск 2026-10-10). home записи /var/empty
# (drwxr-xr-x root:sys) — системный путь, остаётся на месте.
SYSADMINCTL = "/usr/sbin/sysadminctl"             # абсолютный путь (канон _admin_run)
# Sub-anchor: codex-ruleset грузится ВНЕ родительского anchor, чтобы доменная
# enable_isolation/disable_isolation (через -f - / -F all) НЕ перетирали его (zero cross-cutting).
# man pf.conf: anchors вкладываются через '/'. Родительский ruleset обязан содержать
# `anchor "codex"` — иначе sub-anchor НИКОГДА не вычисляется (см. _strict/_working_ruleset).
CODEX_ANCHOR = ANCHOR + "/codex"

_TIMEOUT_SEC = 60

# Переиспользуем хелперы traffic_shape (DRY — тот же osascript-мост, та же семантика).
_ip_literal = traffic_shape._ip_literal
_valid_token = traffic_shape._valid_token
_parse_token = traffic_shape._parse_token
_isolate_result = traffic_shape._shape_result   # та же форма (ok/cancelled/rc/out/err/timeout)
_reject = traffic_shape._reject
# _applescript_text импортирован сверху из dashboard_common (канон, issue #154).

# ============================ валидаторы provisioning (issue #186) ============================
# shell-safe имена/uid для dscl-команд (как _valid_port/_valid_token: str|None, строгий boundary).
# dscl create/delete собирается ТОЛЬКО из констант + этих validated значений — никаких
# пользовательских строк в shell (канон privileged-boundary-fail-closed, no-hidden-magic).
_USER_NAME_RE = re.compile(r"^[_A-Za-z][_A-Za-z0-9]*$")   # leading _|letter, далее [_A-Za-z0-9]
_UID_RE = re.compile(r"^[0-9]+$")


def _valid_user_name(name):
    """Имя dscl-записи в shell-safe форме или None. Только [_A-Za-z0-9], leading _|letter.

    Никаких метасимволов/пробелов — иначе path-injection в dscl create/delete /Users/<name>.
    """
    if isinstance(name, str) and _USER_NAME_RE.fullmatch(name):
        return name
    return None


def _valid_uid(uid):
    """Числовой UID в shell-safe форме (строка цифр) или None. Rejects bool (как _valid_port)."""
    if isinstance(uid, bool):
        return None
    if isinstance(uid, int):
        return str(uid) if uid > 0 else None
    if isinstance(uid, str) and _UID_RE.fullmatch(uid):
        return uid
    return None


# RealName может содержать пробел (отображается в Системных настройках, как «Asset Cache» у
# _assetcache). Пробел/метасимвол НЕЛЬЗЯ вставлять в shell-cmd как-есть — shell-split превратит
# «RealName srouter codex» в multi-valued свойство (man dscl: create key val... — несколько val).
# Поэтому: валидируем (только буквы/цифры/пробел, никаких shell-метасимволов) И квотим shlex.quote
# при подстановке (канон _admin_run: shell_cmd из констант+validated, без неявного split).
_REALNAME_RE = re.compile(r"^[A-Za-z0-9 _.\-]+$")


def _valid_realname(name):
    """RealName в shell-safe форме или None. Буквы/цифры/пробел/_.- — никаких метасимволов.

    Возвращает shlex.quote-нутое значение (готовое к подстановке в shell-cmd) или None.
    Даже валидное multi-word значение обязано квотиться — иначе пробел = shell-split.
    """
    import shlex
    if isinstance(name, str) and _REALNAME_RE.fullmatch(name):
        return shlex.quote(name)
    return None


def _admin_run(shell_cmd):
    """Привилегированный запуск shell_cmd через osascript admin-мост (канон traffic_shape).

    shell_cmd обязан быть собран ТОЛЬКО из констант и validated значений.
    """
    import privileged_ops
    session = privileged_ops.terminal_admin.get()
    if session is not None:
        return _isolate_result(session(["/bin/sh", "-c", shell_cmd], _TIMEOUT_SEC))
    applescript = f'do shell script "{_applescript_text(shell_cmd)}" with administrator privileges'
    return _isolate_result(sys_probe.run([OSASCRIPT, "-e", applescript], timeout=_TIMEOUT_SEC))


# ============================ валидация портов/подсетей ============================
def _valid_port(port):
    """Порт в shell-безопасной форме (строка из цифр 1..65535) или None."""
    if isinstance(port, bool):
        return None
    if isinstance(port, int):
        n = port
    elif isinstance(port, str) and port.isdigit():
        n = int(port)
    else:
        return None
    return str(n) if 1 <= n <= 65535 else None


def _valid_subnet(subnet):
    """Canonical CIDR-подсеть или None (для strict-таблицы — зашитые константы)."""
    if not isinstance(subnet, str) or "%" in subnet:
        return None
    try:
        net = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return None
    return str(net)


def _ports_spec(ports):
    """Список портов → shell-safe '{ 80 443 }' или None при невалидном."""
    out = []
    for p in (ports or DEFAULT_PORTS):
        vp = _valid_port(p)
        if vp is None:
            return None
        out.append(vp)
    if not out:
        return None
    return "{ " + " ".join(out) + " }"


def _ifaces_spec():
    """Список интерфейсов в shell-safe '{ en0 en1 ... }' (из константы)."""
    return "{ " + " ".join(DIRECT_IFACES) + " }"


# ============================ резолв доменов → IPs ============================
def resolve_domain_ips(domains, dns_servers=PUBLIC_DNS, errors=None):
    """domains → {domain: [canonical ip,...]}. fail-soft per domain (пустой список при сбое).

    Резолвит ОБА семейства: A (IPv4, dig без типа) и AAAA (IPv6). Без v6 изоляция
    бесполезна — curl/программы предпочитают IPv6 при наличии AAAA (Happy Eyeballs),
    и трафик уходит по v6 мимо v4-таблицы. PF mixed-таблица принимает v4+v6 вместе.

    dig вызывается через sys_probe.run как список аргументов (НЕ shell) — домен не
    интерполируется в shell-текст. Вывод валидируется _ip_literal (отбрасываем CNAME
    и неканонические формы) перед любым использованием.

    errors (#309 1.5): опциональный dict {domain: [причина,...]} — канал видимых отказов
    резолверов (rc!=0 / timeout). Раньше rc НЕ проверялся: недостижимый резолвер отвечал
    rc=9 с пустым stdout БЕЗ timeout, и это молча съедалось как «домен не резолвится» →
    домен выпадал из PF-таблицы (fail-open в границе). rc — первоисточник, вывод — нет
    (канон probe-semantics-from-primary-source). rc=0 с пустым stdout — авторитетно
    пустой ответ (NXDOMAIN), ошибкой НЕ считается.
    """
    result = {}
    for domain in domains or []:
        if not local_state._is_valid_host(domain):
            result[domain] = []
            continue
        ips = []
        seen = set()
        domain_errors = []
        for dns in dns_servers:
            # "" = default query (A/IPv4), "AAAA" = IPv6. Оба семейства обязательны для fail-closed.
            for qtype in ("", "AAAA"):
                r = sys_probe.run([DIG, f"@{dns}", domain, qtype, "+short", "+time=3", "+tries=1"], timeout=6)
                if r.get("timeout"):
                    domain_errors.append(f"{dns}:timeout")
                    continue
                if r.get("rc") != 0:
                    # #309: rc!=0 (недостижим/SERVFAIL) ≠ «домен не резолвится» — резолвер не ответил.
                    domain_errors.append(f"{dns}:rc={r.get('rc')}")
                    continue
                for line in (r.get("out") or "").splitlines():
                    line = line.strip()
                    if _ip_literal(line) and line not in seen:
                        seen.add(line)
                        ips.append(line)
        result[domain] = ips
        if errors is not None and domain_errors:
            errors[domain] = domain_errors
    return result


# ============================ PF ruleset'ы ============================
def _strict_ruleset():
    """PF-ruleset для strict-фазы (подсети Anthropic)."""
    valid = [s for s in (_valid_subnet(sub) for sub in ANTHROPIC_SUBNETS) if s]
    subnets = " ".join(valid)
    ports = _ports_spec(DEFAULT_PORTS)
    return (
        f"table <{STRICT_TABLE}> {{ {subnets} }}\n"
        f"block drop out quick on {_ifaces_spec()} proto tcp to <{STRICT_TABLE}> port {ports}\n"
        f'anchor "codex"\n'  # делегировать в sub-anchor codex-изоляции (иначе он не вычисляется)
    )


def _working_ruleset(ports=DEFAULT_PORTS):
    """PF-ruleset для working-фазы (конкретные IP; таблица заполняется отдельно через -T replace)."""
    ports_spec = _ports_spec(ports)
    return (
        f"table <{TABLE}> {{ }}\n"
        f"block drop out quick on {_ifaces_spec()} proto tcp to <{TABLE}> port {ports_spec}\n"
        f'anchor "codex"\n'  # делегировать в sub-anchor codex-изоляции (иначе он не вычисляется)
    )


def _codex_ruleset():
    """PF-ruleset codex-изоляции (схема B дизайна #167, epic #166).

    Whitelist loopback SOCKS5 для UID 503 + block всего прямого выхода на en*/ppp*.
    Числовой `user 503` парсится pfctl без существования пользователя → загружается сейчас,
    активируется после provisioning (создание _srouter_codex uid 503, follow-up). Без процесса
    под этим UID правила валидны, но не матчат трафик (known-limitation).
    """
    return (
        f"table <{CODEX_SOCKS_TABLE}> persist {{ 127.0.0.1 ::1 }}\n"
        # Порядок параметров PF — каноничный (man pf.conf): proto → to <table> → port → user.
        # user обязан идти ПОСЛЕ to/port (иначе syntax error — verify pfctl -vn). Числовой UID
        # 503 парсится без существования пользователя.
        f"pass out quick on lo0 proto tcp to <{CODEX_SOCKS_TABLE}> port {SOCKS5_PORT} "
        f"user {CODEX_USER} keep state\n"
        f"block drop out quick on {_ifaces_spec()} proto tcp user {CODEX_USER}\n"
    )


# ============================ публичный API: strict-фаза ============================
def enable_strict():
    """ФАЗА 1: загрузить strict-ruleset (подсети Anthropic). Не требует dig.

    Используется launchd при буте (RunAtLoad). pfctl -E + загрузка anchor. Без
    переключения в working — это делает enable_isolation, когда таблица IP готова.
    Возвращает dict (ok/cancelled/rc/token/out/err/timeout). Не бросает: при сбое
    ok=False + token=None (launchd не должен падать — иначе изоляция не поднимется).
    """
    try:
        ruleset = _strict_ruleset()
        # -E (token, дубль в stderr) && загрузка ruleset. fail-fast.
        shell_cmd = (
            f"t=$({PFCTL} -E 2>&1) || exit $?; "
            f"printf '%s\\n' \"$t\"; printf '%s\\n' \"$t\" 1>&2; "
            f"printf '{_applescript_text(ruleset)}' | {PFCTL} -a \"{ANCHOR}\" -f -"
        )
        res = _admin_run(shell_cmd)
        token = _parse_token(res.get("out")) or _parse_token(res.get("err"))
        res["token"] = token
        if res["ok"] and not token:
            res["ok"] = False
            res["err"] = ("pf включён, но release-token не получен — enable-ref может течь; "
                          + (res["err"] or "")).rstrip("; ")
        return res
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        logger.error("enable_strict failed: %s", exc)
        return {**_reject(f"enable_strict failed: {exc}"), "token": None}


def disable_strict(token=None):
    """Снять strict-ruleset (escape-hatch или перед working-переключением).

    attempt-all: flush anchor + освободить enable-ref (если token валиден).
    Идемпотентно. Функция не бросает.
    """
    try:
        steps = [f'{PFCTL} -a "{ANCHOR}" -F all']  # сброс правил + таблиц anchor
        tok = _valid_token(token)
        if tok is not None:
            steps.append(f"{PFCTL} -X {tok}")
        body = "; ".join(f"{step} || rc=1" for step in steps)
        return _admin_run(f"rc=0; {body}; exit $rc")
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        logger.error("disable_strict failed: %s", exc)
        return _reject(f"disable_strict failed: {exc}")


# ============================ публичный API: working-фаза ============================
def enable_isolation(domains, ports=DEFAULT_PORTS, token=None):
    """ФАЗА 2: включить рабочую изоляцию — dig домены → конкретные IP → working-ruleset.

    Заменяет strict-ruleset (если был) на working с конкретными IP. Одна osascript-
    инвокация: -E (token) → загрузить working-ruleset (пустая таблица) → -T replace
    конкретных IP. fail-fast &&.

    domains: список доменов (validated через resolve_domain_ips).
    ports: (80, 443) по умолчанию.
    token: если уже захвачен (повторное enable) — переиспользуем, иначе -E.
    Возвращает dict + token + domains→ips + unresolved + ports. Не бросает.
    """
    try:
        ports_spec = _ports_spec(ports)
        if ports_spec is None:
            return {**_reject("ports должны быть целыми 1..65535"), "token": None,
                    "domains": {}, "unresolved": [], "ports": list(ports or DEFAULT_PORTS)}
        if not domains:
            return {**_reject("список доменов пуст"), "token": None,
                    "domains": {}, "unresolved": [], "ports": list(ports or DEFAULT_PORTS)}

        resolution_errors = {}
        resolved = resolve_domain_ips(domains, errors=resolution_errors)
        all_ips = []
        unresolved = []
        for domain, ips in resolved.items():
            if ips:
                all_ips.extend(ips)
            else:
                unresolved.append(domain)
        all_ips = list(dict.fromkeys(all_ips))  # дедуп, порядок сохранён

        ruleset = _working_ruleset(ports)
        ips_arg = " ".join(all_ips) if all_ips else ""
        # Загрузить working-ruleset (пустая таблица) && заполнить её IP через -T replace.
        load = f"printf '{_applescript_text(ruleset)}' | {PFCTL} -a \"{ANCHOR}\" -f -"
        fill = (f"{PFCTL} -a \"{ANCHOR}\" -t {TABLE} -T replace {ips_arg}"
                if ips_arg else ":")  # нет IP — таблица остаётся пустой (правило не сработает)

        tok = _valid_token(token)
        if tok is not None:
            shell_cmd = f"{load} && {fill}"
        else:
            shell_cmd = (
                f"t=$({PFCTL} -E 2>&1) || exit $?; "
                f"printf '%s\\n' \"$t\"; printf '%s\\n' \"$t\" 1>&2; "
                f"{load} && {fill}"
            )
        res = _admin_run(shell_cmd)
        new_token = tok or _parse_token(res.get("out")) or _parse_token(res.get("err"))
        res["token"] = new_token
        res["domains"] = resolved
        res["unresolved"] = unresolved
        # #309: ошибки резолверов (rc!=0/timeout) видны в ответе — домен не выпадает молча.
        res["resolution_errors"] = resolution_errors
        res["ports"] = list(ports or DEFAULT_PORTS)
        if res["ok"] and not new_token:
            res["ok"] = False
            res["err"] = ("pf включён, но release-token не получен — enable-ref может течь; "
                          + (res["err"] or "")).rstrip("; ")
        return res
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        logger.error("enable_isolation failed: %s", exc)
        return {**_reject(f"enable_isolation failed: {exc}"), "token": None,
                "domains": {}, "unresolved": [], "ports": list(ports or DEFAULT_PORTS)}


def refresh_isolation_ips(domains, ports=DEFAULT_PORTS, token=None):
    """Re-dig домены → -T replace IP без перевыпуска токена (periodic refresh).

    IP меняются у CloudFront/Anthropic → re-резолв + обновление таблицы. ruleset НЕ
    перезагружается (только таблица). Требует, что PF уже включён (token захвачен).
    Возвращает dict + domains→ips + unresolved + ports. Не бросает.
    """
    try:
        resolution_errors = {}
        resolved = resolve_domain_ips(domains, errors=resolution_errors)
        all_ips, unresolved = [], []
        for domain, ips in resolved.items():
            if ips:
                all_ips.extend(ips)
            else:
                unresolved.append(domain)
        all_ips = list(dict.fromkeys(all_ips))
        ips_arg = " ".join(all_ips) if all_ips else ""
        # -T replace требует PF включённым. Если не включён — -T молча вернёт ошибку.
        fill = (f"{PFCTL} -a \"{ANCHOR}\" -t {TABLE} -T replace {ips_arg}"
                if ips_arg else f"{PFCTL} -a \"{ANCHOR}\" -t {TABLE} -T flush")
        res = _admin_run(fill)
        res["domains"] = resolved
        res["unresolved"] = unresolved
        # #309: ошибки резолверов видны и в refresh-ответе (канон fail-closed границы).
        res["resolution_errors"] = resolution_errors
        res["ports"] = list(ports or DEFAULT_PORTS)
        return res
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        logger.error("refresh_isolation_ips failed: %s", exc)
        return {**_reject(f"refresh failed: {exc}"),
                "domains": {}, "unresolved": [], "ports": list(ports or DEFAULT_PORTS)}


def disable_isolation(token=None):
    """Снять изоляцию полностью: flush anchor + освободить enable-ref.

    attempt-all, идемпотентно. token из enable_isolation/enable_strict. Не бросает:
    при сбое возвращает ok=False.
    """
    try:
        steps = [f'{PFCTL} -a "{ANCHOR}" -F all']
        tok = _valid_token(token)
        if tok is not None:
            steps.append(f"{PFCTL} -X {tok}")
        body = "; ".join(f"{step} || rc=1" for step in steps)
        return _admin_run(f"rc=0; {body}; exit $rc")
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        logger.error("disable_isolation failed: %s", exc)
        return _reject(f"disable_isolation failed: {exc}")


# ============================ публичный API: codex-изоляция (epic #166) ============================
def enable_codex_isolation(token=None):
    """Загрузить codex-ruleset в sub-anchor com.apple/srouter_isolate/codex.

    Канон как enable_strict: pfctl -E (token, дубль в stderr) && загрузка ruleset. Sub-anchor
    НЕ перетирается операциями родителя (доменная enable/disable_isolation). Не бросает.
    Возвращает dict (ok/cancelled/rc/token/out/err/timeout).
    """
    try:
        ruleset = _codex_ruleset()
        tok = _valid_token(token)
        if tok is not None:
            # токен уже захвачен — только загрузить ruleset (без повторного -E).
            shell_cmd = f"printf '{_applescript_text(ruleset)}' | {PFCTL} -a \"{CODEX_ANCHOR}\" -f -"
        else:
            # -E (token, дубль в stderr) && загрузка ruleset. fail-fast.
            shell_cmd = (
                f"t=$({PFCTL} -E 2>&1) || exit $?; "
                f"printf '%s\\n' \"$t\"; printf '%s\\n' \"$t\" 1>&2; "
                f"printf '{_applescript_text(ruleset)}' | {PFCTL} -a \"{CODEX_ANCHOR}\" -f -"
            )
        res = _admin_run(shell_cmd)
        new_token = tok or _parse_token(res.get("out")) or _parse_token(res.get("err"))
        res["token"] = new_token
        if res["ok"] and not new_token:
            res["ok"] = False
            res["err"] = ("pf включён, но release-token не получен — enable-ref может течь; "
                          + (res["err"] or "")).rstrip("; ")
        return res
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        logger.error("enable_codex_isolation failed: %s", exc)
        return {**_reject(f"enable_codex_isolation failed: {exc}"), "token": None}


def disable_codex_isolation(token=None):
    """Снять codex-ruleset: flush sub-anchor + освободить enable-ref (если token валиден).

    attempt-all, идемпотентно. Flush'ит ТОЛЬКО codex sub-anchor (родительский с доменными
    правилами не трогает). Не бросает.
    """
    try:
        steps = [f'{PFCTL} -a "{CODEX_ANCHOR}" -F all']  # сброс правил + таблиц codex sub-anchor
        tok = _valid_token(token)
        if tok is not None:
            steps.append(f"{PFCTL} -X {tok}")
        body = "; ".join(f"{step} || rc=1" for step in steps)
        return _admin_run(f"rc=0; {body}; exit $rc")
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        logger.error("disable_codex_isolation failed: %s", exc)
        return _reject(f"disable_codex_isolation failed: {exc}")


# ============================ probe (state-only, без привилегий) ============================
def probe_isolation(state_path=None):
    """Статус изоляции для дашборда. НЕ зовёт pfctl (требует root) — только state.

    Возвращает dict со status (ok|warn|down|unknown), phase (strict|working|none),
    domains, ips (снимок из lease), unresolved, ports, applied_at. probe-канон:
    всегда dict со status, не бросает.
    """
    try:
        lease = local_state.load_active_isolate(path=state_path) or {}
        if not lease:
            return {"status": "down", "phase": "none", "domains": [], "ips": {},
                    "unresolved": [], "ports": list(DEFAULT_PORTS), "applied_at": None}
        domains = lease.get("domains", [])
        ips = lease.get("ips", {})
        unresolved = lease.get("unresolved", [])
        ports = lease.get("ports", list(DEFAULT_PORTS))
        phase = lease.get("phase", "working")
        applied_at = lease.get("applied_at")
        has_ips = any(ips.values())
        if phase == "strict":
            status = "warn"   # strict = страховка, рабочей таблицы ещё нет
        elif has_ips:
            status = "ok"
        else:
            status = "warn"   # working, но IP пустые (все домены unresolved)
        return {"status": status, "phase": phase, "domains": domains, "ips": ips,
                "unresolved": unresolved, "ports": ports, "applied_at": applied_at}
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        # fail-closed: любая ошибка чтения state = status unknown (не предполагаем успех)
        logger.warning("probe_isolation failed to read state: %s", exc)
        return {"status": "unknown", "phase": "none", "error": str(exc),
                "domains": [], "ips": {}, "unresolved": [], "ports": list(DEFAULT_PORTS)}


def probe_codex_isolation(state_path=None):
    """Статус codex-изоляции для дашборда. НЕ зовёт pfctl (требует root) — только state.

    Читает codex-lease (runtime.active_codex_isolate). status (ok|down|unknown), token,
    applied_at. probe-канон: всегда dict со status, не бросает.

    Known-limitation: status=ok означает «ruleset загружен в sub-anchor», НЕ «codex
    реально заблокирован» — последнее требует процесса под uid 503 (provisioning, follow-up).
    """
    try:
        lease = local_state.load_active_codex_isolate(path=state_path)
        if not lease:
            return {"status": "down", "token": None, "applied_at": None}
        return {"status": "ok", "token": str(lease.get("token")),
                "applied_at": lease.get("applied_at")}
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        # fail-closed: любая ошибка чтения state = status unknown (не предполагаем успех)
        logger.warning("probe_codex_isolation failed to read state: %s", exc)
        return {"status": "unknown", "token": None, "applied_at": None, "error": str(exc)}


# ============================ provisioning _srouter_codex (uid 503) — issue #186 ============================
# Активация PF kill-switch: правила (user 503) матчат трафик ТОЛЬКО когда системный пользователь
# с этим UID существует (см. known-limitation в _codex_ruleset). Provisioning создаёт его через
# dscl + osascript admin-мост (канон _admin_run: shell_cmd из констант+validated, НЕ через
# privileged_ops.is_allowed whitelist — dscl там нет, и расширять whitelist не нужно, абсолютный
# путь DSCL подходит для прямого моста как PFCTL/OSASCRIPT выше). Идемпотентно, fail-closed.
def probe_codex_user():
    """БЕЗ привилегий: существует ли _srouter_codex с UID 503? Возвращает dict.

    dscl . -read читает локальный узел БЕЗ root (verify-dont-guess). Парсит 'UniqueID: 503'.
    probe-канон: всегда dict, не бросает. provisioned=True ТОЛЬКО при точном совпадении UID
    (строгий boundary, не «имя-достаточно» — fail-closed на wrong-uid).
    Возвращает {provisioned: bool, uid: str|None, name: str|None, gid: str|None, error?}.
    """
    try:
        name = _valid_user_name(CODEX_USER_NAME)
        uid = _valid_uid(CODEX_USER)
        if not name or not uid:
            return {"provisioned": False, "uid": None, "name": None, "gid": None,
                    "error": "константы codex-user невалидны"}
        r = sys_probe.run([DSCL, ".", "-read", f"/Users/{name}", "UniqueID", "PrimaryGroupID"],
                          timeout=5)
        if r.get("timeout") or r.get("rc") != 0:
            err = r.get("err") or ""
            # missing = определённо нет записи: dscl-нотфаунд (rc 56 + eDSRecordNotFound)
            # ИЛИ бинаря dscl нет вовсе (rc=None + FileNotFoundError — probe_manager.run
            # глотает OSError сам, не бросает; Linux/CI, acceptance 2026-10-10).
            missing = ((not r.get("timeout")) and r.get("rc") == 56
                       and "eDSRecordNotFound" in err) or \
                      (r.get("rc") is None and err.startswith("FileNotFoundError"))
            return {"provisioned": False, "uid": None, "name": None, "gid": None,
                    "missing": missing, "error": None if missing else (err or "dscl read failed")}
        found_uid = None
        found_gid = None
        for line in (r.get("out") or "").splitlines():
            line = line.strip()
            if line.startswith("UniqueID:"):
                found_uid = line.split(":", 1)[1].strip()
            elif line.startswith("PrimaryGroupID:"):
                found_gid = line.split(":", 1)[1].strip()
        provisioned = (found_uid == uid)
        return {"provisioned": provisioned,
                "uid": found_uid,
                "name": name if provisioned else None,
                "gid": found_gid if provisioned else None,
                "error": None if found_uid else "UniqueID отсутствует"}
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        # fail-closed: любая ошибка чтения dscl = not provisioned (не предполагаем успех)
        logger.warning("probe_codex_user failed to read user: %s", exc)
        return {"provisioned": False, "uid": None, "name": None, "gid": None, "error": str(exc)}


def _uid_in_use(uid):
    """БЕЗ привилегий: True если uid занят ЛЮБЫМ пользователем (кроме нашего имени).

    dscl . -list /Users UniqueID читает локальный узел без root. fail-closed: при timeout/
    сбое/невалидном uid → True (не создаём поверх неизвестного). Наше имя (уже provisioned)
    легитимно и НЕ считается занятием.
    """
    try:
        u = _valid_uid(uid)
        if not u:
            return True  # невалидный uid → fail-closed «занят»
        r = sys_probe.run([DSCL, ".", "-list", "/Users", "UniqueID"], timeout=5)
        if r.get("timeout") or r.get("rc") != 0:
            return True  # не смогли проверить → не создаём
        for line in (r.get("out") or "").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[-1] == u:
                if parts[0] == CODEX_USER_NAME:
                    continue  # наше имя — легитимно (уже provisioned)
                return True
        return False
    except Exception:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        # fail-closed: при любой ошибке считаем uid заняты (не создаём поверх неизвестного)
        return True


def provision_codex_user():
    """Идемпотентное создание _srouter_codex (UID 503) через osascript admin-мост.

    1. probe_codex_user() → если уже provisioned с правильным UID → no-op ok.
    2. _uid_in_use(503) → если занят ЧУЖИМ именем → fail-closed reject (НЕ перезаписываем).
    3. Иначе одна osascript-инвокация: dscl-create цепочка (fail-fast &&), все значения из констант.

    Канон _admin_run: shell_cmd собран ТОЛЬКО из констант (DSCL, CODEX_USER_*) и validated
    значений (record из _valid_user_name → только [_A-Za-z0-9/]). Пользовательских строк в shell
    нет (нет вектора атаки). Возвращает dict формы _isolate_result (ok/cancelled/rc/out/err/timeout).
    Не бросает: при сбое ok=False.
    Порядок UniqueID первым семантически яснее (объявляет идентификатор); dscl create свойств
    идемпотентен → при partial-fail re-install добивает (сходится).
    """
    try:
        existing = probe_codex_user()
        if existing.get("provisioned"):
            return {"ok": True, "cancelled": False, "rc": 0, "out": "",
                    "err": "already provisioned", "timeout": False}
        if existing.get("error"):
            return _reject(f"не удалось проверить codex-user: {existing['error']}")
        # fail-closed: UID занят другим пользователем → не перезаписывать.
        if _uid_in_use(CODEX_USER):
            return {**_reject(f"UID {CODEX_USER} занят другим пользователем — provisioning отменён"),
                    "cancelled": False}
        name = _valid_user_name(CODEX_USER_NAME)
        uid = _valid_uid(CODEX_USER)
        gid = _valid_uid(CODEX_USER_GID)
        realname = _valid_realname(CODEX_USER_REALNAME)  # shlex.quote — пробел safe (канон _admin_run)
        if not (name and uid and gid and realname):
            return _reject("константы codex-user невалидны")
        record = f"/Users/{name}"
        steps = [
            f"{DSCL} . -create {record} UniqueID {uid}",
            f"{DSCL} . -create {record} PrimaryGroupID {gid}",
            f"{DSCL} . -create {record} UserShell {CODEX_USER_SHELL}",
            f"{DSCL} . -create {record} RealName {realname}",
            f"{DSCL} . -create {record} NFSHomeDirectory {CODEX_USER_HOME}",
        ]
        shell_cmd = " && ".join(steps)
        return _admin_run(shell_cmd)
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        logger.error("provision_codex_user failed: %s", exc)
        return _reject(f"provision_codex_user failed: {exc}")


def deprovision_codex_user():
    """Идемпотентное удаление _srouter_codex через штатный диалог sysadminctl.

    Подтверждённо отсутствующая запись → no-op ok. Ошибка чтения/чужой UID → отказ.
    Иначе интерактивный вызов с последующей проверкой отсутствия:
    sysadminctl -deleteUser _srouter_codex (не dscl: policy-прослойка macOS
    отказывает dscl на accountPolicyData-записях — eDSPermissionError инцидент
    2026-10-10; без флагов — дефолт home не трогает, /var/empty остаётся).
    Идемпотентно:
    на гонку (delete кем-то между probe и delete) — repeatable. Возвращает dict _isolate_result.
    Не бросает: при сбое ok=False.
    """
    try:
        existing = probe_codex_user()
        if existing.get("missing"):
            return {"ok": True, "cancelled": False, "rc": 0, "out": "",
                    "err": "not provisioned", "timeout": False}
        if not existing.get("provisioned"):
            return _reject(f"codex-user не удалён: {existing.get('error') or 'UID не совпадает'}")
        name = _valid_user_name(CODEX_USER_NAME)
        if not name:
            return _reject("константа codex-user name невалидна")
        # Native authorization + first-use TCC can require two dialogs; allow time for both.
        deleted = _isolate_result(sys_probe.run(
            [SYSADMINCTL, "interactive", "-deleteUser", name], timeout=180))
        after = probe_codex_user()
        if after.get("missing"):
            return {**deleted, "ok": True, "rc": 0, "cancelled": False, "timeout": False, "err": ""}
        if not deleted.get("ok"):
            return deleted
        if not after.get("missing"):
            return {**deleted, "ok": False, "err": "codex-user не подтверждённо удалён: "
                    + (after.get("error") or deleted.get("err") or "запись ещё существует")}
        return deleted
    except Exception as exc:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        logger.error("deprovision_codex_user failed: %s", exc)
        return _reject(f"deprovision_codex_user failed: {exc}")


# ============================ CLI (для launchd jobs) ============================
def main(argv=None):
    """CLI для launchd: enable/disable/refresh/enable-strict/disable-strict/status + codex.

    Fail-closed обёртка (issue #260): launchd не различает «упало со стеком» и «вернуло 2»
    иначе как по коду возврата, поэтому CLI обязан держать тот же контракт, что и движок —
    всегда int, никогда исключение. Гейт один, в корне: ветки ниже читают local_state ДО
    вызова движка, и оборачивать каждую по отдельности значило бы плодить дублирующий слой.

    SystemExit пробрасывается намеренно: argparse завершает так штатный `--help`/ошибку
    разбора аргументов, и подменять её кодом 2 значило бы ломать контракт argparse.
    """
    try:
        return _main_impl(argv)
    except Exception:  # noqa: BLE001 — fail-closed контракт, см. модульный docstring
        # logger.exception (не .error): обёртка ловит ВСЁ тело CLI, поэтому без трейсбека
        # непредвиденный сбой не локализуется до ветки. launchd пишет stderr в plist-лог —
        # стек там единственный способ узнать, где именно упало (канон noisy-log).
        logger.exception("isolate_firewall CLI failed")
        return 2


def _main_impl(argv=None):
    """Тело CLI. Бросать МОЖЕТ — исключения ловит fail-closed обёртка main()."""
    import argparse
    p = argparse.ArgumentParser(prog="isolate_firewall", description="PF-изоляция Proxy-доменов.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("enable-strict", help="Фаза 1: подсети Anthropic (RunAtLoad).")
    sub.add_parser("disable-strict", help="Снять strict (escape-hatch).")
    pe = sub.add_parser("enable", help="Фаза 2: конкретные IP (dig+pfctl).")
    pe.add_argument("--state", default=None)
    pd = sub.add_parser("disable", help="Снять изоляцию.")
    pd.add_argument("--state", default=None)
    pr = sub.add_parser("refresh", help="Re-dig + -T replace.")
    pr.add_argument("--state", default=None)
    sub.add_parser("status", help="Статус (state-only).").add_argument("--state", default=None)
    # codex-изоляция (epic #166): sub-anchor com.apple/srouter_isolate/codex.
    sub.add_parser("enable-codex", help="Включить PF codex-изоляцию (sub-anchor, kill-switch).")
    sub.add_parser("disable-codex", help="Снять codex-изоляцию (flush sub-anchor).")
    sub.add_parser("status-codex", help="Статус codex-изоляции (state-only).").add_argument("--state", default=None)
    # provisioning _srouter_codex (uid 503) — issue #186: активация PF kill-switch.
    sub.add_parser("provision-codex-user", help="Создать системного пользователя _srouter_codex (uid 503) — активация PF.")
    sub.add_parser("deprovision-codex-user", help="Удалить _srouter_codex (uid 503).")
    sub.add_parser("status-codex-user", help="Статус provisioning _srouter_codex (uid 503, без привилегий).")
    args = p.parse_args(argv)

    if args.cmd == "enable-strict":
        r = enable_strict()
        print(f"strict: ok={r.get('ok')} token={r.get('token')}")
        return 0 if r.get("ok") else 2
    if args.cmd == "disable-strict":
        r = disable_strict()
        return 0 if r.get("ok") else 2
    if args.cmd == "status":
        print(probe_isolation(getattr(args, "state", None)))
        return 0
    if args.cmd == "status-codex":
        print(probe_codex_isolation(getattr(args, "state", None)))
        return 0
    if args.cmd == "enable-codex":
        import time
        lease = local_state.load_active_codex_isolate(path=getattr(args, "state", None)) or {}
        r = enable_codex_isolation(token=lease.get("token"))
        if r.get("ok"):
            local_state.save_active_codex_isolate(
                {"token": r.get("token"), "applied_at": time.time()})
        print(f"enable-codex: ok={r.get('ok')} token={r.get('token')}")
        return 0 if r.get("ok") else 2
    if args.cmd == "disable-codex":
        lease = local_state.load_active_codex_isolate(path=getattr(args, "state", None)) or {}
        r = disable_codex_isolation(token=lease.get("token"))
        if r.get("ok"):
            local_state.clear_active_codex_isolate(path=getattr(args, "state", None))
        return 0 if r.get("ok") else 2
    if args.cmd == "status-codex-user":
        print(probe_codex_user())
        return 0
    if args.cmd == "provision-codex-user":
        r = provision_codex_user()
        print(f"provision-codex-user: ok={r.get('ok')} {r.get('err') or ''}")
        return 0 if r.get("ok") else 2
    if args.cmd == "deprovision-codex-user":
        r = deprovision_codex_user()
        print(f"deprovision-codex-user: ok={r.get('ok')} {r.get('err') or ''}")
        return 0 if r.get("ok") else 2
    # enable/disable/refresh — читают lease из state для token/доменов
    lease = local_state.load_active_isolate(path=getattr(args, "state", None)) or {}
    cfg = local_state.load_state(path=getattr(args, "state", None)) or {}
    iso_cfg = (cfg.get("isolate") if isinstance(cfg, dict) else {}) or {}
    domains = iso_cfg.get("domains") or list(DEFAULT_DOMAINS)
    ports = iso_cfg.get("ports") or list(DEFAULT_PORTS)
    token = lease.get("token")
    if args.cmd == "enable":
        r = enable_isolation(domains, ports=ports, token=token)
        print(f"enable: ok={r.get('ok')} token={r.get('token')} unresolved={r.get('unresolved')}")
        return 0 if r.get("ok") else 2
    if args.cmd == "disable":
        r = disable_isolation(token=token)
        return 0 if r.get("ok") else 2
    if args.cmd == "refresh":
        r = refresh_isolation_ips(domains, ports=ports, token=token)
        print(f"refresh: ok={r.get('ok')} unresolved={r.get('unresolved')}")
        return 0 if r.get("ok") else 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
