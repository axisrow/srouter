"""Проверка первого пакета на выделенном интерфейсе двух тестовых macOS VM."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import time

from stand import guard

# Тест только для неизвестного клиента. Параметры фиксированы, никаких чужих портов.
PORT = 38961
PAYLOAD = b"srouter-lab-control\n"


def exact(conn):
    """Контрольное сообщение целиком: короткий recv не считается ни ответом, ни его отсутствием."""
    data = b""
    while len(data) < len(PAYLOAD):
        piece = conn.recv(64)
        if not piece:
            break
        data += piece
    return data


def send(host, udp):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as conn:
        conn.settimeout(4)
        conn.connect((host, PORT))
        conn.sendall(PAYLOAD)
        return exact(conn)[:len(PAYLOAD)] == PAYLOAD


def receive(host, udp):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sock:
        sock.bind((host, PORT))
        sock.settimeout(90)
        if udp:
            payload, peer = sock.recvfrom(64)
            if payload == PAYLOAD:
                sock.sendto(PAYLOAD, peer)
        else:
            sock.listen(1)
            session, _ = sock.accept()
            with session:
                session.settimeout(3)
                payload = exact(session)
                if payload == PAYLOAD:
                    session.sendall(PAYLOAD)
        if payload != PAYLOAD:
            raise RuntimeError("Неверное контрольное сообщение")


def check(host, udp, iface, uid):
    if os.getuid() != 0 or uid is None or uid < 501 or not re.fullmatch("en[0-9]+", iface or ""):
        raise SystemExit("Нужны root внутри ВМ, тестовый UID и точный интерфейс enN")
    proto = "udp" if udp else "tcp"
    capture = ["/usr/sbin/tcpdump", "-nn", "-i", iface, "-tt", "-l", "-q", "-s", "96",
               f"{proto} and dst host {host} and dst port {PORT}"]
    with subprocess.Popen(capture, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
                          env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}) as proc:
        try:
            if not proc.stderr or not proc.stdout:
                raise RuntimeError("Проверка недоступна")
            deadline = time.monotonic() + 6
            while select.select([proc.stderr], [], [], max(0, deadline - time.monotonic()))[0]:
                line = proc.stderr.readline()
                if not line:
                    raise RuntimeError("tcpdump не запущен")
                if b"listening on " in line:
                    break
            else:
                raise RuntimeError("Нет готовности tcpdump")
            child = ["/usr/bin/sudo", "-n", "-u", f"#{uid}", "/usr/bin/env", "SROUTER_VM_ACCEPTANCE=1",
                     sys.executable, "-B", str(Path(__file__).resolve()), "probe", host]
            if udp:
                child.append("--udp")
            result = subprocess.run(child, capture_output=True, timeout=15)
            if result.returncode != 0 or result.stdout.strip() != b"probe-started":
                raise RuntimeError("Дочерний процесс не выполнил отрицательную проверку")
            if select.select([proc.stdout], [], [], 1.5)[0]:
                raise RuntimeError("Обнаружен пакет до положительного контроля или tcpdump завершился")
            before = time.time()
            if not send(host, udp):
                raise RuntimeError("Контрольный процесс не получил ответ")
            if not select.select([proc.stdout], [], [], 4)[0]:
                raise RuntimeError("Положительный контроль не виден на интерфейсе")
            stamp = float(proc.stdout.readline().split()[0])
            if stamp < before or proc.poll() is not None:
                raise RuntimeError("Пакет дочернего процесса предшествует контролю")
        finally:
            if proc.poll() is None:
                proc.terminate()
            _, err = proc.communicate(timeout=5)
        if not re.search(rb"(?m)^0 packets dropped by kernel", err):
            raise RuntimeError("Нет подтверждения полноты захвата")
    print(json.dumps({"protocol": proto, "family": 6 if ":" in host else 4, "blocked": True, "control": True}))


def probe(host, udp):
    """Ответ запрещённого получателя — провал; любая ошибка отправки означает, что ответа нет."""
    print("probe-started", flush=True)
    try:
        if send(host, udp):
            raise SystemExit("Есть ответ от запрещённого получателя")
    except OSError:
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("receive", "check", "probe"))
    parser.add_argument("address")
    parser.add_argument("--udp", action="store_true")
    parser.add_argument("--iface")
    parser.add_argument("--uid", type=int)
    args = parser.parse_args()
    guard()
    if "%" in args.address:
        parser.error("Нужен адрес серверной ВМ в выделенной сети")
    try:
        ip = ipaddress.ip_address(args.address)
    except ValueError:
        ip = None
    if ip is None or not any(ip in ipaddress.ip_network(net) for net in
                             ("10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12", "fd00::/8")):
        parser.error("Нужен адрес серверной ВМ в выделенной сети")
    if args.action == "receive":
        receive(str(ip), args.udp)
    elif args.action == "check":
        check(str(ip), args.udp, args.iface, args.uid)
    else:
        probe(str(ip), args.udp)


if __name__ == "__main__":
    main()
