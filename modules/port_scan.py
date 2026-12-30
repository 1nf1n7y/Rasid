#!/usr/bin/env python3

from concurrent.futures import ThreadPoolExecutor, as_completed
import socket

PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    512: "exec",
    513: "login",
    514: "shell",
    1099: "java-rmi",
    1524: "ingreslock",
    2121: "ftp",
    3306: "mysql",
    5432: "postgresql",
    5900: "vnc",
    6000: "x11",
    6667: "irc",
    8009: "ajp13",
    8080: "http-proxy",
    8180: "http",
}


def _check_port(target_ip: str, port: int, timeout: float = 1.0) -> int | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((target_ip, port)) == 0:
                return port
    except OSError:
        return None
    return None


def run(target: str, timeout: float = 1.0, max_workers: int = 20) -> list[int]:
    print(f"\n[*] Now scanning ports on {target} ...")
    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror as exc:
        print(f"[!] Could not resolve target '{target}': {exc}")
        return []

    open_ports: list[int] = []
    workers = max(1, min(max_workers, len(PORTS) or 1))

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(_check_port, target_ip, port, timeout): port
            for port in PORTS
        }
        for future in as_completed(futures):
            port = future.result()
            if port is not None:
                open_ports.append(port)

    open_ports.sort()

    if not open_ports:
        print("No open ports found")

    return open_ports