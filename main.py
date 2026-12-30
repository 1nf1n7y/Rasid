#!/usr/bin/env python3

# Rasid - Iraqi OSINT & Scanner
# Made by 1nf1n7y

import re
import sys
from modules import port_scan
from modules.banner import grab_banner


def format_version(banner: str | None) -> str:
    if not banner:
        return "Unknown"
    cleaned = re.sub(r"^server:\s*", "", banner.strip(), flags=re.IGNORECASE)
    return cleaned or "Unknown"


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python3 main.py <target>")
        print("Example: python3 main.py example.com")
        return

    target = sys.argv[1]
    print(f"[+] Rasid started on: {target}")
    print("[*] Scanning...")
    open_ports = port_scan.run(target) or []

    results = []
    for port in open_ports:
        banner = grab_banner(target, port)
        results.append((port, banner))

    print(f"{'PORT':<8}{'STATE':<8}{'SERVICE':<15}VERSION")

    for port, banner in results:
        service = port_scan.PORTS.get(port, "unknown")
        version = format_version(banner)
        print(f"{port:<8}{'open':<8}{service:<15}{version}")


if __name__ == "__main__":
    main()