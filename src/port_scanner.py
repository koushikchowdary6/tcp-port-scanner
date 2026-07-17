#!/usr/bin/env python3
"""Concurrent TCP port scanner with banner grabbing.

Scans a host for open TCP ports using a thread pool, and for each open port
tries to read a short service banner. Pure standard library (socket +
concurrent.futures) -- no root and no third-party dependencies.

Usage:
    python3 src/port_scanner.py scanme.example.com
    python3 src/port_scanner.py 127.0.0.1 --ports 22,80,443,8000-8100
    python3 src/port_scanner.py 10.0.0.5 --top-100 --json

Use only against hosts you are authorized to scan.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import socket
import sys
from dataclasses import dataclass, asdict

# A compact list of commonly interesting ports for the --top-ports default.
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017,
]

# Well-known port -> service name, for a friendlier report.
SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 3306: "mysql",
    3389: "rdp", 5432: "postgres", 5900: "vnc", 6379: "redis", 8080: "http-alt",
    9200: "elasticsearch", 27017: "mongodb",
}


@dataclass
class PortResult:
    port: int
    open: bool
    service: str = ""
    banner: str = ""


def parse_ports(spec: str) -> list[int]:
    """Parse a spec like '22,80,8000-8100' into a sorted list of ports."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo_i, hi_i = int(lo), int(hi)
            if lo_i > hi_i or lo_i < 1 or hi_i > 65535:
                raise ValueError(f"invalid port range: {part}")
            ports.update(range(lo_i, hi_i + 1))
        else:
            p = int(part)
            if not 1 <= p <= 65535:
                raise ValueError(f"invalid port: {part}")
            ports.add(p)
    return sorted(ports)


def scan_port(host: str, port: int, timeout: float = 1.0) -> PortResult:
    """Try to connect to host:port; if open, attempt a short banner read."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((host, port)) != 0:
                return PortResult(port, open=False)
        except (socket.gaierror, OSError):
            return PortResult(port, open=False)

        service = SERVICE_NAMES.get(port, "")
        banner = ""
        try:
            sock.settimeout(0.8)
            data = sock.recv(128)
            banner = data.decode("latin-1", errors="replace").strip()
        except (socket.timeout, OSError):
            banner = ""
        return PortResult(port, open=True, service=service, banner=banner)


def scan(host: str, ports: list[int], workers: int = 100, timeout: float = 1.0) -> list[PortResult]:
    results: list[PortResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan_port, host, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            results.append(fut.result())
    return sorted(results, key=lambda r: r.port)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Concurrent TCP port scanner with banner grabbing")
    parser.add_argument("host", help="hostname or IP to scan")
    parser.add_argument("--ports", help="ports/ranges, e.g. '22,80,8000-8100'")
    parser.add_argument("--top-ports", action="store_true",
                        help=f"scan {len(COMMON_PORTS)} common ports (default if --ports omitted)")
    parser.add_argument("--timeout", type=float, default=1.0, help="per-port timeout in seconds")
    parser.add_argument("--workers", type=int, default=100, help="concurrent connection workers")
    parser.add_argument("--json", action="store_true", help="emit results as JSON")
    args = parser.parse_args(argv)

    try:
        ports = parse_ports(args.ports) if args.ports else COMMON_PORTS
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    results = scan(args.host, ports, workers=args.workers, timeout=args.timeout)
    open_ports = [r for r in results if r.open]

    if args.json:
        print(json.dumps([asdict(r) for r in open_ports], indent=2))
    else:
        print(f"Scanned {len(ports)} ports on {args.host} — {len(open_ports)} open\n")
        for r in open_ports:
            label = f"{r.port}/tcp"
            svc = f" ({r.service})" if r.service else ""
            print(f"  {label:10}{svc}")
            if r.banner:
                print(f"      banner: {r.banner[:80]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
