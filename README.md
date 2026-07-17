# TCP Port Scanner 🌐🔎

[![CI](https://github.com/koushikchowdary6/tcp-port-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/koushikchowdary6/tcp-port-scanner/actions/workflows/ci.yml)

A fast, concurrent **TCP port scanner** with service-banner grabbing, written
in pure Python standard library — no root, no third-party dependencies. Scans
a host across a thread pool and, for each open port, tries to read a short
service banner and label the well-known service.

> ⚠️ Scan only hosts you own or are explicitly authorized to test. Unauthorized
> port scanning may be illegal.

## Features

- Concurrent scanning via a configurable thread pool
- Flexible port specs: `22,80,443` or ranges `8000-8100` or a built-in common-ports list
- Banner grabbing + well-known service labelling (ssh, http, mysql, redis, …)
- JSON output for piping into other tools
- Fully unit-tested, including a live localhost server fixture

## Usage

```bash
python src/port_scanner.py 127.0.0.1                     # common ports
python src/port_scanner.py 127.0.0.1 --ports 22,80,8000-8100
python src/port_scanner.py example.com --ports 1-1024 --json
python src/port_scanner.py 10.0.0.5 --timeout 0.5 --workers 200
```

Example:

```
Scanned 26 ports on 127.0.0.1 — 2 open

  22/tcp    (ssh)
      banner: SSH-2.0-OpenSSH_9.0
  6379/tcp  (redis)
```

## Tests

```bash
pip install pytest && python -m pytest tests/ -v
```

9 tests cover port-spec parsing (including invalid input) and the scanner
itself against a throwaway localhost server — open-port detection, banner
reads, and closed-port handling.

## How it works

Each port is checked with a non-blocking `connect_ex`; open ports get a short
`recv` for the banner. `concurrent.futures.ThreadPoolExecutor` fans the work
out so a wide scan finishes quickly despite per-socket timeouts.

## Author

Koushik Chowdary — [LinkedIn](https://linkedin.com/in/koushik-chowdary) · [GitHub](https://github.com/koushikchowdary6)
