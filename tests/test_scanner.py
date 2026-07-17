import socket
import threading
import time
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from port_scanner import parse_ports, scan_port, scan
import pytest


def test_parse_single_ports():
    assert parse_ports("22,80,443") == [22, 80, 443]


def test_parse_range():
    assert parse_ports("8000-8003") == [8000, 8001, 8002, 8003]


def test_parse_mixed_and_dedup():
    assert parse_ports("80,80,100-102") == [80, 100, 101, 102]


def test_parse_invalid_range_raises():
    with pytest.raises(ValueError):
        parse_ports("100-50")


def test_parse_out_of_bounds_raises():
    with pytest.raises(ValueError):
        parse_ports("70000")


def _start_dummy_server(banner: bytes | None = None):
    """Start a throwaway TCP server on an ephemeral port; return (port, stop)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            if banner:
                try:
                    conn.sendall(banner)
                except OSError:
                    pass
            time.sleep(0.1)
            conn.close()
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return port, stop


def test_scan_detects_open_port():
    port, stop = _start_dummy_server()
    try:
        result = scan_port("127.0.0.1", port, timeout=1.0)
        assert result.open is True
        assert result.port == port
    finally:
        stop.set()


def test_scan_reads_banner():
    port, stop = _start_dummy_server(banner=b"SSH-2.0-OpenSSH_9.0\r\n")
    try:
        result = scan_port("127.0.0.1", port, timeout=1.0)
        assert result.open is True
        assert "OpenSSH" in result.banner
    finally:
        stop.set()


def test_closed_port_reported_closed():
    # Port 1 is almost never open for a normal user process.
    result = scan_port("127.0.0.1", 1, timeout=0.5)
    assert result.open is False


def test_scan_multiple_ports_returns_sorted():
    port, stop = _start_dummy_server()
    try:
        results = scan("127.0.0.1", [port, 1], timeout=0.5)
        assert [r.port for r in results] == sorted([port, 1])
    finally:
        stop.set()
