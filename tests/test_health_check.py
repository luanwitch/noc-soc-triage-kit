"""Testes unitarios offline para o health_check NOC (sem rede ou banco real)."""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src import health_check as hc


class _DummySocket:
    def __enter__(self) -> "_DummySocket":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        return None


def test_classify_latency_status_boundaries() -> None:
    assert hc.classify_latency_status(10.0, warn_ms=150.0, crit_ms=500.0) == "OK"
    assert hc.classify_latency_status(150.0, warn_ms=150.0, crit_ms=500.0) == "WARN"
    assert hc.classify_latency_status(499.9, warn_ms=150.0, crit_ms=500.0) == "WARN"
    assert hc.classify_latency_status(500.0, warn_ms=150.0, crit_ms=500.0) == "CRIT"


def test_parse_tcp_target_spec() -> None:
    assert hc.parse_tcp_target_spec("postgres_local=localhost:5432") == (
        "postgres_local",
        "localhost",
        5432,
    )
    assert hc.parse_tcp_target_spec("10.20.1.25:8080") == (
        "tcp_10.20.1.25_8080",
        "10.20.1.25",
        8080,
    )
    with pytest.raises(ValueError):
        hc.parse_tcp_target_spec("localhost_sem_porta")
    with pytest.raises(ValueError):
        hc.parse_tcp_target_spec("localhost:70000")


def test_check_tcp_endpoint_statuses_with_mock(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1) OK (20 ms)
    ticks = iter([10.0, 10.020])
    monkeypatch.setattr(hc.time, "perf_counter", lambda: next(ticks))
    monkeypatch.setattr(hc.socket, "create_connection", lambda addr, timeout: _DummySocket())
    res_ok = hc.check_tcp_endpoint("postgres_local", "localhost", 5432, warn_ms=150.0, crit_ms=500.0)
    assert res_ok.status == "OK"
    assert res_ok.latency_ms == 20.0

    # 2) WARN (220 ms)
    ticks_warn = iter([20.0, 20.220])
    monkeypatch.setattr(hc.time, "perf_counter", lambda: next(ticks_warn))
    res_warn = hc.check_tcp_endpoint("postgres_local", "localhost", 5432, warn_ms=150.0, crit_ms=500.0)
    assert res_warn.status == "WARN"
    assert res_warn.latency_ms == 220.0

    # 3) CRIT por timeout/erro de conexao
    ticks_err = iter([30.0, 32.0])
    monkeypatch.setattr(hc.time, "perf_counter", lambda: next(ticks_err))

    def _raise_refused(addr, timeout):
        raise ConnectionRefusedError("Connection refused")

    monkeypatch.setattr(hc.socket, "create_connection", _raise_refused)
    res_crit = hc.check_tcp_endpoint("postgres_local", "localhost", 5432)
    assert res_crit.status == "CRIT"
    assert "Falha na conexao TCP" in res_crit.detail


def test_check_dns_resolution_with_mock(monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = iter([1.0, 1.005])
    monkeypatch.setattr(hc.time, "perf_counter", lambda: next(ticks))
    monkeypatch.setattr(
        hc.socket,
        "getaddrinfo",
        lambda host, port, proto=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ],
    )
    res_ok = hc.check_dns_resolution("localhost")
    assert res_ok.status == "OK"
    assert res_ok.resolved_ips == ("127.0.0.1",)

    ticks_fail = iter([2.0, 2.010])
    monkeypatch.setattr(hc.time, "perf_counter", lambda: next(ticks_fail))

    def _raise_gaierror(*args, **kwargs):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr(hc.socket, "getaddrinfo", _raise_gaierror)
    res_fail = hc.check_dns_resolution("inexistente.local")
    assert res_fail.status == "CRIT"
    assert "Falha na resolucao DNS" in res_fail.detail


def test_run_health_checks_and_cli_exit_codes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    ticks = iter([1.0, 1.010, 2.0, 2.005])
    monkeypatch.setattr(hc.time, "perf_counter", lambda: next(ticks))
    monkeypatch.setattr(hc.socket, "create_connection", lambda addr, timeout: _DummySocket())
    monkeypatch.setattr(
        hc.socket,
        "getaddrinfo",
        lambda host, port, proto=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ],
    )

    json_out = tmp_path / "health.json"
    code = hc.main(["--format", "both", "--json-out", str(json_out)])
    assert code == 0

    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["overall_status"] == "OK"
    assert data["summary"] == {"OK": 2, "WARN": 0, "CRIT": 0}
    assert len(data["checks"]) == 2

    # Forca 1 WARN -> codigo de retorno 1
    ticks_warn = iter([1.0, 1.250, 2.0, 2.005])
    monkeypatch.setattr(hc.time, "perf_counter", lambda: next(ticks_warn))
    assert hc.main(["--format", "table"]) == 1

    # Forca 1 CRIT -> codigo de retorno 2
    def _raise_timeout(addr, timeout):
        raise TimeoutError("timed out")

    ticks_crit = iter([1.0, 3.0, 4.0, 4.005])
    monkeypatch.setattr(hc.time, "perf_counter", lambda: next(ticks_crit))
    monkeypatch.setattr(hc.socket, "create_connection", _raise_timeout)
    assert hc.main(["--format", "json"]) == 2
