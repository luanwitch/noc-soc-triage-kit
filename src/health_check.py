"""Verificador de disponibilidade TCP e resolucao DNS para triagem NOC."""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, Sequence

HealthStatus = Literal["OK", "WARN", "CRIT"]

DEFAULT_TCP_TARGETS: tuple[tuple[str, str, int], ...] = (("postgres_local", "localhost", 5432),)
DEFAULT_DNS_TARGETS: tuple[str, ...] = ("localhost",)
DEFAULT_TIMEOUT_SECONDS = 2.0
DEFAULT_WARN_MS = 150.0
DEFAULT_CRIT_MS = 500.0

_STATUS_RANK: dict[HealthStatus, int] = {"OK": 1, "WARN": 2, "CRIT": 3}


@dataclass(frozen=True)
class CheckResult:
    """Resultado individual de uma verificacao TCP ou DNS."""

    name: str
    check_type: Literal["tcp", "dns"]
    target: str
    status: HealthStatus
    latency_ms: float | None
    detail: str
    resolved_ips: tuple[str, ...] = ()


@dataclass(frozen=True)
class HealthReport:
    """Relatorio consolidado de health check."""

    checked_at: str
    overall_status: HealthStatus
    warn_ms: float
    crit_ms: float
    timeout_seconds: float
    summary: dict[HealthStatus, int]
    checks: tuple[CheckResult, ...]

    def to_dict(self) -> dict[str, Any]:
        """Converte o relatorio para dicionario serializavel em JSON."""
        return asdict(self)


def classify_latency_status(
    latency_ms: float,
    *,
    warn_ms: float = DEFAULT_WARN_MS,
    crit_ms: float = DEFAULT_CRIT_MS,
) -> HealthStatus:
    """Classifica latencia em ms nos niveis OK, WARN ou CRIT."""
    if latency_ms >= crit_ms:
        return "CRIT"
    if latency_ms >= warn_ms:
        return "WARN"
    return "OK"


def check_tcp_endpoint(
    name: str,
    host: str,
    port: int,
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    warn_ms: float = DEFAULT_WARN_MS,
    crit_ms: float = DEFAULT_CRIT_MS,
) -> CheckResult:
    """Testa handshake TCP e mede latencia em milissegundos."""
    target = f"{host}:{port}"
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout_seconds):
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    except (OSError, TimeoutError) as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return CheckResult(
            name=name,
            check_type="tcp",
            target=target,
            status="CRIT",
            latency_ms=elapsed_ms,
            detail=f"Falha na conexao TCP: {exc}",
        )

    status = classify_latency_status(elapsed_ms, warn_ms=warn_ms, crit_ms=crit_ms)
    detail = f"Conexao TCP estabelecida em {elapsed_ms} ms"
    return CheckResult(
        name=name,
        check_type="tcp",
        target=target,
        status=status,
        latency_ms=elapsed_ms,
        detail=detail,
    )


def check_dns_resolution(
    hostname: str,
    *,
    warn_ms: float = DEFAULT_WARN_MS,
    crit_ms: float = DEFAULT_CRIT_MS,
) -> CheckResult:
    """Testa resolucao DNS via socket.getaddrinfo e mede latencia em ms."""
    started = time.perf_counter()
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return CheckResult(
            name=f"dns_{hostname}",
            check_type="dns",
            target=hostname,
            status="CRIT",
            latency_ms=elapsed_ms,
            detail=f"Falha na resolucao DNS: {exc}",
        )

    ips = tuple(sorted({str(item[4][0]) for item in infos if item[4]}))
    if not ips:
        return CheckResult(
            name=f"dns_{hostname}",
            check_type="dns",
            target=hostname,
            status="CRIT",
            latency_ms=elapsed_ms,
            detail="Resolucao DNS retornou lista vazia de enderecos",
        )

    status = classify_latency_status(elapsed_ms, warn_ms=warn_ms, crit_ms=crit_ms)
    return CheckResult(
        name=f"dns_{hostname}",
        check_type="dns",
        target=hostname,
        status=status,
        latency_ms=elapsed_ms,
        detail=f"Resolvido para {', '.join(ips)} em {elapsed_ms} ms",
        resolved_ips=ips,
    )


def parse_tcp_target_spec(spec: str) -> tuple[str, str, int]:
    """Converte 'nome=host:port' ou 'host:port' em tupla (name, host, port)."""
    raw = spec.strip()
    if "=" in raw:
        name, endpoint = raw.split("=", 1)
    else:
        endpoint = raw
        name = f"tcp_{endpoint.replace(':', '_')}"

    if ":" not in endpoint:
        raise ValueError(f"Alvo TCP invalido (esperado host:port): {spec!r}")

    host, port_str = endpoint.rsplit(":", 1)
    port = int(port_str)
    if not host.strip() or not (1 <= port <= 65535):
        raise ValueError(f"Host ou porta invalidos em alvo TCP: {spec!r}")

    return name.strip(), host.strip(), port


def run_health_checks(
    tcp_targets: Sequence[tuple[str, str, int]] = DEFAULT_TCP_TARGETS,
    dns_targets: Sequence[str] = DEFAULT_DNS_TARGETS,
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    warn_ms: float = DEFAULT_WARN_MS,
    crit_ms: float = DEFAULT_CRIT_MS,
) -> HealthReport:
    """Executa verificacoes TCP e DNS e consolida HealthReport."""
    if warn_ms <= 0 or crit_ms <= 0 or warn_ms > crit_ms:
        raise ValueError("Limiares invalidos: garanta 0 < warn_ms <= crit_ms.")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds deve ser maior que zero.")

    results: list[CheckResult] = []
    for name, host, port in tcp_targets:
        results.append(
            check_tcp_endpoint(
                name=name,
                host=host,
                port=port,
                timeout_seconds=timeout_seconds,
                warn_ms=warn_ms,
                crit_ms=crit_ms,
            )
        )
    for hostname in dns_targets:
        results.append(
            check_dns_resolution(
                hostname=hostname,
                warn_ms=warn_ms,
                crit_ms=crit_ms,
            )
        )

    summary: dict[HealthStatus, int] = {"OK": 0, "WARN": 0, "CRIT": 0}
    overall: HealthStatus = "OK"
    for item in results:
        summary[item.status] += 1
        if _STATUS_RANK[item.status] > _STATUS_RANK[overall]:
            overall = item.status

    return HealthReport(
        checked_at=datetime.now().isoformat(timespec="seconds"),
        overall_status=overall,
        warn_ms=warn_ms,
        crit_ms=crit_ms,
        timeout_seconds=timeout_seconds,
        summary=summary,
        checks=tuple(results),
    )


def format_health_table(report: HealthReport) -> str:
    """Formata o resultado dos health checks em tabela ASCII para terminal."""
    lines: list[str] = [
        "=== HEALTH CHECK NOC ===",
        (
            f"Status geral: {report.overall_status} | "
            f"OK={report.summary['OK']} WARN={report.summary['WARN']} CRIT={report.summary['CRIT']} | "
            f"Limiares: WARN>={report.warn_ms}ms CRIT>={report.crit_ms}ms"
        ),
        "",
    ]

    if not report.checks:
        lines.append("Nenhuma verificacao configurada.")
        return "\n".join(lines)

    headers = ("STATUS", "TIPO", "SERVICO", "ALVO", "LATENCIA_MS", "DETALHE")
    rows = [
        (
            c.status,
            c.check_type.upper(),
            c.name,
            c.target,
            f"{c.latency_ms:.2f}" if c.latency_ms is not None else "-",
            c.detail,
        )
        for c in report.checks
    ]
    widths = [
        max(len(headers[i]), *(len(r[i]) for r in rows))
        for i in range(len(headers))
    ]
    lines.append(" | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))))
    lines.append("-+-".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        lines.append(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))

    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    """Cria parser CLI para verificacao de servicos TCP e DNS."""
    parser = argparse.ArgumentParser(
        description="Verifica disponibilidade TCP (ex.: PostgreSQL 5432) e resolucao DNS.",
    )
    parser.add_argument(
        "--tcp",
        action="append",
        default=[],
        help="Alvo TCP no formato nome=host:port ou host:port (pode repetir).",
    )
    parser.add_argument(
        "--dns",
        action="append",
        default=[],
        help="Hostname para resolucao DNS (pode repetir).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help="Timeout de conexao TCP em segundos (padrao: 2.0).",
    )
    parser.add_argument(
        "--warn-ms",
        type=float,
        default=DEFAULT_WARN_MS,
        help="Limiar de latencia WARN em ms (padrao: 150.0).",
    )
    parser.add_argument(
        "--crit-ms",
        type=float,
        default=DEFAULT_CRIT_MS,
        help="Limiar de latencia CRIT em ms (padrao: 500.0).",
    )
    parser.add_argument(
        "--format",
        choices=("both", "table", "json"),
        default="both",
        help="Formato impresso no terminal (padrao: both).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Caminho opcional para gravar saida JSON (ex.: output/health.json).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI. Retorna 0 (OK), 1 (WARN) ou 2 (CRIT)."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    tcp_targets = (
        tuple(parse_tcp_target_spec(spec) for spec in args.tcp)
        if args.tcp
        else DEFAULT_TCP_TARGETS
    )
    dns_targets = tuple(args.dns) if args.dns else DEFAULT_DNS_TARGETS

    report = run_health_checks(
        tcp_targets=tcp_targets,
        dns_targets=dns_targets,
        timeout_seconds=args.timeout,
        warn_ms=args.warn_ms,
        crit_ms=args.crit_ms,
    )

    json_payload = json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json_payload + "\n", encoding="utf-8")

    if args.format in ("both", "table"):
        print(format_health_table(report))
    if args.format == "both":
        print("\n=== SAIDA JSON ===")
    if args.format in ("both", "json"):
        print(json_payload)

    if report.overall_status == "CRIT":
        return 2
    if report.overall_status == "WARN":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
