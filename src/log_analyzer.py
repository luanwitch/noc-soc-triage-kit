"""Analisador de logs de autenticacao Linux/SSH e firewall para triagem NOC/SOC."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable, Literal, Sequence

Severity = Literal["LOW", "MEDIUM", "HIGH"]

DEFAULT_SENSITIVE_PORTS: tuple[int, ...] = (22, 23, 3389, 5432)
DEFAULT_WINDOW_MINUTES = 10
DEFAULT_FAIL_THRESHOLD = 5
DEFAULT_FW_THRESHOLD = 4

_SEVERITY_RANK: dict[Severity, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

# Padroes comuns de auth.log (OpenSSH / PAM)
_SYSLOG_TS_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+"
)
_SSH_FAILED_INVALID_RE = re.compile(
    r"Failed\s+\S+\s+for\s+invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_FAILED_USER_RE = re.compile(
    r"Failed\s+\S+\s+for\s+(?!invalid\s+user\b)(?P<user>\S+)\s+from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_AUTH_CLOSED_RE = re.compile(
    r"(?:Connection\s+closed|Disconnected)\s+by\s+(?:authenticating|invalid)\s+user\s+(?P<user>\S+)\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_PAM_FAIL_RE = re.compile(
    r"authentication\s+failure;[^\n]*?rhost=(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?:[^\n]*?\buser=(?P<user>\S+))?",
    re.IGNORECASE,
)

# Padroes de log de firewall (UFW / iptables / formato chave=valor)
_FW_ACTION_RE = re.compile(r"\b(?P<action>BLOCK|DENY|DROP|REJECT|ALLOW|ACCEPT)\b", re.IGNORECASE)
_FW_SRC_RE = re.compile(r"\bSRC=(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\b")
_FW_DPT_RE = re.compile(r"\bDPT=(?P<port>\d+)\b")
_FW_PROTO_RE = re.compile(r"\bPROTO=(?P<proto>[A-Za-z0-9]+)\b")


@dataclass(frozen=True)
class LogEvent:
    """Evento normalizado extraido de auth.log ou firewall.log."""

    source: Literal["auth", "firewall"]
    timestamp: datetime
    ip: str
    event_type: Literal["auth_failure", "firewall_block", "firewall_sensitive_conn"]
    username: str | None = None
    is_invalid_user: bool = False
    is_root_target: bool = False
    dest_port: int | None = None
    protocol: str | None = None
    raw_line: str = ""


@dataclass(frozen=True)
class IpFinding:
    """Consolidacao de risco e evidencias por endereco IP."""

    ip: str
    severity: Severity
    total_events: int
    auth_failures: int
    max_auth_failures_in_window: int
    invalid_user_attempts: int
    root_attempts: int
    firewall_sensitive_events: int
    firewall_other_events: int
    targeted_users: tuple[str, ...]
    targeted_ports: tuple[int, ...]
    first_seen: str
    last_seen: str
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class AnalysisReport:
    """Relatorio completo da analise de logs."""

    generated_at: str
    window_minutes: int
    fail_threshold: int
    fw_threshold: int
    sensitive_ports: tuple[int, ...]
    files_analyzed: tuple[str, ...]
    total_lines_parsed: int
    total_security_events: int
    summary_by_severity: dict[Severity, int]
    findings: tuple[IpFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        """Converte o relatorio para dicionario serializavel em JSON."""
        return asdict(self)


def parse_timestamp(raw_ts: str, default_year: int | None = None) -> datetime:
    """Converte timestamp syslog ('Dec 22 14:01:05') ou ISO-8601 para datetime naive UTC/local."""
    cleaned = " ".join(raw_ts.strip().split())
    year = default_year or datetime.now().year

    if len(cleaned) >= 10 and cleaned[4] == "-" and cleaned[7] == "-":
        iso_candidate = cleaned.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_candidate)
        return dt.replace(tzinfo=None)

    dt = datetime.strptime(f"{year} {cleaned}", "%Y %b %d %H:%M:%S")
    return dt


def parse_auth_line(line: str, default_year: int | None = None) -> LogEvent | None:
    """Extrai evento de falha de autenticacao de uma linha de auth.log."""
    stripped = line.strip()
    if not stripped:
        return None

    ts_match = _SYSLOG_TS_RE.match(stripped)
    if not ts_match:
        return None

    timestamp = parse_timestamp(ts_match.group("ts"), default_year=default_year)

    for pattern, invalid_flag in (
        (_SSH_FAILED_INVALID_RE, True),
        (_SSH_INVALID_USER_RE, True),
        (_SSH_FAILED_USER_RE, False),
        (_SSH_AUTH_CLOSED_RE, False),
        (_PAM_FAIL_RE, False),
    ):
        match = pattern.search(stripped)
        if not match:
            continue
        user = match.group("user") if "user" in match.groupdict() else None
        ip = match.group("ip")
        is_invalid = invalid_flag or ("invalid user" in stripped.lower())
        is_root = (user or "").lower() == "root"
        return LogEvent(
            source="auth",
            timestamp=timestamp,
            ip=ip,
            event_type="auth_failure",
            username=user,
            is_invalid_user=is_invalid,
            is_root_target=is_root,
            dest_port=22,
            protocol="TCP",
            raw_line=stripped,
        )

    return None


def parse_firewall_line(
    line: str,
    sensitive_ports: Sequence[int] = DEFAULT_SENSITIVE_PORTS,
    default_year: int | None = None,
) -> LogEvent | None:
    """Extrai evento de bloqueio ou acesso a porta sensivel de um log de firewall."""
    stripped = line.strip()
    if not stripped:
        return None

    ts_match = _SYSLOG_TS_RE.match(stripped)
    src_match = _FW_SRC_RE.search(stripped)
    if not ts_match or not src_match:
        return None

    timestamp = parse_timestamp(ts_match.group("ts"), default_year=default_year)
    ip = src_match.group("ip")

    dpt_match = _FW_DPT_RE.search(stripped)
    dest_port = int(dpt_match.group("port")) if dpt_match else None

    proto_match = _FW_PROTO_RE.search(stripped)
    protocol = proto_match.group("proto").upper() if proto_match else None

    action_match = _FW_ACTION_RE.search(stripped)
    action = action_match.group("action").upper() if action_match else "BLOCK"

    is_block = action in {"BLOCK", "DENY", "DROP", "REJECT"}
    is_sensitive = dest_port in set(sensitive_ports)

    if not is_block and not is_sensitive:
        return None

    event_type: Literal["firewall_block", "firewall_sensitive_conn"] = (
        "firewall_block" if is_block else "firewall_sensitive_conn"
    )
    return LogEvent(
        source="firewall",
        timestamp=timestamp,
        ip=ip,
        event_type=event_type,
        dest_port=dest_port,
        protocol=protocol,
        raw_line=stripped,
    )


def max_events_in_window(timestamps: Sequence[datetime], window_minutes: int) -> int:
    """Calcula o pico de eventos dentro de uma janela deslizante de N minutos."""
    if not timestamps:
        return 0
    ordered = sorted(timestamps)
    window = timedelta(minutes=window_minutes)
    bucket: deque[datetime] = deque()
    max_count = 0

    for ts in ordered:
        bucket.append(ts)
        while bucket and (ts - bucket[0]) > window:
            bucket.popleft()
        if len(bucket) > max_count:
            max_count = len(bucket)

    return max_count


def classify_ip_severity(
    *,
    max_auth_in_window: int,
    auth_failures: int,
    invalid_user_attempts: int,
    root_attempts: int,
    fw_sensitive_events: int,
    fw_other_events: int,
    fail_threshold: int,
    fw_threshold: int,
) -> tuple[Severity, tuple[str, ...]]:
    """Determina severidade (LOW, MEDIUM, HIGH) e motivos objetivos para um IP."""
    reasons: list[str] = []

    if max_auth_in_window >= fail_threshold:
        reasons.append(
            f"Brute-force detectado: {max_auth_in_window} falhas SSH dentro da janela configurada (limiar={fail_threshold})"
        )
    elif auth_failures >= 3:
        reasons.append(f"Multiplas falhas de autenticacao ({auth_failures} tentativas)")
    elif auth_failures > 0:
        reasons.append(f"Falha isolada de autenticacao ({auth_failures} tentativa(s))")

    if root_attempts > 0:
        reasons.append(f"Tentativas contra usuario privilegiado root ({root_attempts})")
    if invalid_user_attempts > 0:
        reasons.append(f"Tentativas contra usuarios inexistentes/invalidos ({invalid_user_attempts})")

    if fw_sensitive_events >= fw_threshold:
        reasons.append(
            f"Atividade repetida em portas sensiveis no firewall ({fw_sensitive_events} eventos, limiar={fw_threshold})"
        )
    elif fw_sensitive_events > 0:
        reasons.append(f"Bloqueio/conexao pontual em porta sensivel ({fw_sensitive_events} evento(s))")
    elif fw_other_events > 0:
        reasons.append(f"Bloqueios em portas nao sensiveis ({fw_other_events} evento(s))")

    # Regras deterministicas de severidade
    if (
        max_auth_in_window >= fail_threshold
        or fw_sensitive_events >= (fw_threshold * 2)
        or (auth_failures >= 3 and fw_sensitive_events >= fw_threshold)
        or (root_attempts >= fail_threshold)
    ):
        severity: Severity = "HIGH"
    elif (
        auth_failures >= 3
        or fw_sensitive_events >= fw_threshold
        or (root_attempts >= 2)
        or (invalid_user_attempts >= 2)
        or (auth_failures >= 1 and fw_sensitive_events >= 1)
    ):
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return severity, tuple(reasons)


def analyze_events(
    events: Iterable[LogEvent],
    *,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    fail_threshold: int = DEFAULT_FAIL_THRESHOLD,
    fw_threshold: int = DEFAULT_FW_THRESHOLD,
    sensitive_ports: Sequence[int] = DEFAULT_SENSITIVE_PORTS,
    files_analyzed: Sequence[str] = (),
    total_lines_parsed: int = 0,
) -> AnalysisReport:
    """Agrupa eventos por IP, calcula metricas de janela/risco e gera AnalysisReport."""
    if window_minutes <= 0:
        raise ValueError("window_minutes deve ser maior que zero.")
    if fail_threshold <= 0 or fw_threshold <= 0:
        raise ValueError("Limiares devem ser maiores que zero.")

    sensitive_set = set(sensitive_ports)
    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    total_events = 0

    for event in events:
        by_ip[event.ip].append(event)
        total_events += 1

    findings: list[IpFinding] = []
    severity_counts: dict[Severity, int] = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for ip, ip_events in by_ip.items():
        auth_events = [e for e in ip_events if e.event_type == "auth_failure"]
        fw_events = [e for e in ip_events if e.source == "firewall"]

        auth_timestamps = [e.timestamp for e in auth_events]
        max_window = max_events_in_window(auth_timestamps, window_minutes=window_minutes)
        invalid_attempts = sum(1 for e in auth_events if e.is_invalid_user)
        root_attempts = sum(1 for e in auth_events if e.is_root_target)

        fw_sensitive = sum(1 for e in fw_events if e.dest_port in sensitive_set)
        fw_other = len(fw_events) - fw_sensitive

        targeted_users = tuple(sorted({e.username for e in auth_events if e.username}))
        targeted_ports = tuple(sorted({e.dest_port for e in ip_events if e.dest_port is not None}))

        timestamps = [e.timestamp for e in ip_events]
        first_seen = min(timestamps).isoformat(timespec="seconds")
        last_seen = max(timestamps).isoformat(timespec="seconds")

        severity, reasons = classify_ip_severity(
            max_auth_in_window=max_window,
            auth_failures=len(auth_events),
            invalid_user_attempts=invalid_attempts,
            root_attempts=root_attempts,
            fw_sensitive_events=fw_sensitive,
            fw_other_events=fw_other,
            fail_threshold=fail_threshold,
            fw_threshold=fw_threshold,
        )
        severity_counts[severity] += 1

        findings.append(
            IpFinding(
                ip=ip,
                severity=severity,
                total_events=len(ip_events),
                auth_failures=len(auth_events),
                max_auth_failures_in_window=max_window,
                invalid_user_attempts=invalid_attempts,
                root_attempts=root_attempts,
                firewall_sensitive_events=fw_sensitive,
                firewall_other_events=fw_other,
                targeted_users=targeted_users,
                targeted_ports=targeted_ports,
                first_seen=first_seen,
                last_seen=last_seen,
                reasons=reasons,
            )
        )

    findings.sort(
        key=lambda f: (-_SEVERITY_RANK[f.severity], -f.total_events, f.ip),
    )

    return AnalysisReport(
        generated_at=datetime.now().isoformat(timespec="seconds"),
        window_minutes=window_minutes,
        fail_threshold=fail_threshold,
        fw_threshold=fw_threshold,
        sensitive_ports=tuple(sorted(sensitive_set)),
        files_analyzed=tuple(files_analyzed),
        total_lines_parsed=total_lines_parsed,
        total_security_events=total_events,
        summary_by_severity=severity_counts,
        findings=tuple(findings),
    )


def analyze_log_files(
    auth_log_path: Path | None = None,
    firewall_log_path: Path | None = None,
    *,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    fail_threshold: int = DEFAULT_FAIL_THRESHOLD,
    fw_threshold: int = DEFAULT_FW_THRESHOLD,
    sensitive_ports: Sequence[int] = DEFAULT_SENSITIVE_PORTS,
    default_year: int | None = None,
) -> AnalysisReport:
    """Le arquivos auth.log e/ou firewall.log a partir de pathlib.Path e retorna AnalysisReport."""
    events: list[LogEvent] = []
    files_analyzed: list[str] = []
    total_lines = 0

    if auth_log_path is not None:
        if not auth_log_path.exists():
            raise FileNotFoundError(f"Arquivo auth.log nao encontrado: {auth_log_path}")
        files_analyzed.append(str(auth_log_path))
        for line in auth_log_path.read_text(encoding="utf-8").splitlines():
            total_lines += 1
            parsed = parse_auth_line(line, default_year=default_year)
            if parsed is not None:
                events.append(parsed)

    if firewall_log_path is not None:
        if not firewall_log_path.exists():
            raise FileNotFoundError(f"Arquivo firewall.log nao encontrado: {firewall_log_path}")
        files_analyzed.append(str(firewall_log_path))
        for line in firewall_log_path.read_text(encoding="utf-8").splitlines():
            total_lines += 1
            parsed = parse_firewall_line(
                line,
                sensitive_ports=sensitive_ports,
                default_year=default_year,
            )
            if parsed is not None:
                events.append(parsed)

    return analyze_events(
        events,
        window_minutes=window_minutes,
        fail_threshold=fail_threshold,
        fw_threshold=fw_threshold,
        sensitive_ports=sensitive_ports,
        files_analyzed=files_analyzed,
        total_lines_parsed=total_lines,
    )


def format_tabular_report(report: AnalysisReport) -> str:
    """Formata resumo tabular legivel para terminal NOC/SOC."""
    lines: list[str] = [
        "=== TRIAGEM DE LOGS NOC/SOC ===",
        (
            f"Janela: {report.window_minutes} min | Limiar SSH: {report.fail_threshold} | "
            f"Limiar FW: {report.fw_threshold} | Portas sensiveis: {list(report.sensitive_ports)}"
        ),
        (
            f"Linhas lidas: {report.total_lines_parsed} | Eventos suspeitos: {report.total_security_events} | "
            f"HIGH={report.summary_by_severity['HIGH']} "
            f"MEDIUM={report.summary_by_severity['MEDIUM']} "
            f"LOW={report.summary_by_severity['LOW']}"
        ),
        "",
    ]

    if not report.findings:
        lines.append("Nenhum evento suspeito detectado.")
        return "\n".join(lines)

    headers = (
        "SEVERIDADE",
        "IP",
        "TOTAL",
        "SSH_FAIL",
        "PICO_JANELA",
        "FW_SENS",
        "PRIMEIRA_OCORRENCIA",
        "ULTIMA_OCORRENCIA",
        "PORTAS",
    )
    rows = [
        (
            f.severity,
            f.ip,
            str(f.total_events),
            str(f.auth_failures),
            str(f.max_auth_failures_in_window),
            str(f.firewall_sensitive_events),
            f.first_seen,
            f.last_seen,
            ",".join(str(p) for p in f.targeted_ports) or "-",
        )
        for f in report.findings
    ]

    widths = [
        max(len(headers[i]), *(len(r[i]) for r in rows))
        for i in range(len(headers))
    ]
    lines.append(" | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))))
    lines.append("-+-".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        lines.append(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))

    lines.append("")
    lines.append("Detalhes dos alertas:")
    for f in report.findings:
        users = ", ".join(f.targeted_users) if f.targeted_users else "-"
        reasons = "; ".join(f.reasons)
        lines.append(f"  - [{f.severity}] {f.ip} (usuarios={users}): {reasons}")

    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    """Cria parser CLI para analise de logs auth e firewall."""
    project_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Analisa logs auth.log e firewall.log para triagem NOC/SOC.",
    )
    parser.add_argument(
        "--auth-log",
        type=Path,
        default=project_root / "samples" / "sample_auth.log",
        help="Caminho para o arquivo auth.log (padrao: samples/sample_auth.log).",
    )
    parser.add_argument(
        "--firewall-log",
        type=Path,
        default=project_root / "samples" / "sample_firewall.log",
        help="Caminho para o arquivo firewall.log (padrao: samples/sample_firewall.log).",
    )
    parser.add_argument(
        "--no-auth",
        action="store_true",
        help="Desabilita leitura do auth.log.",
    )
    parser.add_argument(
        "--no-firewall",
        action="store_true",
        help="Desabilita leitura do firewall.log.",
    )
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=DEFAULT_WINDOW_MINUTES,
        help="Janela deslizante em minutos para brute-force (padrao: 10).",
    )
    parser.add_argument(
        "--fail-threshold",
        type=int,
        default=DEFAULT_FAIL_THRESHOLD,
        help="Numero minimo de falhas SSH na janela para alerta HIGH (padrao: 5).",
    )
    parser.add_argument(
        "--fw-threshold",
        type=int,
        default=DEFAULT_FW_THRESHOLD,
        help="Numero minimo de eventos em portas sensiveis no firewall (padrao: 4).",
    )
    parser.add_argument(
        "--sensitive-ports",
        type=int,
        nargs="+",
        default=list(DEFAULT_SENSITIVE_PORTS),
        help="Lista de portas sensiveis monitoradas (padrao: 22 23 3389 5432).",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=None,
        help="Ano assumido para timestamps syslog sem ano.",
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
        help="Caminho opcional para salvar o relatorio JSON (ex.: output/log_report.json).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do analisador de logs."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    auth_path = None if args.no_auth else args.auth_log
    fw_path = None if args.no_firewall else args.firewall_log

    report = analyze_log_files(
        auth_log_path=auth_path,
        firewall_log_path=fw_path,
        window_minutes=args.window_minutes,
        fail_threshold=args.fail_threshold,
        fw_threshold=args.fw_threshold,
        sensitive_ports=args.sensitive_ports,
        default_year=args.year,
    )

    json_payload = json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json_payload + "\n", encoding="utf-8")

    if args.format in ("both", "table"):
        print(format_tabular_report(report))
    if args.format == "both":
        print("\n=== SAIDA JSON ===")
    if args.format in ("both", "json"):
        print(json_payload)

    return 0


if __name__ == "__main__":
    sys.exit(main())
