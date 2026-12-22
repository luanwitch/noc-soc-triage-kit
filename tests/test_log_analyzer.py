"""Testes unitarios offline para o analisador de logs NOC/SOC."""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.log_analyzer import (
    analyze_events,
    analyze_log_files,
    format_tabular_report,
    main,
    max_events_in_window,
    parse_auth_line,
    parse_firewall_line,
)


def test_parse_auth_line_variants() -> None:
    line_invalid = (
        "Dec 22 14:01:14 srv01 sshd[123]: Failed password for invalid user oracle "
        "from 203.0.113.45 port 55008 ssh2"
    )
    ev_invalid = parse_auth_line(line_invalid, default_year=2026)
    assert ev_invalid is not None
    assert ev_invalid.ip == "203.0.113.45"
    assert ev_invalid.username == "oracle"
    assert ev_invalid.is_invalid_user is True
    assert ev_invalid.is_root_target is False
    assert ev_invalid.timestamp == datetime(2026, 12, 22, 14, 1, 14)

    line_root_iso = (
        "2026-12-22T14:02:02Z srv01 sshd[124]: Failed password for root "
        "from 198.51.100.77 port 41155 ssh2"
    )
    ev_root = parse_auth_line(line_root_iso)
    assert ev_root is not None
    assert ev_root.ip == "198.51.100.77"
    assert ev_root.is_root_target is True
    assert ev_root.is_invalid_user is False

    line_pam = (
        "Dec 22 14:03:49 srv01 sshd[125]: pam_unix(sshd:auth): authentication failure; "
        "rhost=203.0.113.45 user=root"
    )
    ev_pam = parse_auth_line(line_pam, default_year=2026)
    assert ev_pam is not None
    assert ev_pam.ip == "203.0.113.45"
    assert ev_pam.is_root_target is True

    line_ok = (
        "Dec 22 08:12:04 srv01 sshd[100]: Accepted publickey for deploy "
        "from 10.20.1.15 port 52410 ssh2"
    )
    assert parse_auth_line(line_ok, default_year=2026) is None
    assert parse_auth_line("") is None


def test_parse_firewall_line_variants() -> None:
    block_rdp = (
        "Dec 22 13:40:01 fw01 kernel: [UFW BLOCK] IN=eth0 OUT= "
        "SRC=198.51.100.88 DST=10.20.1.30 PROTO=TCP SPT=44210 DPT=3389 SYN"
    )
    ev_block = parse_firewall_line(block_rdp, default_year=2026)
    assert ev_block is not None
    assert ev_block.ip == "198.51.100.88"
    assert ev_block.dest_port == 3389
    assert ev_block.event_type == "firewall_block"

    allow_https = (
        "Dec 22 11:20:10 fw01 kernel: [UFW ALLOW] IN=eth0 OUT= "
        "SRC=10.20.1.15 DST=10.20.1.25 PROTO=TCP SPT=49800 DPT=443 SYN"
    )
    assert parse_firewall_line(allow_https, default_year=2026) is None

    allow_pg = (
        "Dec 22 11:21:10 fw01 kernel: [UFW ALLOW] IN=eth0 OUT= "
        "SRC=198.51.100.12 DST=10.20.1.25 PROTO=TCP SPT=49801 DPT=5432 SYN"
    )
    ev_sens = parse_firewall_line(allow_pg, default_year=2026)
    assert ev_sens is not None
    assert ev_sens.event_type == "firewall_sensitive_conn"
    assert ev_sens.dest_port == 5432


def test_sliding_window_burst_detection() -> None:
    timestamps = [
        datetime(2026, 12, 22, 10, 0, 0),
        datetime(2026, 12, 22, 10, 2, 0),
        datetime(2026, 12, 22, 10, 4, 0),
        datetime(2026, 12, 22, 10, 25, 0),
        datetime(2026, 12, 22, 10, 40, 0),
    ]
    assert max_events_in_window(timestamps, window_minutes=10) == 3
    assert max_events_in_window(timestamps, window_minutes=30) == 4


def test_analyze_sample_logs_detects_all_severities() -> None:
    auth_path = PROJECT_ROOT / "samples" / "sample_auth.log"
    fw_path = PROJECT_ROOT / "samples" / "sample_firewall.log"

    report = analyze_log_files(
        auth_log_path=auth_path,
        firewall_log_path=fw_path,
        window_minutes=10,
        fail_threshold=5,
        fw_threshold=4,
        default_year=2026,
    )

    by_ip = {f.ip: f for f in report.findings}
    assert by_ip["203.0.113.45"].severity == "HIGH"
    assert by_ip["203.0.113.45"].max_auth_failures_in_window >= 5
    assert by_ip["203.0.113.45"].root_attempts >= 1
    assert by_ip["203.0.113.45"].invalid_user_attempts >= 1
    assert by_ip["203.0.113.45"].first_seen < by_ip["203.0.113.45"].last_seen

    assert by_ip["198.51.100.88"].severity == "MEDIUM"
    assert by_ip["198.51.100.88"].firewall_sensitive_events == 5

    assert by_ip["198.51.100.77"].severity == "MEDIUM"
    assert by_ip["192.0.2.15"].severity == "LOW"
    assert by_ip["203.0.113.99"].severity == "LOW"


def test_analyze_events_validates_thresholds_and_formats_output(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        analyze_events([], window_minutes=0)

    json_file = tmp_path / "out" / "report.json"
    exit_code = main(
        [
            "--auth-log",
            str(PROJECT_ROOT / "samples" / "sample_auth.log"),
            "--firewall-log",
            str(PROJECT_ROOT / "samples" / "sample_firewall.log"),
            "--year",
            "2026",
            "--format",
            "json",
            "--json-out",
            str(json_file),
        ]
    )
    assert exit_code == 0
    assert json_file.exists()

    payload = json.loads(json_file.read_text(encoding="utf-8"))
    assert payload["summary_by_severity"]["HIGH"] >= 1
    assert len(payload["findings"]) == 5

    report = analyze_log_files(
        auth_log_path=PROJECT_ROOT / "samples" / "sample_auth.log",
        firewall_log_path=PROJECT_ROOT / "samples" / "sample_firewall.log",
        default_year=2026,
    )
    table_text = format_tabular_report(report)
    assert "SEVERIDADE" in table_text
    assert "203.0.113.45" in table_text
