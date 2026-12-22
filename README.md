# noc-soc-triage-kit

Kit prático de triagem e automação para operações **NOC / SOC N2**, **SysAdmin**, **Analista de Infraestrutura** e **Análise de Dados de Segurança/Disponibilidade**, desenvolvido em Python puro (biblioteca padrão + `pytest`) com dados sintéticos seguros e runbooks operacionais.

---

## Objetivo

Reduzir o tempo médio de triagem (**MTTD / MTTR**) padronizando duas rotinas críticas do dia a dia de infraestrutura:

1. **Triagem de logs de segurança (`src/log_analyzer.py`)**: correlaciona eventos de `auth.log` (SSH/PAM) e firewall (`UFW`/`iptables`) para detectar brute-force em janela deslizante, tentativas contra `root`/usuários inexistentes e sondagem repetida em portas sensíveis (`22`, `23`, `3389`, `5432`), gerando tabela legível no terminal e JSON estruturado para ingestão em SIEM/pipelines de dados.
2. **Verificação de disponibilidade e latência (`src/health_check.py`)**: valida handshake TCP (ex.: PostgreSQL local `localhost:5432`) e resolução DNS com classificação `OK`, `WARN` e `CRIT` baseada em latência (ms) e códigos de saída padronizados para automação/monitoramento.
3. **Runbooks operacionais (`runbooks/`)**: procedimentos passo a passo para resposta a incidentes N2 ligando diretamente a saída das ferramentas às ações de contenção, validação e escalonamento.

---

## Estrutura do Projeto

```text
noc-soc-triage-kit/
├── runbooks/
│   ├── 01-indisponibilidade-servico.md
│   ├── 02-pos-bruteforce-ssh.md
│   └── 03-lentidao-rede-dns.md
├── samples/
│   ├── sample_auth.log
│   └── sample_firewall.log
├── src/
│   ├── __init__.py
│   ├── health_check.py
│   └── log_analyzer.py
├── tests/
│   ├── test_health_check.py
│   └── test_log_analyzer.py
├── .gitignore
├── README.md
└── requirements.txt
```

---

## Instalação

```powershell
cd C:\projetos\noc-soc-triage-kit
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

---

## Como Executar

### 1. Analisador de Logs (`src/log_analyzer.py`)

Executa usando os arquivos sintéticos de `samples/` e grava o JSON opcionalmente em `output/` (ignorado pelo Git):

```powershell
python -m src.log_analyzer --auth-log samples/sample_auth.log --firewall-log samples/sample_firewall.log --json-out output/log_report.json
```

Opções úteis:
- `--window-minutes 10` — janela deslizante para detecção de brute-force SSH.
- `--fail-threshold 5` — mínimo de falhas SSH na janela para severidade `HIGH`.
- `--fw-threshold 4` — mínimo de eventos de firewall em portas sensíveis.
- `--sensitive-ports 22 23 3389 5432` — portas monitoradas.
- `--format both|table|json` — controla a saída no terminal.

#### Exemplo de saída JSON (`log_analyzer.py`)

```json
{
  "generated_at": "2026-12-22T16:20:00",
  "window_minutes": 10,
  "fail_threshold": 5,
  "fw_threshold": 4,
  "sensitive_ports": [22, 23, 3389, 5432],
  "total_lines_parsed": 26,
  "total_security_events": 23,
  "summary_by_severity": {
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 2
  },
  "findings": [
    {
      "ip": "203.0.113.45",
      "severity": "HIGH",
      "total_events": 10,
      "auth_failures": 8,
      "max_auth_failures_in_window": 8,
      "invalid_user_attempts": 3,
      "root_attempts": 4,
      "firewall_sensitive_events": 2,
      "firewall_other_events": 0,
      "targeted_users": ["oracle", "postgres", "root", "ubuntu"],
      "targeted_ports": [22, 5432],
      "first_seen": "2026-12-22T14:00:58",
      "last_seen": "2026-12-22T14:04:10",
      "reasons": [
        "Brute-force detectado: 8 falhas SSH dentro da janela configurada (limiar=5)",
        "Tentativas contra usuario privilegiado root (4)",
        "Tentativas contra usuarios inexistentes/invalidos (3)",
        "Bloqueio/conexao pontual em porta sensivel (2 evento(s))"
      ]
    }
  ]
}
```

### 2. Health Check TCP & DNS (`src/health_check.py`)

Verifica por padrão `localhost:5432` (PostgreSQL) e resolução DNS de `localhost`:

```powershell
python -m src.health_check --json-out output/health_report.json
```

Exemplo com alvos e limiares customizados:

```powershell
python -m src.health_check --tcp postgres_local=localhost:5432 --tcp api_interna=10.20.1.10:8080 --dns localhost --warn-ms 150 --crit-ms 500
```

Códigos de retorno para integração com scripts/agendadores:
- `0`: todos os checks em `OK`
- `1`: ao menos um check em `WARN` (sem `CRIT`)
- `2`: ao menos um check em `CRIT`

### 3. Testes Unitários (offline)

```powershell
pytest -v
```

---

## Conexão com a Operação de NOC / SOC N2

| Sinal / Alerta Detectado | Ferramenta | Runbook Associado | Ação N2 Imediata |
| :--- | :--- | :--- | :--- |
| Porta TCP `5432` ou serviço em `CRIT` | `health_check.py` | [01-indisponibilidade-servico.md](runbooks/01-indisponibilidade-servico.md) | Coletar evidências (`journalctl`, `df`, `free`), restart seguro, validar socket e escalonar N3/DBA se reincidente. |
| IP `HIGH`/`MEDIUM` em brute-force SSH ou scan de portas sensíveis | `log_analyzer.py` | [02-pos-bruteforce-ssh.md](runbooks/02-pos-bruteforce-ssh.md) | Confirmar ausência de `Accepted`, bloquear IP em `ufw`/`iptables`, auditar chaves/usuários e anexar JSON ao incidente. |
| Latência TCP `WARN`/`CRIT` ou falha de resolução DNS | `health_check.py` | [03-lentidao-rede-dns.md](runbooks/03-lentidao-rede-dns.md) | Isolar DNS vs. transporte (`dig`, `Resolve-DnsName`, `mtr`/`pathping`) e preencher checklist de escalonamento. |
