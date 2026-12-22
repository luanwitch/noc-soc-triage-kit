# Runbook 01 — Indisponibilidade de Serviço (NOC N2)

## Objetivo
Padronizar a triagem inicial, coleta de evidências, recuperação segura e escalonamento quando um serviço crítico (ex.: PostgreSQL na porta `5432`, API HTTP ou daemon Linux/Windows) apresentar status `CRIT` ou indisponibilidade.

---

## 1. Triagem Inicial (Primeiros 5 Minutos)

1. Confirmar escopo do incidente (usuário único, host específico ou ambiente inteiro) executando o verificador local:
   ```bash
   python -m src.health_check --tcp postgres_local=localhost:5432 --dns localhost --format both
   ```
2. Verificar se o processo e o socket de escuta estão ativos no host afetado:
   - **Linux:**
     ```bash
     systemctl status postgresql --no-pager
     ss -tlnp | grep -E ':5432|:80|:443'
     ```
   - **Windows (PowerShell):**
     ```powershell
     Get-Service *postgres*, *docker* | Format-Table Name, Status, StartType
     Test-NetConnection -ComputerName localhost -Port 5432
     ```

---

## 2. Coleta de Evidências (Antes de Reiniciar)

> **Regra de ouro NOC:** nunca reiniciar um serviço sem preservar logs e métricas de recursos que expliquem a queda.

1. Capturar consumo de CPU, memória, disco e inodes:
   ```bash
   uptime
   free -h
   df -hT
   df -ih
   ```
2. Coletar as últimas linhas do log do serviço e do kernel (OOM killer / I/O errors):
   ```bash
   journalctl -u postgresql -n 100 --no-pager
   dmesg -T | grep -iE 'oom|killed process|i/o error|segfault' | tail -n 30
   ```
3. Registrar o JSON do `health_check.py` como evidência no chamado:
   ```bash
   python -m src.health_check --json-out output/incidente_health.json
   ```

---

## 3. Restart Seguro

1. Confirmar se há espaço em disco (> 5% livre) e se não existe processo travado segurando locks/sockets (`ps aux | grep postgres`).
2. Se houver janela ou impacto controlado, reiniciar via gerenciador oficial:
   ```bash
   sudo systemctl restart postgresql
   ```
3. Caso o serviço esteja em container:
   ```bash
   docker ps -a
   docker logs --tail 100 <container>
   docker restart <container>
   ```

---

## 4. Validação Pós-Correção

1. Confirmar retorno do socket e latência normal (`OK`):
   ```bash
   python -m src.health_check --tcp postgres_local=localhost:5432 --dns localhost
   ```
2. Validar integridade funcional básica (ex.: `pg_isready -h localhost -p 5432` ou query `SELECT 1;`).
3. Monitorar por 10–15 minutos se o uso de memória/conexões estabilizou antes de encerrar a triagem.

---

## 5. Critérios e Checklist de Escalonamento (N3 / DBA / Engenharia)

Escalonar imediatamente para **N3 / SRE / DBA** se qualquer condição ocorrer:
- O serviço cair novamente dentro de 15 minutos após o restart;
- Houver erro de corrupção de dados, disco cheio em volume crítico ou falha de hardware/storage;
- O `health_check.py` permanecer em `CRIT` após restart validado.

**Pacote mínimo ao escalonar:**
- Horário exato de início e detecção (UTC e local);
- Saída de `health_check.py` (`CRIT` antes / estado atual);
- Trecho relevante de `journalctl` / `dmesg` e saída de `df -h` / `free -h`;
- Ações já executadas e resultado obtido.
