# Runbook 02 — Resposta Pós Brute-Force SSH (SOC / NOC N2)

## Objetivo
Investigar, conter e remediar tentativas repetidas de brute-force SSH, varredura de usuários inválidos/root e sondagem de portas sensíveis detectadas pelo `log_analyzer.py`.

---

## 1. Identificação de IP e Indicadores de Comprometimento (IOCs)

1. Executar o analisador de logs para consolidar IPs por severidade, janela e portas atingidas:
   ```bash
   python -m src.log_analyzer --auth-log /var/log/auth.log --firewall-log /var/log/ufw.log --json-out output/soc_triage.json
   ```
2. Classificar a prioridade:
   - **`HIGH`**: pico de falhas >= limiar na janela ou correlação de falhas SSH + múltiplas portas sensíveis (`22`, `23`, `3389`, `5432`).
   - **`MEDIUM`**: tentativas contra `root`/usuários inválidos abaixo do pico ou bloqueios recorrentes no firewall.
3. Confirmar nos logs brutos se houve **algum sucesso** vindo do mesmo IP atacante (`Accepted password` ou `Accepted publickey`):
   ```bash
   grep -E "Accepted .* from <IP_ATACANTE>" /var/log/auth.log
   last -i | grep <IP_ATACANTE>
   ```
   > **Atenção:** se houver `Accepted` após brute-force, **tratar como comprometimento ativo** e escalonar imediatamente para SOC N3 / Resposta a Incidentes!

---

## 2. Contenção e Bloqueio em Firewall

1. Verificar regras atuais antes de bloquear (evitar bloquear IPs administrativos legítimos/VPN):
   - **UFW (Ubuntu/Debian):**
     ```bash
     sudo ufw status numbered
     sudo ufw insert 1 deny from <IP_ATACANTE> to any comment "SOC-INCIDENTE-SSH"
     ```
   - **iptables:**
     ```bash
     sudo iptables -L INPUT -n --line-numbers
     sudo iptables -I INPUT 1 -s <IP_ATACANTE> -j DROP
     ```
2. Se o ataque for distribuído ou persistente na porta 22, validar status do `fail2ban`:
   ```bash
   sudo fail2ban-client status sshd
   ```

---

## 3. Revisão de Acessos, Chaves e Hardening

1. Verificar contas locais, sessões ativas e histórico recente de `sudo`:
   ```bash
   who
   w
   grep -E "sudo:|su:" /var/log/auth.log | tail -n 30
   ```
2. Auditar chaves autorizadas (`~/.ssh/authorized_keys`) e configuração do `sshd_config`:
   - `PermitRootLogin no`
   - `PasswordAuthentication no` (preferir chaves SSH + MFA/bastion)
   - `MaxAuthTries 3`
   ```bash
   sudo sshd -T | grep -E "permitrootlogin|passwordauthentication|maxauthtries"
   ```
3. Caso algum usuário válido tenha sofrido múltiplas tentativas ou suspeita de vazamento, forçar rotação imediata de senha/chave SSH.

---

## 4. Registro de Incidente e Encerramento

Documentar no ticket/SIEM:
- **IOC principal:** IP(s) atacante(s), portas (`DPT`) e usuários-alvo (`root`, `postgres`, `admin`);
- **Janela temporal:** `first_seen` e `last_seen` extraídos do relatório JSON;
- **Ação de contenção:** regra aplicada (`ufw` / `iptables` / `fail2ban`) e confirmação de ausência de logins bem-sucedidos;
- **Evidência anexada:** `output/soc_triage.json` e comando de validação pós-bloqueio.
