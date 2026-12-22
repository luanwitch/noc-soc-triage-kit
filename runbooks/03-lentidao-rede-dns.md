# Runbook 03 — Lentidão de Rede e Resolução DNS (NOC N2)

## Objetivo
Diagnosticar degradação de latência (`WARN`/`CRIT`), falhas intermitentes de conexão TCP ou erros de resolução DNS reportados pelo `health_check.py` ou por usuários finais.

---

## 1. Verificação Inicial de Latência e DNS

1. Executar o `health_check.py` com limiares explícitos para separar problema de transporte TCP vs. DNS:
   ```bash
   python -m src.health_check --tcp postgres_local=localhost:5432 --dns localhost --dns intranet.local --warn-ms 150 --crit-ms 500
   ```
2. Interpretar os resultados:
   - **DNS `CRIT` + TCP `OK` (via IP):** falha de resolvedor DNS local ou upstream;
   - **DNS `OK` + TCP `WARN`/`CRIT`:** perda de pacotes, congestionamento, firewall intermediário ou saturação do serviço destino;
   - **Ambos `CRIT`:** falha de interface de rede, gateway, VPN ou isolamento completo do host.

---

## 2. Testes de Conectividade, Rota e Resolução DNS

1. **Resolução DNS (comparar resolvedor padrão vs. servidor específico):**
   - **Linux:**
     ```bash
     cat /etc/resolv.conf
     resolvectl status
     dig <hostname> +stats
     dig @1.1.1.1 <hostname> +short
     ```
   - **Windows (PowerShell):**
     ```powershell
     Resolve-DnsName <hostname>
     Get-DnsClientServerAddress | Format-Table InterfaceAlias, ServerAddresses
     ```
2. **Latência e Perda de Pacotes na Rota:**
   - **Linux:**
     ```bash
     mtr -rwzc 20 <host_destino>
     traceroute -n <host_destino>
     ```
   - **Windows:**
     ```powershell
     Test-NetConnection -ComputerName <host_destino> -Port <porta> -InformationLevel Detailed
     pathping <host_destino>
     ```
3. **Erros de Interface / Retransmissões TCP:**
   ```bash
   ip -s link show
   ss -s
   ```

---

## 3. Mitigações Rápidas Seguras (N2)

- Limpar cache DNS local apenas quando houver registro antigo/corrompido:
  - Linux (`systemd-resolved`): `sudo resolvectl flush-caches`
  - Windows: `ipconfig /flushdns`
- Validar se MTU / VPN / proxy corporativo não está fragmentando pacotes (`ping -M do -s 1472 <gateway>`).

---

## 4. Checklist de Escalonamento (Redes / Infraestrutura N3 / ISP)

Escalonar quando houver perda de pacotes persistente (> 2%), latência acima de `crit_ms` em múltiplos saltos ou indisponibilidade de DNS autoritativo.

Anexar ao chamado:
- [ ] Saída JSON/tabular do `health_check.py` com timestamps e `latency_ms`;
- [ ] Resultado de `dig` / `Resolve-DnsName` comparando resolvedor interno e secundário;
- [ ] Saída de `mtr` / `pathping` identificando em qual salto inicia a perda ou salto de latência;
- [ ] Contadores de interface (`ip -s link show`) descartando erro físico/drop na placa de rede local.
