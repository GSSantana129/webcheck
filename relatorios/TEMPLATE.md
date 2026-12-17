# Relatório de Recon — <nome do alvo>

| Campo | Valor |
|---|---|
| Autor | |
| Data | |
| Escopo autorizado | ex.: `lab.local`, `172.28.0.0/24` |
| Ferramentas | dig, nmap, Wireshark, scripts deste repo |

## 1. Resumo executivo
Em 3–5 linhas, para alguém não técnico: o que foi testado, o que foi encontrado e qual o risco geral.

## 2. Metodologia
1. Enumeração de DNS (registros, NS, AXFR, subdomínios)
2. Descoberta de hosts
3. Varredura de portas e identificação de serviços
4. Análise de tráfego no Wireshark

## 3. Achados

### 3.1 <Título do achado> — Severidade: Alta | Média | Baixa | Informativa
- **Descrição:** o que é
- **Evidência:** comando executado + saída / print / nº do pacote no `.pcapng`
- **Impacto:** o que um atacante ganharia com isso
- **Recomendação:** como corrigir

> Exemplo: *Transferência de zona (AXFR) permitida para qualquer IP* — Severidade Média.
> Evidência: `dig @172.28.0.53 lab.local AXFR` retornou 15 registros, incluindo hosts internos.
> Recomendação: restringir `allow-transfer` aos IPs dos servidores secundários e usar TSIG.

## 4. Inventário

| Host | IP | Portas abertas | Serviço/versão | Observações |
|---|---|---|---|---|
| | | | | |

## 5. Conclusão e próximos passos
