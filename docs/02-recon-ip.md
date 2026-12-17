# 02 — Recon de IP e portas

> 💡 Filtro de exibição útil no Wireshark durante estes exercícios: `ip.addr == 172.28.0.0/24`

## Conceitos rápidos

- **Endereço privado (RFC 1918):** `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`. Não roteável na internet.
- **CIDR:** `172.28.0.0/24` = 256 endereços (`.0` rede, `.255` broadcast, 254 hosts).
- **Estados de porta:**

| Estado | O que o alvo responde | No Wireshark |
|---|---|---|
| Aberta | `SYN/ACK` | `tcp.flags.syn==1 && tcp.flags.ack==1` |
| Fechada | `RST` | `tcp.flags.reset==1` |
| Filtrada | nada (firewall descarta) | só retransmissões do seu SYN |

---

## Exercício 1 — Descobrindo hosts

No toolbox:

```bash
ip addr show eth0                   # qual é o seu IP e máscara?
nmap -sn 172.28.0.0/24              # ping sweep
arp -n                              # ou: ip neigh
```

**Responda:** quantos hosts estão ativos? Compare com os hosts que vazaram no AXFR — por que alguns nomes do DNS não respondem? (DNS ≠ realidade: registros antigos/esquecidos são comuns!)

No Wireshark, filtre `arp || icmp` e veja como o nmap descobre hosts numa rede local.

## Exercício 2 — Varredura de portas

```bash
nmap 172.28.0.80                    # top 1000 portas
nmap -sT -p 1-1024 172.28.0.53      # TCP connect
nmap -sS -p 53,80,443 172.28.0.80   # SYN scan ("meio aberto")
nmap -sU -p 53 172.28.0.53          # UDP
nmap -sV -p 53,80 172.28.0.0/24     # versão dos serviços
```

Com o script do repo (de dentro do toolbox: `python3 /scripts/port_scan.py ...`):

```bash
python3 /scripts/port_scan.py 172.28.0.80 -p 1-1024 --banner
python3 /scripts/port_scan.py 172.28.0.53 -p 50-60 --all
```

**Responda:**
1. Qual servidor web e versão o `web` está rodando?
2. Capture um `-sT` e um `-sS` na mesma porta aberta. Qual a diferença no último pacote do handshake?
3. Por que o `-sU` é tão mais lento e menos confiável?

## Exercício 3 — Sua própria rede (opcional)

Só se a rede for **sua**:

```powershell
ipconfig                            # descubra seu IP, máscara e gateway
arp -a                              # quem já falou com você
```

```bash
python scripts/port_scan.py 192.168.0.1 -p 21,22,23,53,80,443,8080 --banner
```

**Responda:** que serviços o seu roteador expõe na rede interna? Algum deveria estar desligado (telnet, por exemplo)?

## Exercício 4 — Alvo público autorizado

```bash
nmap -sV scanme.nmap.org
python scripts/port_scan.py scanme.nmap.org -p 22,80,9929,31337 --banner --autorizado
```

Seja gentil: scans leves, poucas vezes. O `scanme` é compartilhado por todo mundo que está aprendendo.
