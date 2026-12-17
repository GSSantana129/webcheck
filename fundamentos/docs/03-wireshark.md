# 03 — Wireshark

## Capturando

| Onde | Como |
|---|---|
| Windows (tráfego do host) | Wireshark → interface **Wi-Fi/Ethernet** (internet) ou **Adapter for loopback traffic capture** (para `127.0.0.1:5353`) |
| Dentro do lab | `docker compose exec toolbox tcpdump -i eth0 -w /capturas/lab.pcap` → `Ctrl+C` → abra `capturas/lab.pcap` |

> ⚠️ Capturas do seu Wi-Fi contêm seus IPs, MAC e sites acessados. Revise antes de subir para o GitHub
> (o `.gitignore` deste repo já ignora `capturas/*.pcap*`).

## Filtros essenciais

**Filtros de captura** (sintaxe BPF, definidos *antes* de capturar): `port 53`, `host 172.28.0.80`, `tcp`, `net 172.28.0.0/24`

**Filtros de exibição** (depois de capturar):

| Filtro | Mostra |
|---|---|
| `dns` | todo tráfego DNS |
| `dns.flags.response == 0` | só as perguntas |
| `dns.flags.rcode == 3` | respostas NXDOMAIN |
| `dns.qry.type == 252` | pedidos de AXFR |
| `dns.qry.name contains "lab"` | consultas por nome |
| `tcp.port == 53` | DNS sobre TCP (AXFR, respostas grandes) |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | SYNs (início de conexão / scan) |
| `tcp.flags.reset == 1` | RSTs (portas fechadas) |
| `tcp.analysis.retransmission` | retransmissões (portas filtradas, rede ruim) |
| `arp` / `icmp` | descoberta de hosts |
| `http.request` | requisições HTTP |

## Exercícios

### 1. Anatomia de uma consulta DNS
Capture `dig @172.28.0.53 www.lab.local` e responda:
- Porta de origem e destino? Protocolo de transporte?
- Qual o **Transaction ID** da pergunta e da resposta? Por que eles batem?
- Quais flags estão ligadas na resposta (`AA`, `RD`, `RA`)? O que significa `AA` (*authoritative answer*)?

### 2. AXFR no fio
Capture o `dig ... AXFR` e use **Analyze → Follow → TCP Stream**.
- Quantos pacotes compõem a transferência?
- Você consegue ler a flag direto no hex/ASCII? (Moral: DNS não é criptografado.)

### 3. Fingerprint de um scan
Capture um `nmap -sS -p 1-100 172.28.0.80`.
- Use **Statistics → Conversations → TCP**. Quantas conversas foram criadas?
- Use **Statistics → I/O Graphs** e veja o pico. Como um IDS detectaria isso?
- Encontre a porta aberta só com um filtro de exibição.

### 4. Handshake completo vs. meio aberto
Compare na porta 80:
- `python3 /scripts/port_scan.py 172.28.0.80 -p 80` (connect)
- `nmap -sS -p 80 172.28.0.80` (SYN)

Desenhe a sequência de flags de cada um. Qual deles completa o handshake?

### 5. Desafio livre
Capture 1 minuto do seu próprio Wi-Fi navegando normalmente e descubra:
- Para quais servidores DNS sua máquina pergunta? (`dns`, coluna Destination)
- Quais domínios mais apareceram? (**Statistics → DNS**)
- Alguma consulta usa DoH/DoT (DNS criptografado)? Como você saberia?
