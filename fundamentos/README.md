# 🔎 Fundamentos: DNS & IP Recon Lab

> Parte do [webcheck](../README.md). Aqui você aprende o que acontece "por baixo" de um check-up de segurança.
> Rode os comandos abaixo **de dentro da pasta `fundamentos/`**.

Laboratório de estudos de **reconhecimento de DNS e IP** com análise de tráfego no **Wireshark**.
Feito para praticar os fundamentos de redes e de pentest (fase de *recon*) de forma **legal e controlada**.

> ⚠️ **Use apenas em alvos que você controla ou que autorizam testes explicitamente.**
> Leia [docs/00-etica-e-escopo.md](docs/00-etica-e-escopo.md) antes de começar.

---

## 🎯 Objetivos de aprendizado

- Entender como o DNS funciona na prática (consultas, tipos de registro, recursão, transferência de zona)
- Enumerar um domínio: registros, subdomínios, servidores de nome e **AXFR mal configurado**
- Mapear hosts e portas em uma rede (ping sweep, TCP connect scan, banner grabbing)
- Capturar e interpretar tudo isso no **Wireshark** (filtros, *follow stream*, estatísticas)
- Documentar os achados num relatório de pentest simples

## 🗂️ Estrutura

```
.
├── docs/
│   ├── 00-etica-e-escopo.md     # regras do jogo — leia primeiro
│   ├── 01-recon-dns.md          # exercícios de DNS (dig/nslookup/script)
│   ├── 02-recon-ip.md           # exercícios de IP/portas (nmap/script)
│   └── 03-wireshark.md          # filtros e exercícios de análise de tráfego
├── lab/
│   ├── docker-compose.yml       # lab local: DNS vulnerável + web + toolbox
│   └── bind/                    # configuração do servidor DNS do lab
├── scripts/
│   ├── dns_enum.py              # enumeração de DNS + teste de AXFR
│   └── port_scan.py             # scanner TCP connect didático
├── relatorios/
│   └── TEMPLATE.md              # modelo de relatório
└── capturas/                    # seus .pcapng (ignorados pelo git por padrão)
```

## 🚀 Começando

### 1. Requisitos

| Ferramenta | Para quê |
|---|---|
| [Wireshark](https://www.wireshark.org/) | Captura e análise de pacotes |
| [Docker Desktop](https://www.docker.com/products/docker-desktop/) | Subir o laboratório local |
| Python 3.10+ | Rodar os scripts |
| `nmap` e `dig` (opcional no host) | Já vêm dentro do container `toolbox` |

### 2. Instalar dependências Python

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r ../requirements.txt
```

### 3. Subir o laboratório

```bash
cd lab
docker compose up -d
docker compose exec toolbox bash     # shell de "atacante" dentro da rede do lab
```

Rede do lab: `172.28.0.0/24`

| Host | IP | Serviço |
|---|---|---|
| `ns1` | 172.28.0.53 | DNS (BIND9) autoritativo para `lab.local` — **AXFR liberado de propósito** |
| `web` | 172.28.0.80 | HTTP (nginx) |
| `toolbox` | 172.28.0.10 | Sua máquina de ataque (dig, nmap, tcpdump, curl…) |

Do host Windows, o DNS do lab também responde em `127.0.0.1:5353`:

```bash
python scripts/dns_enum.py lab.local --server 127.0.0.1 --port 5353 --axfr
```

### 4. Siga os exercícios

1. [Ética e escopo](docs/00-etica-e-escopo.md)
2. [Recon de DNS](docs/01-recon-dns.md)
3. [Recon de IP e portas](docs/02-recon-ip.md)
4. [Wireshark](docs/03-wireshark.md)
5. Escreva seu relatório a partir de [relatorios/TEMPLATE.md](relatorios/TEMPLATE.md)

## 🎯 Alvos públicos autorizados para praticar

| Alvo | O que pode | Fonte |
|---|---|---|
| `zonetransfer.me` | Transferência de zona (AXFR) — criado para isso | [DigiNinja](https://digi.ninja/projects/zonetransferme.php) |
| `scanme.nmap.org` | Scans leves com nmap (sem força bruta, sem flood) | [Nmap](http://scanme.nmap.org/) |
| Seu próprio roteador / rede de casa | Tudo, é seu 🙂 | — |

## ✅ Checklist de progresso

- [ ] Consultei A, AAAA, MX, NS, TXT e SOA de um domínio e sei explicar cada um
- [ ] Fiz uma transferência de zona no lab e em `zonetransfer.me`
- [ ] Encontrei a flag escondida na zona `lab.local`
- [ ] Vi no Wireshark a diferença entre DNS sobre UDP e AXFR sobre TCP
- [ ] Mapeei os hosts e portas abertas da rede `172.28.0.0/24`
- [ ] Identifiquei o *3-way handshake* e um RST de porta fechada no Wireshark
- [ ] Escrevi um relatório com achados, risco e correção

## 📜 Licença

[MIT](../LICENSE) — para fins educacionais.
