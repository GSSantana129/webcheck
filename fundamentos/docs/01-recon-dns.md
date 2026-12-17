# 01 — Recon de DNS

> 💡 Deixe o **Wireshark capturando** enquanto faz estes exercícios (filtro de exibição: `dns`).
> No lab, capture de dentro do toolbox: `tcpdump -i eth0 -w /capturas/dns.pcap port 53` e abra o arquivo em `capturas/`.

## Conceitos rápidos

| Registro | Para que serve | Por que interessa no recon |
|---|---|---|
| `A` / `AAAA` | nome → IPv4 / IPv6 | descobre os IPs alvo |
| `CNAME` | apelido para outro nome | revela serviços de terceiros (CDN, SaaS) |
| `MX` | servidores de e-mail | superfície de phishing / SMTP |
| `NS` | servidores autoritativos | onde tentar AXFR |
| `TXT` | texto livre (SPF, DKIM, verificações) | vaza provedores usados — e às vezes segredos |
| `SOA` | dados da zona (serial, e-mail do admin) | identifica o primário |
| `PTR` | IP → nome (DNS reverso) | nomeia hosts de uma faixa de IP |
| `SRV` | localização de serviços (`_ldap._tcp`) | revela AD, SIP, XMPP… |

**AXFR (transferência de zona)** é o mecanismo para o servidor secundário copiar a zona do primário.
Se o primário aceitar AXFR de **qualquer um**, você baixa o "mapa" inteiro do domínio — inclusive hosts internos.

---

## Exercício 1 — Consultas básicas

No toolbox (`docker compose exec toolbox bash`):

```bash
dig @172.28.0.53 lab.local A
dig @172.28.0.53 lab.local MX +short
dig @172.28.0.53 lab.local NS +short
dig @172.28.0.53 lab.local SOA
dig @172.28.0.53 blog.lab.local          # observe o CNAME sendo seguido
dig @172.28.0.53 naoexiste.lab.local     # status: NXDOMAIN
```

No Windows (sem Docker), contra um domínio real:

```powershell
nslookup -type=MX google.com
Resolve-DnsName google.com -Type TXT
```

**Responda:** qual o e-mail do administrador da zona `lab.local`? (dica: campo `RNAME` do SOA — o primeiro `.` vira `@`)

## Exercício 2 — DNS reverso

```bash
dig @172.28.0.53 -x 172.28.0.80 +short
for i in 1 10 25 53 80 90 91 92 200; do echo -n "172.28.0.$i -> "; dig @172.28.0.53 -x 172.28.0.$i +short; done
```

**Responda:** quais nomes você descobriu só pelo reverso?

## Exercício 3 — Transferência de zona 🚩

```bash
dig @172.28.0.53 lab.local AXFR
```

Ou com o script (do Windows, via porta 5353):

```bash
python scripts/dns_enum.py lab.local --server 127.0.0.1 --port 5353 --axfr
```

**Responda:**
1. Quantos registros vazaram? Quais hosts parecem "internos"?
2. Qual é a flag?
3. No Wireshark: a consulta AXFR foi por **UDP ou TCP**? Por quê? (dica: tamanho da resposta)

Agora em um alvo público feito para isso:

```bash
dig axfr @nsztm1.digi.ninja zonetransfer.me
python scripts/dns_enum.py zonetransfer.me --axfr
```

## Exercício 4 — Força bruta de subdomínios

Quando o AXFR está fechado (o normal), o atacante tenta adivinhar nomes:

```bash
python scripts/dns_enum.py lab.local --server 127.0.0.1 --port 5353 --brute
```

**Responda:** que subdomínio do AXFR a força bruta **não** encontrou? O que isso diz sobre usar só wordlist?

## Exercício 5 — Corrigindo a falha 🛠️

1. Edite [`lab/bind/named.conf`](../lab/bind/named.conf) e troque `allow-transfer { any; };` por `allow-transfer { none; };`
2. `docker compose restart ns1`
3. Rode o AXFR de novo. Qual o status da resposta? Como isso aparece no Wireshark?

## Bônus

- `dig @172.28.0.53 version.bind CHAOS TXT` — o servidor revela a versão? Por que isso é ruim?
- `dig @172.28.0.53 _ldap._tcp.lab.local SRV`
- Recon **passivo**: procure um domínio seu em <https://crt.sh> e veja quantos subdomínios aparecem nos certificados.
