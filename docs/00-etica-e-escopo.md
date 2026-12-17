# 00 — Ética e escopo

Reconhecimento parece inofensivo, mas **varrer portas ou tentar transferência de zona em sistemas de terceiros sem autorização pode ser crime** (no Brasil, ver Lei 12.737/2012 — "Lei Carolina Dieckmann" — e o art. 154-A do Código Penal) e quase sempre viola termos de uso de provedores.

## Regras deste lab

1. **Alvos permitidos**
   - Os containers do diretório [`lab/`](../lab) (rede `172.28.0.0/24`)
   - `127.0.0.1` / sua própria máquina
   - Sua rede doméstica, **se você for o dono / responsável**
   - `zonetransfer.me` (AXFR) e `scanme.nmap.org` (scans leves) — ambos publicamente autorizados
2. **Proibido**
   - Rede da faculdade, do trabalho, do vizinho ou Wi-Fi público
   - Força bruta de senhas, DoS/flood, exploração de vulnerabilidades em alvos públicos
   - Publicar capturas (`.pcapng`) sem revisar — elas podem conter seus IPs, MACs, nomes de host e sites visitados
3. **Na dúvida, não faça.** Pentest de verdade sempre começa com um escopo **por escrito**.

## O que é "recon"?

É a primeira fase de um pentest: **coletar informação** sobre o alvo antes de qualquer ataque.

| Tipo | Exemplo | Toca no alvo? |
|---|---|---|
| Passivo (OSINT) | WHOIS, buscas em certificados (crt.sh), DNS públicos | Não / quase não |
| Ativo | Transferência de zona, port scan, banner grabbing | **Sim** — por isso precisa de autorização |
