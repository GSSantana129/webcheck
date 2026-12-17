# 🛡️ webcheck — check-up de segurança para o seu site

Ferramenta + guia para você **testar o seu próprio site contra as falhas mais exploradas da web**:
configurações erradas, arquivos esquecidos, cookies inseguros, HTTPS mal feito, e-mail falsificável e afins.

- 🔍 **Scanner não destrutivo** em Python: só lê respostas, nunca envia payloads de ataque
- 📋 **Relatório** com nota de A a F, severidade, evidência e **como corrigir** cada item (mapeado no OWASP Top 10)
- 🧪 **Lab local**: o mesmo site em versão *vulnerável* e *corrigida*, para você ver a diferença
- 🎯 **Guia de testes ativos** (SQL injection, XSS...) com OWASP ZAP + Juice Shop, do jeito seguro
- 📚 **Fundamentos**: lab de DNS, IP e Wireshark para entender o que acontece por baixo

> ⚠️ **Use apenas em sites que você é dono ou tem autorização por escrito para testar.**
> Mesmo checagens leves podem ser consideradas acesso indevido (Lei 12.737/2012, art. 154-A do Código Penal).

---

## 🚀 Uso rápido

Requer **Python 3.10+**. O scanner usa só a biblioteca padrão; `dnspython` habilita as checagens de DNS.

```bash
git clone https://github.com/GSSantana129/webcheck.git
cd webcheck
pip install -r requirements.txt

python -m webcheck https://seusite.com.br
python -m webcheck https://seusite.com.br --saida relatorio.md     # relatório em Markdown
python -m webcheck https://seusite.com.br --portas --json saida.json
```

<details>
<summary>Exemplo de saída (lab vulnerável)</summary>

```
Resultado para http://localhost:8080/  —  nota F (0/100), 31 requisições
  ALTA: 5   MEDIA: 4   BAIXA: 8   INFO: 6

[ALTA] CORS aceita qualquer origem COM credenciais
   O servidor copia qualquer Origin para Access-Control-Allow-Origin e permite cookies...
   Evidência: Origin: https://origem-maliciosa.example -> ACAO: https://origem-maliciosa.example; ACAC: true
   ✔ Correção: Use uma lista fixa de origens confiáveis; nunca reflita o cabeçalho Origin sem validar.

[ALTA] Repositório .git exposto: /.git/HEAD
   ...
```
</details>

### Opções

| Opção | Para quê |
|---|---|
| `--autorizado` | confirma que você pode testar o site (senão ele pergunta) |
| `--saida ARQ.md` / `--json ARQ.json` | salvar o relatório |
| `--portas` | verificar portas sensíveis abertas (banco de dados, RDP, Redis...) |
| `--sem-dns` / `--dominio exemplo.com` | pular ou ajustar as checagens de DNS |
| `--delay 0.5` | mais devagar (padrão 0.2 s entre requisições) |

Código de saída **1** quando há achado de severidade ALTA, então dá para usar em CI/CD.

## 🔎 O que é verificado

| Área | Checagens | OWASP Top 10 |
|---|---|---|
| **HTTPS / TLS** | site sem HTTPS, HTTP que não redireciona, certificado inválido/vencendo, TLS 1.0/1.1 | A02 |
| **Cabeçalhos** | CSP, HSTS, X-Frame-Options (clickjacking), nosniff, Referrer-Policy, Permissions-Policy | A05 |
| **Cookies** | `HttpOnly`, `Secure`, `SameSite` (com severidade maior para cookies de sessão) | A07 / A01 |
| **CORS** | origem refletida, com ou sem credenciais | A01 |
| **Arquivos expostos** | `.git`, `.env`, `.htpasswd`, dumps `.sql`, backups `.zip`, `phpinfo`, `server-status`... | A05 |
| **Configuração** | listagem de diretório, versão do servidor, `X-Powered-By`, CMS no HTML, método TRACE | A05 / A06 |
| **DNS / e-mail** | SPF e DMARC (falsificação de e-mail), CAA, transferência de zona (AXFR) | A05 / A07 |
| **Portas** *(opcional)* | MySQL, PostgreSQL, MongoDB, Redis, RDP, SMB, Telnet, FTP... abertos | A05 |

Cada item está explicado, com a correção para nginx, Apache e hospedagens comuns, em
**[docs/01-checagens.md](docs/01-checagens.md)**.

### O que ele **não** faz (de propósito)

SQL injection, XSS, força bruta de senha, fuzzing: isso exige **testes ativos**, que podem quebrar dados
e só devem rodar em ambiente de teste. Para isso há um guia passo a passo com o OWASP ZAP:
**[docs/02-testes-ativos-zap.md](docs/02-testes-ativos-zap.md)**.

## 🧪 Lab: teste sem tocar em nenhum site real

O lab tem o **mesmo site em duas versões**, para você rodar o scanner, ver os problemas e
comparar com a configuração corrigida ([lab-web/nginx.conf](lab-web/nginx.conf) tem cada erro comentado).

**Sem Docker** (só Python):

```bash
python lab-web/servidor_sem_docker.py
# em outro terminal:
python -m webcheck http://localhost:8080     # vulnerável  -> nota F
python -m webcheck http://localhost:8081     # corrigido   -> nota A
```

**Com Docker** (nginx de verdade + OWASP Juice Shop para testes ativos):

```bash
cd lab-web
docker compose up -d
#  http://localhost:8080  vulnerável  |  http://localhost:8081  corrigido  |  http://localhost:3000  Juice Shop
docker compose down
```

Tudo escuta só em `127.0.0.1`: ninguém de fora da sua máquina acessa.

## ✅ Testes

```bash
python -m unittest discover -s tests -v
```

Os testes sobem o lab sem Docker e conferem que o scanner encontra as falhas do site vulnerável
e **não** acusa nada relevante no site corrigido. Eles rodam a cada push via GitHub Actions.

## 📚 Fundamentos: DNS, IP e Wireshark

Em [fundamentos/](fundamentos/) há um lab separado para aprender o que acontece por baixo:
enumeração de DNS, transferência de zona, varredura de portas e análise de pacotes no Wireshark.

## 🗂️ Estrutura

```
webcheck/            o scanner (python -m webcheck)
lab-web/             site vulnerável x corrigido (Docker ou Python) + Juice Shop
docs/                explicação das checagens e guia de testes ativos
tests/               testes automatizados
fundamentos/         lab de DNS / IP / Wireshark
```

## 🤝 Contribuindo

Ideias de novas checagens são bem-vindas. Regras: a checagem precisa ser **não destrutiva**,
ter **baixo falso positivo** (valide o conteúdo, não só o status 200) e vir com um **teste** no lab.

## 📜 Licença

[MIT](LICENSE). Feito para fins educacionais e de defesa.
