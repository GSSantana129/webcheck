# 🛡️ webcheck — check-up de segurança para o seu site

[![testes](https://github.com/GSSantana129/webcheck/actions/workflows/testes.yml/badge.svg)](https://github.com/GSSantana129/webcheck/actions/workflows/testes.yml)

Ferramenta + guia para você **testar o seu próprio site contra as falhas mais exploradas da web**:
arquivos esquecidos (`.env`, `.git`, backups), software com **CVEs conhecidas**, versões **sem suporte**,
HTTPS mal feito, cookies inseguros, CORS perigoso, e-mail falsificável, servidor de origem exposto
atrás do Cloudflare e mais.

- 🔍 **Scanner não destrutivo**: só lê respostas, nunca envia payloads de ataque
- 🧬 **Vulnerabilidades conhecidas**: detecta PHP, nginx, Apache, WordPress, jQuery… e cruza com **NVD**, **OSV**, **CISA KEV** (falhas exploradas de verdade) e **endoflife.date**
- 🗺️ **MITRE ATT&CK** e **OWASP Top 10** em cada achado: o que é a falha e como um atacante a usaria
- 📊 **Relatório HTML** bonito (tema claro/escuro, filtros, imprime em PDF), além de Markdown e JSON
- ☁️ **Cloudflare / túneis**: entende sites atrás de CDN, Cloudflare Access e procura a origem exposta
- 🧪 **Lab local**: o mesmo site em versão *vulnerável* (nota F) e *corrigida* (nota A)
- 📦 **Do jeito que preferir**: executável pronto (sem Python), `pipx`/`uvx`/`pip`, Docker, clonando o repo ou GitHub Action

> ⚠️ **Use apenas em sites que você é dono ou tem autorização por escrito para testar.**
> Mesmo checagens leves podem ser consideradas acesso indevido (Lei 12.737/2012, art. 154-A do Código Penal).

![Relatório HTML do webcheck](docs/img/relatorio.png)

---

## 🚀 Instalação

Escolha a forma que combina com você:

| | Precisa de | Ideal para |
|---|---|---|
| [1. Executável pronto](#1-executável-pronto-sem-python) | nada | quem só quer rodar |
| [2. pipx / uv / pip](#2-pipx--uv--pip) | Python 3.10+ | quem já usa Python |
| [3. Docker](#3-docker) | Docker | servidores e quem não quer instalar nada no sistema |
| [4. Clonando o repositório](#4-clonando-o-repositório) | Python 3.10+ e git | estudar o código, usar o lab, contribuir |

### 1. Executável pronto (sem Python)

Baixe na página de **[Releases](https://github.com/GSSantana129/webcheck/releases/latest)**:

| Sistema | Arquivo | |
|---|---|---|
| **Windows** (recomendado) | `webcheck-setup-windows-x64.exe` | instalador: atalho no Menu Iniciar, opção de PATH, desinstalador |
| Windows (portátil) | `webcheck-windows-x64-portatil.zip` | extraia e rode `webcheck.exe`, sem instalar |
| Linux | `webcheck-linux-x64` | `chmod +x` e rode |
| macOS (Apple Silicon) | `webcheck-macos-arm64` | `chmod +x` e libere em Ajustes → Privacidade e Segurança |

**Windows:** rode o instalador e abra o **webcheck** pelo Menu Iniciar. Ele pergunta qual site testar,
faz o check-up, salva o relatório HTML em **Documentos** e abre no navegador. O instalador não pede
administrador e pode ser removido em Configurações → Aplicativos.

Marcando "Adicionar ao PATH" na instalação, o comando funciona em qualquer terminal novo:
```powershell
webcheck https://seusite.com.br --html relatorio.html
```

```bash
# Linux / macOS
chmod +x webcheck-linux-x64
./webcheck-linux-x64 https://seusite.com.br --html relatorio.html
```

> **Sobre alertas de antivírus:** os arquivos ainda não têm assinatura digital. O Windows pode mostrar
> "O Windows protegeu o computador" (clique em **Mais informações → Executar assim mesmo**) e, raramente,
> o Defender pode acusar um falso positivo por heurística (detecções terminadas em `!ml`). O código é aberto,
> cada arquivo é gerado e testado pelo GitHub Actions a partir deste repositório e você pode conferir a
> integridade com o `SHA256SUMS.txt`. Se preferir evitar isso, use o [pipx](#2-pipx--uv--pip) ou o [Docker](#3-docker).

### 2. pipx / uv / pip

**pipx** (recomendado: instala o comando `webcheck` isolado)
```bash
pipx install git+https://github.com/GSSantana129/webcheck
webcheck https://seusite.com.br --html relatorio.html
```

**uv** (roda sem instalar nada permanente)
```bash
uvx --from git+https://github.com/GSSantana129/webcheck webcheck https://seusite.com.br --html relatorio.html
```

**pip**
```bash
pip install git+https://github.com/GSSantana129/webcheck
```

### 3. Docker

```bash
docker run --rm -v "$PWD:/relatorios" ghcr.io/gssantana129/webcheck https://seusite.com.br --autorizado --html relatorio.html
```
- No PowerShell troque `"$PWD"` por `"${PWD}"`; o relatório aparece na pasta atual.
- Para testar um site rodando na sua própria máquina use `http://host.docker.internal:PORTA` em vez de `localhost`.

### 4. Clonando o repositório

```bash
git clone https://github.com/GSSantana129/webcheck.git
cd webcheck
pip install -e .                 # instala o comando webcheck apontando para o código clonado
webcheck https://seusite.com.br --html relatorio.html
```

Sem instalar, de dentro da pasta clonada: `pip install -r requirements.txt` e depois
`python -m webcheck https://seusite.com.br`. Clonando você também tem o [lab](#-lab-teste-sem-tocar-em-nenhum-site-real),
os [testes](#-testes) e o [lab de fundamentos](#-fundamentos-dns-ip-e-wireshark).

Também dá para usar como **GitHub Action**, sem instalar nada: veja [No CI/CD](#-no-cicd-github-actions).

## 📋 Uso

```bash
webcheck https://seusite.com.br                         # resultado no terminal
webcheck https://seusite.com.br --html relatorio.html   # + relatório HTML
webcheck https://seusite.com.br --portas                # + portas sensíveis (MySQL, RDP, Redis...)
webcheck http://localhost:3000 --offline                # sem consultar bases de CVE
```

| Opção | Para quê |
|---|---|
| `--html ARQ` · `--saida ARQ.md` · `--json ARQ` | salvar relatório |
| `--autorizado` | confirma que você pode testar o site (senão ele pergunta) |
| `--portas` | portas de serviços que não deveriam estar na internet |
| `--offline` | não consulta NVD/OSV/KEV/endoflife (só checagens locais) |
| `--header "Nome: valor"` | cabeçalho extra (repetível), ex.: Service Token do Cloudflare Access |
| `--cookie "sessao=..."` | testa a área logada usando o cookie da sua sessão |
| `--origem IP` | testa se o seu servidor de origem responde direto, contornando o proxy |
| `--sem-dns` · `--dominio exemplo.com` | pular ou ajustar as checagens de DNS |
| `--delay 0.5` · `--timeout 20` | mais devagar / mais paciente |

Código de saída: **0** ok · **1** há achado ALTA · **2** erro. Defina `NVD_API_KEY`
([grátis](https://nvd.nist.gov/developers/request-an-api-key)) para buscas de CVE mais rápidas.

## 🔎 O que é verificado

| Área | Checagens |
|---|---|
| **Arquivos sensíveis** (68 caminhos) | `.env` e variações, `.git`, `.svn`, `.hg`, `.aws/credentials`, `.npmrc`, `.git-credentials`, chaves SSH, `wp-config.php.bak`/`.swp`, dumps `.sql`, backups `.zip`/`.tar.gz`, `docker-compose.yml`, logs (`debug.log`, `laravel.log`), `phpinfo`, `server-status`, Spring `actuator/env`, phpMyAdmin, Adminer, usuários do WordPress, `xmlrpc.php`... — sempre **validando o conteúdo** |
| **Vulnerabilidades conhecidas** | versão de PHP, nginx, Apache, OpenSSL, IIS, Tomcat, WordPress, Drupal, jQuery, Bootstrap, AngularJS, Vue, React, Lodash... → CVEs (NVD/OSV), **exploração ativa (CISA KEV)** e **fim de suporte** |
| **HTTPS / TLS** | sem HTTPS, HTTP sem redirecionamento, certificado inválido/vencendo, TLS 1.0/1.1, HSTS |
| **Cabeçalhos** | CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, versão exposta |
| **Sessão** | cookies sem `HttpOnly`/`Secure`/`SameSite`, CORS refletindo origem com credenciais, TRACE |
| **Exposição** | listagem de diretório, robots.txt revelador, security.txt |
| **DNS / e-mail** | SPF, DMARC (falsificação de e-mail), CAA, transferência de zona (AXFR) |
| **CDN / Cloudflare** | CDN detectado, bloqueio por WAF, Cloudflare Access, **IP de origem vazado/acessível** |
| **Portas** *(opcional)* | MySQL, PostgreSQL, MongoDB, Redis, Elasticsearch, RDP, SMB, VNC, Telnet, FTP... |

Cada achado traz **descrição, evidência, correção**, categoria **OWASP** e técnicas **MITRE ATT&CK**.
Detalhes em [docs/01-checagens.md](docs/01-checagens.md) e [docs/04-cves-e-mitre.md](docs/04-cves-e-mitre.md).

### O que ele **não** faz (de propósito)

SQL injection, XSS, força bruta, fuzzing: são **testes ativos**, que podem quebrar dados e só devem
rodar em ambiente de teste. Guia passo a passo com OWASP ZAP + Juice Shop:
[docs/02-testes-ativos-zap.md](docs/02-testes-ativos-zap.md).

## ☁️ Sites atrás de Cloudflare (inclusive Cloudflare Tunnel)

O webcheck percebe o CDN e explica o que muda. Resumo (guia completo em
[docs/03-cloudflare-e-tuneis.md](docs/03-cloudflare-e-tuneis.md)):

```bash
# site público atrás do Cloudflare: procura a origem vazada no DNS e testa se ela responde direto
webcheck https://seusite.com.br

# você sabe o IP do servidor? confirme que ele NÃO responde sem o Cloudflare
webcheck https://seusite.com.br --origem 203.0.113.10

# painel protegido por Cloudflare Access: use um Service Token
webcheck https://painel.seusite.com.br \
  --header "CF-Access-Client-Id: xxxx.access" --header "CF-Access-Client-Secret: yyyy"

# com cloudflared, teste também o serviço local que o túnel publica
webcheck http://localhost:3000
```

## 🤖 No CI/CD (GitHub Actions)

```yaml
# .github/workflows/seguranca.yml no repositório do SEU site
name: seguranca
on:
  schedule: [{ cron: "0 9 * * 1" }]   # toda segunda às 9h (UTC)
  workflow_dispatch:
jobs:
  webcheck:
    runs-on: ubuntu-latest
    steps:
      - uses: GSSantana129/webcheck@main
        with:
          url: https://seusite.com.br
          # args: --portas
          # falhar-se-alta: "false"
```

O relatório aparece no resumo do job e fica disponível (HTML, Markdown e JSON) nos *artifacts*.

## 🧪 Lab: teste sem tocar em nenhum site real

```bash
git clone https://github.com/GSSantana129/webcheck && cd webcheck
python lab-web/servidor_sem_docker.py           # sem Docker
# ou: cd lab-web && docker compose up -d        # nginx real + OWASP Juice Shop

webcheck http://localhost:8080 --html vulneravel.html   # nota F
webcheck http://localhost:8081 --html corrigido.html    # nota A
```

[lab-web/nginx.conf](lab-web/nginx.conf) mostra, comentado, cada erro e cada correção.
Tudo escuta só em `127.0.0.1`.

## ✅ Testes

```bash
pip install -e .
python -m unittest discover -s tests -v
```

Rodam a cada push (Python 3.10 e 3.13), junto com um teste da própria GitHub Action contra o lab.

## 📚 Fundamentos: DNS, IP e Wireshark

Em [fundamentos/](fundamentos/) há um lab para entender o que acontece por baixo:
enumeração de DNS, transferência de zona, varredura de portas e análise de pacotes.

## 🗂️ Estrutura

```
webcheck/            o scanner
  arquivos.py        lista de arquivos sensíveis + validadores
  tecnologias.py     detecção de software e versões
  vulns.py           NVD, OSV, CISA KEV, endoflife.date
  mitre.py           mapeamento MITRE ATT&CK
  cdn.py             Cloudflare / CDN / origem exposta
  relatorio_html.py  relatório HTML
lab-web/             site vulnerável x corrigido + Juice Shop
docs/                guias
tests/               testes automatizados
fundamentos/         lab de DNS / IP / Wireshark
action.yml           GitHub Action
Dockerfile           imagem ghcr.io/gssantana129/webcheck
empacotamento/       executáveis (PyInstaller) e instalador do Windows (Inno Setup)
```

## 🤝 Contribuindo

Novas checagens são bem-vindas. Regras: **não destrutiva**, **baixo falso positivo**
(valide o conteúdo, não só o status 200) e com **teste** no lab. Para um arquivo sensível novo,
basta uma linha em [webcheck/arquivos.py](webcheck/arquivos.py).

## 📜 Licença

[MIT](LICENSE). Feito para fins educacionais e de defesa.
