# 01 — O que cada checagem significa e como corrigir

Severidades usadas pelo webcheck:

| | Significa | Exemplo |
|---|---|---|
| 🔴 **ALTA** | dá para explorar hoje, com impacto sério | `.env` público, CORS com credenciais, site sem HTTPS |
| 🟠 **MÉDIA** | facilita muito um ataque ou falta uma defesa importante | sem CSP, cookie de sessão sem HttpOnly |
| 🔵 **BAIXA** | boa prática ausente, ajuda o atacante | versão do servidor exposta |
| ⚪ **INFO** | vale saber / conferir | sem security.txt |

A **nota** começa em 100 e perde 25 por ALTA, 8 por MÉDIA e 3 por BAIXA
(A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F abaixo disso).

---

## 🔐 HTTPS e TLS — OWASP A02 (Falhas criptográficas)

| Achado | Por que importa |
|---|---|
| Site sem HTTPS | Senhas e cookies trafegam em texto puro (qualquer um no mesmo Wi-Fi lê) |
| HTTP não redireciona | Quem digita `seusite.com` sem `https://` navega sem criptografia |
| Certificado inválido | Usuário aprende a ignorar o alerta e fica exposto a man-in-the-middle |
| TLS 1.0 / 1.1 aceitos | Protocolos obsoletos com ataques conhecidos |
| HSTS ausente | Permite o ataque de *SSL stripping* na primeira visita |

**Correção (nginx):**
```nginx
server {
    listen 80;
    server_name seusite.com.br www.seusite.com.br;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl http2;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    # certificado gratuito: sudo certbot --nginx -d seusite.com.br
}
```
**Apache:** `SSLProtocol -all +TLSv1.2 +TLSv1.3` e `Header always set Strict-Transport-Security "max-age=31536000"`.
**Cloudflare / Vercel / Netlify:** ative "Always Use HTTPS", "Minimum TLS Version 1.2" e HSTS no painel.

---

## 🧱 Cabeçalhos de segurança — OWASP A05

| Cabeçalho | Protege contra | Valor recomendado |
|---|---|---|
| `Content-Security-Policy` | XSS, injeção de scripts | `default-src 'self'; object-src 'none'; frame-ancestors 'self'` |
| `X-Frame-Options` | clickjacking (site dentro de iframe) | `DENY` ou `SAMEORIGIN` |
| `X-Content-Type-Options` | navegador "adivinhar" tipo e executar upload como script | `nosniff` |
| `Referrer-Policy` | vazamento de URLs com tokens para outros sites | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | scripts de terceiros usando câmera/microfone/GPS | `camera=(), microphone=(), geolocation=()` |

**nginx** (o `always` aplica também em páginas de erro):
```nginx
add_header Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'self'" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
```
**Apache:** `Header always set X-Frame-Options "DENY"` (um por cabeçalho, com `mod_headers`).
**Node/Express:** `npm i helmet` → `app.use(helmet())`.

> 💡 **CSP quebra coisas se feita às pressas.** Use primeiro `Content-Security-Policy-Report-Only`,
> veja no console do navegador o que seria bloqueado e só depois ative.

---

## 🍪 Cookies — OWASP A07 / A01

| Atributo | Sem ele… |
|---|---|
| `HttpOnly` | um XSS lê `document.cookie` e rouba a sessão |
| `Secure` | o cookie pode ir por HTTP e ser capturado |
| `SameSite=Lax/Strict` | outro site consegue disparar ações logadas no seu (CSRF) |

```
Set-Cookie: sessao=...; Path=/; HttpOnly; Secure; SameSite=Lax
```
**PHP:** `session.cookie_httponly=1`, `session.cookie_secure=1`, `session.cookie_samesite=Lax` no `php.ini`.
**Express:** `cookie: { httpOnly: true, secure: true, sameSite: 'lax' }`.

---

## 🌐 CORS — OWASP A01 (Quebra de controle de acesso)

Se o servidor **copia o cabeçalho `Origin`** para `Access-Control-Allow-Origin` e ainda envia
`Access-Control-Allow-Credentials: true`, **qualquer site** que seu usuário visitar pode fazer
requisições logadas ao seu site e **ler as respostas** (dados da conta, tokens…).

**Correção:** lista fixa de origens.
```nginx
map $http_origin $cors_ok {
    default "";
    "https://app.seusite.com.br" $http_origin;
}
add_header Access-Control-Allow-Origin $cors_ok always;
```

---

## 📂 Arquivos expostos — OWASP A05

O webcheck procura arquivos que aparecem com frequência em sites invadidos. Ele **valida o conteúdo**
(ex.: `.git/HEAD` precisa começar com `ref:`), então páginas que respondem 200 para tudo não geram alarme falso.

| Arquivo | O que o atacante ganha |
|---|---|
| `/.git/` | todo o código-fonte (ferramentas como *git-dumper* reconstroem o repositório), com senhas do histórico |
| `/.env` | senhas de banco, chaves de API, segredos de sessão |
| `backup.sql`, `dump.sql`, `*.zip`, `*.tar.gz` | o banco ou o site inteiro |
| `wp-config.php.bak`, `config.php.bak` | o `.bak` não é executado pelo PHP: o servidor entrega o código com as senhas |
| `phpinfo.php`, `server-status` | versões, caminhos internos, variáveis de ambiente |
| `.htpasswd` | hashes de senha para quebrar offline |

**Correção:** tire esses arquivos da pasta pública, **troque as senhas que estavam neles** e bloqueie por padrão:
```nginx
location ~ /\.(?!well-known) { return 404; }
location ~* \.(sql|bak|old|zip|tar|gz|swp|log|yml|yaml)$ { return 404; }
```
```apache
<FilesMatch "^\.|\.(sql|bak|old|zip|tar|gz|swp|log|yml|yaml)$">
    Require all denied
</FilesMatch>
```
> Deploy com `git pull` dentro da pasta pública é a causa nº 1 do `.git` exposto. Prefira copiar só os
> arquivos de build, ou aponte a raiz do servidor para uma subpasta (`public/`).

---

## 🗄️ Outras configurações

| Achado | Correção |
|---|---|
| Listagem de diretório | nginx `autoindex off;` · Apache `Options -Indexes` |
| Versão no `Server` | nginx `server_tokens off;` · Apache `ServerTokens Prod` + `ServerSignature Off` |
| `X-Powered-By` | PHP `expose_php = Off` · Express `app.disable('x-powered-by')` |
| CMS/versão no HTML (`meta generator`) | remova a tag (WordPress: `remove_action('wp_head', 'wp_generator');`) e **mantenha tudo atualizado** (A06) |
| Método TRACE | Apache `TraceEnable off` (nginx já bloqueia) |
| robots.txt listando `/admin`, `/backup` | robots.txt é público: proteja com senha em vez de esconder |
| Sem security.txt | crie `/.well-known/security.txt` com `Contact:` e `Expires:` ([securitytxt.org](https://securitytxt.org)) |

---

## ✉️ DNS e e-mail

| Achado | Risco | Correção (registro TXT no seu provedor de DNS) |
|---|---|---|
| Sem **SPF** | qualquer um envia e-mail como `@seudominio` | `v=spf1 include:_spf.google.com -all` (ajuste para o seu provedor; `v=spf1 -all` se não envia e-mail) |
| Sem **DMARC** | provedores entregam o e-mail falso | `_dmarc` → `v=DMARC1; p=none; rua=mailto:voce@seudominio` e depois suba para `p=quarantine` / `p=reject` |
| Sem **CAA** | qualquer CA emite certificado para você | `CAA 0 issue "letsencrypt.org"` |
| **AXFR** aberto | vaza todos os nomes do domínio | `allow-transfer { <IP do secundário>; };` (veja [fundamentos](../fundamentos/docs/01-recon-dns.md)) |

---

## 🔌 Portas (`--portas`)

Banco de dados, Redis, Elasticsearch, MongoDB, RDP, SMB e Telnet **não devem ficar abertos para a internet**.
Muitos vazamentos famosos foram simplesmente um MongoDB ou Elasticsearch sem senha numa porta pública.

**Correção:** feche no firewall (`ufw deny 3306`), faça o serviço escutar só em `127.0.0.1`,
ou acesse por VPN / túnel SSH (`ssh -L 3306:localhost:3306 servidor`).
