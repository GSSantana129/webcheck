"""Checagens HTTP não destrutivas: só leem respostas, nunca enviam payloads de ataque."""
from __future__ import annotations

import re
import secrets

from .core import Achado, Alvo, Cliente

A01 = "A01 Quebra de controle de acesso"
A02 = "A02 Falhas criptográficas"
A05 = "A05 Configuração incorreta de segurança"
A06 = "A06 Componentes vulneráveis e desatualizados"
A07 = "A07 Falhas de identificação e autenticação"


# --------------------------------------------------------------------------- cabeçalhos
def checar_cabecalhos(alvo: Alvo) -> list[Achado]:
    r = alvo.home
    if r is None:
        return []
    achados: list[Achado] = []
    csp = r.header("Content-Security-Policy") or ""

    if alvo.https:
        hsts = r.header("Strict-Transport-Security")
        if not hsts:
            achados.append(Achado(
                "hsts-ausente", "HSTS ausente", "MEDIA",
                "Sem Strict-Transport-Security o navegador ainda aceita a primeira visita por HTTP, "
                "abrindo espaço para ataques de downgrade (SSL stripping) em redes Wi-Fi públicas.",
                "Envie `Strict-Transport-Security: max-age=31536000; includeSubDomains` em todas as respostas HTTPS.",
                owasp=A02))
        else:
            m = re.search(r"max-age=(\d+)", hsts)
            if not m or int(m.group(1)) < 15_552_000:
                achados.append(Achado(
                    "hsts-curto", "HSTS com max-age curto", "BAIXA",
                    "O HSTS vale por pouco tempo (menos de 180 dias).",
                    "Use `max-age=31536000` (1 ano).", evidencia=hsts, owasp=A02))

    if not csp:
        achados.append(Achado(
            "csp-ausente", "Content-Security-Policy ausente", "MEDIA",
            "A CSP é a principal defesa em profundidade contra XSS: ela diz ao navegador de onde scripts "
            "podem ser carregados. Sem ela, qualquer injeção de HTML vira execução de JavaScript.",
            "Comece com `Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'` "
            "e vá liberando só o que o site precisa. Teste antes com `Content-Security-Policy-Report-Only`.",
            owasp=A05))
    elif re.search(r"(script-src|default-src)[^;]*'unsafe-inline'", csp):
        achados.append(Achado(
            "csp-unsafe-inline", "CSP permite scripts inline", "BAIXA",
            "Com 'unsafe-inline' a CSP quase não protege contra XSS.",
            "Troque scripts inline por arquivos .js ou use nonces/hashes.", evidencia=csp[:200], owasp=A05))

    if not r.header("X-Frame-Options") and "frame-ancestors" not in csp:
        achados.append(Achado(
            "clickjacking", "Sem proteção contra clickjacking", "MEDIA",
            "O site pode ser carregado dentro de um <iframe> invisível em outro site, que engana o "
            "usuário para clicar em botões do seu site (clickjacking).",
            "Envie `X-Frame-Options: DENY` (ou `SAMEORIGIN`) ou `frame-ancestors 'self'` na CSP.",
            owasp=A05))

    if (r.header("X-Content-Type-Options") or "").lower() != "nosniff":
        achados.append(Achado(
            "nosniff-ausente", "X-Content-Type-Options ausente", "BAIXA",
            "Sem `nosniff` o navegador pode 'adivinhar' o tipo de um arquivo e executar como script "
            "algo enviado como imagem ou texto (ex.: um upload).",
            "Envie `X-Content-Type-Options: nosniff`.", owasp=A05))

    if not r.header("Referrer-Policy"):
        achados.append(Achado(
            "referrer-policy-ausente", "Referrer-Policy ausente", "BAIXA",
            "URLs completas (que podem ter tokens ou dados pessoais) podem vazar para sites externos "
            "no cabeçalho Referer.",
            "Envie `Referrer-Policy: strict-origin-when-cross-origin`.", owasp=A05))

    if not r.header("Permissions-Policy"):
        achados.append(Achado(
            "permissions-policy-ausente", "Permissions-Policy ausente", "INFO",
            "Não restringe o uso de câmera, microfone, geolocalização etc. por scripts de terceiros.",
            "Ex.: `Permissions-Policy: camera=(), microphone=(), geolocation=()`.", owasp=A05))
    return achados


# --------------------------------------------------------------------------- divulgação de versão
def checar_divulgacao(alvo: Alvo) -> list[Achado]:
    r = alvo.home
    if r is None:
        return []
    achados = []
    server = r.header("Server") or ""
    if re.search(r"\d", server):
        achados.append(Achado(
            "versao-servidor", "Servidor revela a versão", "BAIXA",
            "Saber a versão exata facilita procurar CVEs conhecidas para ela.",
            "nginx: `server_tokens off;` — Apache: `ServerTokens Prod` e `ServerSignature Off`.",
            evidencia=f"Server: {server}", owasp=A05))
    for h in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"):
        v = r.header(h)
        if v:
            achados.append(Achado(
                f"cabecalho-{h.lower()}", f"Cabeçalho {h} revela a tecnologia", "BAIXA",
                "Expõe linguagem/framework e às vezes a versão, ajudando o atacante a mirar.",
                f"Remova o cabeçalho {h} (ex.: PHP `expose_php = Off`, Express `app.disable('x-powered-by')`).",
                evidencia=f"{h}: {v}", owasp=A05))
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', r.texto, re.I)
    if m and re.search(r"\d", m.group(1)):
        achados.append(Achado(
            "meta-generator", "HTML revela CMS e versão", "INFO",
            "A tag <meta name=generator> mostra o CMS e a versão (ex.: WordPress 6.x).",
            "Remova a meta tag e mantenha o CMS e os plugins sempre atualizados.",
            evidencia=m.group(1), owasp=A06))
    return achados


# --------------------------------------------------------------------------- cookies
SESSAO = re.compile(r"sess|sid|token|auth|jwt|login|remember", re.I)


def checar_cookies(alvo: Alvo) -> list[Achado]:
    r = alvo.home
    if r is None:
        return []
    achados = []
    for c in r.headers_todos("Set-Cookie"):
        nome = c.split("=", 1)[0].strip()
        attrs = {a.strip().split("=", 1)[0].lower(): (a.split("=", 1)[1].strip().lower() if "=" in a else "")
                 for a in c.split(";")[1:]}
        sensivel = bool(SESSAO.search(nome))
        if "httponly" not in attrs:
            achados.append(Achado(
                f"cookie-httponly-{nome}", f"Cookie '{nome}' sem HttpOnly", "MEDIA" if sensivel else "BAIXA",
                "JavaScript da página consegue ler o cookie; num XSS o atacante rouba a sessão.",
                "Adicione `HttpOnly` aos cookies que o JavaScript não precisa ler (principalmente os de sessão).",
                evidencia=c[:150], owasp=A07))
        if "secure" not in attrs:
            achados.append(Achado(
                f"cookie-secure-{nome}", f"Cookie '{nome}' sem Secure", "MEDIA" if sensivel and alvo.https else "BAIXA",
                "O cookie pode trafegar por HTTP sem criptografia e ser capturado na rede.",
                "Adicione `Secure` (e sirva o site só por HTTPS).", evidencia=c[:150], owasp=A02))
        ss = attrs.get("samesite")
        if ss is None:
            achados.append(Achado(
                f"cookie-samesite-{nome}", f"Cookie '{nome}' sem SameSite", "BAIXA",
                "SameSite limita o envio do cookie em requisições vindas de outros sites (defesa contra CSRF).",
                "Adicione `SameSite=Lax` (ou `Strict` para cookies de sessão).", evidencia=c[:150], owasp=A01))
        elif ss == "none" and "secure" not in attrs:
            achados.append(Achado(
                f"cookie-samesite-none-{nome}", f"Cookie '{nome}' SameSite=None sem Secure", "MEDIA",
                "Navegadores modernos rejeitam essa combinação e ela expõe o cookie a CSRF.",
                "Use `SameSite=None; Secure` apenas se precisar mesmo de cookie entre sites.",
                evidencia=c[:150], owasp=A01))
    return achados


# --------------------------------------------------------------------------- CORS
def checar_cors(alvo: Alvo, cli: Cliente) -> list[Achado]:
    origem = "https://origem-maliciosa.example"
    r = cli.req(alvo.url, headers={"Origin": origem})
    if r is None:
        return []
    acao = r.header("Access-Control-Allow-Origin") or ""
    creds = (r.header("Access-Control-Allow-Credentials") or "").lower() == "true"
    if acao == origem and creds:
        return [Achado(
            "cors-reflete-credenciais", "CORS aceita qualquer origem COM credenciais", "ALTA",
            "O servidor copia qualquer Origin para Access-Control-Allow-Origin e permite cookies. "
            "Qualquer site que o usuário visitar consegue ler as respostas autenticadas do seu site.",
            "Use uma lista fixa de origens confiáveis; nunca reflita o cabeçalho Origin sem validar.",
            evidencia=f"Origin: {origem} -> ACAO: {acao}; ACAC: true", owasp=A01)]
    if acao == origem:
        return [Achado(
            "cors-reflete", "CORS reflete qualquer origem", "MEDIA",
            "Qualquer site pode ler as respostas (sem cookies). Grave se houver dados por IP/rede interna.",
            "Use uma lista fixa de origens confiáveis.", evidencia=f"ACAO: {acao}", owasp=A01)]
    if acao == "*":
        return [Achado(
            "cors-curinga", "CORS com curinga (*)", "INFO",
            "Aceitável para conteúdo/API realmente públicos; confira se é o caso.",
            "Restrinja as origens se a resposta tiver dados que não são públicos.", evidencia="ACAO: *", owasp=A01)]
    return []


# --------------------------------------------------------------------------- métodos HTTP
def checar_metodos(alvo: Alvo, cli: Cliente) -> list[Achado]:
    achados = []
    r = cli.req(alvo.url, metodo="TRACE")
    if r is not None and r.status == 200 and "TRACE" in r.texto[:200]:
        achados.append(Achado(
            "trace-habilitado", "Método TRACE habilitado", "BAIXA",
            "TRACE devolve a requisição inteira; já foi usado para roubar cookies (Cross-Site Tracing).",
            "nginx bloqueia por padrão; Apache: `TraceEnable off`.", evidencia=f"TRACE -> {r.status}", owasp=A05))
    r = cli.req(alvo.url, metodo="OPTIONS")
    if r is not None:
        allow = (r.header("Allow") or "").upper()
        perigosos = [m for m in ("PUT", "DELETE", "PATCH") if m in allow]
        if perigosos:
            achados.append(Achado(
                "metodos-escrita", "Métodos de escrita anunciados", "INFO",
                "O servidor anuncia métodos que alteram dados. Normal em APIs; incomum em sites estáticos.",
                "Confirme que esses métodos exigem autenticação ou desabilite-os.",
                evidencia=f"Allow: {allow}", owasp=A01))
    return achados


# --------------------------------------------------------------------------- arquivos sensíveis
def _texto(b: bytes) -> str:
    return b.decode("utf-8", errors="replace")


# (caminho, severidade, título, validador do conteúdo) — o validador evita falso positivo
# em sites que respondem 200 para qualquer caminho (SPAs, páginas de erro personalizadas).
ARQUIVOS = [
    ("/.git/HEAD", "ALTA", "Repositório .git exposto",
     lambda b: _texto(b).startswith("ref: refs/") or re.fullmatch(rb"[0-9a-f]{40}\s*", b) is not None),
    ("/.git/config", "ALTA", "Configuração do .git exposta", lambda b: b"[core]" in b),
    ("/.env", "ALTA", "Arquivo .env exposto (senhas/chaves)",
     lambda b: re.search(rb"^[A-Z][A-Z0-9_]*=", b, re.M) is not None and b"<html" not in b.lower()),
    ("/.htpasswd", "ALTA", "Arquivo .htpasswd exposto",
     lambda b: re.search(rb"^[\w.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$1\$)", b, re.M) is not None),
    ("/wp-config.php.bak", "ALTA", "Backup de configuração do WordPress", lambda b: b"DB_PASSWORD" in b),
    ("/config.php.bak", "ALTA", "Backup de arquivo de configuração", lambda b: b"<?php" in b),
    ("/backup.sql", "ALTA", "Dump de banco de dados exposto", lambda b: re.search(rb"CREATE TABLE|INSERT INTO", b, re.I) is not None),
    ("/dump.sql", "ALTA", "Dump de banco de dados exposto", lambda b: re.search(rb"CREATE TABLE|INSERT INTO", b, re.I) is not None),
    ("/backup.zip", "ALTA", "Backup compactado exposto", lambda b: b.startswith(b"PK\x03\x04")),
    ("/site.zip", "ALTA", "Backup compactado exposto", lambda b: b.startswith(b"PK\x03\x04")),
    ("/backup.tar.gz", "ALTA", "Backup compactado exposto", lambda b: b.startswith(b"\x1f\x8b")),
    ("/phpinfo.php", "MEDIA", "phpinfo() exposto", lambda b: b"PHP Version" in b and b"phpinfo" in b.lower()),
    ("/info.php", "MEDIA", "phpinfo() exposto", lambda b: b"PHP Version" in b and b"phpinfo" in b.lower()),
    ("/server-status", "MEDIA", "Apache server-status exposto", lambda b: b"Apache Server Status" in b),
    ("/web.config", "MEDIA", "web.config do IIS exposto", lambda b: b"<configuration" in b),
    ("/.DS_Store", "BAIXA", ".DS_Store exposto (lista arquivos da pasta)", lambda b: b[4:8] == b"Bud1"),
    ("/composer.json", "BAIXA", "composer.json exposto (versões de dependências)", lambda b: b'"require"' in b),
    ("/package.json", "BAIXA", "package.json exposto (versões de dependências)", lambda b: b'"dependencies"' in b),
    ("/phpmyadmin/", "MEDIA", "phpMyAdmin acessível publicamente", lambda b: b"phpMyAdmin" in b),
]


def checar_arquivos(alvo: Alvo, cli: Cliente) -> list[Achado]:
    achados = []
    base = cli.req(f"/webcheck-{secrets.token_hex(6)}-nao-existe")
    if base is not None and base.status == 200:
        alvo.extras["catch_all"] = True  # SPA/erro "soft 404": os validadores de conteúdo resolvem
    for caminho, sev, titulo, valida in ARQUIVOS:
        r = cli.req(caminho, max_corpo=64_000)
        if r is None or r.status != 200 or not r.corpo:
            continue
        if valida(r.corpo):
            trecho = _texto(r.corpo[:80]).replace("\n", "\\n")
            achados.append(Achado(
                f"arquivo{caminho.replace('/', '-').rstrip('-')}", f"{titulo}: {caminho}", sev,
                "Este arquivo nunca deveria ser público. Pode conter senhas, código-fonte, dados de "
                "usuários ou detalhes internos.",
                "Remova o arquivo da pasta pública do servidor, troque qualquer senha/chave que ele continha "
                "e bloqueie arquivos ocultos (nginx: `location ~ /\\. { deny all; }`).",
                evidencia=f"GET {caminho} -> 200: {trecho}...", owasp=A05))
    return achados


# --------------------------------------------------------------------------- listagem de diretório
LISTAGEM = re.compile(r"<title>\s*(Index of /|Directory listing for)|\[To Parent Directory\]", re.I)
PASTAS = ["/", "/uploads/", "/images/", "/img/", "/files/", "/backup/", "/static/", "/assets/"]


def checar_listagem(alvo: Alvo, cli: Cliente) -> list[Achado]:
    for pasta in PASTAS:
        r = alvo.home if pasta == "/" and alvo.url.endswith("/") else cli.req(pasta)
        if r is not None and r.status == 200 and LISTAGEM.search(r.texto):
            return [Achado(
                "listagem-diretorio", "Listagem de diretório habilitada", "MEDIA",
                "O servidor mostra todos os arquivos da pasta, inclusive os que não têm link no site "
                "(backups, uploads de outros usuários, etc.).",
                "nginx: `autoindex off;` — Apache: `Options -Indexes`.",
                evidencia=f"{pasta} mostra 'Index of'", owasp=A01)]
    return []


# --------------------------------------------------------------------------- security.txt / robots.txt
def checar_infos(alvo: Alvo, cli: Cliente) -> list[Achado]:
    achados = []
    r = cli.req("/.well-known/security.txt")
    if r is None or r.status != 200 or "contact:" not in r.texto.lower():
        achados.append(Achado(
            "security-txt-ausente", "security.txt ausente", "INFO",
            "Pesquisadores que encontrarem uma falha não sabem como avisar você.",
            "Crie `/.well-known/security.txt` com `Contact:` e `Expires:` (veja https://securitytxt.org).",
            owasp=A05))
    r = cli.req("/robots.txt")
    if r is not None and r.status == 200:
        sens = re.findall(r"(?im)^disallow:\s*(\S*(?:admin|backup|private|secret|config|old|test)\S*)", r.texto)
        if sens:
            achados.append(Achado(
                "robots-revela", "robots.txt aponta caminhos sensíveis", "INFO",
                "robots.txt é público: listar /admin ou /backup lá é um mapa para o atacante.",
                "Proteja esses caminhos com autenticação em vez de só escondê-los.",
                evidencia=", ".join(sens[:5]), owasp=A01))
    return achados
