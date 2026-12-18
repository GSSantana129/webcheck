"""
Sites atrás de CDN/proxy (Cloudflare, Cloudflare Tunnel, CloudFront, Vercel...).

Quando há um proxy na frente, o que o scanner vê na internet é o PROXY: TLS, portas e parte dos
cabeçalhos são dele. Este módulo:
  1. identifica o CDN e avisa o que muda na interpretação do relatório;
  2. detecta quando o Cloudflare bloqueou o scanner (desafio/WAF) ou quando o site usa Cloudflare Access;
  3. procura o IP de ORIGEM vazado no DNS e testa se a origem responde direto, contornando o WAF.
     Com Cloudflare Tunnel (cloudflared) a origem NÃO deveria responder de jeito nenhum.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl

from .core import Achado, Alvo, endereco

A05 = "A05 Configuração incorreta de segurança"

# https://www.cloudflare.com/ips-v4 (lista fixa; atualizada raramente)
CLOUDFLARE_V4 = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]

SUBDOMINIOS_ORIGEM = ["direct", "origin", "origin-www", "backend", "server", "host", "cpanel",
                      "whm", "ftp", "dev", "staging", "old", "www2", "api"]


def detectar_cdn(alvo: Alvo) -> str | None:
    r = alvo.home
    if r is None:
        return None
    h = {k.lower(): v for k, v in r.headers}
    server = h.get("server", "").lower()
    if "cf-ray" in h or server == "cloudflare":
        return "Cloudflare"
    if "x-amz-cf-id" in h:
        return "Amazon CloudFront"
    if "x-vercel-id" in h:
        return "Vercel"
    if "x-nf-request-id" in h:
        return "Netlify"
    if "x-azure-ref" in h:
        return "Azure Front Door"
    if "x-sucuri-id" in h:
        return "Sucuri"
    if "akamai" in server or "x-akamai-transformed" in h:
        return "Akamai"
    if "fastly" in h.get("x-served-by", "").lower() or "x-fastly-request-id" in h:
        return "Fastly"
    return None


def eh_cloudflare(ip: str) -> bool:
    try:
        end = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(end in rede for rede in CLOUDFLARE_V4)


def _titulo(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""


def requisitar_origem(ip: str, host: str, https: bool = True, timeout: float = 6) -> tuple[int, str] | None:
    """GET / direto no IP, mas com Host/SNI do site (como o proxy faria). Devolve (status, título)."""
    try:
        sock = socket.create_connection((endereco(ip), 443 if https else 80), timeout=timeout)
        if https:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        with sock:
            sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: webcheck\r\nConnection: close\r\n\r\n".encode())
            dados = b""
            while len(dados) < 65_000:
                parte = sock.recv(8192)
                if not parte:
                    break
                dados += parte
    except (OSError, ssl.SSLError):
        return None
    m = re.match(rb"HTTP/\d\.\d (\d{3})", dados)
    if not m:
        return None
    return int(m.group(1)), _titulo(dados.decode("utf-8", errors="replace"))


def checar_cdn(alvo: Alvo, origem_manual: str | None = None) -> list[Achado]:
    achados: list[Achado] = []
    cdn = alvo.extras.get("cdn")
    r = alvo.home

    if cdn:
        dica_cf = (" No Cloudflare: SSL/TLS → Edge Certificates (TLS mínimo 1.2, Always Use HTTPS, HSTS) e "
                   "Rules → Transform Rules → Managed Transforms → \"Add security headers\"."
                   if cdn == "Cloudflare" else "")
        achados.append(Achado(
            "cdn-detectado", f"Site atrás de {cdn}", "INFO",
            f"O scanner está falando com o {cdn}, não com o seu servidor. TLS, portas e parte dos cabeçalhos "
            "são do proxy; arquivos expostos, cookies e CORS continuam sendo do seu site. Para testar a "
            "aplicação diretamente, rode o webcheck na própria máquina contra o serviço local "
            "(ex.: o endereço que o cloudflared encaminha, como http://localhost:3000).",
            "Configure cabeçalhos e TLS no painel do proxy ou na aplicação." + dica_cf, categoria="cdn"))

    if r is not None:
        corpo = r.texto[:5000].lower()
        desafio = (r.header("cf-mitigated") or "").lower() == "challenge" or (
            r.status in (403, 429, 503) and any(s in corpo for s in ("just a moment", "attention required", "cf-chl")))
        if desafio:
            achados.append(Achado(
                "cdn-bloqueou", "O Cloudflare bloqueou o scanner (desafio/WAF)", "INFO",
                "As respostas analisadas são a página de desafio do Cloudflare, então o resultado está incompleto. "
                "(Isso também mostra que o WAF está ativo — bom sinal.)",
                "Crie uma regra WAF de \"Skip\" para o seu IP durante o teste, ou use um Service Token "
                "com `--header \"CF-Access-Client-Id: ...\" --header \"CF-Access-Client-Secret: ...\"`.",
                evidencia=f"status {r.status}", categoria="cdn"))
        local = r.header("Location") or ""
        if "cloudflareaccess.com" in local or "/cdn-cgi/access/login" in local:
            achados.append(Achado(
                "cdn-access", "Site protegido por Cloudflare Access", "INFO",
                "Só usuários autenticados chegam à aplicação (ótimo para painéis e ambientes internos). "
                "O scanner parou na tela de login.",
                "Para testar a aplicação por trás do Access, crie um Service Token (Zero Trust → Access → "
                "Service Auth) e passe com `--header \"CF-Access-Client-Id: <id>\" --header "
                "\"CF-Access-Client-Secret: <segredo>\"`.", evidencia=local[:120], categoria="cdn"))

    # --- origem exposta -------------------------------------------------------------------------
    candidatos: dict[str, str] = {}
    if origem_manual:
        candidatos[origem_manual] = "informado com --origem"
    elif cdn == "Cloudflare" and not alvo.host_eh_ip:
        dominio = alvo.host[4:] if alvo.host.startswith("www.") else alvo.host
        for sub in [None, *SUBDOMINIOS_ORIGEM]:
            nome = dominio if sub is None else f"{sub}.{dominio}"
            try:
                ips = {i[4][0] for i in socket.getaddrinfo(nome, None, socket.AF_INET)}
            except socket.gaierror:
                continue
            for ip in ips:
                if not eh_cloudflare(ip) and not ipaddress.ip_address(ip).is_private:
                    candidatos.setdefault(ip, nome)

    titulo_site = _titulo(r.texto) if r is not None else ""
    for ip, nome in candidatos.items():
        resp = requisitar_origem(ip, alvo.host, https=True) or requisitar_origem(ip, alvo.host, https=False)
        if resp and resp[0] < 500 and (not titulo_site or resp[1] == titulo_site):
            achados.append(Achado(
                "origem-acessivel", "Servidor de origem responde direto (contorna o proxy/WAF)", "MEDIA",
                "Quem descobrir este IP fala direto com o seu servidor, sem passar pelo WAF, pela proteção "
                "contra DDoS e pelas regras do proxy.",
                "Com Cloudflare Tunnel: faça o serviço escutar só em 127.0.0.1 e feche as portas 80/443 no "
                "firewall. Sem túnel: aceite conexões apenas dos IPs do Cloudflare "
                "(https://www.cloudflare.com/ips) e troque o IP do servidor se ele já vazou.",
                evidencia=f"{nome} -> {ip}; GET / com Host: {alvo.host} -> {resp[0]} \"{resp[1][:60]}\"",
                categoria="cdn"))
        elif nome != "informado com --origem":
            achados.append(Achado(
                "origem-dns", f"DNS aponta {nome} para um IP fora do Cloudflare", "INFO",
                "Se esse IP for o mesmo servidor do site, ele revela a origem (mesmo que hoje ela não responda).",
                "Use registros com nuvem laranja (proxied) ou remova registros antigos que apontam para a origem.",
                evidencia=f"{nome} -> {ip}", categoria="cdn"))
    return achados
