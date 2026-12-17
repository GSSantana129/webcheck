"""Checagens de DNS do domínio: e-mail (SPF/DMARC), CAA e transferência de zona."""
from __future__ import annotations

from .core import Achado, Alvo

A05 = "A05 Configuração incorreta de segurança"
A07 = "A07 Falhas de identificação e autenticação"

try:
    import dns.exception
    import dns.query
    import dns.resolver
    import dns.zone
    DNS_OK = True
except ImportError:  # dnspython é opcional
    DNS_OK = False


def _txt(nome: str) -> list[str]:
    try:
        return [b"".join(r.strings).decode(errors="replace") for r in dns.resolver.resolve(nome, "TXT")]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []


def _dominio(host: str) -> str:
    # simplificação: remove "www."; para subdomínios profundos informe o domínio com --dominio
    return host[4:] if host.startswith("www.") else host


def checar_dns(alvo: Alvo, dominio: str | None = None) -> list[Achado]:
    if not DNS_OK:
        return [Achado("dns-pulado", "Checagens de DNS puladas", "INFO",
                       "dnspython não está instalado.", "pip install -r requirements.txt")]
    if alvo.host_eh_ip or alvo.local:
        return []
    dom = dominio or _dominio(alvo.host)
    achados: list[Achado] = []

    # --- SPF
    spf = [t for t in _txt(dom) if t.lower().startswith("v=spf1")]
    if not spf:
        achados.append(Achado(
            "spf-ausente", "Domínio sem SPF", "MEDIA",
            "Qualquer servidor pode mandar e-mail se passando por @" + dom + " (phishing com o seu nome).",
            f"Crie um TXT em {dom}: `v=spf1 include:<seu provedor> -all` (ou `v=spf1 -all` se o domínio não envia e-mail).",
            owasp=A07))
    elif "+all" in spf[0]:
        achados.append(Achado("spf-permissivo", "SPF com +all", "ALTA",
                              "`+all` autoriza o mundo inteiro a enviar e-mail pelo domínio.",
                              "Troque por `-all` ou `~all`.", evidencia=spf[0], owasp=A07))
    elif "?all" in spf[0]:
        achados.append(Achado("spf-neutro", "SPF com ?all (neutro)", "BAIXA",
                              "`?all` não instrui o destinatário a rejeitar e-mails falsos.",
                              "Use `~all` ou, melhor, `-all`.", evidencia=spf[0], owasp=A07))

    # --- DMARC
    dmarc = [t for t in _txt(f"_dmarc.{dom}") if t.lower().startswith("v=dmarc1")]
    if not dmarc:
        achados.append(Achado(
            "dmarc-ausente", "Domínio sem DMARC", "MEDIA",
            "Sem DMARC os provedores de e-mail não sabem o que fazer com mensagens falsas em nome do domínio.",
            f"Crie um TXT em _dmarc.{dom}: `v=DMARC1; p=quarantine; rua=mailto:dmarc@{dom}` "
            "(comece com p=none para monitorar).", owasp=A07))
    elif "p=none" in dmarc[0].replace(" ", "").lower():
        achados.append(Achado("dmarc-none", "DMARC só monitora (p=none)", "BAIXA",
                              "E-mails falsos continuam sendo entregues.",
                              "Depois de analisar os relatórios, suba para p=quarantine e depois p=reject.",
                              evidencia=dmarc[0], owasp=A07))

    # --- CAA
    try:
        dns.resolver.resolve(dom, "CAA")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
        achados.append(Achado(
            "caa-ausente", "Sem registro CAA", "INFO",
            "Qualquer autoridade certificadora pode emitir certificado para o domínio.",
            f'Ex.: `{dom}. CAA 0 issue "letsencrypt.org"`.', owasp=A05))

    # --- AXFR
    try:
        ns_nomes = [r.to_text().rstrip(".") for r in dns.resolver.resolve(dom, "NS")]
    except Exception:
        ns_nomes = []
    for ns in ns_nomes[:4]:
        try:
            ip = dns.resolver.resolve(ns, "A")[0].to_text()
            zona = dns.zone.from_xfr(dns.query.xfr(ip, dom, timeout=5, lifetime=15))
        except Exception:
            continue
        achados.append(Achado(
            "axfr-aberto", "Transferência de zona (AXFR) permitida", "ALTA",
            "Qualquer um baixa a lista completa de nomes do domínio, incluindo sistemas internos.",
            "Restrinja `allow-transfer` aos IPs dos servidores secundários (e use TSIG).",
            evidencia=f"{ns} ({ip}) entregou {len(zona.nodes)} nomes", owasp=A05))
        break
    return achados
