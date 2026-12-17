"""HTTPS, redirecionamento e TLS."""
from __future__ import annotations

import socket
import ssl
import time

from .core import Achado, Alvo, endereco, Cliente

A02 = "A02 Falhas criptográficas"


def _https_disponivel(host: str, porta: int = 443, timeout: float = 5) -> bool:
    try:
        with socket.create_connection((endereco(host), porta), timeout=timeout) as s:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            with ctx.wrap_socket(s, server_hostname=host):
                return True
    except (OSError, ssl.SSLError):
        return False


def checar_https(alvo: Alvo, cli: Cliente) -> list[Achado]:
    if not alvo.https:
        if alvo.local:
            return [Achado(
                "sem-https-local", "Testando por HTTP (ambiente local)", "INFO",
                "Normal em desenvolvimento. Em produção o site precisa de HTTPS.",
                "Use HTTPS em produção (Let's Encrypt é gratuito).", owasp=A02)]
        if _https_disponivel(alvo.host):
            return [Achado(
                "url-http", "Você testou a versão HTTP do site", "INFO",
                "O site tem HTTPS; rode o webcheck em https:// para ver as checagens de TLS e HSTS.",
                "Rode de novo com https://", owasp=A02)]
        return [Achado(
            "sem-https", "Site sem HTTPS", "ALTA",
            "Tudo (senhas, cookies, formulários) trafega em texto puro e pode ser lido ou alterado "
            "por qualquer um na mesma rede.",
            "Ative HTTPS. Let's Encrypt/Certbot é gratuito; Cloudflare e a maioria das hospedagens fazem com um clique.",
            owasp=A02)]

    # HTTPS: a versão HTTP redireciona?
    if alvo.porta == 443:
        r = cli.req(f"http://{alvo.host}/")
        if r is not None:
            loc = r.header("Location") or ""
            if not (r.status in (301, 302, 307, 308) and loc.lower().startswith("https://")):
                return [Achado(
                    "http-sem-redirect", "HTTP não redireciona para HTTPS", "MEDIA",
                    "Quem digitar o endereço sem https:// continua navegando sem criptografia.",
                    "Redirecione toda a porta 80 com 301 para https:// e ative o HSTS.",
                    evidencia=f"GET http://{alvo.host}/ -> {r.status} {loc}", owasp=A02)]
    return []


def checar_tls(alvo: Alvo, timeout: float = 8) -> list[Achado]:
    if not alvo.https:
        return []
    achados: list[Achado] = []

    # 1) certificado válido?
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((endereco(alvo.host), alvo.porta), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=alvo.host) as ss:
                cert = ss.getpeercert()
                versao = ss.version()
    except ssl.SSLCertVerificationError as e:
        alvo.tls_valido = False
        motivo = e.verify_message or str(e)
        return [Achado(
            "certificado-invalido", "Certificado TLS inválido", "ALTA",
            "Navegadores mostram alerta de segurança; usuários se acostumam a ignorar o aviso e ficam "
            "vulneráveis a ataques man-in-the-middle.",
            "Use um certificado válido e confira se ele cobre exatamente este nome (Let's Encrypt é gratuito).",
            evidencia=motivo, owasp=A02)]
    except (OSError, ssl.SSLError) as e:
        cert, versao, erro_moderno = None, None, str(e)[:150]
    else:
        erro_moderno = ""

    if cert:
        dias = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        if dias < 14:
            achados.append(Achado(
                "certificado-vencendo", f"Certificado vence em {dias} dias", "MEDIA",
                "Quando vencer, o site fica inacessível com alerta de segurança.",
                "Renove o certificado e automatize a renovação (certbot renew).",
                evidencia=cert["notAfter"], owasp=A02))
        alvo.extras["tls_versao"] = versao

    # 2) aceita protocolos antigos (TLS 1.0 / 1.1)?
    for nome, proto in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            ctx.minimum_version = ctx.maximum_version = proto
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            with socket.create_connection((endereco(alvo.host), alvo.porta), timeout=timeout) as s:
                with ctx.wrap_socket(s, server_hostname=alvo.host):
                    pass
        except (OSError, ssl.SSLError, ValueError):
            continue  # recusado (ou o OpenSSL local nem suporta) -> não reporta
        achados.append(Achado(
            f"tls-antigo-{nome[-3:]}", f"Servidor aceita {nome}", "MEDIA",
            f"{nome} é obsoleto (RFC 8996) e tem fraquezas conhecidas (BEAST, POODLE em alguns modos).",
            "Aceite apenas TLS 1.2 e 1.3 (nginx: `ssl_protocols TLSv1.2 TLSv1.3;`).", owasp=A02))

    if erro_moderno:
        if achados:  # aceitou TLS antigo mas recusou TLS 1.2+
            achados.insert(0, Achado(
                "sem-tls-moderno", "Servidor não aceita TLS 1.2 nem 1.3", "ALTA",
                "Só protocolos obsoletos funcionam; navegadores atuais recusam conectar.",
                "Atualize o servidor/OpenSSL e habilite `ssl_protocols TLSv1.2 TLSv1.3;`.",
                evidencia=erro_moderno, owasp=A02))
        else:
            achados.append(Achado("tls-erro", "Não foi possível negociar TLS", "INFO",
                                  "A conexão TLS falhou por um motivo diferente de certificado.",
                                  "Verifique se a porta está correta.", evidencia=erro_moderno, owasp=A02))
    return achados
