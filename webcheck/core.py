"""Estruturas básicas: achados, alvo e um cliente HTTP mínimo (só biblioteca padrão)."""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

SEVERIDADES = ["ALTA", "MEDIA", "BAIXA", "INFO"]
USER_AGENT = "webcheck/1.0 (check-up de seguranca autorizado)"


@dataclass
class Achado:
    id: str
    titulo: str
    severidade: str          # ALTA | MEDIA | BAIXA | INFO
    descricao: str           # o que é e por que importa
    correcao: str            # como resolver
    evidencia: str = ""      # o que o scanner viu
    owasp: str = ""          # categoria do OWASP Top 10 (2021)
    categoria: str = ""      # agrupamento interno (credenciais, codigo, cve...)
    attack: list[str] = field(default_factory=list)   # técnicas MITRE ATT&CK (preenchido por mitre.py)
    referencias: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        assert self.severidade in SEVERIDADES, self.severidade


@dataclass
class Resposta:
    status: int
    headers: list[tuple[str, str]]
    corpo: bytes
    url: str

    def header(self, nome: str) -> str | None:
        nome = nome.lower()
        for k, v in self.headers:
            if k.lower() == nome:
                return v
        return None

    def headers_todos(self, nome: str) -> list[str]:
        nome = nome.lower()
        return [v for k, v in self.headers if k.lower() == nome]

    @property
    def texto(self) -> str:
        return self.corpo.decode("utf-8", errors="replace")


@dataclass
class Alvo:
    url: str
    esquema: str
    host: str
    porta: int
    local: bool                       # loopback / rede privada
    home: Resposta | None = None
    tls_valido: bool = True
    extras: dict = field(default_factory=dict)

    @property
    def https(self) -> bool:
        return self.esquema == "https"

    @property
    def host_eh_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
            return True
        except ValueError:
            return False


def criar_alvo(url: str) -> Alvo:
    if "://" not in url:
        url = "https://" + url
    partes = urlsplit(url)
    if partes.scheme not in ("http", "https") or not partes.hostname:
        raise ValueError(f"URL inválida: {url}")
    porta = partes.port or (443 if partes.scheme == "https" else 80)
    return Alvo(
        url=f"{partes.scheme}://{partes.netloc}{partes.path or '/'}",
        esquema=partes.scheme,
        host=partes.hostname,
        porta=porta,
        local=eh_local(partes.hostname),
    )


def endereco(host: str) -> str:
    """No Windows, "localhost" tenta primeiro IPv6 (::1) e cada falha leva ~2s; vai direto no IPv4."""
    return "127.0.0.1" if host == "localhost" else host


def eh_local(host: str) -> bool:
    if host == "localhost" or host.endswith((".localhost", ".local", ".test")):
        return True
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    except (socket.gaierror, ValueError):
        return False
    return ip.is_private or ip.is_loopback


def contexto_tls(verificar: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verificar:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class Cliente:
    """Cliente HTTP educado: não segue redirecionamentos e faz pausa entre requisições."""

    def __init__(self, base_url: str, timeout: float = 10, delay: float = 0.2, verificar_tls: bool = True,
                 headers_extra: dict | None = None):
        self.base = base_url
        self.headers_extra = headers_extra or {}   # ex.: Cookie, CF-Access-Client-Id
        self.timeout = timeout
        self.delay = delay
        self.ctx = contexto_tls(verificar_tls)
        self.requisicoes = 0
        self._ultima = 0.0

    def req(self, caminho: str = "/", metodo: str = "GET", headers: dict | None = None,
            max_corpo: int = 200_000) -> Resposta | None:
        url = urljoin(self.base, caminho)
        p = urlsplit(url)
        espera = self.delay - (time.monotonic() - self._ultima)
        if espera > 0:
            time.sleep(espera)
        self._ultima = time.monotonic()
        self.requisicoes += 1

        if p.scheme == "https":
            conn = http.client.HTTPSConnection(endereco(p.hostname), p.port or 443, timeout=self.timeout, context=self.ctx)
        else:
            conn = http.client.HTTPConnection(endereco(p.hostname), p.port or 80, timeout=self.timeout)
        h = {"Host": p.netloc, "User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"}
        h.update(self.headers_extra)
        h.update(headers or {})
        try:
            conn.putrequest(metodo, (p.path or "/") + (f"?{p.query}" if p.query else ""),
                            skip_host=True, skip_accept_encoding=True)
            for k, v in h.items():
                conn.putheader(k, v)
            conn.endheaders()
            r = conn.getresponse()
            corpo = r.read(max_corpo) if metodo != "HEAD" else b""
            return Resposta(r.status, r.getheaders(), corpo, url)
        except (OSError, http.client.HTTPException, ssl.SSLError):
            return None
        finally:
            conn.close()
