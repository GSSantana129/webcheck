"""Detecta tecnologias e versões a partir de cabeçalhos e do HTML (sem requisições extras)."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .core import Resposta


@dataclass(frozen=True)
class Produto:
    nome: str
    cpes: tuple[str, ...] = ()           # para buscar na NVD
    eol: str | None = None               # slug do endoflife.date
    osv: tuple[str, str] | None = None   # (ecossistema, pacote) para buscar na OSV


PRODUTOS: dict[str, Produto] = {
    "nginx": Produto("nginx", ("cpe:2.3:a:f5:nginx", "cpe:2.3:a:nginx:nginx"), "nginx"),
    "apache": Produto("Apache HTTP Server", ("cpe:2.3:a:apache:http_server",), "apache-http-server"),
    "php": Produto("PHP", ("cpe:2.3:a:php:php",), "php"),
    "openssl": Produto("OpenSSL", ("cpe:2.3:a:openssl:openssl",), "openssl"),
    "iis": Produto("Microsoft IIS", ("cpe:2.3:a:microsoft:internet_information_services",)),
    "openresty": Produto("OpenResty", ("cpe:2.3:a:openresty:openresty",)),
    "litespeed": Produto("LiteSpeed", ("cpe:2.3:a:litespeedtech:litespeed_web_server",)),
    "tomcat": Produto("Apache Tomcat", ("cpe:2.3:a:apache:tomcat",), "tomcat"),
    "aspnet": Produto("ASP.NET", (), "dotnetfx"),
    "wordpress": Produto("WordPress", ("cpe:2.3:a:wordpress:wordpress",), "wordpress"),
    "drupal": Produto("Drupal", ("cpe:2.3:a:drupal:drupal",), "drupal"),
    "joomla": Produto("Joomla!", ()),
    "jquery": Produto("jQuery", (), "jquery", ("npm", "jquery")),
    "jquery-ui": Produto("jQuery UI", (), None, ("npm", "jquery-ui")),
    "bootstrap": Produto("Bootstrap", (), "bootstrap", ("npm", "bootstrap")),
    "angularjs": Produto("AngularJS", (), "angularjs", ("npm", "angular")),
    "vue": Produto("Vue.js", (), "vue", ("npm", "vue")),
    "react": Produto("React", (), "react", ("npm", "react")),
    "lodash": Produto("Lodash", (), None, ("npm", "lodash")),
    "moment": Produto("Moment.js", (), None, ("npm", "moment")),
    "handlebars": Produto("Handlebars", (), None, ("npm", "handlebars")),
    "underscore": Produto("Underscore.js", (), None, ("npm", "underscore")),
}

# nome como aparece no cabeçalho -> chave do catálogo
NOMES_CABECALHO = {
    "nginx": "nginx", "apache": "apache", "php": "php", "openssl": "openssl",
    "microsoft-iis": "iis", "openresty": "openresty", "litespeed": "litespeed",
    "apache-coyote": "tomcat", "tomcat": "tomcat",
}

LIBS = "jquery-ui|jquery|bootstrap|angularjs|angular|vue|react|lodash|moment|handlebars|underscore"
# jquery-3.5.1.min.js | jquery.min.js?ver=3.6.0 | /jquery/3.5.1/ | jquery@3.5.1
RE_LIB = [
    re.compile(rf"/({LIBS})[.-]v?(\d+\.\d+\.\d+)(?:[.-]min)?\.js", re.I),
    re.compile(rf"/({LIBS})(?:\.min)?\.js\?(?:ver|v)=(\d+\.\d+\.\d+)", re.I),
    re.compile(rf"/({LIBS})/(\d+\.\d+\.\d+)/", re.I),
    re.compile(rf"/({LIBS})@(\d+\.\d+\.\d+)", re.I),
]
RE_SRC = re.compile(r"""<(?:script|link)[^>]+(?:src|href)\s*=\s*["']([^"']+)""", re.I)
RE_GENERATOR = re.compile(r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)""", re.I)


@dataclass
class Tecnologia:
    chave: str
    versao: str | None
    fonte: str

    @property
    def produto(self) -> Produto:
        return PRODUTOS.get(self.chave, Produto(self.chave))

    @property
    def nome(self) -> str:
        return self.produto.nome


def detectar(r: Resposta | None) -> list[Tecnologia]:
    if r is None:
        return []
    achadas: dict[str, Tecnologia] = {}

    def add(chave: str, versao: str | None, fonte: str) -> None:
        atual = achadas.get(chave)
        if atual is None or (versao and not atual.versao):
            achadas[chave] = Tecnologia(chave, versao, fonte)

    for cab in ("Server", "X-Powered-By"):
        valor = r.header(cab) or ""
        for nome, versao in re.findall(r"([A-Za-z][\w.-]*)/(\d+(?:\.\d+)+[a-z]?)", valor):
            chave = NOMES_CABECALHO.get(nome.lower())
            if chave:
                add(chave, versao, f"cabeçalho {cab}")
        for nome in re.findall(r"[A-Za-z][\w-]*", valor):
            chave = NOMES_CABECALHO.get(nome.lower())
            if chave:
                add(chave, None, f"cabeçalho {cab}")
        if "asp.net" in valor.lower():
            add("aspnet", None, f"cabeçalho {cab}")
    if r.header("X-AspNet-Version"):
        add("aspnet", r.header("X-AspNet-Version"), "cabeçalho X-AspNet-Version")

    html = r.texto
    m = RE_GENERATOR.search(html)
    if m:
        g = m.group(1)
        for chave, padrao in (("wordpress", r"WordPress\s*([\d.]+)?"), ("drupal", r"Drupal\s*([\d.]+)?"),
                              ("joomla", r"Joomla!?\s*([\d.]+)?")):
            mm = re.search(padrao, g, re.I)
            if mm:
                add(chave, (mm.group(1) or "").strip(".") or None, "meta generator")

    for src in RE_SRC.findall(html):
        if "wp-content" in src or "wp-includes" in src:
            add("wordpress", None, "caminhos wp-content/wp-includes")
        for rx in RE_LIB:
            mm = rx.search(src)
            if mm:
                nome = mm.group(1).lower()
                chave = "angularjs" if nome == "angular" else nome
                add(chave, mm.group(2), f"script {src[:80]}")
                break
    return list(achadas.values())
