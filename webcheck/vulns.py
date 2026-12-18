"""
Vulnerabilidades conhecidas para as tecnologias detectadas.

Fontes (todas públicas e gratuitas):
  - NVD (NIST)       CVEs por versão de software ............ services.nvd.nist.gov
  - OSV (Google)     vulnerabilidades em bibliotecas JS ...... api.osv.dev
  - CISA KEV         CVEs que estão SENDO EXPLORADAS ......... cisa.gov
  - endoflife.date   versões que não recebem mais correção ... endoflife.date

Só o NOME e a VERSÃO do software são enviados a essas APIs, nunca o endereço do seu site.
Respostas ficam em cache por 24 h. Defina NVD_API_KEY para consultas mais rápidas na NVD.
"""
from __future__ import annotations

import hashlib
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .core import Achado
from .tecnologias import Tecnologia

A06 = "A06 Componentes vulneráveis e desatualizados"
TTL = 24 * 3600
UA = "webcheck (https://github.com/GSSantana129/webcheck)"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


# --------------------------------------------------------------------------- HTTP + cache
def _pasta_cache() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    p = Path(base) / "webcheck"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _contextos():
    yield ssl.create_default_context()
    try:  # alguns Windows têm a cadeia de certificados desatualizada; certifi resolve
        import certifi
        yield ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        pass


def obter_json(url: str, dados: dict | None = None, headers: dict | None = None, timeout: float = 60):
    chave = hashlib.sha256((url + json.dumps(dados, sort_keys=True)).encode()).hexdigest()[:32]
    arq = _pasta_cache() / f"{chave}.json"
    if arq.exists() and time.time() - arq.stat().st_mtime < TTL:
        return json.loads(arq.read_text(encoding="utf-8"))

    corpo = json.dumps(dados).encode() if dados is not None else None
    h = {"User-Agent": UA, "Accept": "application/json", **(headers or {})}
    if corpo:
        h["Content-Type"] = "application/json"
    ultimo_erro: Exception | None = None
    for ctx in _contextos():
        try:
            req = urllib.request.Request(url, data=corpo, headers=h)
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                resultado = json.load(r)
            arq.write_text(json.dumps(resultado), encoding="utf-8")
            return resultado
        except urllib.error.URLError as e:
            ultimo_erro = e
            if not isinstance(e.reason, ssl.SSLCertVerificationError):
                break
    raise ConnectionError(f"{url.split('?')[0]}: {ultimo_erro}")


# --------------------------------------------------------------------------- versões
def _v(versao: str) -> tuple[int, ...]:
    partes = []
    for p in versao.replace("-", ".").split(".")[:4]:
        num = "".join(c for c in p if c.isdigit())
        partes.append(int(num) if num else 0)
    return tuple(partes)


@dataclass
class CVE:
    id: str
    nota: float | None
    severidade: str
    descricao: str
    kev: bool = False
    fonte: str = "NVD"

    @property
    def link(self) -> str:
        if self.id.startswith("CVE-"):
            return f"https://nvd.nist.gov/vuln/detail/{self.id}"
        return f"https://osv.dev/vulnerability/{self.id}"


@dataclass
class Resultado:
    tecnologia: Tecnologia
    cves: list[CVE] = field(default_factory=list)
    eol: str | None = None          # data de fim de suporte (se já passou)
    ultima: str | None = None       # última versão do ciclo
    erros: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- fontes
_ultima_nvd = 0.0


def _nvd(cpe: str, versao: str) -> list[CVE]:
    global _ultima_nvd
    chave_api = os.environ.get("NVD_API_KEY")
    intervalo = 0.7 if chave_api else 6.5   # limite público da NVD: 5 requisições / 30 s
    espera = intervalo - (time.monotonic() - _ultima_nvd)
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?"
           f"virtualMatchString={cpe}&versionStart={versao}&versionStartType=including"
           f"&versionEnd={versao}&versionEndType=including&resultsPerPage=2000&noRejected")
    cache = _pasta_cache() / (hashlib.sha256((url + "null").encode()).hexdigest()[:32] + ".json")
    if espera > 0 and not (cache.exists() and time.time() - cache.stat().st_mtime < TTL):
        time.sleep(espera)
    dados = obter_json(url, headers={"apiKey": chave_api} if chave_api else None, timeout=90)
    _ultima_nvd = time.monotonic()

    cves = []
    for item in dados.get("vulnerabilities", []):
        c = item["cve"]
        nota, sev = None, "DESCONHECIDA"
        metricas = c.get("metrics", {})
        for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metricas.get(k):
                d = metricas[k][0]["cvssData"]
                nota = d.get("baseScore")
                sev = d.get("baseSeverity") or metricas[k][0].get("baseSeverity", sev)
                break
        desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
        cves.append(CVE(c["id"], nota, sev, desc))
    return cves


def _osv(ecossistema: str, pacote: str, versao: str) -> list[CVE]:
    dados = obter_json("https://api.osv.dev/v1/query",
                       {"package": {"name": pacote, "ecosystem": ecossistema}, "version": versao})
    mapa = {"CRITICAL": 9.5, "HIGH": 7.5, "MODERATE": 5.0, "MEDIUM": 5.0, "LOW": 2.0}
    cves = []
    for v in dados.get("vulns", []):
        sev = (v.get("database_specific") or {}).get("severity", "DESCONHECIDA").upper()
        ident = next((a for a in v.get("aliases", []) if a.startswith("CVE-")), v["id"])
        cves.append(CVE(ident, mapa.get(sev), sev, v.get("summary") or v.get("details", "")[:200], fonte="OSV"))
    return cves


_kev_cache: set[str] | None = None


def _kev() -> set[str]:
    global _kev_cache
    if _kev_cache is None:
        _kev_cache = {v["cveID"] for v in obter_json(KEV_URL)["vulnerabilities"]}
    return _kev_cache


def _eol(slug: str, versao: str) -> tuple[str | None, str | None]:
    ciclos = obter_json(f"https://endoflife.date/api/{slug}.json")
    # ciclo mais específico que bate com a versão ("7.4" para "7.4.3", "5" para "5.8.1" se não houver "5.8")
    candidatos = [c for c in ciclos if versao == str(c["cycle"]) or versao.startswith(f"{c['cycle']}.")]
    if not candidatos:
        return None, None
    ciclo = max(candidatos, key=lambda c: len(str(c["cycle"])))
    fim = ciclo.get("eol")
    if fim is True:
        return "já encerrado", ciclo.get("latest")
    if isinstance(fim, str) and fim <= date.today().isoformat():
        return fim, ciclo.get("latest")
    return None, ciclo.get("latest")


# --------------------------------------------------------------------------- análise
def analisar(tecnologias: list[Tecnologia], progresso=print) -> list[Resultado]:
    resultados = []
    for t in tecnologias:
        res = Resultado(t)
        resultados.append(res)
        if not t.versao:
            continue
        p = t.produto
        progresso(f"  - {t.nome} {t.versao}")
        vistos: dict[str, CVE] = {}
        for cpe in p.cpes:
            try:
                for c in _nvd(cpe, t.versao):
                    vistos.setdefault(c.id, c)
            except ConnectionError as e:
                res.erros.append(str(e))
        if p.osv:
            try:
                for c in _osv(*p.osv, t.versao):
                    vistos.setdefault(c.id, c)
            except ConnectionError as e:
                res.erros.append(str(e))
        if p.eol:
            try:
                res.eol, res.ultima = _eol(p.eol, t.versao)
            except ConnectionError as e:
                res.erros.append(str(e))
        if vistos:
            try:
                kev = _kev()
                for c in vistos.values():
                    c.kev = c.id in kev
            except ConnectionError as e:
                res.erros.append(str(e))
        res.cves = sorted(vistos.values(), key=lambda c: (not c.kev, -(c.nota or 0)))
    return resultados


def achados(resultados: list[Resultado]) -> list[Achado]:
    saida: list[Achado] = []
    for r in resultados:
        t = r.tecnologia
        if r.eol:
            saida.append(Achado(
                f"eol-{t.chave}", f"{t.nome} {t.versao} está sem suporte"
                + (f" desde {r.eol}" if r.eol[:1].isdigit() else ""), "MEDIA",
                "Versões sem suporte não recebem mais correções de segurança: toda falha nova "
                "descoberta fica aberta para sempre.",
                f"Atualize {t.nome} para uma versão suportada"
                + (f" (a última deste ciclo é {r.ultima}, mas o ciclo já acabou)" if r.ultima else "") + ".",
                evidencia=f"detectado via {t.fonte}", owasp=A06, categoria="eol",
                referencias=[f"https://endoflife.date/{t.produto.eol}"]))
        if not r.cves:
            continue
        kev = [c for c in r.cves if c.kev]
        maior = max((c.nota or 0) for c in r.cves)
        sev = "ALTA" if kev or maior >= 9 else "MEDIA" if maior >= 7 else "BAIXA"
        top = ", ".join(f"{c.id} ({c.nota or '?'}){' ⚠KEV' if c.kev else ''}" for c in r.cves[:5])
        texto_kev = (f" {len(kev)} delas estão no catálogo KEV da CISA, ou seja, já são exploradas por "
                     "atacantes de verdade." if kev else "")
        saida.append(Achado(
            f"cve-{t.chave}", f"{t.nome} {t.versao}: {len(r.cves)} vulnerabilidade(s) conhecida(s)", sev,
            f"A versão detectada aparece em {len(r.cves)} CVE(s) públicas (nota CVSS máxima {maior})."
            + texto_kev + " Atenção: distribuições Linux (Ubuntu, Debian, RHEL) corrigem falhas sem mudar o número "
            "da versão (backport); confirme no seu servidor antes de concluir.",
            f"Atualize {t.nome} para a versão mais recente"
            + (f" e priorize as CVEs do KEV ({', '.join(c.id for c in kev[:3])})" if kev else "")
            + ". Depois, esconda a versão nos cabeçalhos.",
            evidencia=f"detectado via {t.fonte}; principais: {top}", owasp=A06, categoria="cve",
            referencias=[c.link for c in r.cves[:10]]))
    return saida
