"""Relatório em um único arquivo HTML (CSS e JS embutidos, funciona offline e imprime bem)."""
from __future__ import annotations

import re
from datetime import datetime
from html import escape

from . import mitre
from .core import SEVERIDADES, Achado, Alvo
from .relatorio import contagem, nota, ordenar

ROTULO = {"ALTA": "Alta", "MEDIA": "Média", "BAIXA": "Baixa", "INFO": "Info"}

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--txt:#1d2330;--sub:#5b6577;--borda:#e3e6eb;--codigo:#eef1f5;
--alta:#d92d20;--media:#e07a00;--baixa:#1f7ae0;--info:#7a8494;--ok:#12a150}
@media (prefers-color-scheme:dark){:root{--bg:#0f1218;--card:#171b23;--txt:#e6e9ef;--sub:#9aa3b2;
--borda:#2a303b;--codigo:#222834}}
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--txt)}
main{max-width:1080px;margin:0 auto;padding:32px 20px 64px}
a{color:var(--baixa)}
code{background:var(--codigo);padding:1px 6px;border-radius:5px;font:13px ui-monospace,Consolas,monospace;word-break:break-word}
header.topo{display:flex;gap:24px;align-items:center;flex-wrap:wrap;margin-bottom:24px}
.nota{width:104px;height:104px;border-radius:24px;display:grid;place-items:center;color:#fff;font-size:56px;font-weight:800;flex:none}
.nota.A{background:var(--ok)}.nota.B{background:#6aa84f}.nota.C{background:#e0b000}.nota.D{background:var(--media)}.nota.F{background:var(--alta)}
h1{margin:0 0 4px;font-size:26px} h2{font-size:19px;margin:36px 0 12px}
.sub{color:var(--sub);font-size:14px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--borda);border-radius:14px;padding:14px 16px}
.card b{display:block;font-size:30px;line-height:1.1}
.card.ALTA b{color:var(--alta)}.card.MEDIA b{color:var(--media)}.card.BAIXA b{color:var(--baixa)}.card.INFO b{color:var(--info)}
.filtros{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0 16px}
.filtros button{border:1px solid var(--borda);background:var(--card);color:var(--txt);border-radius:999px;padding:6px 14px;cursor:pointer;font:inherit;font-size:14px}
.filtros button.ativo{background:var(--txt);color:var(--bg);border-color:var(--txt)}
.filtros input{flex:1;min-width:180px;border:1px solid var(--borda);background:var(--card);color:var(--txt);border-radius:999px;padding:7px 14px;font:inherit;font-size:14px}
details.achado{background:var(--card);border:1px solid var(--borda);border-left:5px solid var(--info);border-radius:12px;margin:10px 0}
details.achado.ALTA{border-left-color:var(--alta)}details.achado.MEDIA{border-left-color:var(--media)}details.achado.BAIXA{border-left-color:var(--baixa)}
summary{cursor:pointer;padding:14px 16px;display:flex;gap:12px;align-items:center;list-style:none}
summary::-webkit-details-marker{display:none}
summary .titulo{flex:1;font-weight:600}
.selo{font-size:12px;font-weight:700;padding:3px 9px;border-radius:999px;color:#fff;flex:none}
.selo.ALTA{background:var(--alta)}.selo.MEDIA{background:var(--media)}.selo.BAIXA{background:var(--baixa)}.selo.INFO{background:var(--info)}
.corpo{padding:0 16px 16px 16px;border-top:1px solid var(--borda)}
.corpo p{margin:12px 0}
.rot{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--sub);font-weight:700;display:block;margin-top:12px}
.tags{display:flex;gap:6px;flex-wrap:wrap;margin-top:12px}
.tag{font-size:12px;border:1px solid var(--borda);border-radius:6px;padding:2px 8px;color:var(--sub);text-decoration:none}
.correcao{background:color-mix(in srgb,var(--ok) 10%,transparent);border-radius:8px;padding:10px 12px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--borda);border-radius:12px;overflow:hidden;font-size:14px}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--borda);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--sub)}
tr:last-child td{border-bottom:none}
.kev{color:var(--alta);font-weight:700}
.barra{height:8px;border-radius:4px;background:var(--alta);opacity:.8}
footer{margin-top:48px;color:var(--sub);font-size:13px}
@media print{.filtros{display:none}details.achado{break-inside:avoid}details.achado:not([open]) .corpo{display:block}body{background:#fff}}
"""

JS = """
const botoes=document.querySelectorAll('.filtros button'),busca=document.getElementById('busca');
let sev='TODAS';
function filtrar(){const q=busca.value.toLowerCase();
document.querySelectorAll('details.achado').forEach(d=>{
const ok=(sev==='TODAS'||d.dataset.sev===sev)&&d.textContent.toLowerCase().includes(q);d.style.display=ok?'':'none'})}
botoes.forEach(b=>b.onclick=()=>{botoes.forEach(x=>x.classList.remove('ativo'));b.classList.add('ativo');sev=b.dataset.sev;filtrar()});
busca.oninput=filtrar;
document.getElementById('abrir').onclick=e=>{e.preventDefault();const abrir=![...document.querySelectorAll('details.achado')].every(d=>d.open);
document.querySelectorAll('details.achado').forEach(d=>d.open=abrir)};
"""


def _md(texto: str) -> str:
    """Escapa HTML e converte `código` e links simples."""
    t = escape(texto)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    return re.sub(r"(https?://[^\s<)]+)", r'<a href="\1" target="_blank" rel="noopener">\1</a>', t)


def _achado(a: Achado) -> str:
    partes = [f'<details class="achado {a.severidade}" data-sev="{a.severidade}"'
              f'{" open" if a.severidade == "ALTA" else ""}>',
              f'<summary><span class="selo {a.severidade}">{ROTULO[a.severidade]}</span>'
              f'<span class="titulo">{escape(a.titulo)}</span></summary><div class="corpo">',
              f"<p>{_md(a.descricao)}</p>"]
    if a.evidencia:
        partes.append(f'<span class="rot">Evidência</span><p><code>{escape(a.evidencia)}</code></p>')
    partes.append(f'<span class="rot">Como corrigir</span><p class="correcao">{_md(a.correcao)}</p>')
    tags = []
    if a.owasp:
        tags.append(f'<span class="tag">OWASP {escape(a.owasp)}</span>')
    for t in a.attack:
        tags.append(f'<a class="tag" href="{mitre.link(t)}" target="_blank" rel="noopener">'
                    f'ATT&amp;CK {t} · {escape(mitre.TECNICAS.get(t, ""))}</a>')
    if tags:
        partes.append(f'<div class="tags">{"".join(tags)}</div>')
    if a.referencias:
        links = " · ".join(f'<a href="{escape(u)}" target="_blank" rel="noopener">{escape(u.rsplit("/", 1)[-1] or u)}</a>'
                           for u in a.referencias[:10])
        partes.append(f'<span class="rot">Referências</span><p>{links}</p>')
    partes.append("</div></details>")
    return "".join(partes)


def _tabela_tecnologias(resultados) -> str:
    if not resultados:
        return '<p class="sub">Nenhuma tecnologia identificada pelos cabeçalhos/HTML (isso é bom: menos informação para o atacante).</p>'
    linhas = []
    for r in resultados:
        t = r.tecnologia
        kev = sum(c.kev for c in r.cves)
        maior = max(((c.nota or 0) for c in r.cves), default=0)
        cves = f"{len(r.cves)}" + (f' · <span class="kev">{kev} no KEV</span>' if kev else "") if r.cves else (
            "—" if t.versao else "versão oculta")
        suporte = (f'<span class="kev">encerrado {escape(r.eol) if r.eol[:1].isdigit() else ""}</span>') if r.eol else ("ok" if t.versao and t.produto.eol else "—")
        linhas.append(
            f"<tr><td><b>{escape(t.nome)}</b></td><td>{escape(t.versao or '?')}</td><td>{cves}</td>"
            f"<td>{maior or '—'}</td><td>{suporte}</td><td class='sub'>{escape(t.fonte[:60])}</td></tr>")
    return ("<table><tr><th>Tecnologia</th><th>Versão</th><th>CVEs</th><th>CVSS máx.</th>"
            "<th>Suporte</th><th>Detectado em</th></tr>" + "".join(linhas) + "</table>")


def _tabela_cves(resultados) -> str:
    linhas = []
    for r in resultados:
        for c in r.cves[:8]:
            linhas.append(
                f'<tr><td><a href="{c.link}" target="_blank" rel="noopener">{escape(c.id)}</a>'
                f'{" <span class=kev>KEV</span>" if c.kev else ""}</td><td>{escape(r.tecnologia.nome)}</td>'
                f"<td>{c.nota or '?'}</td><td>{escape(c.descricao[:220])}</td></tr>")
    if not linhas:
        return ""
    return ("<h2>Principais CVEs</h2><p class='sub'>KEV = catálogo da CISA de falhas que já estão sendo exploradas. "
            "Corrija essas primeiro.</p><table><tr><th>CVE</th><th>Produto</th><th>CVSS</th><th>Descrição</th></tr>"
            + "".join(linhas) + "</table>")


def _tabela_attack(achados: list[Achado]) -> str:
    res = mitre.resumo(achados)
    if not res:
        return ""
    maior = res[0][2]
    linhas = "".join(
        f'<tr><td><a href="{mitre.link(t)}" target="_blank" rel="noopener">{t}</a></td><td>{escape(nome)}</td>'
        f'<td style="width:35%"><div class="barra" style="width:{max(8, int(100 * n / maior))}%"></div></td><td>{n}</td></tr>'
        for t, nome, n in res)
    return ("<h2>MITRE ATT&amp;CK: técnicas que estas falhas habilitam</h2>"
            "<p class='sub'>Como um atacante usaria o que foi encontrado. Técnicas que aparecem mais vezes "
            "indicam o caminho mais provável de ataque.</p>"
            f"<table><tr><th>Técnica</th><th>Nome</th><th></th><th>Achados</th></tr>{linhas}</table>")


def gerar(alvo: Alvo, achados: list[Achado], requisicoes: int, resultados_vuln=None) -> str:
    pontos, letra = nota(achados)
    cont = contagem(achados)
    cards = "".join(f'<div class="card {s}"><b>{cont[s]}</b>{ROTULO[s]}</div>' for s in SEVERIDADES)
    filtros = '<button class="ativo" data-sev="TODAS">Todas</button>' + "".join(
        f'<button data-sev="{s}">{ROTULO[s]} ({cont[s]})</button>' for s in SEVERIDADES if cont[s])
    extras = []
    if alvo.extras.get("cdn"):
        extras.append(f"atrás de {escape(alvo.extras['cdn'])}")
    if alvo.extras.get("tls_versao"):
        extras.append(escape(alvo.extras["tls_versao"]))
    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>webcheck — {escape(alvo.host)}</title><style>{CSS}</style></head>
<body><main>
<header class="topo"><div class="nota {letra}">{letra}</div>
<div><h1>Check-up de segurança: {escape(alvo.host)}</h1>
<div class="sub">{escape(alvo.url)} · {datetime.now():%d/%m/%Y %H:%M} · {requisicoes} requisições · nota {pontos}/100
{(" · " + " · ".join(extras)) if extras else ""}</div></div></header>
<div class="cards">{cards}</div>

<h2>Achados</h2>
<div class="filtros">{filtros}<input id="busca" placeholder="Buscar (ex.: cookie, T1190, CVE-)"><a href="#" id="abrir">abrir/fechar todos</a></div>
{"".join(_achado(a) for a in ordenar(achados)) or '<p>Nenhum problema encontrado nas checagens automáticas. 🎉</p>'}

<h2>Tecnologias detectadas</h2>
{_tabela_tecnologias(resultados_vuln or [])}
{_tabela_cves(resultados_vuln or [])}
{_tabela_attack(achados)}

<footer>Gerado pelo <a href="https://github.com/GSSantana129/webcheck">webcheck</a>. Checagens automáticas e não destrutivas
não substituem um pentest manual. CVEs por versão podem ter falso positivo quando a distribuição aplica correções
sem mudar a versão (backport). Fontes: NVD, OSV, CISA KEV, endoflife.date, MITRE ATT&amp;CK.</footer>
</main><script>{JS}</script></body></html>"""
