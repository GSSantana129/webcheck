"""Saída no terminal, em Markdown e em JSON."""
from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict
from datetime import datetime

from .core import SEVERIDADES, Achado, Alvo

PESO = {"ALTA": 25, "MEDIA": 8, "BAIXA": 3, "INFO": 0}
CORES = {"ALTA": "\033[91m", "MEDIA": "\033[93m", "BAIXA": "\033[96m", "INFO": "\033[90m"}
RESET, NEGRITO = "\033[0m", "\033[1m"
ICONE = {"ALTA": "🔴", "MEDIA": "🟠", "BAIXA": "🔵", "INFO": "⚪"}


def nota(achados: list[Achado]) -> tuple[int, str]:
    pontos = max(0, 100 - sum(PESO[a.severidade] for a in achados))
    for limite, letra in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if pontos >= limite:
            return pontos, letra
    return pontos, "F"


def ordenar(achados: list[Achado]) -> list[Achado]:
    return sorted(achados, key=lambda a: SEVERIDADES.index(a.severidade))


def contagem(achados: list[Achado]) -> dict[str, int]:
    return {s: sum(a.severidade == s for a in achados) for s in SEVERIDADES}


def imprimir(alvo: Alvo, achados: list[Achado], requisicoes: int) -> None:
    cor = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    c = (lambda s, t: f"{CORES[s]}{t}{RESET}") if cor else (lambda s, t: t)
    b = (lambda t: f"{NEGRITO}{t}{RESET}") if cor else (lambda t: t)

    pontos, letra = nota(achados)
    print()
    print(b(f"Resultado para {alvo.url}") + f"  —  nota {b(letra)} ({pontos}/100), {requisicoes} requisições")
    print("  " + "   ".join(c(s, f"{s}: {n}") for s, n in contagem(achados).items()))
    for a in ordenar(achados):
        print(f"\n{c(a.severidade, f'[{a.severidade}]')} {b(a.titulo)}")
        print(f"   {a.descricao}")
        if a.evidencia:
            print(f"   Evidência: {a.evidencia}")
        print(f"   ✔ Correção: {a.correcao}")
        if a.attack:
            print(f"   ATT&CK: {', '.join(a.attack)}")
    if not achados:
        print("\nNenhum problema encontrado nas checagens automáticas. 🎉")
    print("\nLembre: checagem automática não substitui testes manuais (guia: docs/02-testes-ativos-zap.md no repositório).")


def markdown(alvo: Alvo, achados: list[Achado], requisicoes: int) -> str:
    pontos, letra = nota(achados)
    cont = contagem(achados)
    linhas = [
        f"# Relatório webcheck — {alvo.host}",
        "",
        f"| Alvo | Data | Nota | Requisições |",
        f"|---|---|---|---|",
        f"| {alvo.url} | {datetime.now():%Y-%m-%d %H:%M} | **{letra}** ({pontos}/100) | {requisicoes} |",
        "",
        "| " + " | ".join(f"{ICONE[s]} {s}" for s in SEVERIDADES) + " |",
        "|" + "---|" * len(SEVERIDADES),
        "| " + " | ".join(str(cont[s]) for s in SEVERIDADES) + " |",
        "",
        "## Resumo",
        "",
        "| Severidade | Achado | OWASP Top 10 |",
        "|---|---|---|",
    ]
    linhas += [f"| {ICONE[a.severidade]} {a.severidade} | {a.titulo} | {a.owasp} |" for a in ordenar(achados)]
    linhas += ["", "## Detalhes", ""]
    for a in ordenar(achados):
        linhas += [f"### {ICONE[a.severidade]} {a.titulo}", "", a.descricao, ""]
        if a.evidencia:
            linhas += [f"**Evidência:** `{a.evidencia}`", ""]
        linhas += [f"**Correção:** {a.correcao}", ""]
        if a.attack:
            linhas += ["**MITRE ATT&CK:** " + ", ".join(f"[{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)"
                                                       for t in a.attack), ""]
        if a.referencias:
            linhas += ["**Referências:** " + " · ".join(a.referencias[:10]), ""]
    linhas += ["---", "",
               "*Gerado pelo webcheck. Checagens automáticas não substituem um pentest manual.*", ""]
    return "\n".join(linhas)


def salvar(caminho: str, conteudo: str) -> None:
    with open(caminho, "w", encoding="utf-8") as fh:
        fh.write(conteudo)


def json_str(alvo: Alvo, achados: list[Achado]) -> str:
    pontos, letra = nota(achados)
    return json.dumps({"alvo": alvo.url, "nota": letra, "pontos": pontos,
                       "achados": [asdict(a) for a in ordenar(achados)]}, ensure_ascii=False, indent=2)
