"""Linha de comando: python -m webcheck https://meusite.com.br"""
from __future__ import annotations

import argparse
import sys

from . import checks_dns, checks_portas, checks_tls, checks_web, relatorio
from .core import Achado, Cliente, criar_alvo

AVISO = """\
⚠️  Use o webcheck SOMENTE em sites que você é dono ou tem autorização POR ESCRITO para testar.
   Mesmo checagens leves podem ser consideradas acesso indevido (Lei 12.737/2012)."""


def autorizado(args, alvo) -> bool:
    if alvo.local or args.autorizado:
        return True
    if not sys.stdin.isatty():
        print(f"{alvo.host} não é local. Passe --autorizado para confirmar que você pode testá-lo.")
        return False
    resp = input(f"Você é dono de {alvo.host} ou tem autorização por escrito para testá-lo? [s/N] ")
    return resp.strip().lower() in ("s", "sim", "y", "yes")


def executar(url: str, *, dns: bool = True, portas: bool = False, delay: float = 0.2,
             timeout: float = 10, dominio: str | None = None, progresso=print):
    """Roda todas as checagens e devolve (alvo, achados, nº de requisições)."""
    alvo = criar_alvo(url)
    achados: list[Achado] = []

    progresso("• TLS / certificado")
    achados += checks_tls.checar_tls(alvo)
    cli = Cliente(alvo.url, timeout=timeout, delay=delay, verificar_tls=alvo.tls_valido)

    alvo.home = cli.req(alvo.url)
    if alvo.home is None:
        raise ConnectionError(f"Não foi possível acessar {alvo.url}")
    if alvo.home.status in (301, 302, 307, 308) and alvo.home.header("Location"):
        progresso(f"  (a página inicial redireciona para {alvo.home.header('Location')})")

    etapas = [
        ("HTTPS e redirecionamento", lambda: checks_tls.checar_https(alvo, cli)),
        ("cabeçalhos de segurança", lambda: checks_web.checar_cabecalhos(alvo)),
        ("divulgação de versão", lambda: checks_web.checar_divulgacao(alvo)),
        ("cookies", lambda: checks_web.checar_cookies(alvo)),
        ("CORS", lambda: checks_web.checar_cors(alvo, cli)),
        ("métodos HTTP", lambda: checks_web.checar_metodos(alvo, cli)),
        ("arquivos sensíveis expostos", lambda: checks_web.checar_arquivos(alvo, cli)),
        ("listagem de diretório", lambda: checks_web.checar_listagem(alvo, cli)),
        ("security.txt / robots.txt", lambda: checks_web.checar_infos(alvo, cli)),
    ]
    if dns:
        etapas.append(("DNS (SPF, DMARC, CAA, AXFR)", lambda: checks_dns.checar_dns(alvo, dominio)))
    if portas:
        etapas.append(("portas de serviços sensíveis", lambda: checks_portas.checar_portas(alvo)))

    for nome, fn in etapas:
        progresso(f"• {nome}")
        achados += fn()
    return alvo, achados, cli.requisicoes


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")

    p = argparse.ArgumentParser(
        prog="webcheck",
        description="Check-up de segurança NÃO destrutivo para o seu próprio site.")
    p.add_argument("url", help="ex.: https://meusite.com.br ou http://localhost:8080")
    p.add_argument("--autorizado", action="store_true",
                   help="confirmo que sou dono do site ou tenho autorização por escrito")
    p.add_argument("--portas", action="store_true", help="também verificar portas de serviços sensíveis")
    p.add_argument("--sem-dns", action="store_true", help="pular checagens de DNS")
    p.add_argument("--dominio", help="domínio para as checagens de DNS (padrão: o host sem www.)")
    p.add_argument("--saida", metavar="ARQ.md", help="salvar relatório em Markdown")
    p.add_argument("--json", metavar="ARQ.json", help="salvar resultado em JSON")
    p.add_argument("--delay", type=float, default=0.2, help="pausa entre requisições em segundos (padrão 0.2)")
    p.add_argument("--timeout", type=float, default=10)
    args = p.parse_args(argv)

    print(AVISO)
    try:
        alvo = criar_alvo(args.url)
    except ValueError as e:
        print(e)
        return 2
    if not autorizado(args, alvo):
        print("Cancelado.")
        return 2

    print(f"\nAnalisando {alvo.url} ...")
    try:
        alvo, achados, n = executar(args.url, dns=not args.sem_dns, portas=args.portas,
                                    delay=max(args.delay, 0.05), timeout=args.timeout, dominio=args.dominio)
    except ConnectionError as e:
        print(e)
        return 2

    relatorio.imprimir(alvo, achados, n)
    if args.saida:
        relatorio.salvar(args.saida, relatorio.markdown(alvo, achados, n))
        print(f"\nRelatório salvo em {args.saida}")
    if args.json:
        relatorio.salvar(args.json, relatorio.json_str(alvo, achados))
        print(f"JSON salvo em {args.json}")
    # código de saída útil em CI: 1 se houver achado de severidade ALTA
    return 1 if any(a.severidade == "ALTA" for a in achados) else 0
