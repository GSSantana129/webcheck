"""Linha de comando: webcheck https://meusite.com.br  (ou python -m webcheck ...)"""
from __future__ import annotations

import argparse
import re
import sys
import webbrowser
from datetime import datetime
from pathlib import Path

from . import (__version__, cdn, checks_dns, checks_portas, checks_tls, checks_web, mitre, relatorio,
               relatorio_html, tecnologias, vulns)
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


def executar(url: str, *, dns: bool = True, portas: bool = False, online: bool = True, delay: float = 0.2,
             timeout: float = 10, dominio: str | None = None, headers: dict | None = None,
             origem: str | None = None, progresso=print):
    """Roda todas as checagens. Devolve (alvo, achados, nº de requisições, resultados de CVE)."""
    alvo = criar_alvo(url)
    achados: list[Achado] = []

    progresso("• TLS / certificado")
    achados += checks_tls.checar_tls(alvo)
    cli = Cliente(alvo.url, timeout=timeout, delay=delay, verificar_tls=alvo.tls_valido, headers_extra=headers)

    alvo.home = cli.req(alvo.url)
    if alvo.home is None:
        raise ConnectionError(f"Não foi possível acessar {alvo.url}")
    if alvo.home.status in (301, 302, 307, 308) and alvo.home.header("Location"):
        progresso(f"  (a página inicial redireciona para {alvo.home.header('Location')})")
    alvo.extras["cdn"] = cdn.detectar_cdn(alvo)
    if alvo.extras["cdn"]:
        progresso(f"  (site atrás de {alvo.extras['cdn']})")

    etapas = [
        ("HTTPS e redirecionamento", lambda: checks_tls.checar_https(alvo, cli)),
        ("cabeçalhos de segurança", lambda: checks_web.checar_cabecalhos(alvo)),
        ("divulgação de versão", lambda: checks_web.checar_divulgacao(alvo)),
        ("cookies", lambda: checks_web.checar_cookies(alvo)),
        ("CORS", lambda: checks_web.checar_cors(alvo, cli)),
        ("métodos HTTP", lambda: checks_web.checar_metodos(alvo, cli)),
        (f"arquivos sensíveis expostos ({len(checks_web.ARQUIVOS)} caminhos)",
         lambda: checks_web.checar_arquivos(alvo, cli)),
        ("listagem de diretório", lambda: checks_web.checar_listagem(alvo, cli)),
        ("security.txt / robots.txt", lambda: checks_web.checar_infos(alvo, cli)),
        ("CDN / proxy / origem exposta", lambda: cdn.checar_cdn(alvo, origem)),
    ]
    if dns:
        etapas.append(("DNS (SPF, DMARC, CAA, AXFR)", lambda: checks_dns.checar_dns(alvo, dominio)))
    if portas:
        if alvo.extras["cdn"] and not origem:
            progresso("• portas: puladas (as portas visíveis são do CDN, não do seu servidor)")
        else:
            etapas.append(("portas de serviços sensíveis", lambda: checks_portas.checar_portas(alvo)))

    for nome, fn in etapas:
        progresso(f"• {nome}")
        achados += fn()

    # --- tecnologias e vulnerabilidades conhecidas
    techs = tecnologias.detectar(alvo.home)
    resultados = [vulns.Resultado(t) for t in techs]
    if techs:
        progresso("• tecnologias: " + ", ".join(f"{t.nome} {t.versao or '(versão oculta)'}" for t in techs))
    if online and any(t.versao for t in techs):
        progresso("• buscando CVEs (NVD/OSV), exploração ativa (CISA KEV) e fim de suporte")
        resultados = vulns.analisar(techs, progresso=progresso)
        achados += vulns.achados(resultados)
        for r in resultados:
            for e in r.erros:
                progresso(f"  ! {e}")

    mitre.aplicar(achados)
    return alvo, achados, cli.requisicoes, resultados


def _headers(args) -> dict:
    h = {}
    for item in args.header or []:
        if ":" not in item:
            raise SystemExit(f'--header precisa ser "Nome: valor" (recebi {item!r})')
        k, v = item.split(":", 1)
        h[k.strip()] = v.strip()
    if args.cookie:
        h["Cookie"] = args.cookie
    return h


def _salvar_relatorio_html(conteudo: str, host: str) -> Path:
    seguro = re.sub(r"[^\w.-]", "_", host)  # (sem barra invertida dentro da f-string: Python 3.10)
    nome = f"webcheck-{seguro}-{datetime.now():%Y%m%d-%H%M}.html"
    for pasta in (Path.cwd(), Path.home() / "Documents", Path.home()):
        try:
            caminho = pasta / nome
            caminho.write_text(conteudo, encoding="utf-8")
            return caminho.resolve()
        except OSError:
            continue
    raise OSError("não consegui salvar o relatório em nenhuma pasta")


def modo_interativo() -> int:
    """Usado quando o programa abre sem argumentos (ex.: duplo clique no .exe)."""
    print(f"webcheck {__version__} — check-up de segurança para o seu site\n")
    print(AVISO)
    print("\nDica: para mais opções rode pelo terminal com --help.\n")
    url = input("Qual site você quer testar? (ex.: https://meusite.com.br): ").strip()
    if not url:
        print("Nenhum endereço informado.")
        return 2
    try:
        alvo = criar_alvo(url)
    except ValueError as e:
        print(e)
        return 2
    if not alvo.local:
        resp = input(f"Você é dono de {alvo.host} ou tem autorização por escrito para testá-lo? [s/N] ")
        if resp.strip().lower() not in ("s", "sim", "y", "yes"):
            print("Cancelado.")
            return 2

    print(f"\nAnalisando {alvo.url} ... (pode levar até 1 minuto)")
    try:
        alvo, achados, n, resultados = executar(url)
    except ConnectionError as e:
        print(e)
        return 2
    relatorio.imprimir(alvo, achados, n)
    caminho = _salvar_relatorio_html(relatorio_html.gerar(alvo, achados, n, resultados), alvo.host)
    print(f"\nRelatório HTML salvo em: {caminho}")
    try:
        webbrowser.open(caminho.as_uri())
        print("Abrindo o relatório no navegador...")
    except Exception:
        pass
    return 1 if any(a.severidade == "ALTA" for a in achados) else 0


def _pausar() -> None:
    try:
        input("\nPressione Enter para fechar...")
    except (EOFError, KeyboardInterrupt):
        pass


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")

    # aberto sem argumentos (duplo clique no executável): pergunta a URL em vez de dar erro
    if argv is None and len(sys.argv) == 1 and sys.stdin.isatty():
        try:
            codigo = modo_interativo()
        except KeyboardInterrupt:
            codigo = 2
        except Exception as e:  # nunca fechar a janela sem mostrar o erro
            print(f"\nErro inesperado: {e}")
            codigo = 2
        _pausar()
        return codigo

    p = argparse.ArgumentParser(
        prog="webcheck",
        description="Check-up de segurança NÃO destrutivo para o seu próprio site.",
        epilog="Exemplos:\n  webcheck https://meusite.com.br --html relatorio.html\n"
               "  webcheck http://localhost:8080 --offline\n"
               '  webcheck https://painel.meusite.com --header "CF-Access-Client-Id: xxx" '
               '--header "CF-Access-Client-Secret: yyy"',
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("url", help="ex.: https://meusite.com.br ou http://localhost:8080")
    p.add_argument("-V", "--version", action="version", version=f"webcheck {__version__}")
    p.add_argument("--autorizado", action="store_true",
                   help="confirmo que sou dono do site ou tenho autorização por escrito")

    g = p.add_argument_group("relatórios")
    g.add_argument("--html", metavar="ARQ.html", help="salvar relatório HTML (abre no navegador)")
    g.add_argument("--saida", metavar="ARQ.md", help="salvar relatório em Markdown")
    g.add_argument("--json", metavar="ARQ.json", help="salvar resultado em JSON")

    g = p.add_argument_group("checagens")
    g.add_argument("--portas", action="store_true", help="verificar portas de serviços sensíveis")
    g.add_argument("--offline", action="store_true",
                   help="não consultar bases de CVE (NVD, OSV, CISA KEV, endoflife.date)")
    g.add_argument("--sem-dns", action="store_true", help="pular checagens de DNS")
    g.add_argument("--dominio", help="domínio para as checagens de DNS (padrão: o host sem www.)")

    g = p.add_argument_group("sites atrás de Cloudflare / login")
    g.add_argument("--header", action="append", metavar='"Nome: valor"',
                   help="cabeçalho extra em todas as requisições (repetível), ex.: Service Token do Cloudflare Access")
    g.add_argument("--cookie", metavar='"sessao=..."', help="cookie de uma sessão logada (testa a área autenticada)")
    g.add_argument("--origem", metavar="IP", help="IP do servidor de origem: testa se ele responde direto, sem o proxy")

    g = p.add_argument_group("ritmo")
    g.add_argument("--delay", type=float, default=0.2, help="pausa entre requisições em segundos (padrão 0.2)")
    g.add_argument("--timeout", type=float, default=10)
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
        alvo, achados, n, resultados = executar(
            args.url, dns=not args.sem_dns, portas=args.portas, online=not args.offline,
            delay=max(args.delay, 0.05), timeout=args.timeout, dominio=args.dominio,
            headers=_headers(args), origem=args.origem)
    except ConnectionError as e:
        print(e)
        return 2

    relatorio.imprimir(alvo, achados, n)
    if args.html:
        relatorio.salvar(args.html, relatorio_html.gerar(alvo, achados, n, resultados))
        print(f"\nRelatório HTML salvo em {args.html}")
    if args.saida:
        relatorio.salvar(args.saida, relatorio.markdown(alvo, achados, n))
        print(f"Relatório Markdown salvo em {args.saida}")
    if args.json:
        relatorio.salvar(args.json, relatorio.json_str(alvo, achados))
        print(f"JSON salvo em {args.json}")
    # código de saída útil em CI: 1 se houver achado de severidade ALTA
    return 1 if any(a.severidade == "ALTA" for a in achados) else 0


def principal() -> None:
    """Ponto de entrada do comando `webcheck` instalado via pip/pipx/uvx."""
    sys.exit(main())
