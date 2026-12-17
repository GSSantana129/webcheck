"""Portas de serviços que raramente deveriam estar abertas para a internet."""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

from .core import Achado, Alvo, endereco

A05 = "A05 Configuração incorreta de segurança"

PORTAS = {
    21: ("FTP", "ALTA", "senhas trafegam em texto puro"),
    23: ("Telnet", "ALTA", "acesso remoto sem criptografia"),
    445: ("SMB", "ALTA", "compartilhamento de arquivos do Windows (alvo clássico de ransomware)"),
    1433: ("SQL Server", "ALTA", "banco de dados exposto"),
    3306: ("MySQL/MariaDB", "ALTA", "banco de dados exposto"),
    3389: ("RDP", "ALTA", "área de trabalho remota (muito atacada com força bruta)"),
    5432: ("PostgreSQL", "ALTA", "banco de dados exposto"),
    5900: ("VNC", "ALTA", "acesso remoto à tela"),
    6379: ("Redis", "ALTA", "costuma não ter senha por padrão"),
    9200: ("Elasticsearch", "ALTA", "costuma não ter senha por padrão; vazamentos famosos"),
    11211: ("Memcached", "ALTA", "sem autenticação; usado em ataques de amplificação"),
    27017: ("MongoDB", "ALTA", "vazamentos famosos por falta de senha"),
    22: ("SSH", "INFO", "ok se usar só chave, sem login por senha e sem root"),
    25: ("SMTP", "INFO", "ok se for o servidor de e-mail do domínio"),
    8080: ("HTTP alternativo", "INFO", "muitas vezes um painel ou ambiente de teste esquecido"),
    8443: ("HTTPS alternativo", "INFO", "muitas vezes um painel administrativo"),
}


def _aberta(host: str, porta: int, timeout: float) -> bool:
    try:
        with socket.create_connection((endereco(host), porta), timeout=timeout):
            return True
    except OSError:
        return False


def checar_portas(alvo: Alvo, timeout: float = 1.5) -> list[Achado]:
    with ThreadPoolExecutor(max_workers=16) as pool:
        abertas = [p for p, ok in zip(PORTAS, pool.map(lambda p: _aberta(alvo.host, p, timeout), PORTAS)) if ok]
    achados = []
    for p in abertas:
        nome, sev, motivo = PORTAS[p]
        if alvo.local and sev == "ALTA":
            sev = "BAIXA"  # na sua máquina/rede isso é esperado; o problema é estar na internet
        achados.append(Achado(
            f"porta-{p}", f"Porta {p} ({nome}) aberta", sev,
            f"{nome}: {motivo}.",
            "Feche no firewall ou libere só para IPs específicos (ou acesse via VPN/túnel SSH).",
            evidencia=f"{alvo.host}:{p} aceitou conexão TCP", owasp=A05))
    return achados
