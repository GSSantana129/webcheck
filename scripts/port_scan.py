#!/usr/bin/env python3
"""
port_scan.py — scanner TCP "connect" didático (só biblioteca padrão).

Ele completa o 3-way handshake (SYN -> SYN/ACK -> ACK) em cada porta, então
no Wireshark você vê exatamente a diferença entre:
  - porta ABERTA:   SYN  ->  SYN, ACK  ->  ACK  ->  (FIN/RST)
  - porta FECHADA:  SYN  ->  RST, ACK
  - porta FILTRADA: SYN  ->  (nada; retransmissões até o timeout)

Obs.: no Windows, portas FECHADAS em 127.0.0.1 podem aparecer como "filtrada",
porque o Windows repete o SYN após o RST (~2s). Contra outro host isso não acontece.

Por segurança, só aceita alvos privados/loopback (sua rede, o lab).
Para alvos públicos autorizados (ex.: scanme.nmap.org) é preciso passar --autorizado.

Exemplos:
  python port_scan.py 127.0.0.1 -p 1-1024
  python port_scan.py 172.28.0.80 -p 22,53,80,443 --banner
  python port_scan.py scanme.nmap.org -p 22,80 --autorizado
"""
from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 139: "netbios", 143: "imap", 389: "ldap", 443: "https",
    445: "smb", 3306: "mysql", 3389: "rdp", 5353: "mdns/dns-lab",
    5432: "postgres", 8080: "http-alt",
}


def parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        elif part:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"portas inválidas: {bad[:5]}")
    return sorted(ports)


def scan_port(ip: str, port: int, timeout: float, grab: bool) -> tuple[int, str, str]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            code = s.connect_ex((ip, port))
        except socket.timeout:
            return port, "filtrada", ""
        if code == 0:
            banner = ""
            if grab:
                banner = grab_banner(s, ip, port)
            return port, "aberta", banner
        # 10061 (Windows) / 111 (Linux) = conexão recusada -> RST recebido
        if code in (111, 10061):
            return port, "fechada", ""
        return port, "filtrada", ""


def grab_banner(s: socket.socket, ip: str, port: int) -> str:
    try:
        if port in (80, 8080, 8000):
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
        data = s.recv(256)
        text = data.decode(errors="replace").strip()
        # para HTTP, mostre só a linha de status + Server
        lines = [l for l in text.splitlines() if l.startswith(("HTTP/", "Server:"))] or text.splitlines()[:1]
        return " | ".join(lines)[:120]
    except OSError:
        return ""


def main() -> None:
    p = argparse.ArgumentParser(description="Scanner TCP connect para estudo.")
    p.add_argument("target", help="IP ou hostname")
    p.add_argument("-p", "--ports", default="1-1024", help="ex.: 22,80,443 ou 1-1024")
    p.add_argument("-t", "--timeout", type=float, default=0.8)
    p.add_argument("-w", "--workers", type=int, default=50, help="threads (máx 200)")
    p.add_argument("--banner", action="store_true", help="tentar ler o banner do serviço")
    p.add_argument("--all", action="store_true", help="mostrar também fechadas/filtradas")
    p.add_argument("--autorizado", action="store_true",
                   help="confirmo que tenho autorização para escanear um alvo público")
    args = p.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # acentos no console do Windows
        sys.stderr.reconfigure(encoding="utf-8")

    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        sys.exit(f"Não foi possível resolver {args.target}")

    addr = ipaddress.ip_address(ip)
    if not (addr.is_private or addr.is_loopback) and not args.autorizado:
        sys.exit(f"{ip} é um IP público. Só escaneie com autorização explícita (use --autorizado).")

    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        sys.exit(str(exc))
    workers = max(1, min(args.workers, 200))

    print(f"[*] Escaneando {args.target} ({ip}) — {len(ports)} portas, timeout {args.timeout}s\n")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda pt: scan_port(ip, pt, args.timeout, args.banner), ports))

    print(f"{'PORTA':<8}{'ESTADO':<10}{'SERVIÇO':<14}BANNER")
    counts = {"aberta": 0, "fechada": 0, "filtrada": 0}
    for port, state, banner in results:
        counts[state] += 1
        if state == "aberta" or args.all:
            print(f"{port:<8}{state:<10}{COMMON_PORTS.get(port, '?'):<14}{banner}")
    print(f"\n[*] {counts['aberta']} aberta(s), {counts['fechada']} fechada(s), {counts['filtrada']} filtrada(s)")


if __name__ == "__main__":
    main()
