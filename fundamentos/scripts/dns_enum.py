#!/usr/bin/env python3
"""
dns_enum.py — enumeração de DNS didática.

O que faz:
  1. Consulta os tipos de registro mais comuns (A, AAAA, MX, NS, TXT, SOA, CNAME)
  2. Tenta transferência de zona (AXFR) em cada servidor de nome
  3. (Opcional) Força bruta leve de subdomínios a partir de uma wordlist

Exemplos:
  python dns_enum.py zonetransfer.me --axfr
  python dns_enum.py lab.local --server 127.0.0.1 --port 5353 --axfr --brute

Use apenas em domínios que você controla ou que autorizam testes (ver docs/00-etica-e-escopo.md).
"""
from __future__ import annotations

import argparse
import sys

try:
    import dns.exception
    import dns.query
    import dns.rdatatype
    import dns.resolver
    import dns.zone
except ImportError:
    sys.exit("Instale as dependências: pip install -r requirements.txt")

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]

DEFAULT_WORDLIST = [
    "www", "mail", "webmail", "ftp", "vpn", "dev", "test", "staging", "api",
    "admin", "intranet", "portal", "blog", "backup", "jenkins", "git", "ns1",
    "ns2", "smtp", "remote", "db", "cdn", "shop", "app",
]


def make_resolver(server: str | None, port: int, timeout: float) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=server is None)
    if server:
        r.nameservers = [server]
    r.port = port
    r.timeout = r.lifetime = timeout
    return r


def query(resolver: dns.resolver.Resolver, name: str, rtype: str) -> list[str]:
    try:
        answer = resolver.resolve(name, rtype)
        return [rr.to_text() for rr in answer]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        return ["<timeout>"]


def enumerate_records(resolver, domain: str) -> dict[str, list[str]]:
    print(f"\n[*] Registros de {domain}")
    results = {}
    for rtype in RECORD_TYPES:
        values = query(resolver, domain, rtype)
        results[rtype] = values
        for v in values:
            print(f"    {rtype:<6} {v}")
    return results


def resolve_ns_ips(resolver, ns_names: list[str]) -> list[tuple[str, str]]:
    pairs = []
    for ns in ns_names:
        ns = ns.rstrip(".")
        for ip in query(resolver, ns, "A"):
            if ip != "<timeout>":
                pairs.append((ns, ip))
    return pairs


def try_axfr(domain: str, targets: list[tuple[str, str]], port: int, timeout: float) -> bool:
    print(f"\n[*] Testando transferência de zona (AXFR) — vai aparecer como TCP/53 no Wireshark")
    vulnerable = False
    for ns_name, ip in targets:
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(ip, domain, port=port, timeout=timeout, lifetime=timeout * 3))
        except Exception as exc:  # recusado, timeout, NOTAUTH...
            print(f"    [-] {ns_name} ({ip}): recusado/falhou ({type(exc).__name__})")
            continue
        vulnerable = True
        print(f"    [!] {ns_name} ({ip}) PERMITE AXFR — {len(zone.nodes)} nomes vazados:")
        for name, node in sorted(zone.nodes.items(), key=lambda kv: str(kv[0])):
            fqdn = domain if str(name) == "@" else f"{name}.{domain}"
            for rdataset in node.rdatasets:
                for rdata in rdataset:
                    text = rdata.to_text()
                    if len(text) > 90:  # DNSKEY/CERT são enormes
                        text = text[:87] + "..."
                    print(f"        {fqdn:<30} {dns.rdatatype.to_text(rdataset.rdtype):<6} {text}")
    return vulnerable


def brute_subdomains(resolver, domain: str, words: list[str]) -> list[tuple[str, str]]:
    print(f"\n[*] Força bruta de subdomínios ({len(words)} palavras)")
    found = []
    for w in words:
        fqdn = f"{w}.{domain}"
        for ip in query(resolver, fqdn, "A"):
            if ip != "<timeout>":
                found.append((fqdn, ip))
                print(f"    [+] {fqdn:<30} {ip}")
    if not found:
        print("    nenhum encontrado")
    return found


def main() -> None:
    p = argparse.ArgumentParser(description="Enumeração de DNS para estudo.")
    p.add_argument("domain", help="domínio alvo, ex.: zonetransfer.me ou lab.local")
    p.add_argument("--server", help="IP do servidor DNS a consultar (padrão: o do sistema)")
    p.add_argument("--port", type=int, default=53, help="porta do DNS (lab no host: 5353)")
    p.add_argument("--axfr", action="store_true", help="tentar transferência de zona")
    p.add_argument("--brute", action="store_true", help="força bruta leve de subdomínios")
    p.add_argument("--wordlist", help="arquivo com uma palavra por linha (padrão: lista embutida)")
    p.add_argument("--timeout", type=float, default=3.0)
    args = p.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # acentos no console do Windows
        sys.stderr.reconfigure(encoding="utf-8")

    domain = args.domain.rstrip(".")
    resolver = make_resolver(args.server, args.port, args.timeout)

    records = enumerate_records(resolver, domain)

    if args.axfr:
        if args.server:
            # No lab o servidor informado é o próprio autoritativo.
            targets = [(args.server, args.server)]
        else:
            targets = resolve_ns_ips(resolver, records.get("NS", []))
        if not targets:
            print("\n[-] Nenhum servidor de nome encontrado para testar AXFR.")
        elif not try_axfr(domain, targets, args.port, args.timeout):
            print("    Nenhum servidor permitiu AXFR (isso é o correto!).")

    if args.brute:
        words = DEFAULT_WORDLIST
        if args.wordlist:
            with open(args.wordlist, encoding="utf-8") as fh:
                words = [line.strip() for line in fh if line.strip() and not line.startswith("#")]
        brute_subdomains(resolver, domain, words)


if __name__ == "__main__":
    main()
