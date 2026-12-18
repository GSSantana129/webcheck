"""
Mapeia cada achado para técnicas do MITRE ATT&CK (https://attack.mitre.org).

O OWASP diz QUAL é a falha; o ATT&CK diz COMO um atacante a usaria. Ver as duas visões
ajuda a priorizar: uma falha que habilita "Exploit Public-Facing Application" (T1190) ou
"Credentials In Files" (T1552.001) costuma ser a porta de entrada de uma invasão.
"""
from __future__ import annotations

from .core import Achado

TECNICAS = {
    "T1190": "Exploit Public-Facing Application",
    "T1133": "External Remote Services",
    "T1210": "Exploitation of Remote Services",
    "T1110": "Brute Force",
    "T1078": "Valid Accounts",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1213": "Data from Information Repositories",
    "T1213.003": "Data from Information Repositories: Code Repositories",
    "T1592.002": "Gather Victim Host Information: Software",
    "T1594": "Search Victim-Owned Websites",
    "T1589": "Gather Victim Identity Information",
    "T1590.002": "Gather Victim Network Information: DNS",
    "T1590.005": "Gather Victim Network Information: IP Addresses",
    "T1557": "Adversary-in-the-Middle",
    "T1040": "Network Sniffing",
    "T1189": "Drive-by Compromise",
    "T1059.007": "Command and Scripting Interpreter: JavaScript",
    "T1539": "Steal Web Session Cookie",
    "T1185": "Browser Session Hijacking",
    "T1566": "Phishing",
    "T1672": "Email Spoofing",
    "T1588.004": "Obtain Capabilities: Digital Certificates",
}

# (prefixo do id do achado OU "cat:<categoria>") -> técnicas
REGRAS: list[tuple[str, list[str]]] = [
    ("cat:credenciais", ["T1552.001", "T1078"]),
    ("cat:codigo", ["T1213.003", "T1552.001"]),
    ("cat:backup", ["T1213", "T1552.001"]),
    ("cat:debug", ["T1592.002", "T1594"]),
    ("cat:painel", ["T1110", "T1190"]),
    ("cat:usuarios", ["T1589", "T1110"]),
    ("cat:api", ["T1594"]),
    ("cat:versao", ["T1592.002"]),
    ("cat:cve", ["T1190"]),
    ("cat:eol", ["T1190"]),
    ("cve-", ["T1190"]),
    ("eol-", ["T1190"]),
    ("sem-https", ["T1557", "T1040"]),
    ("url-http", ["T1557"]),
    ("http-sem-redirect", ["T1557"]),
    ("hsts", ["T1557"]),
    ("certificado", ["T1557"]),
    ("tls-", ["T1557", "T1040"]),
    ("sem-tls", ["T1557", "T1040"]),
    ("csp-", ["T1189", "T1059.007"]),
    ("clickjacking", ["T1189"]),
    ("nosniff", ["T1189"]),
    ("referrer", ["T1594"]),
    ("cookie-httponly", ["T1539"]),
    ("cookie-secure", ["T1539", "T1040"]),
    ("cookie-samesite", ["T1185"]),
    ("cors-", ["T1185", "T1539"]),
    ("trace", ["T1539"]),
    ("versao-servidor", ["T1592.002"]),
    ("cabecalho-", ["T1592.002"]),
    ("meta-generator", ["T1592.002"]),
    ("listagem-diretorio", ["T1594", "T1213"]),
    ("robots", ["T1594"]),
    ("metodos-escrita", ["T1190"]),
    ("spf-", ["T1566", "T1672"]),
    ("dmarc-", ["T1566", "T1672"]),
    ("caa-", ["T1588.004"]),
    ("axfr", ["T1590.002"]),
    ("origem-", ["T1590.005", "T1190"]),
    ("porta-3389", ["T1133", "T1110"]),
    ("porta-22", ["T1133", "T1110"]),
    ("porta-5900", ["T1133", "T1110"]),
    ("porta-23", ["T1133", "T1040"]),
    ("porta-21", ["T1110", "T1040"]),
    ("porta-445", ["T1210"]),
    ("porta-", ["T1190"]),
]


def link(tecnica: str) -> str:
    return "https://attack.mitre.org/techniques/" + tecnica.replace(".", "/") + "/"


def aplicar(achados: list[Achado]) -> None:
    for a in achados:
        if a.attack:
            continue
        for chave, tecnicas in REGRAS:
            if (chave.startswith("cat:") and a.categoria == chave[4:]) or a.id.startswith(chave):
                a.attack = tecnicas
                break


def resumo(achados: list[Achado]) -> list[tuple[str, str, int]]:
    """[(id, nome, quantos achados habilitam a técnica)], mais frequentes primeiro."""
    contagem: dict[str, int] = {}
    for a in achados:
        if a.severidade == "INFO":
            continue
        for t in a.attack:
            contagem[t] = contagem.get(t, 0) + 1
    return sorted(((t, TECNICAS.get(t, t), n) for t, n in contagem.items()), key=lambda x: -x[2])
