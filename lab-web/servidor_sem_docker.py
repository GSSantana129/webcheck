#!/usr/bin/env python3
"""
Lab SEM Docker: imita o nginx.conf deste diretório usando só Python.

    python lab-web/servidor_sem_docker.py

    http://localhost:8080  -> site vulnerável
    http://localhost:8081  -> mesmo site, configurado corretamente

Escuta apenas em 127.0.0.1. Ctrl+C para parar.
(O Juice Shop precisa de Docker ou Node.js — veja docs/02-testes-ativos-zap.md.)
"""
from __future__ import annotations

import functools
import re
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

AQUI = Path(__file__).resolve().parent
HTML = AQUI / "html"

CABECALHOS_SEGUROS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
BLOQUEADOS = re.compile(r"/\.(?!well-known)|\.(sql|bak|old|zip|tar|gz|swp|log|yml|yaml)$", re.I)


class Vulneravel(SimpleHTTPRequestHandler):
    server_version = "nginx/1.27.0"   # imita server_tokens on
    sys_version = ""

    def translate_path(self, path: str) -> str:
        # o ".git" fica fora de html/ (o git não versiona uma pasta .git dentro do repo)
        limpo = path.split("?", 1)[0]
        if limpo.startswith("/.git/"):
            return str(AQUI / "git-exposto" / limpo[len("/.git/"):])
        return super().translate_path(path)

    def end_headers(self) -> None:
        self.send_header("Set-Cookie", "PHPSESSID=abc123def456; Path=/")
        self.send_header("X-Powered-By", "PHP/7.4.3")
        origem = self.headers.get("Origin")
        if origem:
            self.send_header("Access-Control-Allow-Origin", origem)
            self.send_header("Access-Control-Allow-Credentials", "true")
        super().end_headers()

    def log_message(self, fmt: str, *args) -> None:
        print(f"[{self.server.server_port}] {self.command} {self.path} -> {args[1] if len(args) > 1 else ''}")


class Seguro(SimpleHTTPRequestHandler):
    server_version = "nginx"          # imita server_tokens off
    sys_version = ""

    def list_directory(self, path):   # autoindex off
        self.send_error(403)
        return None

    def send_head(self):
        if BLOQUEADOS.search(self.path.split("?", 1)[0]):
            self.send_error(404)
            return None
        return super().send_head()

    def end_headers(self) -> None:
        for k, v in CABECALHOS_SEGUROS.items():
            self.send_header(k, v)
        self.send_header("Set-Cookie", "PHPSESSID=abc123def456; Path=/; HttpOnly; Secure; SameSite=Strict")
        super().end_headers()

    log_message = Vulneravel.log_message


def iniciar(porta_vuln: int = 8080, porta_seg: int = 8081, silencioso: bool = False):
    """Sobe os dois sites em threads e devolve os servidores (porta 0 = porta livre aleatória)."""
    servidores = []
    for classe, porta, pasta in ((Vulneravel, porta_vuln, "vulneravel"), (Seguro, porta_seg, "seguro")):
        handler = functools.partial(classe, directory=str(HTML / pasta))
        if silencioso:
            classe.log_message = lambda *a, **k: None
        srv = ThreadingHTTPServer(("127.0.0.1", porta), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servidores.append(srv)
    return servidores


if __name__ == "__main__":
    vuln, seg = iniciar()
    print(f"Site vulnerável: http://localhost:{vuln.server_port}")
    print(f"Site corrigido:  http://localhost:{seg.server_port}")
    print("Ctrl+C para parar.\n")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nParando.")
