"""
Testes de ponta a ponta: sobe o lab sem Docker e confere o que o webcheck encontra.

    python -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "lab-web"))

import servidor_sem_docker  # noqa: E402
from webcheck import relatorio  # noqa: E402
from webcheck.cli import executar  # noqa: E402
from webcheck.core import Resposta, criar_alvo  # noqa: E402
from webcheck.checks_web import checar_cookies  # noqa: E402


def ids(achados):
    return {a.id for a in achados}


class TestLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servidores = servidor_sem_docker.iniciar(0, 0, silencioso=True)
        vuln, seg = (s.server_port for s in cls.servidores)
        sem_log = lambda *_: None  # noqa: E731
        cls.vuln = executar(f"http://127.0.0.1:{vuln}/", dns=False, online=False, delay=0, progresso=sem_log)[1]
        cls.seg = executar(f"http://127.0.0.1:{seg}/", dns=False, online=False, delay=0, progresso=sem_log)[1]

    @classmethod
    def tearDownClass(cls):
        for s in cls.servidores:
            s.shutdown()

    def test_vulneravel_encontra_falhas_esperadas(self):
        esperados = {
            "csp-ausente", "clickjacking", "nosniff-ausente", "referrer-policy-ausente",
            "versao-servidor", "cabecalho-x-powered-by", "meta-generator",
            "cookie-httponly-PHPSESSID", "cookie-samesite-PHPSESSID",
            "cors-reflete-credenciais", "arquivo-.git-HEAD", "arquivo-.git-config",
            "arquivo-.env", "arquivo-backup.sql", "listagem-diretorio", "robots-revela",
            "arquivo-wp-config.php.bak", "arquivo-debug.log", "arquivo-docker-compose.yml",
        }
        faltando = esperados - ids(self.vuln)
        self.assertFalse(faltando, f"o scanner deixou de encontrar: {faltando}")

    def test_vulneravel_tem_achados_altos(self):
        self.assertTrue(any(a.severidade == "ALTA" for a in self.vuln))
        self.assertIn(relatorio.nota(self.vuln)[1], ("D", "F"))

    def test_seguro_nao_tem_falhas_relevantes(self):
        relevantes = [a for a in self.seg if a.severidade in ("ALTA", "MEDIA")]
        self.assertEqual(relevantes, [], [a.titulo for a in relevantes])
        self.assertEqual(relatorio.nota(self.seg)[1], "A")

    def test_seguro_bloqueia_arquivos(self):
        self.assertFalse({i for i in ids(self.seg) if i.startswith("arquivo")})

    def test_mitre_aplicado(self):
        por_id = {a.id: a for a in self.vuln}
        self.assertIn("T1552.001", por_id["arquivo-.env"].attack)
        self.assertIn("T1213.003", por_id["arquivo-.git-HEAD"].attack)
        self.assertIn("T1539", por_id["cookie-httponly-PHPSESSID"].attack)

    def test_html_gerado(self):
        from webcheck import relatorio_html, tecnologias, vulns
        alvo = criar_alvo("http://127.0.0.1/")
        alvo.home = Resposta(200, [("Server", "nginx/1.18.0")], b"<script src='/jquery-1.12.4.min.js'></script>", alvo.url)
        res = [vulns.Resultado(t) for t in tecnologias.detectar(alvo.home)]
        html = relatorio_html.gerar(alvo, self.vuln, 10, res)
        self.assertTrue(html.startswith("<!DOCTYPE html>"))
        self.assertIn("Repositório .git exposto", html)
        self.assertIn("attack.mitre.org/techniques/T1552/001/", html)
        self.assertIn("jQuery", html)
        self.assertNotIn("<script>alert", html)

    def test_modo_interativo(self):
        """Simula o duplo clique: sem argumentos, responde a URL e confere o HTML salvo."""
        import contextlib
        import io
        import os
        import tempfile
        from unittest import mock
        from webcheck import cli
        porta = self.servidores[0].server_port
        respostas = iter([f"http://127.0.0.1:{porta}", ""])
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("builtins.input", lambda *_: next(respostas)), \
                mock.patch.object(sys, "argv", ["webcheck"]), \
                mock.patch.object(sys.stdin, "isatty", lambda: True), \
                mock.patch("webbrowser.open") as abrir, \
                mock.patch("webcheck.cli.executar",
                           lambda url: executar(url, dns=False, online=False, delay=0, progresso=lambda *_: None)):
            antes = os.getcwd()
            os.chdir(tmp)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    codigo = cli.main()
                gerados = [f for f in os.listdir(tmp) if f.endswith(".html")]
            finally:
                os.chdir(antes)
        self.assertEqual(codigo, 1)            # o lab vulnerável tem achado ALTA
        self.assertEqual(len(gerados), 1)
        abrir.assert_called_once()

    def test_markdown_gerado(self):
        alvo = criar_alvo("http://127.0.0.1/")
        md = relatorio.markdown(alvo, self.vuln, 10)
        self.assertIn("## Resumo", md)
        self.assertIn("Repositório .git exposto", md)


class TestUnidades(unittest.TestCase):
    def test_cookie_sessao_sem_flags(self):
        alvo = criar_alvo("https://exemplo.test/")
        alvo.home = Resposta(200, [("Set-Cookie", "sessionid=x; Path=/")], b"", alvo.url)
        sev = {a.id: a.severidade for a in checar_cookies(alvo)}
        self.assertEqual(sev["cookie-httponly-sessionid"], "MEDIA")
        self.assertEqual(sev["cookie-secure-sessionid"], "MEDIA")

    def test_cookie_correto(self):
        alvo = criar_alvo("https://exemplo.test/")
        alvo.home = Resposta(200, [("Set-Cookie", "sid=x; Secure; HttpOnly; SameSite=Lax")], b"", alvo.url)
        self.assertEqual(checar_cookies(alvo), [])

    def test_detecta_tecnologias(self):
        from webcheck import tecnologias
        r = Resposta(200, [("Server", "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f"), ("X-Powered-By", "PHP/7.4.3")],
                     b'<meta name="generator" content="WordPress 6.4.2">'
                     b'<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
                     b'<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.min.js"></script>', "x")
        achadas = {t.chave: t.versao for t in tecnologias.detectar(r)}
        self.assertEqual(achadas, {"apache": "2.4.41", "openssl": "1.1.1f", "php": "7.4.3",
                                   "wordpress": "6.4.2", "jquery": "3.7.1", "bootstrap": "5.3.2"})

    def test_cloudflare(self):
        from webcheck import cdn
        alvo = criar_alvo("https://exemplo.test/")
        alvo.home = Resposta(403, [("Server", "cloudflare"), ("CF-RAY", "abc"), ("cf-mitigated", "challenge")],
                             b"<title>Just a moment...</title>", alvo.url)
        self.assertEqual(cdn.detectar_cdn(alvo), "Cloudflare")
        alvo.extras["cdn"] = "Cloudflare"
        self.assertIn("cdn-bloqueou", ids(cdn.checar_cdn(alvo)))
        self.assertTrue(cdn.eh_cloudflare("104.16.1.1"))
        self.assertFalse(cdn.eh_cloudflare("8.8.8.8"))

    def test_url_sem_esquema_vira_https(self):
        self.assertEqual(criar_alvo("exemplo.test").esquema, "https")


if __name__ == "__main__":
    unittest.main()
