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
        cls.vuln = executar(f"http://127.0.0.1:{vuln}/", dns=False, delay=0, progresso=sem_log)[1]
        cls.seg = executar(f"http://127.0.0.1:{seg}/", dns=False, delay=0, progresso=sem_log)[1]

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

    def test_url_sem_esquema_vira_https(self):
        self.assertEqual(criar_alvo("exemplo.test").esquema, "https")


if __name__ == "__main__":
    unittest.main()
