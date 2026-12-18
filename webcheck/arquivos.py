"""
Arquivos e caminhos sensíveis que aparecem com frequência em sites invadidos.

Cada entrada tem um VALIDADOR de conteúdo: só vira achado se o corpo da resposta parecer mesmo
o arquivo procurado. Isso evita falso positivo em sites que respondem 200 para qualquer caminho.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Arquivo:
    caminho: str
    severidade: str
    titulo: str
    valida: Callable[[bytes], bool]
    categoria: str          # usado no mapeamento MITRE ATT&CK
    correcao: str = ""


def tem(*trechos: bytes) -> Callable[[bytes], bool]:
    return lambda b: all(t in b for t in trechos)


def regex(padrao: bytes, flags=re.M) -> Callable[[bytes], bool]:
    r = re.compile(padrao, flags)
    return lambda b: r.search(b) is not None


def nao_html(f: Callable[[bytes], bool]) -> Callable[[bytes], bool]:
    return lambda b: f(b) and b"<html" not in b[:2000].lower() and b"<!doctype" not in b[:2000].lower()


ENV = nao_html(regex(rb"^[A-Z][A-Z0-9_]{2,}\s*=\s*\S"))
SQL = regex(rb"CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump", re.I)
ZIP = lambda b: b.startswith(b"PK\x03\x04")          # noqa: E731
GZ = lambda b: b.startswith(b"\x1f\x8b")             # noqa: E731
PHPINFO = tem(b"PHP Version", b"phpinfo")
LOG = nao_html(regex(rb"PHP (Fatal error|Warning|Parse error|Notice)|Stack trace:|\[error\]|Traceback \(most recent", re.I))
CHAVE_PRIVADA = regex(rb"-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----")

RM_SEGREDO = ("Remova o arquivo da pasta pública e TROQUE todas as senhas/chaves que ele continha "
              "(considere-as vazadas). Bloqueie arquivos ocultos e de backup no servidor.")
RM_CODIGO = ("Não faça deploy com `git pull` dentro da pasta pública; publique só os arquivos de build "
             "ou bloqueie `/.git` (nginx: `location ~ /\\. { return 404; }`).")
RM_BACKUP = "Guarde backups fora da pasta pública (ou em outro servidor) e bloqueie extensões .sql/.zip/.bak."
RM_DEBUG = "Desative a página/rota de debug em produção ou proteja com autenticação e lista de IPs."

ARQUIVOS: list[Arquivo] = [
    # --- segredos / credenciais -----------------------------------------------------------
    Arquivo("/.env", "ALTA", "Arquivo .env exposto", ENV, "credenciais", RM_SEGREDO),
    Arquivo("/.env.local", "ALTA", "Arquivo .env.local exposto", ENV, "credenciais", RM_SEGREDO),
    Arquivo("/.env.production", "ALTA", "Arquivo .env.production exposto", ENV, "credenciais", RM_SEGREDO),
    Arquivo("/.env.bak", "ALTA", "Backup do .env exposto", ENV, "credenciais", RM_SEGREDO),
    Arquivo("/.env.old", "ALTA", "Backup do .env exposto", ENV, "credenciais", RM_SEGREDO),
    Arquivo("/api/.env", "ALTA", "Arquivo .env da API exposto", ENV, "credenciais", RM_SEGREDO),
    Arquivo("/.git-credentials", "ALTA", "Credenciais do git expostas",
            regex(rb"https?://[^\s:/]+:[^\s@]+@"), "credenciais", RM_SEGREDO),
    Arquivo("/.aws/credentials", "ALTA", "Credenciais da AWS expostas",
            tem(b"aws_access_key_id"), "credenciais", RM_SEGREDO),
    Arquivo("/.npmrc", "ALTA", "Token do npm exposto", tem(b"_authToken"), "credenciais", RM_SEGREDO),
    Arquivo("/.htpasswd", "ALTA", "Arquivo .htpasswd exposto (hashes de senha)",
            regex(rb"^[\w.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$1\$|\$6\$)"), "credenciais", RM_SEGREDO),
    Arquivo("/id_rsa", "ALTA", "Chave privada SSH exposta", CHAVE_PRIVADA, "credenciais", RM_SEGREDO),
    Arquivo("/.ssh/id_rsa", "ALTA", "Chave privada SSH exposta", CHAVE_PRIVADA, "credenciais", RM_SEGREDO),
    Arquivo("/.vscode/sftp.json", "ALTA", "Configuração de SFTP do VS Code exposta (senha do servidor)",
            regex(rb'"(password|host)"\s*:'), "credenciais", RM_SEGREDO),
    Arquivo("/sftp-config.json", "ALTA", "Configuração de SFTP exposta (senha do servidor)",
            regex(rb'"(password|host)"\s*:'), "credenciais", RM_SEGREDO),
    Arquivo("/wp-config.php.bak", "ALTA", "Backup do wp-config.php (senha do banco)", tem(b"DB_PASSWORD"), "credenciais", RM_SEGREDO),
    Arquivo("/wp-config.php.old", "ALTA", "Backup do wp-config.php (senha do banco)", tem(b"DB_PASSWORD"), "credenciais", RM_SEGREDO),
    Arquivo("/wp-config.php.save", "ALTA", "Backup do wp-config.php (senha do banco)", tem(b"DB_PASSWORD"), "credenciais", RM_SEGREDO),
    Arquivo("/wp-config.php~", "ALTA", "Backup do wp-config.php (senha do banco)", tem(b"DB_PASSWORD"), "credenciais", RM_SEGREDO),
    Arquivo("/.wp-config.php.swp", "ALTA", "Arquivo temporário do Vim com o wp-config.php", tem(b"b0VIM"), "credenciais", RM_SEGREDO),
    Arquivo("/config.php.bak", "ALTA", "Backup de arquivo de configuração PHP", tem(b"<?php"), "credenciais", RM_SEGREDO),
    Arquivo("/configuration.php.bak", "ALTA", "Backup da configuração do Joomla", tem(b"JConfig"), "credenciais", RM_SEGREDO),
    Arquivo("/config/database.yml", "ALTA", "Configuração de banco (Rails) exposta", tem(b"adapter:"), "credenciais", RM_SEGREDO),
    Arquivo("/appsettings.json", "MEDIA", "appsettings.json (.NET) exposto", tem(b"ConnectionStrings"), "credenciais", RM_SEGREDO),
    Arquivo("/docker-compose.yml", "MEDIA", "docker-compose.yml exposto (infra e às vezes senhas)",
            nao_html(regex(rb"^services:", re.M)), "credenciais", RM_SEGREDO),
    Arquivo("/actuator/env", "ALTA", "Spring Boot Actuator /env exposto (variáveis e segredos)",
            regex(rb'"(propertySources|activeProfiles)"'), "debug", RM_DEBUG),

    # --- código-fonte / controle de versão -----------------------------------------------
    Arquivo("/.git/HEAD", "ALTA", "Repositório .git exposto",
            lambda b: b.startswith(b"ref: refs/") or re.fullmatch(rb"[0-9a-f]{40}\s*", b) is not None,
            "codigo", RM_CODIGO),
    Arquivo("/.git/config", "ALTA", "Configuração do .git exposta", tem(b"[core]"), "codigo", RM_CODIGO),
    Arquivo("/.svn/entries", "ALTA", "Repositório Subversion (.svn) exposto",
            nao_html(regex(rb"^(\d+\s*$|dir\s*$)")), "codigo", RM_CODIGO),
    Arquivo("/.svn/wc.db", "ALTA", "Repositório Subversion (.svn) exposto", lambda b: b.startswith(b"SQLite format 3"), "codigo", RM_CODIGO),
    Arquivo("/.hg/hgrc", "ALTA", "Repositório Mercurial (.hg) exposto", tem(b"[paths]"), "codigo", RM_CODIGO),
    Arquivo("/.DS_Store", "BAIXA", ".DS_Store exposto (lista os arquivos da pasta)", lambda b: b[4:8] == b"Bud1", "codigo",
            "Apague os .DS_Store do servidor e adicione-os ao .gitignore."),

    # --- backups e bancos ---------------------------------------------------------------
    *[Arquivo(c, "ALTA", "Dump de banco de dados exposto", SQL, "backup", RM_BACKUP)
      for c in ("/backup.sql", "/dump.sql", "/db.sql", "/database.sql", "/data.sql", "/site.sql")],
    *[Arquivo(c, "ALTA", "Backup compactado exposto", ZIP, "backup", RM_BACKUP)
      for c in ("/backup.zip", "/site.zip", "/www.zip", "/public_html.zip", "/html.zip")],
    *[Arquivo(c, "ALTA", "Backup compactado exposto", GZ, "backup", RM_BACKUP)
      for c in ("/backup.tar.gz", "/site.tar.gz", "/backup.sql.gz")],

    # --- logs e páginas de debug --------------------------------------------------------
    Arquivo("/phpinfo.php", "MEDIA", "phpinfo() exposto", PHPINFO, "debug", RM_DEBUG),
    Arquivo("/info.php", "MEDIA", "phpinfo() exposto", PHPINFO, "debug", RM_DEBUG),
    Arquivo("/test.php", "MEDIA", "phpinfo() exposto", PHPINFO, "debug", RM_DEBUG),
    Arquivo("/server-status", "MEDIA", "Apache server-status exposto (URLs e IPs de visitantes)",
            tem(b"Apache Server Status"), "debug", "Restrinja `/server-status` a `Require local`."),
    Arquivo("/server-info", "MEDIA", "Apache server-info exposto (configuração completa)",
            tem(b"Apache Server Information"), "debug", "Restrinja `/server-info` a `Require local`."),
    Arquivo("/error.log", "MEDIA", "Log de erros exposto", LOG, "debug", RM_DEBUG),
    Arquivo("/debug.log", "MEDIA", "Log de debug exposto", LOG, "debug", RM_DEBUG),
    Arquivo("/wp-content/debug.log", "MEDIA", "Log de debug do WordPress exposto", LOG, "debug",
            "Em produção use `WP_DEBUG_LOG` fora da pasta pública ou `WP_DEBUG` false."),
    Arquivo("/storage/logs/laravel.log", "MEDIA", "Log do Laravel exposto", tem(b"local.ERROR"), "debug",
            "A raiz do servidor deve apontar para `public/`, não para a raiz do projeto Laravel."),
    Arquivo("/elmah.axd", "MEDIA", "Log de erros ELMAH (.NET) exposto", tem(b"Error Log for"), "debug", RM_DEBUG),
    Arquivo("/_profiler/", "MEDIA", "Profiler do Symfony exposto", tem(b"Symfony Profiler"), "debug", RM_DEBUG),
    Arquivo("/web.config", "MEDIA", "web.config do IIS exposto", tem(b"<configuration"), "debug", RM_SEGREDO),

    # --- painéis administrativos e superfícies extras ------------------------------------
    Arquivo("/phpmyadmin/", "MEDIA", "phpMyAdmin acessível publicamente", tem(b"phpMyAdmin"), "painel",
            "Restrinja por IP/VPN ou remova; é alvo constante de força bruta."),
    Arquivo("/adminer.php", "MEDIA", "Adminer (gerenciador de banco) acessível", tem(b"Adminer"), "painel",
            "Remova o adminer.php do servidor depois de usar."),
    Arquivo("/wp-json/wp/v2/users", "BAIXA", "WordPress lista os usuários pela API",
            regex(rb'"slug"\s*:'), "usuarios",
            "Bloqueie `/wp-json/wp/v2/users` para visitantes (plugin de segurança ou filtro `rest_endpoints`)."),
    Arquivo("/xmlrpc.php", "BAIXA", "WordPress XML-RPC habilitado (força bruta em massa)",
            tem(b"XML-RPC server accepts POST requests only"), "painel",
            "Desative o XML-RPC se não usa o app do WordPress/Jetpack."),
    Arquivo("/swagger.json", "INFO", "Documentação da API (Swagger) pública", regex(rb'"(swagger|openapi)"\s*:'), "api",
            "Ok se a API é pública; senão, proteja a documentação."),
    Arquivo("/openapi.json", "INFO", "Documentação da API (OpenAPI) pública", regex(rb'"(swagger|openapi)"\s*:'), "api",
            "Ok se a API é pública; senão, proteja a documentação."),
    Arquivo("/crossdomain.xml", "BAIXA", "crossdomain.xml permite qualquer domínio",
            regex(rb'allow-access-from\s+domain="\*"'), "api", "Restrinja os domínios ou apague o arquivo (legado do Flash)."),

    # --- versões de dependências ----------------------------------------------------------
    Arquivo("/composer.json", "BAIXA", "composer.json exposto (versões de dependências)", tem(b'"require"'), "versao",
            "Mantenha o composer.json fora da pasta pública."),
    Arquivo("/composer.lock", "BAIXA", "composer.lock exposto (versões exatas de dependências)", tem(b'"packages"'), "versao",
            "Mantenha o composer.lock fora da pasta pública."),
    Arquivo("/package.json", "BAIXA", "package.json exposto (versões de dependências)", tem(b'"dependencies"'), "versao",
            "Publique só a pasta de build."),
    Arquivo("/readme.html", "INFO", "readme.html do WordPress exposto (revela a versão)", tem(b"WordPress"), "versao",
            "Apague o readme.html da raiz."),
]
