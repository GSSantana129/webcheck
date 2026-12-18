# 04 — CVEs, KEV, fim de suporte e MITRE ATT&CK

## Como o webcheck acha "vulnerabilidades conhecidas"

1. **Detecta o software e a versão** sem fazer requisições extras, só olhando o que o site já mostra:
   - cabeçalhos: `Server: Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f`, `X-Powered-By: PHP/7.4.3`, `X-AspNet-Version`
   - HTML: `<meta name="generator" content="WordPress 5.8.1">`
   - scripts: `jquery-1.12.4.min.js`, `jquery.min.js?ver=3.6.0`, `/bootstrap/3.3.7/`, `bootstrap@5.3.2`
2. **Consulta bases públicas** (só nome + versão são enviados, nunca a URL do seu site):

| Fonte | O que responde | Usado para |
|---|---|---|
| [NVD](https://nvd.nist.gov) (NIST) | CVEs que afetam aquela versão (via CPE) | servidores e CMS: PHP, nginx, Apache, OpenSSL, IIS, Tomcat, WordPress, Drupal |
| [OSV](https://osv.dev) (Google) | vulnerabilidades de pacotes | bibliotecas JS: jQuery, Bootstrap, AngularJS, Vue, React, Lodash... |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CVEs **exploradas ativamente** por atacantes | priorizar: CVE no KEV vira severidade ALTA |
| [endoflife.date](https://endoflife.date) | data de fim de suporte de cada versão | "PHP 7.4 sem suporte desde 2022-11-28" |

3. **Classifica**: KEV ou CVSS ≥ 9 → ALTA · CVSS ≥ 7 → MÉDIA · resto → BAIXA. Versão sem suporte → MÉDIA.

Os resultados ficam em cache por 24 h (pasta `webcheck` em `%LOCALAPPDATA%` ou `~/.cache`).
Sem chave, a NVD aceita ~5 consultas a cada 30 s; com uma
[chave gratuita](https://nvd.nist.gov/developers/request-an-api-key) em `NVD_API_KEY` fica bem mais rápido.

### ⚠️ Falso positivo por *backport*

Ubuntu, Debian, RHEL e afins corrigem falhas **sem mudar o número da versão**. Um
`Apache/2.4.41 (Ubuntu)` atualizado pode ter todas as correções e continuar dizendo "2.4.41".
Antes de concluir, confira no servidor:

```bash
apt list --upgradable          # Debian/Ubuntu: há atualização pendente?
apt changelog apache2 | head   # quais CVEs a versão instalada já corrige
```

Bibliotecas JavaScript e CMS (WordPress, jQuery...) **não** têm esse problema: a versão é a real.

### Exemplo: PHP

Um site que responde `X-Powered-By: PHP/7.4.3` gera três achados:
- **PHP 7.4.3 sem suporte desde 2022-11-28** (MÉDIA): nenhuma falha nova será corrigida
- **PHP 7.4.3: N vulnerabilidades conhecidas** (ALTA se alguma está no KEV)
- **Cabeçalho X-Powered-By revela a tecnologia** (BAIXA)

Correção: atualizar para um PHP suportado (veja <https://www.php.net/supported-versions.php>)
e `expose_php = Off` no `php.ini`.

## MITRE ATT&CK

O [ATT&CK](https://attack.mitre.org) é o catálogo de **técnicas reais de ataque** mantido pela MITRE.
O OWASP Top 10 diz **qual** é a falha; o ATT&CK diz **como** um atacante a usaria. Cada achado do
webcheck vem com as técnicas que ele habilita, e o relatório HTML mostra um ranking: técnicas que
aparecem muitas vezes são o caminho mais provável de uma invasão.

| Achado do webcheck | Técnica ATT&CK | Na prática |
|---|---|---|
| `.env`, `wp-config.php.bak`, `.aws/credentials` | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) Credentials In Files · [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | a senha do banco vira acesso direto |
| `.git` exposto | [T1213.003](https://attack.mitre.org/techniques/T1213/003/) Code Repositories | baixa o código e procura falhas/senhas no histórico |
| CVE na versão detectada, versão sem suporte | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | exploit público + scanner em massa |
| Cookie sem HttpOnly/Secure | [T1539](https://attack.mitre.org/techniques/T1539/) Steal Web Session Cookie | sequestro de sessão |
| CORS com credenciais, sem SameSite | [T1185](https://attack.mitre.org/techniques/T1185/) Browser Session Hijacking | outro site age como o usuário logado |
| Sem CSP | [T1189](https://attack.mitre.org/techniques/T1189/) Drive-by Compromise · [T1059.007](https://attack.mitre.org/techniques/T1059/007/) JavaScript | XSS vira execução de script no visitante |
| Sem HTTPS / TLS antigo | [T1557](https://attack.mitre.org/techniques/T1557/) Adversary-in-the-Middle | Wi-Fi público lê e altera o tráfego |
| Sem SPF/DMARC | [T1566](https://attack.mitre.org/techniques/T1566/) Phishing · [T1672](https://attack.mitre.org/techniques/T1672/) Email Spoofing | e-mail falso com o seu domínio |
| Versão no cabeçalho, phpinfo, logs | [T1592.002](https://attack.mitre.org/techniques/T1592/002/) Gather Victim Host Information: Software | reconhecimento para escolher o exploit |
| AXFR aberto | [T1590.002](https://attack.mitre.org/techniques/T1590/002/) Gather Victim Network Information: DNS | mapa completo da infraestrutura |
| Origem exposta atrás do Cloudflare | [T1590.005](https://attack.mitre.org/techniques/T1590/005/) IP Addresses | ataque direto, sem WAF |
| RDP/SSH/VNC abertos | [T1133](https://attack.mitre.org/techniques/T1133/) External Remote Services · [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | força bruta de senha |

O mapeamento fica em [webcheck/mitre.py](../webcheck/mitre.py). Sugestões de melhoria são bem-vindas.
