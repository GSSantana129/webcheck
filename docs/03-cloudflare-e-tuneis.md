# 03 — Sites atrás de Cloudflare, Cloudflare Tunnel e outros CDNs

Quando o site passa por um proxy (Cloudflare, CloudFront, Vercel, Netlify, Akamai, Fastly...),
o visitante, e o webcheck, falam com o **proxy**, não com o seu servidor:

```
navegador ──HTTPS──► Cloudflare (WAF, cache, TLS) ──► seu servidor (origem)
                                                     ▲
                    com Cloudflare Tunnel: cloudflared ─┘  (a origem não tem porta aberta)
```

## O que muda na leitura do relatório

| Checagem | Atrás de CDN, ela mede… | Onde corrigir |
|---|---|---|
| TLS, certificado, TLS 1.0/1.1, HSTS | a borda do CDN | painel do CDN (Cloudflare: **SSL/TLS → Edge Certificates**) |
| Cabeçalhos de segurança | proxy + aplicação | na aplicação ou no CDN (Cloudflare: **Rules → Transform Rules → Managed Transforms → Add security headers**) |
| Arquivos expostos, cookies, CORS, listagem | **a sua aplicação** (o proxy só repassa) | no servidor/aplicação |
| Portas | o CDN, não o seu servidor; o webcheck pula esta etapa | firewall do servidor de origem |
| CVEs por versão | o que a aplicação revela (`X-Powered-By`, HTML) | atualizar o software |

## 1. Origem exposta: o problema nº 1 de quem usa Cloudflare

O WAF e a proteção contra DDoS só funcionam se **todo** o tráfego passar pelo Cloudflare. Se alguém
descobre o IP real do servidor, fala direto com ele e ignora tudo isso.

O webcheck procura a origem de dois jeitos:
- **No DNS**: resolve o domínio e subdomínios comuns (`direct`, `origin`, `cpanel`, `ftp`, `dev`, `staging`...)
  e separa os IPs que **não** são do Cloudflare.
- **Testando o IP**: faz `GET /` direto no IP com o `Host` do seu site. Se responder com a mesma página,
  a origem está acessível → achado **MÉDIA** "Servidor de origem responde direto".

Se você sabe o IP, teste explicitamente:
```bash
webcheck https://seusite.com.br --origem 203.0.113.10
```

**Como corrigir**
- **Com Cloudflare Tunnel** (recomendado): o serviço escuta só em `127.0.0.1` e o `cloudflared` faz uma
  conexão de **saída** até o Cloudflare. Feche as portas 80/443 no firewall: não há nada para descobrir.
- **Sem túnel**: aceite conexões nas portas 80/443 **apenas dos IPs do Cloudflare** (<https://www.cloudflare.com/ips>)
  e ative **Authenticated Origin Pulls**.
- Apague registros DNS antigos que apontam para a origem (`direct.`, `ftp.`, `cpanel.`) ou marque-os como *proxied* (nuvem laranja).
- Se o IP já vazou, troque-o: ele continua em bases públicas de histórico de DNS.

## 2. Testando a aplicação que está atrás do túnel

Com `cloudflared`, a aplicação roda na sua máquina/servidor (ex.: `http://localhost:3000`).
Teste **as duas pontas**:

```bash
webcheck https://app.seusite.com.br      # o que o mundo vê (Cloudflare + app)
webcheck http://localhost:3000           # a aplicação crua, sem o proxy
```

Se o teste local mostra problemas que o público não mostra, o Cloudflare está "tapando" algo
(ex.: cabeçalhos). Funciona, mas a proteção some no dia em que o proxy sair da frente. Prefira corrigir na aplicação.

## 3. Cloudflare Access (Zero Trust)

Se o site redireciona para `*.cloudflareaccess.com`, só usuários autenticados chegam à aplicação.
O webcheck avisa ("Site protegido por Cloudflare Access") e para na tela de login.

Para testar a aplicação por trás do Access:
1. Zero Trust → **Access → Service Auth → Service Tokens → Create**
2. Na aplicação do Access, adicione uma política **Service Auth** que aceite esse token
3. Rode:
```bash
webcheck https://painel.seusite.com.br \
  --header "CF-Access-Client-Id: <id>.access" \
  --header "CF-Access-Client-Secret: <segredo>"
```
4. Apague o token depois do teste.

## 4. "O Cloudflare bloqueou o scanner"

Bot Fight Mode, regras de WAF ou "Under Attack" mostram um desafio ("Just a moment...") e o webcheck
acaba analisando a página de desafio. Opções:
- **Security → WAF → Custom rules**: regra temporária com ação **Skip** para o **seu IP**
- ou use um Service Token (passo 3), se o site estiver no Access

## 5. Checklist rápido do painel Cloudflare

- [ ] SSL/TLS → modo **Full (strict)** (nunca "Flexible": entre Cloudflare e origem fica sem criptografia)
- [ ] Edge Certificates → **Always Use HTTPS**, **Minimum TLS 1.2**, **HSTS**
- [ ] Rules → Managed Transforms → **Add security headers** · **Remove "X-Powered-By" headers**
- [ ] Security → WAF → **Managed rules** ativadas
- [ ] DNS → nenhum registro "DNS only" (nuvem cinza) apontando para o servidor do site
- [ ] Origem: firewall liberando só IPs do Cloudflare, ou Cloudflare Tunnel
