# 02 — Testes ativos com OWASP ZAP (SQL injection, XSS e companhia)

O webcheck só **observa**. Para descobrir falhas no **código** do site (SQL injection, XSS, falhas de
autenticação) é preciso **atacar** de verdade: enviar entradas maliciosas e ver como o site reage.
A ferramenta gratuita mais usada para isso é o **[OWASP ZAP](https://www.zaproxy.org/)**.

> ⚠️ **Teste ativo pode apagar dados, criar milhares de registros ou derrubar o site.**
> Nunca rode em produção. Use uma **cópia do site** (staging/local) com dados falsos.

## Plano em 3 fases

| Fase | Onde | Ferramenta | Risco |
|---|---|---|---|
| 1. Treinar | OWASP Juice Shop (local) | ZAP + navegador | zero, é feito para isso |
| 2. Varredura passiva | seu site em produção | webcheck + ZAP *baseline* | baixo, só observa |
| 3. Varredura ativa | **cópia** do seu site | ZAP *active scan* | alto, nunca em produção |

---

## Fase 1 — Treinar no Juice Shop

O [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) é uma loja **intencionalmente vulnerável**
com mais de 100 desafios, cobrindo o OWASP Top 10 inteiro.

```bash
cd lab-web
docker compose up -d juice-shop     # http://localhost:3000
```

Sem Docker: há pacotes prontos para rodar com Node.js; veja as opções de instalação no site do projeto.

### Configurando o ZAP como proxy

1. Instale o ZAP: baixe em <https://www.zaproxy.org/download/>
2. Abra o ZAP → **Manual Explore** → URL `http://localhost:3000` → **Launch Browser**
3. Navegue pela loja normalmente: crie uma conta, faça login, busque produtos, coloque itens no carrinho.
   O ZAP grava cada requisição na aba **History** e monta o mapa do site em **Sites**.

### Desafios para começar

Abra o **Score Board** (descobrir onde ele fica é o primeiro desafio 😉). Sugestões, em ordem:

| Desafio | Categoria | O que você aprende |
|---|---|---|
| *Score Board* | Recon | olhar o código JavaScript do front-end |
| *DOM XSS* | A03 Injeção (XSS) | entrada do usuário refletida sem escapar |
| *Login Admin* | A03 Injeção (SQL) | login montado por concatenação de strings |
| *Admin Section* | A01 Controle de acesso | rotas "escondidas" sem checagem no servidor |
| *View Basket* | A01 (IDOR) | trocar um ID na requisição e ver dados de outro usuário |
| *Exposed Metrics* / *Confidential Document* | A05 | arquivos que não deveriam ser públicos (como no webcheck!) |

Use o **Requester** / **Request Editor** do ZAP para reenviar uma requisição alterando parâmetros.
É a habilidade central do teste manual.

### Rodando o scanner automático do ZAP

**Automated Scan** → `http://localhost:3000` → marque *Use ajax spider* → **Attack**.
Compare os **Alerts** do ZAP com o que você achou à mão. O scanner encontra muita coisa,
mas **não** resolve desafios de lógica (IDOR, controle de acesso). Por isso o teste manual importa.

---

## Fase 2 — Varredura passiva no seu site (produção)

O **baseline scan** do ZAP só navega e analisa as respostas, sem enviar ataques. Combina bem com o webcheck:

```bash
docker run --rm -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://seusite.com.br
```

---

## Fase 3 — Varredura ativa numa cópia do site

1. Suba uma cópia: local (`docker compose`, XAMPP, `npm run dev`…) ou um ambiente de *staging*
2. Use **dados falsos** e um banco descartável (o scanner vai criar registros e enviar formulários)
3. No ZAP: navegue pelo site logado (Manual Explore) → botão direito no site em **Sites** → **Attack → Active Scan**
4. Para cada alerta **High/Medium**: reproduza manualmente, confirme que é real e corrija

Ou pela linha de comando:
```bash
docker run --rm -t --network host ghcr.io/zaproxy/zaproxy:stable zap-full-scan.py -t http://localhost:8000
```

## Como corrigir o que aparecer

| Falha | Correção de verdade (não só "filtrar caracteres") |
|---|---|
| SQL injection | **consultas parametrizadas** / prepared statements (ou um ORM); nunca concatene entrada em SQL |
| XSS | escapar a saída conforme o contexto (os frameworks modernos fazem isso por padrão) + CSP |
| IDOR / controle de acesso | checar **no servidor**, a cada requisição, se o usuário pode acessar aquele ID |
| CSRF | tokens anti-CSRF + cookies `SameSite` |
| Força bruta no login | limite de tentativas, atraso progressivo, MFA |

Referência completa: [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/).
