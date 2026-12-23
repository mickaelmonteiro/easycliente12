# Integração de Assinaturas — Cakto Webhook

Este projeto já inclui o endpoint serverless em [api/webhook-cakto.js](api/webhook-cakto.js), publicado automaticamente na Vercel em:

```text
https://easyclient1.vercel.app/api/webhook-cakto
```

## 1. Preparar o Supabase

1. Abra o **SQL Editor** do seu projeto no Supabase.
2. Cole e execute o conteúdo de [cakto-webhook.sql](cakto-webhook.sql).
   - Pode ser executado mesmo que você já tenha rodado `supabase.sql`.
   - Ele cria a tabela `public.cakto_eventos` (auditoria e idempotência, protegida por RLS / somente `service_role`) e a função `public.user_id_by_email`.
3. Em **Authentication → URL Configuration**:
   - **Site URL**: `https://easyclient1.vercel.app`
   - **Redirect URLs**: adicione `https://easyclient1.vercel.app/app/`
   - (Mantenha o cadastro aberto desativado — o webhook usa a API administrativa com `service_role` para convidar apenas quem pagou.)

## 2. Configurar as variáveis na Vercel

No painel da Vercel (**Settings → Environment Variables**), adicione para **Production**:

| Variável | Obrigatória | Descrição |
| --- | --- | --- |
| `CAKTO_WEBHOOK_SECRET` | Sim | Chave secreta (secret) gerada ao criar o webhook na Cakto |
| `SUPABASE_URL` | Sim | URL do projeto Supabase (ex.: `https://xxxx.supabase.co`) |
| `SUPABASE_SERVICE_ROLE_KEY` | Sim | Chave `service_role` (ou `secret`) do Supabase (**nunca** coloque no `config.js`) |
| `CAKTO_PRODUCT_IDS` | Não | ID(s) do produto na Cakto separados por vírgula (recomendado se você vender mais de um produto) |
| `CAKTO_DEFAULT_DAYS` | Não | Dias concedidos se não vier `recurrence_period` nem `next_payment_date` (padrão: `30`) |
| `CAKTO_GRACE_DAYS` | Não | Dias extras de tolerância sobre `next_payment_date` (padrão: `1`) |
| `CAKTO_KEEP_ACCESS_UNTIL_END` | Não | Se `true`, `subscription_canceled` mantém acesso até `next_payment_date`; padrão revoga na hora |
| `CAKTO_INVITE_REDIRECT_TO` | Não | Destino do link de convite por e-mail (padrão: `https://easyclient1.vercel.app/app/`) |

Depois de adicionar as variáveis, faça um **Redeploy** na Vercel (ou um novo push).

## 3. Criar o Webhook na Cakto

1. Acesse o painel da Cakto: **Integrações → Webhooks → Criar Novo Webhook**.
2. **URL**: `https://easyclient1.vercel.app/api/webhook-cakto`
3. **Produto(s)**: selecione o plano mensal do EasyClient.
4. **Eventos recomendados**:
   - `purchase_approved` (libera/cria conta e envia convite por e-mail para criar a senha)
   - `subscription_renewed` (renova `ativo_ate` automaticamente)
   - `subscription_resumed` (reativa assinatura)
   - `subscription_late_recovered` (recupera assinatura atrasada)
   - `refund` (revoga acesso imediatamente)
   - `chargeback` (revoga acesso imediatamente)
   - `subscription_canceled` (revoga acesso; ou mantém até o fim do período se `CAKTO_KEEP_ACCESS_UNTIL_END=true`)
5. Salve, copie o **secret** gerado pela Cakto e cole em `CAKTO_WEBHOOK_SECRET` na Vercel.

## 4. Link de checkout na landing page (opcional)

No arquivo `config.js`, preencha `checkoutUrl` com o link do seu checkout da Cakto. Quando preenchido, os botões **Quero no meu comércio** e **Quero assinar agora** direcionam direto para o pagamento.

## Como funciona a validação e segurança

- Valida a assinatura HMAC-SHA256 (`X-Cakto-Signature` + `X-Cakto-Timestamp`, tolerância de 5 minutos) sobre o corpo cru da requisição. Se esses cabeçalhos não estiverem presentes (ex.: formato legado), valida o campo `secret` no JSON com comparação em tempo constante.
- Ignora entregas duplicadas de retentativas via `public.cakto_eventos` (`event:id:period`).
- Nunca salva o `secret` do webhook no banco de dados.
- Novos compradores recebem um e-mail oficial do Supabase para definir a própria senha no modal **Crie sua senha de acesso** dentro de `/app/`.
