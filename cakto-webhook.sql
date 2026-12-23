-- Execute este script no SQL Editor do Supabase (pode rodar com segurança mesmo se já rodou o supabase.sql).
-- Ele prepara o banco para o webhook automático da Cakto (api/webhook-cakto.js).

-- 1) Tabela de auditoria e idempotência (evita processar o mesmo evento duas vezes nas retentativas).
create table if not exists public.cakto_eventos (
  event_key text primary key,
  event text not null,
  email text,
  status text not null default 'processed',
  payload jsonb,
  created_at timestamptz not null default now()
);

alter table public.cakto_eventos enable row level security;
revoke all on public.cakto_eventos from public, anon, authenticated;
grant select, insert, update, delete on public.cakto_eventos to service_role;

-- 2) Busca exata de usuário por e-mail (usada SOMENTE pelo servidor/webhook com service_role).
create or replace function public.user_id_by_email(p_email text)
returns uuid
language sql
stable
security definer
set search_path = ''
as $$
  select id
  from auth.users
  where lower(email) = lower(trim(p_email))
  limit 1;
$$;

revoke all on function public.user_id_by_email(text) from public, anon, authenticated;
grant execute on function public.user_id_by_email(text) to service_role;

-- Garante que o webhook (service_role) consiga gravar assinaturas.
grant select, insert, update, delete on public.assinaturas to service_role;
