-- Cole no SQL Editor do Supabase e clique em Run (uma vez).
create table public.assinaturas (
  user_id uuid primary key references auth.users on delete cascade,
  ativo_ate date not null
);
create table public.registros (
  user_id uuid not null default auth.uid() references auth.users on delete cascade,
  id text not null,
  data jsonb not null,
  primary key (user_id, id)
);
-- permissões da API (as regras abaixo continuam filtrando cada linha)
grant select on public.assinaturas to authenticated;
grant select, insert, update, delete on public.registros to authenticated;

alter table public.assinaturas enable row level security;
alter table public.registros enable row level security;

create policy ver_plano on public.assinaturas for select to authenticated using (user_id = auth.uid());

create function public.plano_ativo() returns boolean language sql stable as
$$ select exists (select 1 from public.assinaturas where user_id = auth.uid() and ativo_ate >= current_date) $$;

create policy ler on public.registros for select to authenticated using (user_id = auth.uid());
create policy criar on public.registros for insert to authenticated with check (user_id = auth.uid() and public.plano_ativo());
create policy alterar on public.registros for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid() and public.plano_ativo());
create policy apagar on public.registros for delete to authenticated using (user_id = auth.uid() and public.plano_ativo());

-- Para liberar ou renovar um cliente por 30 dias (troque o e-mail):
-- insert into public.assinaturas (user_id, ativo_ate)
-- select id, current_date + 30 from auth.users where email = 'cliente@exemplo.com'
-- on conflict (user_id) do update set ativo_ate = excluded.ativo_ate;
