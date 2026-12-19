-- Account suspension foundation for Staging.
-- Auth changes are performed only by a trusted Supabase Edge Function.
create table public.account_suspensions (
  user_id uuid primary key references auth.users(id) on delete cascade,
  suspended_by uuid not null references auth.users(id),
  reason text not null check (char_length(btrim(reason)) between 10 and 1000),
  suspended_at timestamptz not null default now()
);

create table public.admin_user_actions (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid not null references auth.users(id),
  target_user_id uuid not null references auth.users(id),
  action text not null check (action in ('suspend','reactivate')),
  reason text not null check (char_length(btrim(reason)) between 10 and 1000),
  created_at timestamptz not null default now()
);

alter table public.account_suspensions enable row level security;
alter table public.admin_user_actions enable row level security;
revoke all on public.account_suspensions from anon, authenticated;
revoke all on public.admin_user_actions from anon, authenticated;
grant all on public.account_suspensions to service_role;
grant select, insert on public.admin_user_actions to service_role;
grant select on public.admin_user_actions to authenticated;

create policy "Admins can view current account suspensions"
on public.account_suspensions for select to authenticated
using (public.is_app_admin());
create policy "Admins can view user account action history"
on public.admin_user_actions for select to authenticated
using (public.is_app_admin());

create or replace function private.is_account_active()
returns boolean language sql stable security definer set search_path = ''
as $$
  select case
    when auth.uid() is null then false
    when public.is_app_admin() then true
    else not exists (select 1 from public.account_suspensions s where s.user_id = auth.uid())
  end;
$$;
revoke all on function private.is_account_active() from public, anon;
grant execute on function private.is_account_active() to authenticated;

create or replace function private.guard_suspended_account_mutation()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  if auth.uid() is not null and not private.is_account_active() then
    raise exception 'This account is suspended. Contact support for assistance.' using errcode = '42501';
  end if;
  return coalesce(NEW, OLD);
end;
$$;
revoke all on function private.guard_suspended_account_mutation() from public, anon, authenticated, service_role;

create or replace function private.prevent_admin_user_action_mutation()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  raise exception 'Admin user action history is append-only.' using errcode = '42501';
end;
$$;
revoke all on function private.prevent_admin_user_action_mutation() from public, anon, authenticated, service_role;

create trigger admin_user_actions_append_only
before update or delete on public.admin_user_actions
for each row execute function private.prevent_admin_user_action_mutation();

do $$
declare t record;
begin
  for t in
    select c.relname from pg_class c
    join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind = 'r' and c.relrowsecurity = true
      and c.relname not in ('account_suspensions','admin_user_actions')
  loop
    execute format(
      'create policy %I on public.%I as restrictive for all to authenticated using (private.is_account_active()) with check (private.is_account_active())',
      'account_active_gate', t.relname
    );
    execute format(
      'create trigger %I before insert or update or delete on public.%I for each row execute function private.guard_suspended_account_mutation()',
      'account_active_mutation_guard', t.relname
    );
  end loop;
end;
$$;
