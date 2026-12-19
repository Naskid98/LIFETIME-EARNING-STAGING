create table if not exists public.admin_audit_logs (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid not null,
  action text not null check (action in ('INSERT','UPDATE','DELETE')),
  table_name text not null,
  record_key jsonb not null default '{}'::jsonb,
  changed_fields text[] not null default '{}',
  before_data jsonb,
  after_data jsonb,
  created_at timestamptz not null default now()
);

create index if not exists admin_audit_logs_created_at_idx
  on public.admin_audit_logs (created_at desc);
create index if not exists admin_audit_logs_actor_created_at_idx
  on public.admin_audit_logs (actor_id, created_at desc);
create index if not exists admin_audit_logs_table_created_at_idx
  on public.admin_audit_logs (table_name, created_at desc);

alter table public.admin_audit_logs enable row level security;

revoke all on table public.admin_audit_logs from public, anon, authenticated, service_role;
grant select on table public.admin_audit_logs to authenticated;

drop policy if exists "Admins can read admin audit logs" on public.admin_audit_logs;
create policy "Admins can read admin audit logs"
  on public.admin_audit_logs
  for select
  to authenticated
  using (public.is_app_admin());

create or replace function private.capture_admin_audit_log()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_actor uuid;
  v_old jsonb := '{}'::jsonb;
  v_new jsonb := '{}'::jsonb;
  v_key_source jsonb;
  v_key jsonb := '{}'::jsonb;
  v_before jsonb;
  v_after jsonb;
  v_changed text[];
begin
  v_actor := auth.uid();

  if v_actor is null or not public.is_app_admin() then
    if TG_OP = 'DELETE' then return OLD; else return NEW; end if;
  end if;

  if TG_OP in ('UPDATE','DELETE') then
    v_old := to_jsonb(OLD);
  end if;
  if TG_OP in ('INSERT','UPDATE') then
    v_new := to_jsonb(NEW);
  end if;

  v_key_source := case when TG_OP = 'DELETE' then v_old else v_new end;
  if v_key_source ? 'id' then
    v_key := jsonb_build_object('id', v_key_source -> 'id');
  elsif v_key_source ? 'user_id' then
    v_key := jsonb_build_object('user_id', v_key_source -> 'user_id');
  elsif v_key_source ? 'task_key' then
    v_key := jsonb_build_object('task_key', v_key_source -> 'task_key');
  end if;

  if TG_OP = 'INSERT' then
    select coalesce(array_agg(k order by k), '{}')
      into v_changed
    from jsonb_object_keys(v_new) as keys(k);
  elsif TG_OP = 'DELETE' then
    select coalesce(array_agg(k order by k), '{}')
      into v_changed
    from jsonb_object_keys(v_old) as keys(k);
  else
    select coalesce(array_agg(k order by k), '{}')
      into v_changed
    from (
      select key as k from jsonb_object_keys(v_old) as old_keys(key)
      union
      select key as k from jsonb_object_keys(v_new) as new_keys(key)
    ) all_keys
    where (v_old -> k) is distinct from (v_new -> k);
  end if;

  v_before := case when TG_OP in ('UPDATE','DELETE') then
    v_old - array[
      'proof','account_number','account_name','payer_name','contact_email',
      'email','phone','address','admin_note','message','body','description',
      'image_path','proof_path','transfer_reference','provider_reference',
      'website'
    ]::text[]
    else null end;
  v_after := case when TG_OP in ('INSERT','UPDATE') then
    v_new - array[
      'proof','account_number','account_name','payer_name','contact_email',
      'email','phone','address','admin_note','message','body','description',
      'image_path','proof_path','transfer_reference','provider_reference',
      'website'
    ]::text[]
    else null end;

  insert into public.admin_audit_logs (
    actor_id, action, table_name, record_key, changed_fields, before_data, after_data
  ) values (
    v_actor, TG_OP, TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME,
    v_key, coalesce(v_changed, '{}'), v_before, v_after
  );

  if TG_OP = 'DELETE' then return OLD; else return NEW; end if;
end;
$function$;

create or replace function private.prevent_admin_audit_log_mutation()
returns trigger
language plpgsql
set search_path = ''
as $function$
begin
  raise exception 'admin_audit_logs is append-only';
end;
$function$;

drop trigger if exists admin_audit_logs_block_row_mutation on public.admin_audit_logs;
create trigger admin_audit_logs_block_row_mutation
  before update or delete on public.admin_audit_logs
  for each row execute function private.prevent_admin_audit_log_mutation();

drop trigger if exists admin_audit_logs_block_truncate on public.admin_audit_logs;
create trigger admin_audit_logs_block_truncate
  before truncate on public.admin_audit_logs
  for each statement execute function private.prevent_admin_audit_log_mutation();

revoke all on function private.capture_admin_audit_log() from public, anon, authenticated, service_role;
revoke all on function private.prevent_admin_audit_log_mutation() from public, anon, authenticated, service_role;

drop trigger if exists admin_audit_log_ad_campaigns on public.ad_campaigns;
create trigger admin_audit_log_ad_campaigns after insert or update or delete on public.ad_campaigns
  for each row execute function private.capture_admin_audit_log();

drop trigger if exists admin_audit_log_ad_packages on public.ad_packages;
create trigger admin_audit_log_ad_packages after insert or update or delete on public.ad_packages
  for each row execute function private.capture_admin_audit_log();

drop trigger if exists admin_audit_log_ad_payment_requests on public.ad_payment_requests;
create trigger admin_audit_log_ad_payment_requests after insert or update or delete on public.ad_payment_requests
  for each row execute function private.capture_admin_audit_log();

drop trigger if exists admin_audit_log_ad_payment_settings on public.ad_payment_settings;
create trigger admin_audit_log_ad_payment_settings after insert or update or delete on public.ad_payment_settings
  for each row execute function private.capture_admin_audit_log();

drop trigger if exists admin_audit_log_advertiser_profiles on public.advertiser_profiles;
create trigger admin_audit_log_advertiser_profiles after insert or update or delete on public.advertiser_profiles
  for each row execute function private.capture_admin_audit_log();

drop trigger if exists admin_audit_log_newsletters on public.newsletters;
create trigger admin_audit_log_newsletters after insert or update or delete on public.newsletters
  for each row execute function private.capture_admin_audit_log();

drop trigger if exists admin_audit_log_points_ledger on public.points_ledger;
create trigger admin_audit_log_points_ledger after insert or update or delete on public.points_ledger
  for each row execute function private.capture_admin_audit_log();

drop trigger if exists admin_audit_log_support_requests on public.support_requests;
create trigger admin_audit_log_support_requests after insert or update or delete on public.support_requests
  for each row execute function private.capture_admin_audit_log();

drop trigger if exists admin_audit_log_task_submissions on public.task_submissions;
create trigger admin_audit_log_task_submissions after insert or update or delete on public.task_submissions
  for each row execute function private.capture_admin_audit_log();

drop trigger if exists admin_audit_log_tasks on public.tasks;
create trigger admin_audit_log_tasks after insert or update or delete on public.tasks
  for each row execute function private.capture_admin_audit_log();

drop trigger if exists admin_audit_log_withdrawal_requests on public.withdrawal_requests;
create trigger admin_audit_log_withdrawal_requests after insert or update or delete on public.withdrawal_requests
  for each row execute function private.capture_admin_audit_log();
